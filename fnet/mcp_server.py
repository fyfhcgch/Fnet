"""MCP (Model Context Protocol) server over stdio — standard library only.

协议：行分隔的 JSON-RPC 2.0（newline-delimited JSON）。每条请求/响应占一行
UTF-8 JSON，以 ``\\n`` 结尾；服务器逐行读取 stdin，处理完立即把一行响应写回
stdout 并 flush。选择行分隔而不是 ``Content-Length`` 分帧，是因为它实现最简
单，且主流 MCP 客户端（stdio transport）同样接受。

stdout 只承载协议消息；所有日志一律写到 stderr。

暴露的 MCP 工具（与 CLI / WebUI 共用同一套装配，见 ``fnet.app.build``）：

* ``list_features`` —— 列出功能目录（checkbox id / 标题 / 分类 / 是否默认）；
* ``analyze``       —— 同步运行一次分析任务并等待结束，返回 findings 摘要
  与报告路径；
* ``get_findings``  —— 按任务 id（缺省为最近一次任务）查询结构化结果；
* ``get_packet``    —— 返回某帧及其前后帧的上下文（复用 ``fnet.services``）；
* ``compare_jobs``  —— 对比两个任务的 findings（复用 ``JobManager.compare``）；
* ``get_report``    —— 返回任务报告文本（复用 ``JobManager.export_report``）；
* ``resume_job``    —— 恢复已暂停/中断的任务并等待结束（复用 ``JobManager.resume``）；
* ``list_jobs``     —— 列出任务历史（复用 ``JobManager.history``）。

pcap 路径只来自调用方参数或 CLI 预载参数，不写死任何绝对路径；输出目录走
``fnet.paths`` / ``JobManager`` 的既有机制。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from fnet import __version__
from fnet.features.registry import (
    CATEGORIES, FEATURES, default_features_for,
)
from fnet.report import DEFAULT_SECTIONS, MAX_REPORT_CHARS, SECTION_KEYS
from fnet.utils.logfile import classify_input

#: MCP protocol version advertised during the ``initialize`` handshake.
PROTOCOL_VERSION = "2024-11-05"
#: ``analyze`` 同步等待任务的超时（秒）。超时后返回 running 状态，
#: 客户端仍可用 ``get_findings`` 轮询，而不是把整条 stdio 连接卡死。
MCP_JOB_TIMEOUT = 900
#: ``get_report`` 默认返回的最大字符数；超出时截断并给出完整报告路径。
MCP_REPORT_MAX_CHARS = 200_000
#: ``list_jobs`` 默认/最大返回条数。
MCP_LIST_JOBS_DEFAULT = 20
MCP_LIST_JOBS_MAX = 200

JSONRPC_VERSION = "2.0"

# JSON-RPC 2.0 error codes used here.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602


def log(message: str) -> None:
    """stderr-only logging: stdout must stay protocol-clean."""
    print(f"[fnet-mcp] {message}", file=sys.stderr, flush=True)


def _category_name(key: str) -> str:
    for category in CATEGORIES:
        if category["key"] == key:
            return category.get("name") or key
    return key


def tool_definitions() -> list[dict]:
    """JSON schemas for the exposed tools (``tools/list`` payload)."""
    return [
        {
            "name": "list_features",
            "description": "列出 Fnet 全部分析功能（复选框 id、标题、分类、是否默认勾选）。",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": True},
        },
        {
            "name": "analyze",
            "description": (
                "对一个 pcap/pcapng 流量包或 .log/.txt/.jsonl/.csv 日志文件"
                "同步运行分析任务并等待完成，返回 findings 摘要、统计与报告路径。"
            ),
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
                        "additionalProperties": True,
                    },
                    "shards": {
                        "type": "integer",
                        "description": "无状态功能按 N 个帧区间分片执行（默认 1）",
                    },
                },
            },
        },
        {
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
        },
        {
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
        },
        {
            "name": "compare_jobs",
            "description": (
                "对比两个任务的 findings（target 相对 base），返回新增、消失、"
                "共有的条目与按类别统计；字段与 GET /api/compare 一致。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "base": {"type": "string", "description": "基准任务 id"},
                    "target": {"type": "string", "description": "对比目标任务 id"},
                    "limit": {"type": "integer",
                              "description": "每类最多返回条数（默认 5000）"},
                },
                "required": ["base", "target"],
            },
        },
        {
            "name": "get_report",
            "description": (
                "返回一个任务（缺省为最近一次任务）的报告文本，支持 "
                "markdown/html/txt 与自选章节；超大报告会截断并给出完整路径。"
            ),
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
                        "description": (
                            f"返回文本的最大字符数（默认 {MCP_REPORT_MAX_CHARS}，"
                            f"上限 {MAX_REPORT_CHARS}）"
                        ),
                    },
                },
            },
        },
        {
            "name": "resume_job",
            "description": (
                "恢复一个已暂停/中断的任务并同步等待完成（与 analyze 相同的超时"
                "语义：超时返回 running 状态）；不可恢复或不存在时返回错误。"
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "job_id": {"type": "string", "description": "任务 id；缺省为最近一次任务"},
                },
            },
        },
        {
            "name": "list_jobs",
            "description": "列出任务历史（按创建时间倒序，包含已完成与磁盘恢复的任务）。",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "description": (
                            f"最多返回条数（默认 {MCP_LIST_JOBS_DEFAULT}，"
                            f"最大 {MCP_LIST_JOBS_MAX}）"
                        ),
                    },
                },
            },
        },
    ]


class MCPServer:
    """Line-delimited JSON-RPC 2.0 dispatcher plus the MCP tools."""

    def __init__(self, runtime=None, default_pcap: str = "",
                 default_features: list[str] | None = None) -> None:
        self._runtime = runtime
        self.default_pcap = str(default_pcap or "")
        self.default_features = list(default_features or [])
        self.last_job_id = ""

    # -- runtime -------------------------------------------------------
    @property
    def runtime(self):
        if self._runtime is None:
            from fnet.app import build

            self._runtime = build()
        return self._runtime

    # -- protocol ------------------------------------------------------
    def handle_line(self, line: str) -> str | None:
        """Parse one stdin line and return the response line (``None`` = no reply)."""
        line = (line or "").strip()
        if not line:
            return None
        try:
            message = json.loads(line)
        except ValueError:
            return self._encode(self._error(None, PARSE_ERROR, "无法解析 JSON"))
        response = self.handle_message(message)
        if response is None:
            return None
        return self._encode(response)

    @staticmethod
    def _encode(message: dict) -> str:
        return json.dumps(message, ensure_ascii=False)

    @staticmethod
    def _result(msg_id, result: dict) -> dict:
        return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "result": result}

    @staticmethod
    def _error(msg_id, code: int, message: str, data=None) -> dict:
        error = {"code": code, "message": message}
        if data is not None:
            error["data"] = data
        return {"jsonrpc": JSONRPC_VERSION, "id": msg_id, "error": error}

    def handle_message(self, message) -> dict | None:
        """Dispatch one decoded JSON-RPC message.

        Returns the response object, or ``None`` for notifications (which
        must never produce a reply, including errors).
        """
        if not isinstance(message, dict):
            return self._error(None, INVALID_REQUEST, "消息必须是 JSON 对象")
        # JSON-RPC 2.0: a message without "id" is a notification — no reply.
        is_notification = "id" not in message
        msg_id = message.get("id")
        method = str(message.get("method") or "")
        try:
            if is_notification:
                # JSON-RPC 2.0：没有 "id" 就是通知，任何方法都不得回包
                # （包括 initialize —— 正常客户端总会带 id）。
                log(f"忽略通知: {method or '(空)'}")
                return None
            if method == "initialize":
                return self._result(msg_id, {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "fnet", "version": __version__},
                    "instructions": "Fnet 流量分析：先 list_features 选择功能，"
                                    "再用 analyze 分析流量包，get_findings/get_packet/"
                                    "get_report 查看结果，compare_jobs 对比任务，"
                                    "resume_job 续跑暂停/中断任务，list_jobs 查看任务历史。",
                })
            if method == "ping":
                return self._result(msg_id, {})
            if method == "tools/list":
                return self._result(msg_id, {"tools": tool_definitions()})
            if method == "tools/call":
                try:
                    call_result = self._dispatch_call(message.get("params"))
                except ValueError as exc:
                    # Unknown tool / bad params are JSON-RPC level errors.
                    return self._error(msg_id, INVALID_PARAMS, str(exc))
                return self._result(msg_id, call_result)
            return self._error(msg_id, METHOD_NOT_FOUND, f"未知方法: {method}")
        except Exception as exc:  # noqa: BLE001 - one bad request must not kill the loop
            log(f"处理 {method or '消息'} 失败: {exc}")
            return self._error(msg_id, INVALID_REQUEST, f"内部错误: {exc}")

    def _dispatch_call(self, params) -> dict:
        """``tools/call`` payload -> tool result (MCP content envelope)."""
        if not isinstance(params, dict):
            return self._tool_error("params 必须是对象")
        name = str(params.get("name") or "")
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        handler = {
            "list_features": self._tool_list_features,
            "analyze": self._tool_analyze,
            "get_findings": self._tool_get_findings,
            "get_packet": self._tool_get_packet,
            "compare_jobs": self._tool_compare_jobs,
            "get_report": self._tool_get_report,
            "resume_job": self._tool_resume_job,
            "list_jobs": self._tool_list_jobs,
        }.get(name)
        if handler is None:
            raise ValueError(f"未知工具: {name}")
        try:
            result = handler(arguments)
        except Exception as exc:  # noqa: BLE001 - tool failures are isError results
            log(f"工具 {name} 执行失败: {exc}")
            return self._tool_error(f"{name} 执行失败: {exc}")
        text = json.dumps(result, ensure_ascii=False, indent=2, default=str)
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": result,
            "isError": bool(result.get("ok") is False),
        }

    @staticmethod
    def _tool_error(message: str) -> dict:
        return {
            "content": [{"type": "text", "text": message}],
            "isError": True,
        }

    # -- tools ---------------------------------------------------------
    def _tool_list_features(self, arguments: dict) -> dict:
        items = [{
            "id": feature.checkbox,
            "handler": feature.handler,
            "title": feature.title,
            "category": feature.category,
            "category_name": _category_name(feature.category),
            "default": bool(feature.default),
        } for feature in FEATURES]
        return {"ok": True, "count": len(items), "features": items}

    def _tool_analyze(self, arguments: dict) -> dict:
        pcap = str(arguments.get("pcap_path") or arguments.get("pcap")
                   or self.default_pcap or "").strip()
        if not pcap:
            return {"ok": False, "error":
                    "缺少 pcap_path，且启动 fnet 时也没有预载流量包"}
        path = Path(pcap).expanduser()
        if not path.is_file():
            return {"ok": False, "error": f"输入文件不存在: {path}"}
        kind = classify_input(path)
        if kind is None:
            return {"ok": False, "error": f"不支持的输入文件类型: {path.suffix}"}
        features = arguments.get("features") or self.default_features
        if isinstance(features, str):
            features = [item.strip() for item in features.split(",") if item.strip()]
        features = [str(item).strip() for item in features or [] if str(item).strip()]
        if not features:
            features = default_features_for(kind)
        params = arguments.get("params")
        params = dict(params) if isinstance(params, dict) else {}
        try:
            shards = max(1, int(arguments.get("shards") or 1))
        except (TypeError, ValueError):
            shards = 1

        runtime = self.runtime
        try:
            job = runtime.jobs.submit(str(path.resolve()), features, params,
                                      shards=shards)
        except (ValueError, FileNotFoundError) as exc:
            return {"ok": False, "error": f"无法创建任务: {exc}"}
        self.last_job_id = job.id
        log(f"任务 {job.id} 开始: {path.name}（{len(job.features)} 个功能）")
        # 同步等待：MCP 客户端拿到响应时任务已经结束。加超时，
        # 避免一个卡死的 tshark 让整个 MCP 连接永久阻塞。
        if job.thread is not None:
            job.thread.join(timeout=MCP_JOB_TIMEOUT)
        summary = self._job_summary(job)
        log(f"任务 {job.id} 结束: {job.status}，findings {summary['findings_count']} 条")
        return summary

    def _job_summary(self, job) -> dict:
        """Shared ``analyze``/``resume_job`` result payload for one job."""
        runtime = self.runtime
        found = runtime.jobs.findings_for(job.id, limit=50_000) or {}
        findings = found.get("findings") or []
        return {
            "ok": job.status == "done",
            "job_id": job.id,
            "status": job.status,
            "error": job.error,
            "pcap": job.pcap,
            "pcap_name": Path(job.pcap).name,
            "features": [feature.checkbox for feature in job.features],
            "succeeded": job.succeeded,
            "failed": job.failed,
            "progress": job.progress,
            "findings_count": found.get("total", len(job.findings)),
            "kinds": found.get("kinds") or {},
            "findings": findings[:500],
            "findings_truncated": len(findings) > 500,
            "report": job.report_path,
            "report_markdown": job.report_markdown_path,
            "report_html": job.report_html_path,
            "findings_json": job.findings_path,
            "output_dir": str(job.output_dir),
        }

    def _resolve_job_id(self, arguments: dict) -> str:
        job_id = str(arguments.get("job_id") or "").strip() or self.last_job_id
        if job_id:
            return job_id
        history = self.runtime.jobs.history(1)
        return str(history[0].get("id") or "") if history else ""

    def _tool_get_findings(self, arguments: dict) -> dict:
        job_id = self._resolve_job_id(arguments)
        if not job_id:
            return {"ok": False, "error": "没有可用任务（先调用 analyze）"}
        try:
            limit = max(1, int(arguments.get("limit") or 5000))
        except (TypeError, ValueError):
            limit = 5000
        found = self.runtime.jobs.findings_for(
            job_id,
            query=str(arguments.get("query") or ""),
            kind=str(arguments.get("kind") or ""),
            level=str(arguments.get("level") or ""),
            limit=limit)
        if found is None:
            return {"ok": False, "error": f"任务不存在: {job_id}"}
        return {"ok": True, "job_id": job_id, **found}

    def _tool_get_packet(self, arguments: dict) -> dict:
        job_id = self._resolve_job_id(arguments)
        if not job_id:
            return {"ok": False, "error": "没有可用任务（先调用 analyze）"}
        pcap = self.runtime.jobs.pcap_for(job_id)
        if not pcap or not Path(pcap).is_file():
            return {"ok": False, "error": f"任务的流量包不可用: {job_id}"}
        from fnet.services import frame_detail

        result = frame_detail(pcap, arguments.get("frame"), self.runtime.toolbox,
                              context=arguments.get("context", 2))
        result["job_id"] = job_id
        return result

    @staticmethod
    def _positive_int(value, default: int, maximum: int | None = None) -> int:
        if value is None or value == "":
            return default
        try:
            number = int(str(value).strip())
        except (TypeError, ValueError):
            return default
        number = max(1, number)
        if maximum is not None:
            number = min(number, maximum)
        return number

    @staticmethod
    def _report_format(value) -> str | None:
        if value is None or value == "":
            return "markdown"
        raw = str(value).strip().lower()
        if not raw:
            return "markdown"
        if raw in ("markdown", "md", "text/markdown"):
            return "markdown"
        if raw in ("html", "htm", "text/html"):
            return "html"
        if raw in ("txt", "text", "plain", "text/plain"):
            return "txt"
        return None

    @staticmethod
    def _report_sections(value) -> tuple[list[str] | None, str]:
        """Validate ``sections`` against the report catalogue.

        Accepts a comma separated string or an array of section keys; unknown
        keys are rejected instead of silently falling back to all sections.
        """
        if value is None or value == "":
            return list(DEFAULT_SECTIONS), ""
        if isinstance(value, str):
            parts = [part.strip() for part in value.split(",") if part.strip()]
        elif isinstance(value, (list, tuple)):
            parts = []
            for part in value:
                if not isinstance(part, str):
                    return None, "sections 必须是逗号分隔字符串或字符串数组"
                if part.strip():
                    parts.append(part.strip())
        else:
            return None, "sections 必须是逗号分隔字符串或字符串数组"
        if not parts:
            return list(DEFAULT_SECTIONS), ""
        unknown = [part for part in parts if part not in SECTION_KEYS]
        if unknown:
            return None, (f"未知报告章节: {', '.join(unknown)}；"
                          f"可选章节: {', '.join(SECTION_KEYS)}")
        selected = [key for key in SECTION_KEYS if key in parts]
        return selected, ""

    def _tool_compare_jobs(self, arguments: dict) -> dict:
        base = str(arguments.get("base") or arguments.get("base_job_id")
                   or arguments.get("base_id") or "").strip()
        target = str(arguments.get("target") or arguments.get("target_job_id")
                     or arguments.get("target_id") or "").strip()
        if not base or not target:
            return {"ok": False, "error": "需要 base 和 target 任务 ID"}
        limit = self._positive_int(arguments.get("limit"), 5000)
        runtime = self.runtime
        result = runtime.jobs.compare(base, target, limit=limit)
        if result is None:
            missing = []
            for label, job_id in (("base", base), ("target", target)):
                if (runtime.jobs.get(job_id) is None
                        and runtime.jobs.output_dir_for(job_id) is None):
                    missing.append(f"{label}={job_id}")
            detail = ("、".join(missing) if missing
                      else f"base={base}、target={target}")
            return {"ok": False, "error": f"任务不存在: {detail}"}
        return {"ok": True, **result}

    def _tool_get_report(self, arguments: dict) -> dict:
        raw_format = arguments.get("format")
        fmt = self._report_format(raw_format)
        if fmt is None:
            return {"ok": False,
                    "error": (f"不支持的报告格式: {raw_format}"
                              "（支持 markdown / html / txt）")}
        sections, error = self._report_sections(arguments.get("sections"))
        if error:
            return {"ok": False, "error": error}
        max_chars = MCP_REPORT_MAX_CHARS
        raw_max = arguments.get("max_chars")
        if raw_max is not None and raw_max != "":
            try:
                max_chars = int(str(raw_max).strip())
            except (TypeError, ValueError):
                return {"ok": False, "error": "max_chars 必须是正整数"}
            if max_chars <= 0:
                return {"ok": False, "error": "max_chars 必须是正整数"}
            max_chars = min(max_chars, MAX_REPORT_CHARS)
        job_id = self._resolve_job_id(arguments)
        if not job_id:
            return {"ok": False, "error": "没有可用任务（先调用 analyze）"}
        runtime = self.runtime
        note = ""
        sections_applied = True
        if fmt == "txt":
            output = runtime.jobs.output_dir_for(job_id)
            live = runtime.jobs.get(job_id)
            if output is None or (live is None
                                  and not (output / "job.json").is_file()):
                return {"ok": False, "error": f"任务不存在: {job_id}"}
            path = output / "report.txt"
            if not path.is_file():
                status = live.status if live is not None else "unknown"
                if live is None:
                    try:
                        data = json.loads(
                            (output / "job.json").read_text(encoding="utf-8"))
                        status = str(data.get("status") or status)
                    except (OSError, ValueError):
                        pass
                return {"ok": False,
                        "error": f"任务尚未生成 txt 报告（状态: {status}）: {job_id}"}
            content = path.read_text(encoding="utf-8", errors="replace")
            filename = path.name
            content_type = "text/plain; charset=utf-8"
            report_path = str(path)
            sections_out: list[str] = []
            sections_applied = False
            raw_sections = arguments.get("sections")
            if raw_sections not in (None, "", []):
                note = "txt 报告为原始 report.txt，不支持按章节筛选，sections 已忽略"
        else:
            exported = runtime.jobs.export_report(job_id, fmt, sections)
            if exported is None:
                return {"ok": False, "error": f"任务不存在: {job_id}"}
            content = str(exported.get("content") or "")
            filename = str(exported.get("filename") or "")
            content_type = str(exported.get("content_type") or "")
            sections_out = list(exported.get("sections") or [])
            output = runtime.jobs.output_dir_for(job_id)
            suffix = "md" if fmt == "markdown" else "html"
            candidate = (output / f"report.{suffix}"
                         if output is not None else None)
            report_path = (str(candidate) if candidate is not None
                           and candidate.is_file() else "")
        total_chars = len(content)
        truncated = total_chars > max_chars
        returned = content[:max_chars] if truncated else content
        truncation_note = ""
        if truncated:
            if report_path:
                where = f"完整报告见 {report_path}"
            elif output is not None:
                where = f"完整报告位于任务输出目录 {output}"
            else:
                where = "可改用文件形式导出完整报告"
            truncation_note = (
                f"报告共 {total_chars} 字符，已截断为前 {len(returned)} 字符"
                f"（max_chars={max_chars}）；{where}，也可调大 max_chars"
                f"（上限 {MAX_REPORT_CHARS}）")
        return {
            "ok": True,
            "job_id": job_id,
            "format": fmt,
            "sections": sections_out,
            "sections_applied": sections_applied,
            "filename": filename,
            "content_type": content_type,
            "content": returned,
            "total_chars": total_chars,
            "returned_chars": len(returned),
            "truncated": truncated,
            "max_chars": max_chars,
            "truncation_note": truncation_note,
            "report_path": report_path,
            "output_dir": str(output) if output is not None else "",
            "note": note,
        }

    def _tool_resume_job(self, arguments: dict) -> dict:
        job_id = self._resolve_job_id(arguments)
        if not job_id:
            return {"ok": False, "error": "没有可用任务（先调用 analyze）"}
        runtime = self.runtime
        job = runtime.jobs.resume(job_id)
        if job is None:
            return self._resume_error(job_id)
        self.last_job_id = job.id
        log(f"任务 {job.id} 继续（已完成 {len(job.completed)}/"
            f"{len(job.features)} 个功能）")
        if job.thread is not None:
            job.thread.join(timeout=MCP_JOB_TIMEOUT)
        summary = self._job_summary(job)
        log(f"任务 {job.id} 结束: {summary['status']}，"
            f"findings {summary['findings_count']} 条")
        return summary

    def _resume_error(self, job_id: str) -> dict:
        runtime = self.runtime
        live = runtime.jobs.get(job_id)
        if live is not None:
            return {"ok": False, "error": (
                f"任务不可恢复（当前状态: {live.status}，"
                f"仅 paused/interrupted 可恢复）: {job_id}")}
        output = runtime.jobs.output_dir_for(job_id)
        if output is None:
            return {"ok": False,
                    "error": f"任务不可恢复或不存在: {job_id}"}
        detail = runtime.jobs.history_detail(job_id)
        status = str(((detail or {}).get("job") or {}).get("status")
                     or "unknown")
        pcap = runtime.jobs.pcap_for(job_id)
        if pcap and not Path(pcap).is_file():
            return {"ok": False,
                    "error": f"任务不可恢复：原始输入文件不存在: {pcap}"}
        if status in ("paused", "interrupted"):
            return {"ok": False, "error": (
                "任务不可恢复：无法从任务记录恢复（功能或输入不可用）: "
                f"{job_id}")}
        return {"ok": False, "error": (
            f"任务不可恢复（当前状态: {status}，"
            f"仅 paused/interrupted 可恢复）: {job_id}")}

    def _tool_list_jobs(self, arguments: dict) -> dict:
        limit = self._positive_int(arguments.get("limit"),
                                   MCP_LIST_JOBS_DEFAULT,
                                   MCP_LIST_JOBS_MAX)
        entries = self.runtime.jobs.history(limit)
        return {"ok": True, "count": len(entries), "limit": limit,
                "jobs": entries}

    # -- serve loop ----------------------------------------------------
    def serve(self, stdin=None, stdout=None) -> None:
        """Read newline-delimited requests from ``stdin`` until EOF."""
        stream_in = stdin if stdin is not None else sys.stdin
        stream_out = stdout if stdout is not None else sys.stdout
        log(f"MCP server 就绪（protocol {PROTOCOL_VERSION}，等待 JSON-RPC 行）")
        while True:
            try:
                line = stream_in.readline()
            except (OSError, ValueError):
                break
            if not line:
                break
            response = self.handle_line(line)
            if response is None:
                continue
            try:
                stream_out.write(response + "\n")
                stream_out.flush()
            except (OSError, ValueError):
                break
        log("stdin 关闭，MCP server 退出")
