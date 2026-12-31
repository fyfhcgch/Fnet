"""PostgreSQL protocol analysis: queries, results, credentials and COPY.

The handler reassembles every PostgreSQL-looking TCP stream (default ports
5432/5433 plus payload detection for moved ports) and uses
:mod:`fnet.utils.postgres` to parse the frontend/backend message framing:

* startup parameters (``user`` / ``database``) and SSL/Cancel negotiation;
* simple ``Query`` and extended ``Parse``/``Bind``/``Execute`` statements with
  bound parameter values;
* cleartext, MD5 and SASL password messages as credential/hash findings;
* result summaries (columns, row counts, first rows) and command tags;
* ``COPY`` data reassembly written to the job output directory, with flag
  scanning over queries, bound parameters and COPY payloads.
"""
from __future__ import annotations

import hashlib
import re

from fnet.features.common import clean_cell, protocol_streams
from fnet.features.registry import FeatureContext
from fnet.utils import codec
from fnet.utils import postgres as pg_util
from fnet.utils import protocol_detect
from fnet.utils.pcap import payload_text

MAX_LISTED_QUERIES = 300
MAX_LISTED_ROWS = 20


def _frame_number(frame) -> int:
    try:
        return int(str(frame).split(",", 1)[0])
    except (TypeError, ValueError):
        return 10 ** 12


def _stream_direction(stream, server_ports: set[int]) -> str:
    try:
        if int(stream.dport) in server_ports:
            return "frontend"
        if int(stream.sport) in server_ports:
            return "backend"
    except (TypeError, ValueError):
        pass
    data = bytes(stream.data or b"")
    if len(data) >= 8:
        code = int.from_bytes(data[4:8], "big")
        if code in (pg_util.PROTOCOL_V3, pg_util.SSL_REQUEST,
                    pg_util.CANCEL_REQUEST, pg_util.GSSENC_REQUEST):
            return "frontend"
    first = data[:1]
    if first in (b"Q", b"P", b"B", b"p"):
        return "frontend"
    if first in (b"R", b"T", b"D", b"Z", b"C", b"E", b"G", b"H", b"W"):
        return "backend"
    return ""


def _report_non_default(ctx: FeatureContext, streams) -> None:
    ports = set(protocol_detect.default_ports("postgres"))
    first_by_stream: dict[str, tuple[int, object]] = {}
    for stream in streams:
        sid = str(getattr(stream, "stream", ""))
        try:
            frame = int(str(stream.frame_at(0)).split(",", 1)[0])
        except (TypeError, ValueError):
            frame = 10 ** 12
        current = first_by_stream.get(sid)
        if current is None or frame < current[0]:
            first_by_stream[sid] = (frame, stream)
    for _frame, stream in first_by_stream.values():
        try:
            sport = int(getattr(stream, "sport", 0) or 0)
            dport = int(getattr(stream, "dport", 0) or 0)
        except (TypeError, ValueError):
            continue
        if sport in ports or dport in ports:
            continue
        port = dport or sport
        if not port:
            continue
        ctx.report(f"PostgreSQL: 在非默认端口 {port} 识别到协议"
                   f"（stream {stream.stream}，帧 {stream.frame_at(0)}）",
                   "good")


def _matched_streams(ctx: FeatureContext, protocol: str):
    """Reassemble TCP streams and keep both directions of protocol streams.

    ``protocol_streams`` filters each direction by payload on its own; server
    replies (Redis ``+OK``, PostgreSQL authentication/row messages, ...) do
    not always look like the client request.  Once one direction matches a
    default port or payload signature, include every direction of that TCP
    stream so the parser sees the full conversation.
    """
    streams = protocol_streams(ctx, "", matcher=lambda _data: True)
    default_ports = set(protocol_detect.default_ports(protocol))
    keep: set[str] = set()
    for stream in streams:
        sid = str(getattr(stream, "stream", ""))
        if sid in keep:
            continue
        try:
            sport = int(getattr(stream, "sport", 0) or 0)
            dport = int(getattr(stream, "dport", 0) or 0)
        except (TypeError, ValueError):
            sport = dport = 0
        if sport in default_ports or dport in default_ports:
            keep.add(sid)
            continue
        data = getattr(stream, "data", b"") or b""
        detected, score = protocol_detect.detect_protocol_scored(data)
        if detected == protocol and score >= protocol_detect.MIN_CONFIDENCE:
            keep.add(sid)
    return [stream for stream in streams
            if str(getattr(stream, "stream", "")) in keep]


def analyze(ctx: FeatureContext) -> None:
    streams = _matched_streams(ctx, "postgres")
    if not streams:
        ctx.report("没有发现 PostgreSQL 流量", "warn")
        return
    _report_non_default(ctx, streams)

    ports = set(protocol_detect.default_ports("postgres"))
    messages = []
    for stream in streams:
        ctx.check_cancel()
        if stream.gaps or stream.truncated:
            ctx.report(f"PostgreSQL 流 {stream.stream} 存在 {stream.gaps} 处"
                       "序列空洞，解析结果可能不完整", "warn")
        direction = _stream_direction(stream, ports)
        messages.extend(pg_util.parse_stream(
            stream.data, stream.frame_at, direction=direction))
    messages.sort(key=lambda message: _frame_number(message.frame))
    ctx.set_progress(10)

    query_lines: list[str] = []
    passwords: list[str] = []
    copy_files: list[str] = []
    users: dict[str, str] = {}
    databases: dict[str, str] = {}
    seen_flags: set[tuple[str, str]] = set()

    def scan_flags(text: str, frame: str, detail: str) -> None:
        for flag in codec.find_flags(text or ""):
            key = (str(frame), flag)
            if key in seen_flags:
                continue
            seen_flags.add(key)
            ctx.report(f"发现 flag: {flag}", "good")
            ctx.add_finding("flag", flag, frame=frame, detail=detail,
                            level="good")

    for info in pg_util.startup_info(messages):
        ctx.check_cancel()
        kind = info.get("kind") or "StartupMessage"
        frame = next((message.frame for message in messages
                      if message.type == "startup"
                      and message.fields is info), "")
        if kind in ("SSLRequest", "GSSENCRequest"):
            ctx.report(f"帧 {frame} PostgreSQL {kind} 请求", "info")
            ctx.add_finding("protocol", f"PostgreSQL {kind}", frame=frame,
                            detail="客户端请求加密/协商连接", level="info",
                            extra={"protocol": "postgres"})
        elif kind == "CancelRequest":
            ctx.report(f"帧 {frame} PostgreSQL {kind} 请求", "info")
            ctx.add_finding("protocol", "PostgreSQL CancelRequest",
                            frame=frame, detail=f"pid={info.get('pid')}",
                            level="warn", extra={"protocol": "postgres"})
        elif kind != "StartupMessage":
            ctx.report(f"帧 {frame} PostgreSQL {kind} 请求", "info")
        params = info.get("params") or {}
        user = str(params.get("user") or "")
        database = str(params.get("database") or "")
        if user or database:
            ctx.report(f"PostgreSQL 连接 用户={user or '-'} "
                       f"数据库={database or '-'}", "good")
            if user:
                users[user] = frame
                ctx.report(f"凭据: PostgreSQL 用户 {user}", "good")
            if database:
                databases[database] = frame
            ctx.add_finding(
                "credential", f"PostgreSQL 用户 {user or '-'}",
                frame=frame, level="good",
                detail=f"user={user} database={database}",
                extra={"protocol": "postgres", "account": user,
                       "database": database})
        if params.get("application_name"):
            ctx.report(f"客户端 application_name: "
                       f"{params['application_name']}", "info")

    for event in pg_util.auth_events(messages):
        ctx.check_cancel()
        frame = event.get("frame", "")
        if event.get("password"):
            password = str(event["password"])
            if password not in passwords:
                passwords.append(password)
            ctx.report(f"帧 {frame} PostgreSQL 明文口令: {password}",
                       "good")
            ctx.report(f"凭据: PostgreSQL 明文密码 {password}", "good")
            ctx.add_finding(
                "credential", f"PostgreSQL 明文密码 {password}",
                frame=frame, level="good",
                detail=f"password={password}",
                extra={"protocol": "postgres", "secret": password,
                       "password": password})
            continue
        request = event.get("request")
        if not request:
            continue
        ctx.report(f"帧 {frame} PostgreSQL 认证方式: {request}", "info")
        fields = event.get("fields") or {}
        if request == "md5":
            ctx.add_finding(
                "hash", "PostgreSQL MD5 认证挑战", frame=frame,
                detail=f"user={','.join(users) or '-'} "
                       f"salt={fields.get('salt', '')}",
                level="warn",
                extra={"protocol": "postgres",
                       "salt": fields.get("salt", "")})
        elif request in ("cleartext", "sasl", "sasl-continue",
                         "sasl-final"):
            detail = request
            if fields.get("mechanisms"):
                detail += " " + ",".join(fields["mechanisms"])
            if fields.get("data"):
                detail += " " + clean_cell(fields["data"], 200)
            ctx.report(f"帧 {frame} PostgreSQL 认证请求: {detail}", "info")
            ctx.add_finding("protocol", f"PostgreSQL 认证 {request}",
                            frame=frame, detail=detail, level="info",
                            extra={"protocol": "postgres"})

    sensitive_queries = 0
    for query in pg_util.queries(messages):
        ctx.check_cancel()
        frame = query.get("frame", "")
        text = query.get("query") or query.get("statement") or ""
        sql = clean_cell(text or "(扩展协议)", 400)
        params = query.get("params") or []
        rendered = " ".join(
            f"${item.get('index', 0) + 1}={item.get('value') or 'NULL'}"
            f"({item.get('type') or '?'},{item.get('format') or '?'})"
            for item in params)
        line = f"帧 {frame} PostgreSQL 查询: {sql}"
        if params:
            line += f" 参数: {rendered}"
        ctx.report(line, "info")
        query_lines.append(line)
        scan_flags(text, frame, "PostgreSQL 查询")
        for item in params:
            scan_flags(str(item.get("value") or ""), frame,
                       f"PostgreSQL 绑定参数 {item.get('index', 0) + 1}")
        for execute_frame in query.get("execute_frames") or []:
            if execute_frame and execute_frame != frame:
                ctx.report(f"帧 {execute_frame} Execute portal="
                           f"{query.get('portal') or '-'}", "debug")
        if re.search(r"(?i)(pass|pwd|token|secret|flag)", text or ""):
            sensitive_queries += 1
            ctx.add_finding("protocol", f"PostgreSQL 敏感查询 帧 {frame}",
                            frame=frame, detail=clean_cell(text, 800),
                            level="warn", extra={"protocol": "postgres"})

    # Result summaries: track columns from RowDescription, count rows.
    columns: list[str] = []
    rows: list[list[str]] = []
    total_rows = 0
    for message in messages:
        ctx.check_cancel()
        if message.direction != "backend":
            continue
        if message.type == "T":
            columns = [column.get("name", "")
                       for column in message.fields.get("columns", [])]
            rows = []
        elif message.type == "D":
            total_rows += 1
            if len(rows) < MAX_LISTED_ROWS:
                rows.append(message.fields.get("values", []))
        elif message.type == "C":
            tag = clean_cell(message.fields.get("tag", ""), 120)
            ctx.report(f"帧 {message.frame} PostgreSQL 完成: {tag} "
                       f"({total_rows} 行)", "info")
            if columns:
                ctx.report("  列: " + ", ".join(columns), "debug")
            for values in rows:
                ctx.report("  " + clean_cell(" | ".join(values), 200),
                           "info")
            total_rows = 0
        elif message.type == "E":
            severity = message.fields.get("S", "")
            text = message.fields.get("M", "")
            ctx.report(f"帧 {message.frame} PostgreSQL 错误 "
                       f"{severity}: {clean_cell(text, 200)}", "warn")

    for number, copy in enumerate(pg_util.copy_data(messages), start=1):
        ctx.check_cancel()
        data = copy.get("data") or b""
        if not data:
            continue
        direction = copy.get("direction") or ""
        label = "pg_copy_in" if direction == "in" else "pg_copy_out"
        path = ctx.write_output(f"{label}_{number}.bin", data)
        digest = hashlib.md5(data).hexdigest()
        ctx.report(f"PostgreSQL COPY 数据 {len(data)} 字节已还原 "
                   f"({direction}) MD5 {digest}", "good")
        ctx.add_finding("file", f"PostgreSQL COPY 数据 ({len(data)} 字节)",
                        frame=copy.get("frame"), level="info",
                        detail=f"direction={direction} size={len(data)} "
                               f"md5={digest}",
                        extra={"protocol": "postgres",
                               "path": path.name, "md5": digest})
        scan_flags(payload_text(data), copy.get("frame"),
                   "PostgreSQL COPY 数据")
        copy_files.append(f"{label}_{number}.bin\t{len(data)} 字节")

    if query_lines:
        ctx.write_output("pg_queries.txt", "\n".join(query_lines) + "\n")
        ctx.report(f"PostgreSQL 查询 {len(query_lines)} 条，已写入 "
                   "pg_queries.txt", "info")
    else:
        ctx.report("没有解析出 PostgreSQL 查询", "warn")
    if passwords:
        ctx.report(f"提取到 {len(passwords)} 个 PostgreSQL 明文口令", "good")
    if users:
        ctx.report("用户: " + ", ".join(sorted(users)), "good")
    if databases:
        ctx.report("数据库: " + ", ".join(sorted(databases)), "info")
    if messages:
        ctx.report(f"共解析 {len(messages)} 条 PostgreSQL 消息"
                   f"（{sensitive_queries} 条敏感查询）", "good")
    ctx.set_progress(100)
