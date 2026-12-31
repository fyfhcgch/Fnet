"""Special protocol handlers: detection, WebSocket, HTTP/2 and aliases.

Redis, PostgreSQL, MongoDB, LDAP and SMB2 parsing lives in the standalone
feature modules (:mod:`fnet.features.redis`, ``postgres``, ``mongodb``,
``ldap`` and ``smb``).  The ``protocols.*`` handlers remain as thin wrappers
so the CLI/WebUI special actions and ``--features protocols.*`` keep working,
and :func:`credentials` runs the shared extractors for the combined "protocol
credentials" action.

WebSocket and HTTP/2 have no checkbox and are implemented here; protocol
detection (:func:`detect`) scans non-standard ports by payload signature and
writes ``protocol_detection.csv``.

Example::

    python3 -m fnet -C capture.pcapng --features protocols.credentials
    python3 -m fnet -C capture.pcapng --features protocols.smb2
    python3 -m fnet -C capture.pcapng --features protocols.redis,protocols.mongodb,protocols.postgres
"""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import re
import threading
from collections import Counter
from pathlib import Path

from fnet.features import ldap as ldap_feature
from fnet.features import mongodb as mongodb_feature
from fnet.features import postgres as postgres_feature
from fnet.features import redis as redis_feature
from fnet.features import smb as smb_feature
from fnet.features.common import clean_cell, table, tshark_rows
from fnet.features.registry import FeatureContext
from fnet.utils import codec, protocol_detect
from fnet.utils import http2 as http2_util
from fnet.utils import stream as stream_util
from fnet.utils.pcap import (file_magic_bytes, hex_to_bytes, payload_text,
                             printable_ratio)

MAX_LINES = 300
MAX_RAW = 200_000
MAX_DETECT_ROWS = 40_000


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------
def _rows(ctx: FeatureContext, fields: list[str], display_filter: str,
          limit: int = MAX_RAW, extra: list[str] | None = None) -> list[list[str]]:
    return tshark_rows(ctx, fields, display_filter, limit=limit, extra=extra)


# Detection scans every TCP stream once per capture; the result is cached so
# the combined "protocol credentials" action does not rescan the pcap for each
# extractor.  The key includes size + mtime so edits invalidate the cache.
_DETECT_CACHE: dict[tuple, list[dict]] = {}
_DETECT_LOCK = threading.Lock()


def clear_detection_cache() -> None:
    """Drop cached detection results (used by the tests)."""
    with _DETECT_LOCK:
        _DETECT_CACHE.clear()


def _cache_key(pcap: str, params: dict | None = None) -> tuple:
    """Cache key: 文件身份 + 影响检测结果的参数指纹。

    早期实现只用 ``(路径, mtime, size)``，于是同一次任务里先跑
    ``protocol_min_confidence=90`` 再跑默认值，第二次会命中第一次的结果
    （反之亦然），``protocol_ignore`` 同理。
    """
    try:
        stat = Path(pcap).stat()
        identity = (str(Path(pcap).resolve()), stat.st_mtime_ns, stat.st_size)
    except OSError:
        identity = (str(pcap), 0, 0)
    settings = params or {}
    min_confidence = _int_param(settings.get("protocol_min_confidence"), 60)
    ignore = tuple(_patterns(settings.get("protocol_ignore")))
    return identity + (min_confidence, ignore)


#: 上限：一次任务通常只有一两个抓包，``--batch`` 才会多。超出后按插入
#: 顺序淘汰最旧的项，避免 ``--all`` 批量分析时把整份检测结果堆在内存里。
_DETECT_CACHE_LIMIT = 4


def detect_streams(ctx: FeatureContext, use_cache: bool = True) -> list[dict]:
    """Identify Redis/MongoDB/PostgreSQL/LDAP/SMB2/HTTP2 streams by payload.

    Only the first payload of each TCP stream is inspected, which keeps the
    scan cheap even for large captures.  Default-port streams are reported by
    tshark's normal dissectors and are not repeated here.
    """
    if ctx.tshark is None:
        return []
    key = _cache_key(ctx.pcap, ctx.params)
    if use_cache:
        with _DETECT_LOCK:
            cached = _DETECT_CACHE.get(key)
        if cached is not None:
            # 拷贝一层 dict，调用方即使就地改字段也不会污染缓存条目。
            return [dict(item) for item in cached]
    rows = tshark_rows(
        ctx, ["frame.number", "tcp.stream", "tcp.srcport", "tcp.dstport",
              "tcp.payload"], "tcp.len > 0", limit=MAX_DETECT_ROWS)
    detections: list[dict] = []
    seen: set[str] = set()
    min_confidence = _int_param(ctx.params.get("protocol_min_confidence"), 60)
    ignore = _patterns(ctx.params.get("protocol_ignore"))
    for row in rows:
        row += [""] * (5 - len(row))
        frame, stream, srcport, dstport, raw = row[:5]
        if not stream or stream in seen:
            continue
        seen.add(stream)
        data = hex_to_bytes(raw)
        protocol, confidence = protocol_detect.detect_protocol_scored(data)
        if not protocol or confidence < min_confidence:
            continue
        try:
            sport = int(srcport)
        except (TypeError, ValueError):
            sport = 0
        try:
            dport = int(dstport)
        except (TypeError, ValueError):
            dport = 0
        ports = protocol_detect.default_ports(protocol)
        if dport in ports:
            port = dport
        elif sport in ports:
            port = sport
        else:
            port = dport or sport
        if _ignored_detection(ignore, protocol, port, stream):
            ctx.report(f"协议识别: 已按忽略规则跳过 {protocol} "
                       f"port {port} stream {stream}", "debug")
            continue
        detections.append({
            "frame": frame,
            "stream": stream,
            "protocol": protocol,
            "port": port,
            "srcport": sport,
            "dstport": dport,
            "confidence": confidence,
            "non_default": bool(port and port not in ports),
        })
        ctx.check_cancel()
    if use_cache:
        with _DETECT_LOCK:
            # 先删后插，让重复命中的键移到末尾（真 LRU）；存副本，
            # 调用方**当次**拿到的列表/字典被改动不能污染缓存。
            _DETECT_CACHE.pop(key, None)
            _DETECT_CACHE[key] = [dict(item) for item in detections]
            while len(_DETECT_CACHE) > _DETECT_CACHE_LIMIT:
                _DETECT_CACHE.pop(next(iter(_DETECT_CACHE)))
    return detections


def _patterns(value) -> list[str]:
    if isinstance(value, (list, tuple)):
        items = [str(item) for item in value]
    else:
        items = re.split(r"[;\n]+", str(value or ""))
    return [item.strip().lower() for item in items if item.strip()]


def _int_param(value, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _ignored_detection(patterns: list[str], protocol: str, port: int,
                       stream: str) -> bool:
    """True when ``protocol/[port]/stream`` matches an ignore pattern."""
    if not patterns:
        return False
    haystacks = [protocol.lower(), f"{protocol.lower()}@{port}",
                 f"stream:{stream}"]
    return any(fnmatch.fnmatchcase(item, pattern) or item == pattern
               for pattern in patterns for item in haystacks)


def detected(ctx: FeatureContext, protocol: str) -> list[dict]:
    return [item for item in detect_streams(ctx)
            if item["protocol"] == protocol]


def _stream_filter(detections: list[dict]) -> str:
    clauses = [f"tcp.stream == {item['stream']}" for item in detections]
    return " || ".join(clauses)


def _streams(ctx: FeatureContext, clauses: list[str],
             max_total: int = stream_util.MAX_TOTAL_BYTES):
    """Fetch and reassemble every direction matching ``clauses``."""
    if not clauses:
        return []
    return stream_util.reassemble_rows(
        tshark_rows(ctx, stream_util.STREAM_FIELDS, " || ".join(clauses),
                    limit=MAX_RAW),
        max_total_bytes=max_total)

def _safe_name(value: str, fallback: str = "file") -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "")).strip("._")
    return name[:80] or fallback

def _text(value: str) -> str:
    data = hex_to_bytes(value)
    if not data:
        return ""
    return payload_text(data)


def _flags(ctx: FeatureContext, text: str, frame: str, detail: str) -> int:
    found = 0
    for flag in codec.find_flags(text or ""):
        found += 1
        ctx.report(f"发现 flag: {flag}", "good")
        ctx.add_finding("flag", flag, frame=frame, detail=detail, level="good")
    return found


def _credential(ctx: FeatureContext, frame: str, summary: str,
                detail: str = "", *, protocol: str = "", account: str = "",
                secret: str = "") -> None:
    extra = {key: value for key, value in
             (("protocol", protocol), ("account", account),
              ("secret", secret)) if value}
    ctx.report(f"凭据: {summary}", "good")
    ctx.add_finding("credential", summary, frame=frame, detail=detail,
                    level="good", extra=extra or None)


def _decode_basic(value: str) -> str:
    """Decode ``Basic user:pass`` style header values."""
    raw = (value or "").strip()
    if not raw.lower().startswith("basic "):
        return ""
    try:
        return base64.b64decode(raw[6:].strip() + "===").decode(
            "utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""


# ---------------------------------------------------------------------------
# WebSocket
# ---------------------------------------------------------------------------
WS_OPCODES = {1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}


def _ws_stream_ids(ctx: FeatureContext) -> list[str]:
    rows = _rows(ctx, ["tcp.stream"], "websocket", limit=MAX_RAW)
    streams: list[str] = []
    for row in rows:
        value = row[0] if row else ""
        if value and value not in streams:
            streams.append(value)
    return streams


def _ws_raw_messages(ctx: FeatureContext, streams: list[str],
                     inflate: bool) -> list[tuple[str, str, object]]:
    """Parse raw TCP payloads into per-direction WebSocket messages."""
    from fnet.utils import websocket as ws

    if not streams:
        return []
    clauses = [f"tcp.stream == {stream}" for stream in streams]
    rows = tshark_rows(ctx, stream_util.STREAM_FIELDS,
                       " || ".join(clauses), limit=MAX_RAW)
    messages: list[tuple[str, str, object]] = []
    for item in stream_util.reassemble_rows(rows):
        ctx.check_cancel()
        if item.gaps or item.truncated:
            ctx.report(f"WebSocket stream {item.stream} 存在丢包/截断，"
                       f"部分消息可能不完整", "warn")
        parser = ws.FrameParser()
        stripped = item.data.lstrip()
        if (stripped and not stripped.startswith((b"GET ", b"POST ",
                                                  b"HTTP/"))
                and ws.looks_like_frame(stripped)):
            # Mid-capture stream: no HTTP Upgrade handshake to skip.
            parser.handshake_done = True
        frames = []
        for start, end, frame in item.spans():
            frames.extend(parser.feed(item.data[start:end], frame))
        # Incomplete trailing frames are intentionally kept out of the report.
        for message in ws.reassemble(frames, inflate=inflate):
            messages.append((item.stream, item.src, message))
    return messages


def websocket(ctx: FeatureContext) -> None:
    inflate = str(ctx.params.get("websocket_deflate", "1")).lower() not in (
        "0", "false", "no", "off")
    streams = _ws_stream_ids(ctx)
    raw_messages = _ws_raw_messages(ctx, streams, inflate)
    fields = ["frame.number", "tcp.stream", "websocket.opcode",
              "websocket.payload.text", "websocket.payload"]
    rows = _rows(ctx, fields, "websocket", limit=MAX_RAW)
    if not rows and not raw_messages:
        ctx.report("===== WebSocket =====", "good")
        ctx.report("没有发现 WebSocket 消息", "warn")
        return

    ctx.report("===== WebSocket 消息 =====", "good")
    summary: list[list[str]] = []
    count = 0
    if raw_messages:
        ctx.report(f"消息级还原：{len(raw_messages)} 条（含分片与控制帧）",
                   "good")
        for stream, src, message in raw_messages:
            frames = ",".join(message.frames[:8]) or "-"
            op_name = message.name
            data = message.payload
            text = payload_text(data) if data else ""
            printable = bool(data) and printable_ratio(data) >= 0.6
            if message.control:
                ctx.report(f"[{frames}] {op_name} stream {stream} "
                           f"{src or '-'} ({len(data)} 字节)", "debug")
                continue
            count += 1
            suffix = " [deflate]" if message.compressed else ""
            if text and printable:
                for line in text.splitlines()[:20]:
                    if line.strip():
                        ctx.report(f"[{frames}] {op_name}{suffix}: "
                                   f"{clean_cell(line, 260)}", "info")
            else:
                ctx.report(f"[{frames}] {op_name}{suffix} stream {stream} "
                           f"{src or '-'} ({len(data)} 字节二进制)", "info")
                first = message.frames[0] if message.frames else "0"
                ctx.write_output(f"ws_bin_{first}_{stream}.bin", data)
            summary.append([frames, stream, op_name + suffix,
                            clean_cell(text, 120) if printable else "<binary>"])
            _flags(ctx, text, frames, f"WebSocket {op_name}")
            if printable:
                for method, value in _decoded_candidates(text):
                    ctx.report(f"[{frames}] {method} 解码: "
                               f"{clean_cell(value, 200)}", "good")
                    _flags(ctx, value, frames, f"WebSocket {method} 解码")
            ctx.check_cancel()
    else:
        # tshark path (no raw stream available, e.g. capture lacks TCP data).
        for row in rows:
            row += [""] * (len(fields) - len(row))
            frame, stream, opcode, text_value, raw = row
            data = hex_to_bytes(raw)
            text = text_value or payload_text(data)
            op_name = WS_OPCODES.get(
                int(opcode) if str(opcode).isdigit() else 0, opcode or "-")
            if not text:
                summary.append([frame, stream, str(op_name), ""])
                continue
            count += 1
            for line in text.splitlines()[:20]:
                if line.strip():
                    ctx.report(f"[{frame}] {op_name}: {clean_cell(line, 260)}",
                               "info")
            summary.append([frame, stream, str(op_name), clean_cell(text, 120)])
            _flags(ctx, text, frame, f"WebSocket {op_name}")
            for method, value in _decoded_candidates(text):
                ctx.report(f"[{frame}] {method} 解码: {clean_cell(value, 200)}",
                           "good")
                _flags(ctx, value, frame, f"WebSocket {method} 解码")
            ctx.check_cancel()
    table(ctx, "WebSocket 摘要", ["帧", "流", "类型", "内容"], summary,
          limit=MAX_LINES)
    if count:
        ctx.report(f"共解析 {count} 条可读 WebSocket 消息", "good")


def _decoded_candidates(text: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    seen: set[str] = set()
    stripped = (text or "").strip()
    if len(stripped) >= 8:
        if re.fullmatch(r"[A-Za-z0-9+/=\s]+", stripped):
            decoded = codec.b64decode_text(re.sub(r"\s+", "", stripped))
            if decoded and decoded not in seen and _looks_readable(decoded):
                seen.add(decoded)
                results.append(("base64", decoded))
        if re.fullmatch(r"[0-9a-fA-F\s]+", stripped) and len(stripped) >= 16:
            decoded = codec.hexdecode_text(re.sub(r"\s+", "", stripped))
            if decoded and decoded not in seen and _looks_readable(decoded):
                seen.add(decoded)
                results.append(("hex", decoded))
    return results


def _looks_readable(value: str) -> bool:
    if len(value) < 4:
        return False
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in value)
    return good / len(value) >= 0.85


# ---------------------------------------------------------------------------
# HTTP/2
# ---------------------------------------------------------------------------
def _h2_side_kind(side) -> str:
    """Classify one direction of an HTTP/2 connection by its headers."""
    methods = sum(1 for item in side.streams.values()
                  if item.header(":method") or item.header(":path"))
    statuses = sum(1 for item in side.streams.values() if item.header(":status"))
    if methods and not statuses:
        return "request"
    if statuses and not methods:
        return "response"
    if methods and statuses:
        return "mixed"
    return "unknown"


def _h2_pick_sides(first, second, first_item, second_item, server_ports: set):
    """Return ``(request_side, response_side)`` with their StreamData objects."""
    kind_first = _h2_side_kind(first)
    kind_second = _h2_side_kind(second)
    if kind_first == "request" and kind_second != "request":
        return first, second, first_item, second_item
    if kind_second == "request" and kind_first != "request":
        return second, first, second_item, first_item
    # Fall back to the well-known server port direction.
    def is_client_to_server(item) -> bool:
        try:
            return int(item.dport) in server_ports
        except (TypeError, ValueError):
            return False

    if is_client_to_server(first_item) and not is_client_to_server(second_item):
        return first, second, first_item, second_item
    return second, first, second_item, first_item


def _h2_header_text(headers: list[tuple[str, str]]) -> list[str]:
    """Keep the interesting headers, redacting nothing (CTF analysis)."""
    interesting = ("authorization", "proxy-authorization", "cookie", "set-cookie",
                   "content-type", "user-agent", "x-api-key", "x-auth-token",
                   "grpc-status", "grpc-message", "te", "referer", "origin")
    lines: list[str] = []
    for name, value in headers:
        lowered = name.lower()
        if lowered.startswith(":") or lowered in interesting:
            lines.append(f"{name}: {clean_cell(value, 400)}")
    return lines


def _h2_body_summary(body: bytes, headers: list[tuple[str, str]]) -> list[str]:
    """Human readable view of a request/response body, including gRPC."""
    if not body:
        return []
    lines: list[str] = []
    if http2_util.is_grpc(headers):
        messages = http2_util.grpc_messages(body)
        lines.append(f"gRPC 消息 {len(messages)} 条")
        for index, (compressed, payload) in enumerate(messages[:10]):
            suffix = " (压缩)" if compressed else ""
            lines.append(f"  #{index + 1}{suffix} {len(payload)} 字节")
            for field in http2_util.protobuf_fields(payload)[:20]:
                lines.append("    " + field)
        return lines
    if printable_ratio(body) >= 0.7:
        text = payload_text(body)
        for line in text.splitlines()[:30]:
            if line.strip():
                lines.append(clean_cell(line, 300))
    else:
        lines.append(f"二进制正文 {len(body)} 字节，已导出")
    return lines


def _http2_raw(ctx: FeatureContext, detections: list[dict]) -> int:
    """Parse HTTP/2 from reassembled TCP payloads; returns request count."""
    clauses = ["http2"]
    if detections:
        clauses.append(_stream_filter(detections))
    streams = _streams(ctx, clauses)
    if not streams:
        return 0
    groups: dict[str, list] = {}
    for item in streams:
        groups.setdefault(item.stream, []).append(item)
    server_ports = set(protocol_detect.default_ports("http2"))
    server_ports.update(item["port"] for item in detections)

    requests = 0
    responses = 0
    summary: list[list[str]] = []
    exported = 0
    for stream_id, items in groups.items():
        ctx.check_cancel()
        if len(items) < 2:
            # One direction only: still parse frames for statistics.
            side = http2_util.parse_direction(items[0].data, items[0].frame_at)
            if side.goaway:
                ctx.report(f"HTTP/2 stream {stream_id} GOAWAY "
                           f"{side.goaway['name']} last={side.goaway['last_stream']}",
                           "warn")
            continue
        first, second = items[0], items[1]
        side_a = http2_util.parse_direction(first.data, first.frame_at)
        side_b = http2_util.parse_direction(second.data, second.frame_at)
        req_side, resp_side, req_item, resp_item = _h2_pick_sides(
            side_a, side_b, first, second, server_ports)
        if side_a.decode_errors or side_b.decode_errors:
            ctx.report(f"HTTP/2 stream {stream_id}: HPACK 解码错误 "
                       f"{side_a.decode_errors + side_b.decode_errors} 帧", "warn")
        if side_a.truncated or side_b.truncated:
            ctx.report(f"HTTP/2 stream {stream_id}: 存在截断帧或正文，"
                       f"部分内容可能不完整", "warn")
        if side_a.goaway or side_b.goaway:
            goaway = side_a.goaway or side_b.goaway
            ctx.report(f"HTTP/2 GOAWAY {goaway['name']} "
                       f"last_stream={goaway['last_stream']}"
                       + (f" debug={clean_cell(goaway['debug'], 120)}"
                          if goaway.get("debug") else ""), "warn")
        if side_a.resets or side_b.resets:
            for number, code in {**side_a.resets, **side_b.resets}.items():
                ctx.report(f"HTTP/2 RST_STREAM {number}: "
                           f"{http2_util.ERROR_CODES.get(code, code)}", "warn")
        if side_a.pushes or side_b.pushes:
            ctx.report("HTTP/2 PUSH_PROMISE streams: "
                       + ", ".join(str(value) for value in
                                   side_a.pushes + side_b.pushes), "info")
        if side_a.settings or side_b.settings:
            for settings in (side_a.settings + side_b.settings)[:4]:
                if settings["entries"]:
                    ctx.report("HTTP/2 SETTINGS: " + ", ".join(
                        f"{entry['name']}={entry['value']}"
                        for entry in settings["entries"]), "debug")
        if side_a.priorities or side_b.priorities:
            for number, priority in list(
                    {**side_a.priorities, **side_b.priorities}.items())[:10]:
                ctx.report(f"HTTP/2 优先级 stream {number}: 依赖 "
                           f"{priority['dependency']} 权重 {priority['weight']}"
                           + (" 独占" if priority["exclusive"] else ""), "debug")

        numbers = set(req_side.streams) | set(resp_side.streams)
        for number in sorted(numbers):
            request = req_side.streams.get(number)
            response = resp_side.streams.get(number)
            if not request or not (request.headers or request.body):
                continue
            exchange_headers = request.headers + (response.headers if response else [])
            method = request.header(":method") or request.header(":path")
            if not method and not request.headers:
                continue
            requests += 1
            if response is not None:
                responses += 1
            authority = request.header(":authority") or request.header("host")
            scheme = request.header(":scheme") or "https"
            path = request.header(":path") or "/"
            url = f"{scheme}://{authority or '-'}{path}"
            status = response.header(":status") if response else ""
            grpc = http2_util.is_grpc(exchange_headers)
            request.frames.extend(response.frames if response else [])
            frames = ",".join(dict.fromkeys(request.frames)) or "-"
            tag = " [gRPC]" if grpc else ""
            ctx.report(f"[{frames}] HTTP/2 {method or '-'} {clean_cell(url, 240)}"
                       f" -> {status or '-'}{tag}", "good")
            for line in _h2_header_text(request.headers):
                ctx.report("  " + line, "info")
            if response:
                for line in _h2_header_text(response.headers + response.trailers):
                    ctx.report("  " + line, "info")
            for line in _h2_body_summary(request.body_bytes, request.headers):
                ctx.report("  请求: " + line, "info")
            for line in _h2_body_summary(response.body_bytes if response else b"",
                                         response.headers if response else []):
                ctx.report("  响应: " + line, "info")
            summary.append([frames, str(stream_id), clean_cell(method or "-", 16),
                            clean_cell(url, 220), status or "-",
                            str(len(request.body)), str(len(response.body)
                                                        if response else 0)])
            ctx.add_finding("http", f"HTTP/2 {method or '-'} {url}",
                            frame=frames, level="info",
                            detail=f"stream {stream_id} · status {status or '-'}"
                                   + (" · gRPC" if grpc else ""))
            auth = request.header("authorization")
            if auth:
                basic = _decode_basic(auth)
                if basic:
                    account, _, secret = basic.partition(":")
                    _credential(ctx, frames, f"HTTP/2 Basic {basic}",
                                detail=clean_cell(url, 300), protocol="http",
                                account=account, secret=secret)
                else:
                    _credential(ctx, frames,
                                f"HTTP/2 Authorization {clean_cell(auth, 180)}",
                                detail=clean_cell(url, 300), protocol="http")
            for label, value in (("Cookie", request.header("cookie")),
                                 ("Set-Cookie", response.header("set-cookie")
                                  if response else "")):
                if value:
                    ctx.report(f"  {label}: {clean_cell(value, 240)}", "info")
                    if re.search(r"(?i)(session|token|auth|jwt|remember)", value):
                        ctx.add_finding("protocol", f"HTTP/2 {label}",
                                        frame=frames,
                                        detail=clean_cell(value, 500),
                                        level="info")
            for label, body, side_item in (
                    ("请求", request.body_bytes, req_item),
                    ("响应", response.body_bytes if response else b"", resp_item)):
                if not body:
                    continue
                text = payload_text(body) if printable_ratio(body) >= 0.6 else ""
                _flags(ctx, text, frames, f"HTTP/2 {label}正文 stream {number}")
                suffix = "req" if label == "请求" else "resp"
                filename = (f"http2_body_{_safe_name(stream_id)}_{number}_"
                            f"{suffix}.bin")
                ctx.write_output(filename, body)
                exported += 1
                digest = hashlib.md5(body).hexdigest()
                kind = file_magic_bytes(body)
                ctype = (request.header("content-type") if label == "请求"
                         else (response.header("content-type") if response else ""))
                ctx.report(f"  导出 {filename}: {len(body)} 字节 · "
                           f"{kind} · md5={digest}"
                           + (f" · {ctype}" if ctype else ""), "info")
                ctx.add_finding(
                    "file", f"HTTP/2 {label}正文 stream {number}",
                    frame=frames, level="info",
                    detail=f"{len(body)} 字节 · {kind} · md5={digest}"
                           + (f" · {ctype}" if ctype else ""),
                    extra={"protocol": "http2"})
            ctx.check_cancel()
    table(ctx, "HTTP/2 摘要", ["帧", "流", "方法", "URL", "状态",
                               "请求字节", "响应字节"], summary, limit=MAX_LINES)
    if summary:
        ctx.write_output("http2_streams.txt", "\n".join(
            "\t".join(row) for row in summary) + "\n")
    if exported:
        ctx.report(f"已导出 {exported} 个 HTTP/2 正文", "good")
    return requests


def _http2_tshark(ctx: FeatureContext) -> int:
    fields = ["frame.number", "tcp.stream", "http2.headers.method",
              "http2.headers.path", "http2.headers.authority",
              "http2.headers.scheme", "http2.headers.authorization",
              "http2.headers.cookie", "http2.headers.set_cookie",
              "http2.headers.content_type", "http2.data.data"]
    rows = _rows(ctx, fields, "http2", limit=MAX_RAW)
    if not rows:
        return 0
    summary: list[list[str]] = []
    requests = 0
    for row in rows:
        row += [""] * (len(fields) - len(row))
        (frame, stream, method, path, authority, scheme, authorization,
         cookie, set_cookie, content_type, raw_body) = row
        url = ""
        if method or path or authority:
            requests += 1
            url = f"{scheme or 'https'}://{authority or '-'}{path or '/'}"
            summary.append([frame, stream, clean_cell(method or "", 16),
                            clean_cell(url, 240)])
            if requests <= MAX_LINES:
                ctx.report(f"[{frame}] {method or '-'} {url}", "good")
            ctx.add_finding("http", f"HTTP/2 {method or '-'} {url}",
                            frame=frame, detail=f"stream {stream}",
                            level="info")
        if authorization:
            basic = _decode_basic(authorization)
            if basic:
                account, _, secret = basic.partition(":")
                _credential(ctx, frame, f"HTTP/2 Basic {basic}",
                            detail=clean_cell(url, 300), protocol="http",
                            account=account, secret=secret)
            else:
                _credential(ctx, frame,
                            f"HTTP/2 Authorization {clean_cell(authorization, 180)}",
                            detail=clean_cell(url, 300), protocol="http")
        for value, label in ((cookie, "Cookie"), (set_cookie, "Set-Cookie")):
            if value:
                ctx.report(f"[{frame}] {label}: {clean_cell(value, 240)}",
                           "info")
                if re.search(r"(?i)(session|token|auth|jwt|remember)", value):
                    ctx.add_finding("protocol", f"HTTP/2 {label}",
                                    frame=frame,
                                    detail=clean_cell(value, 500),
                                    level="info")
        body = _text(raw_body)
        if body:
            for line in body.splitlines()[:20]:
                if line.strip():
                    ctx.report(f"[{frame}] 数据: {clean_cell(line, 240)}",
                               "info")
            _flags(ctx, body, frame, "HTTP/2 数据帧")
        ctx.check_cancel()
    table(ctx, "HTTP/2 摘要", ["帧", "流", "方法", "URL"], summary,
          limit=MAX_LINES)
    return requests


def http2(ctx: FeatureContext) -> None:
    detections = [item for item in detected(ctx, "http2")
                  if item["non_default"]]
    ctx.report("===== HTTP/2 =====", "good")
    requests = 0
    try:
        requests = _http2_raw(ctx, detections)
    except (ValueError, IndexError) as exc:
        ctx.report(f"HTTP/2 原始解析失败，回退 tshark: {exc}", "warn")
    if not requests:
        requests = _http2_tshark(ctx)
    if not requests:
        ctx.report("没有发现可解析的 HTTP/2 请求", "warn")


# ---------------------------------------------------------------------------
# Port-independent protocol detection
# ---------------------------------------------------------------------------
def detect(ctx: FeatureContext) -> None:
    """Report protocols found on non-standard ports without a Decode As rule."""
    detections = detect_streams(ctx)
    ctx.report("===== 端口/协议自动识别 =====", "good")
    if not detections:
        ctx.report("没有识别到扩展协议流量", "warn")
        return
    rows = [[item["frame"], item["stream"], item["protocol"],
             str(item["port"]), f"{item['srcport']}->{item['dstport']}",
             "默认端口" if not item["non_default"] else "非默认端口"]
            for item in detections]
    table(ctx, "协议识别结果", ["帧", "流", "协议", "端口", "方向", "说明"],
          rows, limit=200)
    non_default = [item for item in detections if item["non_default"]]
    for item in non_default:
        ctx.report(f"非默认端口: {item['protocol']} 端口 {item['port']}"
                   f"（stream {item['stream']}，帧 {item['frame']}）", "good")
        ctx.add_finding(
            "protocol", f"{item['protocol']} 非默认端口 {item['port']}",
            frame=item["frame"], level="good",
            detail=f"stream {item['stream']} · "
                   f"{item['srcport']} -> {item['dstport']}")
    counts = Counter(item["protocol"] for item in detections)
    ctx.report("识别统计: " + ", ".join(
        f"{name}×{count}" for name, count in counts.most_common()), "info")
    if not non_default:
        ctx.report("所有识别结果都在默认端口，无需额外 Decode As", "info")
    lines = ["帧,流,协议,端口,说明"]
    for item in detections:
        lines.append(",".join([
            item["frame"], item["stream"], item["protocol"], str(item["port"]),
            "默认端口" if not item["non_default"] else "非默认端口",
        ]))
    ctx.write_output("protocol_detection.csv", "\n".join(lines) + "\n")
    ctx.set_progress(100)


# ---------------------------------------------------------------------------
# Legacy protocol aliases
# ---------------------------------------------------------------------------
def redis(ctx: FeatureContext) -> None:
    """Delegate to the standalone Redis handler."""
    redis_feature.analyze(ctx)


def postgres(ctx: FeatureContext) -> None:
    """Delegate to the standalone PostgreSQL handler."""
    postgres_feature.analyze(ctx)


def mongodb(ctx: FeatureContext) -> None:
    """Delegate to the standalone MongoDB handler."""
    mongodb_feature.analyze(ctx)


def ldap(ctx: FeatureContext) -> None:
    """Delegate to the standalone LDAP handler."""
    ldap_feature.analyze(ctx)


def smb2(ctx: FeatureContext) -> None:
    """Delegate to the standalone SMB2/SMB3 handler."""
    smb_feature.analyze(ctx)


# ---------------------------------------------------------------------------
# Combined special action
# ---------------------------------------------------------------------------
def credentials(ctx: FeatureContext) -> None:
    """Run the request/credential extractors for the extra protocols."""
    detect(ctx)
    handlers = [
        ("Redis", redis_feature.analyze),
        ("MongoDB", mongodb_feature.analyze),
        ("PostgreSQL", postgres_feature.analyze),
        ("LDAP", ldap_feature.analyze),
        ("WebSocket", websocket),
        ("HTTP/2", http2),
    ]
    for index, (name, handler) in enumerate(handlers):
        ctx.check_cancel()
        ctx.set_progress(int(index / len(handlers) * 100))
        ctx.report(f"----- {name} -----", "debug")
        handler(ctx)
    ctx.report("多协议凭据/请求提取完成", "good")
    ctx.set_progress(100)
