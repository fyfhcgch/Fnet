"""MongoDB wire protocol analysis: commands, SCRAM auth and GridFS files.

The handler reassembles every MongoDB-looking TCP stream (default ports
27017-27019 plus payload detection for moved ports) and uses
:mod:`fnet.utils.mongodb` to decode the wire format and BSON:

* OP_MSG/OP_QUERY/OP_REPLY commands and the collection/namespace they target;
* SCRAM-SHA-1/256 ``saslStart``/``saslContinue`` exchanges with usernames,
  server challenges and client proofs;
* sensitive fields (user/password/token keys) inside BSON documents;
* GridFS ``fs.files``/``fs.chunks`` reassembly — files are written to the
  job output directory with their MD5 for verification and flag scanning.
"""
from __future__ import annotations

import re
from pathlib import Path

from fnet.features.common import clean_cell, protocol_streams
from fnet.features.registry import FeatureContext
from fnet.utils import codec
from fnet.utils import mongodb as mongo_util
from fnet.utils import protocol_detect
from fnet.utils.pcap import payload_text

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
MAX_LISTED_COMMANDS = 400


def _safe_name(value: str, fallback: str = "gridfs.bin") -> str:
    text = SAFE_NAME.sub("_", (value or "").replace("\\", "/").split("/")[-1])
    text = text.strip("._")
    return (text or fallback)[:80]


def _report_non_default(ctx: FeatureContext, streams) -> None:
    ports = set(protocol_detect.default_ports("mongodb"))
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
        ctx.report(f"MongoDB: 在非默认端口 {port} 识别到协议"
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
    streams = _matched_streams(ctx, "mongodb")
    if not streams:
        ctx.report("没有发现 MongoDB 流量", "warn")
        return
    _report_non_default(ctx, streams)

    command_lines: list[str] = []
    listed_users: list[str] = []
    exported: list[str] = []
    collections: dict[str, str] = {}
    seen_tokens: set[tuple[str, str]] = set()
    seen_flags: set[tuple[str, str]] = set()
    truncated = 0

    def scan_flags(text: str, frame: str, detail: str) -> None:
        for flag in codec.find_flags(text or ""):
            key = (str(frame), flag)
            if key in seen_flags:
                continue
            seen_flags.add(key)
            ctx.report(f"发现 flag: {flag}", "good")
            ctx.add_finding("flag", flag, frame=frame, detail=detail,
                            level="good")

    for index, stream in enumerate(streams):
        ctx.check_cancel()
        ctx.set_progress(int(index / len(streams) * 90))
        if stream.gaps:
            ctx.report(f"MongoDB 流 {stream.stream} 存在 {stream.gaps} 处"
                       "序列空洞，解析结果可能不完整", "warn")
        messages = mongo_util.parse_stream(stream.data, stream.frame_at)
        direction = stream.direction
        truncated = 0
        for message in messages:
            ctx.check_cancel()
            frame = message.frame
            if message.truncated:
                truncated += 1
                ctx.report(f"帧 {frame} MongoDB {message.name} 消息无法解码"
                           f"（{len(message.raw)} 字节）", "warn")
                continue
            command = mongo_util.command_of(message)
            namespace = mongo_util.namespace(message)
            collection = mongo_util.collection_name(message)
            if collection:
                collections[collection] = frame
            if command or namespace:
                line = (f"帧 {frame} MongoDB {message.name} "
                        f"{command or '-'} {namespace}".rstrip())
                ctx.report(line, "info")
                command_lines.append(line)
            documents = mongo_util.documents(message)
            for document in documents:
                for token in mongo_util.sensitive_tokens(document):
                    if (str(frame), token) in seen_tokens:
                        continue
                    seen_tokens.add((str(frame), token))
                    ctx.report(f"  帧敏感字段: {clean_cell(token, 200)}",
                               "good")
                    ctx.report(f"凭据: MongoDB {clean_cell(token, 200)}",
                               "good")
                    key, _, value = token.partition("=")
                    lowered = key.lower()
                    account = value if lowered.startswith(
                        ("user", "login", "account")) else ""
                    secret = value if lowered.startswith(
                        ("pass", "pwd", "token", "secret", "key")) else ""
                    extra = {"protocol": "mongodb"}
                    if account:
                        extra["account"] = account
                    if secret:
                        extra["secret"] = secret
                        extra["password"] = secret
                    ctx.add_finding(
                        "credential", f"MongoDB {clean_cell(token, 80)}",
                        frame=frame, level="good", detail=token,
                        extra=extra)
                label = namespace or collection or message.name
                for value in mongo_util.iter_strings(document):
                    scan_flags(value, frame, f"MongoDB {label}")
        for event in mongo_util.scram_exchanges(messages):
            ctx.check_cancel()
            kind = event.get("kind")
            user = event.get("user") or ""
            mechanism = event.get("mechanism") or ""
            frame = event.get("frame")
            if kind == "mechanisms":
                ctx.report(f"帧 {frame} MongoDB 支持的 SASL "
                           f"机制: {event.get('mechanism')}", "debug")
            elif kind == "scram" and user:
                if user not in listed_users:
                    listed_users.append(user)
                    ctx.report(f"帧 {frame} MongoDB SCRAM "
                               f"认证 [{direction}] 用户={user} "
                               f"机制={mechanism}", "good")
                    ctx.add_finding(
                        "credential", f"MongoDB SCRAM 用户 {user}",
                        frame=frame, level="good",
                        detail=f"user={user} mechanism={mechanism} "
                               f"nonce={event.get('client_nonce')}",
                        extra={"protocol": "mongodb", "account": user,
                               "mechanism": mechanism})
            elif kind == "scram-server":
                ctx.report(f"帧 {frame} MongoDB {mechanism} 挑战: "
                           f"iterations={event.get('iterations')} "
                           f"salt={event.get('salt')}", "info")
            elif kind == "scram-final":
                if event.get("proof"):
                    ctx.add_finding(
                        "hash", f"MongoDB {mechanism} 客户端 proof",
                        frame=frame, level="warn",
                        detail=f"proof={event['proof'][:200]} "
                               f"nonce={event.get('client_nonce', '')}",
                        extra={"protocol": "mongodb"})
            elif kind == "scram-error":
                ctx.report(f"帧 {frame} MongoDB SCRAM 失败: "
                           f"{event.get('error')}", "warn")
            elif kind == "scram-verified":
                ctx.report(f"帧 {frame} MongoDB SCRAM 认证成功",
                           "good")
        for grid in mongo_util.gridfs_files(messages):
            ctx.check_cancel()
            if not grid.get("data"):
                continue
            name = _safe_name(grid.get("filename"))
            path = ctx.write_output(f"gridfs_{name}", grid["data"])
            expected = grid.get("length") or grid.get("actual_length") or 0
            status = "完整" if grid.get("complete") else "不完整"
            md5_note = ""
            if grid.get("md5") and grid["md5"] != grid["actual_md5"]:
                md5_note = "（与 fs.files 中记录的 MD5 不一致！）"
            ctx.report(f"GridFS 文件 {grid.get('filename') or name} 已还原: "
                       f"{grid['actual_length']} 字节 ({status}, "
                       f"{grid.get('chunks')} 个分块{md5_note})", "good")
            ctx.add_finding(
                "file", f"GridFS 文件 {grid.get('filename') or name}",
                frame=grid.get("frame"), level="warn" if md5_note else "info",
                detail=f"size={grid['actual_length']} expected={expected} "
                       f"md5={grid['actual_md5']} chunks={grid.get('chunks')} "
                       f"complete={grid.get('complete')}",
                extra={"protocol": "mongodb", "path": Path(path).name,
                       "size": grid["actual_length"]})
            scan_flags(payload_text(grid["data"]),
                       grid.get("frame") or "", "GridFS 文件内容")
            exported.append(f"{grid.get('filename') or name}\t"
                            f"{grid['actual_length']} 字节\t"
                            f"md5={grid['actual_md5']}")
        if truncated:
            ctx.report(f"MongoDB 流 {stream.stream} 有 {truncated} 条消息"
                       "解析失败（截断或损坏）", "warn")

    if collections:
        ctx.report("集合: " + ", ".join(sorted(collections)[:80]), "info")
        for name in sorted(collections)[:30]:
            ctx.add_finding("protocol",
                            f"MongoDB 集合 {clean_cell(name, 120)}",
                            frame=collections[name],
                            detail="MongoDB collection", level="info",
                            extra={"protocol": "mongodb"})
    if command_lines:
        ctx.write_output("mongodb_commands.txt", "\n".join(command_lines) + "\n")
        ctx.report(f"MongoDB 命令 {len(command_lines)} 条，已写入 "
                   "mongodb_commands.txt", "info")
    else:
        ctx.report("没有解析出 MongoDB 命令", "warn")
    if exported:
        ctx.report(f"共还原 {len(exported)} 个 GridFS 文件", "good")
    ctx.set_progress(100)
