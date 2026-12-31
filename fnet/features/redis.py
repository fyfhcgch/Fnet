"""Redis protocol analysis: commands, AUTH credentials and key/value views.

Wireshark has no Redis dissector and Redis often runs on non-standard ports,
so the handler relies on pure RESP reassembly: every TCP stream whose payload
looks like RESP (or touches ports 6379/6380) is handed to
:mod:`fnet.utils.redis`:

* every command with its arguments (limited listing) and command statistics;
* ``AUTH`` / ``HELLO AUTH`` / ``CONFIG SET requirepass`` credentials;
* ACL changes (including ``>password`` rules), cluster ``MOVED``/``ASK``
  redirects, Pub/Sub and ``EVAL``/``EVALSHA`` scripts;
* sensitive key reads (password/flag/token-like keys), written values and
  flag scanning across commands, replies and pushed messages.
"""
from __future__ import annotations

from fnet.features.common import clean_cell, protocol_streams
from fnet.features.registry import FeatureContext
from fnet.utils import codec
from fnet.utils import protocol_detect
from fnet.utils import redis as redis_util

MAX_LISTED_COMMANDS = 400


def _report_non_default(ctx: FeatureContext, streams) -> None:
    ports = set(protocol_detect.default_ports("redis"))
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
        ctx.report(f"Redis: 在非默认端口 {port} 识别到协议"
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
    streams = _matched_streams(ctx, "redis")
    if not streams:
        ctx.report("没有发现 Redis 流量", "warn")
        return
    _report_non_default(ctx, streams)

    command_lines: list[str] = []
    seen_flags: set[tuple[str, str]] = set()

    def scan_flags(text: str, frame: str, label: str) -> None:
        for flag in codec.find_flags(text or ""):
            key = (str(frame), flag)
            if key in seen_flags:
                continue
            seen_flags.add(key)
            ctx.report(f"发现 flag: {flag}", "good")
            ctx.add_finding("flag", flag, frame=frame, detail=label,
                            level="good")

    for index, stream in enumerate(streams):
        ctx.check_cancel()
        ctx.set_progress(int(index / len(streams) * 90))
        if stream.gaps or stream.truncated:
            ctx.report(f"Redis 流 {stream.stream} 存在 {stream.gaps} 处序列"
                       "空洞，解析结果可能不完整", "warn")
        messages = redis_util.parse_messages(stream.data, stream.frame_at)
        commands = redis_util.commands(messages)
        direction = stream.direction

        counts = redis_util.command_counts(messages)
        if counts:
            summary = ", ".join(
                f"{name}={count}" for name, count
                in sorted(counts.items(), key=lambda pair: -pair[1])[:15])
            ctx.report(f"Redis 流 {stream.stream} 命令统计: {summary}", "info")

        for item in commands[:MAX_LISTED_COMMANDS]:
            ctx.check_cancel()
            args = " ".join(item.args[:20])
            ctx.report(f"帧 {item.frame} Redis [{direction}] "
                       f"{clean_cell(args, 240)}", "info")
            command_lines.append(f"{item.frame}\t{args}")

        for message in messages:
            if message.kind == "command":
                scan_flags(" ".join(message.args), message.frame,
                           f"Redis {message.command}")
            else:
                text = (" ".join(message.args) if message.args
                        else str(message.value or ""))
                scan_flags(text, message.frame, "Redis 响应/推送")

        for event in redis_util.auth_events(messages):
            ctx.check_cancel()
            account = event.get("account") or "-"
            secret = event.get("secret") or ""
            ctx.report(f"帧 {event.get('frame')} Redis 认证 "
                       f"[{event.get('detail')}] 用户={account} "
                       f"密码={secret}", "good")
            if event.get("kind") == "requirepass":
                summary = f"Redis requirepass {secret}"
            elif event.get("account"):
                summary = f"Redis AUTH {event['account']}:{secret}"
            else:
                summary = f"Redis AUTH {secret}"
            ctx.report(f"凭据: {summary}", "good")
            extra = {"protocol": "redis", "secret": secret,
                     "password": secret}
            if event.get("account"):
                extra["account"] = event["account"]
            ctx.add_finding("credential", summary, frame=event.get("frame"),
                            level="good",
                            detail=f"凭据来源: {event.get('detail')}",
                            extra=extra)

        for change in redis_util.acl_changes(messages):
            ctx.check_cancel()
            rules = " ".join(change.get("rules") or [])
            ctx.report(f"帧 {change.get('frame')} Redis ACL {change['action']} "
                       f"{change.get('user') or '-'} {clean_cell(rules, 160)}",
                       "info")
            if change["action"] in ("SETUSER", "DELUSER"):
                ctx.add_finding("protocol",
                                f"Redis ACL {change['action']} "
                                f"{change.get('user') or '-'}",
                                frame=change.get("frame"),
                                detail=clean_cell(
                                    change.get("command", ""), 300),
                                level="warn", extra={"protocol": "redis"})
            if change["action"] == "SETUSER":
                for rule in change.get("rules") or []:
                    if not rule.startswith(">"):
                        continue
                    account = change.get("user") or "-"
                    secret = rule[1:]
                    summary = f"Redis ACL 密码 {account}:{secret}"
                    ctx.report(f"凭据: {summary}", "good")
                    ctx.add_finding(
                        "credential", summary, frame=change.get("frame"),
                        level="good", detail=change.get("command", ""),
                        extra={"protocol": "redis", "account": account,
                               "secret": secret, "password": secret})

        for redirect in redis_util.cluster_redirects(messages):
            target = redirect.get("target") or (
                f"{redirect.get('host', '')}:{redirect.get('port', '')}")
            ctx.report(f"帧 {redirect.get('frame')} Redis 集群重定向 "
                       f"{redirect.get('kind')} slot {redirect.get('slot')} "
                       f"-> {target}", "warn")
            ctx.add_finding("protocol",
                            f"Redis 集群重定向 {redirect.get('kind')} "
                            f"slot {redirect.get('slot')}",
                            frame=redirect.get("frame"), level="warn",
                            detail=f"目标节点 {target}",
                            extra={"protocol": "redis",
                                   "host": redirect.get("host", ""),
                                   "port": redirect.get("port", "")})

        for script in redis_util.eval_scripts(messages):
            ctx.check_cancel()
            ctx.report(f"帧 {script.get('frame')} Redis {script.get('command')} "
                       f"脚本 [{script.get('encoding') or '明文'}]: "
                       f"{clean_cell(script.get('script') or '', 300)}",
                       "info")
            ctx.report(f"帧 {script.get('frame')} Redis {script.get('command')} "
                       f"numkeys={script.get('numkeys')} "
                       f"keys={','.join(script.get('keys') or []) or '-'}",
                       "warn")
            ctx.add_finding("protocol",
                            f"Redis {script.get('command')} Lua 脚本",
                            frame=script.get("frame"),
                            detail=clean_cell(script.get("script") or "", 1000),
                            level="warn", extra={"protocol": "redis"})
            for value in [script.get("script") or "",
                          *(script.get("keys") or []),
                          *(script.get("args") or [])]:
                scan_flags(value, script.get("frame"),
                           f"Redis {script.get('command')}")

        for read in redis_util.sensitive_reads(messages):
            ctx.report(f"帧 {read.get('frame')} Redis 敏感键读取 "
                       f"{read['command']} {read['key']}", "warn")
            ctx.add_finding("protocol",
                            f"Redis 读取敏感键 {clean_cell(read['key'], 120)}",
                            frame=read.get("frame"), level="warn",
                            detail=f"命令: {read['command']} {read['key']}",
                            extra={"protocol": "redis", "key": read["key"]})

        for frame, text in redis_util.value_flags(messages):
            ctx.report(f"帧 {frame} Redis 写入值: {clean_cell(text, 240)}",
                       "good")
            ctx.add_finding("protocol", "Redis 写入值", frame=frame,
                            detail=clean_cell(text, 600),
                            extra={"protocol": "redis"})

        for event in redis_util.pubsub_events(messages):
            payload = event.get("payload") or event.get("message") or ""
            ctx.report(f"帧 {event.get('frame')} Redis Pub/Sub "
                       f"{event.get('kind')} {event.get('channel') or ''} "
                       f"{clean_cell(payload, 200)}", "info")
            if payload:
                scan_flags(payload, event.get("frame"), "Redis Pub/Sub")

    if command_lines:
        ctx.write_output("redis_session.txt", "\n".join(command_lines) + "\n")
        ctx.report(f"Redis 命令 {len(command_lines)} 条，已写入 "
                   "redis_session.txt", "info")
    else:
        ctx.report("没有解析出 Redis 命令", "warn")
    ctx.set_progress(100)
