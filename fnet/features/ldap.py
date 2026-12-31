"""LDAP protocol analysis: binds, searches, entries and StartTLS.

The handler reassembles every LDAP-looking TCP stream (default ports 389/636/
3268/3269 plus any stream whose payload looks like a BER ``LDAPMessage``) and
hands the bytes to :mod:`fnet.utils.ldap`:

* simple binds surface DN + cleartext password; SASL binds name the mechanism
  and surface printable credentials;
* search requests expose base/scope/filter/attributes;
* every ``SearchResultEntry`` is dumped with its attributes (AD accounts,
  LAPS passwords, service principals...), scanned for flags and sensitive
  attributes;
* ``StartTLS`` extended requests produce a warning that the following traffic
  is TLS encrypted.
"""
from __future__ import annotations

from fnet.features.common import clean_cell, protocol_streams
from fnet.features.registry import FeatureContext
from fnet.utils import codec
from fnet.utils import ldap as ldap_util
from fnet.utils import protocol_detect
from fnet.utils.pcap import payload_text, printable_ratio

MAX_LISTED_ENTRIES = 60


def _report_non_default(ctx: FeatureContext, streams) -> None:
    ports = set(protocol_detect.default_ports("ldap"))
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
        ctx.report(f"LDAP: 在非默认端口 {port} 识别到协议"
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
    streams = _matched_streams(ctx, "ldap")
    if not streams:
        ctx.report("没有发现 LDAP 流量", "warn")
        return
    _report_non_default(ctx, streams)

    queries: list[str] = []
    entries: list[str] = []
    binds = sasl = starttls = 0
    sensitive = 0
    listed = 0
    seen_flags: set[tuple[str, str]] = set()
    seen_creds: set[tuple[str, str]] = set()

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
            ctx.report(f"LDAP 流 {stream.stream} 存在 {stream.gaps} 处序列空洞，"
                       "解析结果可能不完整", "warn")
        if stream.truncated:
            ctx.report(f"LDAP 流 {stream.stream} 超出重组上限，已截断", "warn")
        for message in ldap_util.parse_messages(stream.data):
            ctx.check_cancel()
            frame = stream.frame_at(message.offset)
            direction = stream.direction
            if message.op == "BindRequest":
                if message.sasl_mechanism:
                    sasl += 1
                    ctx.report(f"帧 {frame} LDAP SASL 绑定 [{direction}] "
                               f"DN={message.bind_dn or '-'} "
                               f"机制={message.sasl_mechanism}", "info")
                    ctx.add_finding(
                        "protocol", f"LDAP SASL 绑定 {message.bind_dn or '-'}"
                        f" ({message.sasl_mechanism})", frame=frame,
                        extra={"protocol": "ldap",
                               "mechanism": message.sasl_mechanism})
                    if message.sasl_credentials and \
                            printable_ratio(message.sasl_credentials) > 0.7:
                        text = payload_text(message.sasl_credentials)
                        if text:
                            account = message.bind_dn or "-"
                            summary = f"LDAP SASL {account}:{text}"
                            ctx.report(f"凭据: {summary}", "good")
                            ctx.add_finding(
                                "credential", summary, frame=frame,
                                level="good",
                                detail=message.sasl_mechanism,
                                extra={"protocol": "ldap",
                                       "account": account, "secret": text,
                                       "password": text})
                elif message.bind_dn or message.password:
                    binds += 1
                    ctx.report(f"帧 {frame} LDAP 简单绑定 [{direction}] "
                               f"DN={message.bind_dn}", "good")
                    if message.password:
                        ctx.report(f"  绑定密码: {message.password}", "good")
                        ctx.report(f"凭据: LDAP {message.bind_dn}:"
                                   f"{message.password}", "good")
                    key = (message.bind_dn, message.password)
                    if key not in seen_creds:
                        seen_creds.add(key)
                        ctx.add_finding(
                            "credential",
                            f"LDAP 绑定 {message.bind_dn}:"
                            f"{message.password or '-'}",
                            frame=frame, level="good",
                            detail=f"DN={message.bind_dn} "
                                   f"password={message.password}",
                            extra={"protocol": "ldap",
                                   "account": message.bind_dn,
                                   "secret": message.password,
                                   "password": message.password})
                else:
                    ctx.report(f"帧 {frame} LDAP 匿名/空密码绑定 "
                               f"{message.bind_dn or '-'}", "info")
            elif message.op == "BindResponse":
                if message.result_code not in (0, -1):
                    ctx.report(f"帧 {frame} LDAP 绑定失败 "
                               f"{message.result_name} "
                               f"{clean_cell(message.diagnostic, 160)}",
                               "warn")
                    ctx.add_finding(
                        "protocol", f"LDAP 绑定失败 {message.result_name}",
                        frame=frame, level="warn",
                        detail=clean_cell(message.diagnostic, 300),
                        extra={"protocol": "ldap"})
                elif message.result_code == 0:
                    ctx.report(f"帧 {frame} LDAP 绑定结果: "
                               f"{message.result_name}", "good")
            elif message.op == "SearchRequest":
                line = (f"帧 {frame} LDAP 查询 [{direction}] "
                        f"base={message.base or '-'} scope={message.scope} "
                        f"filter={message.filter_text or '-'}")
                if message.attributes:
                    line += f" attrs={','.join(message.attributes[:20])}"
                ctx.report(line, "info")
                queries.append(line)
                scan_flags(message.filter_text, frame, "LDAP 查询过滤器")
            elif message.op == "SearchResultEntry":
                all_lines = ldap_util.entry_lines(message)
                values = ldap_util.entry_lines(message, limit=30)
                head = f"帧 {frame} LDAP 条目 [{direction}] " \
                       f"DN={message.object_name}"
                ctx.report(head, "info")
                ctx.report(f"[{frame}] LDAP 条目 {message.object_name}",
                           "good")
                for value in values[:8]:
                    ctx.report("  " + clean_cell(value, 200), "info")
                text = head + "\n" + "\n".join(values)
                entries.append(text)
                if listed < MAX_LISTED_ENTRIES:
                    listed += 1
                    ctx.add_finding(
                        "protocol",
                        f"LDAP 条目 {message.object_name} "
                        f"({len(values)} 个属性)",
                        frame=frame, detail=clean_cell(text, 2000),
                        extra={"protocol": "ldap",
                               "dn": message.object_name})
                for line in all_lines:
                    scan_flags(line, frame,
                               f"LDAP 条目 {message.object_name}")
                pairs = message.sensitive_values()
                if pairs:
                    sensitive += 1
                    detail = "; ".join(f"{name}={value}"
                                       for name, value in pairs[:10])
                    ctx.report(f"  敏感属性: {clean_cell(detail, 300)}",
                               "good")
                    ctx.add_finding(
                        "credential",
                        f"LDAP 敏感属性 {message.object_name}",
                        frame=frame, level="good", detail=detail,
                        extra={"protocol": "ldap",
                               "dn": message.object_name,
                               "account": message.object_name,
                               "secret": pairs[0][1]})
                    for name, value in pairs:
                        ctx.report(f"  敏感属性 {name}: "
                                   f"{clean_cell(value, 120)}", "warn")
                        ctx.add_finding(
                            "credential", f"LDAP {name} {value}",
                            frame=frame, level="good",
                            detail=f"DN {message.object_name}",
                            extra={"protocol": "ldap",
                                   "account": message.object_name,
                                   "secret": value, "password": value})
            elif message.op == "SearchResultDone":
                if message.result_code not in (0, -1):
                    ctx.report(f"帧 {frame} LDAP 搜索结束: "
                               f"{message.result_name}"
                               + (f" · {clean_cell(message.diagnostic, 160)}"
                                  if message.diagnostic else ""), "warn")
            elif message.op == "ExtendedRequest" and message.is_starttls:
                starttls += 1
                ctx.report(f"帧 {frame} 检测到 LDAP StartTLS 请求，"
                           "后续流量为 TLS 加密，明文解析到此为止", "warn")
                ctx.add_finding("protocol", "LDAP StartTLS 加密升级",
                                frame=frame, level="warn",
                                extra={"protocol": "ldap",
                                       "oid": ldap_util.STARTTLS_OID})
            elif message.op == "ExtendedResponse":
                if message.response_name:
                    ctx.report(f"帧 {frame} LDAP 扩展响应 "
                               f"{message.response_name}", "info")
                if message.result_code not in (0, -1):
                    ctx.report(f"帧 {frame} LDAP 扩展操作失败: "
                               f"{message.result_name}", "warn")
            elif message.op == "UnbindRequest":
                ctx.report(f"帧 {frame} LDAP Unbind [{direction}]", "debug")
            for referral in message.referral:
                ctx.report(f"帧 {frame} LDAP 引用: "
                           f"{clean_cell(referral, 240)}", "info")

    ctx.report(f"LDAP 消息统计: 绑定={binds} SASL={sasl} "
               f"查询={len(queries)} 条目={len(entries)} "
               f"StartTLS={starttls}", "info")
    if sensitive:
        ctx.report(f"发现 {sensitive} 个含敏感属性的条目（userPassword/LAPS 等）",
                   "good")
    if queries:
        ctx.write_output("ldap_searches.txt", "\n".join(queries) + "\n")
    if entries:
        ctx.write_output("ldap_entries.txt", "\n\n".join(entries) + "\n")
    if starttls:
        ctx.report("该抓包包含 StartTLS：如需解析 TLS 之后的 LDAP，"
                   "请配合 TLS 流量解密功能", "info")
    ctx.set_progress(100)
