"""SNMP traffic analysis: versions, communities, USM users, OIDs and traps.

``tshark`` already dissects SNMP v1/v2c/v3, so the handler asks it for the
stable metadata fields (version, community, PDU type, v3 USM user/flags,
trap fields and request/response pairing) and uses the raw UDP payload for
exact per-varbind OID/value pairing.  ``tshark -T fields`` flattens repeated
occurrences per field, which loses the OID ↔ value alignment as soon as a
response mixes value types; the small BER decoder below restores it.

Missing fields are tolerated: :meth:`TShark.fields` drops names an older
tshark does not know and pads empty columns, and the BER decoder fills in
version/community/PDU/USM/varbind data from ``udp.payload`` whenever tshark
fields are empty.  SNMPv3 PDU encryption is reported from the USM flags; the
encrypted payload itself cannot be decrypted without user keys.
"""
from __future__ import annotations

import csv
import io
from collections import Counter

from fnet.features.common import clean_cell, table, tshark_rows
from fnet.features.registry import FeatureContext
from fnet.utils import codec

PUBLIC_COMMUNITIES = frozenset({"public", "private"})
MAX_ROWS = 50_000
MAX_TABLE_ROWS = 300
MAX_LOGGED_VARBINDS = 300
MAX_LOGGED_PAIRS = 100
MAX_SET_FINDINGS = 100
MAX_ERROR_FINDINGS = 50

PDU_FIELDS = (
    ("get-request", "snmp.get_request_element"),
    ("get-next-request", "snmp.get_next_request_element"),
    ("get-response", "snmp.get_response_element"),
    ("set-request", "snmp.set_request_element"),
    ("trap", "snmp.trap_element"),
    ("getBulkRequest", "snmp.getBulkRequest_element"),
    ("informRequest", "snmp.informRequest_element"),
    ("snmpV2-trap", "snmp.snmpV2_trap_element"),
    ("report", "snmp.report_element"),
)

PDU_NAMES = {
    0xA0: "get-request",
    0xA1: "get-next-request",
    0xA2: "get-response",
    0xA3: "set-request",
    0xA4: "trap",
    0xA5: "getBulkRequest",
    0xA6: "informRequest",
    0xA7: "snmpV2-trap",
    0xA8: "report",
}
REQUEST_PDUS = frozenset({
    "get-request", "get-next-request", "getBulkRequest", "set-request",
    "informRequest",
})
TRAP_PDUS = frozenset({"trap", "snmpV2-trap"})

#: Requested from tshark in one pass; unknown names are dropped and padded by
#: ``TShark.fields`` so every row keeps this positional layout.
SNMP_FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "ip.src",
    "ip.dst",
    "udp.srcport",
    "udp.dstport",
    "snmp.version",
    "snmp.community",
    "snmp.msgVersion",
    "snmp.msgUserName",
    "snmp.v3.flags.auth",
    "snmp.v3.flags.crypt",
    "snmp.v3.flags.report",
    "snmp.v3.auth",
    "snmp.get_request_element",
    "snmp.get_next_request_element",
    "snmp.get_response_element",
    "snmp.set_request_element",
    "snmp.trap_element",
    "snmp.getBulkRequest_element",
    "snmp.informRequest_element",
    "snmp.snmpV2_trap_element",
    "snmp.report_element",
    "snmp.request_id",
    "snmp.error_status",
    "snmp.enterprise",
    "snmp.agent_addr",
    "snmp.generic_trap",
    "snmp.specific_trap",
    "snmp.time_stamp",
    "snmp.non_repeaters",
    "snmp.max_repetitions",
    "snmp.name",
    "snmp.value.octets",
    "snmp.value.int",
    "snmp.value.oid",
    "snmp.value.timeticks",
    "snmp.value.ipv4",
    "snmp.value.u32",
    "snmp.value.g32",
    "snmp.value.counter",
    "snmp.value.opaque",
    "snmp.value.unk",
    "snmp.noSuchObject",
    "snmp.noSuchInstance",
    "snmp.endOfMibView",
    "snmp.response_in",
    "snmp.response_to",
    "snmp.time",
    "snmp.contextName",
    "snmp.msgAuthoritativeEngineID",
    "snmp.msgID",
    "snmp.msgFlags",
    "snmp.msgAuthenticationParameters",
    "snmp.msgPrivacyParameters",
    "snmp.authentication_ok",
    "snmp.authentication_error",
    "snmp.encryptedPDU",
    "udp.payload",
]

TSHARK_VALUE_FIELDS = (
    ("snmp.value.octets", "OCTET STRING"),
    ("snmp.value.int", "INTEGER"),
    ("snmp.value.oid", "OID"),
    ("snmp.value.timeticks", "TimeTicks"),
    ("snmp.value.ipv4", "IpAddress"),
    ("snmp.value.u32", "Unsigned32"),
    ("snmp.value.g32", "Gauge32"),
    ("snmp.value.counter", "Counter"),
    ("snmp.value.opaque", "Opaque"),
    ("snmp.value.unk", "Unknown"),
)
TSHARK_EMPTY_VALUE_FIELDS = (
    ("snmp.value.null", "NULL"),
    ("snmp.noSuchObject", "noSuchObject"),
    ("snmp.noSuchInstance", "noSuchInstance"),
    ("snmp.endOfMibView", "endOfMibView"),
)

SUMMARY_COLUMNS = ["帧", "时间", "版本", "PDU", "源IP", "源端口", "目的IP",
                   "目的端口", "Community", "用户", "安全级别", "请求ID",
                   "错误状态", "响应于帧", "耗时(秒)", "Trap目标", "OID数量",
                   "OID列表"]


# ---------------------------------------------------------------------------
# Minimal BER decoder (pure stdlib; used for exact varbind pairing)
# ---------------------------------------------------------------------------
class BerError(ValueError):
    """Raised when an SNMP BER payload is malformed or truncated."""


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset < 0 or offset >= len(data):
        raise BerError("TLV 截断")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise BerError("缺少长度字节")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise BerError("长度字段非法")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise BerError("内容截断")
    return tag, data[offset:end], end


def _ber_int(content: bytes, signed: bool = True) -> int:
    return int.from_bytes(content or b"\x00", "big", signed=signed)


def decode_oid(content: bytes) -> str:
    if not content:
        raise BerError("OID 为空")
    subids: list[int] = []
    value = 0
    pending = False
    for byte in content:
        value = (value << 7) | (byte & 0x7F)
        pending = bool(byte & 0x80)
        if not pending:
            subids.append(value)
            value = 0
    if pending:
        raise BerError("OID 截断")
    first = subids[0]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    arcs.extend(subids[1:])
    return ".".join(str(arc) for arc in arcs)


def _octets_text(data: bytes) -> str:
    if not data:
        return ""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return data.hex()
    if all(ch.isprintable() or ch in "\t\r\n" for ch in text):
        return text
    return data.hex()


def _ipv4_text(content: bytes) -> str:
    if len(content) == 4:
        return ".".join(str(byte) for byte in content)
    return content.hex()


def _decode_value(tag: int, content: bytes) -> tuple[str, str, str]:
    """Return ``(type name, display value, raw hex for byte values)``."""
    if tag == 0x02:
        return "INTEGER", str(_ber_int(content)), ""
    if tag == 0x04:
        return "OCTET STRING", _octets_text(content), content.hex()
    if tag == 0x05:
        return "NULL", "", ""
    if tag == 0x06:
        return "OID", decode_oid(content), ""
    if tag == 0x40:
        return "IpAddress", _ipv4_text(content), content.hex()
    if tag == 0x41:
        return "Counter32", str(_ber_int(content, signed=False)), ""
    if tag == 0x42:
        return "Gauge32", str(_ber_int(content, signed=False)), ""
    if tag == 0x43:
        return "TimeTicks", str(_ber_int(content, signed=False)), ""
    if tag == 0x44:
        return "Opaque", content.hex(), content.hex()
    if tag == 0x46:
        return "Counter64", str(_ber_int(content, signed=False)), ""
    if tag == 0x80:
        return "noSuchObject", "", ""
    if tag == 0x81:
        return "noSuchInstance", "", ""
    if tag == 0x82:
        return "endOfMibView", "", ""
    return f"0x{tag:02x}", content.hex(), content.hex()


def _parse_varbinds(content: bytes) -> list[dict]:
    varbinds: list[dict] = []
    offset = 0
    while offset < len(content):
        tag, item, offset = _read_tlv(content, offset)
        if tag != 0x30:
            raise BerError("VarBind 不是 SEQUENCE")
        name_tag, name_bytes, pos = _read_tlv(item, 0)
        if name_tag != 0x06:
            raise BerError("VarBind 缺少 OID")
        oid = decode_oid(name_bytes)
        value_tag, value_bytes, _ = _read_tlv(item, pos)
        type_name, value, raw = _decode_value(value_tag, value_bytes)
        varbinds.append({"oid": oid, "type": type_name,
                         "value": value, "raw": raw})
    return varbinds


def _parse_pdu(tag: int, content: bytes) -> dict:
    pdu = {
        "pdu": PDU_NAMES.get(tag, f"0x{tag:02x}"),
        "request_id": "", "error_status": "", "error_index": "",
        "varbinds": [], "enterprise": "", "agent_addr": "",
        "generic_trap": "", "specific_trap": "", "time_stamp": "",
        "non_repeaters": "", "max_repetitions": "",
    }
    offset = 0
    if tag == 0xA4:
        etag, ebytes, offset = _read_tlv(content, offset)
        if etag == 0x06:
            pdu["enterprise"] = decode_oid(ebytes)
        atag, abytes, offset = _read_tlv(content, offset)
        if atag == 0x40:
            pdu["agent_addr"] = _ipv4_text(abytes)
        gtag, gbytes, offset = _read_tlv(content, offset)
        if gtag == 0x02:
            pdu["generic_trap"] = str(_ber_int(gbytes))
        stag, sbytes, offset = _read_tlv(content, offset)
        if stag == 0x02:
            pdu["specific_trap"] = str(_ber_int(sbytes))
        ttag, tbytes, offset = _read_tlv(content, offset)
        if ttag == 0x43:
            pdu["time_stamp"] = str(_ber_int(tbytes, signed=False))
    else:
        rtag, rbytes, offset = _read_tlv(content, offset)
        if rtag == 0x02:
            pdu["request_id"] = str(_ber_int(rbytes))
        etag, ebytes, offset = _read_tlv(content, offset)
        if etag == 0x02:
            pdu["error_status"] = str(_ber_int(ebytes))
        itag, ibytes, offset = _read_tlv(content, offset)
        if itag == 0x02:
            pdu["error_index"] = str(_ber_int(ibytes))
        if tag == 0xA5:
            ntag, nbytes, offset = _read_tlv(content, offset)
            if ntag == 0x02:
                pdu["non_repeaters"] = str(_ber_int(nbytes))
            mtag, mbytes, offset = _read_tlv(content, offset)
            if mtag == 0x02:
                pdu["max_repetitions"] = str(_ber_int(mbytes))
    if offset < len(content):
        vtag, vbytes, _ = _read_tlv(content, offset)
        if vtag == 0x30:
            pdu["varbinds"] = _parse_varbinds(vbytes)
    return pdu


def _merge_pdu(result: dict, pdu: dict) -> None:
    for key in ("pdu", "request_id", "error_status", "error_index",
                "varbinds", "enterprise", "agent_addr", "generic_trap",
                "specific_trap", "time_stamp", "non_repeaters",
                "max_repetitions"):
        result[key] = pdu.get(key, result.get(key, ""))


def _parse_usm(result: dict, content: bytes) -> None:
    """Decode USM security parameters into ``result`` (best effort)."""
    try:
        tag, body, _ = _read_tlv(content, 0)
        if tag != 0x30:
            return
        pos = 0
        tag, data, pos = _read_tlv(body, pos)
        if tag == 0x04:
            result["engine_id"] = data.hex()
        _, _, pos = _read_tlv(body, pos)  # engine boots
        _, _, pos = _read_tlv(body, pos)  # engine time
        tag, data, pos = _read_tlv(body, pos)
        if tag == 0x04:
            result["user"] = _octets_text(data)
        tag, data, pos = _read_tlv(body, pos)
        if tag == 0x04:
            result["auth_params"] = data.hex()
        tag, data, pos = _read_tlv(body, pos)
        if tag == 0x04:
            result["priv_params"] = data.hex()
    except (BerError, ValueError, IndexError):
        return


def _parse_scoped_pdu(result: dict, content: bytes) -> None:
    """Decode a v3 ScopedPDU (contextEngineID, contextName, data)."""
    try:
        pos = 0
        tag, _, pos = _read_tlv(content, pos)  # contextEngineID
        tag, data, pos = _read_tlv(content, pos)
        if tag == 0x04:
            result["context_name"] = _octets_text(data)
        ptag, pbytes, pos = _read_tlv(content, pos)
        _merge_pdu(result, _parse_pdu(ptag, pbytes))
    except (BerError, ValueError, IndexError):
        return


def decode_snmp_message(data: bytes) -> dict | None:
    """Best-effort BER decode of one SNMP v1/v2c/v3 datagram.

    Returns ``None`` when ``data`` is not an SNMP message.  A v3 encrypted
    message still returns the header/USM metadata with ``encrypted=True``
    and an empty PDU/varbind list.
    """
    if not data:
        return None
    try:
        tag, body, _ = _read_tlv(data, 0)
        if tag != 0x30:
            return None
        vtag, vbytes, offset = _read_tlv(body, 0)
        if vtag != 0x02:
            return None
        version_num = _ber_int(vbytes)
    except (BerError, ValueError, IndexError):
        return None
    result = {
        "version_num": version_num, "version": "", "community": "",
        "v3": False, "user": "", "engine_id": "", "context_name": "",
        "flags": 0, "auth": False, "priv": False, "auth_params": "",
        "priv_params": "", "encrypted": False, "pdu": "",
        "request_id": "", "error_status": "", "error_index": "",
        "varbinds": [], "enterprise": "", "agent_addr": "",
        "generic_trap": "", "specific_trap": "", "time_stamp": "",
        "non_repeaters": "", "max_repetitions": "", "msg_id": "",
    }
    if version_num in (0, 1):
        result["version"] = "v1" if version_num == 0 else "v2c"
        try:
            ctag, cbytes, offset = _read_tlv(body, offset)
            if ctag != 0x04:
                return result
            result["community"] = _octets_text(cbytes)
            ptag, pbytes, _ = _read_tlv(body, offset)
            _merge_pdu(result, _parse_pdu(ptag, pbytes))
        except (BerError, ValueError, IndexError):
            pass
        return result
    if version_num == 3:
        result["version"] = "v3"
        result["v3"] = True
        try:
            gtag, gbytes, offset = _read_tlv(body, offset)
            if gtag == 0x30:
                gpos = 0
                tag, data, gpos = _read_tlv(gbytes, gpos)
                if tag == 0x02:
                    result["msg_id"] = str(_ber_int(data))
                _read_tlv(gbytes, gpos)  # msgMaxSize
                _, _, gpos = _read_tlv(gbytes, gpos)
                tag, data, gpos = _read_tlv(gbytes, gpos)
                if tag == 0x04 and data:
                    flags = data[0]
                    result["flags"] = flags
                    result["auth"] = bool(flags & 0x01)
                    result["priv"] = bool(flags & 0x02)
            stag, sbytes, offset = _read_tlv(body, offset)
            if stag == 0x04:
                _parse_usm(result, sbytes)
            if offset < len(body):
                dtag, dbytes, _ = _read_tlv(body, offset)
                if dtag == 0x04:
                    result["encrypted"] = True
                elif dtag == 0x30:
                    _parse_scoped_pdu(result, dbytes)
        except (BerError, ValueError, IndexError):
            pass
        return result
    result["version"] = f"v{version_num}"
    return result


# ---------------------------------------------------------------------------
# Row normalization helpers
# ---------------------------------------------------------------------------
def _truthy(value) -> bool:
    return str(value or "").strip().lower() not in ("", "0", "false", "no",
                                                     "none")


def _row_dict(row: list[str]) -> dict[str, str]:
    values = list(row) + [""] * (len(SNMP_FIELDS) - len(row))
    return {name: str(values[index]) for index, name in enumerate(SNMP_FIELDS)}


def _payload_bytes(row: dict) -> bytes:
    raw = str(row.get("udp.payload") or "").strip().replace(":", "")
    if not raw or len(raw) % 2:
        return b""
    try:
        return bytes.fromhex(raw)
    except ValueError:
        return b""


def _split_joined(value) -> list[str]:
    text = str(value or "").strip()
    if not text:
        return []
    return [part.strip() for part in text.split(",") if part.strip()]


def _varbinds_from_fields(row: dict) -> list[dict]:
    """Fallback when the raw payload is unavailable: use tshark value fields."""
    names = _split_joined(row.get("snmp.name"))
    if not names:
        return []
    tokens: list[dict] = []
    for field, type_name in TSHARK_VALUE_FIELDS:
        for token in _split_joined(row.get(field)):
            value = token
            if field == "snmp.value.octets":
                try:
                    value = _octets_text(bytes.fromhex(token))
                except ValueError:
                    value = token
            tokens.append({"type": type_name, "value": value})
    for field, type_name in TSHARK_EMPTY_VALUE_FIELDS:
        for _ in _split_joined(row.get(field)):
            tokens.append({"type": type_name, "value": ""})
    varbinds: list[dict] = []
    if len(tokens) == len(names):
        for name, token in zip(names, tokens):
            varbinds.append({"oid": name, "type": token["type"],
                             "value": token["value"], "raw": ""})
    else:
        for name in names:
            varbinds.append({"oid": name, "type": "", "value": "", "raw": ""})
    return varbinds


def _version_of(row: dict, parsed: dict | None) -> str:
    raw = str(row.get("snmp.version") or "").strip()
    msg_version = str(row.get("snmp.msgVersion") or "").strip()
    mapping = {"0": "v1", "1": "v2c", "3": "v3",
               "v1": "v1", "v2c": "v2c", "v3": "v3"}
    if raw in mapping:
        return mapping[raw]
    if msg_version in mapping:
        return mapping[msg_version]
    if raw:
        return raw
    if parsed and parsed.get("version"):
        return parsed["version"]
    return "未知"


def _pdu_of(row: dict, parsed: dict | None) -> str:
    for name, field in PDU_FIELDS:
        if _truthy(row.get(field)):
            return name
    if parsed:
        if parsed.get("pdu"):
            return parsed["pdu"]
        if parsed.get("encrypted"):
            return "encryptedPDU"
    return "未知"


def _v3_info(row: dict, parsed: dict | None) -> dict:
    user = str(row.get("snmp.msgUserName") or "").strip()
    if not user and parsed:
        user = parsed.get("user") or ""
    auth: bool | None = None
    priv: bool | None = None
    auth_raw = str(row.get("snmp.v3.flags.auth") or "").strip()
    priv_raw = str(row.get("snmp.v3.flags.crypt") or "").strip()
    if auth_raw != "":
        auth = _truthy(auth_raw)
    if priv_raw != "":
        priv = _truthy(priv_raw)
    if auth is None or priv is None:
        flags_hex = str(row.get("snmp.msgFlags") or "").strip()
        if flags_hex:
            try:
                flags = int(flags_hex, 16)
            except ValueError:
                flags = 0
            if auth is None:
                auth = bool(flags & 0x01)
            if priv is None:
                priv = bool(flags & 0x02)
    if (auth is None or priv is None) and parsed and parsed.get("v3"):
        if auth is None:
            auth = bool(parsed.get("auth"))
        if priv is None:
            priv = bool(parsed.get("priv"))
    auth = bool(auth)
    priv = bool(priv)
    if auth and priv:
        level = "authPriv"
    elif auth:
        level = "authNoPriv"
    else:
        level = "noAuthNoPriv"
    engine_id = str(row.get("snmp.msgAuthoritativeEngineID") or "").strip()
    if not engine_id and parsed:
        engine_id = parsed.get("engine_id") or ""
    context = str(row.get("snmp.contextName") or "").strip()
    if not context and parsed:
        context = parsed.get("context_name") or ""
    encrypted = bool(parsed and parsed.get("encrypted")) or _truthy(
        row.get("snmp.encryptedPDU"))
    return {
        "user": user, "auth": auth, "priv": priv, "level": level,
        "engine_id": engine_id, "context": context,
        "auth_protocol": str(row.get("snmp.v3.auth") or "").strip(),
        "encrypted": encrypted,
    }


def _first_nonempty(*values) -> str:
    for value in values:
        text = str(value or "").strip()
        if text:
            return text
    return ""


def _build_record(row: dict) -> dict:
    parsed = decode_snmp_message(_payload_bytes(row))
    version = _version_of(row, parsed)
    community = str(row.get("snmp.community") or "").strip()
    if not community and parsed and parsed.get("version") in ("v1", "v2c"):
        community = parsed.get("community") or ""
    pdu = _pdu_of(row, parsed)
    varbinds: list[dict] = []
    if parsed and parsed.get("varbinds"):
        varbinds = parsed["varbinds"]
    elif not (parsed and parsed.get("encrypted")):
        varbinds = _varbinds_from_fields(row)
    v3 = _v3_info(row, parsed)
    is_v3 = version == "v3" or bool(v3["user"]) or bool(v3["auth"]) \
        or bool(v3["priv"])
    if not is_v3:
        v3["level"] = ""
    return {
        "frame": str(row.get("frame.number") or "").strip(),
        "time": str(row.get("frame.time_epoch") or "").strip(),
        "version": version,
        "pdu": pdu,
        "src": str(row.get("ip.src") or "").strip(),
        "dst": str(row.get("ip.dst") or "").strip(),
        "sport": str(row.get("udp.srcport") or "").strip(),
        "dport": str(row.get("udp.dstport") or "").strip(),
        "community": community,
        "v3": v3,
        "user": v3["user"] if is_v3 else "",
        "security": v3["level"] if is_v3 else "",
        "request_id": _first_nonempty(row.get("snmp.request_id"),
                                      parsed.get("request_id") if parsed else ""),
        "error_status": _first_nonempty(row.get("snmp.error_status"),
                                        parsed.get("error_status") if parsed else ""),
        "enterprise": _first_nonempty(row.get("snmp.enterprise"),
                                      parsed.get("enterprise") if parsed else ""),
        "agent_addr": _first_nonempty(row.get("snmp.agent_addr"),
                                      parsed.get("agent_addr") if parsed else ""),
        "generic_trap": _first_nonempty(row.get("snmp.generic_trap"),
                                        parsed.get("generic_trap") if parsed else ""),
        "specific_trap": _first_nonempty(row.get("snmp.specific_trap"),
                                         parsed.get("specific_trap") if parsed else ""),
        "time_stamp": _first_nonempty(row.get("snmp.time_stamp"),
                                      parsed.get("time_stamp") if parsed else ""),
        "response_to": str(row.get("snmp.response_to") or "").strip(),
        "response_in": str(row.get("snmp.response_in") or "").strip(),
        "tshark_delta": str(row.get("snmp.time") or "").strip(),
        "varbinds": varbinds,
    }


def _endpoint(rec: dict) -> str:
    return f"{rec['src']}:{rec['sport']} -> {rec['dst']}:{rec['dport']}"


def _varbind_text(rec: dict, limit: int = 300) -> str:
    parts = []
    for item in rec["varbinds"]:
        value = item.get("value") or ""
        parts.append(f"{item['oid']}={value}" if value != ""
                     else f"{item['oid']}={item.get('type') or '-'}")
    return clean_cell("; ".join(parts), limit)


def _parse_frame(frame: str) -> int | None:
    text = str(frame or "").strip()
    return int(text) if text.isdigit() else None


def _pair_requests(records: list[dict]) -> list[dict]:
    """Match get-response frames to their requests by ``response_to``/id."""
    by_frame = {rec["frame"]: rec for rec in records}
    pairs: list[dict] = []
    paired_frames: set[str] = set()
    requests_by_id: dict[str, list[dict]] = {}
    for rec in records:
        if rec["pdu"] in REQUEST_PDUS:
            if rec.get("request_id"):
                requests_by_id.setdefault(rec["request_id"], []).append(rec)
            continue
        if rec["pdu"] != "get-response":
            continue
        request = None
        response_to = rec.get("response_to") or ""
        if response_to and response_to in by_frame:
            candidate = by_frame[response_to]
            if candidate["frame"] != rec["frame"]:
                request = candidate
        if request is None and rec.get("request_id"):
            candidates = requests_by_id.get(rec["request_id"]) or []
            for candidate in candidates:
                if (candidate["src"] == rec["dst"]
                        and candidate["dst"] == rec["src"]):
                    request = candidate
                    break
            if request is None and candidates:
                request = candidates[-1]
        if request is None:
            continue
        pair = _pair_entry(request, rec)
        pairs.append(pair)
        paired_frames.add(request["frame"])
        paired_frames.add(rec["frame"])
    # Fall back to ``response_in`` when ``response_to`` was unavailable.
    for rec in records:
        if rec["frame"] in paired_frames or rec["pdu"] not in REQUEST_PDUS:
            continue
        response_in = rec.get("response_in") or ""
        if not response_in or response_in not in by_frame:
            continue
        response = by_frame[response_in]
        if response["frame"] in paired_frames:
            continue
        pair = _pair_entry(rec, response)
        pairs.append(pair)
        paired_frames.add(rec["frame"])
        paired_frames.add(response["frame"])
    pairs.sort(key=lambda item: (_parse_frame(item["request"]["frame"]) or 0,
                                 _parse_frame(item["response"]["frame"]) or 0))
    return pairs


def _pair_entry(request: dict, response: dict) -> dict:
    delta = ""
    try:
        if request["time"] and response["time"]:
            delta = f"{float(response['time']) - float(request['time']):.6f}"
    except (TypeError, ValueError):
        delta = ""
    if not delta:
        delta = response.get("tshark_delta") or ""
    return {"request": request, "response": response, "delta": delta}


def _delta_display(delta: str) -> str:
    try:
        return f"{float(delta):.3f}s"
    except (TypeError, ValueError):
        return delta or "-"


def _write_csv(columns: list[str], rows: list[list]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(columns)
    for row in rows:
        writer.writerow([clean_cell(str(cell), 500) for cell in row])
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Handler
# ---------------------------------------------------------------------------
def analyze(ctx: FeatureContext) -> None:
    rows = tshark_rows(ctx, SNMP_FIELDS, "snmp", limit=MAX_ROWS)
    if not rows:
        ctx.report("没有发现 SNMP 流量", "warn")
        ctx.set_progress(100)
        return

    records: list[dict] = []
    for index, row in enumerate(rows):
        ctx.check_cancel()
        if index and index % 200 == 0:
            ctx.set_progress(int(index / len(rows) * 40))
        records.append(_build_record(_row_dict(row)))
    ctx.set_progress(45)

    version_counts = Counter(rec["version"] for rec in records)
    pdu_counts = Counter(rec["pdu"] for rec in records)
    oid_counts: Counter = Counter()
    for rec in records:
        for item in rec["varbinds"]:
            oid_counts[item["oid"]] += 1

    pairs = _pair_requests(records)
    pair_by_response = {pair["response"]["frame"]: pair for pair in pairs}

    table_rows = []
    for rec in records:
        who = rec["community"] or (f"用户={rec['user']}" if rec["user"]
                                   else "-")
        table_rows.append([
            rec["frame"], rec["version"], rec["pdu"],
            f"{rec['src']}:{rec['sport']}",
            f"{rec['dst']}:{rec['dport']}",
            who, str(len(rec["varbinds"])),
        ])
    table(ctx, "SNMP 报文",
          ["帧", "版本", "PDU", "源", "目的", "Community/用户", "OID 数量"],
          table_rows, limit=MAX_TABLE_ROWS)

    version_text = "、".join(f"{name}={count}"
                             for name, count in sorted(version_counts.items()))
    pdu_text = "、".join(f"{name}={count}"
                         for name, count in pdu_counts.most_common())
    overview_lines = [
        f"帧数: {len(records)}",
        f"版本分布: {version_text or '无'}",
        f"PDU 分布: {pdu_text or '无'}",
        f"请求-响应配对: {len(pairs)} 组",
        "OID 去重数: " + str(len(oid_counts)),
    ]
    if oid_counts:
        top = "、".join(f"{oid}×{count}"
                        for oid, count in oid_counts.most_common(8))
        overview_lines.append("高频 OID: " + top)
    ctx.report(f"SNMP 流量概览: {len(records)} 帧 ({version_text or '未知版本'})",
               "good")
    for line in overview_lines[1:]:
        ctx.report("  " + line, "info")
    ctx.add_finding("protocol", f"SNMP 流量概览: {len(records)} 帧",
                    detail="\n".join(overview_lines), level="info",
                    extra={"protocol": "snmp", "frames": len(records),
                           "versions": dict(version_counts),
                           "pdus": dict(pdu_counts),
                           "pairs": len(pairs), "oids": len(oid_counts)})

    communities: dict[str, dict] = {}
    users: dict[str, dict] = {}
    traps: dict[tuple[str, str, str], dict] = {}
    seen_flags: set[str] = set()
    oid_lines: list[str] = []
    logged_varbinds = 0
    set_findings = 0
    error_findings = 0

    for index, rec in enumerate(records):
        ctx.check_cancel()
        if index and index % 200 == 0:
            ctx.set_progress(45 + int(index / len(records) * 45))
        frame = rec["frame"]
        pdu = rec["pdu"]

        if rec["community"]:
            stat = communities.setdefault(rec["community"], {
                "frame": frame, "count": 0, "versions": set(),
                "endpoints": set(), "public": False,
            })
            stat["count"] += 1
            stat["versions"].add(rec["version"])
            stat["endpoints"].add(_endpoint(rec))
            stat["public"] = rec["community"].lower() in PUBLIC_COMMUNITIES

        if rec["version"] == "v3" or rec["user"]:
            ctx.report(
                f"帧 {frame} SNMPv3 [{pdu}] 用户={rec['user'] or '-'} "
                f"安全级别={rec['security'] or '-'} {_endpoint(rec)}", "info")
            if rec["user"]:
                stat = users.setdefault(rec["user"], {
                    "frame": frame, "count": 0, "levels": set(),
                    "auth": False, "priv": False, "auth_protocols": set(),
                    "engine_ids": set(), "endpoints": set(),
                })
                stat["count"] += 1
                stat["levels"].add(rec["security"])
                stat["auth"] = stat["auth"] or rec["v3"]["auth"]
                stat["priv"] = stat["priv"] or rec["v3"]["priv"]
                if rec["v3"]["auth_protocol"]:
                    stat["auth_protocols"].add(rec["v3"]["auth_protocol"])
                if rec["v3"]["engine_id"]:
                    stat["engine_ids"].add(rec["v3"]["engine_id"])
                stat["endpoints"].add(_endpoint(rec))
            if rec["v3"]["encrypted"]:
                ctx.report(
                    f"帧 {frame} SNMPv3 PDU 已加密（用户={rec['user'] or '-'}），"
                    "无法解析明文 OID", "info")

        if pdu == "set-request":
            oids = [item["oid"] for item in rec["varbinds"]]
            summary = (f"SNMP SET 操作 {rec['varbinds'][0]['oid']}="
                       f"{rec['varbinds'][0].get('value') or '-'}"
                       if rec["varbinds"] else "SNMP SET 操作")
            if len(rec["varbinds"]) > 1:
                summary += f" 等 {len(rec['varbinds'])} 个变量"
            detail = (f"帧 {frame} {_endpoint(rec)} version={rec['version']} "
                      f"community={rec['community'] or '-'} "
                      f"用户={rec['user'] or '-'}\n变量: "
                      f"{_varbind_text(rec, 2000)}")
            ctx.report(f"帧 {frame} SNMP SET 操作 [{rec['version']}] "
                       f"{_endpoint(rec)} "
                       f"community={rec['community'] or '-'} "
                       f"{_varbind_text(rec, 240)}", "warn")
            if set_findings < MAX_SET_FINDINGS:
                set_findings += 1
                ctx.add_finding(
                    "protocol", summary, frame=frame, detail=detail,
                    level="warn",
                    extra={"protocol": "snmp", "pdu": pdu,
                           "community": rec["community"],
                           "user": rec["user"], "oids": ",".join(oids)})
            elif set_findings == MAX_SET_FINDINGS:
                set_findings += 1
                ctx.report(f"SNMP SET 操作超过 {MAX_SET_FINDINGS} 条，"
                           "后续仅记录日志", "warn")

        if pdu in TRAP_PDUS:
            target = f"{rec['dst']}:{rec['dport']}"
            ctx.report(
                f"帧 {frame} SNMP {pdu} {_endpoint(rec)} "
                f"community={rec['community'] or '-'} 目标={target} "
                f"enterprise={rec['enterprise'] or '-'} "
                f"generic-trap={rec['generic_trap'] or '-'} "
                f"specific-trap={rec['specific_trap'] or '-'}", "info")
            key = (rec["dst"], rec["dport"], pdu)
            stat = traps.setdefault(key, {
                "frame": frame, "count": 0, "sources": set(),
                "communities": set(), "enterprises": set(),
                "generic": set(), "specific": set(),
            })
            stat["count"] += 1
            if rec["src"]:
                stat["sources"].add(f"{rec['src']}:{rec['sport']}")
            if rec["community"]:
                stat["communities"].add(rec["community"])
            if rec["enterprise"]:
                stat["enterprises"].add(rec["enterprise"])
            if rec["generic_trap"]:
                stat["generic"].add(rec["generic_trap"])
            if rec["specific_trap"]:
                stat["specific"].add(rec["specific_trap"])

        if rec["error_status"] and rec["error_status"] not in ("0", "noError"):
            ctx.report(f"帧 {frame} SNMP 错误响应 error-status="
                       f"{rec['error_status']} {_endpoint(rec)}", "warn")
            if error_findings < MAX_ERROR_FINDINGS:
                error_findings += 1
                ctx.add_finding(
                    "protocol",
                    f"SNMP 错误响应 error-status={rec['error_status']}",
                    frame=frame,
                    detail=f"帧 {frame} {_endpoint(rec)} "
                           f"PDU={pdu} 请求ID={rec['request_id'] or '-'}",
                    level="warn",
                    extra={"protocol": "snmp", "error_status":
                           rec["error_status"]})

        candidates: list[tuple[str, str, str]] = []
        if rec["community"]:
            candidates.append((rec["community"], "community", ""))
        if rec["user"]:
            candidates.append((rec["user"], "SNMPv3 用户", ""))
        for item in rec["varbinds"]:
            texts = [item.get("value") or ""]
            if item.get("type") == "OCTET STRING" and item.get("raw"):
                try:
                    raw = bytes.fromhex(item["raw"])
                    texts.append(raw.decode("utf-8", "ignore"))
                    texts.append(raw.decode("latin-1", "ignore"))
                except ValueError:
                    pass
            for text in texts:
                if text:
                    candidates.append((text, f"OID {item['oid']}",
                                       item["oid"]))
        for text, source, oid in candidates:
            for flag in codec.find_flags(text):
                if flag in seen_flags:
                    continue
                seen_flags.add(flag)
                detail = (f"帧 {frame} SNMP {pdu} 来源: {source}\n"
                          f"值: {clean_cell(text, 600)}")
                ctx.report(f"帧 {frame} SNMP 发现 flag: {flag} ({source})",
                           "good")
                ctx.add_finding("flag", flag, frame=frame, detail=detail,
                                level="good",
                                extra={"protocol": "snmp", "pdu": pdu,
                                       "oid": oid, "source": source})

        for item in rec["varbinds"]:
            line = (f"帧 {frame} [{pdu}] {item['oid']} "
                    f"({item.get('type') or '-'}) = {item.get('value') or ''}")
            oid_lines.append(clean_cell(line, 1000))
            if logged_varbinds < MAX_LOGGED_VARBINDS:
                logged_varbinds += 1
                ctx.report(
                    f"帧 {frame} SNMP OID {item['oid']} "
                    f"({item.get('type') or '-'}) = "
                    f"{clean_cell(item.get('value') or '', 240)}", "info")

    ctx.set_progress(92)

    for community, stat in communities.items():
        versions = "/".join(sorted(stat["versions"])) or "未知"
        endpoints = ", ".join(sorted(stat["endpoints"])[:8])
        detail = (f"community={community} 版本={versions} "
                  f"帧数={stat['count']} 首次帧={stat['frame']} "
                  f"端点={endpoints}")
        extra = {"protocol": "snmp", "community": community,
                 "versions": versions, "public": stat["public"],
                 "frames": stat["count"], "endpoints": endpoints}
        if stat["public"]:
            ctx.report(f"SNMP 公开 community: {community} ({versions}, "
                       f"共 {stat['count']} 帧)", "info")
            ctx.add_finding(
                "credential", f"SNMP 公开 community {community} ({versions})",
                frame=stat["frame"], detail=detail, level="info", extra=extra)
        else:
            ctx.report(f"SNMP community 凭据: {community} ({versions}, "
                       f"共 {stat['count']} 帧) {endpoints}", "good")
            ctx.add_finding(
                "credential", f"SNMP community 凭据 {community} ({versions})",
                frame=stat["frame"], detail=detail, level="good", extra=extra)

    for user, stat in users.items():
        levels = "/".join(sorted(stat["levels"])) or "noAuthNoPriv"
        engine_ids = ", ".join(sorted(stat["engine_ids"])[:4])
        protocols = ", ".join(sorted(stat["auth_protocols"])) or "-"
        endpoints = ", ".join(sorted(stat["endpoints"])[:8])
        level = "good" if (stat["auth"] or stat["priv"]) else "info"
        detail = (f"用户={user} 安全级别={levels} 认证协议={protocols} "
                  f"EngineID={engine_ids or '-'} 帧数={stat['count']} "
                  f"首次帧={stat['frame']} 端点={endpoints}")
        ctx.report(f"SNMPv3 用户 {user} 出现 {stat['count']} 次"
                   f"（安全级别 {levels}）", "good" if level == "good"
                   else "info")
        ctx.add_finding("credential", f"SNMPv3 用户 {user} ({levels})",
                        frame=stat["frame"], detail=detail, level=level,
                        extra={"protocol": "snmp", "user": user,
                               "security": levels, "auth": stat["auth"],
                               "priv": stat["priv"],
                               "auth_protocol": protocols,
                               "engine_id": engine_ids,
                               "frames": stat["count"],
                               "endpoints": endpoints})

    for (dst, dport, pdu), stat in traps.items():
        target = f"{dst}:{dport}"
        detail = (f"目标={target} 类型={pdu} 帧数={stat['count']} "
                  f"首次帧={stat['frame']} "
                  f"来源={', '.join(sorted(stat['sources'])[:8]) or '-'} "
                  f"community={', '.join(sorted(stat['communities'])) or '-'} "
                  f"enterprise={', '.join(sorted(stat['enterprises'])) or '-'} "
                  f"generic-trap={','.join(sorted(stat['generic'])) or '-'} "
                  f"specific-trap={','.join(sorted(stat['specific'])) or '-'}")
        ctx.report(f"SNMP Trap 目标 {target} ({pdu}, 共 {stat['count']} 帧)",
                   "info")
        ctx.add_finding("protocol", f"SNMP Trap 目标 {target} ({pdu})",
                        frame=stat["frame"], detail=detail, level="info",
                        extra={"protocol": "snmp", "target": target,
                               "pdu": pdu,
                               "community": ",".join(
                                   sorted(stat["communities"])),
                               "enterprise": ",".join(
                                   sorted(stat["enterprises"])),
                               "frames": stat["count"]})

    for pair in pairs[:MAX_LOGGED_PAIRS]:
        request = pair["request"]
        response = pair["response"]
        ctx.report(
            f"SNMP 请求-响应配对: 帧 {request['frame']} ({request['pdu']}) "
            f"<-> 帧 {response['frame']} ({response['pdu']}), "
            f"耗时 {_delta_display(pair['delta'])}, "
            f"响应变量 {len(response['varbinds'])} 个", "info")
    if len(pairs) > MAX_LOGGED_PAIRS:
        ctx.report(f"仅显示前 {MAX_LOGGED_PAIRS} 组请求-响应配对"
                   f"（共 {len(pairs)} 组）", "warn")
    if pairs:
        pair_detail = "\n".join(
            f"帧 {pair['request']['frame']} ({pair['request']['pdu']}) <-> "
            f"帧 {pair['response']['frame']} ({pair['response']['pdu']}), "
            f"耗时 {_delta_display(pair['delta'])}"
            for pair in pairs[:100])
        ctx.add_finding("protocol", f"SNMP 请求-响应配对 {len(pairs)} 组",
                        frame=pairs[0]["request"]["frame"],
                        detail=pair_detail, level="info",
                        extra={"protocol": "snmp", "pairs": len(pairs)})

    summary_rows = []
    for rec in records:
        pair = pair_by_response.get(rec["frame"])
        response_to = (pair["request"]["frame"] if pair
                       else rec["response_to"])
        delta = pair["delta"] if pair else rec["tshark_delta"]
        trap_target = (f"{rec['dst']}:{rec['dport']}"
                       if rec["pdu"] in TRAP_PDUS else "")
        oids = [item["oid"] for item in rec["varbinds"]]
        summary_rows.append([
            rec["frame"], rec["time"], rec["version"], rec["pdu"],
            rec["src"], rec["sport"], rec["dst"], rec["dport"],
            rec["community"], rec["user"], rec["security"],
            rec["request_id"], rec["error_status"], response_to, delta,
            trap_target, len(rec["varbinds"]), ",".join(oids),
        ])
    ctx.write_output("snmp_summary.csv",
                     _write_csv(SUMMARY_COLUMNS, summary_rows))
    ctx.report(f"SNMP 报文摘要 {len(summary_rows)} 行，已写入 "
               "snmp_summary.csv", "info")
    if oid_lines:
        ctx.write_output("snmp_oids.txt", "\n".join(oid_lines) + "\n")
        ctx.report(f"SNMP OID/值明细 {len(oid_lines)} 条，已写入 "
                   "snmp_oids.txt", "info")
    else:
        ctx.report("没有解析出 SNMP OID 变量（SNMPv3 PDU 可能已加密）",
                   "info")
    if seen_flags:
        ctx.report(f"SNMP 共发现 {len(seen_flags)} 个 flag", "good")
    ctx.set_progress(100)
