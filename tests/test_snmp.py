"""SNMP 流量分析（``checkBox_67`` / ``snmp.analyze``）测试。

* 纯标准库 BER 编码器构造 v1/v2c/v3 报文，验证 :mod:`fnet.features.snmp`
  的 BER 解码与 handler 逻辑（不依赖 tshark）；
* 用 ``tests/pcap_build.py`` 写出最小 Ethernet/IPv4/UDP 抓包，跑完整
  ``checkBox_67`` 任务（需要 tshark 时执行，否则跳过）。
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import io
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

from fnet.app import build
from fnet.cli import select_features
from fnet.config import Config
from fnet.features import snmp
from fnet.features.registry import BY_CHECKBOX, resolve
from fnet.tools.runner import find_tool
from tests.support import patch_cache_dirs

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pcap_build  # noqa: E402  (tests/pcap_build.py，纯 stdlib pcap 构造辅助)

DATA = Path(__file__).resolve().parent / "data"
TSHARK = find_tool("tshark", "")


# ---------------------------------------------------------------------------
# Minimal SNMP BER builders (stdlib only)
# ---------------------------------------------------------------------------
def tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        length = bytes([len(content)])
    else:
        raw = len(content).to_bytes((len(content).bit_length() + 7) // 8,
                                    "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def ber_int(value: int, tag: int = 0x02) -> bytes:
    if value == 0:
        return tlv(tag, b"\x00")
    if value > 0:
        raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
        if raw[0] & 0x80:
            raw = b"\x00" + raw
        return tlv(tag, raw)
    width = 1
    while not (-(1 << (8 * width - 1)) <= value < (1 << (8 * width - 1))):
        width += 1
    return tlv(tag, value.to_bytes(width, "big", signed=True))


def ber_oid(dotted: str) -> bytes:
    parts = [int(part) for part in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for value in parts[2:]:
        if value < 128:
            out.append(value)
            continue
        chunks = []
        while value:
            chunks.append(value & 0x7F)
            value >>= 7
        chunks.reverse()
        for index, chunk in enumerate(chunks):
            out.append(chunk | (0x80 if index < len(chunks) - 1 else 0))
    return tlv(0x06, bytes(out))


def ber_octets(value: str | bytes) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return tlv(0x04, value)


def ber_null() -> bytes:
    return b"\x05\x00"


def ber_ipv4(address: str) -> bytes:
    return tlv(0x40, bytes(int(part) for part in address.split(".")))


def varbind(oid: str, value: bytes) -> bytes:
    return tlv(0x30, ber_oid(oid) + value)


def pdu(tag: int, request_id: int, varbinds: list[bytes], *,
        error_status: int = 0, error_index: int = 0,
        bulk: tuple[int, int] | None = None) -> bytes:
    body = ber_int(request_id) + ber_int(error_status) + ber_int(error_index)
    if bulk is not None:
        body += ber_int(bulk[0]) + ber_int(bulk[1])
    body += tlv(0x30, b"".join(varbinds))
    return tlv(tag, body)


def snmp_message(version: int, community: str, pdu_bytes: bytes) -> bytes:
    return tlv(0x30, ber_int(version) + ber_octets(community) + pdu_bytes)


def v1_trap_message(community: str, enterprise: str, agent: str,
                    generic: int, specific: int, uptime: int,
                    varbinds: list[bytes]) -> bytes:
    body = (ber_oid(enterprise) + ber_ipv4(agent) + ber_int(generic)
            + ber_int(specific) + ber_int(uptime, 0x43)
            + tlv(0x30, b"".join(varbinds)))
    return snmp_message(0, community, tlv(0xA4, body))


def v3_message(msg_id: int, user: str, engine_id: bytes, scoped_pdu: bytes,
               *, flags: int = 0, auth_key: bytes = b"",
               algo: str = "md5", boots: int = 1, uptime: int = 100,
               encrypted_pdu: bytes = b"") -> bytes:
    """Build an SNMPv3/USM message; HMAC digest is computed when flags&1."""
    global_data = tlv(0x30, ber_int(msg_id) + ber_int(65507)
                      + ber_octets(bytes([flags])) + ber_int(3))
    auth_len = 12 if flags & 0x01 else 0
    priv_params = b"\x22" * 8 if flags & 0x02 else b""
    usm_zero = tlv(0x30, ber_octets(engine_id) + ber_int(boots)
                   + ber_int(uptime) + ber_octets(user)
                   + ber_octets(b"\x00" * auth_len)
                   + ber_octets(priv_params))
    data = (ber_octets(encrypted_pdu) if encrypted_pdu
            else scoped_pdu)
    message = tlv(0x30, ber_int(3) + global_data
                  + ber_octets(usm_zero) + data)
    if not auth_len:
        return message
    digest = hmac.new(auth_key, message, getattr(hashlib, algo)).digest()[:12]
    usm = tlv(0x30, ber_octets(engine_id) + ber_int(boots)
              + ber_int(uptime) + ber_octets(user) + ber_octets(digest)
              + ber_octets(priv_params))
    return tlv(0x30, ber_int(3) + global_data + ber_octets(usm) + data)


def scoped_pdu(context: str, pdu_bytes: bytes) -> bytes:
    return tlv(0x30, ber_octets(b"\x80\x00\x1f\x88\x04test")
               + ber_octets(context) + pdu_bytes)


def udp_frame(src: str, sport: int, dst: str, dport: int,
              payload: bytes) -> bytes:
    udp = struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ip = bytearray(struct.pack(
        ">BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0x4000, 64, 17, 0,
        bytes(int(part) for part in src.split(".")),
        bytes(int(part) for part in dst.split("."))))
    ip[10:12] = struct.pack(">H", pcap_build.ipv4_checksum(bytes(ip)))
    ethernet = (b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"
                + b"\x08\x00")
    return ethernet + bytes(ip) + udp


def sample_messages() -> list[tuple[str, int, str, int, bytes]]:
    """Return ``(src, sport, dst, dport, payload)`` for a rich SNMP capture."""
    frames = []
    # 1: v1 get-request with the default public community.
    frames.append((
        "10.0.0.5", 50000, "10.0.0.10", 161,
        snmp_message(0, "public",
                     pdu(0xA0, 1, [varbind("1.3.6.1.2.1.1.1.0", ber_null())])),
    ))
    # 2: v2c get-response with mixed value types and a flag.
    response_varbinds = [
        varbind("1.3.6.1.2.1.1.1.0", ber_octets("flag{snmp_oid_value}")),
        varbind("1.3.6.1.2.1.1.5.0", ber_octets("router-lab")),
        varbind("1.3.6.1.2.1.1.3.0", ber_int(12345, 0x43)),
        varbind("1.3.6.1.2.1.2.2.1.1.1", ber_int(2)),
        varbind("1.3.6.1.2.1.4.20.1.1.1", ber_ipv4("10.0.0.10")),
    ]
    frames.append((
        "10.0.0.10", 161, "10.0.0.5", 50000,
        snmp_message(1, "s3cr3t_ro", pdu(0xA2, 1, response_varbinds)),
    ))
    # 3: v2c SET with the default private community and a flag value.
    frames.append((
        "10.0.0.5", 50001, "10.0.0.10", 161,
        snmp_message(1, "private", pdu(0xA3, 2, [
            varbind("1.3.6.1.4.1.9999.1.0", ber_octets("flag{snmp_set}")),
        ])),
    ))
    # 4: v1 trap to 10.0.0.20:162.
    frames.append((
        "10.0.0.10", 161, "10.0.0.20", 162,
        v1_trap_message("trapcomm", "1.3.6.1.4.1.9999", "10.0.0.10",
                        6, 1, 54321, [
                            varbind("1.3.6.1.4.1.9999.2.1",
                                    ber_octets("trap-flag")),
                        ]),
    ))
    # 5: v2c snmpV2-trap to the same target.
    frames.append((
        "10.0.0.10", 161, "10.0.0.20", 162,
        snmp_message(1, "trapcomm", pdu(0xA7, 3, [
            varbind("1.3.6.1.6.3.1.1.5.1", ber_null()),
            varbind("1.3.6.1.4.1.9999.2.2", ber_octets("v2-trap-detail")),
        ])),
    ))
    # 6/7: SNMPv3 noAuthNoPriv request and response with distinct users.
    engine = b"\x80\x00\x1f\x88\x04test"
    frames.append((
        "10.0.0.5", 50002, "10.0.0.10", 161,
        v3_message(100, "snmpuser", engine, scoped_pdu("ctx", pdu(
            0xA0, 10, [varbind("1.3.6.1.2.1.1.1.0", ber_null())]))),
    ))
    frames.append((
        "10.0.0.10", 161, "10.0.0.5", 50002,
        v3_message(101, "admin_v3", engine, scoped_pdu("", pdu(
            0xA2, 10, [
                varbind("1.3.6.1.4.1.9999.3.0", ber_octets("flag{snmp_v3}")),
            ]))),
    ))
    # 8: SNMPv3 authNoPriv (HMAC-MD5-96).
    frames.append((
        "10.0.0.5", 50003, "10.0.0.10", 161,
        v3_message(102, "authuser", engine, scoped_pdu("", pdu(
            0xA0, 11, [varbind("1.3.6.1.2.1.1.1.0", ber_null())])),
            flags=1, auth_key=b"authpass"),
    ))
    # 9: SNMPv3 authPriv with an encrypted PDU (header/USM still visible).
    frames.append((
        "10.0.0.5", 50004, "10.0.0.10", 161,
        v3_message(103, "privuser", engine, b"", flags=3,
                   auth_key=b"authpass",
                   encrypted_pdu=b"\x30\x82\x00\x10" + b"\xaa" * 20),
    ))
    return frames


# ---------------------------------------------------------------------------
# Pure BER decoder tests (no tshark needed)
# ---------------------------------------------------------------------------
class BerDecoderTest(unittest.TestCase):
    def test_decode_v1_get_request(self):
        payload = snmp_message(0, "public", pdu(
            0xA0, 1, [varbind("1.3.6.1.2.1.1.1.0", ber_null())]))
        parsed = snmp.decode_snmp_message(payload)
        self.assertEqual(parsed["version"], "v1")
        self.assertEqual(parsed["community"], "public")
        self.assertEqual(parsed["pdu"], "get-request")
        self.assertEqual(parsed["request_id"], "1")
        self.assertEqual(parsed["varbinds"], [{
            "oid": "1.3.6.1.2.1.1.1.0", "type": "NULL",
            "value": "", "raw": "",
        }])

    def test_decode_v2c_mixed_varbinds_preserve_order(self):
        payload = snmp_message(1, "s3cr3t_ro", pdu(0xA2, 7, [
            varbind("1.3.6.1.2.1.1.1.0", ber_octets("flag{snmp_oid_value}")),
            varbind("1.3.6.1.2.1.1.3.0", ber_int(12345, 0x43)),
            varbind("1.3.6.1.2.1.2.2.1.1.1", ber_int(-7)),
            varbind("1.3.6.1.2.1.4.20.1.1.1", ber_ipv4("10.0.0.10")),
            varbind("1.3.6.1.4.1.9999.4.6", ber_oid("1.3.6.1.4.1.9999.9")),
        ]))
        parsed = snmp.decode_snmp_message(payload)
        self.assertEqual(parsed["version"], "v2c")
        self.assertEqual(parsed["community"], "s3cr3t_ro")
        self.assertEqual(parsed["pdu"], "get-response")
        self.assertEqual(
            [(item["oid"], item["type"], item["value"])
             for item in parsed["varbinds"]],
            [("1.3.6.1.2.1.1.1.0", "OCTET STRING", "flag{snmp_oid_value}"),
             ("1.3.6.1.2.1.1.3.0", "TimeTicks", "12345"),
             ("1.3.6.1.2.1.2.2.1.1.1", "INTEGER", "-7"),
             ("1.3.6.1.2.1.4.20.1.1.1", "IpAddress", "10.0.0.10"),
             ("1.3.6.1.4.1.9999.4.6", "OID", "1.3.6.1.4.1.9999.9")])

    def test_decode_value_types_and_error_values(self):
        payload = snmp_message(1, "types", pdu(0xA2, 9, [
            varbind("1.3.6.1.4.1.9.1", tlv(0x46, (2 ** 40 + 5).to_bytes(8, "big"))),
            varbind("1.3.6.1.4.1.9.2", tlv(0x42, (4000000000).to_bytes(4, "big"))),
            varbind("1.3.6.1.4.1.9.3", tlv(0x41, (77).to_bytes(4, "big"))),
            varbind("1.3.6.1.4.1.9.4", tlv(0x44, b"\xde\xad")),
            varbind("1.3.6.1.4.1.9.5", tlv(0x80, b"")),
            varbind("1.3.6.1.4.1.9.6", tlv(0x81, b"")),
            varbind("1.3.6.1.4.1.9.7", tlv(0x82, b"")),
        ]))
        parsed = snmp.decode_snmp_message(payload)
        self.assertEqual(
            [(item["type"], item["value"]) for item in parsed["varbinds"]],
            [("Counter64", str(2 ** 40 + 5)),
             ("Gauge32", "4000000000"),
             ("Counter32", "77"),
             ("Opaque", "dead"),
             ("noSuchObject", ""),
             ("noSuchInstance", ""),
             ("endOfMibView", "")])

    def test_decode_v2c_set_getbulk_inform_report_and_getnext(self):
        cases = [
            (0xA1, 1, 0, "get-next-request", "next"),
            (0xA3, 1, 0, "set-request", "set"),
            (0xA5, 1, 0, "getBulkRequest", "bulk"),
            (0xA6, 1, 0, "informRequest", "inform"),
            (0xA7, 1, 0, "snmpV2-trap", "v2trap"),
            (0xA8, 1, 0, "report", "report"),
        ]
        for tag, version, extra, name, community in cases:
            with self.subTest(pdu=name):
                kwargs = {"bulk": (0, 10)} if tag == 0xA5 else {}
                payload = snmp_message(
                    version, community,
                    pdu(tag, 5, [varbind("1.3.6.1.2.1.1.1.0", ber_null())],
                        **kwargs))
                parsed = snmp.decode_snmp_message(payload)
                self.assertEqual(parsed["pdu"], name)
                self.assertEqual(parsed["request_id"], "5")
                if tag == 0xA5:
                    self.assertEqual(parsed["non_repeaters"], "0")
                    self.assertEqual(parsed["max_repetitions"], "10")

    def test_decode_v1_trap_metadata(self):
        payload = v1_trap_message(
            "trapcomm", "1.3.6.1.4.1.9999", "10.0.0.10", 6, 1, 54321,
            [varbind("1.3.6.1.4.1.9999.2.1", ber_octets("trap-flag"))])
        parsed = snmp.decode_snmp_message(payload)
        self.assertEqual(parsed["version"], "v1")
        self.assertEqual(parsed["pdu"], "trap")
        self.assertEqual(parsed["enterprise"], "1.3.6.1.4.1.9999")
        self.assertEqual(parsed["agent_addr"], "10.0.0.10")
        self.assertEqual(parsed["generic_trap"], "6")
        self.assertEqual(parsed["specific_trap"], "1")
        self.assertEqual(parsed["time_stamp"], "54321")
        self.assertEqual(parsed["varbinds"][0]["value"], "trap-flag")

    def test_decode_v3_noauth_auth_and_priv(self):
        engine = b"\x80\x00\x1f\x88\x04test"
        plain = scoped_pdu("ctx", pdu(
            0xA0, 10, [varbind("1.3.6.1.2.1.1.1.0", ber_null())]))
        parsed = snmp.decode_snmp_message(
            v3_message(100, "snmpuser", engine, plain))
        self.assertEqual(parsed["version"], "v3")
        self.assertEqual(parsed["user"], "snmpuser")
        self.assertEqual(parsed["engine_id"], engine.hex())
        self.assertEqual(parsed["context_name"], "ctx")
        self.assertFalse(parsed["auth"])
        self.assertFalse(parsed["priv"])
        self.assertFalse(parsed["encrypted"])
        self.assertEqual(parsed["pdu"], "get-request")
        self.assertEqual(parsed["request_id"], "10")

        parsed = snmp.decode_snmp_message(
            v3_message(102, "authuser", engine, plain, flags=1,
                       auth_key=b"authpass"))
        self.assertTrue(parsed["auth"])
        self.assertFalse(parsed["priv"])
        self.assertFalse(parsed["encrypted"])
        self.assertEqual(parsed["user"], "authuser")
        self.assertEqual(parsed["pdu"], "get-request")

        parsed = snmp.decode_snmp_message(
            v3_message(103, "privuser", engine, b"", flags=3,
                       auth_key=b"authpass",
                       encrypted_pdu=b"\x30\x82\x00\x10" + b"\xaa" * 20))
        self.assertTrue(parsed["auth"])
        self.assertTrue(parsed["priv"])
        self.assertTrue(parsed["encrypted"])
        self.assertEqual(parsed["user"], "privuser")
        self.assertEqual(parsed["varbinds"], [])
        self.assertEqual(parsed["pdu"], "")

    def test_decode_rejects_non_snmp_and_truncated(self):
        self.assertIsNone(snmp.decode_snmp_message(b""))
        self.assertIsNone(snmp.decode_snmp_message(b"GET / HTTP/1.1\r\n"))
        self.assertIsNone(snmp.decode_snmp_message(b"\x30\x82\x01\x00"))
        self.assertIsNone(snmp.decode_snmp_message(b"\x04\x03abc"))
        # 截断报文应安全返回 None，不抛异常。
        payload = snmp_message(1, "c", pdu(
            0xA2, 1, [varbind("1.3.6.1.2.1.1.1.0", ber_octets("x"))]))
        self.assertIsNone(snmp.decode_snmp_message(payload[:-2]))

    def test_decode_oid_multibyte_subidentifier(self):
        self.assertEqual(snmp.decode_oid(bytes([0x2B, 0x06, 0x01])),
                         "1.3.6.1")
        self.assertEqual(snmp.decode_oid(bytes([0x81, 0x34])), "2.100")


# ---------------------------------------------------------------------------
# Handler tests with canned rows (no tshark needed)
# ---------------------------------------------------------------------------
class _FakeTshark:
    def __init__(self, rows: list[dict]):
        self.rows = rows

    def fields(self, pcap, fields, display_filter="", extra=None, cancel=None):
        return [[str(row.get(name, "")) for name in fields]
                for row in self.rows]


def _row(index: int, frame: tuple[str, int, str, int, bytes],
         **fields) -> dict:
    src, sport, dst, dport, payload = frame
    row = {
        "frame.number": str(index),
        "frame.time_epoch": f"{1700000000 + index * 0.01:.6f}",
        "ip.src": src,
        "ip.dst": dst,
        "udp.srcport": str(sport),
        "udp.dstport": str(dport),
        "udp.payload": payload.hex(),
    }
    row.update(fields)
    return row


class _Ctx:
    """Minimal FeatureContext stand-in recording logs/findings/artifacts."""

    def __init__(self, out_dir: Path):
        self.params = {}
        self.findings = []
        self.reports = []
        self.writes = []
        self.progress = []
        self.cancel = None
        self.output_dir = out_dir
        self.tshark = None
        self.pcap = ""

    def report(self, text, level="info"):
        self.reports.append((text, level))

    def add_finding(self, kind, summary, *, frame="", detail="",
                    level="info", extra=None):
        self.findings.append({"kind": kind, "summary": summary,
                              "frame": str(frame), "detail": detail,
                              "level": level, "extra": extra or {}})
        return self.findings[-1]

    def set_progress(self, value):
        self.progress.append(value)

    def check_cancel(self):
        return None

    def write_output(self, name, data):
        self.output_dir.mkdir(parents=True, exist_ok=True)
        path = Path(self.output_dir) / name
        path.write_text(data if isinstance(data, str)
                        else data.decode("utf-8"), encoding="utf-8")
        self.writes.append((name, data))
        return path


def _run_handler(rows: list[dict], tmp: Path) -> _Ctx:
    ctx = _Ctx(tmp / "out")
    ctx.tshark = _FakeTshark(rows)
    ctx.pcap = str(tmp / "snmp.pcap")
    snmp.analyze(ctx)
    return ctx


class SnmpHandlerTest(unittest.TestCase):
    def setUp(self):
        import shutil
        self.tmp = Path(tempfile.mkdtemp(prefix="fnet-snmp-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_ber_fallback_findings_and_artifacts(self):
        rows = [_row(index, frame)
                for index, frame in enumerate(sample_messages(), 1)]
        ctx = _run_handler(rows, self.tmp)
        log = "\n".join(text for text, _ in ctx.reports)

        self.assertIn("SNMP 流量概览: 9 帧", log)
        self.assertIn("SNMP SET 操作", log)
        self.assertIn("SNMP 请求-响应配对: 帧 1 (get-request) <-> 帧 2 "
                      "(get-response)", log)
        self.assertIn("SNMP 请求-响应配对: 帧 6 (get-request) <-> 帧 7 "
                      "(get-response)", log)
        self.assertIn("帧 2 SNMP 发现 flag: flag{snmp_oid_value}", log)
        self.assertIn("帧 3 SNMP 发现 flag: flag{snmp_set}", log)
        self.assertIn("帧 7 SNMP 发现 flag: flag{snmp_v3}", log)
        self.assertIn("SNMPv3 PDU 已加密", log)

        by_kind = {}
        for item in ctx.findings:
            by_kind.setdefault(item["kind"], []).append(item)
        credential = {item["summary"]: item for item in
                      by_kind.get("credential", [])}
        self.assertIn("SNMP community 凭据 s3cr3t_ro (v2c)", credential)
        self.assertEqual(credential["SNMP community 凭据 s3cr3t_ro (v2c)"]
                         ["level"], "good")
        self.assertIn("SNMP community 凭据 trapcomm (v1/v2c)", credential)
        self.assertIn("SNMP 公开 community public (v1)", credential)
        self.assertEqual(credential["SNMP 公开 community public (v1)"]
                         ["level"], "info")
        self.assertIn("SNMP 公开 community private (v2c)", credential)
        self.assertEqual(credential["SNMP 公开 community private (v2c)"]
                         ["level"], "info")
        self.assertIn("SNMPv3 用户 snmpuser (noAuthNoPriv)", credential)
        self.assertEqual(credential["SNMPv3 用户 snmpuser (noAuthNoPriv)"]
                         ["level"], "info")
        self.assertIn("SNMPv3 用户 authuser (authNoPriv)", credential)
        self.assertEqual(credential["SNMPv3 用户 authuser (authNoPriv)"]
                         ["level"], "good")
        self.assertIn("SNMPv3 用户 privuser (authPriv)", credential)
        self.assertEqual(credential["SNMPv3 用户 privuser (authPriv)"]
                         ["level"], "good")

        flags = {item["summary"] for item in by_kind.get("flag", [])}
        self.assertEqual(flags, {"flag{snmp_oid_value}", "flag{snmp_set}",
                                 "flag{snmp_v3}"})
        set_findings = [item for item in by_kind.get("protocol", [])
                        if item["summary"].startswith("SNMP SET 操作")]
        self.assertEqual(len(set_findings), 1)
        self.assertEqual(set_findings[0]["level"], "warn")
        self.assertIn("1.3.6.1.4.1.9999.1.0=flag{snmp_set}",
                      set_findings[0]["summary"])
        trap_findings = [item for item in by_kind.get("protocol", [])
                         if item["summary"].startswith("SNMP Trap 目标")]
        self.assertEqual(
            {item["summary"] for item in trap_findings},
            {"SNMP Trap 目标 10.0.0.20:162 (trap)",
             "SNMP Trap 目标 10.0.0.20:162 (snmpV2-trap)"})

        names = {name for name, _ in ctx.writes}
        self.assertEqual(names, {"snmp_summary.csv", "snmp_oids.txt"})
        summary = (self.tmp / "out" / "snmp_summary.csv").read_text(
            encoding="utf-8")
        rows_csv = list(csv.DictReader(io.StringIO(summary)))
        self.assertEqual(len(rows_csv), 9)
        self.assertEqual(rows_csv[0]["PDU"], "get-request")
        self.assertEqual(rows_csv[1]["Community"], "s3cr3t_ro")
        self.assertEqual(rows_csv[1]["响应于帧"], "1")
        self.assertEqual(rows_csv[3]["Trap目标"], "10.0.0.20:162")
        self.assertEqual(rows_csv[5]["用户"], "snmpuser")
        self.assertEqual(rows_csv[8]["安全级别"], "authPriv")
        oids = (self.tmp / "out" / "snmp_oids.txt").read_text(
            encoding="utf-8")
        self.assertIn("1.3.6.1.2.1.1.1.0 (OCTET STRING) = "
                      "flag{snmp_oid_value}", oids)
        self.assertIn("1.3.6.1.4.1.9999.1.0 (OCTET STRING) = "
                      "flag{snmp_set}", oids)
        self.assertIn("1.3.6.1.4.1.9999.3.0 (OCTET STRING) = "
                      "flag{snmp_v3}", oids)

    def test_tshark_field_fallback_without_payload(self):
        rows = [
            {"frame.number": "1", "frame.time_epoch": "1700000000.0",
             "ip.src": "10.0.0.5", "ip.dst": "10.0.0.10",
             "udp.srcport": "50000", "udp.dstport": "161",
             "snmp.version": "1", "snmp.community": "fieldcomm",
             "snmp.get_response_element": "1", "snmp.request_id": "8",
             "snmp.name": "1.3.6.1.4.1.9.1",
             "snmp.value.octets": b"flag{field_fallback}".hex()},
            {"frame.number": "2", "frame.time_epoch": "1700000000.01",
             "ip.src": "10.0.0.10", "ip.dst": "10.0.0.5",
             "udp.srcport": "161", "udp.dstport": "50000",
             "snmp.version": "1", "snmp.community": "fieldcomm",
             "snmp.get_response_element": "1",
             "snmp.name": "1.3.6.1.2.1.1.1.0,1.3.6.1.2.1.1.5.0"},
        ]
        ctx = _run_handler(rows, self.tmp)
        log = "\n".join(text for text, _ in ctx.reports)
        self.assertIn("SNMP community 凭据: fieldcomm (v2c", log)
        self.assertIn("flag{field_fallback}", log)
        oids = (self.tmp / "out" / "snmp_oids.txt").read_text(
            encoding="utf-8")
        self.assertIn("1.3.6.1.4.1.9.1 (OCTET STRING) = flag{field_fallback}",
                      oids)
        self.assertIn("1.3.6.1.2.1.1.1.0", oids)
        self.assertIn("1.3.6.1.2.1.1.5.0", oids)

    def test_v3_fields_auth_protocol_and_missing_fields_tolerated(self):
        rows = [
            {"frame.number": "1", "frame.time_epoch": "1700000000.0",
             "ip.src": "10.0.0.5", "ip.dst": "10.0.0.10",
             "udp.srcport": "50000", "udp.dstport": "161",
             "snmp.msgVersion": "3", "snmp.msgUserName": "usr-md5",
             "snmp.v3.flags.auth": "True", "snmp.v3.flags.crypt": "False",
             "snmp.v3.auth": "HMAC-MD5-96",
             "snmp.get_request_element": "1",
             "snmp.msgAuthoritativeEngineID": "80001f8804",
             "snmp.msgFlags": "01"},
            {"frame.number": "2", "frame.time_epoch": "1700000000.01",
             "ip.src": "10.0.0.5", "ip.dst": "10.0.0.10"},
        ]
        ctx = _run_handler(rows, self.tmp)
        log = "\n".join(text for text, _ in ctx.reports)
        self.assertIn("用户=usr-md5 安全级别=authNoPriv", log)
        user = [item for item in ctx.findings
                if item["summary"] == "SNMPv3 用户 usr-md5 (authNoPriv)"]
        self.assertEqual(len(user), 1)
        self.assertEqual(user[0]["level"], "good")
        self.assertIn("认证协议=HMAC-MD5-96", user[0]["detail"])
        self.assertTrue((self.tmp / "out" / "snmp_summary.csv").is_file())

    def test_no_snmp_traffic_warns_and_writes_nothing(self):
        ctx = _run_handler([], self.tmp)
        log = "\n".join(text for text, _ in ctx.reports)
        self.assertIn("没有发现 SNMP 流量", log)
        self.assertEqual(ctx.findings, [])
        self.assertEqual(ctx.writes, [])
        self.assertEqual(ctx.progress[-1], 100)


class SnmpRegistryTest(unittest.TestCase):
    def test_checkbox_67_registered_and_resolvable(self):
        feature = BY_CHECKBOX.get("checkBox_67")
        self.assertIsNotNone(feature)
        self.assertEqual(feature.handler, "snmp.analyze")
        self.assertEqual(feature.category, "flow")
        self.assertFalse(feature.default)
        self.assertEqual(feature.needs, ())
        self.assertEqual(feature.title, "SNMP流量分析")
        self.assertTrue(feature.title_en)
        self.assertTrue(feature.description_en)
        self.assertTrue(callable(resolve("snmp.analyze")))
        self.assertEqual(select_features("checkBox_67", False),
                         ["checkBox_67"])
        self.assertEqual(select_features("snmp.analyze", False),
                         ["checkBox_67"])


# ---------------------------------------------------------------------------
# End-to-end tests with tshark
# ---------------------------------------------------------------------------
@unittest.skipUnless(TSHARK, "需要 tshark")
class SnmpFeatureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.patches = patch_cache_dirs(cls.tmp.name)
        for patch in cls.patches:
            patch.start()
        cls.runtime = build(Config(Path(cls.tmp.name) / "config.ini"))
        cls.pcap = Path(cls.tmp.name) / "snmp_synthetic.pcap"
        packets = [udp_frame(*frame) for frame in sample_messages()]
        pcap_build.write_pcap(cls.pcap, packets)

    @classmethod
    def tearDownClass(cls):
        for patch in reversed(cls.patches):
            patch.stop()
        cls.tmp.cleanup()

    def run_job(self, pcap: Path, features: list[str]):
        job = self.runtime.jobs.submit(str(pcap), features, {})
        deadline = time.time() + 120
        while job.status not in ("done", "error", "cancelled"):
            if time.time() > deadline:
                self.fail(f"任务超时: {job.id}")
            time.sleep(0.05)
        self.assertEqual(job.status, "done", job.error)
        text = "\n".join(r.line for r in job.log.records_since(0, limit=100000))
        return job, text

    def test_snmp_job_findings_and_artifacts(self):
        job, log = self.run_job(self.pcap, ["checkBox_67"])
        self.assertIn("SNMP 流量概览: 9 帧", log)
        self.assertIn("===== SNMP 报文 (9 条) =====", log)
        self.assertIn("SNMP 请求-响应配对: 帧 1 (get-request) <-> 帧 2 "
                      "(get-response)", log)
        self.assertIn("SNMP SET 操作", log)
        self.assertIn("SNMP community 凭据: s3cr3t_ro", log)
        self.assertIn("SNMPv3 用户 snmpuser", log)
        self.assertIn("flag{snmp_oid_value}", log)
        self.assertIn("flag{snmp_set}", log)
        self.assertIn("flag{snmp_v3}", log)
        self.assertIn("SNMP Trap 目标 10.0.0.20:162", log)
        self.assertIn("SNMPv3 PDU 已加密", log)

        summaries = {item["summary"]: item for item in job.findings}
        self.assertIn("SNMP community 凭据 s3cr3t_ro (v2c)", summaries)
        self.assertIn("SNMP 公开 community public (v1)", summaries)
        self.assertEqual(
            summaries["SNMP 公开 community public (v1)"]["level"], "info")
        self.assertIn("SNMPv3 用户 authuser (authNoPriv)", summaries)
        self.assertIn("SNMPv3 用户 privuser (authPriv)", summaries)
        self.assertIn("flag{snmp_oid_value}", summaries)
        self.assertIn("flag{snmp_set}", summaries)
        self.assertIn("flag{snmp_v3}", summaries)
        self.assertIn("SNMP Trap 目标 10.0.0.20:162 (trap)", summaries)
        self.assertIn("SNMP Trap 目标 10.0.0.20:162 (snmpV2-trap)", summaries)
        sets = [item for item in job.findings
                if item["summary"].startswith("SNMP SET 操作")]
        self.assertEqual(len(sets), 1)
        self.assertEqual(sets[0]["level"], "warn")

        summary_path = job.output_dir / "snmp_summary.csv"
        oids_path = job.output_dir / "snmp_oids.txt"
        self.assertTrue(summary_path.is_file())
        self.assertTrue(oids_path.is_file())
        csv_text = summary_path.read_text(encoding="utf-8")
        rows = list(csv.DictReader(io.StringIO(csv_text)))
        self.assertEqual(len(rows), 9)
        self.assertEqual(rows[0]["版本"], "v1")
        self.assertEqual(rows[1]["Community"], "s3cr3t_ro")
        self.assertEqual(rows[1]["响应于帧"], "1")
        self.assertEqual(rows[2]["PDU"], "set-request")
        self.assertEqual(rows[3]["Trap目标"], "10.0.0.20:162")
        self.assertEqual(rows[5]["用户"], "snmpuser")
        self.assertEqual(rows[7]["安全级别"], "authNoPriv")
        self.assertEqual(rows[8]["安全级别"], "authPriv")
        oids = oids_path.read_text(encoding="utf-8")
        self.assertIn("1.3.6.1.2.1.1.1.0 (OCTET STRING) = "
                      "flag{snmp_oid_value}", oids)
        self.assertIn("1.3.6.1.2.1.1.3.0 (TimeTicks) = 12345", oids)
        self.assertIn("1.3.6.1.4.1.9999.1.0 (OCTET STRING) = "
                      "flag{snmp_set}", oids)

    def test_snmp_without_traffic_warns(self):
        job, log = self.run_job(DATA / "dns_arp_icmp.pcap", ["checkBox_67"])
        self.assertIn("没有发现 SNMP 流量", log)
        self.assertEqual(job.findings, [])
        self.assertFalse((job.output_dir / "snmp_summary.csv").exists())

    def test_handler_name_selection_works_end_to_end(self):
        job, log = self.run_job(self.pcap, ["snmp.analyze"])
        self.assertIn("SNMP 流量概览: 9 帧", log)
        self.assertTrue(any(item["kind"] == "flag" for item in job.findings))


if __name__ == "__main__":
    unittest.main()
