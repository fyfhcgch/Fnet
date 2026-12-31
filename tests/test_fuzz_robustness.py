"""健壮性回归：fnet/utils 解析器的确定性 fuzz 与畸形输入修复。

目标：验证解析入口面对随机字节、截断数据、空输入、超长字段、非 UTF-8、
深嵌套结构、极值整数和畸形字段时，要么返回空/部分结果，要么只抛出
文档化的解析异常（如 DerError/BerError/BsonError），不出现未处理的
IndexError/struct.error/RecursionError/TypeError 等。

全部用例使用固定随机种子、纯标准库、不依赖 tshark 或网络。
"""
from __future__ import annotations

import base64
import random
import struct
import tempfile
import unittest
import warnings
from pathlib import Path

from fnet.utils import (
    c2ext,
    codec,
    crypto,
    entropy,
    evidence,
    http2,
    kerberos,
    ldap,
    logfile,
    mail,
    meterpreter,
    meterpreter_wire,
    mongodb,
    mysql,
    ntlmcrack,
    openssl_enc,
    payload_bin,
    pcap,
    postgres,
    protocol_detect,
    quicinit,
    redis,
    rules,
    sliver_c2,
    smb,
    ssh,
    stream,
    tlsdeep,
    tunnel,
    webshell,
    websocket,
    wifi,
)

SEED = 20261231
DEEP_JSON_DEPTH = 100_000


def _deep_json(depth: int = DEEP_JSON_DEPTH) -> str:
    return '{"a":' * depth + "1" + "}" * depth


def _tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 128:
        return bytes([tag, len(value)]) + value
    raw = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + value


def _protocol_seeds() -> list[bytes]:
    """少量合法的协议结构种子，供截断/变异 fuzz 覆盖解析分支。"""
    seeds: list[bytes] = []
    # MySQL handshake + 客户端响应
    body = (b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 42)
            + b"12345678\x00" + struct.pack("<H", 0x8208) + b"\x21"
            + struct.pack("<H", 2) + struct.pack("<H", 0x0008) + b"\x15"
            + b"\x00" * 10 + b"abcdefghijkl\x00"
            + b"mysql_native_password\x00")
    seeds.append(len(body).to_bytes(3, "little") + b"\x00" + body)
    # PostgreSQL startup + Query
    seeds.append(struct.pack(">II", 8, 196608)
                 + b"user\x00postgres\x00database\x00db\x00\x00")
    seeds.append(b"Q" + struct.pack(">I", 12) + b"SELECT 1\x00")
    # Redis RESP 数组 / AUTH / 错误 / push
    seeds += [
        b"*1\r\n$4\r\nPING\r\n",
        b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n",
        b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n",
        b"-MOVED 1234 127.0.0.1:6379\r\n",
        b">3\r\n$7\r\nmessage\r\n$2\r\nch\r\n$4\r\nbody\r\n",
    ]
    # SSH banner + KEXINIT/USERAUTH 包
    def ssh_pkt(msg_type: int, body: bytes) -> bytes:
        payload = bytes([msg_type]) + body
        pad = b"\x00" * 8
        return (struct.pack(">I", 1 + len(payload) + len(pad))
                + bytes([len(pad)]) + payload + pad)
    seeds.append(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu\r\n"
                 + ssh_pkt(50, struct.pack(">I", 4) + b"root"
                           + struct.pack(">I", 3) + b"ssh"
                           + struct.pack(">I", 8) + b"password"
                           + b"\x00" + struct.pack(">I", 3) + b"pw!"))
    # SMB2 NEGOTIATE + NetBIOS 头
    smb_hdr = (b"\xfeSMB" + struct.pack("<H", 64) + struct.pack("<H", 0)
               + struct.pack("<I", 0) + struct.pack("<H", 0)
               + struct.pack("<H", 0) + struct.pack("<I", 0)
               + struct.pack("<I", 0) + struct.pack("<Q", 1) + b"\x00" * 8
               + struct.pack("<Q", 2) + struct.pack("<Q", 3))
    smb_payload = smb_hdr + b"\x00" * 32
    seeds.append(b"\x00" + len(smb_payload).to_bytes(3, "big") + smb_payload)
    # LDAP bind / search entry
    ldap_bind = _tlv(0x30, _tlv(0x02, b"\x01")
                     + _tlv(0x60, _tlv(0x02, b"\x03")
                            + _tlv(0x04, b"cn=admin,dc=x")
                            + _tlv(0x80, b"secret")))
    seeds.append(ldap_bind)
    # Kerberos AS-REP 骨架
    enc = _tlv(0x30, _tlv(0xa0, _tlv(0x02, b"\x12"))
               + _tlv(0xa2, _tlv(0x04, b"x" * 40)))
    ticket = _tlv(0x61, _tlv(0x30, _tlv(0xa0, _tlv(0x02, b"\x01"))
                             + _tlv(0xa1, _tlv(0x1b, b"REALM"))
                             + _tlv(0xa3, enc)))
    seeds.append(_tlv(0x6b, _tlv(0x30, _tlv(0xa0, _tlv(0x02, b"\x05"))
                                 + _tlv(0xa1, _tlv(0x02, b"\x0b"))
                                 + _tlv(0xa3, _tlv(0x1b, b"REALM"))
                                 + _tlv(0xa5, ticket) + _tlv(0xa6, enc))))
    # MongoDB OP_MSG + BSON 文档
    doc = (struct.pack("<i", 5 + len(b"find\x00" + b"\x02\x00\x00\x00a\x00"))
           + b"\x02find\x00" + struct.pack("<i", 2) + b"a\x00" + b"\x00")
    mongo_body = struct.pack("<I", 0) + b"\x00" + doc
    seeds.append(struct.pack("<iiii", len(mongo_body) + 16, 1, 0, 2013)
                 + mongo_body)
    # HTTP/2 SETTINGS + HEADERS
    h2_settings = (b"\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                   + b"\x00\x01\x00\x00\x10\x00")
    h2_headers = (b"\x00\x00\x08\x01\x04\x00\x00\x00\x01"
                  + b"\x82\x86\x84\x41\x03abc")
    seeds.append(http2.PREFACE + h2_settings + h2_headers)
    # TLS ClientHello 骨架
    ext = (b"\x00\x00\x0e\x00\x0c\x00\x00\x09example.com"
           + b"\x00\x10\x00\x05\x00\x03\x02h2")
    ch_body = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x04\x13\x01\x13\x02"
               + b"\x01\x00" + struct.pack(">H", len(ext)) + ext)
    ch_msg = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    seeds.append(b"\x16\x03\x01" + len(ch_msg).to_bytes(2, "big") + ch_msg)
    # QUIC v1 Initial 长包头（未加密/错误密钥，用于走解析分支）
    seeds.append(b"\xc0\x00\x00\x00\x01\x08" + b"A" * 8 + b"\x00"
                 + b"\x00\x44\x00" + b"\x00" * 64)
    # WebSocket 文本帧 + 掩码帧 + HTTP 握手
    seeds += [
        b"\x81\x05hello",
        b"\x81\x85\x01\x02\x03\x04" + bytes(b ^ 1 for b in b"hello"),
        b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n\x81\x02hi",
    ]
    # Java class 最小常量池
    jutf = b"\x01\x00\x03abc"
    seeds.append(b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x02" + jutf
                 + b"\x00" * 20)
    # 邮件 MIME + SMTP 会话
    seeds.append(
        b"From: a@b\r\nSubject: =?utf-8?B?SGVsbG8=?=\r\n"
        b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
        b"--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n")
    seeds.append(
        b"EHLO x\r\n250 ok\r\nAUTH PLAIN AGJvYgBzZWNyZXQ=\r\n235 ok\r\n"
        b"MAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nSubject: x\r\n\r\nbody\r\n.\r\n")
    # Meterpreter / Sliver protobuf 骨架
    seeds.append(b"\x01\x02\x03\x04" + b"\x00" * 40)
    seeds.append(b"\x08\x01\x10\x03\x1a\x0ahellohello")
    return seeds


def _build_byte_corpus() -> tuple[bytes, ...]:
    rng = random.Random(SEED)
    items: list[bytes] = [
        b"", b"\x00", b"\xff", b"\x80", b"\x7f", b"\x00\x00",
        b"\xff\xff\xff\xff", b"\x00" * 16, b"\xff" * 16, b"\x80" * 16,
        b"\x30\x84\xff\xff\xff\xff", b"\x30\x80" + b"\x00" * 8,
        b"\x30\x82\xff\xff" + b"\x00" * 8, b"\x02\x01\x00",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", b"SSH-2.0-x\r\n",
        b"*1\r\n$4\r\nPING\r\n", b"\xfeSMB" + b"\x00" * 60,
        b"NTLMSSP\x00\x03\x00\x00\x00" + b"\x00" * 60,
        b"\xd4\xc3\xb2\xa1" + b"\x00" * 20,
        b"Salted__" + b"\x00" * 16,
        b"\x1f\x8b\x08\x00" + b"\x00" * 20,
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 20,
        b'{"a":' * 40 + b"1" + b"}" * 40,
        b"[" * 80 + b"]" * 80,
    ]
    seeds = _protocol_seeds()
    items.extend(seeds)
    for seed in seeds:
        if len(seed) > 2:
            for cut in (1, 2, len(seed) // 2, len(seed) - 1):
                if 0 < cut < len(seed):
                    items.append(seed[:cut])
        if seed:
            mutated = bytearray(seed)
            mutated[rng.randrange(len(mutated))] ^= 0xFF
            items.append(bytes(mutated))
            items.append(seed + b"\xff" * 4)
    for size in (1, 2, 3, 4, 5, 7, 8, 12, 16, 24, 32, 48, 64, 96, 128):
        for _ in range(2):
            items.append(bytes(rng.getrandbits(8) for _ in range(size)))
    seen: set[bytes] = set()
    unique: list[bytes] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return tuple(unique)


def _build_str_corpus() -> tuple[str, ...]:
    rng = random.Random(SEED + 1)
    items: list[str] = [
        "", " ", "\n", "\x00", "\ufffd", "a" * 2000,
        "{" * 80 + "}" * 80, "[" * 80,
        "rule a { strings: $a = /(/ condition: any of them }",
        "rule x { strings: $a = \"a\" condition: $a and ( }",
        "rule x : t { meta: description = \"x\" strings: $a = \"x\" "
        "condition: 999999999999999999999 of them }",
        "rule a\n{\n strings:\n  $a = /a/ nocase wide\n condition:\n  1 of them\n}\n",
        "1970-01-01T00:00:00Z INFO x: y=1",
        "a" * 5 + "\x00" + "b" * 5, "%ff%fe%00", "====",
        '{"rules": [{"name": "a", "pattern": "("}, '
        '{"name": 1, "patterns": [1, null]}]}',
        "a = b\n" * 300,
        "rule a { strings: $a = \"x\" wide condition: any of them }",
        "2024-12-02T14:00:01 ceph: Client operation, ClientID: client1, "
        "Operation: Read, Key: key_aaaa, Client IP: 192.168.1.10 ",
        "Dec  2 14:18:11 web01 sshd[1234]: Failed password for invalid user "
        "root from 10.0.0.5 port 5555 ssh2",
        '10.0.0.5 - - [02/Dec/2024:14:18:11 +0800] "GET / HTTP/1.1" 200 1',
        '{"timestamp":"2024-12-02T14:18:11Z","level":"error",'
        '"message":"boom","client":{"ip":"1.2.3.4"}}',
        "a,b,c\n1,2\n\"unterminated\n",
        "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.resp_h\n"
        "1700000000.0\tC1\t1.2.3.4\t5.6.7.8\n",
    ]
    alphabet = "abc{}[]()=:$\\\"' \n\t\x00\xff你,/*+-"
    for size in (1, 5, 30, 200, 1000):
        items.append("".join(rng.choice(alphabet) for _ in range(size)))
    return tuple(items)


BYTE_CORPUS = _build_byte_corpus()
STR_CORPUS = _build_str_corpus()

_WSHELL_RULE = webshell.rules_for("godzilla")[0]


def _byte_parsers():
    """(标签, 调用, 允许的异常类型) 列表；只调用 bytes 解析入口。"""
    return [
        ("codec.single_byte_xor_candidates",
         lambda x: codec.single_byte_xor_candidates(x, limit=8), ()),
        ("codec.xor", lambda x: codec.xor(x, b"key"), ()),
        ("crypto.md4", crypto.md4, ()),
        ("crypto.looks_printable", crypto.looks_printable, ()),
        ("crypto.load_rsa_private_key", crypto.load_rsa_private_key, ()),
        ("crypto.pkcs7_unpad", crypto.pkcs7_unpad, ()),
        ("crypto.aes_cbc_decrypt",
         lambda x: crypto.aes_cbc_decrypt(x, b"\x00" * 16, b"\x00" * 16), ()),
        ("crypto.aes_ecb_decrypt",
         lambda x: crypto.aes_ecb_decrypt(x, b"\x00" * 16), ()),
        ("crypto.aes_gcm_decrypt",
         lambda x: crypto.aes_gcm_decrypt(x, b"\x00" * 16, b"\x00" * 12,
                                          b"", 16), ()),
        ("crypto.rc4", lambda x: crypto.rc4(b"key", x), ()),
        ("crypto.aes_ctr_crypt",
         lambda x: crypto.aes_ctr_crypt(x, b"\x00" * 16, b"\x00" * 16), ()),
        ("entropy.shannon_entropy", entropy.shannon_entropy, ()),
        ("entropy.entropy_ratio", entropy.entropy_ratio, ()),
        ("entropy.classify", entropy.classify, ()),
        ("http2.huffman_decode", http2.huffman_decode, (ValueError,)),
        ("http2.HpackDecoder.decode",
         lambda x: http2.HpackDecoder().decode(x), (ValueError,)),
        ("http2.parse_frames", http2.parse_frames, ()),
        ("http2.parse_direction", http2.parse_direction, ()),
        ("http2.grpc_messages", http2.grpc_messages, ()),
        ("http2.protobuf_fields", http2.protobuf_fields, ()),
        ("http2.looks_like_http2", http2.looks_like_http2, ()),
        ("kerberos.read_tlv", kerberos.read_tlv, (kerberos.DerError,)),
        ("kerberos.parse_encrypted_part", kerberos.parse_encrypted_part, ()),
        ("kerberos.parse_as_rep", kerberos.parse_as_rep, ()),
        ("kerberos.parse_tgs_rep", kerberos.parse_tgs_rep, ()),
        ("kerberos.parse_as_req", kerberos.parse_as_req, ()),
        ("kerberos.parse_tgs_req", kerberos.parse_tgs_req, ()),
        ("kerberos.parse_krb_error", kerberos.parse_krb_error, ()),
        ("kerberos.parse_keytab", kerberos.parse_keytab, ()),
        ("kerberos.keytab_keys", kerberos.keytab_keys, ()),
        ("kerberos.parse_pac", kerberos.parse_pac, ()),
        ("kerberos.find_pac", kerberos.find_pac, ()),
        ("kerberos.aes_hmac_sha1_decrypt",
         lambda x: kerberos.aes_hmac_sha1_decrypt(b"\x00" * 16, 2, x), ()),
        ("kerberos.rc4_hmac_decrypt",
         lambda x: kerberos.rc4_hmac_decrypt(b"\x00" * 16, 2, x), ()),
        ("kerberos.decrypt_encrypted_part",
         lambda x: kerberos.decrypt_encrypted_part(
             {"etype": 18, "cipher": x}, b"\x00" * 16, 2), ()),
        ("ldap.parse_message", ldap.parse_message, (ldap.BerError,)),
        ("ldap.parse_messages", ldap.parse_messages, ()),
        ("ldap.looks_like_ldap", ldap.looks_like_ldap, ()),
        ("mail.parse_message", mail.parse_message, ()),
        ("mail.smtp_transcript", mail.smtp_transcript, ()),
        ("mail.imap_transcript", mail.imap_transcript, ()),
        ("mail.pop3_transcript", mail.pop3_transcript, ()),
        ("mail.mail_summary",
         lambda x: mail.mail_summary("smtp", x), ()),
        ("meterpreter.parse", meterpreter.parse, ()),
        ("meterpreter.looks_like_meterpreter",
         meterpreter.looks_like_meterpreter, ()),
        ("meterpreter_wire.iter_packets",
         lambda x: meterpreter_wire.iter_packets(x, None), ()),
        ("meterpreter_wire.looks_like_xor_meterpreter",
         meterpreter_wire.looks_like_xor_meterpreter, ()),
        ("meterpreter_wire.parse_stage_blob",
         meterpreter_wire.parse_stage_blob, ()),
        ("meterpreter_wire.wire_body_candidates",
         meterpreter_wire.wire_body_candidates, ()),
        ("meterpreter_wire.flag_strings",
         meterpreter_wire.flag_strings, ()),
        ("mongodb.decode_document",
         lambda x: mongodb.decode_document(x, 0, 0), (mongodb.BsonError,)),
        ("mongodb.parse_stream", mongodb.parse_stream, ()),
        ("mongodb.iter_strings", lambda x: list(mongodb.iter_strings(x)), ()),
        ("mongodb.sensitive_tokens",
         lambda x: mongodb.sensitive_tokens(x), ()),
        ("mysql.iter_packets", lambda x: list(mysql.iter_packets(x)), ()),
        ("mysql.parse_handshake", mysql.parse_handshake, ()),
        ("mysql.parse_handshake_response",
         mysql.parse_handshake_response, ()),
        ("mysql.parse_ok", mysql.parse_ok, ()),
        ("mysql.parse_err", mysql.parse_err, ()),
        ("mysql.parse_eof", mysql.parse_eof, ()),
        ("mysql.parse_column_definition",
         mysql.parse_column_definition, ()),
        ("mysql.parse_local_infile_request",
         mysql.parse_local_infile_request, ()),
        ("mysql.load_data_chunks",
         lambda x: mysql.load_data_chunks([x]), ()),
        ("mysql.read_lenenc_int",
         lambda x: mysql.read_lenenc_int(x, 0), ()),
        ("mysql.decode_text_row",
         lambda x: mysql.decode_text_row(x, ["a", "b"]), ()),
        ("ntlmcrack.verify_ntlmv2",
         lambda x: ntlmcrack.verify_ntlmv2(
             b"\x00" * 16, b"\x00" * 8, x, "u", "d"), ()),
        ("ntlmcrack.verify_ntlmv1",
         lambda x: ntlmcrack.verify_ntlmv1(
             b"\x00" * 16, b"\x00" * 8, x), ()),
        ("openssl_enc.decode_base64_candidates",
         openssl_enc.decode_base64_candidates, ()),
        ("openssl_enc.detect_envelope", openssl_enc.detect_envelope, ()),
        ("openssl_enc.classify_payload", openssl_enc.classify_payload, ()),
        ("openssl_enc.decrypt_bytes",
         lambda x: openssl_enc.decrypt_bytes(
             x, b"\x00" * 32, b"\x00" * 16), ()),
        ("payload_bin.detect_magic", payload_bin.detect_magic, ()),
        ("payload_bin.profile", payload_bin.profile, ()),
        ("payload_bin.strip_layers", payload_bin.strip_layers, ()),
        ("payload_bin.mine_passwords", payload_bin.mine_passwords, ()),
        ("payload_bin.extract_content", payload_bin.extract_content, ()),
        ("payload_bin.analyse_payload",
         lambda x: payload_bin.analyse_payload(x, "x.bin"), ()),
        ("pcap.to_text", pcap.to_text, ()),
        ("pcap.printable_ratio", pcap.printable_ratio, ()),
        ("pcap.file_magic_bytes", pcap.file_magic_bytes, ()),
        ("postgres.decode_binary",
         lambda x: postgres.decode_binary(x, 25), ()),
        ("postgres.parse_stream",
         lambda x: postgres.parse_stream(x, None, ""), ()),
        ("protocol_detect.detect_protocol",
         protocol_detect.detect_protocol, ()),
        ("protocol_detect.detect_protocol_scored",
         protocol_detect.detect_protocol_scored, ()),
        ("protocol_detect.detect_redis", protocol_detect.detect_redis, ()),
        ("protocol_detect.detect_mongodb",
         protocol_detect.detect_mongodb, ()),
        ("protocol_detect.detect_postgres",
         protocol_detect.detect_postgres, ()),
        ("protocol_detect.detect_ldap", protocol_detect.detect_ldap, ()),
        ("protocol_detect.detect_smb2", protocol_detect.detect_smb2, ()),
        ("protocol_detect.detect_http2", protocol_detect.detect_http2, ()),
        ("quicinit.parse_long_header", quicinit.parse_long_header, ()),
        ("quicinit.decrypt_initial", quicinit.decrypt_initial, ()),
        ("quicinit.crypto_frames", quicinit.crypto_frames, ()),
        ("quicinit.parse_version_negotiation",
         quicinit.parse_version_negotiation, ()),
        ("quicinit.verify_retry",
         lambda x: quicinit.verify_retry(x, b"\x00" * 8), ()),
        ("quicinit.initial_forensics", quicinit.initial_forensics, ()),
        ("redis.parse_messages", redis.parse_messages, ()),
        ("sliver_c2.chacha20_poly1305_decrypt",
         lambda x: sliver_c2.chacha20_poly1305_decrypt(
             x, b"\x00" * 32, b""), ()),
        ("sliver_c2.decrypt_session",
         lambda x: sliver_c2.decrypt_session(x, b"\x00" * 32), ()),
        ("sliver_c2.decode_body_candidates",
         sliver_c2.decode_body_candidates, ()),
        ("sliver_c2.parse_envelope", sliver_c2.parse_envelope, ()),
        ("sliver_c2.classify_key_exchange",
         sliver_c2.classify_key_exchange, ()),
        ("sliver_c2.sliver_summary", sliver_c2.sliver_summary, ()),
        ("smb.iter_nbss", lambda x: list(smb.iter_nbss(x)), ()),
        ("smb.ntlm_type3", smb.ntlm_type3, ()),
        ("smb.find_ntlm_type3", smb.find_ntlm_type3, ()),
        ("smb.parse_packet", smb.parse_packet, ()),
        ("smb.parse_messages", smb.parse_messages, ()),
        ("ssh.parse_banner", ssh.parse_banner, ()),
        ("ssh.parse_kexinit", ssh.parse_kexinit, ()),
        ("ssh.parse_userauth_request", ssh.parse_userauth_request, ()),
        ("ssh.parse_stream", ssh.parse_stream, ()),
        ("ssh.looks_like_ssh", ssh.looks_like_ssh, ()),
        ("tlsdeep.certificate_spki", tlsdeep.certificate_spki, ()),
        ("tlsdeep.certificate_info", tlsdeep.certificate_info, ()),
        ("tlsdeep.parse_client_hello", tlsdeep.parse_client_hello, ()),
        ("tlsdeep.parse_server_hello", tlsdeep.parse_server_hello, ()),
        ("tlsdeep.quic_initial_crypto", tlsdeep.quic_initial_crypto, ()),
        ("tlsdeep.quic_initial_fingerprints",
         lambda x: tlsdeep.quic_initial_fingerprints([x]), ()),
        ("webshell.parse_java_class", webshell.parse_java_class, ()),
        ("webshell.analyze_java_class", webshell.analyze_java_class, ()),
        ("webshell.decrypt_candidates",
         lambda x: webshell.decrypt_candidates(
             x, [("k", b"k" * 16)], _WSHELL_RULE), ()),
        ("websocket.strip_http_handshake",
         websocket.strip_http_handshake, ()),
        ("websocket.parse_frames", websocket.parse_frames, ()),
        ("websocket.parse_messages", websocket.parse_messages, ()),
        ("websocket.looks_like_frame", websocket.looks_like_frame, ()),
        ("websocket.inflate_message", websocket.inflate_message, ()),
        ("wifi.ccmp_decrypt_frame",
         lambda x: wifi.ccmp_decrypt_frame(b"\x00" * 16, x), ()),
        ("wifi.parse_dot11_header", wifi.parse_dot11_header, ()),
        ("c2ext.parse_stage_blob", c2ext.parse_stage_blob, ()),
        ("c2ext.looks_like_xor_meterpreter",
         c2ext.looks_like_xor_meterpreter, ()),
        ("c2ext.parse_protobuf_fields",
         c2ext.parse_protobuf_fields, ()),
        ("c2ext.parse_dns_message", c2ext.parse_dns_message, ()),
        ("c2ext.sliver_mtls_cert_profile",
         c2ext.sliver_mtls_cert_profile, ()),
        ("c2ext.looks_like_sliver_mtls_cert",
         c2ext.looks_like_sliver_mtls_cert, ()),
        ("c2ext.iter_packets",
         lambda x: list(c2ext.iter_packets(x, None)), ()),
    ]


def _str_parsers():
    """(标签, 调用, 允许的异常类型) 列表；只调用 str 解析入口。"""
    return [
        ("codec.b64decode_text", codec.b64decode_text, ()),
        ("codec.b32decode_text", codec.b32decode_text, ()),
        ("codec.hexdecode_text", codec.hexdecode_text, ()),
        ("codec.urldecode_text", codec.urldecode_text, ()),
        ("codec.gbk_text", codec.gbk_text, ()),
        ("codec.rot13", codec.rot13, ()),
        ("codec.find_flags", codec.find_flags, ()),
        ("codec.find_flag_candidates", codec.find_flag_candidates, ()),
        ("codec.classify_flag", codec.classify_flag, ()),
        ("codec.before_ok", codec.before_ok, ()),
        ("codec.decode_chain", codec.decode_chain, ()),
        ("codec.extract_hex_strings", codec.extract_hex_strings, ()),
        ("codec.from_hex", codec.from_hex, ()),
        ("crypto.try_base64", crypto.try_base64, ()),
        ("crypto.nt_hash", crypto.nt_hash, ()),
        ("evidence.parse_timestamp", evidence.parse_timestamp, ()),
        ("evidence.extract_ips", evidence.extract_ips, ()),
        ("evidence.extract_ports", evidence.extract_ports, ()),
        ("evidence.parse_suricata_eve", evidence.parse_suricata_eve, ()),
        ("evidence.parse_zeek", evidence.parse_zeek, ()),
        ("evidence.detect_format", evidence.detect_format, ()),
        ("evidence.parse_events", evidence.parse_events, ()),
        ("logfile.parse_text", logfile.parse_text, ()),
        ("logfile.detect_format",
         lambda x: logfile.detect_format(x.splitlines()), ()),
        ("logfile.parse_time", logfile.parse_time, ()),
        ("logfile.norm_key", logfile.norm_key, ()),
        ("logfile.extract_ips", logfile.extract_ips, ()),
        ("logfile.level_from_text", logfile.level_from_text, ()),
        ("ntlmcrack.normalize_account", ntlmcrack.normalize_account, ()),
        ("ntlmcrack.nt_hash_from_hex", ntlmcrack.nt_hash_from_hex, ()),
        ("openssl_enc.parse_cipher", openssl_enc.parse_cipher, ()),
        ("pcap.hex_to_bytes", pcap.hex_to_bytes, ()),
        ("pcap.payload_text", pcap.payload_text, ()),
        ("rules.parse_yara", rules.parse_yara, ()),
        ("rules.parse_line_rules", rules.parse_line_rules, ()),
        ("rules.parse_json", rules.parse_json, ()),
        ("rules.parse_rules", rules.parse_rules, ()),
        ("rules.parse_rules_json",
         lambda x: rules.parse_rules(x, ".json"), ()),
        ("rules.match_text",
         lambda x: rules.match_text(rules.parse_rules(x), x), ()),
        ("rules.snippet", lambda x: rules.snippet(x, None), ()),
        ("tunnel.decode_chunk", tunnel.decode_chunk, ()),
        ("tunnel.decode_assembled", tunnel.decode_assembled, ()),
        ("tunnel.parse_sequence", tunnel.parse_sequence, ()),
        ("tunnel.find_flags", tunnel.find_flags, ()),
        ("tunnel.find_flags_loose", tunnel.find_flags_loose, ()),
        ("tunnel.canonical_flag", tunnel.canonical_flag, ()),
        ("webshell.rules_for", webshell.rules_for, ()),
        ("webshell.restore_output", webshell.restore_output, ()),
        ("wifi.normalize_mac", wifi.normalize_mac, ()),
        ("wifi.mac_colon", wifi.mac_colon, ()),
        ("wifi.normalize_pmkid", wifi.normalize_pmkid, ()),
        ("wifi.ssid_text", wifi.ssid_text, ()),
        ("wifi.parse_pmkid_kde", wifi.parse_pmkid_kde, ()),
        ("wifi.sae_akms", wifi.sae_akms, ()),
        ("c2ext.checksum8", c2ext.checksum8, ()),
        ("c2ext.meterpreter_stage_uri",
         c2ext.meterpreter_stage_uri, ()),
        ("c2ext.classify_sliver_uri", c2ext.classify_sliver_uri, ()),
        ("c2ext.sliver_base32_decode", c2ext.sliver_base32_decode, ()),
        ("c2ext.sliver_base58_decode", c2ext.sliver_base58_decode, ()),
        ("c2ext.decode_sliver_dns_subdomain",
         c2ext.decode_sliver_dns_subdomain, ()),
    ]


BYTE_PARSERS = _byte_parsers()
STR_PARSERS = _str_parsers()
FUZZ_CASE_COUNT = (len(BYTE_PARSERS) * len(BYTE_CORPUS)
                   + len(STR_PARSERS) * len(STR_CORPUS))
PARSER_COUNT = len(BYTE_PARSERS) + len(STR_PARSERS)


class FuzzCorpusTest(unittest.TestCase):
    """确定性语料 fuzz：顶层解析入口不得抛出未处理异常。"""

    def _run(self, parsers, corpus):
        for label, fn, expected in parsers:
            for value in corpus:
                try:
                    fn(value)
                except Exception as exc:  # noqa: BLE001
                    if expected and isinstance(exc, expected):
                        continue
                    preview = value[:48] if isinstance(value, bytes) else value[:48]
                    self.fail(f"{label} 在输入 {preview!r} 上抛出未处理异常 "
                              f"{type(exc).__name__}: {exc}")

    def test_byte_parsers(self):
        self._run(BYTE_PARSERS, BYTE_CORPUS)

    def test_string_parsers(self):
        self._run(STR_PARSERS, STR_CORPUS)

    def test_corpus_size_guard(self):
        self.assertGreaterEqual(PARSER_COUNT, 120)
        self.assertGreaterEqual(FUZZ_CASE_COUNT, 5000)


class MalformedRowsTest(unittest.TestCase):
    """tshark 行/字段畸形时的防御性行为。"""

    def test_tunnel_rows(self):
        rows = [
            None, 123, "x", {}, [], [None], ["1"],
            ["1", None], ["1", 5, "x"],
            ["1", "a" * 2000 + ".example.com", "1e309"],
            ["1", "abc.example.com", "nan"],
            ["1", "10.0.0.1", "10.0.0.2", "8", "1", None],
            ["1", "10.0.0.1", "10.0.0.2", "8", "1", "zz"],
            ["1", "10.0.0.1", "10.0.0.2", "8", "1", "41" * 10, "inf"],
        ]
        for row in rows:
            for fn in (tunnel.analyse_dns, tunnel.analyse_icmp):
                result = fn([row])
                self.assertIn("decoded", result)
        self.assertEqual(tunnel.group_sessions([("a",), "x", (), None]), {})
        for entries in ([("a", "b.example.com")], [("a", "b", "c")]):
            self.assertTrue(tunnel.group_sessions(entries))

    def test_stream_rows(self):
        rows = [
            None, 123, "x", {}, [], [None], ["1"], [""],
            ["1", 5, "a", 1, "b", 2, "0", "4142"],
            ["2", "6", "c", 3, "d", 4, "0", "4344"],
            ["3", None, None, None, None, None, None, None],
        ]
        streams = stream.reassemble_rows(rows)
        self.assertEqual(len(streams), 2)
        for item in streams:
            self.assertIn(item.frame_at(0), ("", "1", "2"))
            self.assertIn(item.frame_at(None), ("", "1", "2"))
            self.assertIn(item.frame_at("x"), ("", "1", "2"))
            self.assertIn(item.frame_at(10 ** 9), ("", "1", "2"))
        self.assertEqual(stream.reassemble_rows(rows, max_stream_bytes=None,
                                                max_total_bytes="x"), streams)

    def test_tlsdeep_rows(self):
        self.assertEqual(tlsdeep.key_update_rows([123, None, [None]]), [])
        self.assertTrue(tlsdeep.key_update_rows([["1", "a", "1", "b", "2"]]))
        rows = [
            123, None, [None],
            ["1", "0", "a", "1", "b", "2", "1", "d", "s", "0", "",
             "x", "h3", "c", "1e309"],
            ["1", "0", "a", "1", "b", "2", "1", "d", "s", "0", "",
             "x", "h3", "c", "nan"],
        ]
        connections = tlsdeep.quic_connections(rows)
        self.assertEqual(len(connections), 1)
        self.assertEqual(connections[0]["bytes"], 0)

    def test_evidence_correlate_unhashable_ports(self):
        events = [
            {"src_ip": "1.2.3.4", "dst_ip": "5.6.7.8",
             "src_port": [], "dst_port": {}, "epoch": 1577836800.0},
            {"src_ip": ["x"], "src_port": 80, "dst_port": None},
            None, "bad", 5,
        ]
        findings = [
            {"summary": "1.2.3.4 -> 5.6.7.8:80",
             "ips": ["1.2.3.4", "5.6.7.8"], "ports": [80],
             "time": "2020-01-01T00:00:00Z"},
            None, "bad",
        ]
        pairs = evidence.correlate(events, findings)
        self.assertIsInstance(pairs, list)

    def test_wifi_eapol_malformed_values(self):
        message = wifi.eapol_from_values({
            "wlan.bssid": 5,
            "wlan_rsna_eapol.keydes.key_info": 0x0080,
            "wlan_rsna_eapol.keydes.nonce": ["x"],
            "frame.time_relative": "nan",
        })
        self.assertIsNotNone(message)
        self.assertEqual(message.bssid, "")
        self.assertEqual(message.nonce, b"")
        message = wifi.eapol_from_values({
            "wlan.bssid": 5,
            "wlan_rsna_eapol.keydes.key_info": 0x0080,
            "frame.number": 7,
            "frame.time_relative": "1e309",
        })
        self.assertIsNotNone(message)
        self.assertEqual(message.frame, "7")

    def test_ssh_failure_counts_malformed_events(self):
        events = [
            None, "x", {},
            {"kind": "failure", "user": ["x"]},
            {"kind": "failure", "user": "root"},
        ]
        counts = ssh.failure_counts(events)
        self.assertEqual(counts.get("root"), 1)
        self.assertEqual(sum(counts.values()), 2)


class WifiPcapRegressionTest(unittest.TestCase):
    """wifi.py 的 Path 缺失修复与截断 pcap / CCMP 边界。"""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_read_pcap_roundtrip(self):
        path = self.dir / "x.pcap"
        wifi.write_pcap(path, [(1.5, b"abcd")])
        packets, linktype = wifi.read_pcap(path)
        self.assertEqual(linktype, wifi.LINKTYPE_ETHERNET)
        self.assertEqual(packets, [(1.5, b"abcd")])

    def test_truncated_pcap_behavior(self):
        path = self.dir / "full.pcap"
        wifi.write_pcap(path, [(1700000000.0, b"abcd")])
        blob = path.read_bytes()
        for cut in range(len(blob) + 1):
            target = self.dir / "cut.pcap"
            target.write_bytes(blob[:cut])
            if cut < 24:
                with self.assertRaises(ValueError):
                    wifi.read_pcap(target)
                continue
            packets, linktype = wifi.read_pcap(target)
            self.assertEqual(linktype, 1)
            if cut < len(blob):
                self.assertEqual(packets, [])
            else:
                self.assertEqual(packets, [(1700000000.0, b"abcd")])

    def test_big_endian_and_nanosecond_pcap(self):
        header = struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
        record = struct.pack(">IIII", 10, 500000, 4, 4) + b"wxyz"
        path = self.dir / "be.pcap"
        path.write_bytes(header + record)
        packets, linktype = wifi.read_pcap(path)
        self.assertEqual(linktype, 1)
        self.assertEqual(packets, [(10.5, b"wxyz")])
        nano = struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, 65535, 1)
        path.write_bytes(nano + struct.pack("<IIII", 1, 500, 2, 2) + b"hi")
        packets, _ = wifi.read_pcap(path)
        self.assertEqual(packets, [(1.0000005, b"hi")])

    def test_bad_magic_and_short_header(self):
        path = self.dir / "bad.pcap"
        path.write_bytes(b"NOPE" + b"\x00" * 20)
        with self.assertRaises(ValueError):
            wifi.read_pcap(path)
        path.write_bytes(b"\xd4\xc3")
        with self.assertRaises(ValueError):
            wifi.read_pcap(path)

    def test_ccmp_invalid_tk_returns_none(self):
        fc = 0x4008
        header = bytes([fc & 0xFF, fc >> 8, 0, 0]) + bytes.fromhex(
            "020000000100020000000200aabbccddeeff1000")
        frame = header + b"\x00" * 8 + b"\x00" * 16
        for tk in (b"", b"k", b"k" * 15):
            self.assertIsNone(wifi.ccmp_decrypt_frame(tk, frame))
            self.assertEqual(wifi.decrypt_frames(tk, [["1", frame.hex(), "1"]]), [])

    def test_string_helpers_wrong_types(self):
        self.assertEqual(wifi.normalize_mac(5), "")
        self.assertEqual(wifi.normalize_pmkid(None), "")
        self.assertEqual(wifi.parse_pmkid_kde(5), [])
        self.assertEqual(wifi.sae_akms(5), [])


class PcapHelpersRegressionTest(unittest.TestCase):
    """fnet/utils/pcap.py 对截断/非法输入有明确返回值。"""

    def test_hex_to_bytes_malformed(self):
        self.assertEqual(pcap.hex_to_bytes("0x"), b"")
        self.assertEqual(pcap.hex_to_bytes("abc"), b"")
        self.assertEqual(pcap.hex_to_bytes("zz"), b"")
        self.assertEqual(pcap.hex_to_bytes(None), b"")
        self.assertEqual(pcap.hex_to_bytes("4:1"), b"A")
        self.assertEqual(pcap.hex_to_bytes("0x1301,0xc02f"), b"\x13\x01\xc0\x2f")

    def test_truncated_magic_and_text(self):
        self.assertEqual(pcap.file_magic_bytes(b""), "binary")
        self.assertEqual(pcap.file_magic_bytes(b"\x89PNG"), "binary")
        self.assertEqual(
            pcap.file_magic_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 8),
            "PNG image")
        self.assertEqual(pcap.to_text(b"\xff\xfe"), "\xff\xfe")
        self.assertEqual(pcap.printable_ratio(b""), 0.0)
        self.assertGreater(pcap.printable_ratio(b"hello"), 0.9)


class CodecFromHexRegressionTest(unittest.TestCase):
    def test_invalid_hex_returns_empty(self):
        for value in ("zz", "0", "0x", "\x00", None, 5, [], b"4142"):
            self.assertEqual(codec.from_hex(value), b"")
        self.assertEqual(codec.from_hex("0x41"), b"A")
        self.assertEqual(codec.from_hex("66 6c:61,67"), b"flag")


class RulesRobustnessRegressionTest(unittest.TestCase):
    def test_parse_json_malformed_field_types(self):
        cases = [
            ('{"rules":[{"name":"a","pattern":"x","count":"bad"}]}', 1),
            ('{"rules":[{"name":"a","pattern":"x","count":[1]}]}', 1),
            ('{"rules":[{"name":"a","pattern":"x","count":1e309}]}', 1),
            ('{"rules":[{"name":"a","pattern":"x","count":-5}]}', -5),
        ]
        for text, count in cases:
            parsed = rules.parse_json(text)
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0].count, count)
        parsed = rules.parse_json(
            '{"rules":[{"name":"a","pattern":"x","tags":5}]}')
        self.assertEqual(parsed[0].tags, [])
        parsed = rules.parse_json(
            '{"rules":[{"name":"a","pattern":"x","tags":"abc"}]}')
        self.assertEqual(parsed[0].tags, ["abc"])
        parsed = rules.parse_json(
            '{"rules":[{"name":"a","patterns":[null, 5, {"x": 1}]}]}')
        self.assertEqual(len(parsed), 1)

    def test_deep_json_and_regex_do_not_raise(self):
        deep = _deep_json()
        self.assertEqual(rules.parse_json(deep), [])
        self.assertEqual(rules.parse_rules(deep), [])
        deep_regex = "(" * 600 + "x" + ")" * 600
        self.assertIsInstance(rules.parse_line_rules(deep_regex), list)
        yara = ("rule deep\n{\n strings:\n  $a = /" + deep_regex
                + "/\n condition:\n  any of them\n}\n")
        self.assertIsInstance(rules.parse_yara(yara), list)
        self.assertIsInstance(rules.parse_rules(yara), list)

    def test_nested_set_regex_does_not_leak_warning(self):
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            rules.parse_line_rules("[" * 80)
            rules.parse_line_rules("a" * 26 + "[a-" + "b" * 10)
        self.assertEqual(caught, [])

    def test_malformed_yara_subset(self):
        texts = [
            "rule a { strings: $a = \"x\" condition: any of them }",
            "rule a {", "rule {", "rule a { strings: condition: }",
            "rule a\n{\n strings:\n  $a = /[/\n condition:\n  any of them\n}\n",
            "rule a\n{\n strings:\n  $a = \"x\"\n condition:\n"
            "  999999999999999999999 of them\n}\n",
            "rule a\n{\n strings:\n  $a = \"x\"\n condition:\n"
            "  $a and ($a or )\n}\n",
            "rule a\n{\n strings:\n  $a = /x/\n condition:\n"
            "  " + "(" * 400 + "$a" + ")" * 400 + "\n}\n",
        ]
        for text in texts:
            parsed = rules.parse_rules(text)
            self.assertIsInstance(parsed, list)
            self.assertIsInstance(rules.match_text(parsed, text), list)


class LogfileRobustnessRegressionTest(unittest.TestCase):
    def test_wrong_input_types(self):
        for value in (123, 4.5, None, b"hello\n", ["a"], {"a": 1}):
            parsed = logfile.parse_text(value)
            self.assertIsInstance(parsed.records, list)

    def test_deep_json_line(self):
        deep = _deep_json()
        parsed = logfile.parse_text(deep + "\n", "app.jsonl")
        self.assertIsInstance(parsed.records, list)
        self.assertEqual(logfile.detect_format([deep]), "plain")
        parsed = logfile.parse_text("{\"a\":1}\n" + deep + "\n", "app.jsonl")
        self.assertIsInstance(parsed.records, list)

    def test_malformed_log_lines(self):
        lines = [
            "Dec  2 14:18:11 web01 sshd[1234]: Failed password for",
            "10.0.0.5 - - [99/Jan/9999:99:99:99 +9999] \"GET / HTTP/1.1\" 999 1",
            "2024-12-02T14:00:01 ceph: ClientID: client1, Key: ",
            "2024-12-02 14:00:00 " + "k: v, " * 500,
            "2024-12-02 14:00:00 " + "a=b " * 500,
            "1970-01-01T00:00:00+99:99 INFO x: y=1",
            "9999999999999999999999999999999999999 x",
            "\x00\x01\xff" * 20,
        ]
        for name in ("misc.log", "access.log", "app.jsonl", "events.csv",
                     "events.tsv", "audit.log"):
            parsed = logfile.parse_text("\n".join(lines) + "\n", name)
            self.assertIsInstance(parsed.records, list)
        csv_text = "a,b,c\n1,2\n\"unterminated\n" + "x" * 5000 + "\n"
        parsed = logfile.parse_text(csv_text, "events.csv")
        self.assertIsInstance(parsed.records, list)
        self.assertEqual(parsed.format, "csv")


class EvidenceRobustnessRegressionTest(unittest.TestCase):
    def test_deep_json_lines(self):
        deep = _deep_json()
        self.assertEqual(evidence.parse_suricata_eve(deep), [])
        self.assertEqual(evidence.parse_zeek(deep), [])
        self.assertIsNone(evidence.detect_format(deep))
        self.assertEqual(evidence.parse_events(deep), [])

    def test_severity_infinity_and_bad_types(self):
        text = ('{"timestamp":"2020-01-01T00:00:00Z","event_type":"alert",'
                '"alert":{"severity":1e309}}\n')
        events = evidence.parse_suricata_eve(text)
        self.assertEqual(len(events), 1)
        self.assertIsNone(events[0]["severity"])
        text = ('{"timestamp":{"a":1},"event_type":["x"],"src_ip":{"a":1},'
                '"src_port":[],"dest_port":{}}\n')
        self.assertEqual(len(evidence.parse_suricata_eve(text)), 1)


class KerberosDecryptRegressionTest(unittest.TestCase):
    def test_bad_key_reports_error_instead_of_raising(self):
        for key in (b"", b"\x01", b"\x01" * 15, b"\x01" * 17):
            result = kerberos.decrypt_encrypted_part(
                {"etype": 18, "cipher": b"\x00" * 40}, key, 2)
            self.assertFalse(result["ok"])
            self.assertFalse(result["checksum_ok"])
            self.assertEqual(result["plaintext"], b"")
            self.assertIn("decrypt failed", result["error"])
        result = kerberos.decrypt_encrypted_part(
            {"etype": 18, "cipher": b"\x00" * 40}, b"", 2)
        self.assertFalse(result["ok"])
        result = kerberos.decrypt_encrypted_part(None, b"\x00" * 16, 2)
        self.assertFalse(result["ok"])


class QuicinitRobustnessRegressionTest(unittest.TestCase):
    def test_reassemble_crypto_bounds_and_malformed_chunks(self):
        self.assertEqual(
            quicinit.reassemble_crypto([(10 ** 12, b"x")]), b"")
        self.assertEqual(
            quicinit.reassemble_crypto(
                [(quicinit.MAX_CRYPTO_STREAM, b"x")]), b"")
        self.assertEqual(
            quicinit.reassemble_crypto([(5, b"abc")]), b"\x00" * 5 + b"abc")
        bounded = quicinit.reassemble_crypto(
            [(quicinit.MAX_CRYPTO_STREAM - 2, b"xyz")])
        self.assertLessEqual(len(bounded), quicinit.MAX_CRYPTO_STREAM)
        self.assertEqual(
            quicinit.reassemble_crypto(
                [(None, b"x"), (1,), (2, None), (3, 5), (-1, b"x"),
                 ("bad", b"x")]), b"")

    def test_initial_forensics_single_bytes_and_malformed_items(self):
        result = quicinit.initial_forensics(b"\xc0\x00\x00\x00\x01")
        self.assertIn("connections", result)
        self.assertEqual(result["packets_seen"], 0)
        for packets in ([123], [(1,)], [None], [("x", None)],
                        [(1, b"\xc0\x00\x00\x00\x01")], 5):
            result = quicinit.initial_forensics(packets)
            self.assertIn("connections", result)

    def test_crypto_frames_truncated(self):
        for data in (b"", b"\x06", b"\x06\xff" * 4, b"\x02\x00\x00\x00"):
            self.assertIsInstance(quicinit.crypto_frames(data), list)


class TlsdeepRobustnessRegressionTest(unittest.TestCase):
    def _deep_cert(self) -> bytes:
        inner = _tlv(0x06, b"\x2a\x03\x04")
        for _ in range(1200):
            inner = _tlv(0x30, inner)
        tbs = (inner + _tlv(0x30, b"") + _tlv(0x30, b"") + _tlv(0x30, b"")
               + _tlv(0x30, b"") + _tlv(0x30, b""))
        return _tlv(0x30, _tlv(0x30, tbs) + _tlv(0x30, b"")
                    + _tlv(0x03, b"\x00"))

    def test_certificate_info_deep_der(self):
        info = tlsdeep.certificate_info(self._deep_cert())
        self.assertIsInstance(info, dict)
        self.assertIn("subject", info)
        self.assertIsInstance(tlsdeep.certificate_spki(self._deep_cert()),
                              (bytes, type(None)))

    def test_quic_initial_fingerprints_malformed(self):
        self.assertEqual(tlsdeep.quic_initial_fingerprints(b"\x00"), [])
        self.assertEqual(tlsdeep.quic_initial_fingerprints([(1,), None, 123]),
                         [])
        self.assertEqual(tlsdeep.quic_initial_fingerprints(
            [b"\xc0\x00\x00\x00\x01" + b"\x00" * 30]), [])


class TunnelRobustnessRegressionTest(unittest.TestCase):
    def test_group_sessions_short_entries(self):
        self.assertEqual(tunnel.group_sessions([("a",), "x", (), None]), {})
        groups = tunnel.group_sessions([("a", "x.example.com"),
                                        ("b", "y.example.com")])
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups["example.com"]), 2)

    def test_reassemble_bounded_missing(self):
        result = tunnel.reassemble(
            [tunnel.Chunk(index=1, total=10 ** 9, data=b"x")])
        self.assertLessEqual(len(result["missing"]), tunnel.MAX_MISSING)
        self.assertFalse(result["complete"])
        self.assertEqual(result["data"], b"x")

    def test_reassemble_malformed_chunks(self):
        result = tunnel.reassemble([
            {"index": "x", "data": "str"},
            {"index": 1, "total": "bad", "data": b"ok"},
            {"index": 2, "data": None},
            None,
        ])
        self.assertEqual(result["data"], b"okstr")
        self.assertTrue(result["complete"])
        huge_time = tunnel.reassemble(
            [{"index": 0, "time": 10 ** 400, "data": b"a"}])
        self.assertEqual(huge_time["data"], b"a")

    def test_channels_non_finite_values(self):
        self.assertFalse(
            tunnel.length_channel([float("inf")] * 10)["channel"])
        self.assertFalse(
            tunnel.timing_channel([float("inf")] * 30)["channel"])
        self.assertFalse(
            tunnel.timing_channel([float("nan")] * 30)["channel"])
        self.assertIsInstance(tunnel.length_channel([1, 2, 3]), dict)


class WebshellRobustnessRegressionTest(unittest.TestCase):
    def test_decrypt_candidates_bad_aes_key(self):
        rule = webshell.rules_for("godzilla")[0]
        blob = base64.b64encode(b"\x00" * 32)
        self.assertEqual(
            webshell.decrypt_candidates(blob, [("bad", b"k")], rule), [])
        self.assertEqual(
            webshell.decrypt_candidates(blob, [("empty", b"")], rule), [])
        self.assertEqual(
            webshell.decrypt_candidates(blob, [("bad", "not-bytes")], rule), [])


if __name__ == "__main__":
    unittest.main()
