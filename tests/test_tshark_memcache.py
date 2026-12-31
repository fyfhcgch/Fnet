"""单任务 tshark 内存缓存与协议前置短路的回归测试。

覆盖：
* 命中内存缓存减少 tshark 子进程调用，且不写磁盘缓存（``tshark_cache=0``）；
* 不同抓包/字段/filter/extra/文件内容与不同任务实例互不串用；
* 内存缓存线程安全、LRU/字节/条目上限与超大结果跳过；
* 取消、失败、异常路径不返回旧结果也不污染缓存；
* 协议前置短路只跳过可证明为空的查询，结果集与不短路一致。
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from fnet.app import build
from fnet.config import Config
from fnet.features.common import tshark_rows
from fnet.features.registry import FeatureContext
from fnet.tools import runner
from fnet.tools.runner import (
    TShark, TSharkMemoryCache, _parse_protocol_hierarchy,
    _parse_display_filter, protocol_label,
)
from fnet.features import protocols as protocols_feature

DATA = Path(__file__).resolve().parent / "data"
TSHARK = runner.find_tool("tshark", "")


def _touch_pcap(directory: Path, name: str = "capture.pcap",
                content: bytes = b"\xd4\xc3\xb2\xa1" + b"\x00" * 20) -> Path:
    path = directory / name
    path.write_bytes(content)
    return path


class _CaptureLog:
    def __init__(self) -> None:
        self.lines: list[tuple[str, str]] = []

    def log(self, text: str, level: str = "info") -> None:
        self.lines.append((level, text))

    def debug(self, text: str) -> None:
        self.log(text, "debug")

    def info(self, text: str) -> None:
        self.log(text, "info")

    def warn(self, text: str) -> None:
        self.log(text, "warn")

    def text(self) -> str:
        return "\n".join(text for _level, text in self.lines)


class TSharkMemoryCacheUnitTest(unittest.TestCase):
    def test_lru_eviction_and_entry_cap(self):
        cache = TSharkMemoryCache(max_bytes=10_000, max_entries=2)
        self.assertTrue(cache.put("a", [["1"]]))
        self.assertTrue(cache.put("b", [["2"]]))
        # 访问 a 使其变为最近使用，再插入 c 应淘汰 b。
        self.assertIsNotNone(cache.get("a"))
        self.assertTrue(cache.put("c", [["3"]]))
        self.assertIsNotNone(cache.get("a"))
        self.assertIsNone(cache.get("b"))
        self.assertIsNotNone(cache.get("c"))
        stats = cache.stats()
        self.assertEqual(stats["entries"], 2)
        self.assertEqual(stats["evictions"], 1)
        self.assertEqual(stats["hits"], 3)
        self.assertEqual(stats["misses"], 1)

    def test_byte_cap_and_oversized_entry_skipped(self):
        cache = TSharkMemoryCache(max_bytes=400, max_entries=10)
        big = [["x" * 500]]
        self.assertFalse(cache.put("big", big))
        self.assertIsNone(cache.get("big"))
        self.assertEqual(cache.stats()["skipped"], 1)
        self.assertEqual(cache.stats()["bytes"], 0)
        self.assertTrue(cache.put("small1", [["a" * 40]]))
        self.assertTrue(cache.put("small2", [["b" * 40]]))
        while cache.stats()["bytes"] > cache.max_bytes:
            self.fail("内存缓存超出字节上限")
        self.assertTrue(cache.put("small3", [["c" * 40]]))
        self.assertLessEqual(cache.stats()["bytes"], 400)
        self.assertLessEqual(cache.stats()["entries"], 10)

    def test_zero_limits_disable_row_cache(self):
        cache = TSharkMemoryCache(max_bytes=0, max_entries=0)
        self.assertFalse(cache.put("a", [["1"]]))
        self.assertIsNone(cache.get("a"))
        self.assertEqual(cache.stats()["skipped"], 1)

    def test_protocol_cache_is_bounded_and_clearable(self):
        cache = TSharkMemoryCache(protocol_entries=2)
        cache.put_protocols("a", frozenset({"tcp"}))
        cache.put_protocols("b", frozenset({"udp"}))
        self.assertEqual(cache.get_protocols("a"), (True, frozenset({"tcp"})))
        cache.put_protocols("c", None)
        self.assertEqual(cache.get_protocols("b"), (False, None))
        self.assertEqual(cache.get_protocols("c"), (True, None))
        cache.clear()
        self.assertEqual(cache.get_protocols("a"), (False, None))

    def test_thread_safety(self):
        cache = TSharkMemoryCache(max_bytes=4096, max_entries=8)
        errors: list[BaseException] = []

        def worker(seed: int) -> None:
            try:
                for index in range(400):
                    key = (seed, index % 16)
                    cache.put(key, [[str(index), "x" * (index % 80)]])
                    cache.get((seed, (index - 1) % 16))
                    if index % 50 == 0:
                        cache.put_protocols(str(seed), frozenset({"tcp"}))
                        cache.get_protocols(str(seed))
                    if index % 137 == 0:
                        cache.clear()
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(seed,))
                   for seed in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)
        self.assertFalse(errors, errors)
        stats = cache.stats()
        self.assertLessEqual(stats["bytes"], cache.max_bytes)
        self.assertLessEqual(stats["entries"], cache.max_entries)


class TSharkMemoryCacheFieldsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir()
        patch = mock.patch("fnet.paths.CACHE_DIR", self.cache)
        patch.start()
        self.addCleanup(patch.stop)
        self.pcap = _touch_pcap(self.root)

    def _tshark(self, **kwargs) -> TShark:
        kwargs.setdefault("cache", False)
        sh = TShark("tshark", retries=0, **kwargs)
        sh.known_fields = lambda: {"frame.number", "http.request.uri"}  # type: ignore[method-assign]
        return sh

    def test_second_query_hits_memory_cache_without_disk(self):
        sh = self._tshark()
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"1"\t"/index"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            first = sh.fields(self.pcap, ["frame.number", "http.request.uri"])
            first[0].append("mutated")
            second = sh.fields(self.pcap, ["frame.number", "http.request.uri"])
        self.assertEqual(len(calls), 1, "相同查询不应重复启动 tshark")
        self.assertEqual(second, [["1", "/index"]])
        self.assertFalse((self.cache / "tshark").exists(),
                         "cache=False 时不应写磁盘缓存")
        self.assertEqual(sh.memory_cache.stats()["hits"], 1)

    def test_memory_cache_can_be_disabled(self):
        sh = self._tshark(memory_cache_bytes=0, protocol_prefilter=False)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"1"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            sh.fields(self.pcap, ["frame.number"])
            sh.fields(self.pcap, ["frame.number"])
        self.assertEqual(len(calls), 2)

    def test_different_pcap_fields_filter_extra_not_shared(self):
        other = _touch_pcap(self.root, "other.pcap", b"other-pcap" + b"\x00" * 20)
        sh = self._tshark(protocol_prefilter=False)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            pcap = cmd[cmd.index("-r") + 1]
            filt = cmd[cmd.index("-Y") + 1] if "-Y" in cmd else ""
            return 0, f'"{Path(pcap).name}:{filt}:{len(calls)}"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            a = sh.fields(self.pcap, ["frame.number"], "http.request")
            b = sh.fields(other, ["frame.number"], "http.request")
            a2 = sh.fields(self.pcap, ["frame.number"], "http.request")
            c = sh.fields(self.pcap, ["frame.number"], "http.response")
            d = sh.fields(self.pcap, ["http.request.uri"], "http.request")
            e = sh.fields(self.pcap, ["frame.number"], "http.request",
                          two_pass=True)
            f = sh.fields(self.pcap, ["frame.number"], "http.request",
                          extra=["-o", "tcp.desegment_tcp_streams:TRUE"])
            # 修改抓包内容后 mtime/size 变化，必须重新查询。
            self.pcap.write_bytes(b"changed-capture-content" + b"\x00" * 10)
            g = sh.fields(self.pcap, ["frame.number"], "http.request")
        self.assertEqual(len(calls), 7)
        self.assertEqual(a, a2)
        self.assertNotEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertNotEqual(a, d)
        self.assertNotEqual(a, e)
        self.assertNotEqual(a, f)
        self.assertNotEqual(a, g)

    def test_toolbox_reads_memory_cache_and_prefilter_switches(self):
        from fnet.tools.runner import ToolBox

        config = Config(self.root / "config.ini")
        toolbox = ToolBox(config)
        with mock.patch.object(toolbox, "path", return_value="/stub/tshark"):
            sh = toolbox.tshark()
            self.assertIsNotNone(sh)
            self.assertEqual(sh.memory_cache.max_bytes, 32 * 1024 * 1024)
            self.assertTrue(sh.protocol_prefilter)
            config.set("tshark_mem_cache", "0")
            config.set("tshark_mem_cache_max_mb", "0")
            config.set("tshark_protocol_prefilter", "0")
            disabled = toolbox.tshark()
            self.assertEqual(disabled.memory_cache.max_bytes, 0)
            self.assertFalse(disabled.protocol_prefilter)

    def test_different_tshark_instances_do_not_share(self):
        first = self._tshark(protocol_prefilter=False)
        second = self._tshark(protocol_prefilter=False)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, f'"{len(calls)}"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            r1 = first.fields(self.pcap, ["frame.number"])
            r2 = second.fields(self.pcap, ["frame.number"])
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(r1, r2)

    def test_disk_cache_compatibility_and_memory_fill(self):
        cache = self.cache
        with mock.patch("fnet.paths.CACHE_DIR", cache):
            sh1 = self._tshark(cache=True, protocol_prefilter=False)
            with mock.patch.object(runner, "run",
                                   return_value=(0, '"1"\n')) as fake:
                first = sh1.fields(self.pcap, ["frame.number"])
            self.assertEqual(first, [["1"]])
            self.assertEqual(fake.call_count, 1)
            self.assertTrue(list((cache / "tshark").glob("*.tsv")))
            # 新实例（内存缓存为空）应从磁盘缓存读取，不再启动 tshark。
            sh2 = self._tshark(cache=True, protocol_prefilter=False)
            with mock.patch.object(
                    runner, "run", side_effect=AssertionError("不应重跑")):
                second = sh2.fields(self.pcap, ["frame.number"])
            self.assertEqual(second, [["1"]])
            self.assertEqual(sh2.memory_cache.stats()["entries"], 1)

    def test_cancel_never_returns_cached_result(self):
        sh = self._tshark(protocol_prefilter=False)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"1"\n'

        cancel = threading.Event()
        with mock.patch.object(runner, "run", side_effect=fake_run):
            cancel.set()
            self.assertEqual(sh.fields(self.pcap, ["frame.number"],
                                       cancel=cancel), [])
            self.assertEqual(len(calls), 0, "已取消时不应启动子进程")
            cancel.clear()
            self.assertEqual(sh.fields(self.pcap, ["frame.number"],
                                       cancel=cancel), [["1"]])
            self.assertEqual(len(calls), 1)
            cancel.set()
            self.assertEqual(sh.fields(self.pcap, ["frame.number"],
                                       cancel=cancel), [])
        self.assertEqual(len(calls), 1)

    def test_cancel_during_run_is_not_cached(self):
        sh = self._tshark(protocol_prefilter=False)
        cancel = threading.Event()
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if len(calls) == 1:
                cancel.set()
                return 130, "[已取消]"
            return 0, '"7"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            self.assertEqual(sh.fields(self.pcap, ["frame.number"],
                                       cancel=cancel), [])
            cancel.clear()
            self.assertEqual(sh.fields(self.pcap, ["frame.number"],
                                       cancel=cancel), [["7"]])
        self.assertEqual(len(calls), 2)

    def test_failure_and_exception_are_not_cached(self):
        sh = self._tshark(protocol_prefilter=False)
        outcomes = [(1, "tshark: bad filter"), (0, '"5"\n')]

        def fake_run(cmd, **kwargs):
            return outcomes.pop(0)

        with mock.patch.object(runner, "run", side_effect=fake_run):
            self.assertEqual(sh.fields(self.pcap, ["frame.number"]), [])
            self.assertEqual(sh.fields(self.pcap, ["frame.number"]), [["5"]])

        sh2 = self._tshark(protocol_prefilter=False)
        calls = []

        def exploding(cmd, **kwargs):
            calls.append(list(cmd))
            if len(calls) == 1:
                raise RuntimeError("boom")
            return 0, '"9"\n'

        with mock.patch.object(runner, "run", side_effect=exploding):
            with self.assertRaises(RuntimeError):
                sh2.fields(self.pcap, ["frame.number"])
            self.assertEqual(sh2.fields(self.pcap, ["frame.number"]), [["9"]])

    def test_truncation_and_row_cap_survive_cache_hit(self):
        sh = TShark("tshark", cache=False, retries=0, max_field_bytes=8,
                    max_rows=1, protocol_prefilter=False)
        sh.known_fields = lambda: {"frame.number"}  # type: ignore[method-assign]
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"' + "a" * 40 + '"\n"2"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            first = sh.fields(self.pcap, ["frame.number"])
            second = sh.fields(self.pcap, ["frame.number"])
        self.assertEqual(len(calls), 1)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        self.assertTrue(first[0][0].endswith(runner.TRUNCATION_MARKER))

    def test_oversized_result_is_not_cached(self):
        sh = self._tshark(memory_cache_bytes=128,
                          memory_cache_entries=4,
                          protocol_prefilter=False)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"' + "z" * 400 + '"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            self.assertEqual(sh.fields(self.pcap, ["frame.number"]),
                             [["z" * 400]])
            self.assertEqual(sh.fields(self.pcap, ["frame.number"]),
                             [["z" * 400]])
        self.assertEqual(len(calls), 2)
        self.assertEqual(sh.memory_cache.stats()["entries"], 0)
        self.assertGreaterEqual(sh.memory_cache.stats()["skipped"], 1)


class ProtocolPrefilterTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pcap = _touch_pcap(self.root)

    def _tshark(self, **kwargs) -> TShark:
        sh = TShark("tshark", cache=False, retries=0, **kwargs)
        sh.known_fields = lambda: {"frame.number", "http.request.uri"}  # type: ignore[method-assign]
        return sh

    @staticmethod
    def _io_phs(*names: str) -> str:
        lines = ["Protocol Hierarchy Statistics", "Filter: ", ""]
        for index, name in enumerate(names):
            indent = "  " * index
            lines.append(f"{indent}{name:<30s} frames:3 bytes:120")
        return "\n".join(lines) + "\n"

    def test_protocol_hierarchy_parser(self):
        parsed = _parse_protocol_hierarchy(self._io_phs("frame", "eth", "ip", "tcp", "http"))
        self.assertEqual(parsed, frozenset({"frame", "eth", "ip", "tcp", "http"}))
        self.assertIsNone(_parse_protocol_hierarchy("tshark: bad\n"))
        self.assertIsNone(_parse_protocol_hierarchy(""))

    def test_protocols_cached_once_per_capture(self):
        sh = self._tshark()
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, self._io_phs("frame", "eth", "ip", "tcp", "http")

        with mock.patch.object(runner, "run", side_effect=fake_run):
            first = sh.protocols(self.pcap)
            second = sh.protocols(self.pcap)
        self.assertEqual(first, frozenset({"frame", "eth", "ip", "tcp", "http"}))
        self.assertEqual(first, second)
        self.assertEqual(len(calls), 1)
        self.assertIn("io,phs", calls[0])
        self.assertIsNone(sh.protocols(self.root / "missing.pcap"))

    def test_filter_missing_protocols_is_conservative(self):
        sh = self._tshark(protocol_prefilter=True)
        sh.protocols = lambda pcap, cancel=None: frozenset({"frame", "ip", "tcp"})  # type: ignore[method-assign]
        missing = sh.filter_missing_protocols(self.pcap, "http")
        self.assertEqual(missing, ("http",))
        self.assertEqual(protocol_label(missing), "HTTP")
        self.assertIsNotNone(
            sh.filter_missing_protocols(self.pcap, "ntlmssp or http.authorization or smb2"))
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "tcp.len > 0"))
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "tcp.port == 25 || smtp"))
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "!(http)"))
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "frame.number >= 1"))
        # 解析失败/未知标识符不得跳过
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "lower(http) contains"))
        self.assertIsNone(sh.filter_missing_protocols(self.pcap, "unknownproto == 1"))
        # http 不存在时即使右侧是未加引号的枚举值，整个 filter 也必然为空；
        # http 存在时不得因为未知枚举值而跳过。
        self.assertEqual(
            sh.filter_missing_protocols(self.pcap, "http.request.method == GET"),
            ("http",))
        sh.protocols = lambda pcap, cancel=None: frozenset({"frame", "ip", "tcp", "http"})  # type: ignore[method-assign]
        self.assertIsNone(
            sh.filter_missing_protocols(self.pcap, "http.request.method == GET"))
        # 字段前缀可能由其它协议承载：QUIC 里的 TLS 握手字段不得误跳过。
        for present, filt in (
            ({"frame", "ip", "udp", "quic"}, "tls.handshake.type == 1"),
            ({"frame", "ip", "tcp", "http2"}, "http.request"),
            ({"frame", "ip", "udp", "mdns"}, "dns.qry.name"),
            ({"frame", "ip", "udp", "gtpv2"}, "gtp.message"),
            ({"frame", "ip", "tcp", "iec60870_104"}, "iec60870_asdu.typeid"),
        ):
            sh.protocols = lambda pcap, cancel=None, _p=frozenset(present): _p  # type: ignore[method-assign]
            self.assertIsNone(
                sh.filter_missing_protocols(self.pcap, filt),
                f"{filt} 在 {sorted(present)} 中不应被短路")

    def test_filter_without_protocol_does_not_probe(self):
        sh = self._tshark(protocol_prefilter=True)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"1"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            rows = sh.fields(self.pcap, ["frame.number"],
                             "frame.number >= 1")
        self.assertEqual(rows, [["1"]])
        self.assertEqual(len(calls), 1)
        self.assertNotIn("io,phs", calls[0])

    def test_fields_short_circuits_absent_protocol(self):
        sh = self._tshark(protocol_prefilter=True)
        log = _CaptureLog()
        sh.log_sink = log
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if "io,phs" in cmd:
                return 0, self._io_phs("frame", "eth", "ip", "tcp")
            return 0, '"1"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            self.assertEqual(
                sh.fields(self.pcap, ["frame.number"], "http.request"), [])
            self.assertEqual(len(calls), 1, "只应执行一次 io,phs 探测")
            self.assertIn("抓包中未出现 HTTP 协议，跳过", log.text())
            self.assertEqual(
                sh.fields(self.pcap, ["frame.number"], "tcp"), [["1"]])
            self.assertEqual(len(calls), 2)

    def test_export_objects_short_circuits_absent_protocol(self):
        sh = self._tshark(protocol_prefilter=True)
        log = _CaptureLog()
        sh.log_sink = log
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, self._io_phs("frame", "eth", "ip", "tcp")

        outdir = self.root / "objects"
        with mock.patch.object(runner, "run", side_effect=fake_run):
            code, out = sh.export_objects(self.pcap, "http", outdir)
        self.assertEqual((code, out), (0, ""))
        self.assertEqual(len(calls), 1)
        self.assertIn("跳过对象导出", log.text())

    def test_probe_failure_does_not_skip(self):
        sh = self._tshark(protocol_prefilter=True)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if "io,phs" in cmd:
                return 1, "tshark: probe failed"
            return 0, '"1"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            rows = sh.fields(self.pcap, ["frame.number"], "http.request")
        self.assertEqual(rows, [["1"]])
        self.assertEqual(len(calls), 2)
        # 探测失败结果在同一任务内缓存，后续查询不再重复探测。
        with mock.patch.object(runner, "run",
                               return_value=(0, '"2"\n')) as fake:
            rows = sh.fields(self.pcap, ["frame.number"], "http.response")
        self.assertEqual(rows, [["2"]])
        self.assertEqual(fake.call_count, 1)

    def test_extra_or_two_pass_disables_prefilter(self):
        sh = self._tshark(protocol_prefilter=True)
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            return 0, '"1"\n'

        with mock.patch.object(runner, "run", side_effect=fake_run):
            sh.fields(self.pcap, ["frame.number"], "http.request",
                      extra=["-o", "x:y"])
            sh.fields(self.pcap, ["frame.number"], "http.request",
                      two_pass=True)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("io,phs" not in call for call in calls))

    def test_tshark_rows_logs_skip_and_preserves_cancel(self):
        sh = self._tshark(protocol_prefilter=True)
        sh.protocols = lambda pcap, cancel=None: frozenset({"frame", "tcp"})  # type: ignore[method-assign]
        log = _CaptureLog()
        ctx = FeatureContext(config=Config(self.root / "config.ini"),
                             logger=log, tshark=sh, pcap=str(self.pcap),
                             output_dir=self.root / "out")
        with mock.patch.object(runner, "run", side_effect=AssertionError("不应启动")):
            self.assertEqual(
                tshark_rows(ctx, ["frame.number"], "http.request"), [])
        self.assertIn("抓包中未出现 HTTP 协议，跳过", log.text())

        cancel = threading.Event()
        cancel.set()
        ctx.cancel = cancel
        from fnet.features.registry import CancelledError

        with self.assertRaises(CancelledError):
            tshark_rows(ctx, ["frame.number"], "http.request")


@unittest.skipUnless(TSHARK, "需要 tshark")
class JobScopeIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / "cache"
        self.cache.mkdir()
        self.patches = [
            mock.patch("fnet.jobs.CACHE_DIR", self.cache),
            mock.patch("fnet.paths.CACHE_DIR", self.cache),
        ]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)
        protocols_feature.clear_detection_cache()

    def _wait(self, job, timeout: float = 120):
        deadline = time.time() + timeout
        while job.status not in ("done", "error", "cancelled"):
            if time.time() > deadline:
                self.fail(f"任务超时: {job.id}")
            time.sleep(0.02)
        thread = getattr(job, "thread", None)
        if thread is not None:
            thread.join(timeout=10)
        self.assertEqual(job.status, "done", job.error)
        return job

    @staticmethod
    def _count_tshark_spawns():
        real_popen = subprocess.Popen
        spawned: list[list[str]] = []

        def wrapper(args, *a, **kw):
            if isinstance(args, (list, tuple)) and args:
                name = Path(str(args[0])).name.lower()
                if name.startswith("tshark"):
                    spawned.append([str(item) for item in args])
            return real_popen(args, *a, **kw)

        return spawned, wrapper

    def _findings_signature(self, job) -> list[tuple]:
        return sorted((str(item.get("kind") or ""),
                       str(item.get("summary") or ""),
                       str(item.get("frame") or ""),
                       str(item.get("detail") or ""))
                      for item in job.findings)

    def _artifact_names(self, job) -> list[str]:
        skip = {"report.txt", "report.md", "report.html",
                "findings.json", "findings.csv", "job.json"}
        return sorted(path.relative_to(job.output_dir).as_posix()
                      for path in job.output_dir.rglob("*")
                      if path.is_file() and path.name not in skip)

    def test_prefilter_preserves_results_and_reduces_spawns(self):
        runtime = build(Config(self.root / "config.ini"))
        runtime.config.set("tshark_cache", "0")
        runtime.config.set("tshark_mem_cache", "0")
        features = ["checkBox_30", "checkBox_11", "checkBox_23",
                    "checkBox_39", "checkBox_49", "checkBox_52",
                    "checkBox_51", "checkBox_50", "checkBox_10"]
        pcap = str(DATA / "protocol_deep.pcap")

        def run(prefilter: bool):
            runtime.config.set("tshark_protocol_prefilter",
                               "1" if prefilter else "0")
            spawned, wrapper = self._count_tshark_spawns()
            with mock.patch("subprocess.Popen", side_effect=wrapper):
                job = self._wait(runtime.jobs.submit(pcap, features, {}))
            log = "\n".join(record.line for record in
                            job.log.records_since(0, limit=100000))
            return spawned, self._findings_signature(job), \
                self._artifact_names(job), log, job

        base_spawns, base_findings, base_artifacts, base_log, _ = run(False)
        opt_spawns, opt_findings, opt_artifacts, opt_log, opt_job = run(True)
        self.assertTrue(base_findings, base_log[-1500:])
        self.assertEqual(opt_findings, base_findings,
                         "协议短路不得改变结构化结果")
        self.assertEqual(opt_artifacts, base_artifacts,
                         "协议短路不得改变产物集合")
        self.assertLess(len(opt_spawns), len(base_spawns),
                        f"优化前 {len(base_spawns)} 次，优化后 {len(opt_spawns)} 次")
        self.assertIn("抓包中未出现", opt_log)
        self.assertIn("协议，跳过", opt_log)
        # 任务结束后释放内存缓存，避免历史任务常驻占用内存。
        self.assertIsNone(opt_job.tshark_cache)

    def test_same_job_features_share_memory_cache(self):
        runtime = build(Config(self.root / "config.ini"))
        runtime.config.set("tshark_cache", "0")
        runtime.config.set("tshark_mem_cache", "1")
        runtime.config.set("tshark_protocol_prefilter", "0")
        spawned, wrapper = self._count_tshark_spawns()
        with mock.patch("subprocess.Popen", side_effect=wrapper):
            job = self._wait(runtime.jobs.submit(
                str(DATA / "protocol_deep.pcap"),
                ["checkBox_48", "checkBox_52", "checkBox_50", "checkBox_51"],
                {}))
        stream_calls = [
            cmd for cmd in spawned
            if "tcp.len > 0" in cmd and "tcp.payload" in cmd
        ]
        self.assertEqual(len(stream_calls), 1,
                         f"相同 STREAM_FIELDS 查询应共享内存缓存: {len(stream_calls)} 次")
        self.assertEqual(job.failed, 0)

    def test_concurrent_jobs_do_not_share_results(self):
        runtime = build(Config(self.root / "config.ini"))
        runtime.config.set("tshark_cache", "0")
        job_a = runtime.jobs.submit(
            str(DATA / "dns_arp_icmp.pcap"),
            ["checkBox_23", "checkBox_44"], {})
        job_b = runtime.jobs.submit(
            str(DATA / "modbus_mqtt.pcap"),
            ["checkBox_11", "checkBox_13"], {})
        self._wait(job_a)
        self._wait(job_b)
        text_a = "\n".join(r.line for r in job_a.log.records_since(0, 100000))
        text_b = "\n".join(r.line for r in job_b.log.records_since(0, 100000))
        self.assertIn("flag{dns_tunnel}", text_a)
        self.assertNotIn("flag{dns_tunnel}", text_b)
        self.assertIn("功能码 6", text_b)
        self.assertNotIn("功能码 6", text_a)
        self.assertIsNone(job_a.tshark_cache)
        self.assertIsNone(job_b.tshark_cache)

    def test_resume_reuses_job_cache_object(self):
        runtime = build(Config(self.root / "config.ini"))
        job = runtime.jobs.create(str(DATA / "http_ntlm.pcap"),
                                  ["checkBox_10"], {})
        cache = TSharkMemoryCache()
        cache.put(("sentinel",), [["1"]])
        job.tshark_cache = cache
        created = []

        def fake_tshark():
            sh = TShark(TSHARK, cache=False, retries=0,
                        protocol_prefilter=False)
            created.append(sh)
            return sh

        with mock.patch.object(runtime.toolbox, "tshark",
                               side_effect=fake_tshark), \
                mock.patch("fnet.jobs.call_feature", lambda ctx, handler: None):
            runtime.jobs._run_job(job)
            self.assertIs(created[-1].memory_cache, cache)
            self.assertIs(created[-1].log_sink, job.log)
            self.assertIs(job.tshark_cache, cache)
            # 模拟同进程续跑：再次进入 _run_job 仍复用同一个缓存对象。
            job.completed = ["checkBox_10"]
            job.status = "paused"
            runtime.jobs._run_job(job)
            self.assertIs(created[-1].memory_cache, cache)


if __name__ == "__main__":
    unittest.main()
