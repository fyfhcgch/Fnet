"""Tests for the MCP stdio server (``fnet.mcp_server``) and ``fnet --mcp``.

Covered here:

* unit tests of the JSON-RPC 2.0 message dispatcher (``handle_message`` /
  ``handle_line``): initialize handshake, notifications, tools/list,
  tools/call, unknown methods and malformed JSON;
* an in-process end-to-end ``analyze`` run over a small fixture from
  ``tests/data`` (skipped without tshark), plus ``get_findings`` /
  ``get_packet`` / ``get_report`` on the resulting job;
* synthetic-job tests (no tshark needed) for ``compare_jobs``, ``get_report``,
  ``resume_job`` and ``list_jobs``, including error paths and truncation;
* a subprocess end-to-end handshake + tool call against
  ``python3 -m fnet --mcp`` with ``FNET_HOME`` isolated to a temp dir.

Job outputs go through ``fnet.jobs.CACHE_DIR`` / ``fnet.paths.CACHE_DIR``;
both are patched to a temp dir so the real cache is never touched.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fnet.config import Config
from fnet.features.registry import FEATURES
from fnet.findings import make as make_finding
from fnet.mcp_server import (
    MCP_LIST_JOBS_MAX, MCP_REPORT_MAX_CHARS, PROTOCOL_VERSION, MCPServer,
)
from fnet.report import DEFAULT_SECTIONS
from fnet.app import build
from fnet.tools.runner import find_tool

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(__file__).resolve().parent / "data"
TSHARK = find_tool("tshark", "")


class DispatcherTest(unittest.TestCase):
    """Message-level tests; none of these need tshark or a runtime."""

    def setUp(self):
        self.server = MCPServer()

    def request(self, obj):
        return self.server.handle_message(obj)

    def call(self, name, arguments=None, msg_id=10):
        return self.request({"jsonrpc": "2.0", "id": msg_id,
                             "method": "tools/call",
                             "params": {"name": name,
                                        "arguments": arguments or {}}})

    # -- handshake ------------------------------------------------------
    def test_initialize_returns_protocol_and_server_info(self):
        response = self.request({"jsonrpc": "2.0", "id": 1,
                                 "method": "initialize", "params": {}})
        self.assertIsNone(response.get("error"))
        result = response["result"]
        self.assertEqual(response["id"], 1)
        self.assertEqual(result["protocolVersion"], PROTOCOL_VERSION)
        self.assertEqual(result["serverInfo"]["name"], "fnet")
        self.assertTrue(result["serverInfo"]["version"])
        self.assertIn("tools", result["capabilities"])

    def test_initialized_notification_is_ignored(self):
        self.assertIsNone(self.request({
            "jsonrpc": "2.0", "method": "notifications/initialized"}))
        # Any notification must never produce a reply.
        self.assertIsNone(self.request({"jsonrpc": "2.0",
                                        "method": "some/other/notification"}))

    # -- tools/list -----------------------------------------------------
    def test_tools_list_exposes_all_tools(self):
        response = self.request({"jsonrpc": "2.0", "id": 2,
                                 "method": "tools/list"})
        names = [tool["name"] for tool in response["result"]["tools"]]
        self.assertEqual(names, ["list_features", "analyze",
                                 "get_findings", "get_packet",
                                 "compare_jobs", "get_report",
                                 "resume_job", "list_jobs"])
        schemas = {tool["name"]: tool["inputSchema"] for tool
                   in response["result"]["tools"]}
        self.assertEqual(schemas["analyze"]["type"], "object")
        self.assertIn("pcap_path", schemas["analyze"]["properties"])
        self.assertEqual(schemas["compare_jobs"]["required"],
                         ["base", "target"])
        self.assertIn("base", schemas["compare_jobs"]["properties"])
        self.assertIn("target", schemas["compare_jobs"]["properties"])
        report_props = schemas["get_report"]["properties"]
        self.assertEqual(report_props["format"]["enum"],
                         ["markdown", "html", "txt"])
        self.assertIn("sections", report_props)
        self.assertIn("max_chars", report_props)
        self.assertIn("job_id", schemas["resume_job"]["properties"])
        self.assertIn("limit", schemas["list_jobs"]["properties"])

    # -- tools/call -----------------------------------------------------
    def test_call_list_features(self):
        response = self.call("list_features")
        self.assertFalse(response["result"]["isError"])
        text = response["result"]["content"][0]["text"]
        payload = json.loads(text)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["count"], len(FEATURES))
        first = payload["features"][0]
        for key in ("id", "title", "category", "default"):
            self.assertIn(key, first)

    def test_call_unknown_tool_is_error(self):
        response = self.call("nope", msg_id=11)
        self.assertEqual(response["error"]["code"], -32602)
        self.assertIn("未知工具", response["error"]["message"])

    def test_call_missing_pcap_reports_is_error(self):
        response = self.call("analyze", {"features": ["checkBox_10"]})
        result = response["result"]
        self.assertTrue(result["isError"])
        self.assertIn("pcap_path", result["content"][0]["text"])

    def test_call_compare_jobs_missing_ids_is_error(self):
        response = self.call("compare_jobs", {"base": "a" * 16})
        result = response["result"]
        self.assertTrue(result["isError"])
        self.assertIn("base", result["content"][0]["text"])
        self.assertIn("target", result["content"][0]["text"])

    def test_call_get_report_invalid_params_is_error(self):
        cases = [
            ({"format": "pdf"}, "不支持的报告格式"),
            ({"format": "markdown", "sections": "bogus"}, "未知报告章节"),
            ({"format": "markdown", "sections": 123}, "sections"),
            ({"max_chars": 0}, "max_chars"),
            ({"max_chars": "abc"}, "max_chars"),
        ]
        for arguments, expected in cases:
            with self.subTest(arguments=arguments):
                response = self.call("get_report", arguments)
                result = response["result"]
                self.assertTrue(result["isError"])
                self.assertIn(expected, result["content"][0]["text"])

    def test_tool_call_notification_never_replies(self):
        self.assertIsNone(self.request({
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "compare_jobs",
                       "arguments": {"base": "a", "target": "b"}}}))
        self.assertIsNone(self.request({
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "get_report",
                       "arguments": {"format": "markdown"}}}))

    # -- misc protocol --------------------------------------------------
    def test_unknown_method(self):
        response = self.request({"jsonrpc": "2.0", "id": 3,
                                 "method": "resources/list"})
        self.assertEqual(response["error"]["code"], -32601)

    def test_handle_line_malformed_json(self):
        response = json.loads(self.server.handle_line("{oops"))
        self.assertEqual(response["error"]["code"], -32700)
        self.assertIsNone(response["id"])

    def test_handle_line_blank_returns_none(self):
        self.assertIsNone(self.server.handle_line(""))
        self.assertIsNone(self.server.handle_line("   \n"))

    def test_handle_line_roundtrip(self):
        line = self.server.handle_line(json.dumps({
            "jsonrpc": "2.0", "id": 7, "method": "ping"}))
        payload = json.loads(line)
        self.assertEqual(payload["id"], 7)
        self.assertEqual(payload["result"], {})

    def test_serve_stops_on_eof(self):
        import io

        incoming = io.StringIO(json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {}}) + "\n")
        out = io.StringIO()
        self.server.serve(stdin=incoming, stdout=out)
        lines = [line for line in out.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 1)
        payload = json.loads(lines[0])
        self.assertEqual(payload["result"]["protocolVersion"], PROTOCOL_VERSION)


@unittest.skipUnless(TSHARK, "需要 tshark")
class AnalyzeToolTest(unittest.TestCase):
    """In-process end-to-end run of the analyze/get_findings/get_packet tools."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.cache = Path(cls.tmp.name) / "cache"
        cls.cache.mkdir(parents=True, exist_ok=True)
        cls.patches = [
            mock.patch("fnet.jobs.CACHE_DIR", cls.cache),
            mock.patch("fnet.paths.CACHE_DIR", cls.cache),
        ]
        for patch in cls.patches:
            patch.start()
        cls.runtime = build(Config(Path(cls.tmp.name) / "config.ini"))
        cls.runtime.config.set("tshark_cache", "0")
        cls.server = MCPServer(runtime=cls.runtime)

    @classmethod
    def tearDownClass(cls):
        for patch in reversed(cls.patches):
            patch.stop()
        cls.tmp.cleanup()

    def _call(self, name, arguments=None):
        response = self.server.handle_message({
            "jsonrpc": "2.0", "id": 99, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}})
        self.assertIsNone(response.get("error"), response)
        return json.loads(response["result"]["content"][0]["text"])

    def test_analyze_end_to_end(self):
        result = self._call("analyze", {
            "pcap_path": str(DATA / "ftp_smtp_telnet.pcap"),
            "features": ["flows.smtp"],
        })
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["status"], "done")
        self.assertTrue(result["job_id"])
        self.assertEqual(result["pcap_name"], "ftp_smtp_telnet.pcap")
        self.assertTrue(Path(result["report"]).is_file())
        self.assertTrue(Path(result["output_dir"]).is_file()
                        or Path(result["output_dir"]).is_dir())
        # The analyze call must register itself as the latest job.
        self.assertEqual(self.server.last_job_id, result["job_id"])

    def test_get_findings_latest_job(self):
        result = self._call("get_findings", {})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["job_id"], self.server.last_job_id)
        self.assertTrue(result["findings"] or result["total"] == 0)
        self.assertEqual(result["count"], len(result["findings"]))

    def test_get_findings_unknown_job(self):
        result = self._call("get_findings", {"job_id": "0" * 16})
        self.assertFalse(result["ok"])
        self.assertIn("任务不存在", result["error"])

    def test_get_packet_frame_context(self):
        result = self._call("get_packet", {"frame": 2, "context": 1})
        self.assertTrue(result["ok"], result.get("text") or result.get("error"))
        self.assertEqual(result["frame"], 2)
        self.assertTrue(result["packet"])
        self.assertTrue(result["neighbors"])

    def test_get_packet_bad_frame(self):
        result = self._call("get_packet", {"frame": "abc"})
        self.assertFalse(result["ok"])
        self.assertIn("帧号无效", result["text"])

    def test_get_report_after_analyze(self):
        analyzed = self._call("analyze", {
            "pcap_path": str(DATA / "ftp_smtp_telnet.pcap"),
            "features": ["flows.smtp"],
        })
        self.assertTrue(analyzed["ok"], analyzed.get("error"))
        report = self._call("get_report", {"job_id": analyzed["job_id"]})
        self.assertTrue(report["ok"], report.get("error"))
        self.assertEqual(report["format"], "markdown")
        self.assertEqual(report["job_id"], analyzed["job_id"])
        self.assertIn("Fnet 分析报告", report["content"])
        self.assertTrue(Path(report["report_path"]).is_file())
        self.assertFalse(report["truncated"])
        # Defaulting to the latest job works after analyze registered it.
        latest = self._call("get_report", {})
        self.assertTrue(latest["ok"], latest.get("error"))
        self.assertEqual(latest["job_id"], analyzed["job_id"])


class MCPJobToolsTest(unittest.TestCase):
    """Synthetic jobs exercise compare/report/resume/history without tshark."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.cache = cls.root / "cache"
        cls.cache.mkdir(parents=True, exist_ok=True)
        cls.patches = [
            mock.patch("fnet.jobs.CACHE_DIR", cls.cache),
            mock.patch("fnet.paths.CACHE_DIR", cls.cache),
        ]
        for patch in cls.patches:
            patch.start()
        cls.runtime = build(Config(cls.root / "config.ini"))
        cls.runtime.config.set("tshark_cache", "0")
        cls.server = MCPServer(runtime=cls.runtime)

    @classmethod
    def tearDownClass(cls):
        for patch in reversed(cls.patches):
            patch.stop()
        cls.tmp.cleanup()

    def _call(self, name, arguments=None):
        response = self.server.handle_message({
            "jsonrpc": "2.0", "id": 123, "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}}})
        self.assertIsNone(response.get("error"), response)
        return json.loads(response["result"]["content"][0]["text"])

    def _write_log(self, name="sample.log", lines=None):
        path = self.root / name
        path.write_text("\n".join(lines or [
            "2026-01-01 00:00:00 INFO login failed user=admin ip=10.0.0.1",
            "2026-01-01 00:00:01 INFO flag{report_tool} user=bob ip=10.0.0.2",
        ]) + "\n", encoding="utf-8")
        return path

    def _make_job(self, findings=None, log_lines=None, status="done",
                  name="sample.log", write_reports=True):
        log_path = self._write_log(name, log_lines)
        job = self.runtime.jobs.create(str(log_path), ["checkBox_64"], {})
        job.status = status
        job.started = "2026-01-01T00:00:00"
        job.finished = "2026-01-01T00:00:01"
        job.findings = [dict(item) for item in (findings or [])]
        for line in log_lines or ["命中 flag{report_tool}"]:
            job.log.info(line)
        if write_reports:
            self.runtime.jobs._write_report(job, status)
            self.runtime.jobs._write_history(job)
        return job

    def _write_job_json(self, job_id, **fields):
        output = self.cache / "jobs" / job_id
        output.mkdir(parents=True, exist_ok=True)
        data = {
            "id": job_id,
            "pcap": str(self._write_log(f"{job_id}.log")),
            "pcap_name": f"{job_id}.log",
            "kind": "log",
            "features": ["checkBox_64"],
            "feature_titles": ["日志IOC与敏感信息"],
            "params": {},
            "status": "running",
            "progress": 0,
            "created": "2026-01-01T00:00:00",
            "completed": [],
            "feature_status": {"checkBox_64": "pending"},
            "shards": 1,
        }
        data.update(fields)
        (output / "job.json").write_text(
            json.dumps(data, ensure_ascii=False), encoding="utf-8")
        return output

    # -- list_jobs ------------------------------------------------------
    def test_list_jobs_returns_history(self):
        job = self._make_job(name="history.log")
        result = self._call("list_jobs", {"limit": 5})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["limit"], 5)
        self.assertEqual(result["count"], len(result["jobs"]))
        entry = next(item for item in result["jobs"]
                     if item.get("id") == job.id)
        self.assertEqual(entry["status"], "done")
        self.assertEqual(entry["pcap_name"], "history.log")
        clamped = self._call("list_jobs", {"limit": 9999})
        self.assertEqual(clamped["limit"], MCP_LIST_JOBS_MAX)
        fallback = self._call("list_jobs", {"limit": "abc"})
        self.assertEqual(fallback["limit"], 20)
        self.assertTrue(fallback["ok"])

    # -- compare_jobs ---------------------------------------------------
    def test_compare_jobs_added_removed_common(self):
        base = self._make_job(findings=[
            make_finding("flag", "flag{same}", frame="1"),
            make_finding("credential", "admin:secret", frame="2"),
        ], name="base.log")
        target = self._make_job(findings=[
            make_finding("flag", "flag{same}", frame="1"),
            make_finding("flag", "flag{new}", frame="3"),
        ], name="target.log")
        result = self._call("compare_jobs",
                            {"base": base.id, "target": target.id})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["base"], base.id)
        self.assertEqual(result["target"], target.id)
        self.assertEqual(result["base_name"], "base.log")
        self.assertEqual(result["target_name"], "target.log")
        self.assertEqual(result["counts"], {
            "base": 2, "target": 2, "added": 1, "removed": 1, "common": 1,
        })
        self.assertEqual([item["summary"] for item in result["added"]],
                         ["flag{new}"])
        self.assertEqual([item["summary"] for item in result["removed"]],
                         ["admin:secret"])
        self.assertEqual([item["summary"] for item in result["common"]],
                         ["flag{same}"])
        self.assertEqual(result["kinds"]["added"], {"flag": 1})
        self.assertFalse(result["truncated"])

    def test_compare_jobs_limit_marks_truncated(self):
        base = self._make_job(findings=[
            make_finding("flag", "flag{a}", frame="1"),
            make_finding("flag", "flag{b}", frame="2"),
        ], name="limit-base.log")
        target = self._make_job(findings=[
            make_finding("flag", "flag{c}", frame="3"),
            make_finding("flag", "flag{d}", frame="4"),
        ], name="limit-target.log")
        result = self._call("compare_jobs", {
            "base": base.id, "target": target.id, "limit": 1})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["counts"]["added"], 2)
        self.assertEqual(result["counts"]["removed"], 2)
        self.assertEqual(len(result["added"]), 1)
        self.assertEqual(len(result["removed"]), 1)
        self.assertTrue(result["truncated"])

    def test_compare_jobs_unknown_job(self):
        base = self._make_job(name="compare-base.log")
        unknown = "0" * 16
        result = self._call("compare_jobs",
                            {"base": base.id, "target": unknown})
        self.assertFalse(result["ok"])
        self.assertIn("任务不存在", result["error"])
        self.assertIn(unknown, result["error"])
        both = self._call("compare_jobs", {
            "base_job_id": unknown, "target_job_id": "1" * 16})
        self.assertFalse(both["ok"])
        self.assertIn("任务不存在", both["error"])

    # -- get_report -----------------------------------------------------
    def test_get_report_markdown_default(self):
        job = self._make_job(findings=[
            make_finding("flag", "flag{report_md}", frame="7")],
            name="report-md.log")
        result = self._call("get_report", {"job_id": job.id})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["format"], "markdown")
        self.assertEqual(result["job_id"], job.id)
        self.assertEqual(result["sections"], list(DEFAULT_SECTIONS))
        self.assertTrue(result["sections_applied"])
        self.assertIn("# Fnet 分析报告", result["content"])
        self.assertIn("flag{report_md}", result["content"])
        self.assertIn("text/markdown", result["content_type"])
        self.assertTrue(result["filename"].endswith(".md"))
        self.assertTrue(result["report_path"].endswith("report.md"))
        self.assertTrue(Path(result["report_path"]).is_file())
        self.assertFalse(result["truncated"])
        self.assertEqual(result["returned_chars"], len(result["content"]))
        self.assertEqual(result["total_chars"], len(result["content"]))
        self.assertEqual(result["truncation_note"], "")
        self.assertEqual(result["max_chars"], MCP_REPORT_MAX_CHARS)

    def test_get_report_html_sections(self):
        job = self._make_job(findings=[
            make_finding("flag", "flag{report_html}", frame="8")],
            name="report-html.log")
        result = self._call("get_report", {
            "job_id": job.id, "format": "html",
            "sections": ["summary", "findings"],
        })
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["format"], "html")
        self.assertEqual(result["sections"], ["summary", "findings"])
        self.assertIn("<!doctype html>", result["content"])
        self.assertIn("flag{report_html}", result["content"])
        self.assertNotIn('id="section-log"', result["content"])
        self.assertIn("text/html", result["content_type"])
        self.assertTrue(result["report_path"].endswith("report.html"))

    def test_get_report_txt_and_sections_ignored(self):
        job = self._make_job(findings=[
            make_finding("flag", "flag{report_txt}", frame="9")],
            name="report-txt.log")
        plain = self._call("get_report", {
            "job_id": job.id, "format": "txt"})
        self.assertTrue(plain["ok"], plain.get("error"))
        self.assertEqual(plain["format"], "txt")
        self.assertIn("text/plain", plain["content_type"])
        self.assertEqual(plain["content"],
                         (job.output_dir / "report.txt").read_text(
                             encoding="utf-8"))
        self.assertIn("Fnet 分析报告", plain["content"])
        self.assertTrue(plain["report_path"].endswith("report.txt"))
        self.assertFalse(plain["sections_applied"])
        self.assertEqual(plain["note"], "")
        ignored = self._call("get_report", {
            "job_id": job.id, "format": "txt", "sections": "summary"})
        self.assertTrue(ignored["ok"], ignored.get("error"))
        self.assertFalse(ignored["sections_applied"])
        self.assertIn("sections 已忽略", ignored["note"])

    def test_get_report_truncates_large_output(self):
        job = self._make_job(findings=[
            make_finding("flag", "flag{truncate_me}", frame="10")],
            name="report-trunc.log")
        full = self._call("get_report", {"job_id": job.id})
        truncated = self._call("get_report", {
            "job_id": job.id, "format": "markdown", "max_chars": 40})
        self.assertTrue(truncated["ok"], truncated.get("error"))
        self.assertTrue(truncated["truncated"])
        self.assertEqual(truncated["max_chars"], 40)
        self.assertEqual(len(truncated["content"]), 40)
        self.assertEqual(truncated["returned_chars"], 40)
        self.assertEqual(truncated["total_chars"], full["total_chars"])
        self.assertGreater(truncated["total_chars"], 40)
        self.assertEqual(truncated["content"], full["content"][:40])
        self.assertIn("截断", truncated["truncation_note"])
        self.assertIn("report_path", truncated)
        self.assertIn(truncated["report_path"], truncated["truncation_note"])

    def test_get_report_unknown_job(self):
        result = self._call("get_report", {"job_id": "0" * 16})
        self.assertFalse(result["ok"])
        self.assertIn("任务不存在", result["error"])
        txt = self._call("get_report", {
            "job_id": "0" * 16, "format": "txt"})
        self.assertFalse(txt["ok"])
        self.assertIn("任务不存在", txt["error"])

    def test_get_report_txt_before_report_exists(self):
        job = self._make_job(name="no-report.log", write_reports=False)
        result = self._call("get_report", {
            "job_id": job.id, "format": "txt"})
        self.assertFalse(result["ok"])
        self.assertIn("尚未生成", result["error"])
        self.assertIn(job.status, result["error"])

    # -- resume_job -----------------------------------------------------
    def test_resume_job_recovers_interrupted_from_disk(self):
        job_id = "abcdef0123456789"
        self._write_job_json(job_id, status="running")
        result = self._call("resume_job", {"job_id": job_id})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["job_id"], job_id)
        self.assertEqual(result["status"], "done")
        self.assertIn("checkBox_64", result["features"])
        self.assertTrue(result["report"])
        self.assertTrue(Path(result["report"]).is_file())
        self.assertEqual(self.server.last_job_id, job_id)
        snapshot = json.loads(
            (self.cache / "jobs" / job_id / "job.json").read_text(
                encoding="utf-8"))
        self.assertEqual(snapshot["status"], "done")
        self.assertIn("checkBox_64", snapshot["completed"])

    def test_resume_job_recovers_paused_live_job(self):
        log_path = self._write_log("paused-live.log")
        job = self.runtime.jobs.create(str(log_path), ["checkBox_64"], {})
        job.status = "paused"
        job.progress = 0
        job.completed = []
        job.feature_status = {"checkBox_64": "pending"}
        result = self._call("resume_job", {"job_id": job.id})
        self.assertTrue(result["ok"], result.get("error"))
        self.assertEqual(result["status"], "done")
        self.assertEqual(result["job_id"], job.id)
        self.assertEqual(job.status, "done")

    def test_resume_job_rejects_non_resumable(self):
        done = self._make_job(name="done-job.log")
        result = self._call("resume_job", {"job_id": done.id})
        self.assertFalse(result["ok"])
        self.assertIn("不可恢复", result["error"])
        self.assertIn("done", result["error"])
        unknown = self._call("resume_job", {"job_id": "0" * 16})
        self.assertFalse(unknown["ok"])
        self.assertIn("不可恢复或不存在", unknown["error"])
        running_path = self._write_log("running-live.log")
        running = self.runtime.jobs.create(
            str(running_path), ["checkBox_64"], {})
        running.status = "running"
        live_error = self._call("resume_job", {"job_id": running.id})
        self.assertFalse(live_error["ok"])
        self.assertIn("不可恢复", live_error["error"])
        self.assertIn("running", live_error["error"])
        missing_id = "fedcba9876543210"
        self._write_job_json(missing_id, status="interrupted",
                             pcap=str(self.root / "missing.log"))
        missing = self._call("resume_job", {"job_id": missing_id})
        self.assertFalse(missing["ok"])
        self.assertIn("原始输入文件不存在", missing["error"])


class SubprocessMCPTest(unittest.TestCase):
    """End-to-end handshake against ``python3 -m fnet --mcp`` (no tshark needed)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = dict(os.environ)
        self.env["FNET_HOME"] = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def test_handshake_tools_list_and_call(self):
        process = subprocess.Popen(
            [sys.executable, "-m", "fnet", "--mcp"],
            cwd=str(ROOT), env=self.env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1)

        def send(obj):
            assert process.stdin is not None
            process.stdin.write(json.dumps(obj) + "\n")
            process.stdin.flush()

        def recv():
            assert process.stdout is not None
            return json.loads(process.stdout.readline())

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2024-11-05"}})
            hello = recv()
            self.assertEqual(hello["id"], 1)
            self.assertEqual(hello["result"]["protocolVersion"], PROTOCOL_VERSION)
            self.assertEqual(hello["result"]["serverInfo"]["name"], "fnet")

            # Notification must not produce a response; the next reply we
            # read belongs to tools/list.
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
            tools = recv()
            names = [tool["name"] for tool in tools["result"]["tools"]]
            self.assertEqual(names, ["list_features", "analyze",
                                     "get_findings", "get_packet",
                                     "compare_jobs", "get_report",
                                     "resume_job", "list_jobs"])

            send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "list_features", "arguments": {}}})
            listed = recv()
            payload = json.loads(listed["result"]["content"][0]["text"])
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["count"], len(FEATURES))

            send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                  "params": {"name": "list_jobs", "arguments": {"limit": 5}}})
            history = recv()
            history_payload = json.loads(
                history["result"]["content"][0]["text"])
            self.assertTrue(history_payload["ok"])
            self.assertEqual(history_payload["count"], 0)
            self.assertEqual(history_payload["jobs"], [])

            send({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                  "params": {"name": "get_report",
                             "arguments": {"format": "pdf"}}})
            bad_report = recv()
            self.assertTrue(bad_report["result"]["isError"])
            self.assertIn("不支持的报告格式",
                          bad_report["result"]["content"][0]["text"])
            # stdout must only ever carry protocol lines.
            for raw in (json.dumps(hello), json.dumps(tools)):
                self.assertTrue(raw.startswith('{"jsonrpc"'))
            process.stdin.close()
            self.assertEqual(process.wait(timeout=30), 0)
        finally:
            try:
                if process.stdin is not None:
                    process.stdin.close()
            except OSError:
                pass
            if process.poll() is None:
                process.kill()
                process.wait(timeout=10)
            if process.stderr is not None:
                process.stderr.close()


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
