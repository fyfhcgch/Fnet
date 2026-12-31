"""Tests for the ``protocols.*`` aliases and parity with checkbox handlers.

``protocols.redis/postgres/mongodb/ldap/smb2`` delegate to the standalone
feature modules; ``protocols.credentials`` aggregates those same handlers.
These tests pin both the registry resolution and the end-to-end parity:
artifact names/contents and the key structured findings must match whether a
protocol is reached through ``protocols.*`` or through its checkbox.
"""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from fnet.app import build
from fnet.config import Config
from fnet.features import ldap as ldap_feature
from fnet.features import mongodb as mongodb_feature
from fnet.features import postgres as postgres_feature
from fnet.features import protocols
from fnet.features import redis as redis_feature
from fnet.features import smb as smb_feature
from fnet.features.registry import resolve
from fnet.tools.runner import find_tool
from tests.support import patch_cache_dirs

DATA = Path(__file__).resolve().parent / "data"
TSHARK = find_tool("tshark", "")

PROTOCOL_HANDLERS = (
    "protocols.credentials",
    "protocols.redis",
    "protocols.postgres",
    "protocols.mongodb",
    "protocols.ldap",
    "protocols.smb2",
    "protocols.websocket",
    "protocols.http2",
    "protocols.detect",
)

#: Artifacts that only the combined action writes (detection CSV).
EXTRA_AGGREGATE_ARTIFACTS = {"protocol_detection.csv"}
#: Job metadata files that differ per job and are not analysis artifacts.
JOB_METADATA = {"job.json", "report.txt", "report.md", "report.html",
                "findings.json", "findings.csv"}
PROTOCOL_EXTRA_VALUES = {"redis", "postgres", "mongodb", "ldap", "smb2",
                         "smb", "http", "http2"}


class _Ctx:
    """Minimal FeatureContext stand-in for delegation tests."""

    def __init__(self):
        self.reports = []
        self.progress = []

    def report(self, text, level="info"):
        self.reports.append((text, level))

    def check_cancel(self):
        return None

    def set_progress(self, value):
        self.progress.append(value)


class ProtocolsAliasTest(unittest.TestCase):
    def test_all_protocol_handlers_resolve(self):
        for handler in PROTOCOL_HANDLERS:
            self.assertTrue(callable(resolve(handler)), handler)

    def test_protocol_wrappers_delegate_to_standalone_modules(self):
        ctx = _Ctx()
        for name, module in (("redis", redis_feature),
                             ("postgres", postgres_feature),
                             ("mongodb", mongodb_feature),
                             ("ldap", ldap_feature),
                             ("smb2", smb_feature)):
            wrapper = getattr(protocols, name)
            with mock.patch.object(module, "analyze") as analyze:
                wrapper(ctx)
            analyze.assert_called_once_with(ctx)

    def test_credentials_aggregates_standalone_handlers(self):
        ctx = _Ctx()
        with mock.patch.object(protocols, "detect") as detect, \
                mock.patch.object(redis_feature, "analyze") as redis_analyze, \
                mock.patch.object(mongodb_feature, "analyze") as mongo_analyze, \
                mock.patch.object(postgres_feature, "analyze") as pg_analyze, \
                mock.patch.object(ldap_feature, "analyze") as ldap_analyze, \
                mock.patch.object(protocols, "websocket") as websocket, \
                mock.patch.object(protocols, "http2") as http2:
            protocols.credentials(ctx)
        detect.assert_called_once_with(ctx)
        redis_analyze.assert_called_once_with(ctx)
        mongo_analyze.assert_called_once_with(ctx)
        pg_analyze.assert_called_once_with(ctx)
        ldap_analyze.assert_called_once_with(ctx)
        websocket.assert_called_once_with(ctx)
        http2.assert_called_once_with(ctx)


@unittest.skipUnless(TSHARK, "需要 tshark")
class ProtocolParityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.patches = patch_cache_dirs(cls.tmp.name)
        for patch in cls.patches:
            patch.start()
        cls.runtime = build(Config(Path(cls.tmp.name) / "config.ini"))

    @classmethod
    def tearDownClass(cls):
        for patch in reversed(cls.patches):
            patch.stop()
        cls.tmp.cleanup()

    def run_job(self, pcap: str, features: list[str]):
        job = self.runtime.jobs.submit(str(DATA / pcap), features, {})
        deadline = time.time() + 120
        while job.status not in ("done", "error", "cancelled"):
            if time.time() > deadline:
                self.fail(f"任务超时: {job.id}")
            time.sleep(0.05)
        self.assertEqual(job.status, "done", job.error)
        return job

    @staticmethod
    def artifacts(job) -> dict[str, bytes]:
        result = {}
        for path in sorted(job.output_dir.iterdir()):
            if not path.is_file() or path.name in JOB_METADATA:
                continue
            result[path.name] = path.read_bytes()
        return result

    @staticmethod
    def key_findings(job) -> list[tuple]:
        normalized = []
        for item in job.findings:
            extra = item.get("extra") or {}
            protocol = str(extra.get("protocol") or "")
            if item["kind"] != "flag" and protocol not in PROTOCOL_EXTRA_VALUES:
                continue
            normalized.append((
                item["kind"], item["summary"], item.get("frame", ""),
                item.get("level", ""), item.get("detail", ""),
                json.dumps(extra, sort_keys=True, ensure_ascii=False),
            ))
        return sorted(normalized)

    def assert_parity(self, pcap: str, left: list[str], right: list[str],
                      *, exclude_artifacts=frozenset()):
        left_job = self.run_job(pcap, left)
        right_job = self.run_job(pcap, right)
        left_artifacts = self.artifacts(left_job)
        right_artifacts = self.artifacts(right_job)
        for name in exclude_artifacts:
            left_artifacts.pop(name, None)
            right_artifacts.pop(name, None)
        self.assertEqual(sorted(left_artifacts), sorted(right_artifacts))
        for name in left_artifacts:
            self.assertEqual(left_artifacts[name], right_artifacts[name],
                             f"工件内容不一致: {name}")
        self.assertEqual(self.key_findings(left_job),
                         self.key_findings(right_job))
        return left_job, right_job

    def test_protocol_deep_credentials_match_individual_checkboxes(self):
        job, _other = self.assert_parity(
            "protocol_deep.pcap",
            ["protocols.credentials"],
            ["checkBox_52", "checkBox_50", "checkBox_51"],
            exclude_artifacts=EXTRA_AGGREGATE_ARTIFACTS,
        )
        names = set(self.artifacts(job))
        for expected in ("redis_session.txt", "mongodb_commands.txt",
                         "pg_queries.txt", "pg_copy_in_1.bin",
                         "gridfs_flag.txt"):
            self.assertIn(expected, names)
        for old in ("redis_commands.txt", "mongodb_queries.txt",
                    "postgres_queries.txt"):
            self.assertNotIn(old, names)
        self.assertFalse(list(job.output_dir.glob("postgres_copy_*")))
        findings = job.findings
        credentials = {
            item["summary"]: (item.get("extra") or {}).get("secret")
            for item in findings if item["kind"] == "credential"
        }
        self.assertEqual(credentials.get("Redis AUTH admin:secret"), "secret")
        self.assertEqual(credentials.get("PostgreSQL 明文密码 pg_secret"),
                         "pg_secret")
        self.assertEqual(credentials.get("MongoDB password=mongo_pass"),
                         "mongo_pass")
        flags = {item["summary"] for item in findings if item["kind"] == "flag"}
        self.assertTrue({"flag{redis_resp3}", "flag{mongo_gridfs}",
                         "flag{pg_copy}"} <= flags)

    def test_redis_nondefault_credentials_match_checkbox(self):
        job, _other = self.assert_parity(
            "redis_nonstandard.pcap",
            ["protocols.credentials"], ["checkBox_52"],
            exclude_artifacts=EXTRA_AGGREGATE_ARTIFACTS,
        )
        names = set(self.artifacts(job))
        self.assertIn("redis_session.txt", names)
        self.assertNotIn("redis_commands.txt", names)
        session = (job.output_dir / "redis_session.txt").read_text(
            encoding="utf-8")
        self.assertIn("SET flag flag{redis_move}", session)
        creds = [item for item in job.findings
                 if item["kind"] == "credential"
                 and item["summary"] == "Redis AUTH password"]
        self.assertEqual(len(creds), 1)
        self.assertEqual((creds[0].get("extra") or {}).get("secret"),
                         "password")
        flags = {item["summary"] for item in job.findings
                 if item["kind"] == "flag"}
        self.assertIn("flag{redis_move}", flags)

    def test_ldap_credentials_match_checkbox(self):
        job, _other = self.assert_parity(
            "ldap_deep.pcap",
            ["protocols.credentials"], ["checkBox_48"],
            exclude_artifacts=EXTRA_AGGREGATE_ARTIFACTS,
        )
        names = set(self.artifacts(job))
        self.assertIn("ldap_searches.txt", names)
        self.assertIn("ldap_entries.txt", names)
        for old in ("ldap_queries.txt", "ldap_objects.txt"):
            self.assertNotIn(old, names)
        entries = (job.output_dir / "ldap_entries.txt").read_text(
            encoding="utf-8")
        self.assertIn("userPassword: P@ssw0rd", entries)
        secrets = {(item.get("extra") or {}).get("secret")
                   for item in job.findings if item["kind"] == "credential"}
        self.assertTrue({"ldap_pass", "P@ssw0rd"} <= secrets)
        flags = {item["summary"] for item in job.findings
                 if item["kind"] == "flag"}
        self.assertIn("flag{ldap_entry}", flags)

    def test_smb2_alias_matches_checkbox(self):
        job, _other = self.assert_parity(
            "smb2_deep.pcap", ["protocols.smb2"], ["checkBox_49"],
        )
        names = set(self.artifacts(job))
        self.assertIn("smb_shared_files.txt", names)
        self.assertNotIn("smb2_files.txt", names)
        exported = list(job.output_dir.glob("smb_file_*_flag.txt.bin"))
        self.assertTrue(exported)
        self.assertEqual(exported[0].read_bytes(), b"flag{smb2_file}")
        flags = {item["summary"] for item in job.findings
                 if item["kind"] == "flag"}
        self.assertIn("flag{smb2_file}", flags)


if __name__ == "__main__":
    unittest.main()
