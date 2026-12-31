#!/usr/bin/env python3
"""Reproducible ``--all`` benchmark over the tracked ``tests/data/*.pcap`` corpus.

Measures the effect of the per-job tshark memory cache and the protocol
prefilter without touching the user's real FNET_HOME/cache:

* ``baseline``  — memory cache and protocol prefilter disabled (the behaviour
  before this optimization), disk cache disabled too;
* ``optimized`` — memory cache and protocol prefilter enabled, disk cache
  still disabled so every unique query really runs tshark.

For each capture/mode the script records wall-clock time, the number of
tshark child processes spawned (counted at ``subprocess.Popen``), structured
findings and an artifact hash, and checks that both modes produce the same
result set.

Examples::

    python3 scripts/bench_corpus.py
    python3 scripts/bench_corpus.py --features all --pcaps tests/data/http_ntlm.pcap
    python3 scripts/bench_corpus.py --features default --json /tmp/bench.json
"""
from __future__ import annotations

import argparse
import datetime as _dt
import glob
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _environment() -> dict[str, str]:
    from fnet import __version__
    from fnet.tools.runner import find_tool, tool_version

    tshark = find_tool("tshark", "")
    return {
        "fnet": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": str(os.cpu_count() or 1),
        "tshark": tool_version(tshark) if tshark else "not found",
        "generated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _feature_selection(spec: str) -> list[str]:
    from fnet.features.registry import FEATURES

    token = (spec or "all").strip().lower()
    if token == "all":
        return [feature.checkbox for feature in FEATURES]
    if token in ("default", "defaults", ""):
        return [feature.checkbox for feature in FEATURES if feature.default]
    selected: list[str] = []
    for item in spec.split(","):
        item = item.strip()
        if item and item not in selected:
            selected.append(item)
    return selected


def _pcap_selection(spec: str) -> list[Path]:
    if not (spec or "").strip():
        return sorted((ROOT / "tests" / "data").glob("*.pcap"))
    paths: list[Path] = []
    for token in spec.split(","):
        token = token.strip()
        if not token:
            continue
        candidate = Path(token)
        if not candidate.is_absolute():
            candidate = (ROOT / candidate) if not candidate.exists() else candidate
        matches = sorted(glob.glob(str(candidate))) if any(
            ch in token for ch in "*?[") else [str(candidate)]
        for match in matches:
            path = Path(match)
            if path.is_file() and path not in paths:
                paths.append(path)
    return paths


def _hash(value) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         default=str).encode("utf-8", "replace")
    return hashlib.sha256(payload).hexdigest()[:16]


def _findings_payload(job) -> list[dict]:
    return [
        {
            "kind": item.get("kind"),
            "summary": item.get("summary"),
            "frame": item.get("frame"),
            "detail": item.get("detail"),
            "level": item.get("level"),
            "extra": item.get("extra"),
        }
        for item in job.findings
    ]


def _artifact_payload(job) -> list[dict]:
    skip = {"report.txt", "report.md", "report.html",
            "findings.json", "findings.csv", "job.json"}
    items = []
    for path in sorted(job.output_dir.rglob("*")):
        if not path.is_file() or path.name in skip:
            continue
        try:
            stat = path.stat()
        except OSError:
            continue
        items.append({
            "name": path.relative_to(job.output_dir).as_posix(),
            "size": stat.st_size,
        })
    return items


def run_measurement(pcap: Path, features: list[str], mode: str,
                    workdir: Path) -> dict:
    """Run one job in-process with a fresh isolated cache and count spawns."""
    from unittest import mock

    from fnet.app import build
    from fnet.config import Config
    from fnet.features import protocols as protocols_feature
    from fnet.tools import runner

    cache = workdir / f"cache-{mode}-{pcap.stem}-{time.time_ns()}"
    cache.mkdir(parents=True, exist_ok=True)
    runner._FIELD_CACHE.clear()
    protocols_feature.clear_detection_cache()
    spawned: list[list[str]] = []
    real_popen = subprocess.Popen

    def counting_popen(args, *a, **kw):
        if isinstance(args, (list, tuple)) and args:
            name = Path(str(args[0])).name.lower()
            if name.startswith("tshark"):
                spawned.append([str(item) for item in args])
        return real_popen(args, *a, **kw)

    patches = [
        mock.patch("fnet.jobs.CACHE_DIR", cache),
        mock.patch("fnet.paths.CACHE_DIR", cache),
    ]
    try:
        for patch in patches:
            patch.start()
        config = Config(workdir / f"config-{mode}-{pcap.stem}-{time.time_ns()}.ini")
        config.set("tshark_cache", "0")
        if mode == "baseline":
            config.set("tshark_mem_cache", "0")
            config.set("tshark_protocol_prefilter", "0")
        else:
            config.set("tshark_mem_cache", "1")
            config.set("tshark_protocol_prefilter", "1")
        runtime = build(config)
        with mock.patch("subprocess.Popen", side_effect=counting_popen):
            started = time.perf_counter()
            job = runtime.jobs.submit(str(pcap), features, {})
            deadline = time.time() + 1800
            while job.status not in ("done", "error", "cancelled"):
                if time.time() > deadline:
                    runtime.jobs.cancel(job.id)
                    break
                time.sleep(0.02)
            if job.thread is not None:
                job.thread.join(timeout=30)
            elapsed = time.perf_counter() - started
        logs = "\n".join(record.line for record in
                         job.log.records_since(0, limit=100000))
        return {
            "pcap": pcap.name,
            "pcap_path": str(pcap),
            "mode": mode,
            "status": job.status,
            "error": job.error or "",
            "seconds": round(elapsed, 3),
            "spawns": len(spawned),
            "findings": len(job.findings),
            "findings_hash": _hash(_findings_payload(job)),
            "artifacts": len(_artifact_payload(job)),
            "artifacts_hash": _hash(_artifact_payload(job)),
            "skip_logs": logs.count("抓包中未出现"),
        }
    finally:
        for patch in reversed(patches):
            patch.stop()
        shutil.rmtree(cache, ignore_errors=True)


def _fmt_seconds(value) -> str:
    try:
        value = float(value)
    except (TypeError, ValueError):
        return "—"
    if value < 1:
        return f"{value * 1000:.0f} ms"
    return f"{value:.2f} s"


def render_table(results: list[dict], pcap_names: list[str],
                 modes: list[str]) -> str:
    by_key = {(item["pcap"], item["mode"]): item for item in results}
    lines: list[str] = []
    if len(modes) == 2:
        lines.append(
            f"{'抓包':<24s} {'优化前耗时':>10s} {'前调用':>6s} "
            f"{'优化后耗时':>10s} {'后调用':>6s} {'耗时降幅':>8s} "
            f"{'调用降幅':>8s} {'结果一致':>8s}")
        total_before = total_after = 0.0
        spawn_before = spawn_after = 0
        same_count = 0
        for name in pcap_names:
            before = by_key.get((name, "baseline"))
            after = by_key.get((name, "optimized"))
            if before is None or after is None:
                continue
            total_before += before["seconds"]
            total_after += after["seconds"]
            spawn_before += before["spawns"]
            spawn_after += after["spawns"]
            time_drop = ((before["seconds"] - after["seconds"])
                         / before["seconds"] * 100
                         if before["seconds"] else 0.0)
            spawn_drop = ((before["spawns"] - after["spawns"])
                          / before["spawns"] * 100
                          if before["spawns"] else 0.0)
            same = (before["findings_hash"] == after["findings_hash"]
                    and before["artifacts_hash"] == after["artifacts_hash"])
            same_count += 1 if same else 0
            lines.append(
                f"{name:<24s} {_fmt_seconds(before['seconds']):>10s} "
                f"{before['spawns']:>6d} "
                f"{_fmt_seconds(after['seconds']):>10s} "
                f"{after['spawns']:>6d} {time_drop:>7.1f}% "
                f"{spawn_drop:>7.1f}% {'是' if same else '否':>8s}")
        if total_before:
            time_drop = (total_before - total_after) / total_before * 100
        else:
            time_drop = 0.0
        if spawn_before:
            spawn_drop = (spawn_before - spawn_after) / spawn_before * 100
        else:
            spawn_drop = 0.0
        lines.append("-" * 96)
        lines.append(
            f"{'合计':<24s} {_fmt_seconds(total_before):>10s} "
            f"{spawn_before:>6d} {_fmt_seconds(total_after):>10s} "
            f"{spawn_after:>6d} {time_drop:>7.1f}% {spawn_drop:>7.1f}% "
            f"{same_count}/{len(pcap_names)}")
    else:
        lines.append(f"{'抓包':<24s} {'模式':<10s} {'耗时':>10s} "
                     f"{'tshark 调用':>11s} {'结构化结果':>10s} {'状态':>8s}")
        for name in pcap_names:
            for mode in modes:
                item = by_key.get((name, mode))
                if item is None:
                    continue
                lines.append(
                    f"{name:<24s} {mode:<10s} "
                    f"{_fmt_seconds(item['seconds']):>10s} "
                    f"{item['spawns']:>11d} {item['findings']:>10d} "
                    f"{item['status']:>8s}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fnet --all benchmark over tests/data/*.pcap")
    parser.add_argument("--pcaps", default="",
                        help="逗号分隔的抓包路径或通配符（默认 tests/data/*.pcap）")
    parser.add_argument("--features", default="all",
                        help="all、default 或逗号分隔的 checkbox/handler")
    parser.add_argument("--mode", choices=("both", "baseline", "optimized"),
                        default="both", help="测量模式（默认两者都测并对比）")
    parser.add_argument("--repeat", type=int, default=1,
                        help="每种模式重复次数，取最小耗时（默认 1）")
    parser.add_argument("--json", default="", help="可选：写入 JSON 结果文件")
    parser.add_argument("--keep", action="store_true", help="保留临时目录")
    args = parser.parse_args(argv)

    pcaps = _pcap_selection(args.pcaps)
    if not pcaps:
        parser.error("没有找到抓包文件")
    features = _feature_selection(args.features)
    if not features:
        parser.error("没有选择任何功能")
    modes = (["baseline", "optimized"] if args.mode == "both"
             else [args.mode])

    workdir = Path(tempfile.mkdtemp(prefix="fnet-bench-corpus-"))
    os.environ["FNET_HOME"] = str(workdir / "home")
    env = _environment()
    results: list[dict] = []
    try:
        print(f"[bench] 抓包 {len(pcaps)} 个，功能 {len(features)} 个，"
              f"模式 {', '.join(modes)}", flush=True)
        for pcap in pcaps:
            for mode in modes:
                best = None
                for _attempt in range(max(1, args.repeat)):
                    item = run_measurement(pcap, features, mode, workdir)
                    if best is None or item["seconds"] < best["seconds"]:
                        best = item
                    print(f"[bench] {pcap.name:<24s} {mode:<10s} "
                          f"{_fmt_seconds(best['seconds']):>9s} "
                          f"调用 {best['spawns']:>3d} "
                          f"结果 {best['findings']:>3d} "
                          f"{best['status']}", flush=True)
                results.append(best)
        print()
        print(render_table(results, [pcap.name for pcap in pcaps], modes))
        if len(modes) == 2:
            mismatched = [
                item["pcap"] for item in results
                if item["mode"] == "optimized" and item["status"] != "done"
            ]
            if mismatched:
                print("失败任务: " + ", ".join(mismatched))
        if args.json:
            payload = {
                "env": env,
                "features": features,
                "modes": modes,
                "repeat": args.repeat,
                "results": results,
            }
            Path(args.json).write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            print(f"\n[bench] JSON 结果已写入 {args.json}")
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"[bench] 临时目录保留在 {workdir}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
