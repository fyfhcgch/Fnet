#!/usr/bin/env python3
"""Benchmark Python ``python3 -m fnet`` against the Rust ``fnet-rs`` binary.

Inputs are synthetic and deterministic:

* Ethernet captures of ``--sizes`` MB (default 10, 100, 1000) written by
  ``scripts/bench.py:write_capture`` (stdlib only);
* a large auth/ceph-like text log (``--log-size-mb``, default 64 MB) for the
  log features (``checkBox_61``..``checkBox_64``).

Every measurement runs the target CLI in a fresh worker subprocess with an
isolated ``FNET_HOME`` (``tshark_cache=0`` written to ``config.ini``) and
reports wall-clock seconds plus peak RSS from ``resource.getrusage``.

Examples::

    python3 scripts/bench_rust.py --quick --python-only
    python3 scripts/bench_rust.py --sizes 10,100 --features default
    python3 scripts/bench_rust.py --sizes 10,100,1000 \\
        --out docs/RUST_PERFORMANCE.md

``docs/PERFORMANCE.md`` is never overwritten.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

try:
    import resource
except ImportError:  # pragma: no cover - Windows
    resource = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DEFAULT_RUST_BIN = ROOT / "rust" / "target" / "release" / "fnet-rs"
DEFAULT_WORKDIR = Path("/tmp/fnet-bench-rust")
DEFAULT_PYTHON = "python3 -m fnet"
DEFAULT_PCAP_FEATURES = "checkBox_10,checkBox_30"
DEFAULT_LOG_FEATURES = "checkBox_61,checkBox_62,checkBox_63,checkBox_64"

FALLBACK_DEFAULTS = {
    "pcap": ["checkBox_10", "checkBox_30"],
    "log": ["checkBox_61", "checkBox_62", "checkBox_63", "checkBox_64",
            "checkBox_65"],
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _dedupe(items) -> list[str]:
    out: list[str] = []
    for item in items:
        text = str(item).strip()
        if text and text not in out:
            out.append(text)
    return out


def resolve_features(spec: str, kind: str = "pcap") -> list[str]:
    token = str(spec or "").strip()
    lowered = token.lower()
    if lowered in ("all", "default", "defaults", ""):
        try:
            from fnet.features.registry import FEATURES
        except Exception:
            FEATURES = None
        if lowered == "all":
            if FEATURES is None:
                raise SystemExit("无法导入 fnet.features.registry，不能解析 --features all")
            return [feature.checkbox for feature in FEATURES]
        if FEATURES is not None:
            if kind == "log":
                return [feature.checkbox for feature in FEATURES
                        if feature.category == "log"]
            return [feature.checkbox for feature in FEATURES if feature.default]
        return list(FALLBACK_DEFAULTS.get(kind, FALLBACK_DEFAULTS["pcap"]))
    return _dedupe(token.split(","))


def parse_sizes(spec: str) -> list[int]:
    sizes: list[int] = []
    for token in str(spec or "").split(","):
        token = token.strip()
        if not token:
            continue
        try:
            value = int(float(token))
        except ValueError:
            raise ValueError(f"无法解析档位: {token}")
        if value > 0:
            sizes.append(value)
    return sizes


def _rss_mb(value: int) -> float:
    if sys.platform == "darwin":
        return value / (1024 * 1024)
    return value / 1024


def _fmt_seconds(value) -> str:
    if value is None:
        return "—"
    try:
        value = float(value)
    except (TypeError, ValueError):
        return "—"
    if value < 1:
        return f"{value * 1000:.0f} ms"
    if value < 60:
        return f"{value:.2f} s"
    return f"{value / 60:.1f} min"


def _parse_json(text: str) -> tuple[dict | None, str]:
    text = str(text or "").strip()
    if not text:
        return None, "empty stdout"
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        index = text.find("{")
        if index < 0:
            return None, f"invalid JSON: {exc}"
        try:
            data, _end = json.JSONDecoder().raw_decode(text[index:])
        except json.JSONDecodeError:
            return None, f"invalid JSON: {exc}"
    if not isinstance(data, dict):
        return None, f"JSON is not an object ({type(data).__name__})"
    return data, ""


# ---------------------------------------------------------------------------
# Synthetic log fixture
# ---------------------------------------------------------------------------
def _log_line(index: int) -> str:
    second = index % 60
    minute = (index // 60) % 60
    hour = 9 + (index // 3600) % 10
    day = 15 + (index // 36000) % 10
    stamp = f"2026-01-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"
    iso = f"2026-01-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{(index * 137) % 1000000:06d}+0000"
    ip = f"203.0.113.{(index % 200) + 1}"
    user = f"user{index % 97}"
    kind = index % 6
    if kind == 0:
        return (f"{iso} ceph: {index} {iso} mon.a {index % 5} : cluster "
                f"[INF] osd.{index % 12} 10.0.{index % 8}.{index % 250}:6800/"
                f"{1000 + index % 9999} pg {index % 512}.{index % 16} "
                f"object flag-{index % 100}.bin\n")
    if kind == 1:
        return (f"{iso} ceph: {index} {iso} client.admin {index % 7} : "
                f"cluster [WRN] auth: user {user} failed to authenticate "
                f"from {ip}\n")
    if kind == 2:
        return (f"{stamp} sshd[{1000 + index % 5000}]: Accepted password "
                f"for {user} from 192.168.{index % 250}.{(index * 7) % 250} "
                f"port {40000 + index % 20000} ssh2\n")
    if kind == 3:
        return (f"{stamp} sshd[{1000 + index % 5000}]: Failed password for "
                f"invalid user admin{index % 50} from {ip} "
                f"port {40000 + index % 20000} ssh2\n")
    if kind == 4:
        return (f"{stamp} web01 nginx: 10.0.{index % 8}.{index % 250} - - "
                f"[{day:02d}/Jan/2026:{hour:02d}:{minute:02d}:{second:02d} "
                f"+0000] \"GET /api/v1/item/{index % 1000}?q=flag%7Bbench%7D "
                f"HTTP/1.1\" 200 {512 + index % 4096} \"-\" \"curl/8.0\"\n")
    return (f"{stamp} web01 kernel: audit: type=1400 cmd=curl "
            f"http://198.51.100.{index % 250}/x.sh user={user} "
            f"flag{{bench_log_{index % 10}}}\n")


def write_log_fixture(path: Path, size_bytes: int) -> int:
    """Write a deterministic log of roughly ``size_bytes`` bytes."""
    written = 0
    index = 0
    with path.open("wb") as handle:
        while written < size_bytes:
            chunk = []
            for _ in range(512):
                index += 1
                chunk.append(_log_line(index))
            data = "".join(chunk).encode("utf-8")
            handle.write(data)
            written += len(data)
    return written


def _fixture_reusable(path: Path, target: int) -> bool:
    try:
        size = path.stat().st_size
    except OSError:
        return False
    return target <= size <= target + 1024 * 1024


def ensure_pcap(path: Path, mb: int, regenerate: bool) -> tuple[int, bool]:
    target = mb * 1024 * 1024
    if not regenerate and _fixture_reusable(path, target):
        return path.stat().st_size, False
    from scripts.bench import write_capture
    actual = write_capture(path, target)
    return actual, True


def ensure_log(path: Path, mb: int, regenerate: bool) -> tuple[int, bool]:
    target = mb * 1024 * 1024
    if not regenerate and _fixture_reusable(path, target):
        return path.stat().st_size, False
    actual = write_log_fixture(path, target)
    return actual, True


# ---------------------------------------------------------------------------
# Worker: one measurement in an isolated FNET_HOME
# ---------------------------------------------------------------------------
def run_worker(spec_json: str) -> int:
    spec = json.loads(spec_json)
    tool = str(spec.get("tool") or "?")
    home = tempfile.mkdtemp(prefix=f"fnet-bench-rust-{tool}-")
    result = {
        "tool": tool,
        "status": "error",
        "seconds": 0.0,
        "rss_mb": 0.0,
        "children_rss_mb": 0.0,
        "peak_rss_mb": 0.0,
        "findings": 0,
        "ok": None,
        "exit_code": None,
        "error": "",
    }
    started = time.perf_counter()
    try:
        home_path = Path(home)
        (home_path / "config.ini").write_text(
            "[config]\ntshark_cache = 0\n", encoding="utf-8")
        env = os.environ.copy()
        env["FNET_HOME"] = home
        try:
            proc = subprocess.run(
                spec["cmd"], cwd=spec.get("cwd") or str(ROOT), env=env,
                capture_output=True, text=True, encoding="utf-8",
                errors="replace",
                timeout=spec.get("timeout") if spec.get("timeout") else None)
            elapsed = time.perf_counter() - started
            result["exit_code"] = proc.returncode
            data, parse_error = _parse_json(proc.stdout)
            if data is not None:
                count = data.get("count")
                if not isinstance(count, int):
                    findings = data.get("findings")
                    count = len(findings) if isinstance(findings, list) else 0
                result["findings"] = int(count)
                result["ok"] = data.get("ok")
                result["status"] = "done" if proc.returncode == 0 else "error"
                if proc.returncode != 0:
                    result["error"] = (proc.stderr or proc.stdout)[-400:]
            else:
                result["status"] = "error"
                result["error"] = (
                    proc.stderr or proc.stdout or parse_error or "no output")[-400:]
        except subprocess.TimeoutExpired:
            elapsed = time.perf_counter() - started
            result["status"] = "timeout"
            result["error"] = f"timeout after {spec.get('timeout')}s"
        except OSError as exc:
            elapsed = time.perf_counter() - started
            result["status"] = "error"
            result["error"] = f"launch failed: {exc}"
        result["seconds"] = round(elapsed, 3)
        if resource is not None:
            usage = resource.getrusage(resource.RUSAGE_SELF)
            children = resource.getrusage(resource.RUSAGE_CHILDREN)
            result["rss_mb"] = round(_rss_mb(usage.ru_maxrss), 1)
            result["children_rss_mb"] = round(_rss_mb(children.ru_maxrss), 1)
            result["peak_rss_mb"] = max(result["rss_mb"],
                                        result["children_rss_mb"])
    finally:
        shutil.rmtree(home, ignore_errors=True)
    print("BENCH_RESULT " + json.dumps(result, ensure_ascii=False), flush=True)
    return 0 if result["status"] == "done" else 1


# ---------------------------------------------------------------------------
# Measurement driver
# ---------------------------------------------------------------------------
def _build_command(tool: str, case: dict, python_cmd: list[str],
                   rust_bin: Path) -> list[str]:
    base = list(python_cmd) if tool == "python" else [str(rust_bin)]
    return [*base, "-C", str(case["path"]),
            "--features", ",".join(case["features"]), "--json"]


def measure(tool: str, case: dict, args, python_cmd: list[str],
            rust_bin: Path) -> dict:
    spec = {
        "tool": tool,
        "cmd": _build_command(tool, case, python_cmd, rust_bin),
        "cwd": str(ROOT),
        "timeout": args.timeout,
    }
    worker_cmd = [sys.executable, str(Path(__file__).resolve()),
                  "--worker", json.dumps(spec, ensure_ascii=False)]
    try:
        proc = subprocess.run(
            worker_cmd, capture_output=True, text=True, encoding="utf-8",
            errors="replace",
            timeout=(args.timeout + 120) if args.timeout and args.timeout > 0
            else None)
        payload = None
        for line in proc.stdout.splitlines():
            if line.startswith("BENCH_RESULT "):
                try:
                    payload = json.loads(line[len("BENCH_RESULT "):])
                except json.JSONDecodeError:
                    payload = None
        if payload is None:
            payload = {
                "tool": tool, "status": "error", "seconds": 0.0,
                "rss_mb": 0.0, "children_rss_mb": 0.0, "peak_rss_mb": 0.0,
                "findings": 0, "ok": None, "exit_code": None,
                "error": (proc.stderr or proc.stdout
                          or "worker produced no result")[-400:],
            }
    except subprocess.TimeoutExpired:
        payload = {
            "tool": tool, "status": "timeout", "seconds": 0.0,
            "rss_mb": 0.0, "children_rss_mb": 0.0, "peak_rss_mb": 0.0,
            "findings": 0, "ok": None, "exit_code": None,
            "error": "worker timeout",
        }
    payload["tool"] = tool
    payload["command"] = spec["cmd"]
    return payload


def _environment(rust_bin: Path) -> dict[str, str]:
    try:
        from fnet import __version__
        from fnet.tools.runner import find_tool, tool_version
        tshark = find_tool("tshark", "")
        tshark_version = tool_version(tshark) if tshark else "not found"
    except Exception:
        __version__ = "unknown"
        tshark_version = "unknown"
    return {
        "fnet": __version__,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu_count": str(os.cpu_count() or 1),
        "tshark": tshark_version,
        "rust_bin": str(rust_bin),
        "rust_bin_exists": "yes" if rust_bin.is_file() else "no",
        "generated": _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def _tools_for_mode(mode: str) -> list[str]:
    if mode == "python-only":
        return ["python"]
    if mode == "rust-only":
        return ["rust"]
    return ["python", "rust"]


def _case_findings(case_result: dict, tool: str):
    item = case_result["tools"].get(tool)
    if not item or item.get("status") != "done":
        return None
    return item.get("findings")


def render_table(results: list[dict], tools: list[str]) -> str:
    headers = ["输入", "大小", "功能", "Python 耗时", "Rust 耗时",
               "加速比", "Python RSS", "Rust RSS", "结果一致"]
    rows: list[list[str]] = []
    for item in results:
        py = item["tools"].get("python")
        rs = item["tools"].get("rust")
        py_time = (_fmt_seconds(py.get("seconds"))
                   if py and py.get("status") == "done"
                   else (py.get("status") if py else "—"))
        rs_time = (_fmt_seconds(rs.get("seconds"))
                   if rs and rs.get("status") == "done"
                   else (rs.get("status") if rs else "—"))
        speedup = "—"
        if (py and rs and py.get("status") == "done"
                and rs.get("status") == "done" and rs.get("seconds")):
            speedup = f"{py['seconds'] / rs['seconds']:.2f}x"
        py_rss = (f"{py.get('peak_rss_mb', 0):.1f} MB"
                  if py and py.get("status") == "done" else "—")
        rs_rss = (f"{rs.get('peak_rss_mb', 0):.1f} MB"
                  if rs and rs.get("status") == "done" else "—")
        match = "—"
        if py is not None and rs is not None:
            match = ("是" if (_case_findings(item, "python") is not None
                              and _case_findings(item, "python")
                              == _case_findings(item, "rust")) else "否")
        rows.append([
            item["name"],
            f"{item['size_mb']} MB",
            str(len(item["features"])),
            py_time, rs_time, speedup, py_rss, rs_rss, match,
        ])
    widths = [len(head) for head in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))
    fmt = "  ".join(f"{{:<{width}}}" for width in widths)
    lines = [fmt.format(*headers).rstrip(),
             "  ".join("-" * width for width in widths)]
    for row in rows:
        lines.append(fmt.format(*row).rstrip())
    return "\n".join(lines)


def render_markdown(env: dict[str, str], results: list[dict],
                    tools: list[str], command: str) -> str:
    lines = [
        "# Rust 重构性能对比",
        "",
        "本文件由 `scripts/bench_rust.py` 生成，请勿手工编辑。",
        "",
        "```bash",
        command,
        "```",
        "",
        "## 运行环境",
        "",
        "| 项目 | 值 |",
        "| --- | --- |",
    ]
    for key in ("fnet", "python", "platform", "cpu_count", "tshark",
                "rust_bin", "rust_bin_exists", "generated"):
        lines.append(f"| {key} | {env.get(key, '')} |")
    lines += [
        "",
        "## 方法",
        "",
        "- 合成抓包由 `scripts/bench.py:write_capture` 生成（1200 字节 UDP 包，"
        "含 DNS、明文与二进制载荷）；合成日志为确定性 auth/ceph 风格文本日志。",
        "- 每次测量在独立子进程和独立 `FNET_HOME` 中运行目标 CLI，"
        "`config.ini` 写入 `tshark_cache = 0`。",
        "- 计时为整个 CLI 调用的墙钟时间（含 tshark 解析、报告与结果落盘）；"
        "峰值 RSS 取 `resource.getrusage` 的 `RUSAGE_CHILDREN`/`RUSAGE_SELF` 最大值。",
        "- 加速比 = Python 耗时 / Rust 耗时；同一台机器重复运行会有波动。",
        "",
        "## 结果",
        "",
        "| 输入 | 大小 | 功能 | Python 耗时 | Rust 耗时 | 加速比 | "
        "Python 峰值 RSS | Rust 峰值 RSS | 结果一致 |",
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | :---: |",
    ]
    for item in results:
        py = item["tools"].get("python")
        rs = item["tools"].get("rust")
        py_time = (_fmt_seconds(py.get("seconds"))
                   if py and py.get("status") == "done"
                   else (py.get("status") if py else "—"))
        rs_time = (_fmt_seconds(rs.get("seconds"))
                   if rs and rs.get("status") == "done"
                   else (rs.get("status") if rs else "—"))
        speedup = "—"
        if (py and rs and py.get("status") == "done"
                and rs.get("status") == "done" and rs.get("seconds")):
            speedup = f"{py['seconds'] / rs['seconds']:.2f}x"
        py_rss = (f"{py.get('peak_rss_mb', 0):.1f} MB"
                  if py and py.get("status") == "done" else "—")
        rs_rss = (f"{rs.get('peak_rss_mb', 0):.1f} MB"
                  if rs and rs.get("status") == "done" else "—")
        match = "—"
        if py is not None and rs is not None:
            match = ("是" if (_case_findings(item, "python") is not None
                              and _case_findings(item, "python")
                              == _case_findings(item, "rust")) else "否")
        features = ",".join(item["features"])
        lines.append(
            f"| `{item['name']}` | {item['size_mb']} MB | `{features}` | "
            f"{py_time} | {rs_time} | {speedup} | {py_rss} | {rs_rss} | "
            f"{match} |")
    return "\n".join(lines) + "\n"


def _guard_output(path: Path) -> str | None:
    resolved = path.resolve()
    docs_dir = (ROOT / "docs").resolve()
    protected = {
        (ROOT / "docs" / "PERFORMANCE.md").resolve(),
        (ROOT / "docs" / "PERFORMANCE.json").resolve(),
    }
    if resolved in protected or (
            resolved.parent == docs_dir
            and resolved.name.lower().startswith("performance.")):
        return (f"拒绝覆盖 {resolved}；请使用 docs/RUST_PERFORMANCE.md "
                f"等其他路径")
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench_rust.py",
        description="Python fnet 与 Rust fnet-rs 性能对比基准",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "示例：\n"
            "  python3 scripts/bench_rust.py --quick --python-only\n"
            "  python3 scripts/bench_rust.py --sizes 10,100 --out docs/RUST_PERFORMANCE.md\n"
            "默认工作目录 /tmp/fnet-bench-rust 会保留生成的合成输入，重复运行自动复用。"
        ),
    )
    parser.add_argument("--sizes", default="10,100,1000",
                        help="逗号分隔的抓包 MB 档位（默认 10,100,1000）")
    parser.add_argument("--quick", action="store_true",
                        help="快速模式：只测 10 MB 抓包与 10 MB 日志")
    parser.add_argument("--log-size-mb", type=int, default=None,
                        help="合成日志大小 MB（默认 64；--quick 时为 10）")
    parser.add_argument("--skip-log", action="store_true",
                        help="跳过合成日志基准")
    parser.add_argument("--workdir", default=str(DEFAULT_WORKDIR),
                        help="合成输入存放目录（默认 /tmp/fnet-bench-rust）")
    parser.add_argument("--regenerate", action="store_true",
                        help="强制重新生成合成输入")
    parser.add_argument("--rust-bin", default=str(DEFAULT_RUST_BIN),
                        help="Rust 二进制路径（默认 rust/target/release/fnet-rs）")
    parser.add_argument("--python", default=DEFAULT_PYTHON,
                        help='Python 命令（默认 "python3 -m fnet"）')
    parser.add_argument("--features", "--pcap-features", dest="pcap_features",
                        default=DEFAULT_PCAP_FEATURES,
                        help="抓包基准功能集（默认 " + DEFAULT_PCAP_FEATURES + "）")
    parser.add_argument("--log-features", default=DEFAULT_LOG_FEATURES,
                        help="日志基准功能集（默认 " + DEFAULT_LOG_FEATURES + "）")
    parser.add_argument("--rust-only", action="store_true",
                        help="只运行 Rust 二进制")
    parser.add_argument("--python-only", action="store_true",
                        help="只运行 Python 实现")
    parser.add_argument("--repeat", type=int, default=1,
                        help="每个 (输入, 工具) 重复次数，取最小耗时（默认 1）")
    parser.add_argument("--timeout", type=float, default=7200.0,
                        help="单次测量超时秒数（默认 7200）")
    parser.add_argument("--out", default="",
                        help="可选：Markdown 结果输出路径，例如 docs/RUST_PERFORMANCE.md"
                             "（同目录同名 .json 一并写出）")
    parser.add_argument("--json", default="",
                        help="可选：JSON 结果输出路径（默认随 --out 生成 .json）")
    parser.add_argument("--worker", default=None, help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.worker is not None:
        return run_worker(args.worker)

    if args.python_only and args.rust_only:
        parser.error("--python-only 与 --rust-only 不能同时使用")
    if args.repeat < 1:
        parser.error("--repeat 必须 >= 1")
    if args.timeout < 0:
        parser.error("--timeout 不能为负数")
    mode = ("python-only" if args.python_only
            else "rust-only" if args.rust_only else "both")
    tools = _tools_for_mode(mode)

    try:
        sizes = [10] if args.quick else parse_sizes(args.sizes)
    except ValueError as exc:
        parser.error(str(exc))
    if not sizes:
        parser.error("至少需要一个抓包档位")
    log_mb = (args.log_size_mb if args.log_size_mb is not None
              else (10 if args.quick else 64))
    if log_mb <= 0:
        parser.error("--log-size-mb 必须大于 0")

    try:
        python_cmd = shlex.split(args.python)
    except ValueError as exc:
        print(f"[bench] 无法解析 --python: {exc}", file=sys.stderr)
        return 2
    if not python_cmd:
        print("[bench] --python 不能为空", file=sys.stderr)
        return 2

    rust_bin = Path(args.rust_bin).expanduser()
    if not rust_bin.is_absolute():
        candidate = Path.cwd() / rust_bin
        rust_bin = candidate if candidate.exists() else ROOT / rust_bin
    rust_available = rust_bin.is_file() and os.access(str(rust_bin), os.X_OK)
    if "rust" in tools and not rust_available:
        if not rust_bin.exists():
            problem = f"Rust 二进制不存在: {rust_bin}"
        elif not rust_bin.is_file():
            problem = f"Rust 二进制路径不是文件: {rust_bin}"
        else:
            problem = f"Rust 二进制不可执行: {rust_bin}"
        print(f"[bench] {problem}；请先运行 cd rust && cargo build --release，"
              f"或使用 --python-only 仅测 Python。", file=sys.stderr)
        return 2

    pcap_features = resolve_features(args.pcap_features, "pcap")
    log_features = resolve_features(args.log_features, "log")
    if not pcap_features:
        parser.error("抓包功能集为空")
    if not log_features and not args.skip_log:
        parser.error("日志功能集为空")

    out_path = Path(args.out).expanduser() if args.out else None
    json_path = Path(args.json).expanduser() if args.json else None
    if out_path is not None:
        problem = _guard_output(out_path)
        if problem:
            print(f"[bench] {problem}", file=sys.stderr)
            return 2
        if json_path is None:
            json_path = out_path.with_suffix(".json")
    if json_path is not None:
        problem = _guard_output(json_path)
        if problem:
            print(f"[bench] {problem}", file=sys.stderr)
            return 2

    workdir = Path(args.workdir).expanduser()
    if not workdir.is_absolute():
        workdir = Path.cwd() / workdir
    try:
        workdir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"[bench] 无法创建临时目录 {workdir}: {exc}", file=sys.stderr)
        return 2

    # Build the case list and check disk space for inputs that must be generated.
    cases: list[dict] = []
    for mb in sizes:
        cases.append({
            "name": f"pcap-{mb}mb",
            "kind": "pcap",
            "path": workdir / f"bench-{mb}mb.pcap",
            "size_mb": mb,
            "features": pcap_features,
        })
    if not args.skip_log:
        cases.append({
            "name": f"log-{log_mb}mb",
            "kind": "log",
            "path": workdir / f"bench-{log_mb}mb.log",
            "size_mb": log_mb,
            "features": log_features,
        })

    required = 0
    for case in cases:
        target = case["size_mb"] * 1024 * 1024
        if args.regenerate or not _fixture_reusable(case["path"], target):
            required += target
    if required:
        try:
            free = shutil.disk_usage(str(workdir)).free
        except OSError:
            free = None
        if free is not None and free < required + 64 * 1024 * 1024:
            print(f"[bench] 磁盘空间不足: 需要约 {required / 1024 / 1024:.0f} MB，"
                  f"可用 {free / 1024 / 1024:.0f} MB（目录 {workdir}）",
                  file=sys.stderr)
            return 2

    print(f"[bench] 工作目录: {workdir}；工具: {', '.join(tools)}；"
          f"抓包档位: {','.join(str(mb) for mb in sizes)} MB；"
          f"日志: {log_mb} MB", flush=True)
    try:
        for case in cases:
            if case["kind"] == "pcap":
                actual, created = ensure_pcap(case["path"], case["size_mb"],
                                              args.regenerate)
            else:
                actual, created = ensure_log(case["path"], case["size_mb"],
                                             args.regenerate)
            case["size_bytes"] = actual
            state = "生成" if created else "复用"
            print(f"[bench] {state} {case['name']}: {case['path']} "
                  f"({actual:,} 字节)", flush=True)
    except OSError as exc:
        print(f"[bench] 生成合成输入失败: {exc}", file=sys.stderr)
        return 2

    env = _environment(rust_bin)
    command = "python3 scripts/bench_rust.py --sizes " + args.sizes
    if args.quick:
        command = "python3 scripts/bench_rust.py --quick"
    if args.pcap_features != DEFAULT_PCAP_FEATURES:
        command += " --features " + args.pcap_features
    if args.log_features != DEFAULT_LOG_FEATURES:
        command += " --log-features " + args.log_features

    results: list[dict] = []
    for case in cases:
        row = {
            "name": case["name"],
            "path": str(case["path"]),
            "kind": case["kind"],
            "size_mb": case["size_mb"],
            "size_bytes": case.get("size_bytes", 0),
            "features": list(case["features"]),
            "tools": {},
        }
        for tool in tools:
            best = None
            for attempt in range(args.repeat):
                item = measure(tool, case, args, python_cmd, rust_bin)
                if best is None or item.get("seconds", float("inf")) < best.get(
                        "seconds", float("inf")):
                    best = item
                status = item.get("status", "error")
                print(f"[bench] {case['name']:<14s} {tool:<6s} "
                      f"{status:<7s} {_fmt_seconds(item.get('seconds')):>8s} "
                      f"RSS {item.get('peak_rss_mb', 0):>6.1f} MB "
                      f"findings={item.get('findings', 0)}", flush=True)
                if status != "done" and item.get("error"):
                    print(f"[bench]   error: {item['error'][-200:]}", flush=True)
            row["tools"][tool] = best
        results.append(row)

    print()
    print(render_table(results, tools))

    failures = []
    for row in results:
        for tool, item in row["tools"].items():
            if item.get("status") != "done":
                failures.append((row["name"], tool,
                                 item.get("status"), item.get("error", "")))
    if failures:
        print()
        for name, tool, status, error in failures:
            print(f"[bench] 失败: {name} {tool} {status}: {error[-200:]}")

    if out_path is not None or json_path is not None:
        payload = {
            "env": env,
            "command": command,
            "mode": mode,
            "repeat": args.repeat,
            "workdir": str(workdir),
            "results": results,
        }
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                render_markdown(env, results, tools, command),
                encoding="utf-8")
            print(f"\n[bench] Markdown 结果已写入 {out_path}")
        if json_path is not None:
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            print(f"[bench] JSON 结果已写入 {json_path}")

    return 1 if failures else 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
