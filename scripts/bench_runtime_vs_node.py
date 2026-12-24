#!/usr/bin/env python3
"""Measured franken-node vs Node.js / Bun latency & RSS benchmark (HC-003).

HC-003 claims "franken_node API latency is within 10% of Node.js for
equivalent workloads". This script measures that claim instead of inspecting
documents: it runs a fixed 6-workload suite (`hello`, `json_roundtrip`,
`compute_loop`, `fs_read`, `require_pkg`, `loopback_http`) under
`franken-node run`, `node`, and `bun` (when available) on the same host,
in a randomized interleaved schedule within a single invocation.

Rules:
  * A workload is only timed if franken-node (and bun, when active) first
    produces byte-identical stdout to node and exits 0; otherwise it is
    INVALID (a fast wrong answer is not a latency result).
  * A workload PASSes HC-003 only if the upper bound of the 95% bootstrap CI
    of median(franken) / median(node) is <= 1.10.
  * `--require-faster-than-bun` also requires the upper bound against Bun to
    be strictly below 1.0 on every workload. It takes at least 368 measured
    samples per runtime so both p99 interval tails fit their 2.5% budgets.
    The signed report keeps the Bun result separate from the HC-003 verdict.
  * Each runtime records cold-start latency + RSS, warm-dispatch p50/p95/p99
    with exact distribution-free binomial order-statistic confidence intervals,
    and per-invocation peak RSS (`ru_maxrss` via `os.wait4`). Linux records
    the launcher's resident footprint alongside each sample. Peaks at or
    below that footprint are upper bounds on the target's own usage.
  * A PASS requires all workloads, distinct runtimes, and a candidate with
    embedded source revisions. A failed trial preserves the other observations
    and excludes the incomplete workload from latency comparisons.
  * `--include-load-controls` follows the scored suite with a fresh workspace
    and live Node/Bun comparisons to separate module startup from file reads.
    These diagnostics never count toward either speed verdict.
  * `--enforce-cold-start-budget <profile>` additionally enforces
    `perf/budgets.toml` (`min_iterations`, `warmup_iterations`, and
    `profiles.<profile>.cold_start_ms` on both the first launch and the
    subsequent `hello` median) for canary CI while keeping
    top-level `verdict` strictly bound to HC-003 (`<= 1.10x` vs `node`).
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import platform
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
BUDGETS_PATH = ROOT / "perf" / "budgets.toml"
SCHEMA_VERSION = "franken-node/runtime-vs-node-bench/v2"
REPORT_SIGNATURE_DOMAIN = b"franken-node:runtime-vs-node-bench:v1:"
RATIO_CEILING = 1.10
BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20260924
INTERLEAVE_SEED = 20261118
# Even the maximum observation misses the population p99 with probability
# 0.99**n under independent sampling. Warmups and cold starts do not count.
MIN_P99_RUNS = math.ceil(math.log(0.025) / math.log(0.99))
RUN_TIMEOUT_SECONDS = 60
LOOPBACK_PORT_PLACEHOLDER = "__LOOPBACK_PORT__"
LOOPBACK_RESPONSE_BODY = b"loopback-bench-ok:42"

# Each workload prints a deterministic result so all runtimes are verified for
# byte-identical output before any timing sample is accepted.
WORKLOADS: dict[str, str] = {
    "hello": 'console.log("hello");\n',
    "json_roundtrip": (
        "const rows = [];\n"
        "for (let i = 0; i < 2000; i++) { rows.push({ id: i, name: 'row-' + i, tags: ['a', 'b'], ok: i % 2 === 0 }); }\n"
        "let text = '';\n"
        "for (let round = 0; round < 20; round++) { text = JSON.stringify(JSON.parse(JSON.stringify(rows))); }\n"
        "console.log(text.length);\n"
    ),
    "compute_loop": (
        "let acc = 0;\n"
        "for (let i = 0; i < 1000000; i++) { acc = (acc + i * i) % 1000003; }\n"
        "console.log(acc);\n"
    ),
    "fs_read": (
        "const fs = require('fs');\n"
        "const data = fs.readFileSync('bench-data.txt', 'utf8');\n"
        "console.log(data.length);\n"
    ),
    "require_pkg": (
        "const pkg = require('bench-pkg');\n"
        "console.log(pkg.computeChecksum('franken-bench', 250));\n"
    ),
    "loopback_http": (
        "const http = require('http');\n"
        f"http.get('http://127.0.0.1:{LOOPBACK_PORT_PLACEHOLDER}/ping', (res) => {{\n"
        "  let body = '';\n"
        "  res.on('data', (chunk) => { body += chunk; });\n"
        "  res.on('end', () => { console.log(body); });\n"
        "});\n"
    ),
}
FS_READ_BYTES = 1 << 20

# Keep the same observable work in the first five probes. In particular a
# string containing CommonJS syntax should not cause a builtin to load.
LOAD_CONTROLS = {
    "plain": "console.log(42);\n",
    "string_only": """const text = "require('fs')"; console.log(42);\n""",
    "path_only": "require('path'); console.log(42);\n",
    "fs_only": "require('fs'); console.log(42);\n",
    "node_fs_only": "require('node:fs'); console.log(42);\n",
}
for _name, _file, _count in (
    ("small_once", "records.txt", 1),
    ("large_once", "bench-data.txt", 1),
    ("large_eight", "bench-data.txt", 8),
):
    LOAD_CONTROLS[_name] = (
        "const fs = require('fs');\n"
        "let total = 0;\n"
        f"for (let i = 0; i < {_count}; i++) {{\n"
        f"  total += fs.readFileSync('{_file}', 'utf8').length;\n"
        "}\n"
        "console.log(total);\n"
    )

VENDORED_BENCH_PKG_JSON = json.dumps(
    {
        "name": "bench-pkg",
        "version": "1.0.0",
        "main": "index.js",
    },
    indent=2,
) + "\n"

VENDORED_BENCH_PKG_INDEX = (
    "'use strict';\n"
    "exports.computeChecksum = function computeChecksum(seed, rounds) {\n"
    "  let h = 2166136261;\n"
    "  for (let r = 0; r < rounds; r++) {\n"
    "    const text = seed + ':' + r;\n"
    "    for (let i = 0; i < text.length; i++) {\n"
    "      h = ((h ^ text.charCodeAt(i)) * 16777619) >>> 0;\n"
    "    }\n"
    "  }\n"
    "  return 'fnv1a:' + h;\n"
    "};\n"
)


class _QuietLoopbackHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(LOOPBACK_RESPONSE_BODY)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(LOOPBACK_RESPONSE_BODY)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def default_binary_path() -> Path:
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    return Path(os.environ.get("FRANKEN_NODE_BIN", target / "release" / "franken-node"))


def resolve_binary(candidate: Path) -> Path | None:
    """Resolve exactly one selected executable, without silently switching builds."""
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if resolved.is_file() and os.access(resolved, os.X_OK):
        return resolved
    return None


def resolve_bun(explicit: str | None) -> str | None:
    """Resolve optional or required Bun incumbent executable."""
    if explicit and explicit != "bun":
        path = Path(explicit)
        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())
        return shutil.which(explicit)
    found = shutil.which(explicit or "bun")
    if found:
        return found
    home_bun = Path.home() / ".bun" / "bin" / "bun"
    if home_bun.is_file() and os.access(home_bun, os.X_OK):
        return str(home_bun)
    return None


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return "sha256:" + digest.hexdigest()


def median_ratio(franken: list[float], node: list[float]) -> float:
    return statistics.median(franken) / statistics.median(node)


def bootstrap_ratio_ci(
    franken: list[float],
    node: list[float],
    resamples: int = BOOTSTRAP_RESAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> tuple[float, float]:
    """95% percentile-bootstrap CI of median(franken) / median(node)."""
    if not franken or not node:
        raise ValueError("bootstrap needs at least one sample per runtime")
    rng = random.Random(seed)
    ratios = sorted(
        median_ratio(rng.choices(franken, k=len(franken)), rng.choices(node, k=len(node)))
        for _ in range(resamples)
    )
    low = ratios[int(0.025 * (resamples - 1))]
    high = ratios[int(0.975 * (resamples - 1))]
    return low, high


def sample_quantile(samples: list[float], q: float) -> float:
    """Continuous linear-interpolation sample quantile for q in [0, 1]."""
    if not samples:
        raise ValueError("sample_quantile requires at least one sample")
    if not 0.0 <= q <= 1.0:
        raise ValueError("quantile q must lie in [0, 1]")
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    weight = pos - lo
    return ordered[lo] * (1.0 - weight) + ordered[hi] * weight


def order_statistic_quantile_ci(
    samples: list[float],
    q: float,
    confidence: float = 0.95,
) -> dict[str, Any]:
    """Exact distribution-free binomial order-statistic CI for quantile q.

    For sorted X_(1) <= ... <= X_(n), P(X_(r) <= Q_q <= X_(s)) equals
    sum_{k=r}^{s-1} C(n, k) q^k (1-q)^(n-k) for independent draws from a
    continuous distribution. If one tail cannot meet its probability budget,
    only that endpoint is clamped to the corresponding sample extreme.
    `actual_coverage` reports the binomial mass between the chosen ranks.
    """
    if not samples:
        raise ValueError("order_statistic_quantile_ci requires at least one sample")
    if not 0.0 < q < 1.0:
        raise ValueError("quantile q must lie in (0, 1)")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must lie in (0, 1)")

    ordered = sorted(samples)
    n = len(ordered)
    estimate = sample_quantile(ordered, q)
    if n == 1:
        return {
            "estimate": round(estimate, 3),
            "ci_low": round(ordered[0], 3),
            "ci_high": round(ordered[0], 3),
            "rank_low": 1,
            "rank_high": 1,
            "nominal_confidence": confidence,
            "actual_coverage": 0.0,
        }

    # Start at a binomial mode and step outwards using adjacent mass ratios.
    # Relative weights stay at most one, even when C(n, k) overflows a float
    # or both endpoint probabilities underflow. Normalize once in linear time.
    mode = min(n, math.floor((n + 1) * q))
    probs = [0.0] * (n + 1)
    probs[mode] = 1.0
    for k in range(mode, 0, -1):
        probs[k - 1] = probs[k] * (k * (1.0 - q)) / ((n - k + 1) * q)
    for k in range(mode, n):
        probs[k + 1] = probs[k] * ((n - k) * q) / ((k + 1) * (1.0 - q))
    total = math.fsum(probs)
    probs = [mass / total for mass in probs]
    alpha_half = (1.0 - confidence) / 2.0

    # Largest 1-indexed r in [1, n] with P(Q_q < X_(r)) = sum_{k=0}^{r-1} probs[k] <= alpha_half.
    r = 1
    lower_tail = probs[0]
    if lower_tail <= alpha_half + 1e-15:
        for candidate_r in range(2, n + 1):
            next_tail = lower_tail + probs[candidate_r - 1]
            if next_tail <= alpha_half + 1e-15:
                lower_tail = next_tail
                r = candidate_r
            else:
                break

    # Smallest 1-indexed s in [r, n] with sum_{k=s}^{n} probs[k] <= alpha_half.
    s = n
    upper_tail = probs[n]
    if upper_tail <= alpha_half + 1e-15:
        for candidate_s in range(n - 1, r - 1, -1):
            next_tail = upper_tail + probs[candidate_s]
            if next_tail <= alpha_half + 1e-15:
                upper_tail = next_tail
                s = candidate_s
            else:
                break

    if r >= s:
        r = max(1, s - 1)

    coverage = max(0.0, min(1.0, math.fsum(probs[r:s])))
    return {
        "estimate": round(estimate, 3),
        "ci_low": round(ordered[r - 1], 3),
        "ci_high": round(ordered[s - 1], 3),
        "rank_low": r,
        "rank_high": s,
        "nominal_confidence": confidence,
        "actual_coverage": round(coverage, 6),
    }


def summarize_runtime_samples(
    cold_start_ms: float,
    cold_maxrss_kb: int,
    warm_samples_ms: list[float],
    warm_rss_kb: list[int],
) -> dict[str, Any]:
    return {
        # Preserve sub-microsecond overruns for independent budget replay.
        "cold_start_ms": cold_start_ms,
        "cold_maxrss_kb": int(cold_maxrss_kb),
        "warm_dispatch": {
            "runs": len(warm_samples_ms),
            "p50_ms": round(sample_quantile(warm_samples_ms, 0.50), 3),
            "p95_ms": round(sample_quantile(warm_samples_ms, 0.95), 3),
            "p99_ms": round(sample_quantile(warm_samples_ms, 0.99), 3),
            "mean_ms": round(statistics.fmean(warm_samples_ms), 3),
            "stdev_ms": round(statistics.stdev(warm_samples_ms), 3) if len(warm_samples_ms) > 1 else 0.0,
            "min_ms": round(min(warm_samples_ms), 3),
            "max_ms": round(max(warm_samples_ms), 3),
            "p50_ci95": order_statistic_quantile_ci(warm_samples_ms, 0.50),
            "p95_ci95": order_statistic_quantile_ci(warm_samples_ms, 0.95),
            "p99_ci95": order_statistic_quantile_ci(warm_samples_ms, 0.99),
        },
        "rss_kb": {
            "p50_kb": int(round(sample_quantile([float(x) for x in warm_rss_kb], 0.50))),
            "p95_kb": int(round(sample_quantile([float(x) for x in warm_rss_kb], 0.95))),
            "max_kb": int(max(warm_rss_kb)),
            "samples_kb": [int(x) for x in warm_rss_kb],
        },
    }


def workload_verdict(ci_high: float, ceiling: float = RATIO_CEILING) -> str:
    return "PASS" if ci_high <= ceiling else "FAIL"


def overall_verdict(workload_verdicts: list[str]) -> str:
    if not workload_verdicts:
        return "ERROR"
    if all(v == "PASS" for v in workload_verdicts):
        return "PASS"
    return "FAIL"


def bun_workload_verdict(entry: dict[str, Any]) -> str:
    if (
        entry.get("verdict") not in ("PASS", "FAIL")
        or entry.get("interleave_mode") != "randomized_triad"
    ):
        return "INVALID"
    low, high = entry.get("franken_vs_bun_ratio_ci95", (0, 0))
    return "PASS" if 0 < low <= high < 1 else "FAIL"


def bun_speed_verdict(workloads: dict[str, Any]) -> str:
    """Require a complete triad and a strict median advantage on every workload."""
    if workloads.keys() != WORKLOADS.keys():
        return "ERROR"
    return overall_verdict([bun_workload_verdict(entry) for entry in workloads.values()])


def benchmark_exit_code(report: dict[str, Any], *, require_faster: bool, enforce_cold: bool) -> int:
    if report["verdict"] == "ERROR":
        return 2
    if "load_controls" in report:
        controls = report["load_controls"]["workloads"]
        if controls.keys() != LOAD_CONTROLS.keys() or any(
            bun_workload_verdict(entry) == "INVALID" for entry in controls.values()
        ):
            return 2
    if require_faster:
        if report.get("bun_verdict") not in ("PASS", "FAIL"):
            return 2
        if report["verdict"] != "PASS" or report["bun_verdict"] != "PASS":
            return 1
    if enforce_cold:
        return 0 if report.get("cold_start_budget", {}).get("verdict") == "PASS" else 1
    return {"PASS": 0, "FAIL": 1}.get(report["verdict"], 2)


def _normalize_ru_maxrss_kb(raw_maxrss: int) -> int:
    if raw_maxrss <= 0:
        return 0
    if sys.platform == "darwin":
        return max(1, raw_maxrss // 1024)
    return int(raw_maxrss)


class RuntimeTrial(NamedTuple):
    elapsed_ms: float
    maxrss_kb: int
    completed: subprocess.CompletedProcess[bytes]
    launcher_rss_kb: int | None = None


# Linux can charge the pre-exec address space to the child's ru_maxrss.
# Spawn from a fresh, isolated interpreter with no benchmark or site imports.
# Only this small program's stdout carries measurements. The target gets
# regular files for both streams so even large outputs cannot block wait4.
_LINUX_TRIAL = """
import os, sys, time
out, err, pipe, xfsz = map(int, sys.argv[1:5])
locale, argv = sys.argv[5], sys.argv[6:]
if locale:
    os.environ['LC_CTYPE'] = locale.partition('=')[2]
else:
    os.environ.pop('LC_CTYPE', None)
actions = [(os.POSIX_SPAWN_DUP2, out, 1), (os.POSIX_SPAWN_DUP2, err, 2),
           (os.POSIX_SPAWN_CLOSE, out), (os.POSIX_SPAWN_CLOSE, err)]
try:
    start = time.perf_counter_ns()
    pid = os.posix_spawnp(argv[0], argv, os.environ, file_actions=actions, setsigdef=(pipe, xfsz))
except OSError as exc:
    print('error', exc.errno)
else:
    _, status, usage = os.wait4(pid, 0)
    elapsed = time.perf_counter_ns() - start
    with open('/proc/self/status') as fields:
        resident_kb = int(next(line.split()[1] for line in fields if line.startswith('VmHWM:')))
    print(elapsed, usage.ru_maxrss, os.waitstatus_to_exitcode(status), resident_kb)
"""


def _linux_trial(argv: list[str], cwd: Path, env: dict[str, str] | None) -> RuntimeTrial:
    # CPython can coerce a missing or C locale during interpreter startup.
    # Preserve the distinction between an absent variable and an empty one.
    environ = os.environ if env is None else env
    locale = f"LC_CTYPE={environ['LC_CTYPE']}" if "LC_CTYPE" in environ else ""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        launcher = [
            sys.executable, "-IS", "-c", _LINUX_TRIAL,
            str(out.fileno()), str(err.fileno()), str(int(signal.SIGPIPE)), str(int(signal.SIGXFSZ)),
            locale, *argv,
        ]
        with subprocess.Popen(
            launcher, cwd=cwd, env=env, pass_fds=(out.fileno(), err.fileno()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True,
        ) as proc:
            try:
                record, diagnostic = proc.communicate(timeout=RUN_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired as exc:
                # The launcher and the timed process share this private group.
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
                out.seek(0)
                err.seek(0)
                raise subprocess.TimeoutExpired(
                    argv, RUN_TIMEOUT_SECONDS, output=out.read(), stderr=err.read()
                ) from exc
        if proc.returncode:
            raise OSError(f"RSS launcher failed ({proc.returncode}): {diagnostic[-600:].decode(errors='replace')}")
        if record.startswith(b"error "):
            errno = int(record.split()[1])
            raise OSError(errno, os.strerror(errno), argv[0])
        elapsed_ns, rss_kb, code, launcher_kb = map(int, record.split())
        out.seek(0)
        err.seek(0)
        completed = subprocess.CompletedProcess(argv, code, stdout=out.read(), stderr=err.read())
        return RuntimeTrial(elapsed_ns / 1e6, rss_kb, completed, launcher_kb)


def _run_once_with_rusage(
    argv: list[str], cwd: Path, env: dict[str, str] | None = None
) -> RuntimeTrial:
    """Execute `argv` and capture wall-clock ms + child peak RSS (`ru_maxrss` KiB)."""
    if sys.platform == "linux":
        return _linux_trial(argv, cwd, env)
    if not hasattr(os, "wait4"):
        start = time.perf_counter_ns()
        completed = subprocess.run(
            argv, cwd=cwd, env=env, capture_output=True, timeout=RUN_TIMEOUT_SECONDS, check=False
        )
        elapsed_ms = (time.perf_counter_ns() - start) / 1e6
        return RuntimeTrial(elapsed_ms, 0, completed)

    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        timed_out = threading.Event()
        start = time.perf_counter_ns()
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=out_f, stderr=err_f)

        def _kill_on_timeout() -> None:
            timed_out.set()
            try:
                proc.kill()
            except ProcessLookupError:
                pass

        timer = threading.Timer(RUN_TIMEOUT_SECONDS, _kill_on_timeout)
        timer.daemon = True
        timer.start()
        try:
            _, wait_status, rusage = os.wait4(proc.pid, 0)
            elapsed_ms = (time.perf_counter_ns() - start) / 1e6
        finally:
            timer.cancel()

        returncode = os.waitstatus_to_exitcode(wait_status)
        proc.returncode = returncode
        out_f.seek(0)
        err_f.seek(0)
        stdout_bytes = out_f.read()
        stderr_bytes = err_f.read()

        if timed_out.is_set():
            raise subprocess.TimeoutExpired(
                argv, RUN_TIMEOUT_SECONDS, output=stdout_bytes, stderr=stderr_bytes
            )

        completed = subprocess.CompletedProcess(
            args=argv,
            returncode=returncode,
            stdout=stdout_bytes,
            stderr=stderr_bytes,
        )
        return RuntimeTrial(elapsed_ms, _normalize_ru_maxrss_kb(int(rusage.ru_maxrss)), completed)


def _run_once(argv: list[str], cwd: Path) -> tuple[float, subprocess.CompletedProcess[bytes]]:
    trial = _run_once_with_rusage(argv, cwd)
    return trial.elapsed_ms, trial.completed


def _setup_workspace(
    workspace: Path,
    binary: Path,
    policy: str,
    loopback_port: int,
    env: dict[str, str] | None = None,
    *,
    load_controls: bool = False,
) -> dict[str, str]:
    init = subprocess.run(
        [str(binary), "init", "--profile", policy, "--out-dir", "."],
        cwd=workspace,
        env=env,
        capture_output=True,
        timeout=RUN_TIMEOUT_SECONDS,
        check=False,
    )
    if init.returncode != 0:
        raise RuntimeError(f"franken-node init failed: {init.stderr.decode(errors='replace')}")

    toml_path = workspace / "franken_node.toml"
    if toml_path.is_file():
        toml_text = toml_path.read_text(encoding="utf-8")
        if "allowlist = []" in toml_text:
            toml_text = toml_text.replace(
                "allowlist = []",
                (
                    "allowlist = [\n"
                    f'  {{ host = "127.0.0.1", port = {loopback_port}, reason = "benchmark loopback_http workload" }}\n'
                    "]"
                ),
            )
            toml_path.write_text(toml_text, encoding="utf-8")

    pkg_dir = workspace / "node_modules" / "bench-pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / "package.json").write_text(VENDORED_BENCH_PKG_JSON, encoding="utf-8")
    (pkg_dir / "index.js").write_text(VENDORED_BENCH_PKG_INDEX, encoding="utf-8")

    if load_controls:
        (workspace / "records.txt").write_bytes(b"record!\n" * 1023 + b"last...")  # 8191 bytes
    workloads = LOAD_CONTROLS if load_controls else WORKLOADS
    for name, source in workloads.items():
        rendered = source.replace(LOOPBACK_PORT_PLACEHOLDER, str(loopback_port))
        (workspace / f"{name}.js").write_text(rendered, encoding="utf-8")
    (workspace / "bench-data.txt").write_text("x" * FS_READ_BYTES, encoding="utf-8")
    return workloads


def _compiled_revisions(binary: Path) -> tuple[str | None, str | None]:
    """The executable may have been built on a different worker or checkout."""
    with tempfile.TemporaryDirectory(prefix="fn-bench-probe-") as directory:
        completed = subprocess.run(
            [str(binary), "ops", "health-check", "--json"],
            cwd=directory,
            capture_output=True,
            timeout=RUN_TIMEOUT_SECONDS,
            check=False,
        )
    if completed.returncode:
        return None, None
    try:
        health = json.loads(completed.stdout)
    except (ValueError, RecursionError):
        return None, None
    if (
        not isinstance(health, dict)
        or health.get("command") != "ops.health-check"
        or health.get("schema_version") != "franken-node/ops-health-check-cli/v1"
    ):
        return None, None
    revision = health.get("source_revision")
    if (
        not isinstance(revision, dict)
        or revision.get("schema_version") != "franken-node/source-revision/v1"
    ):
        return None, None
    product = revision.get("franken_node_commit")
    engine = revision.get("franken_engine_commit")
    if health.get("git_sha") != product or not all(
        isinstance(sha, str) and re.fullmatch(r"[a-f0-9]{40}", sha) and sha != "0" * 40
        for sha in (product, engine)
    ):
        return None, None
    return product, engine


def _validate_git_sha(value: str | None) -> str | None:
    if value is None:
        return None
    trimmed = value.strip().lower()
    if re.fullmatch(r"[0-9a-f]{40}", trimmed) is None:
        raise ValueError(f"expected 40-char lowercase hex git SHA, got {value!r}")
    return trimmed


def _host_fingerprint(
    binary: Path,
    node: str,
    bun: str | None = None,
    franken_engine_commit: str | None = None,
) -> dict[str, Any]:
    def version_of(argv: list[str]) -> str:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=RUN_TIMEOUT_SECONDS, check=False
        )
        if result.returncode or not result.stdout.strip():
            raise ValueError(f"{argv[0]} returned no usable version")
        return result.stdout.strip()

    explicit_engine_commit = _validate_git_sha(
        franken_engine_commit
        if franken_engine_commit is not None
        else os.environ.get("FRANKEN_ENGINE_COMMIT")
    )
    hashes = {
        "franken_node_sha256": sha256_file(binary),
        "node_sha256": sha256_file(Path(node)),
    }
    if bun:
        hashes["bun_sha256"] = sha256_file(Path(bun))
    if len(set(hashes.values())) != len(hashes):
        raise ValueError("the candidate and incumbent runtimes must be distinct executables")
    product, engine = _compiled_revisions(binary)
    if explicit_engine_commit is not None and explicit_engine_commit != engine:
        raise ValueError(
            f"requested engine commit {explicit_engine_commit} does not match the "
            f"executable's compiled revision {engine!r}"
        )

    fp: dict[str, Any] = {
        "platform": platform.platform(),
        "cpu_count": os.cpu_count(),
        "node_version": version_of([node, "--version"]),
        "bun_available": bun is not None,
        "bun_version": version_of([bun, "--version"]) if bun else None,
        "franken_node_version": version_of([str(binary), "--version"]),
        "franken_node_binary": str(binary),
        **hashes,
        "franken_node_commit": product,
        "franken_engine_commit": engine,
    }
    return fp


def load_perf_budgets(path: Path = BUDGETS_PATH) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        import tomllib
    except ImportError:
        return None
    with path.open("rb") as handle:
        return tomllib.load(handle)


def evaluate_cold_start_budget(
    workloads: dict[str, Any],
    budgets: dict[str, Any] | None,
    profile: str,
    runs: int,
    warmup: int,
) -> dict[str, Any]:
    if budgets is None:
        return {"verdict": "ERROR", "profile": profile, "detail": "perf/budgets.toml missing"}
    meta = budgets.get("meta", {})
    profile_cfg = budgets.get("profiles", {}).get(profile)
    if not isinstance(profile_cfg, dict):
        return {
            "verdict": "ERROR",
            "profile": profile,
            "detail": f"unknown budget profile {profile!r} in perf/budgets.toml",
        }
    budget_ms = float(profile_cfg.get("cold_start_ms", 0))
    early_warning_pct = float(meta.get("early_warning_pct", 80))
    min_iterations = int(meta.get("min_iterations", 30))
    min_warmup = int(meta.get("warmup_iterations", 5))
    hello = workloads.get("hello")
    if not isinstance(hello, dict) or hello.get("verdict") == "INVALID":
        return {
            "verdict": "FAIL",
            "profile": profile,
            "cold_start_budget_ms": budget_ms,
            "detail": "hello workload missing or INVALID",
        }
    runtimes = hello.get("runtimes")
    fn_stats = runtimes.get("franken-node") if isinstance(runtimes, dict) else None
    cold_first_ms = fn_stats.get("cold_start_ms") if isinstance(fn_stats, dict) else None
    samples = hello.get("franken_samples_ms")
    if (type(cold_first_ms) not in (int, float) or not math.isfinite(cold_first_ms) or cold_first_ms <= 0
            or type(runs) is not int or type(warmup) is not int
            or not isinstance(samples, list) or not samples or len(samples) != runs
            or any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0 for v in samples)):
        return {
            "verdict": "ERROR", "profile": profile, "cold_start_budget_ms": budget_ms,
            "detail": "hello requires a positive first-launch duration and complete measured samples",
        }
    p50_ms = statistics.median(samples)
    p99_ms = sample_quantile(samples, 0.99)
    sufficient_samples = runs >= min_iterations and warmup >= min_warmup
    # Keep the existing median limit. A fast warm dispatch must never
    # compensate for a slow first launch (or the reverse).
    worst_ms = max(cold_first_ms, p50_ms)
    within_budget = worst_ms <= budget_ms
    warning_threshold_ms = budget_ms * (early_warning_pct / 100.0)
    return {
        "profile": profile,
        "cold_start_budget_ms": budget_ms,
        "early_warning_threshold_ms": round(warning_threshold_ms, 3),
        "early_warning": worst_ms >= warning_threshold_ms,
        "min_iterations_required": min_iterations,
        "warmup_iterations_required": min_warmup,
        "runs_measured": runs,
        "warmup_measured": warmup,
        "sufficient_iterations": sufficient_samples,
        "hello_cold_first_ms": cold_first_ms,
        "hello_p50_ms": round(p50_ms, 3),
        "hello_p99_ms": round(p99_ms, 3),
        "hello_p99_ci95": order_statistic_quantile_ci(samples, 0.99),
        "within_budget": within_budget,
        "verdict": "PASS" if (within_budget and sufficient_samples) else "FAIL",
    }


def _parse_ed25519_seed(raw: bytes) -> bytes | None:
    try:
        text = raw.decode("utf-8")
        if "-----BEGIN" in text:
            return None
        trimmed = text.strip()
        if len(trimmed) == 64:
            return bytes.fromhex(trimmed)
    except (UnicodeDecodeError, ValueError):
        pass
    if len(raw) == 32:
        return raw
    return None


def _canonical_signing_payload(report: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in report.items() if k != "signature"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return REPORT_SIGNATURE_DOMAIN + canonical


def sign_report_ed25519(report: dict[str, Any], raw_key: bytes) -> dict[str, str] | None:
    seed = _parse_ed25519_seed(raw_key)
    if seed is None:
        return None
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError:
        return None
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    message = _canonical_signing_payload(report)
    sig_bytes = priv.sign(message)
    return {
        "scheme": "ed25519",
        "domain": REPORT_SIGNATURE_DOMAIN.decode("ascii"),
        "payload_sha256": "sha256:" + hashlib.sha256(message).hexdigest(),
        "signer_public_key_hex": pub_bytes.hex(),
        "signature_hex": sig_bytes.hex(),
    }


def verify_report_ed25519(report: dict[str, Any]) -> bool:
    sig = report.get("signature")
    if not isinstance(sig, dict) or not all(isinstance(sig.get(key), str) for key in ("scheme", "domain")):
        return False
    if (not hmac.compare_digest(sig["scheme"].encode(), b"ed25519")
            or not hmac.compare_digest(sig["domain"].encode(), REPORT_SIGNATURE_DOMAIN)):
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False

    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["signer_public_key_hex"]))
        signature_bytes = bytes.fromhex(sig["signature_hex"])
        message = _canonical_signing_payload(report)
        expected_digest = "sha256:" + hashlib.sha256(message).hexdigest()
        if not hmac.compare_digest(sig["payload_sha256"], expected_digest):
            return False
        pub.verify(signature_bytes, message)
        return True
    except (KeyError, TypeError, ValueError, InvalidSignature):
        return False


def measure(
    binary: Path,
    node: str,
    policy: str,
    runs: int,
    warmup: int,
    bun: str | None = None,
    *,
    load_controls: bool = False,
) -> tuple[dict[str, Any], bytes | None]:
    with (
        tempfile.TemporaryDirectory(prefix="fn-bench-vs-node-") as tmp,
        tempfile.TemporaryDirectory(prefix="fn-bench-state-") as state_tmp,
    ):
        workspace = Path(tmp)
        state_home = Path(state_tmp)
        os.chmod(state_home, 0o700)
        franken_env = {
            **os.environ,
            "XDG_STATE_HOME": str(state_home),
            "XDG_CACHE_HOME": str(state_home / "cache"),
        }
        with ThreadingHTTPServer(("127.0.0.1", 0), _QuietLoopbackHandler) as httpd:
            loopback_port = int(httpd.server_address[1])
            server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            server_thread.start()
            try:
                workloads = _setup_workspace(
                    workspace, binary, policy, loopback_port, env=franken_env,
                    load_controls=load_controls,
                )
                measured = _measure_in(
                    workspace, binary, node, policy, runs, warmup, bun=bun, franken_env=franken_env,
                    workloads=workloads,
                )
                key_path = workspace / ".franken-node" / "keys" / "receipt-signing.key"
                workspace_key = key_path.read_bytes() if key_path.is_file() else None
                return measured, workspace_key
            finally:
                httpd.shutdown()
                server_thread.join(timeout=5)


def _measure_in(
    workspace: Path,
    binary: Path,
    node: str,
    policy: str,
    runs: int,
    warmup: int,
    bun: str | None = None,
    franken_env: dict[str, str] | None = None,
    *,
    workloads: dict[str, str],
) -> dict[str, Any]:
    results: dict[str, Any] = {}
    load_before = os.getloadavg()
    rng = random.Random(INTERLEAVE_SEED)
    active_runtimes = ["node", "franken-node"] + (["bun"] if bun else [])

    for name in workloads:
        script = f"{name}.js"
        argvs: dict[str, list[str]] = {
            "node": [node, script],
            "franken-node": [
                str(binary),
                "run",
                script,
                "--policy",
                policy,
                "--runtime",
                "franken-engine",
                "--console-only",
            ],
        }
        if bun:
            argvs["bun"] = [bun, script]

        cold_order = rng.sample(active_runtimes, k=len(active_runtimes))
        # Draw the entire schedule up front so a failed sample cannot change
        # the interleaving for a subsequent workload.
        schedule = [
            rng.sample(active_runtimes, k=len(active_runtimes)) for _ in range(warmup + runs)
        ]
        cold_runs: dict[str, RuntimeTrial] = {}
        for runtime in cold_order:
            rt_env = franken_env if runtime == "franken-node" else None
            try:
                cold_runs[runtime] = _run_once_with_rusage(argvs[runtime], workspace, env=rt_env)
            except (OSError, subprocess.TimeoutExpired) as exc:
                results[name] = {
                    "verdict": "INVALID",
                    "detail": f"{runtime} {script} failed at cold start ({exc})",
                    "failed_runtime": runtime,
                    "failed_phase": "cold",
                }
                break
        if name in results:
            continue

        reference = cold_runs["node"].completed
        candidate = cold_runs["franken-node"].completed
        entry: dict[str, Any] = {
            "node_stdout": reference.stdout.decode(errors="replace").strip(),
            "node_exit_code": reference.returncode,
            "franken_stdout": candidate.stdout.decode(errors="replace").strip(),
            "franken_exit_code": candidate.returncode,
        }
        bun_mismatch = False
        if bun:
            bun_proc = cold_runs["bun"].completed
            entry["bun_stdout"] = bun_proc.stdout.decode(errors="replace").strip()
            entry["bun_exit_code"] = bun_proc.returncode
            bun_mismatch = bun_proc.returncode != 0 or bun_proc.stdout != reference.stdout

        if (
            reference.returncode != 0
            or candidate.returncode != 0
            or reference.stdout != candidate.stdout
            or bun_mismatch
        ):
            entry["verdict"] = "INVALID"
            entry["detail"] = (
                "runtime output/exit differs from node; latency not measured "
                f"(node exit {reference.returncode}, franken exit {candidate.returncode}"
                + (f", bun exit {cold_runs['bun'].completed.returncode})" if bun else ")")
            )
            entry["franken_stderr_tail"] = candidate.stderr.decode(errors="replace")[-600:]
            results[name] = entry
            continue

        samples_ms: dict[str, list[float]] = {rt: [] for rt in active_runtimes}
        samples_rss_kb: dict[str, list[int]] = {rt: [] for rt in active_runtimes}
        launcher_rss_kb: dict[str, list[int]] = {rt: [] for rt in active_runtimes}
        for iteration, perm in enumerate(schedule):
            # Randomized permutation per iteration prevents drift/periodic host
            # load from systematically favoring any runtime in the triad.
            for runtime in perm:
                rt_env = franken_env if runtime == "franken-node" else None
                try:
                    trial = _run_once_with_rusage(
                        argvs[runtime], workspace, env=rt_env
                    )
                except (OSError, subprocess.TimeoutExpired) as exc:
                    entry["detail"] = f"{runtime} {script} failed mid-measurement ({exc})"
                    break
                completed = trial.completed
                if completed.returncode != 0 or completed.stdout != reference.stdout:
                    entry.update({
                        "detail": f"{runtime} {script} failed or drifted mid-measurement (exit {completed.returncode})",
                        "failed_exit_code": completed.returncode,
                        "failed_stderr_tail": completed.stderr[-600:].decode(errors="replace"),
                        "failed_stdout_sha256": hashlib.sha256(completed.stdout).hexdigest(),
                        "reference_stdout_sha256": hashlib.sha256(reference.stdout).hexdigest(),
                    })
                    break
                if iteration >= warmup:
                    samples_ms[runtime].append(trial.elapsed_ms)
                    samples_rss_kb[runtime].append(trial.maxrss_kb)
                    if trial.launcher_rss_kb is not None:
                        launcher_rss_kb[runtime].append(trial.launcher_rss_kb)
            if "detail" in entry:
                entry.update({
                    "verdict": "INVALID",
                    "failed_runtime": runtime,
                    "failed_phase": "warmup" if iteration < warmup else "measurement",
                    "failed_iteration": iteration + 1 if iteration < warmup else iteration - warmup + 1,
                    "completed_samples": {rt: len(samples) for rt, samples in samples_ms.items()},
                })
                break
        if entry.get("verdict") == "INVALID":
            results[name] = entry
            continue

        ci_low, ci_high = bootstrap_ratio_ci(samples_ms["franken-node"], samples_ms["node"])
        runtimes_summary = {
            rt: summarize_runtime_samples(
                cold_start_ms=cold_runs[rt].elapsed_ms,
                cold_maxrss_kb=cold_runs[rt].maxrss_kb,
                warm_samples_ms=samples_ms[rt],
                warm_rss_kb=samples_rss_kb[rt],
            )
            for rt in active_runtimes
        }
        for rt, cold in cold_runs.items():
            if cold.launcher_rss_kb is not None:
                runtimes_summary[rt]["cold_launcher_rss_kb"] = cold.launcher_rss_kb
                runtimes_summary[rt]["rss_kb"]["launcher_samples_kb"] = launcher_rss_kb[rt]

        entry.update(
            {
                "runs": runs,
                "warmup": warmup,
                "interleave_mode": "randomized_triad" if bun else "randomized_pair",
                "interleave_seed": INTERLEAVE_SEED,
                "sampling_order": {
                    "cold": cold_order,
                    "warmup": schedule[:warmup],
                    "measured": schedule[warmup:],
                },
                "node_median_ms": round(statistics.median(samples_ms["node"]), 3),
                "franken_median_ms": round(statistics.median(samples_ms["franken-node"]), 3),
                "median_ratio": round(
                    median_ratio(samples_ms["franken-node"], samples_ms["node"]), 4
                ),
                # Preserve the inputs used by the bootstrap. Even one
                # microsecond of rounding can change a boundary decision.
                "ratio_ci95": [ci_low, ci_high],
                "node_samples_ms": samples_ms["node"],
                "franken_samples_ms": samples_ms["franken-node"],
                "runtimes": runtimes_summary,
                "verdict": workload_verdict(ci_high),
            }
        )
        if bun:
            bun_ci_low, bun_ci_high = bootstrap_ratio_ci(
                samples_ms["franken-node"], samples_ms["bun"]
            )
            entry.update(
                {
                    "bun_median_ms": round(statistics.median(samples_ms["bun"]), 3),
                    "bun_samples_ms": samples_ms["bun"],
                    "franken_vs_bun_median_ratio": round(
                        median_ratio(samples_ms["franken-node"], samples_ms["bun"]), 4
                    ),
                    # Preserve the actual decision boundary in the signed report.
                    # Both a narrow win and a narrow loss can round to 1.0000.
                    "franken_vs_bun_ratio_ci95": [bun_ci_low, bun_ci_high],
                }
            )
        results[name] = entry

    return {
        "active_runtimes": active_runtimes,
        "load_average_before": [round(x, 2) for x in load_before],
        "load_average_after": [round(x, 2) for x in os.getloadavg()],
        "workloads": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Measure franken-node vs node/bun latency & RSS (HC-003)"
    )
    parser.add_argument(
        "--bin", type=Path, default=default_binary_path(),
        help="franken-node binary (default: $FRANKEN_NODE_BIN, then release builds)"
    )
    parser.add_argument("--node", default="node", help="reference node executable")
    parser.add_argument("--bun", default="bun", help="incumbent bun executable (optional unless --require-bun)")
    parser.add_argument("--no-bun", action="store_true", help="skip bun even if installed")
    parser.add_argument(
        "--require-bun", action="store_true", help="fail with ERROR if bun is not installed"
    )
    parser.add_argument(
        "--include-load-controls", action="store_true",
        help="after the six scored workloads, diagnose CommonJS load and read costs with live Bun and Node",
    )
    parser.add_argument(
        "--require-faster-than-bun",
        action="store_true",
        help=(
            "require HC-003 and a median ratio CI entirely below 1.0 vs live Bun "
            f"on all six workloads (at least {MIN_P99_RUNS} runs per runtime for p99)"
        ),
    )
    parser.add_argument(
        "--policy", default="balanced", choices=["strict", "balanced", "legacy-risky"]
    )
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument(
        "--budget-profile",
        default="ci_dev",
        choices=["dev_local", "ci_dev", "enterprise"],
        help="perf/budgets.toml profile used to populate cold_start_budget",
    )
    parser.add_argument(
        "--enforce-cold-start-budget",
        choices=["dev_local", "ci_dev", "enterprise"],
        help="enforce perf/budgets.toml min_iterations/warmup and exit 0 iff cold_start_budget PASSes (canary gate)",
    )
    parser.add_argument(
        "--signing-key", help="optional 32-byte/64-hex Ed25519 key file used to sign the report"
    )
    parser.add_argument(
        "--franken-engine-commit",
        help=(
            "require --bin to report this compiled franken_engine SHA "
            "(defaults to $FRANKEN_ENGINE_COMMIT if set)"
        ),
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--out", help="also write the report to this path")
    args = parser.parse_args()

    budgets = load_perf_budgets()
    effective_budget_profile = args.enforce_cold_start_budget or args.budget_profile
    runs = args.runs
    warmup = args.warmup
    if args.require_faster_than_bun or (args.enforce_cold_start_budget and budgets is not None):
        meta = (budgets or {}).get("meta", {})
        runs = max(runs, int(meta.get("min_iterations", 30)))
        warmup = max(warmup, int(meta.get("warmup_iterations", 5)))
    if args.require_faster_than_bun:
        runs = max(runs, MIN_P99_RUNS)

    if runs < 3:
        parser.error("--runs must be at least 3")
    if warmup < 0:
        parser.error("--warmup must be >= 0")

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "claim_id": "HC-003",
        "ratio_ceiling": RATIO_CEILING,
        "policy": args.policy,
    }
    binary = resolve_binary(args.bin)
    node = shutil.which(args.node)
    bun = None if args.no_bun else resolve_bun(args.bun)
    if node:
        node = os.path.abspath(node)
    if bun:
        bun = os.path.abspath(bun)

    signing_key_bytes: bytes | None = None
    if args.signing_key:
        key_file = Path(args.signing_key)
        if not key_file.is_file():
            report["verdict"] = "ERROR"
            report["detail"] = f"signing key {args.signing_key!r} not found"
            rendered = json.dumps(report, indent=2, sort_keys=True)
            if args.out:
                Path(args.out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.out).write_text(rendered + "\n", encoding="utf-8")
            if args.json:
                print(rendered)
            return 2
        signing_key_bytes = key_file.read_bytes()

    require_bun = args.require_bun or args.require_faster_than_bun or args.include_load_controls
    if binary is None or node is None or (require_bun and bun is None):
        report["verdict"] = "ERROR"
        if binary is None:
            report["detail"] = "franken-node binary not found (pass --bin or set FRANKEN_NODE_BIN)"
        elif node is None:
            report["detail"] = f"reference runtime {args.node!r} not found on PATH"
        elif args.no_bun:
            report["detail"] = "--no-bun conflicts with requiring Bun"
        else:
            report["detail"] = f"incumbent runtime {args.bun!r} not found on PATH"
    else:
        try:
            report["host"] = _host_fingerprint(
                binary,
                node,
                bun=bun,
                franken_engine_commit=args.franken_engine_commit,
            )
            measured, workspace_key = measure(binary, node, args.policy, runs, warmup, bun=bun)
            report.update(measured)
            if args.include_load_controls:
                report["load_controls"], _ = measure(
                    binary, node, args.policy, runs, warmup, bun=bun, load_controls=True
                )
            for label, path in (("franken_node", binary), ("node", node), ("bun", bun)):
                if path and report["host"][f"{label}_sha256"] != sha256_file(Path(path)):
                    raise ValueError(f"{label} executable changed during measurement")
            report["verdict"] = overall_verdict(
                [w["verdict"] for w in report["workloads"].values()]
            )
            report["cold_start_budget"] = evaluate_cold_start_budget(
                report["workloads"], budgets, effective_budget_profile, runs, warmup
            )
            failures = [w["detail"] for w in report["workloads"].values() if "failed_phase" in w]
            if failures:
                report["verdict"] = "ERROR"
                report["detail"] = " | ".join(failures)
            elif report["host"]["franken_node_commit"] is None and (
                report["verdict"] == "PASS"
                or args.enforce_cold_start_budget
                or args.require_faster_than_bun
            ):
                report["verdict"] = "ERROR"
                report["detail"] = "candidate returned no verifiable compiled source revisions"
            if args.require_faster_than_bun:
                report["bun_verdict"] = (
                    "ERROR" if report["verdict"] == "ERROR" else bun_speed_verdict(report["workloads"])
                )
            # Readers must be able to check freshness on the signed report.
            report["generated_at_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            report["bootstrap_seed"] = BOOTSTRAP_SEED
            report["bootstrap_resamples"] = BOOTSTRAP_RESAMPLES
            effective_key = signing_key_bytes if signing_key_bytes is not None else workspace_key
            if effective_key is not None:
                sig = sign_report_ed25519(report, effective_key)
                if sig is not None:
                    report["signature"] = sig
                elif signing_key_bytes is not None:
                    raise ValueError("the explicitly requested report signature could not be produced")
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            report["verdict"] = "ERROR"
            report["detail"] = str(exc)

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    if args.json:
        print(rendered)
    else:
        print(f"HC-003 franken-node vs node/bun ({args.policy}): {report['verdict']}")
        for name, entry in report.get("workloads", {}).items():
            if entry["verdict"] == "INVALID":
                print(f"  {name:15s} INVALID  {entry['detail']}")
            else:
                fn_rt = entry["runtimes"]["franken-node"]
                bun_col = (
                    f"  bun {entry['bun_median_ms']:7.1f} ms"
                    f" (ratio {entry['franken_vs_bun_median_ratio']:.3f},"
                    f" upper 95% {entry['franken_vs_bun_ratio_ci95'][1]:.4f},"
                    f" {bun_workload_verdict(entry)})"
                    if "bun_median_ms" in entry
                    else ""
                )
                print(
                    f"  {name:15s} {entry['verdict']:5s} node {entry['node_median_ms']:7.1f} ms"
                    f"{bun_col}  franken {entry['franken_median_ms']:7.1f} ms"
                    f" (p99 {fn_rt['warm_dispatch']['p99_ms']:7.1f} ms,"
                    f" rss {fn_rt['rss_kb']['p50_kb']:6d} KiB)"
                    f"  ratio {entry['median_ratio']:.2f}"
                    f"  ci95 [{entry['ratio_ci95'][0]:.2f}, {entry['ratio_ci95'][1]:.2f}]"
                )
        if "bun_verdict" in report:
            print(f"  faster than Bun on every workload: {report['bun_verdict']}")
        if "load_controls" in report:
            print("  Diagnostic module load and file reads (unscored)")
            for name, entry in report["load_controls"]["workloads"].items():
                if entry["verdict"] == "INVALID":
                    print(f"  {name:15s} INVALID  {entry['detail']}")
                    continue
                print(
                    f"  {name:15s} node {entry['node_median_ms']:7.1f} ms"
                    f"  bun {entry['bun_median_ms']:7.1f} ms"
                    f"  franken {entry['franken_median_ms']:7.1f} ms"
                    f"  rss {entry['runtimes']['franken-node']['rss_kb']['p50_kb']:6d} KiB"
                )
        if "cold_start_budget" in report:
            cs = report["cold_start_budget"]
            print(
                f"  cold_start_budget ({cs.get('profile')} <= {cs.get('cold_start_budget_ms')} ms): "
                f"{cs.get('verdict')} (hello first={cs.get('hello_cold_first_ms')} ms, "
                f"p50={cs.get('hello_p50_ms')} ms, p99={cs.get('hello_p99_ms')} ms)"
            )
        if "detail" in report:
            print(f"  {report['detail']}")

    return benchmark_exit_code(
        report,
        require_faster=args.require_faster_than_bun,
        enforce_cold=bool(args.enforce_cold_start_budget),
    )


if __name__ == "__main__":
    sys.exit(main())
