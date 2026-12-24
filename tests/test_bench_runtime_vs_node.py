"""Tests for scripts/bench_runtime_vs_node.py (HC-003 measured benchmark).

These cover the harness's decision logic, order-statistic quantile CIs,
peak RSS capture, Ed25519 receipt signing, cold-start budget evaluation,
and triad interleaving over all 6 workloads.
"""

from __future__ import annotations

import importlib.util
import json
import math
import os
import random
import shutil
import stat
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "bench_runtime_vs_node.py"

spec = importlib.util.spec_from_file_location("bench_runtime_vs_node", SCRIPT)
bench = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(bench)


def run_script(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        timeout=300,
        check=False,
    )


def test_installed_application_inputs_reject_substitution_and_symlinks(tmp_path):
    from scripts.bench_installed_apps import find_package, package_digest

    installed = tmp_path / "acorn@8.17.0"
    installed.mkdir()
    (installed / "package.json").write_text('{"name":"acorn","version":"8.17.0"}')
    metadata_only = package_digest(installed)
    with pytest.raises(ValueError, match="missing or modified package"):
        find_package(installed.name, tmp_path, tmp_path)
    (installed / "dist").mkdir()
    app = ROOT / "tests/fixtures/migrate_corpora/commander_command_v12_1_0.js"
    shutil.copyfile(app, installed / "dist/command.js")
    assert package_digest(installed) != metadata_only
    with pytest.raises(ValueError, match="missing or modified package"):
        find_package(installed.name, tmp_path, tmp_path)
    (installed / "entry.js").symlink_to(app)
    with pytest.raises(ValueError, match="non-regular package entry"):
        package_digest(installed)


def test_installed_application_output_gate_rejects_drift_errors_and_short_results():
    from scripts.bench_installed_apps import matches

    # Use a full repository source file as a byte stream. Changing one byte
    # must invalidate the observation even when the two lengths still agree.
    import hashlib

    source = (ROOT / "tests/fixtures/migrate_corpora/commander_command_v12_1_0.js").read_bytes()
    expected = {"bytes": len(source), "sha256": hashlib.sha256(source).hexdigest()}
    good = {"exit": 0, "stderr_bytes": 0, **expected}
    assert matches(good, expected, len(source))
    changed = hashlib.sha256(source[:-1] + bytes([source[-1] ^ 1])).hexdigest()
    for update in ({"exit": 1}, {"stderr_bytes": 1}, {"bytes": len(source) - 1}, {"sha256": changed}):
        assert not matches(good | update, expected, 1)
    assert not matches(good, expected, len(source) + 1)
    assert not matches({"error": "TimeoutExpired"}, expected, 1)
    assert not matches(good, {"error": "reference missing"}, 1)

    # Even unanimous byte agreement must fail when an independent result
    # is available and the last byte differs.
    assert matches(good, expected, len(source), source)
    assert not matches(good, expected, len(source), source[:-1] + bytes([source[-1] ^ 1]))


def test_identical_samples_give_unit_ratio_ci():
    samples = [10.0, 11.0, 12.0, 10.5, 11.5]
    low, high = bench.bootstrap_ratio_ci(samples, samples)
    assert bench.median_ratio(samples, samples) == 1.0
    assert low <= 1.0 <= high


def test_twice_as_slow_is_detected_with_tight_ci():
    node = [30.0, 31.0, 29.5, 30.5, 30.2, 29.8]
    franken = [2 * s for s in node]
    low, high = bench.bootstrap_ratio_ci(franken, node)
    assert 1.8 < low <= 2.0 <= high < 2.2
    assert bench.workload_verdict(high) == "FAIL"


def test_bootstrap_is_deterministic():
    node = [30.0, 35.0, 32.0, 31.0]
    franken = [40.0, 33.0, 38.0, 36.0]
    assert bench.bootstrap_ratio_ci(franken, node) == bench.bootstrap_ratio_ci(franken, node)


def test_ceiling_is_inclusive_at_ten_percent():
    assert bench.workload_verdict(1.10) == "PASS"
    assert bench.workload_verdict(1.1001) == "FAIL"


def test_overall_verdict_requires_every_workload_to_pass():
    assert bench.overall_verdict(["PASS", "PASS"]) == "PASS"
    assert bench.overall_verdict(["PASS", "FAIL"]) == "FAIL"
    assert bench.overall_verdict(["PASS", "INVALID"]) == "FAIL"
    assert bench.overall_verdict([]) == "ERROR"


def test_bun_advantage_needs_all_six_valid_triads_and_excludes_ties():
    # A narrow win, a tie and a narrow loss all print as 1.0000 at four places.
    # Use real bootstrap samples so the comparison exercises the unrounded CI.
    bun = [10.0] * 30
    win = bench.bootstrap_ratio_ci([9.9999] * 30, bun)
    workloads = {
        name: {
            "verdict": "PASS",
            "interleave_mode": "randomized_triad",
            "franken_vs_bun_ratio_ci95": win,
        }
        for name in bench.WORKLOADS
    }
    assert bench.bun_speed_verdict(workloads) == "PASS"
    probe = workloads["require_pkg"]
    # HC-003 has a separate incumbent and may disagree with the Bun result.
    probe["verdict"] = "FAIL"
    assert bench.bun_speed_verdict(workloads) == "PASS"
    for candidate in (bun, [10.0001] * 30, [8.0] * 16 + [12.0] * 14):
        probe["franken_vs_bun_ratio_ci95"] = bench.bootstrap_ratio_ci(candidate, bun)
        assert bench.bun_speed_verdict(workloads) == "FAIL"
    probe["franken_vs_bun_ratio_ci95"] = win
    probe["interleave_mode"] = "randomized_pair"
    assert bench.bun_speed_verdict(workloads) == "FAIL"
    probe["interleave_mode"] = "randomized_triad"
    probe["verdict"] = "INVALID"
    assert bench.bun_speed_verdict(workloads) == "FAIL"
    workloads.pop("require_pkg")
    assert bench.bun_speed_verdict(workloads) == "ERROR"


def test_strict_bun_exit_requires_both_incumbents_even_with_cold_start_canary():
    report = {"verdict": "PASS", "cold_start_budget": {"verdict": "PASS"}}
    assert bench.benchmark_exit_code(report, require_faster=True, enforce_cold=False) == 2
    report["bun_verdict"] = "FAIL"
    assert bench.benchmark_exit_code(report, require_faster=False, enforce_cold=False) == 0
    assert bench.benchmark_exit_code(report, require_faster=True, enforce_cold=True) == 1
    report["bun_verdict"] = "PASS"
    assert bench.benchmark_exit_code(report, require_faster=True, enforce_cold=True) == 0
    report["verdict"] = "FAIL"
    assert bench.benchmark_exit_code(report, require_faster=True, enforce_cold=True) == 1
    assert bench.benchmark_exit_code(report, require_faster=False, enforce_cold=True) == 0
    report["verdict"] = "PASS"
    report["cold_start_budget"]["verdict"] = "FAIL"
    assert bench.benchmark_exit_code(report, require_faster=True, enforce_cold=True) == 1


@pytest.mark.parametrize("bun_args", [("--no-bun",), ("--bun", "/nonexistent/bun")])
@pytest.mark.parametrize("flag", ["--require-faster-than-bun", "--include-load-controls"])
def test_required_triad_never_falls_back_to_pair(bun_args, flag):
    result = run_script(
        "--bin", sys.executable, "--node", sys.executable,
        flag, *bun_args, "--json",
    )
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["verdict"] == "ERROR"
    assert "bun" in report["detail"].lower()
    assert "workloads" not in report


def test_order_statistic_quantile_ci_exact_binomial_coverage():
    samples = [float(i) for i in range(1, 31)]
    ci50 = bench.order_statistic_quantile_ci(samples, 0.50, confidence=0.95)
    assert ci50["ci_low"] <= ci50["estimate"] <= ci50["ci_high"]
    assert 1 <= ci50["rank_low"] < ci50["rank_high"] <= 30
    assert ci50["actual_coverage"] >= 0.95

    ci95 = bench.order_statistic_quantile_ci(samples, 0.95, confidence=0.95)
    assert ci95["ci_low"] <= ci95["estimate"] <= ci95["ci_high"]
    assert 1 <= ci95["rank_low"] < ci95["rank_high"] <= 30
    assert 0.0 < ci95["actual_coverage"] <= 1.0

    ci99 = bench.order_statistic_quantile_ci(samples, 0.99, confidence=0.95)
    assert ci99["ci_low"] <= ci99["estimate"] <= ci99["ci_high"]
    assert 1 <= ci99["rank_low"] < ci99["rank_high"] <= 30

    single = bench.order_statistic_quantile_ci([42.5], 0.50)
    assert single["rank_low"] == 1
    assert single["rank_high"] == 1
    assert single["actual_coverage"] == 0.0


def test_strict_bun_sample_floor_bounds_the_p99_upper_tail():
    # Even using the largest observation, a draw from the upper 1% can
    # be absent. Compare that probability to 1/40 without rounding.
    n = bench.MIN_P99_RUNS
    assert 40 * 99**n <= 100**n
    assert 40 * 99 ** (n - 1) > 100 ** (n - 1)
    for count in (30, 150):
        ci = bench.order_statistic_quantile_ci(list(range(count)), 0.99)
        assert ci["actual_coverage"] < 0.95


@pytest.mark.parametrize("percentile", [50, 95, 99])
@pytest.mark.parametrize("n", [368, 1200])
def test_order_statistics_match_exact_binomial_tail_counts(n, percentile):
    # Integer enumeration is independent of the production recurrence.
    # At 1200 samples even converting the central coefficient to f64 fails.
    mass = [
        math.comb(n, k) * percentile**k * (100 - percentile) ** (n - k)
        for k in range(n + 1)
    ]
    total = 100**n
    samples = [float(i) for i in range(n, 0, -1)]
    ci = bench.order_statistic_quantile_ci(samples, percentile / 100)
    lo, hi = ci["rank_low"], ci["rank_high"]
    assert 1 <= lo < hi <= n
    assert (ci["ci_low"], ci["ci_high"]) == (lo, hi)
    # Both ranks use the full available tail budget. Moving either endpoint
    # inwards by one order statistic would exceed that tail's 2.5% bound.
    assert 40 * sum(mass[:lo]) <= total < 40 * sum(mass[: lo + 1])
    assert 40 * sum(mass[hi:]) <= total < 40 * sum(mass[hi - 1 :])
    assert 40 * sum(mass[lo:hi]) >= 38 * total
    assert ci["actual_coverage"] == round(sum(mass[lo:hi]) / total, 6)


@pytest.mark.skipif(not hasattr(os, "wait4"), reason="POSIX wait4 required for ru_maxrss")
def test_run_once_with_rusage_reports_positive_rss(tmp_path):
    trial = bench._run_once_with_rusage(
        [sys.executable, "-c", "buf = bytearray(4 * 1024 * 1024); print(len(buf))"],
        tmp_path,
    )
    assert trial.completed.returncode == 0
    assert trial.completed.stdout.strip() == b"4194304"
    assert trial.elapsed_ms > 0.0
    assert trial.maxrss_kb > 1024


@pytest.mark.skipif(sys.platform != "linux", reason="Linux task high-water mark")
def test_peak_rss_tracks_the_child_even_with_a_larger_driver(tmp_path):
    # Read the kernel's post-exec high-water mark inside the target. Neither
    # the harness nor its caller knows the number we expect in advance.
    program = """
import sys
payload = bytearray(int(sys.argv[1]) << 20)
with open('/proc/self/status') as status:
    print(next(line.split()[1] for line in status if line.startswith('VmHWM:')))
"""
    driver = bytearray(80 << 20)
    peaks = []
    for size in (8, 40, 8):
        trial = bench._run_once_with_rusage([sys.executable, "-IS", "-c", program, str(size)], tmp_path)
        actual = trial.maxrss_kb
        child = trial.completed
        assert child.returncode == 0, child.stderr
        assert abs(actual - int(child.stdout)) < 2048
        assert 0 < trial.launcher_rss_kb < actual
        peaks.append(actual)
    assert peaks[1] > max(peaks[0], peaks[2]) + 24 * 1024
    assert max(peaks) * 1024 < len(driver)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux isolated launcher")
@pytest.mark.parametrize("env", [{}, {"LC_CTYPE": "C"}, {"LC_CTYPE": ""}])
def test_rss_launcher_does_not_export_its_python_locale(tmp_path, env):
    # A second Python interpreter could mask the change by coercing it again.
    command = ["/usr/bin/env", "-0"]
    expected = subprocess.check_output(command, cwd=tmp_path, env=env, timeout=5)
    trial = bench._run_once_with_rusage(command, tmp_path, env=env)
    assert trial.completed.returncode == 0
    assert trial.completed.stdout == expected


@pytest.mark.skipif(sys.platform != "linux", reason="Linux isolated launcher")
def test_measurement_preserves_target_clock_streams_cwd_and_status(tmp_path, monkeypatch):
    program = """
import os, sys, time
assert os.getcwd() == sys.argv[1]
assert os.environ['TRIAL'] == sys.argv[2]
os.write(1, b'out' + bytes([0, 255]))
os.write(2, b'err' + bytes([254]))
time.sleep(0.03)
sys.exit(23)
"""
    argv = [sys.executable, "-IS", "-c", program, str(tmp_path), "a b $c"]
    trial = bench._run_once_with_rusage(argv, tmp_path, env={"TRIAL": argv[-1]})
    assert trial.elapsed_ms >= 30
    child = trial.completed
    assert child.args == argv
    assert child.returncode == 23
    assert child.stdout == b"out\x00\xff"
    assert child.stderr == b"err\xfe"
    with pytest.raises(FileNotFoundError):
        bench._run_once_with_rusage([str(tmp_path / "absent")], tmp_path)
    signal_exit = bench._run_once_with_rusage(
        [sys.executable, "-IS", "-c", "import os; os.kill(os.getpid(), 15)"], tmp_path
    )
    assert signal_exit.completed.returncode == -15
    monkeypatch.setattr(bench, "RUN_TIMEOUT_SECONDS", 0.5)
    sleepy = [sys.executable, "-IS", "-c", "import time; print('started', flush=True); time.sleep(20)"]
    with pytest.raises(subprocess.TimeoutExpired) as expired:
        bench._run_once_with_rusage(sleepy, tmp_path)
    assert expired.value.cmd == sleepy
    assert expired.value.output == b"started\n"


def test_ed25519_report_signing_and_tamper_rejection():
    pytest.importorskip("cryptography")
    seed_hex = ("5a" * 32).encode("ascii")
    sample_report = {
        "schema_version": bench.SCHEMA_VERSION,
        "claim_id": "HC-003",
        "verdict": "FAIL",
        "workloads": {"hello": {"franken_median_ms": 88.5}},
    }
    sig = bench.sign_report_ed25519(sample_report, seed_hex)
    assert sig is not None
    signed = dict(sample_report, signature=sig)
    assert bench.verify_report_ed25519(signed) is True
    for field, value in (("domain", "other"), ("signature_hex", None), ("payload_sha256", 0)):
        malformed = dict(signed, signature={**sig, field: value})
        assert bench.verify_report_ed25519(malformed) is False

    # Tampered metric must fail verification.
    tampered = json.loads(json.dumps(signed))
    tampered["workloads"]["hello"]["franken_median_ms"] = 12.0
    assert bench.verify_report_ed25519(tampered) is False

    # PEM blobs must be refused fail-closed.
    assert bench.sign_report_ed25519(sample_report, b"-----BEGIN PRIVATE KEY-----\n") is None


def test_cold_start_budget_evaluation_enforces_min_iterations_and_ceiling():
    budgets = bench.load_perf_budgets()
    assert budgets is not None
    fast_workloads = {
        "hello": {
            "verdict": "FAIL",
            "franken_median_ms": 95.0,
            "franken_samples_ms": [95.0] * 10,
            "runtimes": {
                "franken-node": {
                    "cold_start_ms": 110.0,
                    "warm_dispatch": {
                        "p50_ms": 95.0,
                        "p99_ms": 130.0,
                        "p99_ci95": {"ci_low": 120.0, "ci_high": 135.0},
                    },
                }
            },
        }
    }
    # Under-sampled run (runs=10 < min_iterations=30) must not PASS the budget gate.
    undersampled = bench.evaluate_cold_start_budget(
        fast_workloads, budgets, "ci_dev", runs=10, warmup=1
    )
    assert undersampled["within_budget"] is True
    assert undersampled["sufficient_iterations"] is False
    assert undersampled["verdict"] == "FAIL"

    # Full 30-iteration + 5-warmup run within 200ms ci_dev budget PASSes.
    fast_workloads["hello"]["franken_samples_ms"] = [95.0] * 30
    qualified = bench.evaluate_cold_start_budget(
        fast_workloads, budgets, "ci_dev", runs=30, warmup=5
    )
    assert qualified["verdict"] == "PASS"
    assert qualified["cold_start_budget_ms"] == 200.0

    # Exceeding enterprise 100ms ceiling FAILs enterprise while PASSing ci_dev.
    slow_workloads = json.loads(json.dumps(fast_workloads))
    slow_workloads["hello"]["franken_samples_ms"] = [140.0] * 30
    slow_workloads["hello"]["runtimes"]["franken-node"]["warm_dispatch"]["p50_ms"] = 140.0
    enterprise = bench.evaluate_cold_start_budget(
        slow_workloads, budgets, "enterprise", runs=30, warmup=5
    )
    assert enterprise["within_budget"] is False
    assert enterprise["verdict"] == "FAIL"


@pytest.mark.parametrize("first,median,verdict,warning", [
    (159.999, 150.0, "PASS", False),
    (160.0, 100.0, "PASS", True),
    (200.0, 200.0, "PASS", True),
    (200.00001, 100.0, "FAIL", True),
    (100.0, 200.00001, "FAIL", True),
    (331.067, 126.976, "FAIL", True),
])
def test_budget_requires_both_launch_and_median_before_rounding(first, median, verdict, warning):
    samples = [median] * 30
    runtime = bench.summarize_runtime_samples(first, 2000, samples, [2000] * 30)
    hello = {"runtimes": {"franken-node": runtime}, "franken_samples_ms": samples, "verdict": "PASS"}
    budget = bench.evaluate_cold_start_budget({"hello": hello}, bench.load_perf_budgets(), "ci_dev", 30, 5)
    assert budget["hello_cold_first_ms"] == first
    assert budget["verdict"] == verdict
    assert budget["early_warning"] is warning
    assert bench.benchmark_exit_code(
        {"verdict": "PASS", "cold_start_budget": budget}, require_faster=False, enforce_cold=True,
    ) == (0 if verdict == "PASS" else 1)


@pytest.mark.parametrize("bad", [None, True, 0, -1, "1", math.inf, math.nan])
def test_budget_never_falls_back_to_warm_dispatch(bad):
    runtime = {"warm_dispatch": {"p50_ms": 1.0}}
    if bad is not None:
        runtime["cold_start_ms"] = bad
    hello = {"runtimes": {"franken-node": runtime}, "franken_samples_ms": [1.0] * 30}
    for invalid in ("first", "sample", "count"):
        if invalid == "sample":
            runtime["cold_start_ms"] = 1.0
            hello["franken_samples_ms"][0] = bad
        if invalid == "count":
            hello["franken_samples_ms"] = [1.0] * 29
        result = bench.evaluate_cold_start_budget({"hello": hello}, bench.load_perf_budgets(), "ci_dev", 30, 5)
        assert result["verdict"] == "ERROR"


def test_missing_explicit_binary_is_error_not_fallback(tmp_path):
    result = run_script("--bin", str(tmp_path / "no-such-franken-node"), "--json")
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["verdict"] == "ERROR"
    assert "not found" in report["detail"]


def test_missing_environment_selection_never_runs_another_release(tmp_path, monkeypatch):
    build = tmp_path / "release"
    build.mkdir()
    (build / "franken-node").symlink_to(sys.executable)
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path))
    monkeypatch.delenv("FRANKEN_NODE_BIN", raising=False)
    assert bench.resolve_binary(bench.default_binary_path()) == Path(sys.executable).resolve()
    monkeypatch.setenv("FRANKEN_NODE_BIN", str(tmp_path / "absent"))
    assert bench.resolve_binary(bench.default_binary_path()) is None
    result = run_script("--json")
    assert result.returncode == 2
    assert "not found" in json.loads(result.stdout)["detail"]
    assert bench.resolve_binary(Path(sys.executable)) == Path(sys.executable).resolve()


@pytest.mark.skipif(shutil.which("node") is None, reason="reference runtime node not installed")
def test_wrong_output_is_invalid_and_never_timed(tmp_path):
    # Planted negative: a "franken-node" that answers every workload wrongly
    # must be rejected by the correctness guard, not benchmarked.
    fake = tmp_path / "franken-node"
    fake.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  init) exit 0 ;;\n"
        "  --version) echo fake-franken-node ;;\n"
        "  run) echo wrong-answer ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    result = run_script("--bin", str(fake), "--runs", "3", "--json")
    report = json.loads(result.stdout)
    assert result.returncode == 1
    assert report["verdict"] == "FAIL"
    assert report["host"]["franken_node_commit"] is None
    assert report["host"]["franken_engine_commit"] is None
    assert set(report["workloads"]) == set(bench.WORKLOADS)
    for entry in report["workloads"].values():
        assert entry["verdict"] == "INVALID"
        assert "franken_samples_ms" not in entry
    if shutil.which("bun"):
        controls, _ = bench.measure(
            fake, shutil.which("node"), "balanced", 3, 0,
            bun=shutil.which("bun"), load_controls=True,
        )
        for entry in controls["workloads"].values():
            assert entry["verdict"] == "INVALID"
            assert entry["node_stdout"] == entry["bun_stdout"] != entry["franken_stdout"]
            assert "franken_samples_ms" not in entry
        # A requested diagnostic must fail closed even if the scored run passed.
        scored = {"verdict": "PASS", "bun_verdict": "PASS", "load_controls": controls}
        assert bench.benchmark_exit_code(scored, require_faster=True, enforce_cold=False) == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="reference runtime node not installed")
@pytest.mark.parametrize("controls", [
    False,
    pytest.param(True, marks=pytest.mark.skipif(shutil.which("bun") is None, reason="needs live Bun")),
])
def test_triad_interleaved_e2e_all_six_workloads_and_signed_receipt(tmp_path, controls):
    node_bin = shutil.which("node")
    assert node_bin is not None
    shim = tmp_path / "franken-node"
    shim.write_text(
        "#!/bin/sh\n"
        'case "$1" in\n'
        "  init)\n"
        "    mkdir -p .franken-node/keys\n"
        f"    printf '%s\\n' '{'7b' * 32}' > .franken-node/keys/receipt-signing.key\n"
        "    printf 'allowlist = []\\n' > franken_node.toml\n"
        "    exit 0\n"
        "    ;;\n"
        "  --version)\n"
        "    echo shim-franken-node-0.2.0\n"
        "    ;;\n"
        "  run)\n"
        f'    exec "{node_bin}" "$2"\n'
        "    ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    shim.chmod(shim.stat().st_mode | stat.S_IEXEC)
    out_file = tmp_path / "report.json"
    result = run_script(
        "--bin",
        str(shim),
        "--runs",
        "3",
        "--warmup",
        "1",
        "--json",
        "--out",
        str(out_file),
        *(["--include-load-controls"] if controls else []),
    )
    assert out_file.is_file()
    report = json.loads(result.stdout)
    assert json.loads(out_file.read_bytes()) == report
    written_at = datetime.strptime(report["generated_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
    assert written_at.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
    assert report["bootstrap_resamples"] == 2000
    assert report["bootstrap_seed"] == 20260924
    assert set(report["workloads"]) == {
        "hello",
        "json_roundtrip",
        "compute_loop",
        "fs_read",
        "require_pkg",
        "loopback_http",
    }
    for wname, entry in report["workloads"].items():
        assert entry["verdict"] in ("PASS", "FAIL"), f"{wname} unexpectedly {entry}"
        assert entry["node_exit_code"] == entry["franken_exit_code"] == 0
        fn_rt = entry["runtimes"]["franken-node"]
        assert fn_rt["cold_start_ms"] > 0.0
        assert fn_rt["warm_dispatch"]["p50_ms"] > 0.0
        assert fn_rt["warm_dispatch"]["p95_ms"] >= fn_rt["warm_dispatch"]["p50_ms"]
        assert fn_rt["warm_dispatch"]["p99_ms"] >= fn_rt["warm_dispatch"]["p95_ms"]
        assert fn_rt["rss_kb"]["max_kb"] > 0
        if sys.platform == "linux":
            for measured in entry["runtimes"].values():
                assert measured["cold_launcher_rss_kb"] > 0
                assert len(measured["rss_kb"]["launcher_samples_kb"]) == 3
                assert all(kb > 0 for kb in measured["rss_kb"]["launcher_samples_kb"])
        if report["host"]["bun_available"]:
            assert "bun" in entry["runtimes"]
            assert "bun_median_ms" in entry
        # Reconstruct the percentile endpoints using only the published
        # samples and resampling parameters, including sub-microsecond data.
        for incumbent, interval in [
            ("node", "ratio_ci95"), ("bun", "franken_vs_bun_ratio_ci95"),
        ]:
            if incumbent == "bun" and not report["host"]["bun_available"]:
                continue
            observed = entry["franken_samples_ms"]
            reference = entry[f"{incumbent}_samples_ms"]
            assert len(observed) == len(reference) == entry["runs"]
            rng = random.Random(report["bootstrap_seed"])
            ratios = sorted(
                statistics.median(rng.choices(observed, k=entry["runs"]))
                / statistics.median(rng.choices(reference, k=entry["runs"]))
                for _ in range(report["bootstrap_resamples"])
            )
            assert entry[interval] == [ratios[49], ratios[1949]]
    assert report["workloads"]["loopback_http"]["node_stdout"] == "loopback-bench-ok:42"
    assert report["workloads"]["require_pkg"]["node_stdout"].startswith("fnv1a:")
    assert ("load_controls" in report) == controls
    for panel in [report, report["load_controls"]] if controls else [report]:
        rng = random.Random(20261118)
        runtimes = panel["active_runtimes"]
        names = bench.WORKLOADS if panel is report else bench.LOAD_CONTROLS
        for name in names:
            order = panel["workloads"][name]["sampling_order"]
            assert order["cold"] == rng.sample(runtimes, len(runtimes))
            assert order["warmup"] == [rng.sample(runtimes, len(runtimes))]
            assert order["measured"] == [rng.sample(runtimes, len(runtimes)) for _ in range(3)]
    if controls:
        probes = report["load_controls"]["workloads"]
        assert {k: v["node_stdout"] for k, v in probes.items()} == {
            "plain": "42", "string_only": "42", "path_only": "42",
            "fs_only": "42", "node_fs_only": "42", "small_once": "8191",
            "large_once": "1048576", "large_eight": "8388608",
        }
        for entry in probes.values():
            assert entry["verdict"] in ("PASS", "FAIL")
            assert entry["node_stdout"] == entry["franken_stdout"] == entry["bun_stdout"]
            assert all(len(entry[f"{rt}_samples_ms"]) == 3 for rt in ("node", "franken", "bun"))
        assert bench.bun_speed_verdict(probes) == "ERROR"
    if importlib.util.find_spec("cryptography") is not None:
        assert bench.verify_report_ed25519(report) is True
        redated = dict(report, generated_at_utc="2000-01-01T00:00:00Z")
        assert bench.verify_report_ed25519(redated) is False
        if controls:
            probes["fs_only"]["sampling_order"]["measured"][0].reverse()
            assert bench.verify_report_ed25519(report) is False


def test_franken_engine_commit_override_and_rejection(tmp_path):
    assert bench._validate_git_sha(None) is None
    assert bench._validate_git_sha("A" * 40) == "a" * 40
    with pytest.raises(ValueError):
        bench._validate_git_sha("not-a-40-hex-sha")

    fake = tmp_path / "franken-node"
    fake.write_text("#!/bin/sh\necho fake-0.2.0\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    result = run_script(
        "--bin",
        str(fake),
        "--runs",
        "3",
        "--franken-engine-commit",
        "invalid-sha",
        "--json",
    )
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["verdict"] == "ERROR"
    assert "40-char" in report["detail"]


def test_runtime_identity_comes_from_binary_and_requires_distinct_incumbents(tmp_path):
    # A previous build kept in another directory can have two different
    # revisions from the checkout which runs the experiment.
    binary = tmp_path / "candidate"
    health = {
        "command": "ops.health-check",
        "schema_version": "franken-node/ops-health-check-cli/v1",
        "git_sha": "1" * 40,
        "source_revision": {
            "schema_version": "franken-node/source-revision/v1",
            "franken_node_commit": "1" * 40,
            "franken_engine_commit": "2" * 40,
        },
    }
    binary.write_text(
        "#!/bin/sh\n"
        '[ "$*" = "ops health-check --json" ] || { echo version; exit; }\n'
        f"echo '{json.dumps(health)}'\n",
        encoding="utf-8",
    )
    binary.chmod(0o700)
    fp = bench._host_fingerprint(binary, sys.executable, franken_engine_commit="2" * 40)
    assert fp["franken_node_commit"] == "1" * 40
    assert fp["franken_engine_commit"] == "2" * 40
    assert fp["node_sha256"] != fp["franken_node_sha256"]
    with pytest.raises(ValueError, match="does not match"):
        bench._host_fingerprint(binary, sys.executable, franken_engine_commit="3" * 40)
    with pytest.raises(ValueError, match="distinct"):
        bench._host_fingerprint(binary, sys.executable, bun=sys.executable)


@pytest.mark.skipif(shutil.which("node") is None, reason="reference runtime node not installed")
def test_intermittent_failure_keeps_other_workloads_and_rejects_partial_times(tmp_path):
    candidate = tmp_path / "candidate"
    candidate.write_text(
        """#!/bin/sh
case "$1" in
    --version) echo test-version ;;
    run)
        if [ "$2" = "fs_read.js" ]; then
            if [ -f second ]; then
                echo "read failed" >&2
                exit 41
            fi
            if [ -f first ]; then touch second; fi
            touch first
        fi
        exec node "$2"
        ;;
esac
""",
        encoding="utf-8",
    )
    candidate.chmod(0o700)
    result = run_script("--bin", str(candidate), "--no-bun", "--runs", "3", "--warmup", "0", "--json")
    report = json.loads(result.stdout)
    assert result.returncode == 2
    assert report["verdict"] == "ERROR"
    assert set(report["workloads"]) == set(bench.WORKLOADS)
    failed = report["workloads"]["fs_read"]
    assert failed["verdict"] == "INVALID"
    assert failed["failed_runtime"] == "franken-node"
    assert failed["failed_exit_code"] == 41
    assert failed["failed_stderr_tail"] == "read failed\n"
    assert failed["failed_stdout_sha256"] != failed["reference_stdout_sha256"]
    assert failed["failed_phase"] == "measurement" and failed["failed_iteration"] == 2
    assert failed["completed_samples"]["franken-node"] == 1
    assert "franken_samples_ms" not in failed and "median_ratio" not in failed
    for name in ("hello", "loopback_http"):
        assert len(report["workloads"][name]["franken_samples_ms"]) == 3
