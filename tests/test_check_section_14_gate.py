"""Tests for scripts/check_section_14_gate.py (bd-2l4i / bd-reality-20260923-26n9r.80)."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import os
import random
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_section_14_gate.py"
ORACLE_SCRIPT = ROOT / "scripts" / "check_oracle_close_condition.py"

spec = importlib.util.spec_from_file_location("check_s14", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

oracle_spec = importlib.util.spec_from_file_location("check_oracle_cc", ORACLE_SCRIPT)
assert oracle_spec is not None and oracle_spec.loader is not None
oracle_mod = importlib.util.module_from_spec(oracle_spec)
oracle_spec.loader.exec_module(oracle_mod)

FIXED_NOW = dt.datetime(2026, 12, 13, 18, 0, 0, tzinfo=dt.timezone.utc)
FRESH_TS = "2026-12-13T12:00:00Z"
STALE_TS = "2026-11-01T00:00:00Z"
TARGET_SHA = "sha256:" + ("a" * 64)
PRIOR_SHA = "sha256:" + ("b" * 64)
TARGET_COMMIT = "1" * 40
PRIOR_COMMIT = "2" * 40
TARGET_CANDIDATE = {
    "version": "0.2.0",
    "binary_sha256": TARGET_SHA,
    "commit": TARGET_COMMIT,
}


def _write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


def _performance_panel(
    ts: str = FRESH_TS,
    binary_sha: str = TARGET_SHA,
    commit: str = TARGET_COMMIT,
    version: str = "0.2.0",
) -> dict:
    # Exact cold-start and HC-003 boundaries. One observation on either
    # side leaves the middle two observations stable under resampling.
    workloads = {}
    for name in ("hello", "fs_read", "json_roundtrip", "compute_loop", "loopback_http", "require_pkg"):
        candidate, reference, ratio = (110.0, 100.0, 1.10) if name == "fs_read" else (200.0, 200.0, 1.0)
        output = "1048576" if name == "fs_read" else name
        workloads[name] = {
            "runs": 30,
            "warmup": 5,
            "franken_samples_ms": [candidate - 1] + [candidate] * 28 + [candidate + 1],
            "node_samples_ms": [reference - 1] + [reference] * 28 + [reference + 1],
            "franken_median_ms": candidate,
            "node_median_ms": reference,
            "median_ratio": ratio,
            "ratio_ci95": [ratio, ratio],
            "interleave_mode": "randomized_pair",
            "franken_exit_code": 0,
            "node_exit_code": 0,
            "franken_stdout": output,
            "node_stdout": output,
            "verdict": "PASS",
        }
    workloads["hello"]["runtimes"] = {"franken-node": {"cold_start_ms": 200.0}}
    return {
        "schema_version": "franken-node/runtime-vs-node-bench/v2",
        "claim_id": "HC-003",
        "generated_at_utc": ts,
        "bootstrap_seed": 20260924,
        "bootstrap_resamples": 2000,
        "active_runtimes": ["node", "franken-node"],
        "policy": "balanced",
        "ratio_ceiling": 1.10,
        "verdict": "PASS",
        "host": {
            "franken_node_version": f"franken-node {version}",
            "franken_node_sha256": binary_sha,
            "franken_node_commit": commit,
            "franken_engine_commit": "e" * 40,
            "node_version": "v26.3.0",
        },
        "cold_start_budget": {
            "profile": "ci_dev", "cold_start_budget_ms": 200.0, "hello_p50_ms": 200.0,
            "hello_cold_first_ms": 200.0, "within_budget": True, "sufficient_iterations": True, "verdict": "PASS",
        },
        "workloads": workloads,
    }


def _bind_test_observations(compat: dict) -> None:
    """Supply the same evidence fields as a lockstep triad for the threshold tests."""
    def observation(output: bytes) -> dict:
        return {
            "stdout_bytes": len(output), "stderr_bytes": 0,
            "stdout_digest": "sha256:" + hashlib.sha256(output).hexdigest(),
            "stderr_digest": "sha256:" + hashlib.sha256(b"").hexdigest(),
            "stdout_truncated": False, "stderr_truncated": False,
            "exit_code": 0, "termination_kind": "exited", "timed_out": False, "elapsed_ms": 1,
        }

    for row in compat["per_test_results"]:
        row["runtime_observations"] = {
            "bun": observation(b"ok"),
            "node": observation(b"ok"),
            "franken-engine-native": observation(b"ok" if row["status"] == "pass" else b"other"),
        }
    corpus = compat["corpus"]
    corpus["result_digest"] = mod.corpus_gate.compute_result_digest(compat["per_test_results"])
    corpus["runtime_observations_digest"] = mod.corpus_gate.compute_runtime_observations_digest(compat)


def _make_passing_six_family_inputs(
    tmp_path: Path,
    *,
    ts: str = FRESH_TS,
    binary_sha: str = TARGET_SHA,
    commit: str = TARGET_COMMIT,
    version: str = "0.2.0",
) -> dict[str, Path]:
    # 1. bd-18ie: Compatibility correctness (100 core -> 99/100 = 99.0% equality, 20 high-value -> 19/20 = 95.0%, 10 edge -> 9/10 = 90.0%)
    tests = []
    for i in range(100):
        tests.append({
            "test_id": f"tc::core::{i:04d}",
            "api_family": "fs" if i < 50 else "path",
            "band": "core",
            "status": "fail" if i == 99 else "pass",
        })
    for i in range(20):
        tests.append({
            "test_id": f"tc::hv::{i:04d}",
            "api_family": "http",
            "band": "high-value",
            "status": "fail" if i == 19 else "pass",
        })
    for i in range(10):
        tests.append({
            "test_id": f"tc::edge::{i:04d}",
            "api_family": "crypto",
            "band": "edge",
            "status": "fail" if i == 9 else "pass",
        })
    compat = {
        "corpus": {
            "corpus_version": "compat-v2-test",
            "franken_node_version": version,
            "generated_at_utc": ts,
            "policy_mode": "legacy-risky",
            "product_runtime": {"runtime_id": "franken-engine-native", "version": version},
            "lockstep_topology": "triad",
            "runtime_observations_schema_version": "ccg-runtime-observations-v1",
            "reference_runtimes": [
                {"runtime_id": "node", "runtime_name": "node", "version": "v26.3.0"},
                {"runtime_id": "bun", "runtime_name": "bun", "version": "1.4.4"},
            ],
        },
        "thresholds": {
            "overall_pass_rate_min_pct": 95.0,
            "per_family_pass_rate_min_pct": 80.0,
            "band_pass_rate_min_pct": {"core": 99.0, "high-value": 95.0, "edge": 90.0},
        },
        "run_provenance": {"binary_sha256": binary_sha, "franken_node_build_git_sha": commit},
        "totals": {"total_test_cases": 130, "passed_test_cases": 127, "overall_pass_rate_pct": 97.69},
        "bands": [
            {"band": "core", "total": 100, "passed": 99, "pass_rate_pct": 99.0},
            {"band": "high-value", "total": 20, "passed": 19, "pass_rate_pct": 95.0},
            {"band": "edge", "total": 10, "passed": 9, "pass_rate_pct": 90.0},
        ],
        "api_families": [
            {"family": "crypto", "total": 10, "passed": 9, "pass_rate_pct": 90.0},
            {"family": "fs", "total": 50, "passed": 50, "pass_rate_pct": 100.0},
            {"family": "http", "total": 20, "passed": 19, "pass_rate_pct": 95.0},
            {"family": "path", "total": 50, "passed": 49, "pass_rate_pct": 98.0},
        ],
        "ci_gate": {"threshold_met": True},
        "per_test_results": tests,
    }
    _bind_test_observations(compat)

    # 2. bd-ka0n: Performance under hardening (ratio exactly 1.10 equality, hello 200.0ms equality)
    perf = _performance_panel(ts, binary_sha, commit, version)

    # 3. bd-2a6g: Containment & revocation latency (p95 == 50.0ms equality)
    containment = {
        "schema_version": "1.0.0",
        "artifact_id": "detection_latency_test",
        "generated_at_utc": ts,
        "measurement_boundary": "spawn_to_strict_block",
        "pass_criterion": {"criterion": "p95<=50ms", "passed": True},
        "candidate": {"version": version, "binary_sha256": binary_sha, "commit": commit},
        "sample_count": 10,
        "p50_ms": 12.0,
        "p95_ms": 50.0,
        "p99_ms": 50.0,
        "max_ms": 50.0,
        "cases": [
            {
                "case_id": f"c-{i}",
                "spawn_to_block_ms": 50.0 if i == 9 else float(10 + i),
                "blocked": True,
                "contained": True,
            }
            for i in range(10)
        ],
    }

    # 4. bd-jbp1: Authenticated live replay determinism (100% verified, 0 failed_stages)
    replay = {
        "schema_version": "franken-node/incident-coverage/v1",
        "generated_at_utc": ts,
        "profile": "strict",
        "verdict": "PASS",
        "candidate": {"version": version, "binary_sha256": binary_sha, "commit": commit},
        "high_severity_incidents": 3,
        "replay_verified_incidents": 3,
        "replay_verified_coverage": 1.0,
        "failed_stages": 0,
        "incidents": [
            {"incident_id": f"inc-{i}", "replay_verified": True, "verification_status": "verified"}
            for i in range(3)
        ],
    }

    # 5. bd-2ps7: Adversarial resilience (ratio == 10.0 equality)
    resilience = {
        "schema_version": "2.1.0",
        "artifact_id": "compromise_reduction_test",
        "generated_at_utc": ts,
        "status": "measured",
        "pass_criterion": {"criterion": ">=10x", "passed": True},
        "candidate": {"version": version, "binary_sha256": binary_sha, "commit": commit},
        "baseline_attempts": 10,
        "franken_attempts": 10,
        "baseline_compromised": 10,
        "franken_compromised": 0,
        "ratio": 10.0,
        "runtimes": [{"name": "node", "available": True, "version": "v26.3.0"}],
        "cases": [
            {
                "case_id": f"adv-{i}",
                "raw_runtimes": [{"runtime": "node", "compromised": True}],
                "franken": {"compromised": False, "blocked": True, "contained": True},
            }
            for i in range(10)
        ],
    }

    # 6. bd-2fkq: Migration speed & failure rate (velocity == 30000bp equality, holdout == 30000bp equality, 0% failures)
    mig_delta = {
        "schema_version": "franken-node/migration-throughput/v1",
        "generated_at": ts,
        "median_baseline_ms": 120,
        "median_tool_ms": 40,
        "velocity_ratio_bp": 30000,
        "holdout_ratio_bp": 30000,
        "required_velocity_ratio_bp": 30000,
        "bootstrap_ci95": {"ci95_low_bp": 30000, "ci95_high_bp": 30000, "resamples": 10000, "seed": 20260820},
    }
    mig_evidence = {
        "schema_version": "franken-node/migration-throughput-evidence/v1",
        "generated_at": ts,
        "binary_profile": "target-release",
        "runtime_name": "node",
        "runtime_version": "v26.3.0",
        "binary_provenance": {"version": f"franken-node {version}", "sha256": binary_sha, "measured_at_commit": commit},
        "equivalences": {
            "fx-cohort-1": {"audit_summary_matches": True, "validate_status_parity": True},
            "fx-holdout-1": {"audit_summary_matches": True, "validate_status_parity": True},
        },
        "fixtures": [
            {
                "fixture_id": "fx-cohort-1",
                "role": "cohort",
                "runs": [{"baseline_ms": 120, "tool_ms": 40} for _ in range(3)],
            },
            {
                "fixture_id": "fx-holdout-1",
                "role": "holdout",
                "runs": [{"baseline_ms": 120, "tool_ms": 40} for _ in range(3)],
            },
        ],
    }

    return {
        "bd-18ie": _write_json(tmp_path / "compat.json", compat),
        "bd-ka0n": _write_json(tmp_path / "perf.json", perf),
        "bd-2a6g": _write_json(tmp_path / "containment.json", containment),
        "bd-jbp1": _write_json(tmp_path / "replay.json", replay),
        "bd-2ps7": _write_json(tmp_path / "resilience.json", resilience),
        "bd-2fkq": _write_json(tmp_path / "migration.json", mig_delta),
        "bd-2fkq_evidence": _write_json(tmp_path / "migration_evidence.json", mig_evidence),
    }


def test_compatibility_binds_named_runtimes_and_streams(tmp_path: Path):
    path = _make_passing_six_family_inputs(tmp_path)["bd-18ie"]
    original = json.loads(path.read_bytes())

    def evaluate(data):
        return mod.evaluate_compatibility_family(
            _write_json(path, data), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )

    for edit in ("duplicate", "mislabeled", "swapped", "missing", "stream", "risk_band", "version", "absent"):
        changed = copy.deepcopy(original)
        corpus = changed["corpus"]
        refs = corpus["reference_runtimes"]
        row = changed["per_test_results"][0]
        if edit == "duplicate":
            refs[1] = refs[0]
        elif edit == "mislabeled":
            refs[1]["runtime_name"] = "node"
        elif edit == "swapped":
            refs[1], corpus["product_runtime"] = corpus["product_runtime"], refs[1]
        elif edit == "missing":
            row["runtime_observations"].pop("bun")
        elif edit == "stream":
            row["runtime_observations"]["bun"]["stdout_digest"] = "sha256:" + "1" * 64
        elif edit == "risk_band":
            row["risk_band"] = "critical"
        elif edit == "version":
            refs[0]["version"] = "v26.15.0"
        else:
            corpus.pop("runtime_observations_digest")
        assert evaluate(changed)["publication_status"] == "MALFORMED", edit

    # Bun may differ on a triad where the candidate matches Node. The
    # observation must still belong to this precise measurement.
    rows = original["per_test_results"]
    rows[0]["runtime_observations"]["bun"]["stdout_digest"] = "sha256:" + "2" * 64
    original["corpus"]["runtime_observations_digest"] = mod.corpus_gate.compute_runtime_observations_digest(original)
    rows.reverse()
    assert evaluate(original)["publication_status"] == "VALID_PASS"
    rows[-1]["runtime_observations"]["node"]["stdout_digest"] = "sha256:" + "3" * 64
    assert evaluate(original)["publication_status"] == "MALFORMED"


def test_compatibility_bun_only_uses_bun_as_reference(tmp_path: Path):
    path = _make_passing_six_family_inputs(tmp_path)["bd-18ie"]
    data = json.loads(path.read_bytes())
    corpus = data["corpus"]
    corpus["lockstep_topology"] = "dyad"
    corpus["reference_runtimes"].pop(0)
    for row in data["per_test_results"]:
        row["runtime_observations"].pop("node")
    corpus["runtime_observations_digest"] = mod.corpus_gate.compute_runtime_observations_digest(data)
    result = mod.evaluate_compatibility_family(
        _write_json(path, data), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
    )
    assert result["publication_status"] == "VALID_PASS"
    assert result["references"] == [{"name": "bun", "version": "1.4.4"}]
    data["per_test_results"][0]["runtime_observations"]["bun"]["exit_code"] = 1
    result = mod.evaluate_compatibility_family(
        _write_json(path, data), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
    )
    assert result["publication_status"] == "MALFORMED"


def test_migration_interval_replays_the_actual_pairs(tmp_path: Path):
    inputs = _make_passing_six_family_inputs(tmp_path)
    summary = json.loads(inputs["bd-2fkq"].read_bytes())
    for alteration in (
        {"ci95_low_bp": 30001}, {"ci95_high_bp": 30001}, {"seed": None},
        {"resamples": True}, {"resamples": 10**12},
    ):
        changed = copy.deepcopy(summary)
        changed["bootstrap_ci95"].update(alteration)
        result = mod.evaluate_migration_speed_failure_family(
            _write_json(tmp_path / "altered.json", changed), inputs["bd-2fkq_evidence"],
            expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW,
        )
        assert result["publication_status"] == "MALFORMED", alteration
    # A change in the raw population leaves the medians untouched but
    # widens the interval. Report the independently recovered endpoints.
    evidence = json.loads(inputs["bd-2fkq_evidence"].read_bytes())
    evidence["fixtures"][0]["runs"][0]["baseline_ms"] = 80
    result = mod.evaluate_migration_speed_failure_family(
        inputs["bd-2fkq"], _write_json(tmp_path / "altered-pairs.json", evidence),
        expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW,
    )
    assert result["publication_status"] == "MALFORMED"
    assert result["raw_recomputed"]["velocity_ratio_bp"] == 30000
    assert result["uncertainty"]["ci95_low_bp"] == 25000


class TestSelfTest:
    def test_self_test_passes(self):
        assert mod.self_test() is True


class TestConfiguration:
    def test_ten_beads(self):
        assert len(mod.SECTION_BEADS) == 10

    def test_six_metric_families(self):
        metric = [b for b in mod.SECTION_BEADS if b["kind"] == "metric_family"]
        assert len(metric) == 6

    def test_four_publication_beads(self):
        pub = [b for b in mod.SECTION_BEADS if b["kind"] == "publication"]
        assert [b["bead"] for b in pub] == ["bd-3h1g", "bd-wzjl", "bd-yz3t", "bd-3v8g"]

    def test_all_scripts_tests_and_evidence_exist(self):
        for entry in mod.SECTION_BEADS:
            assert (ROOT / entry["script"]).exists(), f"Missing: {entry['script']}"
            assert (ROOT / entry["test"]).exists(), f"Missing: {entry['test']}"
            ev = ROOT / "artifacts" / "section_14" / entry["bead"] / "verification_evidence.json"
            assert ev.exists(), f"Missing: {ev}"


class TestRealRepoSeparation:
    def test_real_repo_separates_structural_pass_from_measured_losses(self, tmp_path: Path):
        jsonl_out = tmp_path / "audit.jsonl"
        md_out = tmp_path / "summary.md"
        dsr_out = tmp_path / "dsr.json"
        rep_out = tmp_path / "report.json"

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--json",
                "--no-exec",
                "--report-out",
                str(rep_out),
                "--markdown-out",
                str(md_out),
                "--dsr-out",
                str(dsr_out),
                "--jsonl-out",
                str(jsonl_out),
            ],
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=60,
        )
        # Qualification mode MUST block and exit 1 when real measured artifacts fail!
        assert proc.returncode == 1
        data = json.loads(proc.stdout)
        assert data["schema_version"] == mod.SCHEMA_VERSION
        assert data["bead_id"] == "bd-2l4i"
        assert data["section"] == "14"
        assert data["structural_verdict"] == "PASS"
        assert data["beads_passing"] == 10
        assert data["publication_verdict"] == "PASS"
        assert data["measured_verdict"] == "FAIL"
        assert data["release_qualification_verdict"] == "BLOCKED"
        assert data["verdict"] == "FAIL"
        assert mod.verify_report_integrity(data) == []

        # Verify real raw losses are preserved honestly
        assert data["measured_families"]["bd-18ie"]["publication_status"] == "VALID_LOSS"
        assert data["measured_families"]["bd-ka0n"]["publication_status"] == "VALID_LOSS"
        assert len(data["measured_families"]["bd-ka0n"]["raw_losses"]) == 6
        assert data["measured_families"]["bd-jbp1"]["missing_reason"] == (
            "superseded_legacy_fixture_matrix_requires_authenticated_incident_coverage_report"
        )
        assert "epoch_sentinel_timestamp" in data["measured_families"]["bd-2fkq"]["disqualification_reasons"]

        # Verify Markdown, /dsr, and JSONL readers all agree
        md_text = md_out.read_text(encoding="utf-8")
        assert "Structural Gate" in md_text and "BLOCKED" in md_text and data["content_hash"] in md_text
        dsr_data = json.loads(dsr_out.read_text(encoding="utf-8"))
        assert dsr_data["release_qualification_verdict"] == "BLOCKED"
        assert dsr_data["section_14_report_digest"] == data["content_hash"]
        oracle_check = oracle_mod.verify_section_14_benchmark_report(rep_out)
        assert oracle_check["release_qualified"] is False
        assert oracle_check["classification"] == "VALID_PUBLICATION_WITH_MEASURED_LOSS_OR_UNQUALIFIED"

        rows = [json.loads(line) for line in jsonl_out.read_text(encoding="utf-8").splitlines()]
        assert len(rows) == 7  # 6 families + before/after summary
        assert rows[-1]["record_type"] == "section_14_before_after_summary"

    def test_allow_published_loss_exits_zero_for_valid_losses(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", "--no-exec", "--allow-published-loss"],
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=60,
        )
        assert proc.returncode == 0
        data = json.loads(proc.stdout)
        assert data["structural_verdict"] == "PASS"
        assert data["publication_verdict"] == "PASS"
        assert data["measured_verdict"] == "FAIL"
        assert data["release_qualification_verdict"] == "BLOCKED"


def test_hc003_replays_interval_even_when_the_median_passes(tmp_path: Path):
    path = tmp_path / "perf.json"
    perf = _performance_panel()
    # Median 1.0, but enough slow rounds that the upper bound is 1.2.
    row = perf["workloads"]["compute_loop"]
    row["node_samples_ms"] = [200.0] * 30
    row["franken_samples_ms"] = [200.0] * 16 + [240.0] * 14
    row["ratio_ci95"] = [1.0, 1.10]
    result = mod.evaluate_performance_hardening_family(
        _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
    )
    assert result["publication_status"] == "MALFORMED"
    assert result["raw_recomputed"]["workloads"]["compute_loop"]["ratio_ci95"] == [1.0, 1.2]
    assert result["raw_recomputed"]["workloads_within_budget"] == 5
    assert any("compute_loop.ratio_ci95" in reason for reason in result["summary_contradictions"])

    row["ratio_ci95"] = [1.0, 1.2]
    row["verdict"] = perf["verdict"] = "FAIL"
    honest = mod.evaluate_performance_hardening_family(
        _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
    )
    assert honest["publication_status"] == "VALID_LOSS"
    assert honest["raw_losses"][0]["reasons"] == ["ratio_ci95_high_exceeds_ceiling:1.2000>1.1000"]

    perf["ratio_ceiling"] = 5.0
    row["verdict"] = perf["verdict"] = "PASS"
    inflated = mod.evaluate_performance_hardening_family(
        _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
    )
    assert inflated["publication_status"] == "MALFORMED"
    assert inflated["budget"]["ratio_ceiling"] == 1.10
    assert inflated["raw_losses"] == honest["raw_losses"]


def test_hc003_first_launch_is_independent_of_ratio_and_warm_median(tmp_path: Path):
    perf = _performance_panel()
    runtime = perf["workloads"]["hello"]["runtimes"]["franken-node"]
    budget = perf["cold_start_budget"]

    def replay():
        return mod.evaluate_performance_hardening_family(
            _write_json(tmp_path / "perf.json", perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW,
        )

    assert replay()["publication_status"] == "VALID_PASS"
    runtime["cold_start_ms"] = 200.00001
    drift = replay()
    assert drift["publication_status"] == "MALFORMED"
    assert any("hello_cold_first_ms" in s for s in drift["summary_contradictions"])
    assert drift["raw_recomputed"]["cold_start_verdict"] == "FAIL"
    budget.update(hello_cold_first_ms=200.00001, within_budget=False, verdict="FAIL")
    honest = replay()
    assert honest["publication_status"] == "VALID_LOSS"
    assert honest["raw_recomputed"]["workloads_within_budget"] == 6
    assert [r["workload"] for r in honest["raw_losses"]] == ["cold_start_hello_first"]
    assert drift["raw_losses"] == honest["raw_losses"]
    budget["verdict"] = "PASS"
    assert replay()["publication_status"] == "MALFORMED"
    runtime.pop("cold_start_ms")
    assert "missing_or_invalid_hello_cold_start_ms" in replay()["malformed_reasons"]


def test_hc003_requires_every_workload_round_and_fixed_bootstrap(tmp_path: Path):
    path = tmp_path / "perf.json"
    original = _performance_panel()
    for edit, expected_reason in [
        (lambda p: p["workloads"].pop("fs_read"), "unexpected_workload_set"),
        (lambda p: p["workloads"]["hello"]["node_samples_ms"].pop(), "incomplete_rounds"),
        (lambda p: p["workloads"]["hello"].pop("node_exit_code"), "missing_node_exit_code"),
        (lambda p: p.update(bootstrap_seed=0), "invalid_bootstrap_parameters"),
        (lambda p: p.update(bootstrap_resamples=1), "invalid_bootstrap_parameters"),
        (lambda p: p["cold_start_budget"].update(cold_start_budget_ms=500), "invalid_cold_start_budget"),
        (lambda p: p.update(signature={}), "invalid_benchmark_signature"),
    ]:
        perf = copy.deepcopy(original)
        edit(perf)
        result = mod.evaluate_performance_hardening_family(
            _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert result["publication_status"] == "MALFORMED"
        assert any(expected_reason in reason for reason in result["malformed_reasons"])
    for edit, expected_reason in [
        (lambda p: (p.pop("bootstrap_seed"), p.pop("bootstrap_resamples")), "missing_bootstrap_parameters"),
        (lambda p: p.update(verdict="ERROR"), "benchmark_not_reported_passing"),
        (lambda p: p["workloads"]["hello"].update(warmup=4), "workload_hello_insufficient_iterations"),
    ]:
        perf = copy.deepcopy(original)
        edit(perf)
        result = mod.evaluate_performance_hardening_family(
            _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert result["measured_pass"] is False
        assert expected_reason in result["disqualification_reasons"]


def test_hc003_recomputes_bun_independently_and_ties_are_losses(tmp_path: Path):
    path = tmp_path / "perf.json"
    perf = _performance_panel()
    perf["active_runtimes"].append("bun")
    perf["host"]["bun_version"] = "1.4.5"
    for row in perf["workloads"].values():
        row.update(interleave_mode="randomized_triad", bun_exit_code=0, bun_stdout=row["node_stdout"],
                   bun_samples_ms=[2 * row["franken_median_ms"]] * 30,
                   franken_vs_bun_ratio_ci95=[0.5, 0.5])
    perf["bun_verdict"] = "PASS"

    def measure():
        return mod.evaluate_performance_hardening_family(
            _write_json(path, perf), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )

    win = measure()
    assert win["publication_status"] == "VALID_PASS"
    assert win["raw_recomputed"]["bun_verdict"] == "PASS"
    row = perf["workloads"]["hello"]
    row["bun_exit_code"] = 1
    failed = measure()
    assert failed["publication_status"] == "MALFORMED"
    assert failed["raw_recomputed"]["bun_verdict"] == "FAIL"
    row["bun_exit_code"] = 0
    row["bun_samples_ms"] = [200.0] * 30
    altered = measure()
    assert altered["publication_status"] == "MALFORMED"
    assert altered["raw_recomputed"]["bun_verdict"] == "FAIL"
    assert len(altered["summary_contradictions"]) == 2
    row["franken_vs_bun_ratio_ci95"] = [1.0, 1.0]
    perf["bun_verdict"] = "FAIL"
    tie = measure()
    assert tie["publication_status"] == "VALID_PASS"  # HC-003 measures against Node.
    assert tie["raw_recomputed"]["bun_verdict"] == "FAIL"
    row["bun_samples_ms"].pop()
    assert measure()["publication_status"] == "MALFORMED"


class TestThreeMandatoryPublicationDistinctions:
    def test_isolated_all_six_families_qualify_with_execute_true(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)
        report = mod.build_report(
            execute=True,
            family_inputs=inputs,
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
            max_age_days=30.0,
        )
        assert report["structural_verdict"] == "PASS"
        assert report["publication_verdict"] == "PASS"
        assert report["publication_complete"] is True
        assert report["measured_verdict"] == "PASS"
        assert report["metric_families_passing"] == 6
        assert report["release_qualification_verdict"] == "QUALIFIED"
        assert report["verdict"] == "PASS"
        assert mod.verify_report_integrity(report) == []

        rep_path = _write_json(tmp_path / "qualified.json", report)
        dsr_check = oracle_mod.verify_section_14_benchmark_report(
            rep_path,
            expected_binary_sha256=TARGET_SHA,
            expected_commit=TARGET_COMMIT,
            expected_version="0.2.0",
        )
        assert dsr_check["release_qualified"] is True
        assert dsr_check["classification"] == "QUALIFIED"

    def test_distinction_1_valid_publication_containing_failing_measurement(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)
        perf = json.loads(inputs["bd-ka0n"].read_text(encoding="utf-8"))
        # Honest failing fs_read (2.5x vs 1.10x ceiling, summary accurately reports FAIL)
        perf["workloads"]["fs_read"]["franken_samples_ms"] = [249.0] + [250.0] * 28 + [251.0]
        perf["workloads"]["fs_read"]["franken_median_ms"] = 250.0
        perf["workloads"]["fs_read"]["median_ratio"] = 2.5
        perf["workloads"]["fs_read"]["ratio_ci95"] = [2.5, 2.5]
        perf["workloads"]["fs_read"]["verdict"] = "FAIL"
        perf["verdict"] = "FAIL"
        _write_json(inputs["bd-ka0n"], perf)

        report = mod.build_report(
            execute=False,
            family_inputs=inputs,
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert report["structural_verdict"] == "PASS"
        assert report["publication_verdict"] == "PASS"
        assert report["publication_valid"] is True
        assert report["measured_families"]["bd-ka0n"]["publication_status"] == "VALID_LOSS"
        assert report["measured_verdict"] == "FAIL"
        assert report["release_qualification_verdict"] == "BLOCKED"

        rep_path = _write_json(tmp_path / "valid_loss.json", report)
        dsr_check = oracle_mod.verify_section_14_benchmark_report(
            rep_path,
            expected_binary_sha256=TARGET_SHA,
            expected_commit=TARGET_COMMIT,
            expected_version="0.2.0",
        )
        assert dsr_check["publication_verdict"] == "PASS"
        assert dsr_check["release_qualified"] is False
        assert dsr_check["classification"] == "VALID_PUBLICATION_WITH_MEASURED_LOSS_OR_UNQUALIFIED"

    def test_distinction_2_malformed_publication_containing_favorable_summary(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)
        perf = json.loads(inputs["bd-ka0n"].read_text(encoding="utf-8"))
        # Raw samples are 2.5x (FAIL), but deceptive favorable summary claims PASS & 1.02x!
        perf["workloads"]["fs_read"]["franken_samples_ms"] = [249.0] + [250.0] * 28 + [251.0]
        perf["workloads"]["fs_read"]["franken_median_ms"] = 102.0
        perf["workloads"]["fs_read"]["median_ratio"] = 1.02
        perf["workloads"]["fs_read"]["ratio_ci95"] = [1.0, 1.05]
        perf["workloads"]["fs_read"]["verdict"] = "PASS"
        perf["verdict"] = "PASS"
        _write_json(inputs["bd-ka0n"], perf)

        report = mod.build_report(
            execute=False,
            family_inputs=inputs,
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert report["publication_verdict"] == "FAIL"
        assert report["publication_valid"] is False
        assert report["measured_families"]["bd-ka0n"]["publication_status"] == "MALFORMED"
        assert report["measured_families"]["bd-ka0n"]["summary_contradictions"]
        assert report["measured_verdict"] == "FAIL"
        assert report["release_qualification_verdict"] == "BLOCKED"

        # Even with --allow-published-loss, malformed publication MUST exit 1!
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--no-exec",
                "--allow-published-loss",
                "--compat-input", str(inputs["bd-18ie"]),
                "--perf-input", str(inputs["bd-ka0n"]),
                "--containment-input", str(inputs["bd-2a6g"]),
                "--replay-input", str(inputs["bd-jbp1"]),
                "--resilience-input", str(inputs["bd-2ps7"]),
                "--migration-input", str(inputs["bd-2fkq"]),
                "--migration-evidence-input", str(inputs["bd-2fkq_evidence"]),
                "--now-utc", FIXED_NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ],
            capture_output=True,
            text=True,
            cwd=ROOT,
            timeout=60,
        )
        assert proc.returncode == 1

        rep_path = _write_json(tmp_path / "malformed.json", report)
        dsr_check = oracle_mod.verify_section_14_benchmark_report(
            rep_path,
            expected_binary_sha256=TARGET_SHA,
            expected_commit=TARGET_COMMIT,
            expected_version="0.2.0",
        )
        assert dsr_check["publication_verdict"] == "FAIL"
        assert dsr_check["release_qualified"] is False
        assert dsr_check["classification"] == "MALFORMED_PUBLICATION"

    def test_distinction_3_prior_release_same_version_different_digest(self, tmp_path: Path):
        # All 6 families pass internally, report version "0.2.0", BUT have PRIOR_SHA != TARGET_SHA!
        inputs = _make_passing_six_family_inputs(
            tmp_path,
            binary_sha=PRIOR_SHA,
            commit=PRIOR_COMMIT,
            version="0.2.0",
        )
        report = mod.build_report(
            execute=False,
            family_inputs=inputs,
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert report["publication_verdict"] == "PASS"
        assert report["measured_verdict"] == "FAIL"
        assert report["release_qualification_verdict"] == "BLOCKED"
        for bid, fam in report["measured_families"].items():
            assert fam["measured_status"] == "INCOMPATIBLE", bid
            assert fam["same_version_different_digest"] is True, bid

        rep_path = _write_json(tmp_path / "prior_release.json", report)
        dsr_check = oracle_mod.verify_section_14_benchmark_report(
            rep_path,
            expected_binary_sha256=TARGET_SHA,
            expected_commit=TARGET_COMMIT,
            expected_version="0.2.0",
        )
        assert dsr_check["release_qualified"] is False
        assert dsr_check["classification"] == "PRIOR_RELEASE_SAME_VERSION_DIFFERENT_DIGEST"
        assert len(dsr_check["same_version_different_digest_families"]) == 6


class TestEdgeCasesAndBoundaryConditions:
    def test_empty_cohorts_rejected_as_malformed(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)
        for bid, key in [
            ("bd-18ie", "per_test_results"),
            ("bd-ka0n", "workloads"),
            ("bd-2a6g", "cases"),
            ("bd-jbp1", "incidents"),
            ("bd-2ps7", "cases"),
        ]:
            raw = json.loads(inputs[bid].read_text(encoding="utf-8"))
            raw[key] = {} if isinstance(raw[key], dict) else []
            p = _write_json(tmp_path / f"empty_{bid}.json", raw)
            res = mod.FAMILY_EVALUATORS[bid](p, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW)
            assert res["publication_status"] == "MALFORMED", bid
            assert res["measured_pass"] is False, bid

        ev = json.loads(inputs["bd-2fkq_evidence"].read_text(encoding="utf-8"))
        ev["fixtures"] = []
        p_ev = _write_json(tmp_path / "empty_mig_ev.json", ev)
        res_mig = mod.evaluate_migration_speed_failure_family(
            inputs["bd-2fkq"], p_ev, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert res_mig["publication_status"] == "MALFORMED"

    def test_stale_and_epoch_sentinel_rejected(self, tmp_path: Path):
        stale_inputs = _make_passing_six_family_inputs(tmp_path / "stale", ts=STALE_TS)
        res_perf = mod.evaluate_performance_hardening_family(
            stale_inputs["bd-ka0n"], expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW, max_age_days=30.0
        )
        assert res_perf["measured_status"] == "STALE"
        assert res_perf["measured_pass"] is False

        epoch_inputs = _make_passing_six_family_inputs(tmp_path / "epoch", ts="1970-01-01T00:00:00Z")
        res_mig = mod.evaluate_migration_speed_failure_family(
            epoch_inputs["bd-2fkq"],
            epoch_inputs["bd-2fkq_evidence"],
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert res_mig["measured_status"] == "STALE"
        assert "epoch_sentinel_timestamp" in res_mig["disqualification_reasons"]

    def test_duplicate_ids_and_zero_duration_rejected(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)

        # Duplicate test_id in bd-18ie
        c = json.loads(inputs["bd-18ie"].read_text(encoding="utf-8"))
        c["per_test_results"].append(copy.deepcopy(c["per_test_results"][0]))
        res_c = mod.evaluate_compatibility_family(
            _write_json(tmp_path / "dup_compat.json", c), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert res_c["publication_status"] == "MALFORMED"

        # Zero duration in bd-ka0n and bd-2a6g and bd-2fkq
        p = json.loads(inputs["bd-ka0n"].read_text(encoding="utf-8"))
        p["workloads"]["hello"]["franken_samples_ms"][0] = 0.0
        res_p = mod.evaluate_performance_hardening_family(
            _write_json(tmp_path / "zero_perf.json", p), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert res_p["publication_status"] == "MALFORMED"

        dl = json.loads(inputs["bd-2a6g"].read_text(encoding="utf-8"))
        dl["cases"][0]["spawn_to_block_ms"] = 0.0
        res_dl = mod.evaluate_containment_revocation_family(
            _write_json(tmp_path / "zero_dl.json", dl), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert res_dl["publication_status"] == "MALFORMED"

        ev = json.loads(inputs["bd-2fkq_evidence"].read_text(encoding="utf-8"))
        ev["fixtures"][0]["runs"][0]["tool_ms"] = 0
        res_m = mod.evaluate_migration_speed_failure_family(
            inputs["bd-2fkq"], _write_json(tmp_path / "zero_mig.json", ev), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert res_m["publication_status"] == "MALFORMED"

    def test_one_over_and_one_under_boundaries_fail_across_all_six_families(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)

        # bd-18ie: core 98/100 (98.0% < 99.0%)
        c = json.loads(inputs["bd-18ie"].read_text(encoding="utf-8"))
        c["per_test_results"][0]["status"] = "fail"
        c["totals"]["passed_test_cases"] = 126
        c["totals"]["overall_pass_rate_pct"] = 96.92
        c["bands"][0]["passed"] = 98
        c["bands"][0]["pass_rate_pct"] = 98.0
        c["api_families"][1]["passed"] = 49
        c["ci_gate"]["threshold_met"] = False
        _bind_test_observations(c)
        r1 = mod.evaluate_compatibility_family(
            _write_json(tmp_path / "one_under_compat.json", c), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert r1["publication_status"] == "VALID_LOSS" and r1["measured_pass"] is False

        # bd-ka0n: ratio 1.1001 > 1.10
        p = json.loads(inputs["bd-ka0n"].read_text(encoding="utf-8"))
        p["workloads"]["fs_read"]["franken_samples_ms"] = [109.0] + [110.01] * 28 + [111.0]
        p["workloads"]["fs_read"]["franken_median_ms"] = 110.01
        p["workloads"]["fs_read"]["median_ratio"] = 1.1001
        p["workloads"]["fs_read"]["ratio_ci95"] = [1.1001, 1.1001]
        p["workloads"]["fs_read"]["verdict"] = "FAIL"
        p["verdict"] = "FAIL"
        r2 = mod.evaluate_performance_hardening_family(
            _write_json(tmp_path / "one_over_perf.json", p), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert r2["publication_status"] == "VALID_LOSS" and r2["measured_pass"] is False

        # bd-2a6g: p95 == 50.001ms > 50.0ms
        dl = json.loads(inputs["bd-2a6g"].read_text(encoding="utf-8"))
        dl["cases"][9]["spawn_to_block_ms"] = 50.001
        dl["p95_ms"] = 50.001
        dl["p99_ms"] = 50.001
        dl["max_ms"] = 50.001
        dl["pass_criterion"]["passed"] = False
        r3 = mod.evaluate_containment_revocation_family(
            _write_json(tmp_path / "one_over_dl.json", dl), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert r3["publication_status"] == "VALID_LOSS" and r3["measured_pass"] is False

        # bd-jbp1: 2/3 verified (one unverified)
        rp = json.loads(inputs["bd-jbp1"].read_text(encoding="utf-8"))
        rp["incidents"][0]["replay_verified"] = False
        rp["replay_verified_incidents"] = 2
        rp["replay_verified_coverage"] = round(2 / 3, 6)
        rp["verdict"] = "FAIL"
        r4 = mod.evaluate_replay_determinism_family(
            _write_json(tmp_path / "one_under_replay.json", rp), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert r4["publication_status"] == "VALID_LOSS" and r4["measured_pass"] is False

        # bd-2ps7: 9/10 compromised baseline -> ratio 9.0 < 10.0
        rs = json.loads(inputs["bd-2ps7"].read_text(encoding="utf-8"))
        rs["cases"][0]["raw_runtimes"][0]["compromised"] = False
        rs["baseline_compromised"] = 9
        rs["ratio"] = 9.0
        rs["pass_criterion"]["passed"] = False
        r5 = mod.evaluate_adversarial_resilience_family(
            _write_json(tmp_path / "one_under_res.json", rs), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert r5["publication_status"] == "VALID_LOSS" and r5["measured_pass"] is False

        # bd-2fkq: velocity_ratio_bp 29999 < 30000 (119.996 / 40 -> 119 / 40 = 29750)
        mg = json.loads(inputs["bd-2fkq"].read_text(encoding="utf-8"))
        me = json.loads(inputs["bd-2fkq_evidence"].read_text(encoding="utf-8"))
        for fx in me["fixtures"]:
            for run in fx["runs"]:
                run["baseline_ms"] = 119
        mg["median_baseline_ms"] = 119
        mg["velocity_ratio_bp"] = 29750
        mg["holdout_ratio_bp"] = 29750
        mg["bootstrap_ci95"].update(ci95_low_bp=29750, ci95_high_bp=29750)
        r6 = mod.evaluate_migration_speed_failure_family(
            _write_json(tmp_path / "one_under_mig.json", mg),
            _write_json(tmp_path / "one_under_mig_ev.json", me),
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert r6["publication_status"] == "VALID_LOSS" and r6["measured_pass"] is False

    def test_shuffled_sample_order_invariance(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path / "orig")
        rng = random.Random(42)

        perf = json.loads(inputs["bd-ka0n"].read_text(encoding="utf-8"))
        for w in perf["workloads"].values():
            rng.shuffle(w["franken_samples_ms"])
            rng.shuffle(w["node_samples_ms"])
        res_orig = mod.evaluate_performance_hardening_family(
            inputs["bd-ka0n"], expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        res_shuf = mod.evaluate_performance_hardening_family(
            _write_json(tmp_path / "shuf_perf.json", perf),
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
        )
        assert res_orig["raw_recomputed"] == res_shuf["raw_recomputed"]

        dl = json.loads(inputs["bd-2a6g"].read_text(encoding="utf-8"))
        rng.shuffle(dl["cases"])
        dl_orig = mod.evaluate_containment_revocation_family(
            inputs["bd-2a6g"], expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        dl_shuf = mod.evaluate_containment_revocation_family(
            _write_json(tmp_path / "shuf_dl.json", dl), expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        assert dl_orig["raw_recomputed"] == dl_shuf["raw_recomputed"]

    def test_family_cli_measured_input_modes(self, tmp_path: Path):
        inputs = _make_passing_six_family_inputs(tmp_path)
        scripts_map = [
            ("scripts/check_compatibility_correctness_metrics.py", "bd-18ie"),
            ("scripts/check_performance_hardening_metrics.py", "bd-ka0n"),
            ("scripts/check_containment_revocation_metrics.py", "bd-2a6g"),
            ("scripts/check_replay_determinism_metrics.py", "bd-jbp1"),
            ("scripts/check_adversarial_resilience_metrics.py", "bd-2ps7"),
            ("scripts/check_migration_speed_failure_metrics.py", "bd-2fkq"),
        ]
        for script_rel, bid in scripts_map:
            cmd = [
                sys.executable,
                str(ROOT / script_rel),
                "--json",
                "--measured-input",
                str(inputs[bid]),
                "--candidate-version",
                "0.2.0",
                "--candidate-binary-sha256",
                TARGET_SHA,
                "--candidate-commit",
                TARGET_COMMIT,
                "--now-utc",
                FIXED_NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ]
            if bid == "bd-2fkq":
                cmd.extend(["--measured-evidence-input", str(inputs["bd-2fkq_evidence"])])
            proc = subprocess.run(cmd, capture_output=True, text=True, cwd=ROOT, timeout=30)
            assert proc.returncode == 0, f"{script_rel} failed: {proc.stdout}\n{proc.stderr}"
            out = json.loads(proc.stdout)
            assert out["proof_class"] == "structural_plus_measured_recomputation"
            assert out["release_qualification_verdict"] == "QUALIFIED"

    def test_old_vs_new_gate_decision_split_has_zero_weakening(self, tmp_path: Path):
        """Publish exact old-only / new-only / both / neither split (new_only must be 0)."""
        cases = []

        # Case 1: Qualified 6/6 fresh same-digest release -> both PASS
        in_ok = _make_passing_six_family_inputs(tmp_path / "c1")
        r_ok = mod.build_report(
            execute=False, family_inputs=in_ok, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        cases.append(("all_six_qualified", bool(r_ok["structural_pass"]), bool(r_ok["release_qualified"])))

        # Case 2: Valid published loss -> old PASS, new FAIL (old_only)
        in_loss = _make_passing_six_family_inputs(tmp_path / "c2")
        p_loss = json.loads(in_loss["bd-ka0n"].read_text(encoding="utf-8"))
        p_loss["workloads"]["fs_read"]["franken_samples_ms"] = [250.0] * 30
        p_loss["workloads"]["fs_read"]["franken_median_ms"] = 250.0
        p_loss["workloads"]["fs_read"]["median_ratio"] = 2.5
        p_loss["workloads"]["fs_read"]["ratio_ci95"] = [2.5, 2.5]
        p_loss["workloads"]["fs_read"]["verdict"] = "FAIL"
        p_loss["verdict"] = "FAIL"
        _write_json(in_loss["bd-ka0n"], p_loss)
        r_loss = mod.build_report(
            execute=False, family_inputs=in_loss, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        cases.append(("valid_published_loss", bool(r_loss["structural_pass"]), bool(r_loss["release_qualified"])))

        # Case 3: Malformed favorable summary -> old PASS, new FAIL (old_only)
        in_mal = _make_passing_six_family_inputs(tmp_path / "c3")
        p_mal = json.loads(in_mal["bd-ka0n"].read_text(encoding="utf-8"))
        p_mal["workloads"]["fs_read"]["franken_samples_ms"] = [250.0] * 30
        p_mal["workloads"]["fs_read"]["verdict"] = "PASS"
        p_mal["verdict"] = "PASS"
        _write_json(in_mal["bd-ka0n"], p_mal)
        r_mal = mod.build_report(
            execute=False, family_inputs=in_mal, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        cases.append(("malformed_favorable_summary", bool(r_mal["structural_pass"]), bool(r_mal["release_qualified"])))

        # Case 4: Same version 0.2.0 different digest -> old PASS, new FAIL (old_only)
        in_prior = _make_passing_six_family_inputs(
            tmp_path / "c4", binary_sha=PRIOR_SHA, commit=PRIOR_COMMIT, version="0.2.0"
        )
        r_prior = mod.build_report(
            execute=False, family_inputs=in_prior, expected_candidate=TARGET_CANDIDATE, now_utc=FIXED_NOW
        )
        cases.append(("prior_same_version_diff_digest", bool(r_prior["structural_pass"]), bool(r_prior["release_qualified"])))

        # Case 5: Missing structural evidence -> neither PASS
        r_missing_struct = mod.build_report(
            execute=False,
            family_inputs=in_ok,
            expected_candidate=TARGET_CANDIDATE,
            now_utc=FIXED_NOW,
            evidence_root=tmp_path / "nonexistent_evidence",
        )
        cases.append((
            "missing_structural_evidence",
            bool(r_missing_struct["structural_pass"]),
            bool(r_missing_struct["release_qualified"]),
        ))

        old_only = [name for name, old, new in cases if old and not new]
        new_only = [name for name, old, new in cases if (not old) and new]
        both = [name for name, old, new in cases if old and new]
        neither = [name for name, old, new in cases if (not old) and (not new)]

        assert new_only == []
        assert both == ["all_six_qualified"]
        assert neither == ["missing_structural_evidence"]
        assert old_only == [
            "valid_published_loss",
            "malformed_favorable_summary",
            "prior_same_version_diff_digest",
        ]
