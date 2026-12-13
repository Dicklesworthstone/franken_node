#!/usr/bin/env python3
"""Unit and live-runtime E2E tests for scripts/check_lockstep_validation.py (bd-1w78 / bd-2djfa)."""

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_lockstep_validation.py"

sys.path.insert(0, str(ROOT / "scripts"))
import check_lockstep_validation as clv


class TestConstants(unittest.TestCase):
    """Verify module-level constants."""

    def test_bead_id(self):
        self.assertEqual(clv.BEAD_ID, "bd-1w78")

    def test_event_codes(self):
        self.assertEqual(clv.EVENT_CODES, ["CLV-001", "CLV-002", "CLV-003", "CLV-004"])

    def test_invariants(self):
        expected = [
            "INV-CLV-CONTINUOUS",
            "INV-CLV-COVERAGE",
            "INV-CLV-REGRESSION",
            "INV-CLV-CORPUS",
        ]
        self.assertEqual(clv.INVARIANTS, expected)

    def test_required_files_count(self):
        self.assertEqual(len(clv.REQUIRED_FILES), 4)


class TestCheckFunctions(unittest.TestCase):
    """Verify each policy check function returns the expected structure."""

    def _assert_check_structure(self, result):
        self.assertIsInstance(result, dict)
        self.assertIn("name", result)
        self.assertIn("passed", result)
        self.assertIn("detail", result)
        self.assertIsInstance(result["name"], str)
        self.assertIsInstance(result["passed"], bool)
        self.assertIsInstance(result["detail"], str)

    def test_check_files_exist(self):
        result = clv.check_files_exist()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "files_exist")

    def test_check_spec_completeness(self):
        result = clv.check_spec_completeness()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "spec_completeness")

    def test_check_lockstep_architecture(self):
        result = clv.check_lockstep_architecture()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "lockstep_architecture")

    def test_check_ci_integration(self):
        result = clv.check_ci_integration()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "ci_integration")

    def test_check_corpus_requirements(self):
        result = clv.check_corpus_requirements()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "corpus_requirements")

    def test_check_divergence_classification(self):
        result = clv.check_divergence_classification()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "divergence_classification")

    def test_check_event_codes(self):
        result = clv.check_event_codes()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "event_codes")

    def test_check_invariants(self):
        result = clv.check_invariants()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "invariants")

    def test_check_targets(self):
        result = clv.check_targets()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "targets")

    def test_check_alerting_policy(self):
        result = clv.check_alerting_policy()
        self._assert_check_structure(result)
        self.assertEqual(result["name"], "alerting_policy")


class TestRunAll(unittest.TestCase):
    """Verify the run_all() aggregation function."""

    def test_run_all_structure(self):
        result = clv.run_all()
        self.assertIn("bead_id", result)
        self.assertIn("passed", result)
        self.assertIn("total", result)
        self.assertIn("all_passed", result)
        self.assertIn("checks", result)

    def test_run_all_bead_id(self):
        result = clv.run_all()
        self.assertEqual(result["bead_id"], "bd-1w78")

    def test_run_all_counts(self):
        result = clv.run_all()
        self.assertEqual(result["total"], len(clv.ALL_CHECKS))
        self.assertGreaterEqual(result["passed"], 0)
        self.assertLessEqual(result["passed"], result["total"])

    def test_run_all_checks_list(self):
        result = clv.run_all()
        self.assertIsInstance(result["checks"], list)
        self.assertEqual(len(result["checks"]), len(clv.ALL_CHECKS))

    def test_all_passed_consistency(self):
        result = clv.run_all()
        self.assertEqual(result["all_passed"], result["passed"] == result["total"])


class TestExecutableLockstepPrimitives(unittest.TestCase):
    """Unit tests for normalization, classification, receipts, timing, baseline, and corpus evaluation."""

    def test_every_configured_runtime_is_compared_and_pairs_remain_supported(self):
        base = {"stdout": "right\n", "stderr": "", "exit_code": 0, "elapsed_ms": 1.0}
        pair = {"node": base, "franken-node": base}
        self.assertTrue(clv.classify_lockstep_case("pair", "core", pair)["passed"])
        triad = {**pair, "bun": {**base, "stdout": "wrong\n"}}
        result = clv.classify_lockstep_case("triad", "core", triad)
        self.assertFalse(result["passed"])
        self.assertIn("bun: stdout semantic mismatch", result["reason"])
        for observations, required, reason in (
            (pair, ("node", "bun", "franken-node"), "missing required runtime"),
            (triad, ("node", "franken-node"), "unexpected runtime"),
        ):
            with self.subTest(reason=reason):
                result = clv.classify_lockstep_case("roles", "core", observations, required_runtimes=required)
                self.assertFalse(result["passed"])
                self.assertIn(reason, result["reason"])
        self.assertFalse(clv.classify_lockstep_case(
            "self", "core", {"node": base}, product_runtime="node"
        )["passed"])

    def test_reference_divergence_receipt_binds_the_entire_configured_population(self):
        now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
        base = {"stdout": "right\n", "stderr": "", "exit_code": 0, "elapsed_ms": 1.0}
        observations = {"node": base, "franken-node": base, "bun": {**base, "stdout": "upstream-bug\n"}}
        blocked = clv.classify_lockstep_case("upstream", "core", observations, now_utc=now)
        self.assertFalse(blocked["passed"])
        receipt = {
            "receipt_id": "known-upstream-bug",
            "case_id": "upstream",
            "family": "core",
            "divergence_sha256": blocked["divergence_sha256"],
            "approver": "release-eng",
            "reason": "documented known upstream difference",
            "expires_at_utc": (now + timedelta(days=7)).isoformat(),
        }
        admitted = clv.classify_lockstep_case(
            "upstream", "core", observations, receipts_by_case={"upstream": receipt}, now_utc=now
        )
        self.assertEqual(admitted["class"], "acceptable")
        self.assertTrue(admitted["receipt_verified"])
        changed = {**observations, "bun": {**base, "stdout": "another-upstream-bug\n"}}
        stale = clv.classify_lockstep_case(
            "upstream", "core", changed, receipts_by_case={"upstream": receipt}, now_utc=now
        )
        self.assertFalse(stale["passed"])
        self.assertIn("does not match", stale["receipt_detail"])
        pair_digest = clv.classify_lockstep_case(
            "upstream", "core", {"node": base, "franken-node": base}
        )["divergence_sha256"]
        self.assertNotEqual(pair_digest, blocked["divergence_sha256"])

    def test_equal_incomplete_and_invalid_observations_cannot_be_waived(self):
        base = {"stdout": "prefix\n", "stderr": "", "exit_code": 0, "elapsed_ms": 1.0}
        missing_exit = {key: value for key, value in base.items() if key != "exit_code"}
        invalid = [
            {**base, "timed_out": True, "exit_code": 124},
            {**base, "exit_code": -9},
            {**base, "execution_error": "incomplete filesystem observation"},
            {**base, "exit_code": False},
            {**base, "timed_out": "false"},
            {**base, "elapsed_ms": float("nan")},
            {**base, "elapsed_ms": float("inf")},
            {**base, "elapsed_ms": -1},
            {**base, "elapsed_ms": True},
            {**base, "elapsed_ms": 10**1000},
            {**base, "side_effects": {"fs_modified": ["result.txt"]}},
            missing_exit,
        ]
        with mock.patch.object(clv, "verify_divergence_receipt", side_effect=AssertionError("invalid executions cannot reach receipt admission")):
            for observation in invalid:
                with self.subTest(observation=observation):
                    report = clv.classify_lockstep_case(
                        "invalid", "core", {"node": observation, "bun": observation, "franken-node": observation},
                        receipts_by_case={"invalid": {"approver": "cannot-waive-interruption"}},
                    )
                    self.assertFalse(report["passed"])
                    self.assertFalse(report["receipt_verified"])
                    self.assertIn("cannot be waived", report["receipt_detail"])
        # A completed intentional guest failure is still comparable.
        ordinary_error = {**base, "exit_code": 23}
        self.assertTrue(clv.classify_lockstep_case(
            "guest-error", "core", {"node": ordinary_error, "franken-node": ordinary_error}
        )["passed"])

    def test_invalid_timing_budget_refuses_before_execution(self):
        base = {"stdout": "same", "stderr": "", "exit_code": 0, "elapsed_ms": 1.0}
        with mock.patch.object(clv, "_execute_one_runtime_fixture", side_effect=AssertionError("invalid budget must not spawn")):
            for budget in (float("nan"), float("inf"), -1, True):
                with self.subTest(budget=budget):
                    self.assertFalse(clv.classify_lockstep_case(
                        "budget", "core", {"node": base, "franken-node": base}, timing_budget_ms=budget
                    )["passed"])
                    report = clv.run_live_lockstep_fixtures(
                        [{"case_id": "budget", "source": "unused"}],
                        runtime_commands={"node": [sys.executable], "franken-node": [sys.executable]},
                        timing_budget_ms=budget,
                    )
                    self.assertFalse(report["passed"])
                    self.assertIn("timing_budget_ms", "; ".join(report["blocking_reasons"]))

    @unittest.skipUnless(os.scandir in os.supports_fd, "fd-relative filesystem observation required")
    def test_filesystem_fingerprints_bind_real_written_bytes_and_modes(self):
        base = {"stdout": "same", "stderr": "", "exit_code": 0, "elapsed_ms": 1.0}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = clv._snapshot_directory(root)
            target = root / "result.txt"
            target.write_bytes(b"expected")
            first = clv._diff_directory_snapshots(before, clv._snapshot_directory(root))
            target.write_bytes(b"different")
            second = clv._diff_directory_snapshots(before, clv._snapshot_directory(root))
            self.assertEqual(first["fs_created"], second["fs_created"])
            result = clv.classify_lockstep_case("bytes", "fs", {
                "node": {**base, "side_effects": first},
                "franken-node": {**base, "side_effects": second},
            })
            self.assertFalse(result["passed"])
            self.assertIn("side-effect mismatch", result["reason"])
            target.chmod(0o600)
            private = clv._diff_directory_snapshots(before, clv._snapshot_directory(root))
            target.chmod(0o644)
            public = clv._diff_directory_snapshots(before, clv._snapshot_directory(root))
            self.assertFalse(clv.classify_lockstep_case("mode", "fs", {
                "node": {**base, "side_effects": private},
                "franken-node": {**base, "side_effects": public},
            })["passed"])
            same = clv.classify_lockstep_case("same", "fs", {
                "node": {**base, "side_effects": public},
                "franken-node": {**base, "side_effects": public},
            })
            self.assertTrue(same["passed"])
            self.assertEqual(same["observations"]["node"]["side_effects"]["network_observation"], "not_observed")

    @unittest.skipUnless(os.scandir in os.supports_fd and hasattr(os, "mkfifo"), "POSIX no-follow snapshot required")
    def test_snapshot_bounds_symlinks_and_special_files(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as external:
            root = Path(tmp)
            outside = Path(external) / "secret"
            outside.write_bytes(b"must-not-be-read-through-link")
            (root / "link").symlink_to(outside)
            snapshot = clv._snapshot_directory(root)
            self.assertEqual(snapshot["link"]["kind"], "symlink")
            self.assertEqual(snapshot["link"]["target"], str(outside))
            self.assertNotIn("sha256", snapshot["link"])
            (root / "data").write_bytes(b"1234")
            with mock.patch.object(clv, "MAX_SNAPSHOT_BYTES", 3):
                with self.assertRaisesRegex(ValueError, "byte limit"):
                    clv._snapshot_directory(root)
            with mock.patch.object(clv, "MAX_SNAPSHOT_ENTRIES", 1):
                with self.assertRaisesRegex(ValueError, "entry limit"):
                    clv._snapshot_directory(root)
            with mock.patch.object(clv, "SNAPSHOT_TIMEOUT_SECS", 0):
                with self.assertRaisesRegex(ValueError, "deadline"):
                    clv._snapshot_directory(root)
            os.mkfifo(root / "fifo")
            with self.assertRaisesRegex(ValueError, "unsupported filesystem entry"):
                clv._snapshot_directory(root)

    @unittest.skipUnless(os.scandir in os.supports_fd, "fd-relative filesystem observation required")
    def test_snapshot_refuses_nested_directory_mutation_before_descent(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nested").mkdir()
            original_open = os.open
            mutated = False

            def open_and_mutate(path, flags, *args, **kwargs):
                nonlocal mutated
                descriptor = original_open(path, flags, *args, **kwargs)
                if path == "nested" and not mutated:
                    mutated = True
                    (root / "nested" / "new.txt").write_text("raced", encoding="utf-8")
                return descriptor

            with mock.patch.object(clv.os, "open", side_effect=open_and_mutate):
                with self.assertRaisesRegex(ValueError, "directory changed before observation"):
                    clv._snapshot_directory(root)
            self.assertTrue(mutated)

    def test_normalization_and_harmless_vs_blocking_classification(self):
        ref = {"stdout": "ok /tmp/run-1/a.js 2026-11-20T00:00:00Z\r\n", "stderr": "", "exit_code": 0, "elapsed_ms": 12.0}
        harmless = {"stdout": "ok /tmp/run-2/b.js 2026-11-20T01:02:03Z\n", "stderr": "", "exit_code": 0, "elapsed_ms": 18.0}
        res = clv.classify_lockstep_case("case-harmless", "fs", {"node": ref, "franken-node": harmless})
        self.assertEqual(res["class"], "harmless")
        self.assertTrue(res["passed"])

        side_effect_diff = {
            **ref,
            "side_effects": {"fs_created": ["leaked.txt"], "fs_modified": [], "fs_deleted": [], "network_targets": []},
        }
        blocked = clv.classify_lockstep_case("case-side-effect", "fs", {"node": ref, "franken-node": side_effect_diff})
        self.assertEqual(blocked["class"], "blocking")
        self.assertFalse(blocked["passed"])
        self.assertIn("side-effect mismatch", blocked["reason"])

    def test_timing_anomaly_100ms_and_receipt_validation(self):
        now = datetime(2026, 11, 20, 12, 0, 0, tzinfo=timezone.utc)
        obs = {
            "node": {"stdout": "same\n", "stderr": "", "exit_code": 0, "elapsed_ms": 10.0},
            "franken-node": {"stdout": "same\n", "stderr": "", "exit_code": 0, "elapsed_ms": 165.0},
        }
        blocked = clv.classify_lockstep_case("case-slow", "timers", obs, timing_budget_ms=100.0, now_utc=now)
        self.assertEqual(blocked["class"], "blocking")
        self.assertTrue(blocked["timing_anomaly"])
        self.assertGreater(blocked["timing_delta_ms"], 100.0)

        # Receipt without allows_timing_anomaly fails closed
        bad_receipt = {
            "receipt_id": "rcpt-1",
            "case_id": "case-slow",
            "family": "timers",
            "divergence_sha256": blocked["divergence_sha256"],
            "approver": "ops-lead",
            "reason": "known cold-start overhead",
            "expires_at_utc": (now + timedelta(days=7)).isoformat().replace("+00:00", "Z"),
            "allows_timing_anomaly": False,
        }
        still_blocked = clv.classify_lockstep_case(
            "case-slow", "timers", obs, receipts_by_case={"case-slow": bad_receipt}, now_utc=now
        )
        self.assertEqual(still_blocked["class"], "blocking")
        for invalid_waiver in ("false", "true", 1, [], {}):
            with self.subTest(waiver=invalid_waiver):
                invalid_receipt = {**bad_receipt, "allows_timing_anomaly": invalid_waiver}
                refused = clv.classify_lockstep_case(
                    "case-slow", "timers", obs, receipts_by_case={"case-slow": invalid_receipt}, now_utc=now
                )
                self.assertFalse(refused["passed"])
                self.assertIn("does not authorize", refused["receipt_detail"])

        # Expired receipt fails closed
        expired_receipt = {**bad_receipt, "allows_timing_anomaly": True, "expires_at_utc": "2026-01-01T00:00:00Z"}
        expired_res = clv.classify_lockstep_case(
            "case-slow", "timers", obs, receipts_by_case={"case-slow": expired_receipt}, now_utc=now
        )
        self.assertEqual(expired_res["class"], "blocking")
        self.assertIn("expired", expired_res["receipt_detail"])

        # Valid receipt admits acceptable divergence
        valid_receipt = {**bad_receipt, "allows_timing_anomaly": True}
        admitted = clv.classify_lockstep_case(
            "case-slow", "timers", obs, receipts_by_case={"case-slow": valid_receipt}, now_utc=now
        )
        self.assertEqual(admitted["class"], "acceptable")
        self.assertTrue(admitted["passed"])
        self.assertTrue(admitted["receipt_verified"])

    def test_baseline_regression_detection(self):
        baseline = {
            "overall_pass_rate_pct": 97.5,
            "per_family_scores": {"fs": {"pass_rate_pct": 96.0}, "net": {"pass_rate_pct": 95.0}},
        }
        self.assertEqual(clv.compare_against_baseline(97.5, {"fs": 96.0, "net": 95.0}, baseline), [])
        regs = clv.compare_against_baseline(96.0, {"fs": 94.0, "net": 95.0}, baseline)
        self.assertEqual(len(regs), 2)
        self.assertTrue(any("overall pass rate regressed" in r for r in regs))
        self.assertTrue(any("family `fs` regressed" in r for r in regs))

    def test_baseline_corpus_layout_and_bad_scores(self):
        baseline = {
            "totals": {"overall_pass_rate_pct": 96.5},
            "api_families": [{"family": "fs", "pass_rate_pct": 91}],
        }
        self.assertEqual(clv.compare_against_baseline(96.5, {"fs": 91}, baseline), [])
        regressions = clv.compare_against_baseline(96.4, {"other": 100}, baseline)
        self.assertEqual(len(regressions), 2)
        self.assertIn("missing from current run", regressions[1])
        for value in (None, True, "99", -0.1, 100.01, float("nan"), float("inf"), 10**400):
            with self.subTest(value=value):
                for doc in ({"overall_pass_rate_pct": value}, {"per_family_scores": {"fs": value}}):
                    self.assertTrue(clv.compare_against_baseline(100, {"fs": 100}, doc))

    def test_corpus_rejects_ambiguous_evidence_even_with_matching_scores(self):
        with tempfile.TemporaryDirectory() as tmp:
            baseline = Path(tmp) / "baseline.json"
            baseline.write_text('{"overall_pass_rate_pct":100,"overall_pass_rate_pct":0}', encoding="utf-8")
            receipts = Path(tmp) / "receipts.json"
            receipts.write_text('[{"case_id":"a"},{"case_id":"a"}]', encoding="utf-8")
            report = clv.evaluate_corpus_artifact(baseline_path=baseline, receipts_path=receipts)
            self.assertFalse(report["passed"])
            self.assertTrue(any("duplicate JSON key" in r for r in report["blocking_reasons"]))
            self.assertTrue(any("duplicate divergence receipt" in r for r in report["blocking_reasons"]))

    def test_checked_in_corpus_digest_and_honest_core_floor_gate(self):
        report = clv.evaluate_corpus_artifact(clv.DEFAULT_CORPUS_RESULTS_PATH)
        # Digest matches recomputed SHA-256 over all 560 rows
        self.assertEqual(report["total_cases"], 560)
        self.assertFalse(any("result_digest" in r for r in report["blocking_reasons"]))
        measured = json.loads(clv.DEFAULT_CORPUS_RESULTS_PATH.read_text())
        self.assertEqual(report["runtime_observations_digest"], measured["corpus"]["runtime_observations_digest"])
        self.assertFalse(report["passed"])
        self.assertTrue(any("required minimum 1000" in r for r in report["blocking_reasons"]))
        self.assertEqual(report["timing_anomalies_count"], 559)
        self.assertEqual(len(report["unreceipted_failures"]), 559)
        self.assertEqual(sum(d["runtime_mismatch"] for d in report["divergences"]), 15)
        self.assertGreaterEqual(report["overall_pass_rate_pct"], 95.0)
        # Honest gate: core band is currently 98.03% < 99.0%, so gate MUST report FAIL (never weaken threshold)
        if report["per_band_scores"]["core"]["pass_rate_pct"] < 99.0:
            self.assertFalse(report["passed"])
            self.assertTrue(any("band `core`" in r for r in report["blocking_reasons"]))

    def test_corpus_gate_fails_closed_on_tampered_digest_and_undersized_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            corpus_file = Path(tmp) / "corpus.json"
            rows = [
                {"test_id": f"tc::fs::{i:04d}", "api_family": "fs", "band": "core", "risk_band": "critical", "status": "pass"}
                for i in range(5)
            ]
            doc = {
                "corpus": {
                    "provenance": "lockstep-oracle-run",
                    "result_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "reference_runtimes": [{"runtime_id": "node"}, {"runtime_id": "bun"}],
                    "product_runtime": {"runtime_id": "franken-engine-native"},
                },
                "per_test_results": rows,
            }
            corpus_file.write_text(json.dumps(doc), encoding="utf-8")
            report = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=500)
            self.assertFalse(report["passed"])
            self.assertTrue(any("undersized corpus" in r for r in report["blocking_reasons"]))
            self.assertTrue(any("result_digest integrity mismatch" in r for r in report["blocking_reasons"]))

    def test_corpus_cli_cannot_reduce_the_policy_floor(self):
        run = subprocess.run(
            [sys.executable, str(SCRIPT), "--evaluate-corpus", "--min-corpus-cases", "1", "--json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(run.returncode, 1)
        self.assertIn("undersized corpus: 560 cases < required minimum 1000", json.loads(run.stdout)["blocking_reasons"])

    def test_corpus_gate_enforces_zero_errored_totals_parity_and_declared_bands(self):
        def make_doc(rows: list[dict], totals: dict | None = None) -> dict:
            if totals is None:
                totals = {
                    "total_test_cases": len(rows),
                    "passed_test_cases": sum(1 for r in rows if r.get("status") == "pass"),
                    "failed_test_cases": sum(1 for r in rows if r.get("status") == "fail"),
                    "errored_test_cases": sum(1 for r in rows if r.get("status") == "error"),
                    "skipped_test_cases": sum(1 for r in rows if r.get("status") == "skip"),
                }
            # A synthetic accounting control. Give it complete typed observations
            # so the negative cases below exercise the intended gate independently.
            stream = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            for row in rows:
                row["runtime_observations"] = {
                    runtime: {
                        "exit_code": 0, "termination_kind": "exited", "timed_out": False, "elapsed_ms": 1,
                        "stdout_digest": stream, "stderr_digest": stream, "stdout_bytes": 0, "stderr_bytes": 0,
                        "stdout_truncated": False, "stderr_truncated": False,
                    } for runtime in ("node", "bun", "franken-engine-native")
                }
            doc = {
                "corpus": {
                    "provenance": "lockstep-oracle-run",
                    "result_digest": clv.compute_corpus_result_digest(rows),
                    "lockstep_topology": "triad",
                    "runtime_observations_schema_version": "ccg-runtime-observations-v1",
                    "reference_runtimes": [{"runtime_id": rt, "version": "test"} for rt in ("node", "bun")],
                    "product_runtime": {"runtime_id": "franken-engine-native", "version": "test"},
                },
                "totals": totals,
                "per_test_results": rows,
            }
            if all(row["status"] in ("pass", "fail") for row in rows):
                doc["corpus"]["runtime_observations_digest"] = clv.compute_runtime_observations_digest(doc)
            return doc

        def base_rows() -> list[dict]:
            rows: list[dict] = []
            for idx in range(20):
                rows.append({"test_id": f"tc::fs::{idx:04d}", "api_family": "fs", "band": "core", "status": "pass"})
            for idx in range(20):
                rows.append({"test_id": f"tc::http::{idx:04d}", "api_family": "http", "band": "high-value", "status": "pass"})
            for idx in range(20):
                rows.append({"test_id": f"tc::zlib::{idx:04d}", "api_family": "zlib", "band": "edge", "status": "pass"})
            return rows

        with tempfile.TemporaryDirectory() as tmp:
            corpus_file = Path(tmp) / "corpus.json"

            # Control: clean corpus passes
            corpus_file.write_text(json.dumps(make_doc(base_rows())), encoding="utf-8")
            clean = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertTrue(clean["passed"], clean["blocking_reasons"])
            self.assertEqual(clean["errored_cases"], 0)

            for fault, expected in (("duplicate", "duplicate runtime observation"),
                                    ("omitted", "missing an object"), ("missing_bun", "topology"),
                                    ("changed", "runtime_observations_digest integrity mismatch"),
                                    ("disagreement", "unreceipted blocking divergences")):
                with self.subTest(fault=fault):
                    doc = make_doc(base_rows())
                    last = doc["per_test_results"][-1]
                    if fault == "duplicate":
                        last["test_id"] = doc["per_test_results"][0]["test_id"]
                        doc["corpus"]["result_digest"] = clv.compute_corpus_result_digest(doc["per_test_results"])
                    elif fault == "omitted":
                        last.pop("runtime_observations")
                    elif fault == "missing_bun":
                        last["runtime_observations"].pop("bun")
                    elif fault == "changed":
                        last["runtime_observations"]["node"]["elapsed_ms"] += 1
                    else:
                        last["runtime_observations"]["bun"]["exit_code"] = 7
                        doc["corpus"]["runtime_observations_digest"] = clv.compute_runtime_observations_digest(doc)
                    corpus_file.write_text(json.dumps(doc), encoding="utf-8")
                    rejected = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
                    self.assertFalse(rejected["passed"])
                    self.assertTrue(any(expected in reason for reason in rejected["blocking_reasons"]))

            # Precisely 100 ms of overhead is admissible. An additional
            # millisecond needs an explicit waiver for this exact observation.
            doc = make_doc(base_rows())
            leg = doc["per_test_results"][-1]["runtime_observations"]["bun"]
            receipts = Path(tmp) / "receipts.json"
            now = datetime(2026, 1, 1, tzinfo=timezone.utc)

            def timed(elapsed, receipt=None):
                leg["elapsed_ms"] = elapsed
                doc["corpus"]["runtime_observations_digest"] = clv.compute_runtime_observations_digest(doc)
                corpus_file.write_text(json.dumps(doc), encoding="utf-8")
                if receipt:
                    receipts.write_text(json.dumps({"receipts": [receipt]}), encoding="utf-8")
                return clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60, now_utc=now,
                                                    receipts_path=receipts if receipt else None)

            self.assertTrue(timed(101)["passed"])
            blocked = timed(102)
            self.assertFalse(blocked["passed"])
            divergence, = blocked["divergences"]
            self.assertTrue(divergence["timing_anomaly"])
            waiver = {
                "case_id": "tc::zlib::0019", "family": "zlib", "receipt_id": "test-delay",
                "divergence_sha256": divergence["divergence_sha256"], "approver": "test",
                "reason": "explicit timing control", "expires_at_utc": "2026-01-02T00:00:00Z",
            }
            self.assertFalse(timed(102, waiver)["passed"])
            waiver["allows_timing_anomaly"] = True
            self.assertTrue(timed(102, waiver)["passed"])
            self.assertFalse(timed(103, waiver)["passed"])

            # 1. Single errored row in edge band (overall 98.33%, edge 95% >= 90%) MUST fail closed
            errored_rows = base_rows()
            errored_rows[-1]["status"] = "error"
            corpus_file.write_text(json.dumps(make_doc(errored_rows)), encoding="utf-8")
            rep_err = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertFalse(rep_err["passed"])
            self.assertEqual(rep_err["errored_cases"], 1)
            self.assertTrue(any("errored test case" in r for r in rep_err["blocking_reasons"]))

            # 2. Tampered totals (claiming 0 failed when 1 failed) MUST fail closed
            failed_rows = base_rows()
            failed_rows[-1]["status"] = "fail"
            corpus_file.write_text(json.dumps(make_doc(failed_rows)), encoding="utf-8")
            failure = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertFalse(failure["passed"])
            self.assertEqual(failure["unreceipted_failures"], ["tc::zlib::0019"])
            bad_totals = {
                "total_test_cases": 60,
                "passed_test_cases": 60,
                "failed_test_cases": 0,
                "errored_test_cases": 0,
                "skipped_test_cases": 0,
            }
            corpus_file.write_text(json.dumps(make_doc(failed_rows, totals=bad_totals)), encoding="utf-8")
            rep_tot = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertFalse(rep_tot["passed"])
            self.assertTrue(any("totals.passed_test_cases mismatch" in r for r in rep_tot["blocking_reasons"]))
            self.assertTrue(any("totals.failed_test_cases mismatch" in r for r in rep_tot["blocking_reasons"]))

            # 3. Undeclared band MUST fail closed even when all rows pass
            undeclared_rows = base_rows() + [
                {"test_id": "tc::zlib::9999", "api_family": "zlib", "band": "rogue", "status": "pass"}
            ]
            corpus_file.write_text(json.dumps(make_doc(undeclared_rows)), encoding="utf-8")
            rep_band = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertFalse(rep_band["passed"])
            self.assertTrue(any("undeclared band" in r for r in rep_band["blocking_reasons"]))

            # 4. Missing/empty api_family or band MUST fail closed
            missing_rows = base_rows()
            missing_rows[0]["api_family"] = ""
            missing_rows[-1]["band"] = "   "
            corpus_file.write_text(json.dumps(make_doc(missing_rows)), encoding="utf-8")
            rep_missing = clv.evaluate_corpus_artifact(corpus_file, min_corpus_cases=60)
            self.assertFalse(rep_missing["passed"])
            self.assertTrue(any("missing or empty api_family" in r for r in rep_missing["blocking_reasons"]))
            self.assertTrue(any("missing or empty band" in r for r in rep_missing["blocking_reasons"]))

    def test_missing_runtime_fails_closed(self):
        report = clv.run_live_lockstep_fixtures(
            [{"case_id": "c1", "family": "core", "source": "console.log(1);"}],
            runtime_commands={"node": ["/nonexistent/runtime/node"], "franken-node": None},
        )
        self.assertFalse(report["passed"])
        self.assertTrue(any("missing required runtime" in r for r in report["blocking_reasons"]))


class TestLiveRuntimeLockstepE2E(unittest.TestCase):
    """End-to-end tests executing real subprocesses over passing, harmless, blocking, slow, and receipted fixtures."""

    def test_explicit_runtime_is_exclusive_and_anchored_to_the_calling_directory(self):
        relative = os.path.relpath(sys.executable)
        cmd = clv._resolve_runtime_command("franken-node", relative)
        self.assertTrue(Path(cmd[0]).is_absolute())
        self.assertTrue(Path(cmd[0]).samefile(sys.executable))
        self.assertEqual(cmd[1:], ["run", "--policy", "legacy-risky", "--console-only"])
        with tempfile.TemporaryDirectory() as tmp:
            candidate = Path(tmp) / "franken-node"
            candidate.write_text("not executable", encoding="utf-8")
            for path in ("", str(candidate), str(candidate.with_name("missing"))):
                with self.subTest(path=path):
                    self.assertIsNone(clv._resolve_runtime_command("franken-node", path))

    def test_live_cli_rejects_bad_inputs_before_running_any_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "case.js").write_text("console.log(42);", encoding="utf-8")
            for index, (flag, data, message) in enumerate((
                ("--franken-node-bin", None, "missing required runtime"),
                ("--receipts", None, "missing divergence receipts"),
                ("--receipts", b"[", "malformed divergence receipts"),
                ("--receipts", b'{"receipts":{}}', "receipts must be a list"),
                ("--receipts", b'[{"case_id":" "}]', "nonempty case_id"),
                ("--receipts", b'[{"case_id":"a"},{"case_id":"a"}]', "duplicate divergence receipt"),
                ("--baseline", None, "missing baseline"),
                ("--baseline", b'\xff', "malformed baseline"),
                ("--baseline", b"null", "baseline must be a JSON object"),
                ("--baseline", b"{}", "no pass rates"),
                ("--baseline", b'{"overall_pass_rate_pct":99,"per_family_scores":{"fs":{}}}', "baseline pass rate"),
                ("--baseline", b'{"api_families":[{"family":"fs","pass_rate_pct":99},{"family":"fs","pass_rate_pct":0}]}', "duplicate baseline family"),
            )):
                with self.subTest(flag=flag, message=message):
                    path = root / f"input-{index}"
                    if data is not None:
                        path.write_bytes(data)
                    log = root / f"events-{index}.jsonl"
                    artifact = root / f"report-{index}.json"
                    proc = subprocess.run(
                        [sys.executable, str(SCRIPT), "--execute-live", "--fixtures-dir", str(root),
                         "--json", "--jsonl-log", str(log), "--output-artifact", str(artifact), flag, str(path)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(proc.returncode, 1, proc.stderr)
                    report = json.loads(proc.stdout)
                    self.assertFalse(report["passed"])
                    self.assertTrue(any(message in r for r in report["blocking_reasons"]), report)
                    self.assertEqual(json.loads(artifact.read_text())["blocking_reasons"], report["blocking_reasons"])
                    events = [json.loads(line) for line in log.read_text().splitlines()]
                    self.assertEqual(events, report["events"])
                    self.assertEqual([e["event"] for e in events], [
                        "lockstep_run_started", "artifact_written", "lockstep_run_completed",
                    ])

    def _make_runtime_shim(self, path: Path, mode: str) -> Path:
        script = f"""#!/usr/bin/env python3
import sys, time
src = open(sys.argv[1], encoding="utf-8").read()
if "CASE_PASS" in src:
    print("value=42")
elif "CASE_HARMLESS" in src:
    print("path=/tmp/run-{mode}/x.js 2026-11-20T0{'1' if mode == 'prod' else '0'}:00:00Z")
elif "CASE_BLOCKING" in src:
    print("{'prod-wrong' if mode == 'prod' else 'node-right'}")
elif "CASE_SLOW" in src:
    if "{mode}" == "prod":
        time.sleep(0.14)
    print("slow-ok")
elif "CASE_ACCEPTABLE" in src:
    print("{'prod-waived' if mode == 'prod' else 'node-orig'}")
elif "CASE_FILE_CONTENT" in src:
    with open("result.txt", "w", encoding="utf-8") as output:
        output.write("{mode}")
    print("same-output")
"""
        path.write_text(script, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
        return path

    def test_live_bun_disagreement_blocks_even_when_node_and_product_agree(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            correct = self._make_runtime_shim(root / "correct.py", "ref")
            divergent = self._make_runtime_shim(root / "divergent.py", "prod")
            report = clv.run_live_lockstep_fixtures(
                [{"case_id": "bun-disagreement", "family": "core", "source": "// CASE_BLOCKING"}],
                runtime_commands={"node": [str(correct)], "bun": [str(divergent)], "franken-node": [str(correct)]},
                timing_budget_ms=5000,
            )
            self.assertFalse(report["passed"])
            case = report["cases"][0]
            self.assertIn("bun: stdout semantic mismatch", case["reason"])
            self.assertEqual(case["observations"]["node"]["stdout"], case["observations"]["franken-node"]["stdout"])

    def test_live_same_path_with_different_file_content_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            node = self._make_runtime_shim(root / "node.py", "ref")
            native = self._make_runtime_shim(root / "native.py", "prod")
            report = clv.run_live_lockstep_fixtures(
                [{"case_id": "file-content", "family": "fs", "source": "// CASE_FILE_CONTENT"}],
                runtime_commands={"node": [str(node)], "franken-node": [str(native)]},
                timing_budget_ms=5000,
            )
            self.assertFalse(report["passed"])
            case = report["cases"][0]
            observations = case["observations"]
            self.assertEqual(observations["node"]["stdout"], observations["franken-node"]["stdout"])
            self.assertEqual(observations["node"]["side_effects"]["fs_created"], ["result.txt"])
            self.assertEqual(observations["franken-node"]["side_effects"]["fs_created"], ["result.txt"])
            self.assertIn("side-effect mismatch", case["reason"])

    def test_live_equal_timeouts_cannot_be_agreement(self):
        observations = {
            runtime: clv._execute_one_runtime_fixture(
                runtime, [sys.executable], "import time; time.sleep(2)", timeout_secs=0.03
            )
            for runtime in ("node", "bun", "franken-node")
        }
        self.assertTrue(all(row["timed_out"] for row in observations.values()))
        self.assertEqual({row["exit_code"] for row in observations.values()}, {124})
        result = clv.classify_lockstep_case("timeouts", "timers", observations)
        self.assertFalse(result["passed"])
        self.assertIn("incomplete execution", result["reason"])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "POSIX special-file observation required")
    def test_live_filesystem_observation_error_is_not_empty_agreement(self):
        observations = {
            runtime: clv._execute_one_runtime_fixture(
                runtime, [sys.executable], "import os; os.mkfifo('fifo'); print('same')"
            )
            for runtime in ("node", "franken-node")
        }
        self.assertTrue(all(row["exit_code"] == 0 for row in observations.values()))
        self.assertTrue(all("unsupported filesystem entry" in row["execution_error"] for row in observations.values()))
        self.assertFalse(clv.classify_lockstep_case("observation-error", "fs", observations)["passed"])

    def test_live_e2e_covers_all_five_fixture_classes_and_all_lifecycle_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ref_bin = self._make_runtime_shim(tmp_path / "ref_rt.py", "ref")
            prod_bin = self._make_runtime_shim(tmp_path / "prod_rt.py", "prod")
            artifact = tmp_path / "lockstep_report.json"
            jsonl_log = tmp_path / "lockstep_events.jsonl"

            fixtures = [
                {"case_id": "f-pass", "family": "core", "source": "// CASE_PASS"},
                {"case_id": "f-harmless", "family": "core", "source": "// CASE_HARMLESS"},
                {"case_id": "f-blocking", "family": "core", "source": "// CASE_BLOCKING"},
                {"case_id": "f-slow", "family": "timers", "source": "// CASE_SLOW"},
                {"case_id": "f-acceptable", "family": "fs", "source": "// CASE_ACCEPTABLE"},
            ]

            # 1. Without receipts: blocking + slow fixtures fail closed
            first = clv.run_live_lockstep_fixtures(
                fixtures,
                runtime_commands={"node": [str(ref_bin)], "franken-node": [str(prod_bin)]},
                timing_budget_ms=100.0,
                jsonl_log_path=jsonl_log,
                output_artifact_path=artifact,
            )
            self.assertFalse(first["passed"])
            by_id = {c["case_id"]: c for c in first["cases"]}
            self.assertEqual(by_id["f-pass"]["class"], "agree")
            self.assertEqual(by_id["f-harmless"]["class"], "harmless")
            self.assertEqual(by_id["f-blocking"]["class"], "blocking")
            self.assertEqual(by_id["f-slow"]["class"], "blocking")
            self.assertTrue(by_id["f-slow"]["timing_anomaly"])
            self.assertEqual(by_id["f-acceptable"]["class"], "blocking")

            # 2. Provide valid receipts for f-acceptable and f-slow; remove f-blocking -> gate PASSES
            now = datetime.now(timezone.utc)
            expires = (now + timedelta(days=7)).isoformat().replace("+00:00", "Z")
            receipts = {
                "f-acceptable": {
                    "receipt_id": "rcpt-accept-1",
                    "case_id": "f-acceptable",
                    "family": "fs",
                    "divergence_sha256": by_id["f-acceptable"]["divergence_sha256"],
                    "approver": "release-eng",
                    "reason": "documented intentional security policy divergence",
                    "expires_at_utc": expires,
                },
                "f-slow": {
                    "receipt_id": "rcpt-slow-1",
                    "case_id": "f-slow",
                    "family": "timers",
                    "divergence_sha256": by_id["f-slow"]["divergence_sha256"],
                    "approver": "perf-eng",
                    "reason": "waived cold-start fixture",
                    "expires_at_utc": expires,
                    "allows_timing_anomaly": True,
                },
            }
            passing_fixtures = [f for f in fixtures if f["case_id"] != "f-blocking"]
            second = clv.run_live_lockstep_fixtures(
                passing_fixtures,
                runtime_commands={"node": [str(ref_bin)], "franken-node": [str(prod_bin)]},
                receipts_by_case=receipts,
                timing_budget_ms=100.0,
                jsonl_log_path=jsonl_log,
                output_artifact_path=artifact,
            )
            self.assertTrue(second["passed"], second["blocking_reasons"])
            self.assertTrue(artifact.is_file())
            self.assertTrue(jsonl_log.is_file())

            # Assert all 8 required bd-2djfa lifecycle events were emitted to JSONL
            emitted = [json.loads(line) for line in jsonl_log.read_text(encoding="utf-8").splitlines() if line.strip()]
            emitted_names = {ev["event"] for ev in emitted}
            for req in clv.LIFECYCLE_EVENTS:
                self.assertIn(req, emitted_names, f"missing lifecycle event {req}")
            for ev in emitted:
                for key in ("trace_id", "case_id", "runtime", "family", "class", "artifact_path"):
                    self.assertIn(key, ev)

    def test_real_node_bun_franken_node_live_lockstep_smoke(self):
        node_cmd = clv._resolve_runtime_command("node")
        bun_cmd = clv._resolve_runtime_command("bun")
        franken_cmd = clv._resolve_runtime_command("franken-node")
        if not (node_cmd and bun_cmd and franken_cmd):
            self.skipTest("node, bun, and built franken-node required for real triad smoke")
        report = clv.run_live_lockstep_fixtures(
            [
                {
                    "case_id": "triad-pure-js",
                    "family": "core",
                    "source": "console.log([1,2,3].map(x => x * 2).join(','));\n",
                }
            ],
            runtime_commands={"node": node_cmd, "bun": bun_cmd, "franken-node": franken_cmd},
            timing_budget_ms=5000.0,
        )
        self.assertTrue(report["passed"], report)
        self.assertEqual(report["cases"][0]["class"], "agree")


class TestJsonOutput(unittest.TestCase):
    """Verify the script produces valid JSON with --json flag."""

    def test_json_output(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        output = proc.stdout.strip()
        self.assertTrue(len(output) > 0, "no output produced")
        data = json.loads(output)
        self.assertEqual(data["bead_id"], "bd-1w78")
        self.assertIn("checks", data)


class TestSelfTest(unittest.TestCase):
    """Verify the built-in self_test() runs successfully."""

    def test_self_test_passes(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, f"self_test failed:\n{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
