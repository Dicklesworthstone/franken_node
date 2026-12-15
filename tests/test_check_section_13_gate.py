"""Unit tests for scripts/check_section_13_gate.py (bd-z7bt)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_section_13_gate",
    ROOT / "scripts" / "check_section_13_gate.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestGateConstants(TestCase):
    def test_fast_median_alone_cannot_qualify_migration(self) -> None:
        entry = next(item for item in mod.SECTION_ENTRIES if item.bead == "bd-3agp")
        metrics = dict(overall_velocity_ratio=3.25, required_velocity_ratio=3.0,
                       holdout_ratio_bp=30_000, ci95_low_bp=10_001,
                       rewrite_tree_parity_verified=True)
        payload = {"verdict": "PASS", "computed": metrics}
        self.assertTrue(mod.extract_quantitative_target(entry, payload, {})["pass"])
        for delta in (
            {"holdout_ratio_bp": 29_999},
            {"ci95_low_bp": 10_000},
            {"rewrite_tree_parity_verified": False},
            {"required_velocity_ratio": 2.99},
        ):
            bad = dict(payload, computed=dict(metrics, **delta))
            self.assertFalse(mod.extract_quantitative_target(entry, bad, {})["pass"])
        failed = dict(payload, verdict="FAIL")
        self.assertFalse(mod.extract_quantitative_target(entry, failed, {})["pass"])

    def test_ids(self) -> None:
        self.assertEqual(mod.BEAD_ID, "bd-z7bt")
        self.assertEqual(mod.SECTION, "13")

    def test_entry_count(self) -> None:
        self.assertEqual(len(mod.SECTION_ENTRIES), 12)
        bead_ids = [entry.bead for entry in mod.SECTION_ENTRIES]
        self.assertIn("bd-2f43", bead_ids)
        self.assertIn("bd-whxp", bead_ids)

    def test_replication_target_cannot_use_an_unsigned_core_count(self) -> None:
        from scripts import check_independent_replications_gate as replications
        entry = next(item for item in mod.SECTION_ENTRIES if item.bead == "bd-whxp")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            replications.write_sample_evidence(root)
            path = root / "report.json"
            path.write_text(json.dumps(replications.sample_report()), encoding="utf-8")
            for require_publication in (False, True):
                result = replications.run_checks(report_path=path, require_publication=require_publication)
                self.assertEqual(result["core_verdict"], "PASS")
                row = mod.extract_quantitative_target(entry, result, {})
                self.assertFalse(row["pass"])
                self.assertEqual(row["measured"], 0 if require_publication else None)

    def test_replay_coverage_target_rejects_superseded_legacy_fixture_and_accepts_authenticated_replay(
        self,
    ) -> None:
        from datetime import datetime, timezone
        from scripts import check_replay_coverage_gate as replay_gate

        entry = next(item for item in mod.SECTION_ENTRIES if item.bead == "bd-2l1k")
        # 1. Superseded legacy fixture alone (both default and legacy_structural_only) MUST NOT qualify!
        legacy_default = replay_gate.run_checks()
        row_default = mod.extract_quantitative_target(entry, legacy_default, {})
        self.assertFalse(row_default["pass"])
        self.assertIsNone(row_default["measured"])

        legacy_only = replay_gate.run_checks(legacy_structural_only=True)
        self.assertEqual(legacy_only["legacy_structural_verdict"], "PASS")
        row_legacy = mod.extract_quantitative_target(entry, legacy_only, {})
        self.assertFalse(row_legacy["pass"])
        self.assertIsNone(row_legacy["measured"])

        # 2. Fresh authenticated original-policy replay coverage == 100% PASSES!
        now_dt = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        now_iso = now_dt.isoformat()
        with TemporaryDirectory() as tmp:
            cov_path = Path(tmp) / "authenticated_incident_coverage.json"
            cov_path.write_text(
                json.dumps(
                    replay_gate._sample_authenticated_coverage_report(
                        now_iso, replay_scope="engine_failure_prefix"
                    )
                ),
                encoding="utf-8",
            )
            auth_result = replay_gate.run_checks(
                coverage_report_path=cov_path,
                now=now_dt,
            )
            self.assertEqual(auth_result["verdict"], "PASS")
            row_auth = mod.extract_quantitative_target(entry, auth_result, {})
            self.assertTrue(row_auth["pass"])
            self.assertEqual(row_auth["measured"], 1.0)

            # 3. Replay divergence fails Section 13 target cleanly.
            cov_path.write_text(
                json.dumps(
                    replay_gate._sample_authenticated_coverage_report(
                        now_iso, replay_matched=False
                    )
                ),
                encoding="utf-8",
            )
            div_result = replay_gate.run_checks(
                coverage_report_path=cov_path,
                now=now_dt,
            )
            row_div = mod.extract_quantitative_target(entry, div_result, {})
            self.assertFalse(row_div["pass"])
            self.assertEqual(row_div["measured"], 0.0)


class TestHelpers(TestCase):
    def test_parse_unittest_counts_ok(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 12 tests in 0.02s\n\nOK")
        self.assertEqual(ran, 12)
        self.assertEqual(failed, 0)

    def test_parse_unittest_counts_failed(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 5 tests in 0.01s\n\nFAILED (failures=2, errors=1)")
        self.assertEqual(ran, 5)
        self.assertEqual(failed, 3)

    def test_evidence_passed_variants(self) -> None:
        self.assertTrue(mod.evidence_passed({"verdict": "PASS"}))
        self.assertTrue(mod.evidence_passed({"overall_pass": True}))
        self.assertTrue(mod.evidence_passed({"overall_passed": True}))
        self.assertTrue(mod.evidence_passed({"all_passed": True}))
        self.assertTrue(mod.evidence_passed({"status": "pass"}))
        self.assertFalse(mod.evidence_passed({"verdict": "FAIL"}))

    def test_quantitative_threshold(self) -> None:
        ok, passed, total = mod._quantitative_threshold([True, True, True, True, False, False])
        self.assertTrue(ok)
        self.assertEqual(passed, 4)
        self.assertEqual(total, 6)

        bad, passed_bad, total_bad = mod._quantitative_threshold([True, True, True, False, False, False])
        self.assertFalse(bad)
        self.assertEqual(passed_bad, 3)
        self.assertEqual(total_bad, 6)


class TestReportAssembly(TestCase):
    def test_build_report_no_execution(self) -> None:
        report = mod.build_report(execute=False, write_outputs=False)
        self.assertEqual(report["bead_id"], "bd-z7bt")
        self.assertEqual(report["section"], "13")
        self.assertEqual(report["section_beads_expected"], 12)
        self.assertEqual(len(report["per_bead_results"]), 12)
        self.assertEqual(len(report["quantitative_targets"]), 6)
        self.assertIn(report["verdict"], ("PASS", "FAIL"))

    def test_report_json_serializable(self) -> None:
        report = mod.build_report(execute=False, write_outputs=False)
        blob = json.dumps(report, indent=2)
        parsed = json.loads(blob)
        self.assertEqual(parsed["bead_id"], "bd-z7bt")

    def test_self_test(self) -> None:
        ok, checks = mod.self_test()
        self.assertTrue(ok)
        self.assertGreaterEqual(len(checks), 3)


if __name__ == "__main__":
    main()
