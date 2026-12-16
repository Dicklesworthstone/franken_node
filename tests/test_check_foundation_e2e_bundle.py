#!/usr/bin/env python3
"""Unit tests for scripts/check_foundation_e2e_bundle.py."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_foundation_e2e_bundle.py"


def load_checker():
    spec = importlib.util.spec_from_file_location("check_foundation_e2e_bundle", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FoundationBundleCheckerTests(unittest.TestCase):
    def setUp(self):
        self.checker = load_checker()

    def test_run_checks_shape(self):
        report = self.checker.run_checks()
        self.assertEqual(report["bead"], "bd-3k9t")
        self.assertEqual(report["verdict"], "PASS", report["checks"])
        self.assertIn("summary", report)
        self.assertIsInstance(report["checks"], list)
        self.assertGreater(len(report["checks"]), 6)

    def test_load_json_failure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "invalid.json"
            p.write_text("{not-json}", encoding="utf-8")
            ok, payload = self.checker._load_json(p)
            self.assertFalse(ok)
            self.assertIsNone(payload)

    def evidence(self):
        summary = json.loads(self.checker.SUMMARY_JSON.read_bytes())
        bundle = json.loads(self.checker.BUNDLE_JSON.read_bytes())
        logs = [json.loads(line) for line in self.checker.LOG_JSONL.read_bytes().splitlines()]
        return summary, bundle, logs

    def rejected(self, *inputs):
        return {c["id"] for c in self.checker._evaluate(*inputs) if not c["pass"]}

    def test_evaluate_detects_missing_stage(self):
        for fault in ("missing", "duplicate", "reordered"):
            with self.subTest(fault=fault):
                summary, bundle, logs = self.evidence()
                stages = bundle["stage_results"]
                if fault == "missing":
                    stages.pop()
                elif fault == "duplicate":
                    stages[-1] = stages[-2]
                else:
                    stages.reverse()
                self.assertIn("FBE2E-REQUIRED-STAGES", self.rejected(summary, bundle, logs))

    def test_evaluate_detects_bad_coverage(self):
        for value in (0, 2, True, "1", None):
            with self.subTest(value=value):
                summary, bundle, logs = self.evidence()
                summary["coverage"]["degraded"] = value
                self.assertIn("FBE2E-COVERAGE", self.rejected(summary, bundle, logs))

    def test_pass_summary_does_not_hide_unexecuted_source_probes(self):
        for key, value in (
            ("command", "true"), ("expected_exit", 127), ("actual_exit", 127),
            ("actual_exit", False), ("status", "skipped"), ("pattern_matched", False),
            ("expected_pattern", ""), ("category", "clean"),
        ):
            with self.subTest(field=key, value=value):
                summary, bundle, logs = self.evidence()
                bundle["stage_results"][-1][key] = value
                self.assertIn("FBE2E-REQUIRED-STAGES", self.rejected(summary, bundle, logs))

    def test_replay_requires_exact_files_and_correlated_events(self):
        summary, bundle, logs = self.evidence()
        bundle["replay_inputs"][-1] = bundle["replay_inputs"][0]
        bundle["stage_results"][-1]["stderr_path"] = "tests/e2e/foundation_bootstrap_suite.sh"
        logs[1]["trace_id"] = "different"
        logs[-2]["status"] = "fail"
        self.assertEqual(self.rejected(summary, bundle, logs), {
            "FBE2E-REPLAY-INPUTS", "FBE2E-STAGE-ARTIFACTS", "FBE2E-TRACE-ID", "FBE2E-EVENT-CODES",
        })

    def test_existing_replay_input_with_a_different_digest_is_refused(self):
        summary, bundle, logs = self.evidence()
        bundle["replay_sha256"]["config/franken_node.profile_examples.toml"] = "0" * 64
        self.assertEqual(self.rejected(summary, bundle, logs), {"FBE2E-REPLAY-INPUTS"})

    def test_log_jsonl_loader(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "log.jsonl"
            p.write_text(
                json.dumps({"event_code": "FB-E2E-001", "trace_id": "t"}) + "\n"
                + json.dumps({"event_code": "FB-E2E-099", "trace_id": "t"}) + "\n",
                encoding="utf-8",
            )
            ok, rows = self.checker._load_jsonl(p)
            self.assertTrue(ok)
            self.assertEqual(len(rows), 2)

    def test_self_test(self):
        self.checker.self_test()


if __name__ == "__main__":
    unittest.main()
