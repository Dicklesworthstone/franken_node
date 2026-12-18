"""Regression boundaries for the strict stream experiment."""

import hashlib
from pathlib import Path
import tempfile
import unittest

from scripts import stream_pipeline_reducer as reducer


class TestReduction(unittest.TestCase):
    def test_exact_frozen_inputs_and_reference_contract(self):
        # SHA-256 values come from the original stream experiment's manifest.
        manifest = {
            (1, 2): "fa5906fbd669dcd34c0e9b07c3f4e904a6e5f7183a24053e4872c2cfab0bfc1b",
            (1, 1): "987741808147fed78b234daa2bc16097b2d0fee416bda50cb11e81710d8f1966",
            (1, 0): "3869119b56705332fa6042a0deba7c6cc46dab04c13e6a8e312878d8109fdffc",
            (0, 2): "2fd17e8b6f0626326c41ae0cf60b1565b85f300d0d270e9cfdbfcb8639d86886",
        }
        cases = reducer.variants((1, 2))
        for shape, digest in manifest.items():
            source, expected = cases[shape]
            self.assertEqual(hashlib.sha256(source).hexdigest(), digest)
            self.assertEqual(expected, b"x\ntrue\n" if shape[0] else b"true\n")
        self.assertNotEqual(cases["trace"][0], cases[1, 2][0])
        self.assertEqual(cases["original"][1], b"err:true\n[HELLO][WORLD]\n")

    def test_budget_and_last_reproducer_survive_exhaustion(self):
        seed = (32, 12)
        cases = reducer.variants(seed)
        self.assertEqual(len(cases), 64)
        self.assertIn(seed, cases)
        self.assertIn((0, 2), cases)
        status = "overflow_after_first_sink"
        self.assertEqual(reducer.reduce_shapes(seed, {seed: status}),
                         {"status": "partial", "reproducer": seed})
        self.assertEqual(reducer.reduce_shapes(seed, {seed: status, (1, 2): status}),
                         {"status": "partial", "reproducer": (1, 2)})
        for bad in ((-1, 2), (0, 13), (33, 1)):
            with self.assertRaises(ValueError):
                reducer.variants(bad)

    def test_structural_search_rejects_different_failure_or_absent_seed(self):
        outcomes = {(c, t): "completed" for c in range(3) for t in range(4)}
        for shape in [(2, 3), (2, 2), (1, 2)]:
            outcomes[shape] = "overflow_after_first_sink"
        self.assertEqual(reducer.reduce_shapes((2, 3), outcomes),
                         {"status": "reproduced", "reproducer": (1, 2)})
        outcomes[1, 1] = "different_failure"
        self.assertEqual(reducer.reduce_shapes((2, 3), outcomes),
                         {"status": "partial", "reproducer": (1, 2)})
        for condition in ("completed", "timeout", "unstable", "unverified_runtime", "different_failure"):
            outcomes[2, 3] = condition
            self.assertIsNone(reducer.reduce_shapes((2, 3), outcomes)["reproducer"])

    def test_callback_sequence_preserves_reentry_and_redacts_frames(self):
        sequence, frames = reducer.events(
            b"a.enter\nb.enter\nsink.enter\nx\nframes.begin\nError\n"
            b" at writer (/private/case.cjs:11:2)\n at transform (node:internal/streams:1)\n"
            b" at code (/private/case.cjs.js:30:1)\nframes.end\nsink.return\nb.return\na.return\ntrue\n", True)
        self.assertEqual(sequence, ["a.enter", "b.enter", "sink.enter", "x", "sink.return",
                                    "b.return", "a.return", "true"])
        self.assertEqual(frames, ["guest", "implementation", "lowered_unknown"])
        self.assertEqual(reducer.events(b"x\nframes.begin\nError\n", True)[0], ["x", "incomplete_sample"])
        self.assertEqual(reducer.events(b"x\ntrue\ntrue\n", False)[0], ["x", "true", "true"])

    def test_overflow_requires_exact_native_stage_and_both_limits(self):
        row = dict(matches=False, policy="strict", runtime="franken_engine", fallback=False,
                   success=False, exit=1, case=(1, 2), file={"status": "absent"}, stderr_bytes=0,
                   stdout_sha256=hashlib.sha256(b"x\n").hexdigest(), stdout_bytes=2,
                   reason="stack_overflow", overflow=[32, 32], ceilings={"deterministic": 32, "throughput": 32})
        refs = [{"matches": True}, {"matches": True}]
        self.assertEqual(reducer.classify(row, refs), "overflow_after_first_sink")
        for changed in (
                {"policy": "balanced"}, {"case": (0, 2)}, {"case": "trace"}, {"reason": "write_denied"},
                {"exit": 0}, {"blocker": "timeout"}, {"runtime": None}, {"fallback": True},
                {"file": {"status": "regular"}}, {"stderr_bytes": 1}, {"ceilings": {}},
                {"ceilings": {"deterministic": 32, "throughput": 128}}, {"overflow": [31, 32]},
                {"stdout_sha256": hashlib.sha256(b"x\ntrue\n").hexdigest()}):
            self.assertNotEqual(reducer.classify(dict(row, **changed), refs), "overflow_after_first_sink")
        for missing in ([], refs[:1], [refs[0], {"matches": False}]):
            self.assertEqual(reducer.classify(row, missing), "missing_or_failed_reference")
        self.assertEqual(reducer.classify(dict(row, case="recursion", stdout_bytes=0), refs), "recursion_refused")

    def test_incomplete_or_unstable_trials_do_not_certify_an_input(self):
        match = {"classification": "overflow_after_first_sink"}
        self.assertEqual(reducer.stable_status([match] * 2), "incomplete")
        self.assertEqual(reducer.stable_status([match, match, {"classification": "timeout"}]), "unstable")

    def test_conflicting_dispatch_and_receipt_ceilings_invalidate_overflow(self):
        error = "interpreter: call stack overflow: depth 32 exceeds max 32"
        lanes = {"deterministic": {"max_call_depth": 32}, "throughput": {"max_call_depth": 32}}
        report = {"success": False, "error": error, "preflight": {"policy_mode": "strict", "app_path": "case.cjs"},
                  "dispatch": {"target": "case.cjs", "exit_code": 1, "terminated_by_signal": False,
                               "runtime": "franken_engine", "used_fallback_runtime": False,
                               "invocation_settings": {"execution_limits": lanes},
                               "captured_output": {"stdout": "x\n", "stderr": ""}},
                  "receipt": {"app_path": "case.cjs", "runtime_used": "franken_engine", "exit_code": 1,
                              "execution_failure": error, "policy_mode": "strict", "execution_limits": lanes}}
        with tempfile.TemporaryDirectory() as directory:
            for limit in (32, 128, 32.0, True, None):
                report["receipt"]["execution_limits"] = dict(lanes, throughput={"max_call_depth": limit},
                                                              selected_lane="deterministic")
                row = dict(policy="strict", case=(1, 2), exit=1)
                reducer._capture(row, reducer.diag.canonical(report), b"", Path(directory), b"x\ntrue\n")
                self.assertEqual(reducer.classify(row, [{"matches": True}, {"matches": True}]),
                                 "overflow_after_first_sink" if type(limit) is int and limit == 32 else "inconsistent_ceiling")

    def test_ungranted_write_requires_actual_refusal_and_no_file(self):
        refs = [{"matches": True}, {"matches": True}]
        row = dict(policy="strict", case="write", exit=1)
        report = {"success": False, "error": "interpreter: capability denied: fs:write",
                  "preflight": {"policy_mode": "strict", "app_path": "case.cjs"},
                  "dispatch": {"target": "case.cjs", "exit_code": 1, "terminated_by_signal": False,
                               "runtime": "franken_engine", "used_fallback_runtime": False,
                               "captured_output": {"stdout": "", "stderr": ""}}}
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            raw = reducer.diag.canonical(report)
            reducer._capture(row, raw, b"", work, b"saved\n")
            self.assertEqual(reducer.classify(row, refs), "write_denied")
            (work / "result.txt").write_bytes(b"probe")
            reducer._capture(row, raw, b"", work, b"saved\n")
            self.assertEqual(reducer.classify(row, refs), "unexpected_effect")
