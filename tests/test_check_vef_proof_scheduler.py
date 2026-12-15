"""Unit tests for scripts/check_vef_proof_scheduler.py (bd-28u0)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_vef_proof_scheduler.py"

spec = importlib.util.spec_from_file_location("check_vef_proof_scheduler", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestRunAllShape(unittest.TestCase):
    def test_run_all_shape(self) -> None:
        result = mod.run_all()
        self.assertEqual(result["bead_id"], "bd-28u0")
        self.assertEqual(result["section"], "10.18")
        self.assertIn(result["verdict"], ("PASS", "FAIL"))
        self.assertEqual(result["failed"], result["total"] - result["passed"])
        self.assertEqual(result["total"], len(result["checks"]))

    def test_check_entries_shape(self) -> None:
        result = mod.run_all()
        for check in result["checks"]:
            self.assertIn("check", check)
            self.assertIn("pass", check)
            self.assertIn("detail", check)
            self.assertIsInstance(check["check"], str)
            self.assertIsInstance(check["pass"], bool)
            self.assertIsInstance(check["detail"], str)

    def test_has_timestamp(self) -> None:
        result = mod.run_all()
        self.assertIn("timestamp", result)
        self.assertIsInstance(result["timestamp"], str)

    def test_check_count_reasonable(self) -> None:
        result = mod.run_all()
        self.assertGreaterEqual(result["total"], 80, "should have at least 80 checks")


class TestVerdict(unittest.TestCase):
    def test_verdict_pass(self) -> None:
        result = mod.run_all()
        self.assertEqual(result["verdict"], "PASS", self._failure_text(result))

    @staticmethod
    def _failure_text(result: dict) -> str:
        failures = [c for c in result["checks"] if not c["pass"]]
        return "\n".join(f"FAIL: {c['check']}: {c['detail']}" for c in failures[:12])


class TestSelfTest(unittest.TestCase):
    def test_self_test_passes(self) -> None:
        result = mod.self_test()
        self.assertEqual(result["verdict"], "PASS")

    def test_self_test_shape(self) -> None:
        result = mod.self_test()
        self.assertEqual(result["mode"], "self-test")
        self.assertGreaterEqual(result["total"], 8)
        self.assertEqual(result["failed"], result["total"] - result["passed"])


class TestCli(unittest.TestCase):
    def test_json_cli_output(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["bead_id"], "bd-28u0")
        self.assertIn("checks", parsed)

    def test_self_test_cli_exit_zero(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_plain_cli_output(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertIn("[bd-28u0]", proc.stdout)
        self.assertIn("PASS", proc.stdout)


class TestFailureInjection(unittest.TestCase):
    def test_scheduler_rejects_unbounded_or_discarded_events(self):
        self.addCleanup(setattr, mod, "IMPL", mod.IMPL)
        source = mod.IMPL.read_text(encoding="utf-8")
        sink = "push_bounded(&mut self.events, event, MAX_SCHEDULER_EVENTS);"
        self.assertIn(sink, source)
        with tempfile.TemporaryDirectory() as tmp:
            mod.IMPL = Path(tmp) / "scheduler.rs"
            for before, after in (
                (sink, "self.events.push(event);"),
                (sink, "drop(event);"),
                ("MAX_SCHEDULER_EVENTS: usize = 4096", "MAX_SCHEDULER_EVENTS: usize = 0"),
                ("self.push_event(event);", "drop(event);"),
                ("impl VefProofScheduler {", "#[cfg(all(test))]\nimpl VefProofScheduler {"),
            ):
                with self.subTest(after=after):
                    self.assertIn(before, source)
                    mod.IMPL.write_text(source.replace(before, after), encoding="utf-8")
                    failed = {c["check"] for c in mod.run_all()["checks"] if not c["pass"]}
                    self.assertIn("contract_event_tracing", failed)

            mod.IMPL.write_text(source.replace(sink, sink[:-2] + ",);"), encoding="utf-8")
            self.assertEqual(mod.run_all()["verdict"], "PASS")

    def test_missing_summary_fails(self) -> None:
        original = mod.SUMMARY
        with tempfile.TemporaryDirectory() as temp_dir:
            mod.SUMMARY = Path(temp_dir) / "missing-summary.md"
            result = mod.run_all()
            self.assertEqual(result["verdict"], "FAIL")
            failed_checks = [c["check"] for c in result["checks"] if not c["pass"]]
            self.assertIn("summary_exists", failed_checks)
        mod.SUMMARY = original

    def test_missing_evidence_fails(self) -> None:
        original = mod.EVIDENCE
        with tempfile.TemporaryDirectory() as temp_dir:
            mod.EVIDENCE = Path(temp_dir) / "missing-evidence.json"
            result = mod.run_all()
            self.assertEqual(result["verdict"], "FAIL")
            failed_checks = [c["check"] for c in result["checks"] if not c["pass"]]
            self.assertIn("evidence_exists", failed_checks)
        mod.EVIDENCE = original

    def test_missing_impl_fails(self) -> None:
        original = mod.IMPL
        with tempfile.TemporaryDirectory() as temp_dir:
            mod.IMPL = Path(temp_dir) / "missing-impl.rs"
            result = mod.run_all()
            self.assertEqual(result["verdict"], "FAIL")
            failed_checks = [c["check"] for c in result["checks"] if not c["pass"]]
            self.assertIn("impl_exists", failed_checks)
        mod.IMPL = original


class TestConstants(unittest.TestCase):
    def test_workload_tier_count(self) -> None:
        self.assertEqual(len(mod.WORKLOAD_TIERS), 4)

    def test_event_code_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_EVENT_CODES), 4)

    def test_error_event_code_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_ERROR_EVENT_CODES), 4)

    def test_error_code_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_ERROR_CODES), 4)

    def test_impl_symbols_minimum(self) -> None:
        self.assertGreaterEqual(len(mod.REQUIRED_IMPL_SYMBOLS), 15)

    def test_job_status_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_JOB_STATUSES), 4)


if __name__ == "__main__":
    unittest.main()
