"""Unit tests for scripts/check_vef_sdk_integration.py (bd-3pds)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_vef_sdk_integration.py"

spec = importlib.util.spec_from_file_location("check_vef_sdk_integration", SCRIPT)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestRunAllShape(unittest.TestCase):
    def test_run_all_shape(self) -> None:
        result = mod.run_all()
        self.assertEqual(result["bead_id"], "bd-3pds")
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
        self.assertGreaterEqual(result["total"], 55, "should have at least 55 checks")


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
        self.assertEqual(parsed["bead_id"], "bd-3pds")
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
        self.assertIn("[bd-3pds]", proc.stdout)
        self.assertIn("PASS", proc.stdout)


class TestFailureInjection(unittest.TestCase):
    def test_both_owners_must_forward_to_the_bounded_event_log(self):
        self.addCleanup(setattr, mod, "IMPL", mod.IMPL)
        source = mod.IMPL.read_text(encoding="utf-8")
        sink = "push_bounded(&mut self.events, event, MAX_EVENTS);"
        first, middle, last = source.split(sink)
        with tempfile.TemporaryDirectory() as tmp:
            mod.IMPL = Path(tmp) / "integration.rs"
            for modified in (first + middle + sink + last, first + sink + middle + last):
                mod.IMPL.write_text(modified, encoding="utf-8")
                failed = {c["check"] for c in mod.run_all()["checks"] if not c["pass"]}
                self.assertIn("contract_event_tracing", failed)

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
    def test_event_code_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_EVENT_CODES), 6)

    def test_error_code_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_ERROR_CODES), 6)

    def test_invariant_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_INVARIANTS), 3)

    def test_impl_symbols_minimum(self) -> None:
        self.assertGreaterEqual(len(mod.REQUIRED_IMPL_SYMBOLS), 20)

    def test_status_variant_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_EVIDENCE_STATUS_VARIANTS), 4)

    def test_embed_field_count(self) -> None:
        self.assertEqual(len(mod.REQUIRED_CAPSULE_EMBEDDING_FIELDS), 6)


if __name__ == "__main__":
    unittest.main()
