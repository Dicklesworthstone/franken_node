"""Unit tests for scripts/check_staking_governance.py."""

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/check_staking_governance.py"

spec = importlib.util.spec_from_file_location("check_staking_governance", SCRIPT)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestVerdict(unittest.TestCase):
    def test_gate_verdict_pass(self):
        result = mod.run_all()
        self.assertEqual(result["verdict"], "PASS", self._failing(result))

    def _failing(self, result):
        failures = [c for c in result["checks"] if not c["passed"]]
        return "\n".join(f"FAIL: {c['check']} :: {c['detail']}" for c in failures[:10])


class TestResultShape(unittest.TestCase):
    def test_required_fields(self):
        result = mod.run_all()
        for key in [
            "schema_version",
            "bead_id",
            "section",
            "verdict",
            "checks",
            "event_codes",
            "error_codes",
            "invariants",
        ]:
            self.assertIn(key, result)

    def test_bead_and_section(self):
        result = mod.run_all()
        self.assertEqual(result["bead_id"], "bd-26mk")
        self.assertEqual(result["section"], "10.17")


class TestChecks(unittest.TestCase):
    def test_registry_requires_its_real_feature_and_module_scope(self):
        self.addCleanup(setattr, mod, "LIB_FILE", mod.LIB_FILE)
        export = '#[cfg(feature = "admin-tools")]\npub mod registry;'
        with tempfile.TemporaryDirectory() as tmp:
            mod.LIB_FILE = Path(tmp) / "lib.rs"
            for source in (export.replace("admin-tools", "control-plane"), "mod other {\n" + export + "\n}"):
                with self.subTest(source=source):
                    mod.LIB_FILE.write_text(source, encoding="utf-8")
                    failed = {c["check"] for c in mod._checks() if not c["passed"]}
                    self.assertIn("Registry wired in library", failed)

    def test_minimum_check_count(self):
        result = mod.run_all()
        self.assertGreaterEqual(result["total"], 20)

    def test_all_checks_have_keys(self):
        result = mod.run_all()
        for c in result["checks"]:
            self.assertIn("check", c)
            self.assertIn("passed", c)
            self.assertIn("detail", c)


class TestSelfTest(unittest.TestCase):
    def test_self_test_passes(self):
        st = mod.self_test()
        self.assertEqual(st["verdict"], "PASS")


class TestCli(unittest.TestCase):
    def test_json_output_parseable(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["bead_id"], "bd-26mk")

    def test_self_test_exit_zero(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--self-test", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_build_report_creates_artifact(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--build-report", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report_path = ROOT / "artifacts/10.17/staking_ledger_snapshot.json"
        self.assertTrue(report_path.exists(), f"report not found: {report_path}")


class TestStakingContract(unittest.TestCase):
    def test_staking_contract_flags(self):
        result = mod.run_all()
        contract = result.get("staking_contract", {})
        self.assertTrue(contract.get("requires_minimum_stake"))
        self.assertTrue(contract.get("deterministic_slashing"))
        self.assertTrue(contract.get("audit_trail_on_every_slash"))
        self.assertTrue(contract.get("bounded_appeal_window"))


if __name__ == "__main__":
    unittest.main()
