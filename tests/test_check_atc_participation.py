"""Unit tests for scripts/check_atc_participation.py."""

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_atc_participation as mod


class TestConstants(unittest.TestCase):
    def test_required_type_count(self):
        self.assertEqual(len(mod.REQUIRED_TYPES), 10)

    def test_event_code_count(self):
        self.assertGreaterEqual(len(mod.REQUIRED_EVENT_CODES), 10)

    def test_invariant_count(self):
        self.assertGreaterEqual(len(mod.REQUIRED_INVARIANTS), 7)

    def test_attestation_level_count(self):
        self.assertEqual(len(mod.ATTESTATION_LEVELS), 4)

    def test_weight_component_count(self):
        self.assertEqual(len(mod.WEIGHT_COMPONENTS), 5)


class TestRunAllChecks(unittest.TestCase):
    def test_returns_list(self):
        checks = mod.run_all_checks()
        self.assertIsInstance(checks, list)

    def test_has_many_checks(self):
        checks = mod.run_all_checks()
        self.assertGreaterEqual(len(checks), 40)

    def test_required_keys(self):
        checks = mod.run_all_checks()
        for entry in checks:
            self.assertIn("check", entry)
            self.assertIn("pass", entry)
            self.assertIn("detail", entry)

    def test_all_checks_pass(self):
        checks = mod.run_all_checks()
        failing = [c for c in checks if not c["pass"]]
        self.assertEqual(
            len(failing), 0,
            "\n".join(f"FAIL: {c['check']} :: {c['detail']}" for c in failing),
        )


class TestRunAll(unittest.TestCase):
    def test_structure(self):
        result = mod.run_all()
        for key in [
            "bead_id", "title", "section", "gate", "verdict",
            "overall_pass", "total", "passed", "failed",
            "required_types", "event_codes", "invariants", "checks",
        ]:
            self.assertIn(key, result)

    def test_identity(self):
        result = mod.run_all()
        self.assertEqual(result["bead_id"], "bd-2yvw")
        self.assertEqual(result["section"], "10.19")

    def test_pass_verdict(self):
        result = mod.run_all()
        self.assertEqual(result["verdict"], "PASS", self._failure_summary(result))
        self.assertTrue(result["overall_pass"])

    def test_json_serializable(self):
        result = mod.run_all()
        parsed = json.loads(json.dumps(result))
        self.assertEqual(parsed["bead_id"], "bd-2yvw")

    def _failure_summary(self, result):
        failures = [c for c in result.get("checks", []) if not c.get("pass")]
        return "\n".join(f"FAIL: {c['check']} :: {c['detail']}" for c in failures)


class TestSelfTest(unittest.TestCase):
    def test_self_test(self):
        self.assertTrue(mod.self_test())


class TestKeyChecks(unittest.TestCase):
    def test_rust_module(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["rust_module_exists"]["pass"])

    def test_federation_mod(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["federation_mod_registration"]["pass"])

    def test_main_registration(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["main_federation_registration"]["pass"])

    def test_main_registration_fails_closed_when_absent_from_lib_and_main(self):
        import tempfile

        orig_root = mod.ROOT
        orig_checks = list(mod.CHECKS)
        try:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "crates/franken-node/src").mkdir(parents=True)
                (root / "crates/franken-node/src/lib.rs").write_text("pub mod runtime;\n")
                (root / "crates/franken-node/src/main.rs").write_text("fn main() {}\n")
                mod.ROOT = root
                mod.CHECKS.clear()
                mod.check_main_federation_registration()
                self.assertEqual(len(mod.CHECKS), 1)
                self.assertFalse(mod.CHECKS[0]["pass"])
                self.assertIn("NOT registered", mod.CHECKS[0]["detail"])
        finally:
            mod.ROOT = orig_root
            mod.CHECKS[:] = orig_checks

    def test_sybil_detection(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["sybil_detection"]["pass"])

    def test_audit_logging(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["audit_logging"]["pass"])

    def test_weight_computation(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["weight_computation"]["pass"])

    def test_spec_contract(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["spec_contract"]["pass"])

    def test_inline_tests(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        self.assertTrue(checks["inline_tests"]["pass"])

    def test_all_types_present(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        for type_name in mod.REQUIRED_TYPES:
            key = f"type_{type_name}"
            self.assertIn(key, checks)
            self.assertTrue(checks[key]["pass"], f"{key}: {checks[key]['detail']}")

    def test_all_invariants_present(self):
        checks = {c["check"]: c for c in mod.run_all_checks()}
        for inv in mod.REQUIRED_INVARIANTS:
            key = f"invariant_{inv}"
            self.assertIn(key, checks)
            self.assertTrue(checks[key]["pass"], f"{key}: {checks[key]['detail']}")


if __name__ == "__main__":
    unittest.main()
