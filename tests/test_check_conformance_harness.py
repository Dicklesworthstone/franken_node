#!/usr/bin/env python3
"""Unit tests for check_conformance_harness.py."""

import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import check_conformance_harness as ch
from scripts.check_inline_lib_tests import inline_module_command, libtest_result


class TestCheckHarnessImpl(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_harness_impl()["status"], "PASS")


class TestCheckGateErrorCodes(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_gate_error_codes()["status"], "PASS")


class TestCheckOverrideSupport(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_override_support()["status"], "PASS")


class TestRustTestCommand(unittest.TestCase):
    def test_targets_real_feature_gated_protocol_harness_tests(self):
        command = inline_module_command(ch.ROOT, ch.HARNESS_FILTER)
        self.assertEqual(command[:5], ["rch", "exec", "--require-remote", "--", "env"])
        with (ch.ROOT / "rust-toolchain.toml").open("rb") as source:
            pin = tomllib.load(source)["toolchain"]["channel"]
        self.assertRegex(pin, r"^nightly-\d{4}-\d{2}-\d{2}$")
        self.assertIn(f"RUSTUP_TOOLCHAIN={pin}", command)
        self.assertIn("RUSTFLAGS=--cfg franken_node_inline_tests", command)
        self.assertIn("--locked", command)
        self.assertIn("--lib", command)
        features = command[command.index("--features") + 1].split(",")
        self.assertIn("extended-surfaces", features)
        with (ch.ROOT / "crates/franken-node/Cargo.toml").open("rb") as source:
            self.assertIn("advanced-features", tomllib.load(source)["features"]["extended-surfaces"])
        self.assertEqual(command[-3:], ["conformance::protocol_harness::", "--", "--format=pretty"])


class TestCheckRustTests(unittest.TestCase):
    # Parser inputs are independent of the gate's required-name list.
    TRANSCRIPT = """running 8 tests
test conformance::protocol_harness::tests::passing_connector_allowed ... ok
test conformance::protocol_harness::tests::failing_connector_blocked ... ok
test conformance::protocol_harness::tests::valid_override_allows_publication ... ok
test conformance::protocol_harness::tests::override_at_exact_expiry_blocks_fail_closed ... ok
test conformance::protocol_harness::tests::partial_override_scope_blocks_when_second_failure_is_uncovered ... ok
test conformance::protocol_harness::tests::connector_id_mismatch_blocks ... ok
test conformance::protocol_harness::tests::override_with_blank_authorizer_blocks_even_when_scope_matches ... ok
test conformance::protocol_harness::tests::harness_mixed_results ... ok
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 200 filtered out
"""

    def parse(self, stdout, stderr):
        return libtest_result(
            "HARNESS-TESTS", subprocess.CompletedProcess(["cargo", "test"], 0, stdout, stderr),
            required_tests=ch.REQUIRED_PUBLICATION_TESTS, only_passes_under=ch.HARNESS_FILTER,
        )

    def test_extracts_stderr_only_cargo_summary(self):
        result = self.parse("[RCH] remote ts2\n", self.TRANSCRIPT)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(
            result["details"]["summary"],
            "test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 200 filtered out",
        )

    def test_uses_last_summary_across_stdout_and_stderr(self):
        other = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 208 filtered out"
        result = self.parse(self.TRANSCRIPT, other)
        self.assertEqual(result["details"]["summary"], other)
        self.assertEqual(result["status"], "FAIL", "a second summary is ambiguous")

    def test_exit_zero_cannot_hide_missing_or_out_of_scope_publication_checks(self):
        for line in self.TRANSCRIPT.splitlines():
            if line.startswith("test conformance::"):
                with self.subTest(lost=line):
                    changed = self.TRANSCRIPT.replace(line, line.replace("tests::", "old::"))
                    self.assertEqual(self.parse(changed, "")["status"], "FAIL")
        for output in (
            "",
            "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 208 filtered out",
            self.TRANSCRIPT.splitlines()[-1],
            self.TRANSCRIPT.replace("8 passed", "9 passed") + "test other::case ... ok\n",
            self.TRANSCRIPT.replace("0 ignored", "1 ignored")
            + "test conformance::protocol_harness::tests::extra ... ignored\n",
        ):
            with self.subTest(output=output):
                self.assertEqual(self.parse(output, "")["status"], "FAIL")


class TestCheckCIWorkflow(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_ci_workflow()["status"], "PASS")


class TestCheckConformanceFile(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_conformance_test_file()["status"], "PASS")

    def test_rejects_synthetic_boolean_harness(self):
        synthetic = "\n".join(
            [
                "fn fail_closed_default() { let has_override = false; }",
                "fn expired_override_rejected() { let current_time = \"2026\"; let expires_at = \"2020\"; assert!(current_time > expires_at); }",
                "fn deterministic_outcome() {}",
            ]
        )
        result = ch.conformance_test_content_findings(synthetic)
        self.assertIn(
            "let has_override = false",
            result["forbidden_synthetic_snippets"],
        )


class TestCheckSpec(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_spec_document()["status"], "PASS")


class TestCheckEvidence(unittest.TestCase):
    def test_passes(self):
        self.assertEqual(ch.check_publication_evidence()["status"], "PASS")


class TestSelfTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = ch.self_test()

    def test_verdict_pass(self):
        self.assertEqual(self.report["verdict"], "PASS", self.report["checks"])
        rust = next(row for row in self.report["checks"] if row["id"] == "HARNESS-TESTS")
        self.assertGreaterEqual(rust["details"]["observed_passes"], 8)
        self.assertEqual(rust["details"]["missing_tests"], [])

    def test_all_checks_present(self):
        self.assertGreaterEqual(self.report["summary"]["total_checks"], 8)

    def test_no_failures(self):
        self.assertEqual(self.report["summary"]["failing_checks"], 0)


if __name__ == "__main__":
    unittest.main()
