"""Unit tests for check_threshold_sig.py verification logic."""

import json
import re
import subprocess
import sys
import unittest
from unittest import mock
from pathlib import Path

from scripts import check_threshold_sig

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/check_threshold_sig.py"
EVIDENCE_PATH = ROOT / "artifacts/section_10_13/bd-35q1/verification_evidence.json"
JSON_DECODER = json.JSONDecoder()


def decode_json_object(raw: str) -> dict[str, object]:
    parsed = JSON_DECODER.decode(raw)
    if not isinstance(parsed, dict):
        raise AssertionError("expected JSON object")
    return parsed


class TestThresholdSigFixtures(unittest.TestCase):

    def test_fixture_exists(self):
        path = ROOT / "fixtures/threshold_sig/verification_scenarios.json"
        self.assertTrue(path.is_file())

    def test_fixture_has_cases(self):
        path = ROOT / "fixtures/threshold_sig/verification_scenarios.json"
        data = decode_json_object(path.read_text(encoding="utf-8"))
        self.assertIn("cases", data)
        self.assertGreaterEqual(len(data["cases"]), 4)

    def test_fixture_has_pass_and_fail(self):
        path = ROOT / "fixtures/threshold_sig/verification_scenarios.json"
        data = decode_json_object(path.read_text(encoding="utf-8"))
        verified = [
            c for c in data["cases"]
            if isinstance(c.get("expected_verified"), bool) and c["expected_verified"]
        ]
        rejected = [
            c for c in data["cases"]
            if isinstance(c.get("expected_verified"), bool) and not c["expected_verified"]
        ]
        self.assertGreater(len(verified), 0)
        self.assertGreater(len(rejected), 0)


class TestThresholdSigVectors(unittest.TestCase):

    def test_vectors_exist(self):
        path = ROOT / "artifacts/section_10_13/bd-35q1/threshold_signature_vectors.json"
        self.assertTrue(path.is_file())

    def test_vectors_valid(self):
        path = ROOT / "artifacts/section_10_13/bd-35q1/threshold_signature_vectors.json"
        data = decode_json_object(path.read_text(encoding="utf-8"))
        self.assertIn("vectors", data)
        self.assertGreaterEqual(len(data["vectors"]), 2)

    def test_vectors_have_both_results(self):
        path = ROOT / "artifacts/section_10_13/bd-35q1/threshold_signature_vectors.json"
        data = decode_json_object(path.read_text(encoding="utf-8"))
        results = [v["result"] for v in data["vectors"]]
        self.assertIn("verified", results)
        self.assertIn("rejected", results)


class TestThresholdSigImplementation(unittest.TestCase):

    def setUp(self):
        self.impl_path = ROOT / "crates/franken-node/src/security/threshold_sig.rs"
        self.assertTrue(self.impl_path.is_file())
        self.content = self.impl_path.read_text(encoding="utf-8")

    def test_has_threshold_config(self):
        self.assertIn("struct ThresholdConfig", self.content)

    def test_has_signer_key(self):
        self.assertIn("struct SignerKey", self.content)

    def test_has_partial_signature(self):
        self.assertIn("struct PartialSignature", self.content)

    def test_has_publication_artifact(self):
        self.assertIn("struct PublicationArtifact", self.content)

    def test_has_verification_result(self):
        self.assertIn("struct VerificationResult", self.content)

    def test_has_failure_reason(self):
        self.assertIn("enum FailureReason", self.content)

    def test_has_verify_threshold(self):
        self.assertIn("fn verify_threshold", self.content)

    def test_has_all_failure_reasons(self):
        for reason in ["BelowThreshold", "UnknownSigner", "InvalidSignature", "DuplicateSigner"]:
            self.assertIn(reason, self.content, f"Missing reason {reason}")

    def test_has_all_error_codes(self):
        for code in ["THRESH_BELOW_QUORUM", "THRESH_UNKNOWN_SIGNER",
                     "THRESH_INVALID_SIG", "THRESH_CONFIG_INVALID"]:
            self.assertIn(code, self.content, f"Missing error code {code}")


class TestThresholdSigSecurityTestSurface(unittest.TestCase):

    def setUp(self):
        self.security_test_path = ROOT / "tests/security/threshold_signature_verification.rs"
        self.assertTrue(self.security_test_path.is_file())
        self.content = self.security_test_path.read_text(encoding="utf-8")

    def test_has_at_least_twelve_explicit_tests(self):
        self.assertGreaterEqual(self.content.count("#[test]"), 12)

    def test_covers_preparsed_verifier_and_identifier_edges(self):
        self.assertIn("fn preparsed_verifier_matches_standard_verifier()", self.content)
        self.assertIn("verify_threshold_preparsed(&preparsed,", self.content)
        self.assertIn("invalid_artifact_id_rejected_before_counting_signatures", self.content)
        self.assertIn("signer_identity_must_match_key_id", self.content)


class TestThresholdSigSpec(unittest.TestCase):

    def setUp(self):
        self.spec_path = ROOT / "docs/specs/section_10_13/bd-35q1_contract.md"
        self.assertTrue(self.spec_path.is_file())
        self.content = self.spec_path.read_text(encoding="utf-8")

    def test_has_invariants(self):
        for inv in ["INV-THRESH-QUORUM", "INV-THRESH-PARTIAL-REJECT",
                    "INV-THRESH-STABLE-REASON", "INV-THRESH-NO-DUPLICATE"]:
            self.assertIn(inv, self.content, f"Missing invariant {inv}")

    def test_has_error_codes(self):
        for code in ["THRESH_BELOW_QUORUM", "THRESH_UNKNOWN_SIGNER",
                     "THRESH_INVALID_SIG", "THRESH_CONFIG_INVALID"]:
            self.assertIn(code, self.content, f"Missing error code {code}")

    def test_has_failure_reason_type(self):
        self.assertIn("FailureReason", self.content)

    def test_public_spec_alias_cites_authoritative_contract(self):
        public_spec = ROOT / "docs/specs/threshold_signatures.md"
        self.assertTrue(public_spec.is_file())
        content = public_spec.read_text(encoding="utf-8")
        self.assertIn("docs/specs/section_10_13/bd-35q1_contract.md", content)
        self.assertIn("tests/security/threshold_signature_verification.rs", content)
        self.assertIn(
            "artifacts/section_10_13/bd-35q1/threshold_signature_vectors.json",
            content,
        )


class TestThresholdSigCli(unittest.TestCase):

    def test_json_mode_requests_full_proof_by_default(self):
        args = check_threshold_sig.parse_args(["--json"])

        self.assertTrue(check_threshold_sig.should_run_rust_tests(args))

    def test_rust_proof_uses_security_integration_target(self):
        source = (ROOT / "tests/security/threshold_signature_verification.rs").read_text()
        names = re.findall(r"(?m)^#\[test\]\s+fn (\w+)\(", source)
        self.assertGreaterEqual(len(names), 16)
        summary = f"test result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
        rows = "".join(f"test {name} ... ok\n" for name in names)
        completed = subprocess.CompletedProcess(
            args=[],
            returncode=0,
            stdout=rows + summary,
            stderr="",
        )

        with mock.patch("scripts.check_threshold_sig.subprocess.run", return_value=completed) as run:
            passed, details = check_threshold_sig.run_rust_tests()

        self.assertTrue(passed)
        self.assertEqual(details, f"{len(names)} tests passed")
        run.assert_called_once()
        kwargs = run.call_args.kwargs
        command = run.call_args.args[0]
        self.assertEqual(kwargs["cwd"], ROOT)
        self.assertEqual(command[:5], ["rch", "exec", "--require-remote", "--", "env"])
        self.assertIn("--locked", command)
        self.assertIn("RUSTFLAGS=-C linker=cc", command)
        self.assertIn("CARGO_BUILD_JOBS=1", command)
        self.assertIn("CARGO_INCREMENTAL=0", command)
        self.assertIn("--test", command)
        self.assertIn("threshold_signature_verification", command)
        self.assertIn("--no-default-features", command)
        self.assertNotIn("--", command[4:command.index("cargo")])
        self.assertEqual(command[-4:], ["threshold_signature_verification", "--no-default-features", "--", "--format=pretty"])

        for missing in ("", "quorum_met_admits", "preparsed_verifier_matches_standard_verifier"):
            with self.subTest(missing=missing):
                completed.stdout = (rows.replace(missing, f"unrelated::{missing}") if missing else "") + summary
                with mock.patch("scripts.check_threshold_sig.subprocess.run", return_value=completed):
                    passed, details = check_threshold_sig.run_rust_tests()
                self.assertFalse(passed)
                self.assertIn(missing or "quorum_met_admits", decode_json_object(details)["missing_tests"])

    def test_structural_json_mode_is_partial_and_machine_readable(self):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", "--structural-only"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        evidence = decode_json_object(result.stdout)
        statuses = {check["id"]: check["status"] for check in evidence["checks"]}

        self.assertEqual(evidence["gate"], "threshold_sig_verification")
        self.assertEqual(evidence["mode"], "structural")
        self.assertEqual(evidence["verdict"], "PARTIAL")
        self.assertEqual(statuses["TS-SECURITY-TEST-COUNT"], "PASS")
        self.assertEqual(statuses["TS-PUBLIC-SPEC"], "PASS")
        self.assertEqual(statuses["TS-TESTS"], "SKIP")
        self.assertEqual(evidence["summary"]["skipped_checks"], 1)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("bd-35q1:", result.stdout)

    def test_json_mode_does_not_rewrite_evidence_artifact(self):
        before = EVIDENCE_PATH.read_text(encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--json", "--structural-only"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        after = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
