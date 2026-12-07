"""Focused Python subprocess contract tests; no cryptographic verification claims."""

import hashlib
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

SDK = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SDK / "bindings" / "python"))
from franken_verifier import MAX_VEF_SERVICE_PROOF_BYTES, VerifierError, verify_artifact

PIN = "sha256:" + "a" * 64
ANCHOR = "AB" * 32


class VefBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Preserve subprocess evidence rather than removing test directories.
        cls.root = Path(tempfile.mkdtemp(prefix="franken-vef-python-"))
        cls.child = cls.root / "verifier"
        shutil.copyfile(Path(__file__).with_name("vef_protocol_child.py"), cls.child)
        cls.child.chmod(0o700)

    def verify(self, control=None, **options):
        data = json.dumps(control or {}, separators=(",", ":")).encode()
        return verify_artifact(data, ANCHOR, verifier=self.child, format="vef-service-proof",
                               expected_input_commitment=PIN, **options)

    def assert_error(self, code, operation):
        with self.assertRaises(VerifierError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_forwards_required_pin_and_preserves_exact_u64s(self):
        result = self.verify()
        self.assertEqual(result["scope"], "authenticated_vef_receipt_window")
        self.assertEqual(result["facts"]["input_commitment_hash"], PIN)
        self.assertEqual(result["facts"]["signer_public_key_hex"], ANCHOR.lower())
        self.assertEqual(result["facts"]["receipt_end_index"], "18446744073709551615")
        self.assertEqual(result["facts"]["generated_at_millis"], "18446744073709551615")
        self.assertIs(result["facts"]["execution_verified"], False)

    def test_passes_original_bytes_unchanged(self):
        data = b"\x00\xffraw proof bytes\r\n"
        result = verify_artifact(data, ANCHOR, verifier=self.child, format="vef-service-proof",
                                 expected_input_commitment=PIN)
        self.assertEqual(result["artifact_sha256"], hashlib.sha256(data).hexdigest())

    def test_refuses_missing_malformed_and_wrong_format_pins_before_launch(self):
        for pin in [None, "", "a" * 64, "sha256:" + "A" * 64, PIN + "\n", 42]:
            with self.subTest(pin=pin):
                self.assert_error("VEF_EXPECTED_COMMITMENT_INVALID", lambda: verify_artifact(
                    b"{}", ANCHOR, verifier="/nonexistent-verifier", format="vef-service-proof",
                    expected_input_commitment=pin))
        self.assert_error("VEF_EXPECTED_COMMITMENT_INVALID", lambda: verify_artifact(
            b"{}", ANCHOR, verifier="/nonexistent-verifier", expected_input_commitment=PIN))

    def test_refuses_an_ignored_caller_pin(self):
        self.assert_error("VEF_COMMITMENT_MISMATCH", lambda: self.verify(
            {"facts": {"input_commitment_hash": "sha256:" + "e" * 64}}))

    def test_refuses_scope_signer_shape_count_and_decimal_substitutions(self):
        changes = [
            {"signer_public_key_hex": "00" * 32}, {"merkle_root": "b" * 64},
            {"signature_verified": False}, {"receipt_inclusions_verified": False},
            {"expected_input_matched": False}, {"policy_compliance_verified": True},
            {"execution_verified": True}, {"freshness_verified": True},
            {"execution_authorized": True}, {"receipt_count": True},
            {"receipt_count": 0}, {"receipt_count": 4097}, {"receipt_count": 1.5},
            {"receipt_end_index": "18446744073709551616"},
            {"receipt_start_index": "18446744073709551615"},
            {"receipt_start_index": "2", "receipt_end_index": "1"},
            {"receipt_start_index": 9007199254740993},
            {"generated_at_millis": "01"}, {"generated_at_millis": "-1"},
            {"generated_at_millis": "1\n"}, {"generated_at_millis": "18446744073709551616"},
        ]
        controls = [{"facts": change} for change in changes] + [
            {"remove": ["expected_input_matched"]}, {"duplicate": True},
            {"response": {"scope": "execution_verified"}},
            {"response": {"format": "resolution-receipt"}},
            {"response": {"artifact_sha256": "00" * 32}},
        ]
        for control in controls:
            with self.subTest(control=control):
                self.assert_error("PROTOCOL_INVALID", lambda: self.verify(control))

    def test_accepts_zero_based_windows_and_bound_policy_hash_spelling(self):
        result = self.verify({"facts": {"receipt_start_index": "0", "receipt_end_index": "1",
                                        "generated_at_millis": "0", "policy_hash": "sha256:" + "C" * 64}})
        self.assertEqual(result["facts"]["policy_hash"], "sha256:" + "C" * 64)

    def test_propagates_verifier_refusal_without_upgrading_scope(self):
        error = self.assert_error("SIGNATURE_INVALID", lambda: self.verify({"reject": True}))
        self.assertEqual(error.exit_code, 2)

    def test_enforces_vef_input_bound_and_rejects_unrelated_authority(self):
        self.assertEqual(MAX_VEF_SERVICE_PROOF_BYTES, 8 * 1024 * 1024)
        self.assert_error("INPUT_TOO_LARGE", lambda: verify_artifact(
            b"x" * (MAX_VEF_SERVICE_PROOF_BYTES + 1), ANCHOR, verifier="/nonexistent-verifier",
            format="vef-service-proof", expected_input_commitment=PIN))
        self.assert_error("INPUT_INVALID", lambda: self.verify(signature_hex="00" * 64))
        self.assert_error("INPUT_INVALID", lambda: self.verify(trusted_run_public_key_hex=ANCHOR))


if __name__ == "__main__":
    unittest.main()
