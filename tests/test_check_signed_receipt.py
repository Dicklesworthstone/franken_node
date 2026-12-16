"""Unit tests for scripts/check_signed_receipt.py verification logic."""

import base64
import json
import os
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from scripts.check_signed_receipt import FIXTURE_PUBLIC_KEY, cli_export_wired, verify_receipt_chain

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestReceiptFixture(unittest.TestCase):
    def test_fixture_exists(self):
        path = os.path.join(ROOT, "fixtures/security/decision_receipt_samples.json")
        self.assertTrue(os.path.isfile(path))

    def test_fixture_has_cases(self):
        path = os.path.join(ROOT, "fixtures/security/decision_receipt_samples.json")
        with open(path) as handle:
            data = json.load(handle)
        self.assertIn("cases", data)
        self.assertGreaterEqual(len(data["cases"]), 4)

    def test_fixture_has_expected_outcomes(self):
        path = os.path.join(ROOT, "fixtures/security/decision_receipt_samples.json")
        with open(path) as handle:
            data = json.load(handle)
        truthy = [c for c in data["cases"] if c.get("expected_verify") is True]
        falsy = [c for c in data["cases"] if c.get("expected_verify") is False]
        self.assertGreater(len(truthy), 0)
        self.assertGreater(len(falsy), 0)


class TestReceiptArtifact(unittest.TestCase):
    def test_artifact_exists(self):
        path = os.path.join(
            ROOT, "artifacts/section_10_5/bd-21z/decision_receipt_chain.json"
        )
        self.assertTrue(os.path.isfile(path))

    def test_artifact_chain_is_present(self):
        path = os.path.join(
            ROOT, "artifacts/section_10_5/bd-21z/decision_receipt_chain.json"
        )
        with open(path) as handle:
            data = json.load(handle)
        self.assertIn("chain", data)
        self.assertGreaterEqual(len(data["chain"]), 2)

    def test_chain_contains_signature_and_hash(self):
        path = os.path.join(
            ROOT, "artifacts/section_10_5/bd-21z/decision_receipt_chain.json"
        )
        with open(path) as handle:
            data = json.load(handle)
        for receipt in data["chain"]:
            self.assertIn("signature", receipt)
            self.assertIn("chain_hash", receipt)
            self.assertIn("signer_key_id", receipt)

    def test_signed_chain_and_corruption_controls(self):
        path = Path(ROOT) / "artifacts/section_10_5/bd-21z/decision_receipt_chain.json"
        chain = json.loads(path.read_bytes())["chain"]

        def verify(rows):
            verify_receipt_chain(rows, FIXTURE_PUBLIC_KEY, historical_fixture=True)

        verify(chain)
        with self.assertRaisesRegex(ValueError, "schema"):
            verify_receipt_chain(chain, FIXTURE_PUBLIC_KEY)
        with self.assertRaisesRegex(ValueError, "predecessor"):
            verify(chain[1:])
        with self.assertRaisesRegex(ValueError, "empty"):
            verify([])
        signature = bytearray(base64.b64decode(chain[1]["signature"], validate=True))
        signature[-1] ^= 1
        mutations = [
            ("previous_receipt_hash", "00" * 32, ValueError),
            ("signer_key_id", "untrusted", ValueError),
            ("input_hash", "00" * 32, ValueError),
            ("chain_hash", "00" * 32, ValueError),
            ("signature", base64.b64encode(signature).decode(), InvalidSignature),
            ("unsigned_extra", "must not be ignored", ValueError),
        ]
        for field, value, error in mutations:
            with self.subTest(field=field), self.assertRaises(error):
                verify([chain[0], {**chain[1], field: value}, *chain[2:]])


class TestReceiptImplementation(unittest.TestCase):
    def setUp(self):
        self.impl_path = os.path.join(
            ROOT, "crates/franken-node/src/security/decision_receipt.rs"
        )
        self.assertTrue(os.path.isfile(self.impl_path))
        with open(self.impl_path) as handle:
            self.content = handle.read()

    def test_has_signed_receipt_types(self):
        self.assertIn("struct Receipt", self.content)
        self.assertIn("struct SignedReceipt", self.content)
        self.assertIn("enum Decision", self.content)

    def test_has_signature_api(self):
        for symbol in [
            "fn sign_receipt",
            "fn verify_receipt",
            "fn verify_hash_chain",
            "fn signing_key_id",
        ]:
            self.assertIn(symbol, self.content)

    def test_has_export_api(self):
        for symbol in [
            "fn export_receipts",
            "fn export_receipts_json",
            "fn export_receipts_cbor",
            "fn import_receipts_cbor",
        ]:
            self.assertIn(symbol, self.content)

    def test_has_high_impact_registry(self):
        self.assertIn("struct HighImpactActionRegistry", self.content)
        self.assertIn("fn enforce_high_impact_receipt", self.content)

    def test_export_wiring_follows_the_product_dispatch(self):
        self.assertTrue(cli_export_wired(Path(ROOT) / "crates/franken-node/src"))


class TestReceiptSpec(unittest.TestCase):
    def setUp(self):
        self.spec_path = os.path.join(ROOT, "docs/specs/section_10_5/bd-21z_contract.md")
        self.assertTrue(os.path.isfile(self.spec_path))
        with open(self.spec_path) as handle:
            self.content = handle.read()

    def test_has_invariants(self):
        for invariant in [
            "INV-RECEIPT-CANONICAL",
            "INV-RECEIPT-SIGNATURE",
            "INV-RECEIPT-CHAIN",
            "INV-RECEIPT-HIGH-IMPACT",
            "INV-RECEIPT-EXPORT",
            "INV-RECEIPT-NO-IMPLICIT-KEY",
            "INV-RECEIPT-PROVENANCE",
        ]:
            self.assertIn(invariant, self.content)

    def test_has_required_types(self):
        for marker in ["Receipt", "SignedReceipt", "ReceiptQuery", "Decision", "signer_key_id"]:
            self.assertIn(marker, self.content)


if __name__ == "__main__":
    unittest.main()
