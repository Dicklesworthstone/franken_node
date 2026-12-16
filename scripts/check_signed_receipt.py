#!/usr/bin/env python3
"""Verification script for bd-21z signed decision receipts."""

from __future__ import annotations
from pathlib import Path

import argparse
import base64
import hashlib
import hmac
import json
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging
CHECKS: list[dict[str, str]] = []

# Pinned public half of the historical bd-21z fixture signer. Never use
# this key or its older payload schema to authenticate a product export.
FIXTURE_PUBLIC_KEY = bytes.fromhex(
    "197f6b23e16c8532c6abc838facd5ea789be0c76b2920334039bfa8b3d368d61"
)
RECEIPT_FIELDS = {
    "receipt_id", "action_name", "actor_identity", "timestamp",
    "input_hash", "output_hash", "decision", "rationale", "evidence_refs",
    "policy_rule_chain", "confidence", "rollback_command", "previous_receipt_hash",
}
SIGNATURE_FIELDS = {"signature", "chain_hash", "signer_key_id"}
CURRENT_FIELDS = {"signature_version", "crypto_suite", "audience", "nonce"}


def verify_receipt_chain(chain: list, public_key: bytes, *, historical_fixture=False) -> None:
    """Verify exported bytes against an independently supplied public key."""
    if not isinstance(chain, list) or not chain:
        raise ValueError("empty or malformed receipt chain")
    if historical_fixture and not hmac.compare_digest(public_key, FIXTURE_PUBLIC_KEY):
        raise ValueError("wrong fixture authority")
    key = Ed25519PublicKey.from_public_bytes(public_key)
    key_id = hashlib.sha256(b"artifact_signing_keyid_v1:" + public_key).digest()[:8].hex()
    fields = RECEIPT_FIELDS if historical_fixture else RECEIPT_FIELDS | CURRENT_FIELDS
    expected_fields = fields | SIGNATURE_FIELDS
    previous = None
    for index, row in enumerate(chain):
        if not isinstance(row, dict) or row.keys() != expected_fields:
            raise ValueError(f"receipt {index} has an unexpected schema")
        if row["previous_receipt_hash"] != previous:
            raise ValueError(f"receipt {index} has an invalid predecessor")
        if not hmac.compare_digest(row["signer_key_id"], key_id):
            raise ValueError(f"receipt {index} has the wrong signer")
        if not historical_fixture and (
            row["signature_version"] != "ed25519-v1"
            or row["crypto_suite"] != "ed25519-v1"
            or row["audience"] != "franken-node"
            or not row["nonce"]
        ):
            raise ValueError(f"receipt {index} has invalid signature metadata")

        payload = json.dumps(
            {name: row[name] for name in fields}, sort_keys=True,
            separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        ).encode()
        link = (previous or "GENESIS").encode()
        digest = hashlib.sha256(b"decision_receipt_chain_v1:")
        for data in (link, payload):
            digest.update(len(data).to_bytes(8, "little"))
            digest.update(data)
        if not hmac.compare_digest(row["chain_hash"], digest.hexdigest()):
            raise ValueError(f"receipt {index} has a chain hash mismatch")
        key.verify(base64.b64decode(row["signature"], validate=True), payload)
        previous = row["chain_hash"]


def cli_export_wired(src: Path) -> bool:
    """Check the dispatch and export sites. Signature checks run separately."""
    handlers = src / "cli_handlers"
    try:
        cli = (src / "cli.rs").read_text()
        main = (src / "main.rs").read_text()
        modules = (handlers / "mod.rs").read_text()
        shared, trust, incident = (
            (handlers / name).read_text().partition("#[cfg(test)]\nmod ")[0]
            for name in ("shared.rs", "trust.rs", "incident.rs")
        )
    except OSError:
        return False
    for name in ("TrustRevokeArgs", "TrustQuarantineArgs", "IncidentBundleArgs"):
        args = cli.partition(f"pub struct {name} {{")[2].partition("\n}")[0]
        if not all(f"pub {field}:" in args for field in (
            "receipt_out", "receipt_summary_out", "receipt_signing_key",
        )):
            return False
    return (
        "mod cli_handlers;" in main
        and "Command::Trust(sub) => dispatch_trust_command(sub)" in main
        and "Command::Incident(sub) => dispatch_incident_command(sub)" in main
        and all(f"mod {name};" in modules for name in ("shared", "trust", "incident"))
        and "struct ReceiptExportContext" in shared
        and "fn prepare_receipt_export_context(" in shared
        and "fn export_signed_receipts(" in shared
        and "load_receipt_signing_material(cli_override)?" in shared
        and "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH" in shared
        and "decision_receipt_signing_key_path" in shared
        and "append_signed_receipt(" in shared
        and "export_receipts_to_path(" in shared
        and "write_receipts_markdown(" in shared
        and "ledger:pending-" not in shared
        and all("demo_signing_key(" not in code for code in (shared, trust, incident))
        and trust.count("prepare_receipt_export_context(") >= 2
        and trust.count("export_signed_receipts(") >= 3
        and "handle_incident_bundle_command(&args)" in incident
        and "prepare_receipt_export_context(" in incident
        and "export_signed_receipts(" in incident
    )


def check(check_id: str, description: str, passed: bool, details: str | None = None) -> bool:
    entry: dict[str, str] = {
        "id": check_id,
        "description": description,
        "status": "PASS" if passed else "FAIL",
    }
    if details:
        entry["details"] = details
    CHECKS.append(entry)

    status = entry["status"]
    print(f"  [{status}] {check_id}: {description}")
    if details:
        print(f"         {details}")
    return passed


def main() -> int:
    CHECKS.clear()
    logger = configure_test_logging("check_signed_receipt")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        action="store_true",
        help="also print machine-readable verification evidence to stdout",
    )
    args = parser.parse_args()

    print("bd-21z: Signed decision receipt verification\n")
    all_pass = True

    impl_path = os.path.join(ROOT, "crates/franken-node/src/security/decision_receipt.rs")
    impl_exists = os.path.isfile(impl_path)
    impl_content = Path(impl_path).read_text() if impl_exists else ""
    required_symbols = [
        "struct Receipt",
        "struct SignedReceipt",
        "fn sign_receipt",
        "fn verify_receipt",
        "fn verify_hash_chain",
        "fn export_receipts_cbor",
    ]
    all_pass &= check(
        "SR-IMPL",
        "Receipt implementation exists with required API symbols",
        impl_exists and all(symbol in impl_content for symbol in required_symbols),
    )

    error_markers = [
        "MissingHighImpactReceipt",
        "HashChainMismatch",
        "SignatureDecode",
        "TimestampParse",
    ]
    all_pass &= check(
        "SR-ERRORS",
        "Receipt error coverage present",
        impl_exists and all(marker in impl_content for marker in error_markers),
    )

    all_pass &= check(
        "SR-CLI",
        "CLI receipt export wiring exists for trust/incident paths without implicit demo signing",
        cli_export_wired(Path(ROOT) / "crates/franken-node/src"),
    )

    fixture_path = os.path.join(ROOT, "fixtures/security/decision_receipt_samples.json")
    fixture_ok = False
    if os.path.isfile(fixture_path):
        try:
            fixture = json.loads(Path(fixture_path).read_text())
            fixture_ok = "cases" in fixture and len(fixture["cases"]) >= 4
        except json.JSONDecodeError:
            fixture_ok = False
    all_pass &= check("SR-FIXTURE", "Receipt sample fixture present with >=4 cases", fixture_ok)

    artifact_path = os.path.join(
        ROOT, "artifacts/section_10_5/bd-21z/decision_receipt_chain.json"
    )
    artifact_ok = False
    if os.path.isfile(artifact_path):
        try:
            artifact = json.loads(Path(artifact_path).read_text())
            chain = artifact.get("chain", [])
            artifact_ok = (
                isinstance(chain, list)
                and len(chain) >= 2
                and all(
                    "chain_hash" in r
                    and "signature" in r
                    and "signer_key_id" in r
                    for r in chain
                )
            )
        except json.JSONDecodeError:
            artifact_ok = False
    all_pass &= check("SR-ARTIFACT", "Receipt chain artifact is structurally valid", artifact_ok)

    spec_path = os.path.join(ROOT, "docs/specs/section_10_5/bd-21z_contract.md")
    spec_ok = False
    if os.path.isfile(spec_path):
        spec_content = Path(spec_path).read_text()
        spec_ok = all(
            inv in spec_content
            for inv in [
                "INV-RECEIPT-CANONICAL",
                "INV-RECEIPT-SIGNATURE",
                "INV-RECEIPT-CHAIN",
                "INV-RECEIPT-HIGH-IMPACT",
                "INV-RECEIPT-EXPORT",
                "INV-RECEIPT-NO-IMPLICIT-KEY",
                "INV-RECEIPT-PROVENANCE",
            ]
        )
    all_pass &= check("SR-SPEC", "Spec contract defines receipt invariants", spec_ok)

    # This historical artifact predates the audience and nonce fields.
    signature_ok = False
    signature_details = None
    try:
        chain = json.loads(Path(artifact_path).read_text()).get("chain", [])
        verify_receipt_chain(chain, FIXTURE_PUBLIC_KEY, historical_fixture=True)
        signature_ok = True
        signature_details = f"verified {len(chain)} signed receipt(s)"
    except Exception as exc:  # pylint: disable=broad-except
        signature_details = f"{type(exc).__name__}: {exc}"

    all_pass &= check(
        "SR-SIGNATURE",
        "Signature correctness validated on sample receipt chain",
        signature_ok,
        signature_details,
    )

    passing = sum(1 for c in CHECKS if c["status"] == "PASS")
    total = len(CHECKS)
    print(f"\nResult: {passing}/{total} checks passed")

    evidence = {
        "gate": "signed_receipt_verification",
        "bead": "bd-21z",
        "section": "10.5",
        "verdict": "PASS" if all_pass else "FAIL",
        "checks": CHECKS,
        "summary": {
            "total_checks": total,
            "passing_checks": passing,
            "failing_checks": total - passing,
        },
    }

    evidence_dir = os.path.join(ROOT, "artifacts/section_10_5/bd-21z")
    os.makedirs(evidence_dir, exist_ok=True)
    with open(os.path.join(evidence_dir, "verification_evidence.json"), "w") as handle:
        json.dump(evidence, handle, indent=2)
        handle.write("\n")

    if args.json:
        print(json.dumps(evidence, indent=2))

    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
