#!/usr/bin/env python3
"""Intentionally unauthenticated subprocess controls for VEF language bindings.

This fixture tests forwarding and response validation, never proof signatures.
The real VEF verifier is covered by vef_service_proof.rs and the producer test.
"""

import hashlib
import json
import sys

data = sys.stdin.buffer.read()
try:
    control = json.loads(data)
except (ValueError, UnicodeError):
    control = {}
if not isinstance(control, dict):
    control = {}


def option(name):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None


expected = "sha256:" + "a" * 64
if option("--format") != "vef-service-proof" or option("--expected-input-commitment") != expected:
    print(json.dumps({"schema_version": "franken-verifier-cli/v1", "verdict": "rejected",
                      "error": {"code": "TEST_ARGUMENTS_NOT_FORWARDED", "message": "missing explicit request pin"}},
                     separators=(",", ":")))
    sys.exit(2)
if control.get("reject"):
    print(json.dumps({"schema_version": "franken-verifier-cli/v1", "verdict": "rejected",
                      "error": {"code": "SIGNATURE_INVALID", "message": "deliberate signature refusal"}},
                     separators=(",", ":")))
    sys.exit(2)

facts = {
    "input_commitment_hash": expected,
    "merkle_root": "sha256:" + "b" * 64,
    "policy_hash": "sha256:" + "c" * 64,
    "chain_head_hash": "sha256:" + "d" * 64,
    "signer_public_key_hex": option("--trusted-key-hex"),
    "receipt_count": 2,
    "receipt_start_index": "18446744073709551614",
    "receipt_end_index": "18446744073709551615",
    "generated_at_millis": "18446744073709551615",
    "signature_verified": True,
    "receipt_inclusions_verified": True,
    "expected_input_matched": True,
    "policy_compliance_verified": False,
    "execution_verified": False,
    "freshness_verified": False,
}
facts.update(control.get("facts", {}))
for field in control.get("remove", []):
    facts.pop(field, None)
response = {
    "schema_version": "franken-verifier-cli/v1", "verdict": "verified",
    "format": "vef-service-proof", "scope": "authenticated_vef_receipt_window",
    "artifact_sha256": hashlib.sha256(data).hexdigest(), "facts": facts,
}
response.update(control.get("response", {}))
encoded = json.dumps(response, separators=(",", ":"))
if control.get("duplicate"):
    encoded = encoded.replace('"receipt_count":2', '"receipt_count":2,"receipt_count":2')
print(encoded)
