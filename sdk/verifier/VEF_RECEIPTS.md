# Offline VEF receipt-window verification

The standalone SDK and `franken-verifier` can authenticate the Ed25519 Merkle
proof-service output produced by `franken-node trust vef-prove`. Verification
needs no product or engine code, service connection, or private signing key.

The caller must independently supply the trusted public key and the expected
input commitment. Keep that commitment with the original proof request. Taking
both the request and its claimed commitment from an untrusted result would let
a different, legitimately signed proof replace the one you intended to verify.

## Rust API

```rust,no_run
use ed25519_dalek::VerifyingKey;
use frankenengine_verifier_sdk::vef::{
    vef_input_commitment, verify_vef_service_proof,
};

# fn example(
#     original_request: &[u8],
#     proof_transport: &[u8],
#     trusted_key: &VerifyingKey,
# ) -> Result<(), Box<dyn std::error::Error>> {
// Compute this from the request retained before receiving the proof.
let expected = vef_input_commitment(original_request)?;
let verified = verify_vef_service_proof(proof_transport, trusted_key, &expected)?;
assert!(verified.signature_verified);
assert!(verified.receipt_inclusions_verified);
assert!(verified.expected_input_matched);
# Ok(())
# }
```

`original_request` is the serialized `ProofInputEnvelope` from the product's
proof service. Its commitment preserves the producer's declared field order,
sorted metadata keys, normalized predicate list, UTF-8 byte lengths, and
domain-separated hashing.

## CLI

The input transport contains exactly these fields:

```json
{
  "schema_version": "franken-verifier/vef-service-proof-input/v1",
  "service_input": {},
  "service_output": {}
}
```

Replace the two empty objects with the unchanged `service_input` and
`service_output` fields from the VEF bundle. For example:

```sh
jq '{schema_version: "franken-verifier/vef-service-proof-input/v1",
     service_input, service_output}' proof-bundle.json > service-proof.json

franken-verifier verify \
  --format vef-service-proof \
  --trusted-key-hex "$TRUSTED_VEF_PUBLIC_KEY_HEX" \
  --expected-input-commitment "$EXPECTED_VEF_INPUT_COMMITMENT" \
  < service-proof.json
```

The successful response has scope `authenticated_vef_receipt_window`. Receipt
indices and the signed generation time are decimal strings in CLI output so
consumers retain exact `u64` values. Errors use stable codes and never echo
receipt metadata, predicate contents, or other private input.

The [Python, JavaScript and TypeScript bindings](bindings/VEF_RECEIPTS.md) expose
the same verification path, require the caller's input commitment, and preserve
the exact decimal receipt indices and generation time.

## What is established

Verification checks the full request commitment, receipt count and bounds,
every Merkle leaf position and path, odd-leaf duplication, trusted signer,
and strict Ed25519 signature. Hash-only reference backends are refused.
Duplicate JSON members, unknown fields, unsupported versions, inconsistent
metadata, overflowing ranges, and oversized inputs fail closed.

The authenticated objects are **receipt hashes and the signer's statements**.
The result explicitly reports `policy_compliance_verified: false`,
`execution_verified: false`, and `freshness_verified: false`. This reader does
not evaluate predicates, authenticate receipt preimages, prove a real guest
executed, verify the bundle's separate compliance proof, or establish the
current validity of a historical signature. The generation time is a signed
statement, not an independently witnessed timestamp.

The transport is limited to 8 MiB and 4,096 receipts. The same unambiguous JSON
decoder checks both outer input and embedded Merkle-path JSON.
