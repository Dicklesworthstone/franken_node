# Verify a pinned VEF receipt window from Python or JavaScript

The language bindings accept the standalone verifier's `vef-service-proof`
format. Supply the trusted Ed25519 public key and the expected input commitment
from your original VEF request independently of the candidate proof. The
commitment is `sha256:` followed by 64 lowercase hexadecimal digits. Obtain it
when approving the request, using the Rust SDK's `vef_input_commitment`; do not
copy `service_output.input_commitment_hash` from the proof being checked.

The [VEF receipt documentation](../VEF_RECEIPTS.md) describes the transport
envelope and the Rust API. Both bindings send the original bytes unchanged to
the separately installed, trusted `franken-verifier` executable. The executable
performs signature, commitment and Merkle verification; the bindings also check
the response's signer, exact proof scope, population, integer encoding, artifact
digest and equality with the caller's expected commitment.

## Python

```python
from pathlib import Path
from franken_verifier import verify_artifact

# These three values come from independent local provisioning and approval.
trusted_executable = "/opt/franken/bin/franken-verifier"
trusted_signer = Path("approved/vef-signer.pub").read_text().strip()
expected_commitment = Path("approved/vef-input.commitment").read_text().strip()

verified = verify_artifact(
    Path("candidate/vef-proof.json").read_bytes(),
    trusted_signer,
    verifier=trusted_executable,
    format="vef-service-proof",
    expected_input_commitment=expected_commitment,
)
assert verified["scope"] == "authenticated_vef_receipt_window"
assert verified["facts"]["expected_input_matched"] is True
print(verified["facts"]["receipt_count"])
```

## JavaScript and TypeScript

```typescript
import { readFile } from "node:fs/promises";
import { verifyArtifact } from "./franken_verifier.mjs";

const trustedSigner = (await readFile("approved/vef-signer.pub", "utf8")).trim();
const expectedInputCommitment =
  (await readFile("approved/vef-input.commitment", "utf8")).trim();

const verified = await verifyArtifact(
  await readFile("candidate/vef-proof.json"),
  trustedSigner,
  {
    verifier: "/opt/franken/bin/franken-verifier",
    format: "vef-service-proof",
    expectedInputCommitment,
  },
);
console.log(verified.facts.receipt_count);
const lastReceiptIndex = BigInt(verified.facts.receipt_end_index);
```

TypeScript's dedicated `VefServiceProofOptions` requires both the format and
`expectedInputCommitment`; a missing signer or pin does not match its overload.
`receipt_start_index`, `receipt_end_index` and `generated_at_millis` remain exact
decimal strings, including values above JavaScript's safe integer range.

Successful results authenticate the selected receipt hashes and their inclusion
in the signed Merkle root. They always retain `policy_compliance_verified`,
`execution_verified` and `freshness_verified` as `false`. They do not prove that
the original receipts describe real execution, that the policy was satisfied,
or that the statement is current.

## Errors and bounds

The transport limit is 8 MiB, exposed as `MAX_VEF_SERVICE_PROOF_BYTES`.
Malformed, missing or wrong-format pins fail with
`VEF_EXPECTED_COMMITMENT_INVALID` before launching a subprocess. A successful
child response that does not match the supplied pin fails with
`VEF_COMMITMENT_MISMATCH`. Invalid or overstated child response fields fail with
`PROTOCOL_INVALID`. Authenticated verifier rejections retain their original
typed codes, including `SIGNATURE_INVALID` and `VEF_MERKLE_INVALID`.

## Focused binding checks

Run these sequentially from the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 sdk/verifier/tests/clients/test_vef_bindings.py -v
node --test --test-concurrency=1 sdk/verifier/tests/clients/vef_bindings.test.mjs
```

These subprocess controls deliberately use an unauthenticated child to test
argument forwarding, missing or ignored pins, exact u64 strings, response
substitution, duplicate fields, scope escalation, size limits and typed refusal
propagation. They make no cryptographic verification claim. Actual proof
verification is covered by the Rust SDK's `vef_service_proof` tests and the
product proof-service interoperability test. The existing TypeScript contract
consumer includes positive VEF use and missing-pin, wrong-format and missing-key
type refusal cases.
