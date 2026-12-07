// Subprocess contract controls only; the fake child authenticates no proof.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { MAX_VEF_SERVICE_PROOF_BYTES, VerifierError, verifyArtifact } from "../../bindings/javascript/franken_verifier.mjs";

const pin = "sha256:" + "a".repeat(64);
const anchor = "AB".repeat(32);
const child = join(mkdtempSync(join(tmpdir(), "franken-vef-javascript-")), "verifier");
copyFileSync(new URL("./vef_protocol_child.py", import.meta.url), child);
chmodSync(child, 0o700);
const verify = (control = {}, options = {}) => verifyArtifact(Buffer.from(JSON.stringify(control)), anchor, {
  verifier: child, format: "vef-service-proof", expectedInputCommitment: pin, ...options,
});
const refuses = (code) => (error) => error instanceof VerifierError && error.code === code;

test("VEF forwards the mandatory request pin and preserves full u64 strings", async () => {
  const result = await verify();
  assert.equal(result.scope, "authenticated_vef_receipt_window");
  assert.equal(result.facts.input_commitment_hash, pin);
  assert.equal(result.facts.signer_public_key_hex, anchor.toLowerCase());
  assert.equal(result.facts.receipt_end_index, "18446744073709551615");
  assert.equal(result.facts.generated_at_millis, "18446744073709551615");
  assert.equal(result.facts.execution_verified, false);
});

test("VEF transports the original bytes without decoding", async () => {
  const bytes = Buffer.from([0, 255, 13, 10]);
  const result = await verifyArtifact(bytes, anchor, {
    verifier: child, format: "vef-service-proof", expectedInputCommitment: pin,
  });
  assert.equal(result.artifact_sha256, createHash("sha256").update(bytes).digest("hex"));
});

test("VEF missing, malformed and wrong-format pins fail before process launch", async () => {
  for (const expectedInputCommitment of [undefined, null, "", "a".repeat(64), "sha256:" + "A".repeat(64), pin + "\n", 42]) {
    await assert.rejects(verify({}, { verifier: "/nonexistent-verifier", expectedInputCommitment }),
      refuses("VEF_EXPECTED_COMMITMENT_INVALID"));
  }
  await assert.rejects(verify({}, { verifier: "/nonexistent-verifier", format: "incident-bundle" }),
    refuses("VEF_EXPECTED_COMMITMENT_INVALID"));
});

test("VEF refuses a successful response that ignored the caller pin", async () => {
  await assert.rejects(verify({ facts: { input_commitment_hash: "sha256:" + "e".repeat(64) } }),
    refuses("VEF_COMMITMENT_MISMATCH"));
});

for (const [name, facts] of [
  ["wrong signer", { signer_public_key_hex: "00".repeat(32) }],
  ["malformed root", { merkle_root: "b".repeat(64) }],
  ["unverified signature", { signature_verified: false }],
  ["unverified inclusions", { receipt_inclusions_verified: false }],
  ["unmatched input", { expected_input_matched: false }],
  ["claimed policy compliance", { policy_compliance_verified: true }],
  ["claimed execution", { execution_verified: true }],
  ["claimed freshness", { freshness_verified: true }],
  ["extra authority", { execution_authorized: true }],
  ["boolean count", { receipt_count: true }],
  ["empty population", { receipt_count: 0 }],
  ["oversized population", { receipt_count: 4097 }],
  ["fractional count", { receipt_count: 1.5 }],
  ["overflowing end", { receipt_end_index: "18446744073709551616" }],
  ["inconsistent window", { receipt_start_index: "18446744073709551615" }],
  ["reversed window", { receipt_start_index: "2", receipt_end_index: "1" }],
  ["numeric index", { receipt_start_index: 9_007_199_254_740_992 }],
  ["leading zero timestamp", { generated_at_millis: "01" }],
  ["negative timestamp", { generated_at_millis: "-1" }],
  ["trailing newline timestamp", { generated_at_millis: "1\n" }],
  ["overflowing timestamp", { generated_at_millis: "18446744073709551616" }],
]) {
  test(`VEF protocol refuses ${name}`, async () => {
    await assert.rejects(verify({ facts }), refuses("PROTOCOL_INVALID"));
  });
}
for (const [name, control] of [
  ["missing proof flag", { remove: ["expected_input_matched"] }],
  ["duplicate field", { duplicate: true }],
  ["wrong scope", { response: { scope: "execution_verified" } }],
  ["wrong format", { response: { format: "resolution-receipt" } }],
  ["wrong artifact", { response: { artifact_sha256: "00".repeat(32) } }],
]) {
  test(`VEF protocol refuses ${name}`, async () => {
    await assert.rejects(verify(control), refuses("PROTOCOL_INVALID"));
  });
}

test("VEF accepts zero-based windows and preserves bound hash spelling", async () => {
  const result = await verify({ facts: { receipt_start_index: "0", receipt_end_index: "1",
    generated_at_millis: "0", policy_hash: "sha256:" + "C".repeat(64) } });
  assert.equal(result.facts.policy_hash, "sha256:" + "C".repeat(64));
});

test("VEF preserves the authoritative verifier rejection", async () => {
  await assert.rejects(verify({ reject: true }),
    (error) => refuses("SIGNATURE_INVALID")(error) && error.exitCode === 2);
});

test("VEF enforces its size bound before launching the verifier", async () => {
  assert.equal(MAX_VEF_SERVICE_PROOF_BYTES, 8 * 1024 * 1024);
  await assert.rejects(verifyArtifact(Buffer.alloc(MAX_VEF_SERVICE_PROOF_BYTES + 1), anchor, {
    verifier: "/nonexistent-verifier", format: "vef-service-proof", expectedInputCommitment: pin,
  }), refuses("INPUT_TOO_LARGE"));
});

test("VEF refuses unrelated signature and original-run authority options", async () => {
  await assert.rejects(verify({}, { signatureHex: "00".repeat(64) }), refuses("INPUT_INVALID"));
  await assert.rejects(verify({}, { trustedRunPublicKeyHex: anchor }), refuses("INPUT_INVALID"));
});
