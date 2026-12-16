# Artifact Signing and Verification Policy

**Bead:** bd-2pw | **Section:** 10.6
**Effective:** 2026-02-20

## 1. Scope

This policy governs the signing, checksum generation, verification, and key
management for all franken_node release artifacts. It applies to binaries,
configuration bundles, compliance evidence archives, and any other
distributable artifact.

## 2. Signing Workflow

### 2.1 Individual Artifact Signing

1. For each release artifact, compute the framed SHA-256 checksum in section 4.
2. Sign the artifact bytes with the current Ed25519 signing key.
3. Write the detached signature to `<artifact>.sig`.
4. Emit audit log entry with event code `ASV-001`.

### 2.2 Manifest Generation

1. Collect all artifacts and their SHA-256 checksums.
2. Write `SHA256SUMS` in the canonical format in section 4.
3. Sign `release_manifest_v1:` followed by the canonical manifest byte
   length (unsigned 64-bit little-endian) and the canonical manifest bytes
   with the current Ed25519 signing key.
4. Write the manifest signature to `SHA256SUMS.sig`.

### 2.3 Threshold Signing (when configured)

1. Distribute the canonical manifest bytes to N authorized key holders.
2. Each key holder signs independently, producing a `PartialSignature` with
   their `KeyId`.
3. The release system collects partial signatures.
4. Duplicate signers (same `KeyId`) are rejected.
5. Once M valid distinct signatures are collected (M <= N), the release is
   authorized.
6. The first valid signature set is recorded; individual `.sig` files use
   the primary release key.

## 3. Key Management

### 3.1 Key Generation

- Keys are Ed25519, generated outside the repository.
- Private keys are stored in CI secrets or HSM references; they never appear
  in source control.
- Public keys are stored in a key directory, one file per key, named by key ID.

### 3.2 Key ID Derivation

A key ID is the first 8 bytes of SHA-256, hex-encoded (16 characters).
Hash the ASCII prefix `artifact_signing_keyid_v1:`, the public key length
(unsigned 64-bit little-endian), then the 32 raw Ed25519 public key bytes.

### 3.3 Key Rotation

1. Generate a new Ed25519 key pair.
2. Create a key-transition record: old key signs endorsement of new key.
3. Verify the transition record.
4. Add the new public key to the key directory.
5. The old key remains valid for artifacts signed before the rotation.
6. Emit audit log entry with event code `ASV-004`.

### 3.4 Key Revocation

If a key is compromised:
1. Remove the private key from all signing systems immediately.
2. Do NOT remove the public key from the key directory (old signatures must
   remain verifiable for audit purposes).
3. Issue a new key and create a transition record.
4. Re-sign any artifacts signed with the compromised key if feasible.

## 4. Checksum Manifest Format

```
<sha256-hex>  <filename>  <size-bytes>
```

- Use 64 lowercase hex characters for the SHA-256 digest. Hash the ASCII
  prefix `artifact_signing_hash_v1:`, the file length (unsigned 64-bit
  little-endian), then the file bytes. A plain file digest is incompatible.
- Two-space separator between fields.
- Filename: relative path within the release directory.
- Size: decimal byte count.
- One entry per line, LF line endings.
- Entries sorted lexicographically by filename.

## 5. Verification Protocol

Run `franken-node verify release <path> --key-dir <trusted-keys> --json`.

1. Check that the nonempty `SHA256SUMS` is canonical and verify
   `SHA256SUMS.sig` against the trusted keys. Limit the manifest to 5 MiB
   and each key or signature file to 64 KiB.
2. Check each regular file against its declared size before reading it.
   Read at most one artifact into memory at a time. Only an authenticated
   manifest may authorize a read above 5 MiB. The maximum is 512 MiB per
   artifact, inclusive. The separate distribution size budgets in
   `packaging/profiles.toml` still apply.
3. Verify the actual byte count, the checksum in section 4 and a required
   detached Ed25519 signature over the raw artifact using the same key that
   signed the manifest. Reject missing or unlisted files and symlink entries.
4. Report `manifest_signature_ok`, `unlisted_artifact_count`, `overall_pass`
   and `results` with each artifact's name, pass status, key ID and failure
   reason. A passing row cannot override a failed manifest signature.
5. Exit zero only on full success. Emit `ASV-002` for authenticated passing
   artifacts and `ASV-003` for failures through structured tracing.

## 6. CI Release Gate

The release pipeline MUST:

1. Run `franken-node verify release <staging-dir> --key-dir <trusted-keys> --json` against the staged release.
2. Block publication if the command exits non-zero.
3. Record the verification report as a CI artifact.

## 7. Invariants

| ID              | Policy Requirement                                                            |
|-----------------|-------------------------------------------------------------------------------|
| INV-ASV-SIG     | Every `.sig` file is a valid Ed25519 detached signature.                      |
| INV-ASV-MANIFEST| The `SHA256SUMS` manifest is complete and correct.                            |
| INV-ASV-MSIG    | The `SHA256SUMS.sig` is a valid Ed25519 signature over canonical manifest.    |
| INV-ASV-KEYID   | Every signature is associated with a deterministic key ID.                    |
| INV-ASV-ROTATE  | Key rotation uses signed transition records.                                  |
| INV-ASV-THRESH  | Threshold signing rejects duplicate signers and requires M distinct valid sigs.|
| INV-ASV-TAMPER  | Any byte modification causes verification failure.                            |
| INV-ASV-AUDIT   | Every operation emits a structured audit log entry.                           |

## 8. Exceptions

No exceptions. All release artifacts MUST be signed and checksum-verified
before distribution. Unsigned artifacts MUST NOT be published.
