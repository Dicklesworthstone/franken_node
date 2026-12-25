# Dual-Oracle Completion Close Condition

## Purpose

This gate enforces the completion close condition for the franken_node platform: the program is only considered complete when all three oracle dimensions are green. No partial success is accepted.

## Oracle Dimensions

| Dimension | Owner Track | Description | Artifact |
|-----------|------------|-------------|----------|
| L1 Product Oracle | 10.2 | Spec-first compatibility oracle validates product-level semantics against Node/Bun behavior and requires proof-carrying host-effect evidence for first-tranche effects | `artifacts/oracle/l1_product_verdict.json` |
| L2 Engine-Boundary Oracle | 10.17 | Engine split checks and measured Test262 observations | `artifacts/oracle/l2_engine_boundary_verdict.json` and `artifacts/oracle/l2_engine_verdict.json` |
| Release Policy Linkage | 10.2 | Policy linkage validates that release gates consume both L1 and L2 verdicts and enforce pass-through | `artifacts/oracle/release_policy_verdict.json` |

## Gate Logic

```
PASS if and only if:
  L1.verdict == "GREEN"
  AND L2.verdict == "GREEN"
  AND release_policy.verdict == "GREEN"
  AND both L2 publications agree with the Test262 case log
  AND all required artifacts exist and are well-formed
  AND the L1 compatibility result contains verified proof-carrying
      EffectReceipt evidence for fs.read, fs.write, and http.request

FAIL if:
  any dimension is missing, malformed, RED, or YELLOW
```

## Acceptance Invariant

The L1 Product Oracle is **defined** by the acceptance invariant
(`INV-PCG-ACCEPTANCE`, bd-f5b04.2.4):

> No canonical operation is "done" until it is **both**
> lockstep/parity-GREEN **and** proof-carrying (a verifiable
> `EffectReceipt` for the operation's L1 subject).

The invariant rules out the two failure shapes by construction:

| Shape | Example | Outcome |
|---|---|---|
| Parity-GREEN-but-unproven | Compatibility corpus passes, but `proof_carrying_effects` evidence is missing, partial, invalid, or chain-unverified | L1 = RED (fail closed) |
| Proven-but-parity-RED | Effect receipts verify, but the corpus pass rate is below threshold or has errored cases | L1 = RED (fail closed) |

Both legs feed the same `blocking_findings` list in the L1 evaluator, so a
single failing condition on either leg makes the dimension RED and therefore
the composite verdict FAIL. There is no partial credit and no waiver.

### Canonical subject list

The per-operation acceptance subjects are owned by
`crates/franken-node/src/schema_versions.rs`
(`L1_PROOF_CARRYING_ACCEPTANCE_SUBJECTS`): `fs.read`, `fs.write`,
`http.request`. The list is bound at three points so it cannot drift:

- **Contract layer**: `api::compat_gate::l1_proof_carrying_acceptance_subjects()`
  derives the same list from `FIRST_TRANCHE_OPERATION_CONTRACTS`
  (`CompatOperationId::l1_proof_carrying_subject`); conformance tests fail if
  the derivation and the canonical constant diverge. Operations without a
  first-tranche host effect (`process.env`, `module.resolve`) carry no
  subject and are accepted on parity alone.
- **Gate**: `ops::close_condition` enforces the list fail-closed
  (`evaluate_l1_product_oracle` + `validate_l1_proof_carrying_effects`).
- **CI mirror**: `scripts/check_oracle_close_condition.py`
  (`REQUIRED_L1_PROOF_SUBJECTS`) applies the same list to the committed
  verdict artifacts in `.github/workflows/execution-normalization-gate.yml`.

### Enforcement and observability

`franken-node doctor close-condition` evaluates the invariant and emits the
stable `FN-ACCEPT-*` event stream under `--structured-logs-jsonl`:
`FN-ACCEPT-001` (evaluated), then exactly one of `FN-ACCEPT-002` (PASS) or
`FN-ACCEPT-003` (FAIL-CLOSED), plus one `FN-ACCEPT-004` line per blocking
finding. SIEM filters should pin on these codes, not message text.

### Current evidence contract and tracked hardening

Only the **v2** `proof_carrying_effects` schema is accepted:

- **v1** (`franken-node/l1-proof-carrying-effects/v1`) — RETIRED
  (bd-qr5i2.4). The legacy *declared* summary carried no receipts the gate
  could re-derive, so its acceptance is withdrawn in both the Rust doctor
  gate and the Python CI gate; a v1 block now fails closed with an
  unsupported-schema finding. The schema id stays registered in
  `schema_versions.rs` (the registry is append-only) for historical
  artifacts.
- **v2** (`franken-node/l1-proof-carrying-effects/v2`) — adds mandatory
  `receipt_chain_entries` (serialized `EffectReceiptChainEntry` array). The
  gate **re-derives** the evidence natively: chain integrity
  (`EffectReceiptChain::verify_entries_integrity`), per-receipt validity,
  subjects (via `EffectKind::l1_acceptance_subject`, counting only `allowed`
  receipts), and counts. Any mismatch between the declared summary fields
  and the re-derived values is a blocking finding, and the acceptance
  requirements are evaluated over the derived values only. Denied receipts
  are legitimate chain content but never evidence an executed subject.

v2 evidence is produced from a **real native-engine run** by
`franken-node ops proof-carrying-evidence`
(`ops::proof_carrying_evidence::produce_proof_carrying_effects_evidence`,
bd-qr5i2.2). The producer executes one guest program covering every
acceptance subject (`fs.write` + `fs.read` against the run sandbox,
`http.request` against a loopback sink allowlisted through the standard
`[security.network_policy]` mechanism), harvests the signed
`host_effect_ledger` from the dispatch report, re-verifies it natively with
the same primitives the gate uses, and emits the v2 block whose declared
summary equals the derived values by construction. `--merge-corpus
artifacts/13/compatibility_corpus_results.json` writes the block into the
artifact this gate reads (`--out` writes the block standalone). The producer
fails closed — dispatch failure, fallback runtime, missing ledger, chain or
receipt invalidity, a denied effect, a missing subject, or an egress that
never reached the loopback sink each abort production — and requires the
`engine` feature (no native run, no evidence).

The Python CI gate (`scripts/check_oracle_close_condition.py`) applies the
same v2 re-derivation independently (bd-qr5i2.3): it re-implements the
canonical receipt/chain hash preimages, re-derives chain integrity,
per-receipt validity, subjects, and counts from `receipt_chain_entries`, and
fail-closes on any declared↔derived mismatch — alongside the legacy v1
declared-summary path. A cross-language parity pin (the Rust
`effect_receipt_hash_cross_language_parity_pin_bd_qr5i2_3` test and the
Python `test_parity_pin_hashes` test assert identical deterministic hash
constants) makes preimage drift between the two implementations break CI
immediately. Reference fixtures: `tests/fixtures/oracle_gate/pass_v2/` and
`tests/fixtures/oracle_gate/fail_v2_tampered/`.

The committed artifacts are regenerated from real runs (bd-qr5i2.4), and the
Rust and Python gate inputs are unified with the real lockstep-oracle verdict
wired into the L1 leg (bd-ry7d1) — see the sections below.

## Lockstep Verdict Evidence (bd-ry7d1)

The `l1_product` verdict artifact's `evidence` object must also carry a
`lockstep_verdict` block (`franken-node/l1-lockstep-verdict/v1`) produced by a
**real dual-runtime lockstep-oracle run**: bun as the independent reference
leg (subprocess) and the native in-process franken_engine as the franken leg,
both executing one deterministic guest program and compared through
`runtime::nversion_oracle::RuntimeOracle`. The block embeds the full
`DivergenceReport`; a declared `"pass"` is never trusted. Both gates
RE-DERIVE the verdict from the embedded report and fail closed unless:

- ≥ 2 registered runtimes with ≥ 2 distinct executor names (self-agreement is
  not a cross-check), at least one reference leg and one franken leg;
- ≥ 1 cross-runtime check, every check outcome `Agree`;
- zero divergences and a `Pass` verdict consistent with all of the above;
- every declared summary field (`oracle_verdict`, `trace_id`, `runtimes`,
  `checks_total`, `divergence_count`) equals its re-derived counterpart.

## Unified Gate Inputs (bd-ry7d1)

Both gate implementations consume ONE input set and bind it together:

- The Rust doctor gate (`ops::close_condition::evaluate_l1_product_oracle`)
  reads `artifacts/13/compatibility_corpus_results.json` (parity pass rate +
  proof evidence) **and** `artifacts/oracle/l1_product_verdict.json` (declared
  verdict, lockstep verdict), and fails closed unless the verdict artifact's
  `proof_carrying_effects` copy is value-identical to the corpus-results copy.
- The Python CI gate (`scripts/check_oracle_close_condition.py`) reads the
  verdict triple, re-derives the proof chain and the lockstep verdict, and
  enforces the same corpus binding (on by default against the live repo;
  `--corpus-results PATH` for custom layouts).
- The section-10.N gate (`scripts/verify_section_10n.py`, 10N-ORACLE) RUNS
  the Python gate — its committed output at
  `artifacts/section/10.N/gate_verdict/bd-1neb_section_gate.json` is what the
  Rust gate's release-policy leg consumes, closing the loop.

Regenerate BOTH L1 gate inputs from real runs with one command:

```bash
franken-node ops proof-carrying-evidence \
    --merge-corpus artifacts/13/compatibility_corpus_results.json \
    --merge-l1-verdict artifacts/oracle/l1_product_verdict.json
```

The producer fails closed (nothing is written) on any lockstep divergence,
missing bun reference runtime, fallback-runtime engine run, or proof-evidence
shortfall.

### L2 case log and mirror

The local doctor and Python gate require both L2 files. Only their top-level
`notes` may differ. The `source_revision` object records the node and engine
commits. A referenced Test262 summary must agree with both commits, the
Test262 revision and the pass and failure counts.

Use the [Test262 snapshot command](L2_ENGINE_BOUNDARY_ORACLE.md#measuring-the-test262-component)
to write the summary, JSONL and both verdicts together. The runner copies
`case_log_sha256` from the summary into `evidence` in both verdicts.
It is the lowercase 64-digit SHA-256 of the original JSONL
bytes, including line endings. Both readers check this hash before counting
distinct observations. The file limit is 128 MiB. An explicit `--l2-case-log`
selects the input file and still requires the same hash. A missing file,
duplicate ID, changed observation or inconsistent total blocks GREEN. The
signed `/dsr` receipt independently binds the canonical digest of sorted
observations and the release source pins.

Candidate qualification also requires H1 to match the measured Test262
binary, profile, Node reference, product and engine revisions, and freshness
window. H1 binds the compatibility input digest and the Test262 log digest.
It requires per-category counts, a passing health check and an embedded
engine revision. Historical verdicts without this information can still be
inspected by the consistency checker.

The H1 join was compared with `f191f136f` on 18 isolated inputs with a
passing compatibility family. These are fixture results for one headline.

| H1 outcome | Count | Inputs |
|---|---:|---|
| Accepted by both | 2 | Valid snapshot, different explanatory notes |
| Accepted only before | 10 | Mirror alone, RED primary, changed bytes, empty log, stale measurement, summary pin drift, incorrect category count, different product revision, different engine revision, different binary |
| Accepted only after | 0 | None |
| Rejected by both | 6 | Missing pair, measured failure, undersized language sample, Node timeout, different Node version, different profile |

The Python ship gate was compared with `1dec44e19` on 18 local inputs with
GREEN L1 and release linkage for `bd-reality-20260923-26n9r.51`.

| Result | Cases | Inputs |
|---|---:|---|
| Accepted by both | 2 | Valid pair, differing explanatory notes |
| Accepted only before the fix | 14 | Missing mirror, RED mirror, mirror source drift, mirror hash drift, missing hash, changed hash in both files, one-byte row edit, false counts with a matching hash, source mismatch in summary, missing log, summary count mismatch, wrong dimension, duplicate case, timeout |
| Accepted only after the fix | 0 | None |
| Rejected by both | 2 | Missing primary, measured failure declared RED in the fixture |

## Verdict Artifact Schema

Each oracle dimension produces a verdict artifact:

```json
{
  "dimension": "l1_product | l2_engine_boundary | release_policy_linkage",
  "verdict": "GREEN | YELLOW | RED",
  "owner_track": "10.2 | 10.17",
  "timestamp": "<ISO-8601 UTC>",
  "evidence": {
    "tests_passed": "<int>",
    "tests_failed": "<int>",
    "tests_skipped": "<int>",
    "coverage_pct": "<float>",
    "details_ref": "<path to detailed report>",
    "proof_carrying_effects": {
      "schema_version": "franken-node/l1-proof-carrying-effects/v2",
      "required_subjects": ["fs.read", "fs.write", "http.request"],
      "verified_subjects": ["fs.read", "fs.write", "http.request"],
      "effect_receipts_verified": 3,
      "invalid_receipts": 0,
      "receipt_chain_verified": true,
      "receipt_chain_entries": ["… serialized EffectReceiptChainEntry array — see producer output …"]
    },
    "lockstep_verdict": {
      "schema_version": "franken-node/l1-lockstep-verdict/v1",
      "trace_id": "l1-lockstep:<uuid>",
      "produced_at": "<ISO-8601 UTC>",
      "producer": "franken-node ops proof-carrying-evidence",
      "guest_program_content_hash": "sha256:<CAS content hash>",
      "runtimes": ["bun", "franken-engine-native"],
      "oracle_verdict": "pass",
      "checks_total": 1,
      "divergence_count": 0,
      "report": "… full serialized runtime::nversion_oracle::DivergenceReport …"
    }
  },
  "blocking_findings": []
}
```

The `proof_carrying_effects` and `lockstep_verdict` evidence objects are
mandatory for the `l1_product` verdict artifact and are ignored for non-L1
dimensions.

The Rust `doctor close-condition` L1 evaluator also consumes
`artifacts/13/compatibility_corpus_results.json`. That artifact must include a
`proof_carrying_effects` object with:

```json
{
  "schema_version": "franken-node/l1-proof-carrying-effects/v2",
  "required_subjects": ["fs.read", "fs.write", "http.request"],
  "verified_subjects": ["fs.read", "fs.write", "http.request"],
  "effect_receipts_verified": 3,
  "invalid_receipts": 0,
  "receipt_chain_verified": true,
  "receipt_chain_entries": ["… serialized EffectReceiptChainEntry array — see producer output …"]
}
```

Generate/refresh this block from a real run with
`franken-node ops proof-carrying-evidence --merge-corpus
artifacts/13/compatibility_corpus_results.json`; the declared summary
fields must equal the values re-derived from the embedded entries, which
the producer guarantees by construction.

Parity-only evidence is not enough. A GREEN compatibility pass rate with missing,
partial, invalid, or chain-unverified `proof_carrying_effects` evidence makes the
L1 dimension RED and therefore makes the composite close-condition RED.

## Gate Verdict Schema

The close-condition gate produces:

```json
{
  "gate": "dual_oracle_close_condition",
  "verdict": "PASS | FAIL",
  "timestamp": "<ISO-8601 UTC>",
  "dimensions": {
    "l1_product": { "present": true, "verdict": "GREEN" },
    "l2_engine_boundary": { "present": true, "verdict": "GREEN" },
    "release_policy_linkage": { "present": true, "verdict": "GREEN" }
  },
  "failing_dimensions": []
}
```

## Waiver Policy

No waivers are supported for the dual-oracle close condition. All three dimensions must be GREEN for the program to be considered complete.

## Integration

The gate is invoked:
- Before any release candidate is promoted
- As part of the section-wide verification gate for 10.N
- During the final program completion check (PLAN 10.N → canonical graph)

### Operator Modes: Consistency, Release (`/dsr`-Only), and Historical Read-Only

`scripts/check_oracle_close_condition.py` and `franken-node doctor close-condition` enforce three distinct operator modes under Owner Rule 0 (`/dsr` ONLY — GitHub Actions is never enabled or accepted as qualifying release evidence):

| Mode | Flag | What PASS means | Used by |
|---|---|---|---|
| **Consistency** | `--consistency-mode` (Python) / local default (Rust `doctor close-condition`) | Artifacts are well-formed and **honest**. L1/L2 may be RED while below release floors. Declaring GREEN below floor is still FAIL. | Section 10.N local consistency check (`scripts/verify_section_10n.py` 10N-ORACLE) |
| **Release (`/dsr`-only)** | `--release-mode` (both Python & Rust) | All dimensions are GREEN **and** bound to a cryptographically verified, independently trusted `/dsr` release completion receipt (`franken-node/dsr-release-receipt/v1`), exact five-repo source pins (`franken_node`, `franken_engine`, `frankentui`, `fastapi_rust`, `sqlmodel_rust`), compiler/profile/binary metadata, `L1 >= 1,000` triad corpus with all floors, and **recomputed** L1 and L2 case-observation digests. Any GitHub Actions URL (`--expected-release-run-url` / `--release-run-url`) is rejected fail-closed. | Release candidate promotion & `/dsr` qualification |
| **Historical Read-Only** | `--historical-mode` (both Python & Rust, mutually exclusive with `--release-mode`) | Parses legacy GitHub Actions receipts/URLs read-only for audit forensics. **Never qualifies a release** (`qualifies_for_release: false`, Python verdict `NONQUALIFYING_HISTORICAL`, Rust linkage verdict `RED`). | Forensic inspection of historical records only |

#### Authenticated `/dsr` Release Completion Receipt (`franken-node/dsr-release-receipt/v1`)

In `--release-mode`, release linkage NEVER trusts URL syntax or self-signed keys. Both `crates/franken-node/src/ops/close_condition.rs` and `scripts/check_oracle_close_condition.py` enforce the exact same byte-for-byte contract:

1. **Independently trusted Ed25519 key**. Supply the signer's public key with `--trusted-dsr-public-key`. Python uses that key for the close receipt unless you supply `--trusted-close-receipt-public-key` separately. Each `key_id` is the lowercase hexadecimal encoding of `SHA-256("artifact_signing_keyid_v1:" || u64_le(32) || pk)[0..8]`, where `pk` is the 32-byte public key.
2. **Domain-Separated Signed Preimage**: `b"dsr_release_receipt_v1:" || u64_le(len(canonical_core_json)) || canonical_core_json`, binding `provider == "dsr"`, `repository`, `run_id`, `attempt >= 1`, `started_at_utc <= completed_at_utc` (fresh within `--max-age-hours`, not >5m in the future), `run_status == "completed"`, exact 5-repo `source_pins`, `build.{compiler,profile,binary_path,binary_sha256}`, `oracles.{l1_product,l2_engine_boundary}`, `consumed_oracles`, and `verdict`.
3. **Recomputed Oracle Input Digests (Cross-Language Parity Pinned)**:
   - **L1** uses the domain `oracle_l1_case_observations_digest_v2:`. The SHA-256 input continues with six strings in order, each prefixed by its UTF-8 byte length as a little-endian u64. These are `corpus_version`, `policy_mode`, `generated_at_utc`, recomputed `result_digest`, recomputed `runtime_observations_digest` and the L1 verdict. Total, passed and failed counts follow as little-endian u64 values. The enclosing receipt stays at v1. Issuers must recompute the L1 digest and sign a fresh receipt. A prior v1 L1 digest cannot bind the input bytes, policy or observation time.
   - **L2 (`oracle_l2_case_observations_digest_v1:`)**: Recomputed directly from sorted per-case JSONL rows in `artifacts/compat/test262_language_slice_cases.jsonl` (or `--l2-case-log`) cross-checked against `l2_engine_boundary_verdict.json` counts (`tests_passed`, `tests_failed`, `test262_language_slice.*`). Cross-language parity is pinned in both Rust (`dsr_oracle_digests_cross_language_parity_pin_r62`) and Python (`test_dsr_oracle_digests_cross_language_parity_pin_r62`) at `sha256:1cbc121a31c45dfda70e2813b2d3340a665b50b9b9a428f1aed66ea213721694`.
4. **Honest Authenticated RED Consumption**: When a real `/dsr` run signs and consumes measured RED oracle(s) with matching recomputed digests and honest `verdict: "RED"`, both gates report `consumption_authenticated: true`, `qualifies_for_release: false`, composite verdict `RED`/`FAIL`, and exit code `1`. Any mixed receipt claiming `verdict: "GREEN"` over a RED oracle fails closed (`consumption_authenticated: false`).
5. **Structured JSONL audit log**. Use `scripts/check_oracle_close_condition.py --jsonl-out PATH` or `franken-node doctor --structured-logs-jsonl close-condition --json --receipt-signing-key PATH`. The two `*_recomputed_digest` fields describe local observations. If a reader cannot compute one digest, that field is `null` in the signed doctor receipt and Python report, and absent from doctor log events. The other digest remains available. A source or policy mismatch still blocks release even when both digests are available. Check `consumption_authenticated`, `qualifies_for_release`, the composite verdict and the blocking findings in the receipt.

#### Old vs. New Release Gate Acceptance Split (`bd-reality-20260923-26n9r.62`)

Enforced by `tests/test_check_oracle_close_condition.py::TestReleaseEvidenceBinding::test_exact_old_vs_new_acceptance_split_with_case_ids` (12 named cases):

| Bucket | Count | Case IDs | Meaning |
|---|---|---|---|
| **Old-only** (narrowed / rejected now) | **3** | `R62-OLD-01` (GitHub Actions URL syntax + self-signed receipt), `R62-OLD-02` (20-case L1 corpus < 1,000 floor), `R62-OLD-03` (self-signed untrusted close-receipt key) | Unauthenticated or under-sized evidence previously accepted by legacy URL gate, now rejected fail-closed. |
| **New-only** (admitted now) | **1** | `R62-NEW-01` (Signed `/dsr` completion receipt with trusted key, 5 source pins, `>=1,000` triad L1, recomputed L1+L2 digests, all GREEN) | Authentic `/dsr` release runs (no GitHub Actions URL required or accepted). |
| **Both** | **2** | `R62-BOTH-01` (local 3-dimension GREEN diagnostic), `R62-BOTH-02` (`--consistency-mode` honest RED L1) | Non-release local & consistency diagnostics preserved unchanged. |
| **Neither** | **6** | `R62-NEITHER-01` (dyad corpus), `R62-NEITHER-02` (stale receipt), `R62-NEITHER-03` (forged Ed25519 signature), `R62-NEITHER-04` (source pin mismatch), `R62-NEITHER-05` (authenticated `/dsr` consumption of measured RED L2 oracle), `R62-NEITHER-06` (mixed GREEN over RED L2) | Invalid, tampered, stale, mismatched, or RED oracle candidates remain rejected. |

#### Checkout inventory and release policy (GitHub #12, bd-reality-20260923-26n9r.164)

A GREEN release candidate must measure every checkout fixture exactly once and
include at least 1,000 cases. The reader chooses
`crates/franken-node/tests/fixtures/compat_corpus`, recomputes its content version
over manifests, sources, support files and project members, and joins results by
case ID. Family, band and risk must agree. Each row needs Node, Bun and native
observations under balanced or strict policy. Legacy-risky remains diagnostic.
The minima remain 95% overall, 80% per family, 99% core, 95% high-value and
90% edge even when a report omits thresholds. A report may impose stricter
floors. The separate dashboard contract still requires 100% core.

The following comparisons used the Python release CLI with test keys and
synthetic observations. They establish reader behavior only. The first
comparison used identical signed inputs before and after the inventory check,
before switching digest domains. The second used identical corpus bytes with
test receipts signed separately for each digest format.

| Comparison | Both accept | Earlier only | Later only | Both reject |
|---|---:|---:|---:|---:|
| Inventory and mandatory floors, 16 controls | 4 | 10 | 0 | 2 |
| L1 v1 to v2 and policy requirement, 18 controls | 5 | 1 | 0 | 12 |
| Original 16 v1 bundles unchanged against the final reader, compared with the original reader | 0 | 14 | 0 | 2 |

The four common positives were explicit floors, default floors, reordered
rows and 566/571 core. The first ten exclusions were 1,000 invented IDs,
a stale version, one missing case, a 1,000-case subset, one invented ID,
changed band, changed family, changed risk, 565/571 core and a failing stream
family. Both readers rejected 998 cases and an explicitly declared failing
core floor. The second comparison added strict (accepted by both) and
legacy-risky (excluded by the new policy). Its other sixteen cases declared
balanced policy. None of the original v1 bundles qualify under v2.

Consistency mode exists so an honest RED corpus does not block every `src`
change. The committed L1 artifact (`artifacts/13/compatibility_corpus_results.json`,
2026-11-18, `legacy-risky` triad) measures **97.32% (545/560)** overall and
stays **RED** because the `core` band is `249/254` (`98.03% < 99.00%`). The
committed L2 artifact (`artifacts/oracle/l2_engine_boundary_verdict.json` and
mirror `artifacts/oracle/l2_engine_verdict.json`, 2026-12-11) measures
**91.00% (1,092/1,200)** on the stratified Test262 language slice (up from 78.58%
on 2026-11-26) and stays **RED**. Both `scripts/check_oracle_close_condition.py` and the Rust
`ops/close_condition.rs` receipt generator consume both L1 and L2 verdict
artifacts directly and fail closed to RED whenever either is RED, missing, or
drifted. Always read the current artifacts rather than this prose. Consistency
mode does **not** waive any floor for shipping. `--release-mode` remains
fail-closed: L1 GREEN requires the measured compatibility corpus (`>= 1,000` cases)
to meet all overall, band, and family floors plus proof-carrying effects and lockstep,
L2 GREEN requires both the static split contract and a passing L2 engine verdict
artifact, and release linkage requires an authenticated `/dsr` release completion
receipt signed by an independently trusted Ed25519 key.

Public charter metric: `artifacts/compat/corpus_pass.json` is bound to the
same observed pass rate. `pending` / backfill notes / GREEN-while-below-floor
are blocking findings in the Rust close-condition receipt.

### Checking Test262 case outcomes

A matching log digest proves which bytes the verdict covers. The readers
also check that a passing case describes a successful outcome. For ordinary
cases that requires an exit code of 0, the detail `ok` and no timeout.
For a Test262 negative it requires exit 1, no timeout and the exact detail
`negative_matched:<phase>:<type>` from the declared negative. Of the 1,092
passes in the December 11 log, 877 were ordinary, 214 matched a parse
SyntaxError and one matched a runtime ReferenceError. A separate reference
failure remains visible. A Node timeout rules out GREEN.

The published Linux x86_64 v0.2.0 CLI predates these checks. In an isolated
test with a synthetic green L1 and all four split checks passing, it reported
a green composite for a red L2, a missing primary, a missing mirror and
a changed mirror digest. A successful invocation alone cannot certify a
deployment.

The following comparison covers 21 synthetic controls in the Python reader
before and after bd-reality-20260923-26n9r.158. The controls kept both verdicts
in agreement and recomputed the log hash after changing each observation.
They measure reader behavior only.

| Accepted by | Count | Observations |
|---|---:|---|
| Both | 4 | Positive, parse negative, runtime negative, native success with a separate non-timeout reference failure |
| Earlier reader only | 15 | Seven invalid positive outcomes, seven contradictory negative outcomes and one passing Node observation with a timeout |
| Updated reader only | 0 | None |
| Neither | 2 | Native timeout or boolean exit code |
