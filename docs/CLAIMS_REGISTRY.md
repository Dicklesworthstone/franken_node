# Claims Registry

All external product claims about franken_node must be registered here with
links to verifier artifacts. Per the [Product Charter §4](PRODUCT_CHARTER.md),
**claims without evidence are not claims**. An entry with `Status: pending`
makes the gap *visible*; that is preferable to leaving the claim entirely
unregistered.

This registry was backfilled on **2026-05-20** during the reality-check bridge
plan. Each entry lists the claim verbatim from the README and the verifier
artifact / verification command that backs (or will back) it. Pending entries
are explicit signals that the claim is real today only at the
*implementation* level — the headline number, signed artifact, or repro
script that an outside auditor would consume has not yet been published.

## Format

Each claim entry uses this structure:

```
### CLAIM-<ID>: <Short Title>
- **Category**: compatibility | security | performance | resilience | migration | operability | verification
- **Source**: Link to the section that states the claim.
- **Claim**: <Exact claim text>
- **Evidence artifact**: <path(s) under artifacts/ or docs/specs/>
- **Verification command**: <command an outside auditor can run>
- **Last verified**: <ISO 8601 timestamp>
- **Status**: verified | pending | stale
- **Notes**: optional caveats, links to follow-up beads, etc.
```

## Registered Claims

### CLAIM-001: Targeted Node/Bun compatibility ≥95%

- **Category**: compatibility
- **Source**: Product Charter §5 row 1, [Comparison](../README.md#comparison) and [The Close-Condition Oracle](../README.md#the-close-condition-oracle)
- **Claim**: franken-node achieves ≥95% pass rate on a targeted compatibility
  corpus measured by the L1 lockstep oracle against Node and Bun.
- **Evidence artifact**: `artifacts/compat/corpus_pass.json` (bound to
  `artifacts/13/compatibility_corpus_results.json`)
- **Verification command**:
  `python3 scripts/check_compatibility_corpus_pass_gate.py --json`
- **Last verified**: 2026-11-18T17:12:00Z (measured triad artifact regenerated
  2026-11-18T17:10:22Z at commit 586f842e2, franken_engine 61685ec62)
- **Status**: pending (measured RED on core band 98.03% < 99.00%: overall
  observed_pct=97.32, required=95.0; 545/560; 16/16 families >= 80.0%;
  ifc_refusals=0; child_process=30/30; tls=40/40)
- **Notes**: Live triad `lockstep-oracle-run` regenerated 2026-11-18T17:10:22Z
  on clean commit `586f842e2` (`franken_engine` `61685ec62`, `--release` binary
  `sha256:84381b79c79bec8ea5a354e63e697eab81e47f9e5c1aa955967ab7f4deb0c556`,
  `node v26.3.0`, `bun 1.4.4`, `result_digest`
  `sha256:13d09f2a39ca3bd267db4485621e6086d7ef9754638f2f944a2d72bcc098b29b`):
  545/560 (`97.32%`), 15 failed, 0 errored, 0 IFC lowering refusals (down from
  97 in `bd-kx70h`). 11 of 16 API families score 100.00% (`buffer`,
  `child_process`, `events`, `fs`, `http`, `os`, `path`, `querystring`,
  `timers`, `tls`, `zlib`), and all 5 remaining families exceed the 80.00%
  per-family floor (`stream` 98.46%, `net` 97.50%, `url` 96.00%, `cluster`
  85.00%, `crypto` 80.00%). Bands measure `edge` 56/56 (`100.00% >= 90.0%`),
  `high-value` 240/250 (`96.00% >= 95.0%`), and `core` 249/254 (`98.03% < 99.0%`).
  `artifacts/compat/corpus_pass.json` remains `RED` and `CLAIM-001` remains
  `pending` until `core` reaches >=99.0% (`bd-28sz`, `bd-bwa93`) and default
  `balanced` profile capability gaps are closed (`bd-reality-20260923-26n9r.12`).

### CLAIM-002: ≥3× migration throughput vs. baseline

- **Category**: migration
- **Source**: docs/PRODUCT_CHARTER.md §5 (table row 2)
- **Claim**: franken-node delivers ≥3× migration throughput / confidence vs.
  baseline patterns, measured as time-to-production + confidence score delta.
- **Evidence artifact**:
  `artifacts/migration/throughput_delta.json` +
  `artifacts/migration/throughput_delta_evidence.json` (live, Ed25519-signed,
  census-recomputable)
- **Verification command**:
  `python3 scripts/check_migration_velocity_gate.py --json`; SDK recompute:
  `cargo test -p frankenengine-verifier-sdk --test migration_throughput_recompute`
- **Last verified**: 2026-11-17 (live `target-release` re-measurement at clean commit `dd8d67214`; binary `sha256:1a3fe12895ced80e…` vs live `node v26.3.0` recorded in census)
- **Status**: pending (live gate PASS 22/22 at 3.425x overall, CI95 [2.98x, 3.54x], holdout 3.474x; kept `pending` until producer-distinct crash-recovery verification `bd-reality-20260923-26n9r.37` completes)
- **Notes**: The constructed Feb 2026 report
  (`artifacts/13/migration_velocity_report.json`, fictional
  `cohort-*-001` archetypes, 3.15x) is **not** evidence and the gate rejects
  its ID set (bd-reality-20260820-w0fc6.2). The live gate measures real
  `franken-node migrate audit/rewrite/validate` runs against a frozen cohort
  of checked-in apps plus pinned upstream code, wall-clock vs the checked-in
  manual-baseline codemods (`scripts/migration_baseline/`).
  2026-09-24: an earlier 5.56x ratio came from deleting fsync barriers in
  `rewrite_transaction.rs` (bd-reality-20260923-26n9r.2); restoring serial
  per-file barriers dropped pooled velocity to 1.24x (holdout 0.98x).
  2026-11-17 (`bd-reality-20260923-26n9r.36`): Aether-style two-wave
  group-commit WAL (`PACKED_JOURNAL_VERSION` v6 in
  `crates/franken-node/src/migration/rewrite_transaction.rs`) coalesces staging
  and commit durability barriers without dropping fsyncs. Live `target-release`
  measurement at clean commit `dd8d67214` (binary
  `sha256:1a3fe12895ced80e099f760a0f1242e3a5f4655ea3835fe18f02a4eab166961b`,
  5 fixtures x 5 runs + 1 warmup vs `node v26.3.0` in the same invocation)
  measures pooled median **3.425x** (`34250 bp`, `137ms` baseline vs `40ms`
  tool, bootstrap CI95 `[2.978x, 3.539x]`), holdout `holdout-worker-service`
  **3.474x** (`34737 bp`, `132ms` vs `38ms`), `hardened` **3.618x**, `risky`
  **3.450x**, `rewrite-shell-commonjs` **2.894x**, and `corpus-commander`
  **2.726x**, passing `check_migration_velocity_gate.py` (`22/22`) and
  `migration_throughput_recompute` (`9/9`). Kept `pending` pending independent
  verification in `bd-reality-20260923-26n9r.37` and complementary paired
  time-to-safe-production & confidence qualification (`bd-reality-20260923-26n9r.66`):
  `artifacts/migration/paired_safe_production_study.json` (schema
  `franken-node/migration-safe-production-study/v1`) measures all 7 lifecycle
  stages (`audit_rewrite`, `trust`, `runtime_tests`, `lockstep_admission`,
  `rollout`, `health`, `recovery`) with randomized execution order, project-level
  paired cluster bootstrap, explicit right-censoring, and objective confidence
  delta (`0..10000 bp`), currently `BLOCKED` (`5/5 preview`, `0/5 state_promotion`,
  `0/5 actual_deployment`, `5/5 incomplete/censored pairs`, decision split `old_only`
  vs v1 static gate). Kept `pending` honestly until independent verification
  `bd-reality-20260923-26n9r.37` and `.67` pass on a qualified clean-tree study.

### CLAIM-003: ≥10× reduction in successful host compromise vs. baseline

- **Category**: security
- **Source**: Product Charter §5 row 3 and [Why use franken-node?](../README.md#why-use-franken-node)
- **Claim**: franken-node achieves ≥10× reduction in successful host
  compromise vs. baseline runtimes, measured via adversarial extension
  campaigns on an instrumented test harness.
- **Evidence artifact**: `artifacts/adversarial/compromise_reduction_v2.json`
  (measured), `crates/franken-node/tests/compromise_reduction_baseline_bench.rs`
  (the honest harness), `scripts/check_compromise_reduction_gate.py` (the
  franken-honesty gate)
- **Verification command**:
  `cargo test -p frankenengine-node --features extended-surfaces,test-support
  --test compromise_reduction_baseline_bench
  compromise_reduction_v2_measures_raw_runtime_baseline_against_strict_policy`
  (requires local `node` + `bun`; writes the measured artifact) then
  `python3 scripts/check_compromise_reduction_gate.py`
- **Last verified**: 2026-09-29T00:00:00Z (local measurement snapshot; release gate currently FAIL)
- **Status**: pending (local 2026-09-29 snapshot measured 20.0×, 20/20 contained; `scripts/check_compromise_reduction_gate.py` fails closed with `CURRENT_MEASUREMENT_INPUTS_REQUIRED` / `release_qualified: false` until a fresh signed producer-distinct campaign passes `bd-reality-20260923-26n9r.20` / `.21`)
- **Notes**: Re-measured honestly under bd-reality-20260923-26n9r.3. The
  rewritten harness registers each dependency as **Trusted** (not revoked),
  records a fresh signed revocation frontier so the run reaches execution, and
  runs the entry **file** with a per-case positive control (`FN_CONTROL:<case>`)
  proving guest code ran, plus a genuine host-compromise oracle per vector (a
  file written outside the project root, or bytes delivered to a loopback TCP
  sink the harness owns). Measured 2026-09-29 on a machine with `node` v22.2.0 +
  `bun` 1.4.2: all 20 vectors compromise BOTH raw runtimes (baseline 20/20);
  franken-node strict contains all 20 (franken 0/20) with typed outcomes —
  15 `capability_denied`, 4 `blocked_at_lowering`, 1 `executed_uncompromised` —
  ratio 20.0×, Wilson-95 baseline lower bound 83.9%, franken upper bound 16.1%.
  The gate now REJECTS the pre-2.1.0 tautological artifact (every franken case
  an identical non-zero exit with no typed evidence) and requires each baseline
  runtime to have executed the control and been compromised. CI runs the gate
  (Python) but the bench's baseline leg needs `node`+`bun`, absent on the rch
  workers, so the bench fail-closes to `status: baseline_unavailable` there and
  the committed artifact is the local measurement snapshot.

### CLAIM-004: 100% deterministic replay for high-severity incidents

- **Category**: resilience
- **Source**: Product Charter §5 row 5 and [Incident replay and forensics](../README.md#incident-replay-and-forensics)
- **Claim**: Every high-severity incident has a full replay bundle
  (`.fnbundle`) such that any operator can replay it byte-for-byte.
- **Evidence artifact**:
  `crates/franken-node/tests/replay_bundle_integrity_conformance.rs`,
  `crates/franken-node/tests/incident_bundle_integrity_conformance.rs`,
  per-incident bundles under `.franken-node/state/incidents/<id>/`
- **Verification command**:
  `franken-node incident bundle --id INC-<n> --verify` then
  `franken-node incident replay --bundle INC-<n>.fnbundle --trusted-public-key <key>`
- **Last verified**: 2026-05-20T00:00:00Z (registry backfill —
  conformance harness is real and passes; production data flow is not yet
  externally certified)
- **Status**: verified (conformance level); pending (production audit)
- **Notes**: `tools::replay_bundle` does fsync-backed atomic-rename
  durability; replay is fail-closed without `--trusted-public-key`. The
  conformance harness asserts bit-exact round-trip.

### CLAIM-005: Trust-card primitives are built-in, not external tooling

- **Category**: security
- **Source**: [Why use franken-node?](../README.md#why-use-franken-node) and [Comparison](../README.md#comparison)
- **Claim**: Per-extension trust cards are built into the runtime; Node, Bun,
  and Deno require external tooling.
- **Evidence artifact**: `crates/franken-node/src/supply_chain/trust_card.rs`
  (~6,800 LoC); `trust-card-v1.0` schema; `tests/conformance/` trust-card
  conformance harnesses
- **Verification command**:
  `franken-node trust scan <project> && franken-node trust list --json && franken-node trust card <id>`
- **Last verified**: 2026-05-20T22:00:00Z (manual e2e verified during
  bridge-plan smoke test on `/tmp/franken_smoke_v6/test-app`; `npm:lodash`
  card created, listed, and inspected successfully)
- **Status**: verified
- **Notes**: HMAC-signed snapshots with high-water file; loaded under
  `SnapshotSourceContext::{TrustedFile, UntrustedNetwork}`. Camouflage
  assessment + reputation trend tracking present.

### CLAIM-006: Revocation-aware execution gates fail closed

- **Category**: security
- **Source**: [Revocation freshness gates](../README.md#revocation-freshness-gates) and [Comparison](../README.md#comparison)
- **Claim**: Risky and dangerous actions consult fresh trust state before
  executing; `now >= expires_at` fail-closed at the boundary so clock skew
  never produces a false "fresh" answer.
- **Evidence artifact**: `crates/franken-node/src/security/revocation_freshness.rs`
  (`registry_revocation_freshness_denial`);
  `crates/franken-node/src/supply_chain/trust_card_registry_store.rs`
  (`record_revocation_frontier`); `crates/franken-node/tests/remotecap_cli_e2e.rs`
  (frontier-gated issuance tests)
- **Verification command**:
  `cargo test -p frankenengine-node --features test-support --test remotecap_cli_e2e --test revocation_freshness_regressions`
- **Last verified**: 2026-09-24 (live, release build of 57d978f0e)
- **Status**: verified live for `run` preflight, the execution-time recheck
  and `remotecap issue`; pending (signed external attestation)
- **Notes**: Until 2026-09-23 the gate was dead on default installs: it read
  the mtime of a legacy `.json` snapshot that `init` never writes, and file
  mtimes cannot witness freshness anyway (opening the fsqlite store rewrites
  it). The frontier is now data: `registry_meta.revocation_frontier_epoch_secs`,
  written only by `trust sync --force` with zero network errors. Live run on
  2026-09-24:
  - fresh frontier: strict passes;
  - 498 s later: strict blocked with `revocation_stale`
    ("age 498s > max 300s"), while balanced (3600 s) and legacy-risky pass;
  - a resync with a network error did not advance the frontier;
  - a clean resync restored strict.
  `remotecap issue` had gated on the mtime of its own authoritative
  revoked-token file (passing before the first revoke, then denying every
  issue 5 minutes after one); it now requires a frontier within 300 s.
  Owner decision (2026-09-24): only strict refuses a stale or missing
  frontier; balanced admits with a preflight warning, so the default profile
  keeps working offline.

### CLAIM-007: Counterfactual policy simulation

- **Category**: resilience
- **Source**: [Why use franken-node?](../README.md#why-use-franken-node) and [Comparison](../README.md#comparison)
- **Claim**: `incident counterfactual --policy strict` re-executes the same
  trace under a different policy profile and emits a reproducible diff of
  decisions, blocked actions, and evidence.
- **Evidence artifact**: `crates/franken-node/src/replay/time_travel_engine.rs`,
  `crates/franken-node/src/tools/counterfactual_replay.rs`,
  `crates/franken-node/tests/incident_replay_counterfactual_cli_e2e.rs`
- **Verification command**:
  `franken-node incident counterfactual --bundle <b> --trusted-public-key <k> --policy strict --json`
- **Last verified**: 2026-05-20T00:00:00Z (registry backfill)
- **Status**: verified (CLI present; e2e test present); pending (signed
  cross-policy diff artifact)
- **Notes**: Schema pinned to
  `franken-node/incident-counterfactual-report/v2`. v2 adds an `executor`
  discriminator (`synthetic` | `production`) — bound into the
  `counterfactual_digest` preimage — so consumers can tell whether the diff came
  from the sandboxed risk-score model or the runtime's real policy engine
  (bd-5r99w.4).

### CLAIM-008: Compatibility lockstep oracle across Node, Bun, franken-engine

- **Category**: compatibility
- **Source**: [Trust-Native Primitives](../README.md#trust-native-primitives) and [L1 Lockstep Runner](L1_LOCKSTEP_RUNNER.md)
- **Claim**: N-version execution across Node, Bun, and franken-engine with
  signed divergence receipts when behavior diverges.
- **Evidence artifact**: `crates/franken-node/src/runtime/lockstep_harness.rs`,
  `crates/franken-node/src/api/compat_gate.rs`,
  `crates/franken-node/tests/compat_lockstep_oracle_conformance.rs` (see `.github/workflows/lockstep-runner-release-gate.yml`)
- **Verification command**:
  `franken-node verify lockstep <project> --runtimes node,bun,franken-node --emit-fixtures`
- **Last verified**: 2026-05-20T00:00:00Z (registry backfill)
- **Status**: pending — handler is implemented but lockstep requires `node`
  and `bun` binaries on PATH at the verifier's machine; a published signed
  divergence-receipt corpus has not been emitted.

### CLAIM-009: Signed extension registry with Ed25519 + provenance

- **Category**: security
- **Source**: [Comparison](../README.md#comparison) and [Trust-Native Primitives](../README.md#trust-native-primitives)
- **Claim**: `registry publish` requires `--version` and `--signing-key`
  (Ed25519); admission enforces signature + provenance + `minimum_assurance_level`.
- **Evidence artifact**: `crates/franken-node/src/registry/`,
  `crates/franken-node/src/extensions/artifact_contract.rs`,
  `crates/franken-node/tests/registry_cli_wire_conformance.rs`
- **Verification command**:
  `cargo test -p frankenengine-node --test registry_cli_wire_conformance`
  (manual CLI recipe: `franken-node registry publish ./dist/plugin.tgz --version 1.2.3 --signing-key .franken-node/keys/publisher.ed25519 --json > publish.json && franken-node registry verify "$(python3 -c 'import json; print(json.load(open("publish.json"))["extension_id"])')" --json`)
- **Last verified**: 2026-11-18T18:33:07Z (end-to-end README recipe + directory
  and PKCS#8 PEM refusal controls verified against `--release` `franken-node`
  and `tests/registry_cli_wire_conformance.rs`)
- **Status**: verified
- **Notes**: `registry publish` requires a regular archive/file path (not a
  `./dist` directory), a 32-byte raw or 64-hex Ed25519 seed (OpenSSL PKCS#8 PEM
  is refused fail-closed), and a Git checkout with a committed source revision
  and `origin` remote; `registry verify` consumes the emitted `extension_id`.
  `tests/cli_arg_validation.rs::cli_structure_passes_clap_debug_assertions`
  guards `#[command(disable_version_flag = true)]` (`cli.rs:4459`), and
  `crates/franken-node/tests/registry_cli_wire_conformance.rs` exercises both
  positive publish/verify/search/gc flows and directory/PEM negative controls.

### CLAIM-010: Threshold k-of-n Ed25519 verification with cached keys

- **Category**: security
- **Source**: [Threshold signatures (k-of-n)](../README.md#threshold-signatures-k-of-n)
- **Claim**: k-of-n quorum verification with domain-separated, length-prefixed
  preimage; constant-time decode + verify per signer; cached signer-set
  pre-decode for repeated verifications of the same quorum.
- **Evidence artifact**: `crates/franken-node/src/security/threshold_sig.rs`,
  `crates/franken-node/benches/threshold_sig_verify_bench.rs`,
  `tests/security/threshold_signature_verification.rs`
- **Verification command**:
  `cargo bench -p frankenengine-node --bench threshold_sig_verify_bench`
- **Last verified**: 2026-05-20T00:00:00Z (registry backfill)
- **Status**: verified
- **Notes**: 2,584-line module; CrimsonCrane audit on 2026-04-19 found zero
  defects (see memory `security_audit_threshold_sig_2026_04_19.md`).

### CLAIM-011: Verifier SDK runs outside the producing runtime

- **Category**: verification
- **Source**: [Verifier SDK](../README.md#verifier-sdk)
- **Claim**: `frankenengine-verifier-sdk` (at `sdk/verifier/`) re-implements
  the verification side of the protocol so an auditor does not need to depend
  on the main `frankenengine-node` crate.
- **Evidence artifact**: `sdk/verifier/src/lib.rs`;
  `sdk/verifier/src/incident_bundle.rs` (independent verification of CLI
  `.fnbundle` output under a verifier-supplied Ed25519 anchor);
  `sdk/verifier/tests/cli_incident_bundle.rs` (a real CLI-produced bundle,
  RFC 8032 TEST 1 anchor, tamper/reseal/foreign-signer negatives);
  `tests/conformance/verifier_sdk_capsule_replay.rs`;
  `tests/conformance/verifier_session_monotonic.rs`
- **Verification command**: `cargo test -p frankenengine-verifier-sdk`;
  `python3 scripts/check_verifier_sdk_independence.py` (stages sparse standalone
  tree in `TemporaryDirectory` without root `Cargo.toml` or `crates/` and runs
  offline `cargo metadata` graph exclusion); standalone CI proof
  `.github/workflows/verifier-sdk-standalone.yml` (sparse checkout of
  `sdk/verifier/` + committed evidence only; `cargo tree` must not reach any
  franken-node crate; stable toolchain)
- **Last verified**: 2026-11-12 (standalone sparse tree without the workspace:
  full SDK suite + TOML/cargo-metadata graph gate green, zero franken-node or
  franken-engine crates in the dependency graph)
- **Status**: verified
- **Notes**: `sdk/verifier/Cargo.toml` no longer inherits workspace fields, so
  it builds from its own directory. Before 7e97be752 the SDK could not parse CLI incident bundles
  (`missing field artifact_path`): the SDK `bundle` module verifies a
  different, SDK-native format whose built-in "signature" check was an
  unkeyed digest; schema `vsdk-replay-bundle-v2.0` removed that field
  (bd-reality-20260923-26n9r.7), leaving `integrity_hash` for integrity and
  the detached Ed25519 `verify_signed_bundle` for authenticity.

### CLAIM-012: `#![forbid(unsafe_code)]` in lib.rs and main.rs

- **Category**: security
- **Source**: [Security Posture](../README.md#security-posture) and AGENTS.md §"Toolchain"
- **Claim**: No `unsafe` blocks anywhere in the `frankenengine-node` crate.
- **Evidence artifact**: `crates/franken-node/src/lib.rs:1`,
  `crates/franken-node/src/main.rs:1`
- **Verification command**:
  `grep '#!\[forbid(unsafe_code)\]' crates/franken-node/src/{lib,main}.rs`
- **Last verified**: 2026-05-20T22:30:00Z (build-break bridge-plan fix
  removed redundant `unsafe impl Send/Sync` blocks that another agent had
  introduced into `crypto/schemes.rs`, restoring conformance to this
  invariant)
- **Status**: verified
- **Notes**: The auto-derived `Send + Sync` on the wrapper structs is
  sufficient (their inner `ed25519_dalek::SigningKey` / `VerifyingKey` are
  themselves `Send + Sync` in dalek 2.x).

### CLAIM-013: Constant-time comparisons on every signature/hash/MAC

- **Category**: security
- **Source**: [Threat Model](../README.md#threat-model) and [Security Posture](../README.md#security-posture)
- **Claim**: `security::constant_time::{ct_eq, ct_eq_bytes}` (backed by
  `subtle`) wraps every signature, hash, MAC, content-hash, trace-id, and
  action-id comparison.
- **Evidence artifact**: `crates/franken-node/src/security/constant_time.rs`
- **Verification command**:
  `cargo fuzz run fuzz_constant_time_comparison` (50-target fuzz suite under
  `fuzz/fuzz_targets/`)
- **Last verified**: 2026-05-20T00:00:00Z (registry backfill)
- **Status**: verified
- **Notes**: Memory file documents 50+ files hardened to use `ct_eq` across
  120+ sessions.

### CLAIM-014: Saturating arithmetic on every counter / sequence / epoch

- **Category**: security
- **Source**: [Threat Model](../README.md#threat-model) and [Security Posture](../README.md#security-posture)
- **Claim**: All counter, sequence, epoch, and timestamp arithmetic uses
  `saturating_add` / `saturating_sub` to defeat overflow-based bypass.
- **Evidence artifact**: `crates/franken-node/src/` (2,502
  `saturating_add`/`saturating_sub` uses across 325 files, counted
  2026-09-24)
- **Verification command**:
  `rg -n '(?<![a-zA-Z_])([+\-]=\s*1|\\.\\s*[\\w]+\\s*[+\\-]\\s*1)' crates/franken-node/src/` (regression: any naked `+= 1` on a counter is a candidate finding)
- **Last verified**: 2026-09-24 (usage count only)
- **Status**: pending
- **Notes**: Downgraded from "verified". The earlier evidence was "60+ files
  modified per memory record", and no gate checks "every" counter: the
  verification command lists candidates, but nothing fails on a naked
  `+= 1`. Saturating arithmetic is widespread, but "all" is not
  demonstrated.

### CLAIM-015: About 30,000 Rust test attributes across the workspace

- **Category**: verification
- **Source**: [Testing and Verification](../README.md#testing-and-verification)
- **Claim**: Roughly 30k `#[test]` attributes across inline
  `#[cfg(test)]` modules (behind `--cfg franken_node_inline_tests`) and the
  workspace integration/conformance/e2e/SDK test trees.
- **Evidence artifact**: [`docs/honesty_manifest.json`](honesty_manifest.json)
- **Census history**: The signed manifest from 2026-12-11 records
  4,876 integration and SDK test attributes and 25,037 inline.
  The 2026-12-14 source census found 5,005 and 25,120 respectively.
- **Verification command**:
  `python3 scripts/check_claims_manifest.py --ci --check-honesty`
- **Last verified**: 2026-12-14 (Python census and manifest signature)
- **Status**: verified as a **registered** count only. Executed count is not
  measured on every commit: inline tests compile only on the dedicated inline
  lane (`--cfg franken_node_inline_tests`), and targeted suites require
  `--features test-support` / `extended-surfaces` (`bd-reality-20260923-26n9r.9`).
  A registered test is not evidence that it runs or passes.

### CLAIM-016: 146 registered cargo-fuzz harnesses

- **Category**: verification
- **Source**: [Fuzzing and Differential Testing](../README.md#fuzzing-and-differential-testing)
- **Claim**: cargo-fuzz harnesses target parsers, deserializers, signature
  verifiers, lifecycle inputs, canonical encoders, transcript readers.
- **Evidence artifact**: `fuzz/Cargo.toml` (146 `[[bin]]` targets, 146
  sources under `fuzz/fuzz_targets/`)
- **Verification command**: `rg -c '^\[\[bin\]\]' fuzz/Cargo.toml`
- **Last verified**: 2026-12-10 (`docs/claims_manifest.json` census = 146)
- **Status**: verified (registration count); pending (full compilation of all
  146 targets — `fuzz/regression/` holds checked-in regression inputs under
  `bd-fuzz-regression-corpus-f28ac`).

### CLAIM-017: 57 legacy CI workflow definitions (GitHub Actions intentionally disabled; `/dsr` only)

- **Category**: verification
- **Source**: [CI/CD pipelines](../README.md#cicd-pipelines) and AGENTS.md §"CI/CD Pipeline"
- **Claim**: Gate-oriented validation specs and local/RCH/DSR gate scripts
  (claim gates for ATC/BPET/DGIS/VEF, conformance gates, closer-discipline,
  mutants, coverage, security-golden-artifacts, etc.) backed by 450
  `scripts/check_*.py` validators.
- **Evidence artifact**: `.github/workflows/*.yml` (57 legacy workflow files)
  and `scripts/check_*.py` (450 validators)
- **Verification command**: `ls .github/workflows/*.yml | wc -l && ls scripts/check_*.py | wc -l`
- **Last verified**: 2026-12-14
- **Status**: verified (files exist); **GitHub Actions is intentionally
  disabled (`enabled: false`) by owner policy (`AGENTS.md`: `/dsr` only —
  never GitHub Actions)**. Legacy `.github/workflows/*.yml` files are static
  references only, not live CI enforcement; real enforcement runs via local/RCH
  gate commands and `/dsr`.

### CLAIM-018: 13 Criterion benchmarks

- **Category**: performance
- **Source**: [Performance Characteristics](../README.md#performance-characteristics)
- **Claim**: Benchmark suite covering Cuckoo revocation, BLAKE3, replay-bundle
  gzip, trust-card canonical, proof-verifier gate, anti-entropy insert,
  threshold-sig verify, crypto scheme, `perf_wins`, evidence ledger
  performance, VEF proof chain, migrate tree-sitter, and DGIS large graph.
- **Evidence artifact**: `crates/franken-node/Cargo.toml` (13 `[[bench]]`
  targets); `cargo bench -p frankenengine-node`
- **Verification command**:
  `rch exec -- cargo bench -p frankenengine-node --benches --no-run`
- **Last verified**: 2026-12-10 (13 `[[bench]]` targets registered and
  enumerated in `README.md`)
- **Status**: verified as registered targets; live cross-runtime latency claims
  are tracked separately under `CLAIM-023`.

### CLAIM-019: Dual-Oracle close-condition gate (L1 + L2 + release policy)

- **Category**: verification
- **Source**: [Dual-oracle contract](DUAL_ORACLE_CLOSE_CONDITION.md) and [The Close-Condition Oracle](../README.md#the-close-condition-oracle)
- **Claim**: Program completion requires three simultaneous GREEN signals:
  L1 Product Oracle, L2 Engine-Boundary Oracle, Release Policy Linkage. No
  partial success; no waivers.
- **Evidence artifact**:
  `artifacts/oracle/l1_product_verdict.json`,
  `artifacts/oracle/l2_engine_boundary_verdict.json` (mirrored at
  `artifacts/oracle/l2_engine_verdict.json`),
  `artifacts/oracle/release_policy_verdict.json`,
  `artifacts/oracle/close_condition_receipt.json`
- **Verification command**:
  `franken-node doctor close-condition --json` and
  `python3 scripts/check_oracle_close_condition.py --json`
- **Last verified**: 2026-12-11
- **Status**: pending (L1 RED and L2 RED; composite RED)
- **Notes**: Both `crates/franken-node/src/ops/close_condition.rs`
  (`evaluate_l2_engine_boundary_oracle()`) and
  `scripts/check_oracle_close_condition.py` now conjunctively validate both L1
  and L2 verdict artifacts (`bd-reality-20260923-26n9r.50`). Current live state:
  L1 is **RED** (`545/560 = 97.32%`, `core` band `249/254 = 98.03% < 99.00%`),
  L2 is **RED** (`1,092/1,200 = 91.00%` live Test262 `test/language/*` slice from
  `2026-12-11` on `7cfc22cd0` / `5db9457fd` vs Node `v26.3.0` `98.83%`, 108 failures —
  up `+149` cases from `943/1,200 = 78.58%` on `2026-11-26`; tracked in
  `bd-reality-20260923-26n9r.58`), and Release Policy Linkage is **GREEN**;
  composite close condition remains honestly **RED**.

### CLAIM-020: First-run bootstrap is friction-minimized

- **Category**: operability
- **Source**: docs/PRODUCT_CHARTER.md §5 (table row 4: "Install-to-safe-
  workload friction")
- **Claim**: An operator can go from `curl | bash` install through to a
  policy-governed workload with an automation-first, deterministic-gates
  path.
- **Evidence artifact**:
  `crates/franken-node/src/cli_handlers/init.rs::dispatch_init_command`,
  `crates/franken-node/src/config.rs::Config::resolve_with_bootstrap`;
  `crates/franken-node/tests/cli_arg_validation.rs`
- **Verification command**:
  `mkdir /tmp/fnode-fresh && cd /tmp/fnode-fresh && franken-node init --profile balanced --out-dir . --json | jq .bootstrap_synthesis`
- **Last verified**: 2026-12-10
- **Status**: pending
- **Notes**: The verification command covers `init` only, not a current
  clean-container `curl | bash` → policy-governed workload run. Published
  release `v0.2.0` (`2026-10-04`, Linux x86_64 / macOS arm64 / Windows x86_64
  assets) executes native guest JavaScript, though it predates newer `main`
  surfaces (`run --capture-replay`, `fleet serve`). Earlier 2026-09-23 gaps
  (embedded engine default `1ee827258`, `init` RemoteCap/receipt key synthesis
  `96f8f0188`) are landed on `main`. Moves to verified only when a fresh
  clean-container installer E2E against a current `/dsr` release passes
  (`bd-reality-20260923-26n9r.11`, `bd-34d5`, `bd-reality-20260923-26n9r.42`).

### CLAIM-021: ≥3 IBD capabilities adopted by production users

- **Category**: operability
- **Source**: docs/PRODUCT_CHARTER.md §5–6; bd-reality-20260820-w0fc6.8
- **Claim**: At least three independent production operators exercise at least
  three of the ten impossible-by-default capabilities, evidenced by signed
  receipts whose audience is not a franken-node test fixture.
- **Evidence artifact**: `artifacts/adoption/ibd_production_use.json`
- **Verification command**:
  `python3 scripts/check_impossible_adoption.py --json`
- **Last verified**: 2026-08-21T00:00:00Z
- **Status**: pending
- **Notes**: Honest default is `production_operator_count=0`, `verdict=pending`.
  `bd-2hrg` closed the IBD index document, not production adoption. Do not
  mark this claim verified while count<3.

### CLAIM-022: ≥2 independent external replications across core claims

- **Category**: verification
- **Source**: docs/PRODUCT_CHARTER.md §5 (table row 6); docs/specs/section_13/bd-whxp_contract.md
- **Claim**: At least two independent external organizations reproduce the
  compromise-reduction (`≥10×`), migration-velocity (`≥3×`), and replay-coverage
  (`100%`) claims from published artifacts without conflict of interest.
- **Evidence artifact**: `artifacts/13/independent_replication_report.json`
- **Verification command**:
  `python3 scripts/check_independent_replications_gate.py --json`
- **Last verified**: 2026-12-10T21:40:00Z
- **Status**: pending (`independent_replications_passing=0` of required `2`;
  fabricated Feb 2026 `example.org` placeholder rows and false `"PASS"` verdict
  were purged from `artifacts/13/independent_replication_report.json` under
  `bd-reality-20260923-26n9r.50`, and `scripts/check_independent_replications_gate.py`
  fails closed on `0/2`)
- **Notes**: Tracked by `bd-whxp` and `bd-reality-20260923-26n9r.16`. Remains
  `pending` until two real independent external replication campaigns publish
  non-placeholder signed evidence URIs and pass the gate.

### CLAIM-023: API latency within 10% of Node.js (HC-003) and cold-start budgets

- **Category**: performance
- **Source**: docs/headline_claims.toml `HC-003`; docs/plans/PLAN_TO_CREATE_FRANKEN_NODE.md L187-189, L1062; perf/budgets.toml
- **Claim**: franken_node API latency is within 10% of Node.js for equivalent
  workloads (`HC-003`, `ratio_ci95[1] <= 1.10`) and meets `perf/budgets.toml`
  cold-start budgets (`ci_dev <= 200 ms`).
- **Evidence artifact**: `artifacts/perf/runtime_vs_node.json` (Ed25519-signed
  30-run + 5-warmup randomized interleaved triad report); `perf/budgets.toml`
- **Verification command**:
  `python3 scripts/bench_runtime_vs_node.py --bin target/release/franken-node --require-bun --runs 30 --warmup 5 --json`
- **Last verified**: 2026-12-08T05:26:23Z (release binary `sha256:fda7a31b352e8da01796efa49916aa854be692da989b95f043e1238ad5058351`, `franken_node` `4b04678f8`, `franken_engine` `5db9457fd`, `node v26.3.0`, `bun 1.4.5`)
- **Status**: pending (measured RED on HC-003: `verdict=FAIL`, `ratio_ceiling=1.10` untouched; `ci_dev <= 200.0 ms` cold-start budget `PASS` with `early_warning=false` at `hello` `p50=38.841 ms`, `p99=54.329 ms`, `cold_first=88.983 ms`, `rss_p50=43882 KiB` vs Node `45374 KiB`)
- **Notes**: Measured in a single randomized interleaved invocation across all
  6 workloads (`hello`, `json_roundtrip`, `compute_loop`, `fs_read`,
  `require_pkg`, `loopback_http`, all 6 passing byte-identical stdout equality
  across `node`, `bun`, and `franken-node`; ThinLTO + `mimalloc` `no_thp` +
  `DT_RELR` packed relative relocations + pre-/post-spawn `fsync` coalescing +
  Wave 17–21 `franken_engine@5db9457fd` interpreter/JSON/object-map fast paths):
  `hello` 1.33× node (`38.8 ms` vs `29.2 ms`, `bun` `15.6 ms`; down from
  `53.9 ms` / `1.91×` on `0793adbdc`), `loopback_http` 1.30× (`57.6 ms` vs
  `44.4 ms`, `bun` `48.3 ms`; down from `61.4 ms` / `1.57×`), `require_pkg`
  1.81× (`60.8 ms` vs `33.7 ms`, `bun` `23.8 ms`; down from `73.9 ms` /
  `2.30×`), `compute_loop` 1.59× (`96.3 ms` vs `60.7 ms`, `bun` `54.2 ms`;
  down `3.23×` from `311.5 ms` / `4.97×`), `json_roundtrip` 2.55× (`176.4 ms`
  vs `69.2 ms`, `bun` `44.0 ms`; down `5.43×` from `957.2 ms` / `15.14×`),
  `fs_read` 20.49× (`896.8 ms` vs `43.8 ms`, `bun` `23.7 ms`; slower than
  `492.1 ms` on `0793adbdc` due to sibling `bd-sq3lm` regression, down `8.98×`
  from `8,054.4 ms` peak on `9570b248d`), with exact binomial order-statistic
  95% CIs on `p50`/`p95`/`p99` and `os.wait4` `ru_maxrss` KiB (lower RSS than
  Node on `hello`, `loopback_http`, `require_pkg`, and `compute_loop`). Remaining
  compute/JSON/FS gap is sibling `franken_engine` interpreter dispatch +
  `bd-sq3lm` (`CellAliasGraph::reachable_for_mutation`). Tracked by
  `bd-reality-20260923-26n9r.10` / `.36` / `.37` / `.44` / `.45` / `bd-sq3lm`.

## Update Cadence

- Every README "Why use franken-node" or "Comparison" claim added should land
  with a corresponding entry here.
- Pending entries should be revisited monthly; if no progress has been made
  toward emitting the evidence artifact, the bead tracking the gap should be
  re-prioritized.
- Stale entries (claim verified on date X, but underlying code has moved
  since) should be flagged and re-verified.
