# Throughput Delta Contract: Live >=3x Migration Velocity Gate

Supersedes, for claim measurement, the constructed cohort contract in
`docs/specs/section_13/bd-3agp_contract.md` (its `artifacts/13/`
`cohort-*-001` archetype rows are fictional and must never be cited as
evidence). This contract is the CLAIM-002 evidence surface
(bd-reality-20260820-w0fc6.2).

## Goal

Enforce the charter's migration-velocity metric (PRODUCT_CHARTER §5,
">= 3x migration throughput/confidence vs. baseline patterns") as a LIVE
measurement: real `franken-node migrate audit/rewrite/validate` invocations
against a frozen cohort of checked-in app fixtures, compared wall-clock for
wall-clock against a documented manual-baseline reference procedure.

## Artifacts

- `artifacts/migration/throughput_delta.json` — signed summary (schema
  `franken-node/migration-throughput/v1`).
- `artifacts/migration/throughput_delta_evidence.json` — measurement census
  (schema `franken-node/migration-throughput-evidence/v1`).
- Producer: `scripts/emit_migration_throughput_delta.py`.
- Independent verifiers: `scripts/check_migration_velocity_gate.py` (Python)
  and `sdk/verifier/src/migration_throughput.rs` +
  `sdk/verifier/tests/migration_throughput_recompute.rs` (Rust SDK).

## Quantified Invariants

- `INV-MTP-RATIO`: The pooled velocity ratio is
  `velocity_ratio_bp >= required_velocity_ratio_bp = 30000`, where
  `velocity_ratio_bp = round(median(baseline_ms) * 10000 / median(tooled_ms))`
  over every recorded run of the cohort plus holdout.
- `INV-MTP-SIGNED`: The summary carries an Ed25519 signature over the
  canonical unsigned payload under the pinned throughput harness key; floats
  are forbidden anywhere in either artifact.
- `INV-MTP-CENSUS`: Every declared median/ratio — per fixture and pooled —
  is a faithful integer function of the recorded runs; the corpus digest
  commits to exactly the census presented.
- `INV-MTP-BOOTSTRAP`: A deterministic splitmix64-seeded percentile bootstrap
  (fixed resample count and seed in the signed payload) yields CI95 bounds;
  verifiers recompute them exactly from the census.
- `INV-MTP-FROZEN`: Every fixture input file's sha256 recorded at measurement
  time must still match the committed tree when the gate verifies; any drift
  fails closed until re-measured.
- `INV-MTP-HOLDOUT`: Exactly one fixture has role `holdout`; it has never
  been referenced by golden tests or rewrite-rule tuning, and its ratio is
  separately reported (`holdout_ratio_bp`).
- `INV-MTP-BASELINE-PROTOCOL`: Baseline minutes are never invented. The
  baseline is the checked-in reference procedure
  (`scripts/migration_baseline/baseline_{audit,rewrite,validate}.cjs`) doing
  the same three duties as the tooled pipeline on identical fresh fixture
  copies, timed identically (warmup excluded, N measured runs each).
- `INV-MTP-NO-CONSTRUCTED`: No constructed Feb 2026 archetype ID
  (`cohort-*-001`) may appear in the cohort.

## Fixture Cohort

Frozen checked-in apps under `crates/franken-node/tests/fixtures/migrate/`:
`rewrite-shell-commonjs`, `hardened`, `risky` (adversarial: the validator is
expected to reject it), `corpus_commander` (verbatim pinned Commander.js
v12.1.0 source spanning the size axis with real upstream code), and
`holdout-worker-service` (holdout). Adding or changing fixtures requires
re-measurement and updating the SDK conformance test's pinned fixture
contract.

## Known Limits (disclosed, not hidden)

- The v1 static cohort exercises the static migration tier (`preview`:
  `audit`, `rewrite`, `--static-only validate`) of small real apps; the
  ratio characterizes that tier, not large-repository or full-lifecycle
  production migrations.
- The v1 baseline is a scripted competent-operator codemod (regex/walk class),
  not a stopwatch study of human operators; it removes invented minute rows,
  not human variance.
- The v1 signed summary pins `generated_at: "1970-01-01T00:00:00Z"` for
  byte-stability; it does not measure runtime tests, lockstep admission,
  rollout promotion, health verification, source recovery, or independent
  confidence deltas.

---

## Complementary Matched Study: Paired Time-to-Safe-Production & Confidence (`bd-reality-20260923-26n9r.66`)

The v1 static gate (`artifacts/migration/throughput_delta.json` +
`throughput_delta_evidence.json`), its holdout (`holdout-worker-service`),
`bd-v0lgc`, and crash-recovery proof `bd-reality-20260923-26n9r.37` remain
intact and unweakened. To close Charter §5 (`>=3x` migration throughput **and
confidence** vs baseline patterns) beyond static command latency, this
contract predeclares a complementary matched study schema:
`franken-node/migration-safe-production-study/v1`
(`artifacts/migration/paired_safe_production_study.json`).

All protocol parameters below are predeclared **before observing study
results** and committed into `predeclaration.protocol_digest`
(`sha256:...` over canonical predeclaration JSON).

### 1. Predeclared Equivalent End States

Every measurement explicitly declares both its `target_end_state` and the
highest `end_state_reached` per arm, distinguishing three non-interchangeable
tiers:

| End-State Tier | Meaning | Required Verified Gates | May Certify Charter §5 Production Claim? |
|---|---|---|---|
| `preview` | Static audit + rewrite preview/apply + static-only validation (`v1` tier) | `audit_rewrite` | **NO** — preview only; never labeled deployment |
| `state_promotion` | Full local safe-production pipeline through trust scan, live runtime tests, live lockstep admission, progressive rollout promotion (without `--force`), health check, and verified rollback/recovery | `audit_rewrite`, `trust`, `runtime_tests`, `lockstep_admission`, `rollout`, `health`, `recovery` | **NO** — proves local state promotion, not live deployment |
| `actual_deployment` | All `state_promotion` gates plus live deployment activation (`--deployment`/`--release` or fleet sync) and post-deploy health/recovery drill in an actual environment | All 7 stages + verified live deployment activation | **YES** — only when all qualification bars pass |

A study at `preview` or `state_promotion` MUST NOT be promoted to or
reported as `actual_deployment`.

### 2. Task Selection, Frozen Inputs, Holdout & Randomized Order

- **Cohort + Holdout:** Predeclared set of real projects (`role: "cohort"`)
  plus at least one predeclared holdout project (`role: "holdout"`) never
  used for rewrite-rule or golden-test tuning. Every project's source files
  are hashed (`input_files: [{path, sha256}]`) before measurement and
  re-verified against the committed tree by independent readers.
- **No Constructed IDs:** `cohort-*-001` archetype IDs are rejected.
- **Randomized Order:** Each project pair executes `tooled` (`franken-node`)
  and `baseline` (live `node`/`bun` manual reference) on fresh identical
  copies in deterministic randomized order (`order_seed` -> `splitmix64`
  coin flip yielding `"tooled_first"` or `"baseline_first"`). Fixed-order
  runs (all `tooled_first` or all `baseline_first` when `n >= 4`, or missing
  `order_seed` / `execution_order`) fail protocol verification.
- **Contemporaneous Live Baseline & Real Provenance:** Both arms execute live
  in the same invocation; `recorded_at_utc` MUST be a real RFC-3339 UTC
  timestamp (the `1970-01-01T00:00:00Z` epoch sentinel fails qualification);
  `binary_provenance` binds the exact `franken-node` binary SHA-256,
  git commit (clean commit required for qualification; `-dirty` is flagged
  and blocks qualification), and live baseline runtime version.

### 3. Seven Lifecycle Stages, Operator Effort & Failed Transitions

Each arm records integer milliseconds (`>= 0`), exit codes, status
(`passed`, `failed`, `refused`, `timed_out`, `skipped`, `not_applicable`),
and structured `failed_transitions` across seven required stages:

1. `audit_rewrite` — migration inventory + transform/codemod + rollback journal
2. `trust` — dependency trust scan / supply-chain preflight
3. `runtime_tests` — live guest execution/test verification
4. `lockstep_admission` — live Node/Bun/native lockstep parity check
5. `rollout` — progressive rollout transition (`shadow -> canary -> ramp -> default`, recording fail-closed refusals without `--force`)
6. `health` — post-promotion health diagnostics (`doctor --json` / equivalent baseline check)
7. `recovery` — explicit rollback/source-recovery drill (`migrate rollback` / rollout rollback vs baseline backup restore)

Each arm also records `operator_effort`: `operator_steps`,
`manual_interventions`, `refusal_count`, `timeout_count`, and
`failed_transition_count`.

### 4. Independent Confidence Score & Delta (Integer Basis Points)

Floats are forbidden anywhere in the signed study payload. Each arm's
objective confidence score (`confidence_score_bp` in `0..=10000`) is
independently recomputed by the verifier from raw stage evidence — NEVER
trusted as a self-declared summary scalar:

| Component | Weight (`bp`) | Awarded When |
|---|---|---|
| `trust_evidence_bp` | `2000` | `trust` stage passed with verifiable output |
| `runtime_test_parity_bp` | `2000` | `runtime_tests` stage passed on live runtime |
| `lockstep_parity_bp` | `2000` | `lockstep_admission` passed against live reference runtime (and Wilson lower-95 >= 9000 bp when cohort-attested) |
| `rollout_gate_bp` | `2000` | `rollout` promoted cleanly via fail-closed gate without `--force` |
| `health_and_recovery_bp` | `2000` | `health` passed AND `recovery` rollback drill verified (`1000` bp each) |

- `confidence_delta_bp = tooled_confidence_bp - baseline_confidence_bp`
  (signed integer in `-10000..=10000`).
- **Missing Confidence Fails Closed:** If either arm's confidence breakdown
  is absent, `null`, missing any required component, or disagrees with
  recomputation from raw stage statuses, the study **cannot qualify**.
- **Predeclared Confidence Bar:** `median_confidence_delta_bp >= 2000`
  (`+20.00` percentage points over baseline), `holdout_confidence_delta_bp
  >= 2000`, and `median_tooled_confidence_bp >= 8000`.

### 5. Stop Conditions, Refusals, Timeouts & Right-Censoring

- **Predeclared Budgets & Stop Conditions:** `stage_timeout_ms` (default
  `60_000`), `pair_timeout_ms` (default `300_000`), fixed predeclared
  project count (`min_cohort_projects >= 4`, `min_holdout_projects >= 1`),
  and abort-only-on-infrastructure-fault (`max_consecutive_infra_failures = 2`).
  Optional early stopping when interim ratio exceeds `3x` is strictly
  forbidden.
- **Retention of All Attempted Pairs:** Every attempted project pair MUST
  remain in `attempted_pairs`. Dropping failed, refused, or timed-out pairs
  invalidates the study.
- **Explicit Right-Censoring:** Each pair is classified into exactly one
  censoring state:
  - `complete_both`: both arms reached `target_end_state` with zero
    refusals/timeouts/failed-transitions blocking completion.
  - `tooled_censored`: tooled arm failed, refused, timed out, or remained
    incomplete. For conservative timing aggregation, the tooled arm is
    charged `max(observed_tooled_ms, pair_timeout_ms)` (right-censored
    against the tool).
  - `baseline_censored`: baseline arm failed, refused, or timed out. The
    baseline arm is retained at `observed_baseline_ms` (NEVER inflated to
    `pair_timeout_ms` so baseline failure cannot manufacture a fake speedup).
  - `both_censored`: neither arm reached `target_end_state`; tooled is
    charged `max(observed_tooled_ms, pair_timeout_ms)` while baseline stays
    at `observed_baseline_ms`.
- **No Silent Qualification of Incomplete Pairs:** Any non-zero
  `incomplete_pairs`, `tooled_censored_pairs`, `baseline_censored_pairs`,
  `both_censored_pairs`, `missing_confidence_pairs`, `refused_pairs`, or
  `timeout_pairs` sets `qualification_verdict = "FAIL"` / `"BLOCKED"` and
  forbids CLAIM-002 qualification.

### 6. Paired Resampling by Project (Cluster Bootstrap)

Unlike v1's pooled run-level bootstrap, the paired study resamples **whole
projects** (paired cluster bootstrap, deterministic `splitmix64`, default
`10_000` resamples, predeclared seed `20261213`). Each draw selects `P`
projects with replacement and keeps `(tooled_effective_ms,
baseline_effective_ms, confidence_delta_bp)` paired per project, yielding:

- `overall_ratio_bp >= 30000` (`>= 3.0x`)
- `holdout_ratio_bp >= 30000` (`>= 3.0x`)
- `paired_bootstrap_ci95`: `ratio_ci95_low_bp`, `ratio_ci95_high_bp`,
  `confidence_delta_ci95_low_bp`, `confidence_delta_ci95_high_bp`

### 7. Exact Decision Changes (Win/Lose Split vs v1)

| Case Class | v1 Static Gate | Complementary Paired Study Gate | Exact Reason |
|---|---|---|---|
| `old_only` | `PASS` | `FAIL` / `BLOCKED` | Static-only `preview` (`3.24x`) lacking runtime/lockstep/rollout/health/recovery stages, missing confidence delta, epoch timestamp, dirty binary, fixed execution order, or incomplete/censored pairs |
| `new_only` | `FAIL` | `PASS` | **Empty set (`0`):** paired study NEVER weakens v1 `>=3x` overall, `>=3x` holdout, frozen inputs, Ed25519 signature, no-floats, or no-constructed-IDs |
| `both` | `PASS` | `PASS` | Verified v1 static gate AND complete, randomized, signed paired study on clean binary reaching `actual_deployment` with `>=3x` overall & holdout, `>=2000 bp` confidence delta, `0` incomplete/censored pairs, real RFC-3339 timestamp |
| `neither` | `FAIL` | `FAIL` | Below-`3x` ratio, invalid signature, drifted frozen inputs, float payload, or constructed `cohort-*-001` IDs |

### 8. Privacy-Safe Reproduction

All emitted study artifacts and per-project JSONL stage logs MUST redact
private environment identifiers before serialization:
- Absolute host paths (`/home/<user>/...`, `/data/tmp/...`, `/tmp/...`) are
  normalized to repo-relative paths or `<REDACTED_PATH>`.
- Operator identities are pseudonymized as `anon:<16-hex>` (SHA-256 prefix).
- Usernames, hostnames, bearer tokens, API keys, and raw environment dumps
  are stripped/redacted.
- Reproducing locally requires only a built `franken-node` binary, live
  `node` and `bun` on `PATH`, and the committed frozen fixtures:
  ```bash
  python3 scripts/emit_migration_throughput_delta.py --paired-study --json
  python3 scripts/check_migration_velocity_gate.py --paired-study artifacts/migration/paired_safe_production_study.json --json
  python3 scripts/verify_migration_paired_study_e2e.py --json
  ```
