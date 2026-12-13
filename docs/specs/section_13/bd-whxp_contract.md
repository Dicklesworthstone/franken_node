# bd-whxp Contract: >=2 Independent Replications Gate

## Goal

Enforce a hard gate requiring at least `2` independent external replications of
headline section-13 claims before release readiness.

## Quantified Invariants

- `INV-IRG-MIN-REPLICATIONS`: `independent_replications_passing >= 2`.
- `INV-IRG-REQUIRED-CLAIMS`: Every replication validates all required claims:
  - `migration_velocity_3x`
  - `compromise_reduction_10x`
  - `replay_coverage_100pct`
- `INV-IRG-INDEPENDENCE`: Independent replications must come from distinct
  organizations and use distinct evaluator identities.
- `INV-IRG-CONFLICT-DISCLOSURE`: Replications marked independent must have
  `disclosed_funding_conflict=false`.
- `INV-IRG-EVIDENCE-LINKS`: Every claim result includes a non-empty
  `evidence_uri`.
- `INV-IRG-DETERMINISM`: Reordering replication records does not change
  computed passing-independent count or verdict.
- `INV-IRG-ADVERSARIAL`: Adversarial perturbation reducing one independent pass
  must flip verdict to FAIL.

## Required Data Contract

`artifacts/13/independent_replication_report.json` must include:

- Metadata:
  - `bead_id`
  - `generated_at_utc`
  - `trace_id`
  - `required_minimum_replications`
  - `required_claims[]`
- Replication entries (`replications[]`) with required fields:
  - `replication_id`
  - `organization`
  - `independent`
  - `executed_at_utc`
  - `source_url`
  - `source_commit`
  - `evaluator_hash`
  - `environment_fingerprint`
  - `disclosed_funding_conflict`
  - `claim_results` object keyed by required claims, each containing:
    - `pass`
    - `evidence_uri`
    - `measured_value`
- Summary:
  - `replication_count`
  - `independent_replication_count`
  - `independent_replications_passing`
  - `verdict`

## Signed publication evidence, version 2

The three claims above define the CLAIM-022 core result and its summary.
The Section 13 command and Section 16 publication gate also require the
original bd-whxp compatibility and hardened performance measurements. A core
pass alone cannot qualify a publication. The same two or more independent
parties must each reproduce all five claims against one published baseline.

| Claim | Measurement | Passing value |
|---|---|---|
| `migration_velocity_3x` | speedup | at least `3x` |
| `compromise_reduction_10x` | reduction factor | at least `10x` |
| `replay_coverage_100pct` | replay coverage | exactly `100%` |
| `compatibility_corpus_95pct` | compatibility corpus pass rate, bd-28sz | at least `95%` |
| `hardened_latency_ratio` | hardened API latency divided by live Node latency, HC-003 | positive and at most `1.10x` |

Each measurement is an unsigned decimal string with the unit shown above.
Both the observation and the baseline must meet the product threshold.
Require `10 * abs(observed - baseline) <= abs(baseline)` without rounding.
A zero baseline permits only zero, which fails the current product thresholds.
These checks do not replace the per-band corpus or live benchmark gates.

1. A maintainer independently reviews the published baseline and external
   identities. The trusted configuration at `config/replication_trust.json`
   pins `baseline_sha256` and an `evaluators` object keyed by evaluator hash.
   Each entry supplies `organization`, `public_key_hex` (raw Ed25519 public key)
   and optional `revoked`. Missing trust data fails publication. Never import
   trust anchors from a submitted reproduction.
2. Set `publication_version` to `franken-node/independent-replication/v2`
   and `baseline_uri` to a report-relative file. The baseline binds
   `source_commit`, `published_at_utc`, and `claims` keyed by all five names.
   Each value supplies `measured_value`, `input_uri`, and `input_sha256`.
   All file references resolve beneath the report directory. Hash exact
   bytes with SHA-256 and encode digests in lowercase hexadecimal.
3. Each reproducer includes `methodology`, `baseline_sha256`, and
   `source_sha256` for its local `source_url` report. Its `claim_results`
   must cover all five claims, each with `input_sha256` and `evidence_sha256`
   for that claim's `evidence_uri`. A URL without locally verifiable evidence
   earns no credit. Use distinct observation files and evaluator keys.
   UTC execution times must fall between baseline publication and report
   generation. Withdrawn evidence earns no credit.
4. Sign the UTF-8 bytes of the version string, one zero byte, then the
   entire replication row without `signature_hex`, encoded with Python
   `json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`
   in UTF-8. Store the Ed25519 signature as `signature_hex`. Reordering
   the outer records preserves each signature.
5. Inspect `core_verdict` and `publication.verified` separately. The
   latter counts complete campaigns. `publication.observations` identifies
   checked claims by evaluator and evidence digest. A signed statement
   establishes what the evaluator attested. Independent review still needs
   the public kit and raw results to reproduce the measurements.

## Determinism and Adversarial Checks

- Gate recomputes independent/passing counts from raw replication records.
- Gate verifies summary values match recomputed values.
- Gate recomputes verdict on reordered entries and requires identical result.
- Gate demotes enough passing parties to leave exactly one fewer than
  the required minimum and requires the threshold verdict to flip to FAIL.
  The evidence root stays fixed.

## Required Scenarios

1. **Pass scenario**: at least two independent replications pass all claims.
2. **Coverage-fail scenario**: any replication missing required claim result
   fails.
3. **Independence-fail scenario**: independent replications from same org or
   shared evaluator hash fail.
4. **Claim-fail scenario**: independent replication with a failed claim does not
   count toward the threshold.
5. **Determinism scenario**: reordered inputs produce same verdict.
6. **Adversarial scenario**: the minimum passes and one fewer fails, including
   when the original report contained more parties than required.

## Structured Event Codes

- `IRG-001`: Replication report loaded.
- `IRG-002`: Required claims and schema validated.
- `IRG-003`: Independence checks validated.
- `IRG-004`: Threshold gate passed (`>=2` independent passing replications).
- `IRG-005`: Threshold gate failed (`<2` independent passing replications).
- `IRG-006`: Determinism/adversarial checks executed.

All events include stable `trace_id`.

## Gate Decision Flow

1. Load and validate report schema and required claims.
2. Validate replication entries, timestamps, and claim result completeness.
3. Validate independence constraints and conflict disclosure.
4. Recompute independent passing count and threshold verdict.
5. Verify summary consistency.
6. Execute determinism and adversarial checks.
7. Emit structured events and deterministic PASS/FAIL verdict.
