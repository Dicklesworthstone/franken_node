# bd-2l4i — Section 14 Benchmark Publication & Measured Qualification Summary

- **Schema Version:** `franken-node/section-14-gate/v2`
- **Evaluated At (UTC):** `2026-12-13T19:15:59Z`
- **Structural Gate (`10` beads, `4` publication obligations):** **PASS** (10/10 beads)
- **Publication Validity (allows honest losses; rejects malformed summaries):** **PASS** (`publication_complete=False`)
- **Measured Qualification (`6` metric families):** **FAIL** (0/6 families passing)
- **Release Qualification Decision:** **BLOCKED** (`verdict=FAIL`)
- **Report Digest (`content_hash`):** `9718eb467540e9fbae940a3965ba076e8e6db88954288410b70654636e4607da`

## Gate Checks

| Gate | Scope | Status |
|------|-------|--------|
| `GATE-14-SCRIPTS` | `structural` | **PASS** |
| `GATE-14-TESTS` | `structural` | **PASS** |
| `GATE-14-EVIDENCE` | `structural` | **PASS** |
| `GATE-14-PUBLICATION` | `publication` | **PASS** |
| `GATE-14-STRUCTURAL-FAMILIES` | `structural` | **PASS** |
| `GATE-14-MEASURED-FAMILIES` | `measured` | **FAIL** |
| `GATE-14-ALL-BEADS` | `structural` | **PASS** |
| `GATE-14-RELEASE-QUALIFICATION` | `release` | **FAIL** |

## Publication Obligations (Preserved)

| Bead | Obligation | Structural Status |
|------|------------|-------------------|
| `bd-3h1g` | Publish benchmark specs/harness/datasets/scoring formulas | PASS |
| `bd-wzjl` | Include security and trust co-metrics | PASS |
| `bd-yz3t` | Publish verifier toolkit for independent validation | PASS |
| `bd-3v8g` | Version benchmark standards with migration guidance | PASS |

## Independently Recomputed Measured Families (All 6)

| Bead | Family | Publication | Measured | Denominator | Units | Run Window | Raw Losses / Disqualifications |
|------|--------|-------------|----------|-------------|-------|------------|-------------------------------|
| `bd-18ie` | `compatibility_correctness` | `VALID_LOSS` | **FAIL** | 560 | `percent` | `fresh (2026-11-18T17:10:22Z)` | losses=1, disq=compatibility_threshold_losses:1 |
| `bd-ka0n` | `performance_under_hardening` | `VALID_LOSS` | **FAIL** | 6 | `latency_ratio_vs_node` | `missing (none)` | losses=6, disq=missing_run_window_timestamp; performance_budget_losses:6 |
| `bd-2a6g` | `containment_revocation_latency` | `STALE_OR_PRIOR_RELEASE` | **INCOMPATIBLE** | 10 | `milliseconds` | `stale (2026-04-20T22:01:03Z)` | disq=stale_run_window:236.89d>30.00d; missing_candidate_binary_sha256 |
| `bd-jbp1` | `replay_determinism` | `MISSING` | **MISSING** | 0 | `coverage_ratio` | `stale (2026-02-21T01:08:00Z)` | missing=superseded_legacy_fixture_matrix_requires_authenticated_incident_coverage_report, disq=superseded_legacy_fixture_matrix |
| `bd-2ps7` | `adversarial_resilience` | `STALE_OR_PRIOR_RELEASE` | **INCOMPATIBLE** | 20 | `ratio` | `stale (2026-09-29T20:07:48Z)` | disq=stale_run_window:74.96d>30.00d; missing_candidate_binary_sha256 |
| `bd-2fkq` | `migration_speed_failure` | `STALE_OR_PRIOR_RELEASE` | **INCOMPATIBLE** | 5 | `basis_points_and_percent` | `epoch_sentinel (1970-01-01T00:00:00Z)` | disq=epoch_sentinel_timestamp; dirty_candidate_commit:c81e8bf07d2d735f71193b3d89f653661dfad268-dirty |

## Per-Bead Structural Results (All 10)

| Bead | Title | Script | Tests | Evidence | Structural |
|------|-------|--------|-------|----------|------------|
| `bd-3h1g` | Publish benchmark specs/harness/datasets/scoring formulas | PASS | PASS | PASS | PASS |
| `bd-wzjl` | Include security and trust co-metrics | PASS | PASS | PASS | PASS |
| `bd-yz3t` | Publish verifier toolkit for independent validation | PASS | PASS | PASS | PASS |
| `bd-3v8g` | Version benchmark standards with migration guidance | PASS | PASS | PASS | PASS |
| `bd-18ie` | Metric family: compatibility correctness | PASS | PASS | PASS | PASS |
| `bd-ka0n` | Metric family: performance under hardening | PASS | PASS | PASS | PASS |
| `bd-2a6g` | Metric family: containment/revocation latency | PASS | PASS | PASS | PASS |
| `bd-jbp1` | Metric family: replay determinism | PASS | PASS | PASS | PASS |
| `bd-2ps7` | Metric family: adversarial resilience | PASS | PASS | PASS | PASS |
| `bd-2fkq` | Metric family: migration speed and failure-rate | PASS | PASS | PASS | PASS |
