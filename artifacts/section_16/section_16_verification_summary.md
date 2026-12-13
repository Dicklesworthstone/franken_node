# Section 16 Verification Summary

- Gate bead: `bd-unkm`
- Verdict: `FAIL`
- Contributions passing: `8/8`
- Publication checklist: `0/4`

## Contribution Matrix

| Bead | Criterion | Script | Unit Tests | Evidence | Overall |
|------|-----------|--------|------------|----------|---------|
| bd-f955 | Open specs are published and versioned | PASS | PASS | PASS | PASS |
| bd-2ad0 | Reproducible datasets are published | PASS | PASS | PASS | PASS |
| bd-nbh7 | Methodology publications are structured and citable | PASS | PASS | PASS | PASS |
| bd-3id1 | External red-team and independent evaluations are completed | PASS | PASS | PASS | PASS |
| bd-10ee | Transparent technical reports are published | PASS | PASS | PASS | PASS |
| bd-1sgr | Report output contract is enforced | PASS | PASS | PASS | PASS |
| bd-e5cz | External replication claim contract is enforced | PASS | PASS | PASS | PASS |
| bd-33u2 | Verifier/benchmark release contract is enforced | PASS | PASS | PASS | PASS |

## Publication Checklist

| Check | Target | Measured | Required | Source | Pass |
|------|--------|----------|----------|--------|------|
| PUB-16-REPORTS | >= 3 reproducible reports | 0 | 3 | bd-1sgr publishable_report_count | FAIL |
| PUB-16-REPLICATIONS | >= 2 external replications | 0 | 2 | bd-whxp independent_replication_report.json | FAIL |
| PUB-16-REDTEAM | >= 2 red-team engagements | 0 | 2 | bd-3id1 completed engagements with external review | FAIL |
| PUB-16-DATASET-DOI | >= 1 dataset publication with DOI-style identifier | 0 | 1 | bd-2ad0 published datasets with DOI and matching digest | FAIL |

## Gate Checks

| Gate | Status |
|------|--------|
| GATE-16-SCRIPTS | PASS |
| GATE-16-TESTS | PASS |
| GATE-16-EVIDENCE | PASS |
| GATE-16-PER-CONTRIBUTION | PASS |
| GATE-16-PUBLICATION-CHECKLIST | FAIL |
| GATE-16-ALL-BEADS | FAIL |

## Gap Analysis
1. `PUB-16-REPORTS` >= 3 reproducible reports measured=0 required=3. Remediation timeline: within the next release cycle (<=14 days).
2. `PUB-16-REPLICATIONS` >= 2 external replications measured=0 required=2. Remediation timeline: within the next release cycle (<=14 days).
3. `PUB-16-REDTEAM` >= 2 red-team engagements measured=0 required=2. Remediation timeline: within the next release cycle (<=14 days).
4. `PUB-16-DATASET-DOI` >= 1 dataset publication with DOI-style identifier measured=0 required=1. Remediation timeline: within the next release cycle (<=14 days).
