# Migration Security/Ops Case Studies (Section 15)

This page publishes deterministic case-study summaries for `bd-cv49` and separates template schema summaries from consented external participant evidence (`bd-reality-20260923-26n9r.82`).

> **Evidence Class Notice:** All three 2026-02-22 entries below (`CS-001`, `CS-002`, `CS-003`) are `template_fixture_summary` records (`consent.granted = false`, `observed_consented_case_studies = 0`). They validate the Section 15 schema and publication structure only and do **not** count toward observed Section 15 adoption or `bd-tenx3.6` external production operator targets (`artifacts/adoption/ibd_production_use.json`).

## Publication Snapshot

- Total template summary studies: `3` (`evidence_class: template_fixture_summary`)
- Observed consented external published case studies: `0` (tracked in `artifacts/15/observed_adoption_records.json`)
- Template studies with measurable security improvement: `2` (`CS-001`, `CS-002`)
- Featured-organization template review coverage: `3/3`
- External industry publication submissions: `1` (`CS-001` — `SRE Journal`)
- External conference CFP proposals: `1` (`CS-002` — `Conference CFP (unassigned venue)`; `submitted_to_industry_publication = false`)

## Case Studies

### CS-001 — FinTech SaaS Control Plane

- Evidence class: `template_fixture_summary` (`consent.granted = false`)
- Organization type: SaaS (anonymized)
- Security delta: vulnerabilities 18 -> 7 (61.1% reduction)
- Ops delta: incident containment 140m -> 55m; deployments 3 -> 8 per week
- Migration timeline: 42 days
- Publication evidence: reviewed + website published (`https://franken-node.dev/case-studies/fintech-control-plane`)
- Venue evidence: `industry_publication` — `SRE Journal` (`submitted_to_industry_publication = true`, `submitted_to_conference_cfp = false`)

### CS-002 — Marketplace Platform

- Evidence class: `template_fixture_summary` (`consent.granted = false`)
- Organization type: Platform engineering org (anonymized)
- Security delta: vulnerabilities 23 -> 11 (52.2% reduction)
- Ops delta: incident containment 120m -> 50m; deployments 4 -> 9 per week
- Migration timeline: 35 days
- Publication evidence: reviewed + website published (`https://franken-node.dev/case-studies/marketplace-threat-model`)
- Venue evidence: `conference_cfp_proposal` — `Conference CFP (unassigned venue)` (`submitted_to_industry_publication = false`, `submitted_to_conference_cfp = true`)

### CS-003 — Healthcare Integration Team

- Evidence class: `template_fixture_summary` (`consent.granted = false`)
- Organization type: Enterprise integration team (anonymized)
- Security delta: vulnerabilities 9 -> 9 (no regression)
- Ops delta: incident containment 90m -> 48m; deployments 2 -> 5 per week
- Migration timeline: 28 days
- Publication evidence: reviewed + website published (`https://franken-node.dev/case-studies/healthcare-replay-adoption`)
- Venue evidence: `none` (`submitted_to_industry_publication = false`, `submitted_to_conference_cfp = false`)

## Data Sources

- Canonical case-study template registry: `artifacts/15/case_study_registry.json`
- Observed consented participant ledger: `artifacts/15/observed_adoption_records.json`
- Production operator outcome owner (`bd-tenx3.6`): `artifacts/adoption/ibd_production_use.json`
