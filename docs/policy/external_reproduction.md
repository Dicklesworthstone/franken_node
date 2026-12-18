# Policy: External Reproduction Playbook and Automation

**Bead:** bd-2pu
**Section:** 10.7 -- Conformance & Verification
**Effective:** 2026-02-20

## 1. Overview

This policy governs the external reproduction system for franken_node. External
reproduction enables independent parties to verify headline claims --
compatibility, security, and performance -- without insider knowledge, access
to internal CI systems, or proprietary tooling. The goal is full transparency:
any competent engineer with standard tools can confirm or refute every claim.

## 2. Playbook Format

### 2.1 Required Sections

Every reproduction playbook MUST contain the following five sections
(INV-ERP-COMPLETE):

| Section | Content |
|---------|---------|
| Environment Setup | OS requirements, toolchain installation, dependency list with pinned versions |
| Fixture Download | Where to get test fixtures, expected SHA-256 checksums, generation fallback |
| Benchmark Execution | Exact commands, expected duration, resource requirements |
| Result Comparison | Output interpretation, pass/fail criteria, acceptable variance ranges |
| Troubleshooting | Common issues and solutions for each supported platform |

### 2.2 Formatting Requirements

- Use Markdown with clear numbered steps.
- Every command must be copy-pasteable (no placeholders without default values).
- Pin the Rust channel from `rust-toolchain.toml` and runtime versions
  from the campaign in `docs/headline_claims.toml`.
- Resource requirements must include minimum values (CPU cores, RAM, disk space).

## 3. Automation Requirements

### 3.1 Entry Point

A single script (`scripts/reproduce.py`) serves as the automation entry point.
It MUST:

- Be executable with `python3 scripts/reproduce.py` from the repo root.
- Accept `--skip-install` to bypass dependency installation.
- Accept `--dry-run` to list all steps without executing them.
- Accept `--verbose` to print resolved command/status details for each claim.
- Accept `--yes` to skip interactive confirmation prompts.
- Produce structured JSON output when passed `--json`.
- Be idempotent for fixed measurement inputs. Write each execution into a
  fresh `--output-dir` to preserve prior results.

### 3.2 Execution Phases

The automation script executes in ordered phases:

1. **Environment Check**: Verify OS, toolchain versions, available resources.
   Emit ERP-003 if any version mismatches the pinned specification.
2. Verify each fixture against the selected commit and record its SHA-256.
   Emit ERP-004 on mismatch.
3. **Test Execution**: Run each verification suite referenced by headline
   claims. Capture per-claim results.
4. **Report Generation**: Assemble the reproduction report with environment
   fingerprint, per-claim results, overall verdict, timestamp, and duration.

### 3.2.1 Claim-to-Harness Mapping Contract

Each claim entry MUST resolve to an executable public check without relying on
claim-specific branching inside `scripts/reproduce.py`. The mapping contract is:

| Field | Meaning |
|-------|---------|
| `procedure_ref` | Public procedure or evidence-bundle path resolved before execution |
| `harness_kind` | Adapter used to run the claim (`procedure`, `cargo_test`, `cargo_bench`, `cli`, `python`) |
| `measurement_key` | Stable result field compared against `acceptance_threshold` |
| `evidence_kind` | Producer scope used to decide whether the result can support a headline |
| `inputs` | Tracked files resolved relative to the project root |

The automation layer performs: `claim registry -> mapping fields -> harness adapter -> structured result`.

If any mapping field is absent or contradictory, the claim is an execution
error. The script MUST surface that error explicitly; it MUST NOT synthesize a
passing result.

### 3.2.2 Harness Invocation Rules

- `procedure` uses the referenced public procedure as the source of truth and
  records the resolved procedure path in the report.
- `cargo_test` runs a named Rust test target and derives success/failure from
  the executed target plus any declared measurement extraction.
- `cargo_bench` runs the designated benchmark surface and records the measured
  metric named by `measurement_key`.
- `cli` executes a public CLI command, preferably one that emits JSON.
- `python` executes a public Python verification script with structured output.

### 3.3 Failure Handling

- If any phase fails, the script continues to subsequent phases but records
  the failure.
- In executed reports, ERROR takes precedence over FAIL, then INCOMPLETE
  when any claim lacks current evidence. Only a fully passing selection
  may return PASS. Release qualification requires the full selection.
- All failures are logged with the relevant event code (ERP-001 through
  ERP-004).

### 3.4 Structured Result Schema

The report schema MUST distinguish planning from evidence-bearing execution.

Top-level fields:

| Field | Meaning |
|-------|---------|
| `schema_version` | `erp-report.v3` for the current campaign |
| `campaign` | Profile, revisions, tool versions and source digests |
| `claim_filter` | One claim ID, or null for the full selection |
| `run_mode` | `plan` for `--dry-run`, `executed` for real verification |
| `verdict` | `PLANNED`, `PASS`, `INCOMPLETE`, `FAIL`, or `ERROR` |
| `execution_log` | Ordered structured events describing plan resolution, claim execution, and report emission |

Per-claim fields:

| Field | Meaning |
|-------|---------|
| `execution_state` | `planned`, `executed`, `skipped`, or `error` |
| `result_kind` | `not_run`, `pass`, `missing_evidence`, `fail`, or `error` |
| `procedure_result` | Observed threshold outcome. Structural, historical and module checks alone cannot qualify a headline. |
| `procedure_ref` | Resolved public procedure path |
| `harness_kind` | Adapter used for this claim |
| `measurement_key` | Stable metric key used for threshold comparison |
| `command` | Exact harness command line the automation resolved |
| `resolved_procedure_ref` | Repo-relative or absolute path to the procedure actually selected |
| `detail` | Human-readable explanation of planning, success, failure, or execution error |
| `measured_value` | Present only when execution actually occurred |

### 3.4.1 Detailed Execution Logging

Structured reports MUST carry an `execution_log` array with enough detail to
audit the distinction between planning and real execution:

- planning runs emit `claim_planned` events with the resolved command or an
  explicit mapping error
- executed runs emit `claim_execution_started` and
  `claim_execution_finished` events per claim
- completion events include the claim id, execution/result state, command,
  resolved procedure path, and the final detail string

Human-readable `--verbose` output mirrors that same information so operators
can inspect the resolved command, execution state, and failure detail without
opening the JSON report.

### 3.5 Dry-Run / Planning Semantics

`--dry-run` is allowed, but it is explicitly report-only:

- Top-level `run_mode` MUST be `plan`
- Top-level `verdict` MUST be `PLANNED`
- every claim MUST emit `execution_state = planned`
- every claim MUST emit `result_kind = not_run`
- planning output MUST NOT set or imply a passing verdict for an unexecuted claim

## 4. Environment Specification

### 4.1 Fingerprint Requirements (INV-ERP-ENVIRONMENT)

The environment fingerprint MUST capture:

| Field | Example |
|-------|---------|
| `os` | `Linux 6.17.0-14-generic x86_64` |
| `cpu` | `AMD EPYC 7R13 48-Core Processor` |
| `memory_gb` | `64` |
| `rust_version` | `rustc 1.100.0-nightly (bba531001 2026-09-20)` |
| `node_version` | `v26.15.0` |
| `bun_version` | `1.4.5` |
| `python_version` | `3.11.9` |
| `cargo_version` | `cargo 1.100.0-nightly (495c385d0 2026-09-16)` |

### 4.2 Supported Platforms

The playbook targets:

- Linux x86_64 (primary)
- macOS ARM64 (secondary)

Other platforms may work but are not covered by the playbook.

## 5. Seed Data Management

### 5.1 Fixture Provenance

Every fixture file used in reproduction MUST have:

- A documented source URL or generation script.
- A SHA-256 checksum recorded in the playbook.
- A size estimate.

### 5.2 Fixture Generation Fallback

The current campaign uses committed fixtures available offline in the
checkout. Any future fixture downloaded separately requires a deterministic
fallback that generates byte-identical files from documented seeds.

### 5.3 Checksum Verification

The automation script verifies checksums before using any fixture. On
mismatch, it emits ERP-004 and records the failure but continues with
remaining claims.

## 6. Headline Claims Registry

### 6.1 Format

The [headline claims registry](../headline_claims.toml) contains one
`[campaign]` table and eight distinct `[[claim]]` tables. For example,
HC-004 measures the boolean `overall_passed` against `overall_passed = true`.
The registry binds this observation to a structural procedure and requires
the installed `migrated_tree_and_rollback` probe. HC-002 requires
`card_signature_and_revocation`. HC-001 requires `api_floor_matrix` across
the complete pinned corpus. All three must pass their original checks
and their installed probes with matching build pins. Preserve the
per-claim `.runtime.json` observation alongside the procedure output.

### 6.2 Required Fields

Every claim entry MUST have all five fields: `claim_id`, `claim_text`,
`verification_method`, `acceptance_threshold`, `test_reference`.

### 6.3 Execution Mapping Fields

In addition to the core descriptive fields, every claim entry MUST carry:

- `procedure_ref` -- the public procedure or evidence-bundle path used by the harness
- `harness_kind` -- the adapter that executes the claim
- `measurement_key` -- the stable report field used for pass/fail comparison
- `inputs` and `evidence_kind` determine checked files and claim scope

These fields are what make claim-to-check mapping explicit rather than tribal
knowledge.

### 6.4 Categories

Claims are categorized as:

- `compatibility` -- behavioral equivalence with Node.js
- `security` -- security properties and hardening
- `performance` -- latency, throughput, resource usage
- `migration` -- migration pathway correctness
- `trust` -- supply chain trust and integrity

### 6.5 Coverage

Every headline claim made in project documentation (README, website, talks)
MUST have a corresponding entry in the registry. The verification script
checks this coverage.

## 7. CI Integration

### 7.1 Gate

The external reproduction verification script runs as a CI gate. The gate
checks:

- Playbook file exists and contains all 5 required sections.
- Claims registry is non-empty and well-formed.
- Automation script exists and is executable.
- All invariants hold.

### 7.2 Nightly Full Reproduction

The nightly /dsr job must run the full reproduction flow and archive
`reproduction_report.json` with its raw outputs, transcript and metrics.
Trend analysis compares the previous 30 days. The integrity gate can accept
an honest FAIL or INCOMPLETE report. A release must separately require
`reproduction_verdict = PASS` on all eight claims and independent evidence.

### 7.3 Release Gate

Before any release, a full external reproduction must pass with a clean
environment (fresh container, no cached artifacts).

## 8. Determinism (INV-ERP-DETERMINISM)

Given identical:
- Source code (same commit)
- Environment (same OS, toolchain, hardware class)
- Fixtures (same checksums)

The reproduction MUST produce an identical verdict. Non-determinism in any
claim's verification is a bug and must be resolved before the claim can be
included in the registry.

## 9. Event Codes

| Code | When Emitted | Severity |
|------|--------------|----------|
| ERP-001 | Playbook missing required section | ERROR |
| ERP-002 | Headline claim failed its threshold | ERROR |
| ERP-003 | Environment toolchain version mismatch | WARNING |
| ERP-004 | Fixture file absent or checksum mismatch | ERROR |

Planning runs reuse the same schema but must emit `PLANNED` / `not_run`
semantics instead of synthetic PASS results.

## 10. Revision History

| Date | Change |
|------|--------|
| 2026-02-20 | Initial policy created for bd-2pu. |
