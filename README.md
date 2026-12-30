# franken_node

<div align="center">
  <img src="docs/assets/franken_node_illustration.webp" alt="franken_node - trust-native JavaScript and TypeScript runtime platform">
</div>

<div align="center">

![Status](https://img.shields.io/badge/status-pre--1.0-yellow)
[![Verification & Releases](https://img.shields.io/badge/verification%20%26%20releases-%2Fdsr%20%2B%20RCH-0e8a16)](AGENTS.md)
[![Verifier SDK](https://img.shields.io/badge/verifier%20sdk-standalone%20crate-1f6feb)](sdk/verifier/Cargo.toml)
![Security](https://img.shields.io/badge/security-trust--native-1f6feb)
![Unsafe](https://img.shields.io/badge/unsafe-forbidden-success)
![Compatibility](https://img.shields.io/badge/compatibility-node%20%2B%20bun-5b3cc4)
![Test attributes](https://img.shields.io/badge/test%20attributes-5k%20integration%20%2B%2025k%20inline-blue)
![License](https://img.shields.io/badge/license-MIT%20%2B%20OpenAI%2FAnthropic%20Rider-lightgrey)
![Rust](https://img.shields.io/badge/rust-2024-orange)

</div>

`franken-node` is a **trust-native JavaScript/TypeScript runtime platform** for
extension-heavy systems. It pairs Node/Bun ecosystem velocity with deterministic
security controls, cryptographically-grounded trust operations, and replayable
incident forensics.

```bash
# One-line installer (Linux / macOS)
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_node/main/install.sh | bash
```

> [!IMPORTANT]
> **Status: pre-1.0.** The CLI surface and the on-the-wire JSON shapes
> (decision receipts, trust cards, replay verdicts, counterfactual reports,
> incident bundles) are stable and covered by golden tests. Internal Rust
> APIs and feature-gated modules may still break between versions. See
> [Stability](#stability) for the full breakdown.

---

## A concrete scenario

It's Tuesday. A transitive npm dependency in your build was published 14
days ago by a brand-new publisher whose username is 2 characters off a
popular library. The package's behavior has slowly drifted in the last
three minor releases.

Under your current stack: the typosquat scanner flags it tomorrow; your
package-lock pinned the new version yesterday; the egress check runs at
deploy time and sees nothing wrong because the malicious payload
activates after a 48-hour delay. By Friday you're paging the security
team.

Under `franken-node`:

- `trust scan --deep` reads the package's npm registry record and writes
  onto its trust card that the package was first published 14 days ago
  (new packages are raised to at least medium risk), plus a DGIS
  maintainer-fragility score (sole maintainer, no maintainers, no
  publish in over a year). A package name one edit away from a pinned
  popular package is raised to high risk. This happens **before the
  package is admitted**. The scan does not see publisher account age
  (npm does not publish it) or a look-alike publisher username.
- The same `--deep` scan scores behavior drift across the package's own
  recent releases: install hooks (`preinstall`/`install`/`postinstall`),
  native builds, installed executables and runtime dependencies, from the
  oldest of the last six stable releases up to the resolved one. The BPET
  camouflage detector flags a phase shift or gradual creep, which lands on
  the card as `camouflage_hints` and raises it to High at the profile's
  threshold (strict 0.5, balanced 0.67, legacy-risky 0.9). This is
  declared-manifest drift. Runtime behavior reaches the card only through
  collector-attested `trust observe` measurements.
- Under `strict`, `run` refuses a trusted dependency, and so the
  dependency never reaches the network, once the **revocation frontier**
  is more than 5 minutes old. Under `balanced` the same staleness is a
  preflight warning (1-hour window).
- If the malicious behavior had already executed, `incident bundle` +
  `incident replay` integrity-verify the recorded bundle. Runs recorded with
  `--capture-replay` also support `incident replay --execute` for native guest
  execution, a certified uncaught-exception prefix, or a finalized typed engine-stop prefix, using captured host-I/O
  and admitted process results when the capture contains native inputs.
  `incident counterfactual --model production --policy strict` checks how
  the strict profile would treat the recorded host requests.

Every gate above is a runtime default, not an external scanner. Each `run`
(including a preflight refusal) and each `trust revoke`/`quarantine`/`release`
and `fleet release` decision appends a signed, hash-chained entry to the
evidence ledger; other decisions (a trust-scan risk raise, for example) are
recorded on the trust card, not in the ledger. Native runs with a captured
package inventory also attach `receipt.package_attribution`. Its v2 report
retains module hashes and captured manifest identities, and links each host
effect (`seq`, `receipt_hash`, `effect_kind`, `outcome`) to known package
candidates. Builtin imports and filesystem targets are separate hints; the
engine does not yet supply a calling-module witness. See the
[package inventory contract](docs/TRUST_BEHAVIORAL_OBSERVATIONS.md#native-run-package-inventory)
for source provenance, candidate semantics, and per-package counters.
You can replay the entire scenario offline
against hermetic packuments (`trust scan --deep --offline-registry-dir`) via
`bash scripts/demo_readme_scenario.sh`.

<div align="center">
  <img src="docs/assets/operator_workflow_terminal.svg" alt="franken-node operator workflow: audit, trust scan, lockstep, quarantine, incident bundle, counterfactual">
</div>

---

## Who this README is for

| If you're a... | Start at |
|---|---|
| **Developer evaluating** for a new project | [TL;DR](#tldr) → [Quick Example](#quick-example) → [Comparison](#comparison) |
| **Operator deploying or running** the platform | [End-to-End Operator Workflow](#end-to-end-operator-workflow) → [Command Reference](#command-reference) → [Operational Runbooks](#operational-runbooks) → [Troubleshooting](#troubleshooting) |
| **Security auditor verifying claims** | [Trust-Native Primitives](#trust-native-primitives) → [Threat Model](#threat-model) → [Cryptographic Primitives](#cryptographic-primitives) → [Reproduction Playbook](#reproduction-playbook) → [Verifier SDK](#verifier-sdk) |
| **Architect making a build-vs-buy decision** | [Design Philosophy](#design-philosophy) → [The Trust Gradient](#the-trust-gradient) → [The Engine-Split Contract](#the-engine-split-contract) → [Limitations](#limitations) |
| **CI/SRE wiring it into pipelines** | [Integration Patterns](#integration-patterns) → [Structured Logging and Observability](#structured-logging-and-observability) → [Doctor Walkthrough](#doctor-walkthrough) |
| **Maintainer porting a package** | [Find the operation in source](#find-the-operation-in-source) → [Compare projects with Node and Bun](#compare-projects-with-node-and-bun) → [Follow a package through resolution](#follow-a-package-through-resolution) → [Compare installed packages offline](#compare-installed-packages-offline) |
| **On call after a failed run** | [Read a native parser refusal](#read-a-native-parser-refusal) → [Reconstruct an interrupted request](#reconstruct-an-interrupted-request) → [Inspect an inventory without repairing it](#inspect-an-inventory-without-repairing-it) |
| **Engine contributor measuring JavaScript behavior** | [Run a Test262 slice](#run-a-test262-slice) → [Interpret the case log](#interpret-the-case-log) → [The Close-Condition Oracle](#the-close-condition-oracle) |

---

## TL;DR

### The Problem

Node and Bun made rapid extension development frictionless, but the security
and operations layer never caught up. In production, teams stitch together:

- ad-hoc supply-chain scanners that scream and then get ignored
- revocation queries that run *after* a risky action ships
- incident review sessions that can never reproduce the original execution
- "permission" models that gate file access but not extension behavior
- migration spreadsheets between Node, Bun, and whatever-comes-next

Every layer is best-effort, weakly coupled, and indistinguishable from theater.

### The Solution

`franken-node` makes trust, migration, compatibility, and incident
replay part of the runtime contract, so JS/TS velocity comes with:

- **Revocation-first execution**: risky actions consult fresh trust state
  before they run, not after
- **Trust cards**: every extension carries provenance, behavior risk, audit
  history, and a camouflage assessment
- **Deterministic incident replay**: a high-severity incident exports as a
  signed bundle whose recorded evidence any operator (or the standalone
  verifier SDK) can integrity-verify, step-inspect (`--inspect-steps` / `--step`
  via `replay::time_travel_engine`), re-execute natively against captured module
  capsules (`--execute` via `ops::native_replay`), and run policy
  counterfactuals against. Default replay verifies the recorded sequence;
  `--execute` performs native guest re-execution from authenticated captures.
- **Migration autopilot**: audit → rewrite → validate → rollout, with
  unsigned JSON rollback plans (not Ed25519-signed). Under default `strict` and
  `balanced` profiles (`require_lockstep_validation=true`), `migrate validate`
  executes three-runtime Node/Bun/native behavioral comparison (`--static-only`
  runs static scope only; `verify lockstep` also runs standalone comparison).
- **Fleet quarantine control plane**: quarantine, release, and reconcile
  with signed decision receipts. By default over the local durable store
  (`transport=file`, `live_control_plane=false`); with `fleet serve` on a
  coordinator and `[fleet] control_plane_url` on every node, the same
  commands run as a live multi-node control plane over authenticated HTTP
  (`transport=http`, `live_control_plane=true`)
- **Verifier SDK**: independent third parties can validate receipts,
  bundles, and the honesty manifest without trusting the producing
  runtime. `bench run` reports are SHA256 `provenance_hash` documents,
  not Ed25519-signed SDK attestations.

### Why use franken-node?

| Capability | What you get |
|---|---|
| Trust cards | Per-extension provenance, risk score, audit history, camouflage assessment, revocation state |
| Revocation freshness gates | Risky and dangerous actions fail closed when trust state is stale |
| Deterministic incident replay | Signed bundles with timeline, evidence, policy decisions; default replay verifies the recorded sequence. Opt-in native capture supports guest re-execution and certified uncaught-exception prefixes, failing closed on mismatch. |
| Counterfactual simulator | Re-evaluate the recorded incident decision trace under a different policy mode and inspect the diff |
| Migration autopilot | Audit, rewrite, validate, and rollout. `--emit-rollback` is unsigned JSON (not Ed25519-signed); default `strict`/`balanced` `migrate validate` runs three-runtime Node/Bun/native comparison (`--static-only` skips execution) |
| Compatibility oracle | Lockstep vs Node (spec) plus Bun as a second reference; matching only Bun stays fail |
| Fleet quarantine control plane | Quarantine, reconcile, release with signed decision receipts; local file transport by default, or a live HTTP coordinator (`fleet serve`) shared by every node |
| Signed extension registry | Ed25519-signed artifacts, provenance enforcement, assurance levels |
| Remote capability tokens | Scope-bound, single-use-optional Ed25519 capability tokens with audience binding |
| Verifier SDK | Independent verification of receipts, bundles, and the honesty manifest (not Ed25519-signed `bench run` reports) |
| Operator doctor | Workspace-pressure analyzer, close-condition receipts, evidence-readiness from `--input` snapshots (not a live broker) |
| Proof pipeline | VEF receipts; `proofs queue status` and `proofs workers restart` inspect snapshots / emit restart-request artifacts (not a live broker) |
| Safe-mode lifecycle | Persisted directory-scoped state blocks new application runs; repeated native engine panics enter safe mode automatically, with explicit recovery and retained crash identities (unsigned operator JSON) |
| No unsafe code | `#![forbid(unsafe_code)]` in both `lib.rs` and `main.rs` |

---

## Quick Example

```bash
# 1) Install current main (GitHub Latest can lag; see Installation)
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_node/main/install.sh | bash -s -- --method source --node-ref main --engine-ref main

# 2) Bootstrap policy and workspace metadata
franken-node init --profile balanced --scan

# 3) Audit a Node/Bun project for migration risk
franken-node migrate audit ./my-app --format json --out migration-audit.json

# 4) Apply transforms with rollback artifact
franken-node migrate rewrite ./my-app --apply --emit-rollback ./rollback-plan.json

# 5) Compare default Bun+franken dyad (not L1 Node spec)
franken-node verify lockstep ./my-app --runtimes bun,franken-node --emit-fixtures

# 6) Seed trust cards from package.json + lockfile
franken-node trust scan ./my-app --deep --audit

# 7) Run under policy-governed runtime controls
franken-node run ./my-app --policy strict

# 8) Diagnose environment and policy setup
franken-node doctor --verbose --json

# 9) Export and replay a high-severity incident, then run a counterfactual
franken-node incident bundle \
    --id INC-2026-0007 \
    --evidence-path ./incidents/INC-2026-0007/evidence.v1.json \
    --verify
franken-node incident replay   --bundle ./INC-2026-0007.fnbundle --trusted-public-key ./keys/replay-trust-anchor.pub
franken-node incident counterfactual \
    --bundle ./INC-2026-0007.fnbundle \
    --trusted-public-key ./keys/replay-trust-anchor.pub \
    --model synthetic --policy strict

# 10) Inspect fleet posture across a zone
franken-node fleet status --zone prod-us-east --verbose --json
```

### First safe workload (current source)

The one-line installer without `--method source` can install a stale GitHub
Latest tag that cannot `run` JS. After a source install (or `cargo run -p
frankenengine-node`):

```bash
mkdir -p /tmp/fn-first-run && cd /tmp/fn-first-run
franken-node init --profile balanced --json --out-dir .
printf '%s\n' 'console.log("hello-from-engine");' > hello.js
franken-node run ./hello.js --policy balanced
```

That path is what `default_run_executes_fixture_js_through_embedded_engine_without_degraded_fallback`
proves. Do not set `FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK`. Do not wrap
Node as `run`.

---

## Charter

See the [Product Charter](docs/PRODUCT_CHARTER.md) for scope boundaries,
governance model, and decision rules. The charter is the authoritative
reference for what franken_node is, what it is not, and how direction changes
are authorized. The engine-side counterpart lives in
[`/dp/franken_engine`](https://github.com/Dicklesworthstone/franken_engine);
this repository is the **product layer** on top of that substrate.

---

## Design Philosophy

1. **Compatibility is a wedge, not the destination.**
   franken-node chases practical Node/Bun migration first, then pushes beyond
   the baseline runtimes with trust-native behavior that incumbent runtimes
   cannot retrofit.
2. **Security controls are operational, not decorative.**
   Policy gates, revocation checks, and quarantine paths are runtime defaults
   with measurable behavior, not advisory dashboards.
3. **Claims require evidence.**
   Benchmark, resilience, and security statements map to reproducible
   artifacts and a verifier SDK that runs outside the runtime that produced
   them.
4. **Determinism drives incident quality.**
   Replay and forensics depend on stable event ordering, stable schemas, and
   explicit control contracts. Schema versions are pinned and registered.
5. **Performance optimization preserves semantics.**
   Hot-path work is accepted only with conformance evidence and bounded
   tail-latency impact. Benchmarks live alongside the code they validate.

---

## Comparison

| Area | franken-node | Node.js | Bun | Deno |
|---|---|---|---|---|
| Per-extension trust cards | **Built-in** | External tooling | External tooling | External tooling |
| Revocation-aware execution gates | **Built-in** | Not native | Not native | Not native |
| Deterministic incident replay bundles | **Built-in** | Not native | Not native | Not native |
| Counterfactual policy simulation | **Built-in** | N/A | N/A | N/A |
| Compatibility divergence receipts | **Built-in** | N/A | N/A | N/A |
| Migration autopilot pipeline | **Built-in** | External scripts | External scripts | External scripts |
| Fleet quarantine log (file transport) | **Built-in local** | External platform | External platform | External platform |
| Signed extension registry | **Built-in** | npm (signature optional) | bunx (no enforcement) | deno.land (URL trust only) |
| Threshold-signature verification | **Built-in** | Not native | Not native | Not native |
| Verifier SDK for public claims | **Built-in** | N/A | N/A | N/A |
| Operator doctor + workspace pressure | **Built-in** | N/A | N/A | N/A |
| Permission model | Policy profiles + trust gates | None | None | Permission flags |
| Runtime memory safety | `forbid(unsafe_code)` Rust | C++ engine | Zig/JSC | Rust + V8 |

---

## Installation

> [!IMPORTANT]
> This repository depends on sibling engine crates from
> [`franken_engine`](https://github.com/Dicklesworthstone/franken_engine)
> via the [Engine Split Contract](docs/ENGINE_SPLIT_CONTRACT.md). Source
> builds require both repositories checked out side-by-side. The one-line
> installer side-steps this by shipping prebuilt binaries.

### Option 1: One-line installer (recommended)

**Linux / macOS:**

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_node/main/install.sh | bash
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Dicklesworthstone/franken_node/main/install.ps1 | iex
```

The installer tries the latest GitHub **release tag** first. As of 2026-10-21,
Latest is [v0.2.0](https://github.com/Dicklesworthstone/franken_node/releases/tag/v0.2.0),
published 2026-10-04 with Linux x86_64, macOS arm64 and Windows x86_64 assets.
Its macOS binary executes native guest JavaScript, but it predates newer
commands such as `run --capture-replay` and `fleet serve`. A release tag can lag
`main` substantially. For current source behavior:

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/franken_node/main/install.sh | bash -s -- --method source --node-ref main --engine-ref main
```

A checksum-verified release asset is used when you pass `--method release` or
`--version vX.Y.Z`. Asset availability does not establish that the release
implements every current README surface. Check the installed `--version` and
command help before relying on newer behavior. Pass `--help` (bash) / `-EasyMode`
(PowerShell adds the dir to PATH) for options.

Child-process spawning is not enabled by any runtime profile. Profile-governed
`run` also rejects external Node/Bun runtimes because they cannot enforce the
engine capability contract. Profile-governed execution requires a build with
the embedded `engine` feature; an arbitrary external `--engine-bin` is never
trusted by name alone. Use the explicit lockstep or compatibility-corpus tools
for comparative execution. On Linux, an operator who intends to opt in may
pass `--enable-process-spawn`; the installer
then requires the installed binary's bounded Bubblewrap readiness probe to
pass. The installer does not install or configure Bubblewrap. Install the
distribution package first (for example, `sudo apt install bubblewrap`), then
verify it explicitly:

```bash
franken-node doctor process-spawn-readiness --json
```

macOS and Windows fail closed for this opt-in because the current containment
contract requires Linux PID and user namespaces. Normal installations do not
probe Bubblewrap and are unaffected.

> [!NOTE]
> Homebrew is not currently published for `franken-node`; the public
> `Dicklesworthstone/homebrew-tap` repository does not yet ship a
> `franken-node` formula. Use the installer above or build from source.

### Option 2: Build from source (split-repo layout required)

```bash
# Start in a fresh parent directory; the bootstrap preserves existing checkouts.
git clone https://github.com/Dicklesworthstone/franken_node.git

cd franken_node
bash scripts/bootstrap_source.sh --workspace "$PWD" --engine-ref main \
  --receipt ../franken-node-source-inputs.tsv
cargo build --release -p frankenengine-node
./target/release/franken-node --version
```

Expected local layout:

```text
<parent>/
  franken_engine/
  franken_node/
  frankentui/
  fastapi_rust/
  sqlmodel_rust/
```

The bootstrap materializes all four sibling path dependencies. Supporting
revisions come from `packaging/source-siblings.tsv`; `--engine-ref` selects the
engine and the new receipt records its resolved commit. Supply an immutable
engine commit for a reproducible source selection. Existing siblings must be
clean and match the requested commits; the bootstrap refuses to reset or replace
them. The receipt records source inputs, not a successful build or qualification.

The Cargo workspace package is named `frankenengine-node`; the produced
binary is named `franken-node`. `rust-toolchain.toml` selects
`nightly-2026-09-21` with clippy and rustfmt. The pinned published
`fsqlite-pager 0.1.19` dependency requires nightly intrinsics on x86_64;
stable Rust fails with E0554. This is a compiler requirement, not a
completed source-build qualification. The workspace uses Rust 2024 and
forbids unsafe code.

### Option 3: Verify a release archive

```bash
franken-node verify release ./release-dir --key-dir ./trusted-public-keys
```

> [!WARNING]
> `verify release` is fail-closed and accepts no built-in trust roots.
> You must point `--key-dir` at a directory of public keys you trust;
> without it, verification refuses to proceed.

---

## Quick Start

1. **Create a default config:**
   ```bash
   franken-node init --profile balanced --scan
   ```
2. **Audit an existing project:**
   ```bash
   franken-node migrate audit ./my-app --format json --out migration-audit.json
   ```
3. **Seed trust cards from your dependency graph, then record a fresh
   revocation frontier:**
   ```bash
   franken-node trust scan ./my-app --deep --audit
   franken-node trust sync --force
   ```
   `--deep`/`--audit` and `trust sync` fetch registry and OSV data through
   a scoped remote capability. `init` provisions it: a signing key at
   `.franken-node/keys/remotecap-signing.key` (mode 0600) and a 90-day token
   at `.franken-node/remotecap/trust-scan-token.json` whose only scope is
   network egress to `registry.npmjs.org`, `api.deps.dev` and the OSV query
   endpoint. Re-running `init` renews an expired token and refreshes the
   signature after a key change. A token revoked with `remotecap revoke
   --token-file` stays revoked across initialization. `FRANKEN_NODE_REMOTECAP_KEY` and
   `FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN` override both. Without a
   token the scan fails closed.
   Under `strict`, `run` admits a tracked dependency only if the recorded
   frontier is under 5 minutes old; `balanced` warns once it is over an hour
   old or missing.
4. **Compare the default Bun+franken dyad (not the L1 Node spec):**
   ```bash
   franken-node verify lockstep ./my-app --runtimes bun,franken-node
   ```
   Matching only Bun stays fail. Corpus L1 requires real Node as spec.
5. **Run in policy-governed mode:**
   ```bash
   franken-node run ./my-app --policy strict
   ```
6. **Inspect trust and fleet state:**
   ```bash
   franken-node trust list --risk high
   franken-node fleet status --json   # local store, or the live coordinator when configured
   franken-node incident list --severity high
   ```
7. **Diagnose environment health:**
   ```bash
   franken-node doctor --verbose
   franken-node doctor workspace-pressure
   ```

---

## Use Cases

| Scenario | Why franken-node fits |
|---|---|
| **Regulated SaaS deploying third-party extensions** | Trust cards + revocation freshness gates + signed registry give a continuous audit trail of which artifacts ran at which version with what attestations. The verifier SDK lets external auditors validate claims without trusting the operator. |
| **Multi-region operator with quarantine SLA** | One node runs `franken-node fleet serve`; every other node points `[fleet] control_plane_url` at it. `trust quarantine` on any node reaches every agent over authenticated HTTP, heartbeats are stamped on the coordinator's clock, and `fleet reconcile` waits on real multi-node convergence. Without a coordinator the same commands use the local file transport. |
| **Migration from legacy Node to a hardened runtime** | `migrate audit` → `migrate rewrite --apply --emit-rollback` → `migrate validate` / `verify lockstep` is an end-to-end pipeline. `--emit-rollback` writes unsigned JSON (not Ed25519-signed); under default `strict`/`balanced` profiles (`require_lockstep_validation=true`), `migrate validate` runs three-runtime Node/Bun/native behavioral comparison (`--static-only` limits it to static checks; `verify lockstep` runs standalone comparison). |
| **Post-incident counterfactual analysis** | `incident bundle --verify` exports a signed snapshot. For a captured run, `incident counterfactual --model production --policy strict` compares the recorded host requests under strict policy. |
| **Public claim verification** | `frankenengine-verifier-sdk` runs outside the producing runtime. Third parties verify receipts, capsules, and counterfactuals without trusting franken-node's own logs. |
| **Operator triage under disk / build pressure** | `doctor workspace-pressure` analyzes disk, memory, RCH queue depth, and build-fleet state, routes through balanced/conservative/permissive policy, and emits recommended actions. |
| **Long-running fleet agent on edge nodes** | `fleet agent --zone <z> --poll-interval-secs <n>` pulls actions from the coordinator (or the local file-transport log when none is configured), applies them to the node's own trust-card registry with bounded retries, and pushes a heartbeat each cycle. |
| **Compliance archival** | The evidence ledger is append-only, signature-chained, and witness-traced. Incident bundles plus the registry's signed publish records produce a defensible chain of custody. |

---

## End-to-End Operator Workflow

Concrete narrative: a platform team taking a moderately-sized Node application
through adoption, rollout, and a real incident.

### Day 0 — Adoption

```bash
# Bootstrap policy + workspace metadata + dependency trust scan
franken-node init --profile balanced --scan
```

This writes `franken_node.toml`, creates `.franken-node/state/` for durable
state, and runs a baseline `trust scan` against `package.json`. The scan
populates trust cards keyed by `npm:<scope>/<name>@<version>` with publisher
identity, publication date, dependent counts, and any OSV vulnerability
hits.

### Day 1 — Migration assessment

```bash
franken-node migrate audit ./app --format json --out audit.json
franken-node migrate-report ./app --format html --output report.html
```

`migrate audit` produces a SARIF-compatible findings file plus a
deterministic JSON inventory. `migrate-report` produces a single-document
operator-facing assessment suitable for review by stakeholders outside the
runtime team.

### Day 2 — Apply transforms, validate

```bash
franken-node migrate rewrite ./app --apply --emit-rollback rollback.json
franken-node verify lockstep ./app --runtimes bun,franken-node --emit-fixtures
```

`--emit-rollback` writes an unsigned JSON `MigrationRollbackPlan`
(original/rewritten file contents; not Ed25519-signed). Restore from that
plan and/or `.migrate-backup/` snapshots. `verify lockstep` defaults
to the Bun+franken dyad and records divergence receipts; that dyad is not
the L1 spec. Matching only Bun stays fail. On hosts with real Node.js, pass
`--runtimes node,bun,franken-node` — Node is then the spec. Material
behavioral deltas fail closed.

#### Compare what an application leaves on disk

Two entry points can print the same answer and write different files.
For example, a package can declare both `main` and `module`. In a directory
comparison Bun can select `module` while Node and native execution use
`main`. If both branches print `42`, the terminal output tells you little
about the report that the next build step will read.

The default `verify lockstep` runs the legs in place. They share the
caller's working directory and can see each other's writes. For trusted
projects on Linux, run the following from the directory containing the
project configuration. The report goes outside the captured tree.

```bash
evidence="$(mktemp -d)"
franken-node verify lockstep . --runtimes node,bun,franken-node \
  --compare-filesystem --json > "$evidence/lockstep.json"
jq '{verdict, error, input: .workspace.input_sha256,
     changes: (.workspace.deltas // {} | map_values({changed_paths, sha256, changes}))}' \
  "$evidence/lockstep.json"
```

Use a file such as `index.cjs` in the same directory to compare that
entry directly. If the file passes and the directory diverges, check the
package entry selection first. Repeat `--conditions NAME` for any package
conditions the application needs. A reference-only pair can help isolate
a disagreement between Node and Bun.

Each runtime starts from a fresh private copy of one captured project.
The harness stages one copy at a time, keeps the original operator controls
in force and checks the project digest again after execution. It compares
stdout and stderr as separate length-prefixed byte strings, followed by
the normal exit code and a digest of the persistent file changes.
Separating the two streams catches a program that redirects a diagnostic
from stderr to stdout. Comparing final file states lets two implementations
use different system calls to produce the same result.

The observer walks the sorted union of paths before and after each run.
It distinguishes creation, modification and removal, including changes
to file type, mode, size, content or symbolic link text. The digest covers
every change. `changes` lists the first 20 and `details_truncated` tells
you when there are more. An output symlink is measured by its target text
without opening the destination. Git metadata and the root `.franken-node`
state directory are excluded from the delta. Transient files, writes
outside the copy and network activity are outside this comparison.
Private copies provide **no OS sandbox**. Use trusted inputs and treat
reports as sensitive because they can include source and console bytes.

The capture limit is 50,000 entries and 256 MiB of input data. An
unsupported runtime, an unsafe input link or an incomplete observation
stops comparison. A completed mismatch exits nonzero with a blocking
verdict. Add `--emit-fixtures` to retain the invocation and delta evidence
under `fixtures/lockstep` in the original project. That explicit export
becomes part of subsequent captures.

##### Compare a build that needs to write

For a build that writes `report.txt` and publishes assets under an
existing `dist/`, add `--grant-output report.txt --grant-output-root dist`
to the staged comparison. The native leg receives both options. Node
and Bun get their own copies of the inputs and their usual host access.
The [publication example](#publish-a-file-and-an-asset-tree-in-one-invocation)
below runs this comparison before touching any real build outputs.

Read `workspace.requested_native_outputs` alongside the three deltas.
Its `files` and `roots` arrays describe the operator's request. The
input digest identifies the captured tree, so two runs can have the
same input digest and different permissions. A divergence fixture
retains the flags in `input.args` and the workspace in
`expected_output.workspace`. Keep both when reproducing a mismatch.

The command refuses grant options for in-place comparisons and for
reference-only comparisons. A native policy refusal can stop execution
before the harness has comparable guest results. In that case the JSON
error has no workspace verdict. A completed comparison with differing
results yields `BlockRelease`. Check which happened before interpreting
a nonzero exit.

### Day 5 — Pre-production validation

```bash
franken-node verify recovery-runbook --readiness-input broker-snapshot.json --json
franken-node doctor --verbose --json
franken-node ops validation-readiness --input broker-snapshot.json --json
```

`ops validation-readiness` and `verify recovery-runbook` inspect
`--input` / `--readiness-input` snapshots (`live_broker=false`); they
do not start a live broker. If any recorded precondition is stale, the
recovery runbook names which gates need to be re-run.

### Day 7 — Production rollout

```bash
franken-node run ./app --policy balanced
```

Run `franken-node verify lockstep ./app --runtimes bun,franken-node` as a
separate comparative dyad (not the L1 Node spec; matching only Bun stays
fail) before profile-governed execution. `run` never launches an external
reference runtime.

### Day 21 — Incident

A high-severity alert fires; a transitive npm dependency was revoked
upstream due to a typosquatting attack. The revocation freshness gate
catches it on the next risky action and quarantines the node.

```bash
# Containment
franken-node fleet status --json --verbose
franken-node trust quarantine --artifact sha256:abc...

# Forensics
franken-node incident list --severity high
franken-node incident bundle --id INC-2026-0042 --verify
franken-node incident replay --bundle INC-2026-0042.fnbundle \
    --trusted-public-key keys/replay-trust-anchor.pub

# Compare recorded host requests from a captured run under strict policy.
franken-node incident counterfactual --bundle INC-2026-0042.fnbundle \
    --trusted-public-key keys/replay-trust-anchor.pub \
    --trusted-run-public-key keys/run-receipt.pub \
    --trusted-runtime-public-key keys/runtime-root.pub \
    --model production --policy strict --json
```

Select the exporter, original run and runtime public keys independently.
The profile comparison keeps the recorded file scope, environment name
policy, publisher limits and individual refusals fixed. It cannot predict
requests the guest never made. A decision after the first change is marked
`path_assumed` because the guest may take a different path.

Check `counterfactual.metadata.invocation_event_codes` for
`HOST_POLICY_VERIFIED` or `HOST_POLICY_ASSUMED`. Without both original
authorities, or with an older receipt missing the installed policy, the
comparison is advisory and cannot be promoted. Ambiguous changes can be
refused. The default `--model synthetic` compares risk scores. Use
`--model native --deny-capability fs_write` with the three trusted keys and
no `--policy` to test removing write authority from a supported native capture.

If native inputs are missing, inspect the signed trace with `incident replay`
and the same bundle and keys, omitting `--execute`. Check for writes before
considering a retry. A fresh run may repeat effects and cannot recover the
original execution. A profile comparison changes no live configuration.

#### Re-execute captured native JavaScript

Opt in when recording a run to retain its bounded module source graph,
execution settings, arguments, and raw host-I/O and admitted process results
in the signed run record. `--capture-replay` freezes supported module routes
before guest execution by default, so imported sources remain available when
the original project changes or disappears. Unsupported or oversized source
closures fail before guest effects. The complete capture is limited to 4 MiB
and may contain application secrets.

```bash
franken-node init --profile balanced --out-dir .
franken-node run app.js --capture-replay --json > run.json

# Read receipt.receipt_id from run.json, including when the guest threw.
franken-node incident capture --from-run RUN_RECEIPT_ID --json
# Use incident_id from that capture result.
franken-node incident bundle --id INCIDENT_ID --verify
franken-node incident replay --bundle INCIDENT_ID.fnbundle --execute \
    --trusted-public-key .franken-node/keys/receipt-signing.pub --json
```

For ordinary runs and supervised deployments, enable capture persistently in
`franken_node.toml` instead of adding a flag to every launch:

```toml
[runtime]
capture_replay = true
```

The same opt-in is available as `FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY=true`.
File, selected profile, and environment settings follow the normal configuration
precedence; admitted deployment configurations use their pinned file bytes and
ignore ambient overrides. The default remains disabled. An explicit
`--capture-replay` enables capture even when configuration selects false.
Persistent capture has the same size, source-mode, privacy, and replay-scope
limits as the flag. It cannot reconstruct replay inputs for earlier runs.

Replay authenticates the bundle before executing its captured source through
the native engine. It consumes the exact recorded host requests and responses;
it does not repeat filesystem writes, network requests, or child processes.
The original source and input files may be missing or changed. An unused transcript suffix,
an unexpected request, or a different result fails verification.

Run-derived exports also carry the exact original signed run record. An
exporter can sign the incident with a different key without replacing that
original authority. To require both signatures and bind the incident's receipt,
effect ledger, native capture and outcome to the original statement:

```bash
franken-node incident replay --bundle INCIDENT_ID.fnbundle --execute \
    --trusted-public-key keys/bundle-exporter.pub \
    --trusted-run-public-key keys/original-run-authority.pub --json
```

The original run key is supplied independently; a key embedded in the bundle
cannot establish trust. A missing proof, wrong original signer or inconsistent
run binding fails before guest execution. Successful JSON reports
`run_origin_verified: true` and the authenticated receipt identity. The same
portable verification is available in the [verifier SDK and its Python,
JavaScript and TypeScript bindings](sdk/verifier/RUN_ORIGIN.md), without the
original project or private keys. This verifies the original receipt authority's
statement; independent engine-session certification and guest re-execution
remain separate checks. Historical managed captures require their original
authenticated run record when first exported with this proof.

For a completed run recorded with `--frozen-modules --capture-replay`, require
both guest execution and its captured control-policy decisions to match:

```bash
franken-node incident replay --bundle INCIDENT_ID.fnbundle \
    --execute --require-policy-equivalence \
    --trusted-public-key keys/bundle-exporter.pub \
    --trusted-run-public-key keys/original-run-authority.pub \
    --trusted-runtime-public-key keys/product-runtime-root.pub --json
```

Supply all three trust anchors independently. This mode authenticates the
original runtime session and effect ledger before execution, then reports
`verification_scope: guest_execution_and_policy`. Missing frozen sources,
unavailable or different policy decisions, and any failed or incomplete guest
comparison produce a nonmatching verdict and a nonzero exit. It compares the
captured control decisions; it does not certify unrecorded scheduler state or
provide stepwise time travel. Ordinary `--execute` retains its guest-only scope.

| Replay mode | Verified result |
|---|---|
| Default, `replay_kind: recorded_trace` | Signature, bundle integrity, and the recorded decision sequence. |
| `--execute`, `verification_scope: guest_execution` | Fresh guest output, value, IR3/IR4 witness, instruction count, nondeterminism trace, lane, exit code, host-I/O transcript, and the global effect journal when process authority was admitted. |
| `--execute --require-policy-equivalence`, `verification_scope: guest_execution_and_policy` | All completed guest comparisons plus matching captured control-policy decisions and frozen module sources, after independent run and runtime-origin authentication. Failure prefixes cannot satisfy this scope. |
| `--execute`, `verification_scope: guest_failure_prefix` | The same uncaught exception, console output, execution trace identity, finalized host-I/O prefix, and any captured global process/I/O journal. Completed-witness, instruction-count, nondeterminism, lane, exit-code, and policy comparisons remain `null`. |

A captured exception leaves the original `run` failed with exit status 1 and
its original error and output. A later replay exits successfully when it
reproduces that failure. Runs without host effects receive a completion or
failure timeline event, without inventing an effect receipt.

Strict and balanced runs with a valid signed child-process admission can now
capture process replay. The worker retains bounded exact request preparation,
including policy-owned executable and shell aliases, plus the global ordering
of filesystem, network, and process outcomes. Replay uses those captured inputs
with an inert process provider and an expired process authority; it does not
reopen executables, consult the current process policy, or launch a child.
An unknown preparation, conflicting capture, reordered effect, or unconsumed
journal suffix cannot produce a successful replay verdict, including when the
guest catches the immediate error. A request refused before journal admission
may lack replayable preparation and consequently fail replay verification.

Child-process admissions bind the complete resolved configuration. Set
`runtime.frozen_modules = true` before signing an admission for source-graph
capture, or explicitly set it to `false` for entry-only capture. A token signed
with an unspecified source mode cannot authorize the newly resolved frozen
configuration; it must be issued for that configuration before execution.

Process capture uses the engine's conservative `Unknown` exception provenance
in the original execution as well as replay. This can restrict flows that an
ordinary run would allow; it keeps the actual original and replay witnesses
comparable without making replay data more trusted or waiving any comparison.
Preparation is limited to 4,096
unique entries and 2 MiB within the overall 4 MiB capture limit.

`--capture-replay` retains the bounded source capsule, graph pins and original
prepared entry binding unless configuration explicitly sets
`runtime.frozen_modules = false`. That opt-out produces an entry-only capture
and disables runtime module loading during replay; `--frozen-modules` overrides
the opt-out. Replay restores only the captured resolver, retaining the original
capability restrictions without reading or extracting the original project.
Native qualification of this multi-file path is still pending; see the
[execution TODO](docs/progress/REALITY_CHECK_AND_BRIDGE_PLAN.md#offline-npm-and-native-build-execution--2026-10-22).
The capture envelope is now `franken-node/native-replay-capture/v3`; historical v2 captures
are refused rather than treated as authenticating newly added fields.
Ambient environment authority, timeouts, interrupted sessions, and uncertified
engine failures remain outside this replay scope. In the default guest-only scope,
`decisions_match` remains informational. Without frozen sources, withholding
module authority changes the capability population used by Bayesian policy
evaluation; neither path's guest verdict certifies original policy decisions.
`--execute` requires a Linux build with the `engine` feature. Native replay runs
in a supervised child of the currently running executable, with a default
30-second deadline. Set `--timeout-ms 60000` to allow a minute; accepted budgets
are 1 through 300,000 milliseconds. The budget includes worker startup,
execution, and protocol draining. A timeout, abort, excess output, incomplete
response, or failed child exit refuses verification and cannot produce a
successful replay verdict. Cleanup kills and reaps the owned worker process
group. The worker still consumes only captured inputs and recorded host effects;
it does not repeat the original filesystem writes or process launches.

### Day 22 — Release

```bash
franken-node fleet release --incident INC-2026-0042 --json
```

`fleet release` lifts quarantine with a signed receipt and waits for
convergence of the configured fleet store: the local file transport
(`live_control_plane=false`), or every node heartbeating into a `fleet
serve` coordinator (`live_control_plane=true`). `franken-node fleet
reconcile` confirms that catch-up; `franken-node fleet status --verbose`
shows the per-node application of the release.

### Quarterly — Public claim verification

```bash
# Independent third party, with their own trust anchors
franken-node verify release ./release-dir --key-dir ./auditor-trust-roots
franken-node bench run --scenario runtime-startup --output bench.json
```

Auditors use `frankenengine-verifier-sdk` to recompute receipts and verify
capsule integrity without trusting the runtime that produced them. A
`bench run` report is a SHA256 `provenance_hash` document, not an
Ed25519-signed SDK attestation; the SDK does not independently attest
benchmark claims.

---

## Stability

`franken-node` is pre-1.0. The contract surface is split into three
stability bands:

| Surface | Stability | Notes |
|---|---|---|
| CLI command shape (`franken-node …` subcommands, flags, exit codes) | **Stable** | Removals and breaking flag changes land as a deliberate deprecation with a CHANGELOG entry. Downstream tests assert this surface in `cli_subcommand_goldens.rs`. |
| On-the-wire JSON shapes (decision receipts, trust cards, replay verdicts, counterfactual reports, incident bundles, structured-log events) | **Stable** | Every shape has a `schema_version` and goldens under `tests/golden/`. Schema bumps are explicit and registered in `schema_versions.rs`. |
| Internal Rust APIs (everything under `crates/franken-node/src/`) | **In flux** | Module names, struct fields, and feature-gated surfaces may change between versions. Pin a specific commit when depending. |
| External verifier SDK (`frankenengine-verifier-sdk` at `sdk/verifier/`) | **Stabilizing** | Smaller, intentionally narrower than the product crate; intended to be the long-lived audit interface. |

Anything not yet documented here, expect movement. The headline claims
("trust-native runtime", "deterministic replay", "fail-closed gates")
are backed by code today; the goal of pre-1.0 is to finalize ergonomics
and dependency hygiene, not to retract the security commitments.

---

## Runtime Profiles

`--profile <name>` (or `FRANKEN_NODE_PROFILE`) selects the **runtime policy
profile**, not the packaging profile:

| Profile | When to use | Behavior |
|---|---|---|
| `strict` | High-assurance environments, regulated workloads, post-incident lockdowns | Maximum trust-card freshness requirements, revocation gates on all risky actions, all divergence emits receipts, `migration.require_lockstep_validation=true` (runtime migration validation requires captured Node/Bun/native agreement; doctor WARNs when disabled) |
| `balanced` | Default for most teams | Reasonable freshness windows, revocation gates on risky and dangerous classes, captured Node/Bun/native agreement required for runtime migration validation |
| `legacy-risky` | Constrained migration windows on legacy codebases | Permits insecure compatibility behaviors when explicitly enabled by policy. Not a long-term mode. |

To run a command shipped by a local npm package, select the package directory
and the exact command name, for example
`franken-node run ./tools/formatter --package-bin format -- --version`.
The runtime reads the package's `bin` map or its single-string shorthand
(using the unscoped package name), keeps that directory as the project root,
and rechecks the manifest and selected file at execution admission. A missing
command or file is an error. Signed registry artifacts supply their own entrypoint.

Native execution also applies the following independent resource limits:

| Profile | Instructions per `run` | Source bytes per module | Tokens per module | Parser recursion depth |
|---|---:|---:|---:|---:|
| `strict` | 200,000,000 | 256,000 | 32,768 | 128 |
| `balanced` | 1,000,000,000 | 1,048,576 | 65,536 | 256 |
| `legacy-risky` | 5,000,000,000 | 2,097,152 | 131,072 | 384 |

`runtime.max_instructions` replaces the instruction budget. The optional
`runtime.max_parse_source_bytes` and `runtime.max_parse_tokens` settings replace
their respective parser limits for the entry file and every required/imported
JavaScript module. Source bytes and tokens are separate limits: a file can fit
within the byte limit and still exceed the token limit. Recursion depth remains
profile-governed, and the wall-clock timeout still applies.

For a large npm dependency such as lodash, an operator can keep `balanced` and
explicitly set `max_parse_tokens = 131_072`. This admits additional parser work
without changing the profile's trust requirements or other resource limits.
The allowed override ranges are **1–2,097,152 source bytes** and **1–131,072
tokens**; zero, malformed values, and values above these caps fail configuration
validation. Overrides never silently clamp. The effective source, token, and
recursion limits are included in native run receipts and engine decisions.

The optional `runtime.max_heap_objects`, `runtime.max_total_memory_bytes`, and
`runtime.max_console_entries` settings also apply to both native lanes. Each
must be a positive integer; environment values override TOML and invalid values
fail before guest execution. Leaving an option unset preserves the engine's
existing lane default:

| Native lane | Heap-object allocations | Accounted memory | Console entries | Console bytes |
|---|---:|---:|---:|---:|
| Deterministic | 100,000 | 64 MiB | 100,000 | 8 MiB |
| Throughput | 1,000,000 | 512 MiB | 1,000,000 | 8 MiB |

Heap objects count allocations until the engine supports live-object
reclamation. Accounted memory excludes console text and is not a process-RSS
ceiling. The console entry and byte ceilings apply independently; overflow
fails the run while retaining earlier output, and the byte ceiling remains
fixed. Completed native run receipts and engine decisions include
`execution_limits` with the effective limits for both lanes and `selected_lane`
identifying the lane actually used.

Guest wall-clock seeding defaults to deterministic `virtual` mode (`runtime.wall_clock_mode = "virtual"`), starting at `1767225600000` (`2026-01-01T00:00:00Z`) and advancing monotonically across timer delays and guest instructions. Set `runtime.wall_clock_mode = "real"` (or `FRANKEN_NODE_RUNTIME_WALL_CLOCK_MODE=real`) to seed `Date.now()` from host wall-clock time at run start, or `runtime.clock_epoch_ms` (`FRANKEN_NODE_RUNTIME_CLOCK_EPOCH_MS`) to choose an explicit Unix-millisecond epoch; any non-default seed is recorded in `engine_decision.clock_epoch_ms` and replayed deterministically by `incident replay`.

Function-frame capacity can be increased without selecting a different trust
profile. Set `runtime.max_registers` to a value in **1–65,536** to replace the
register window on both native lanes, or `runtime.max_call_depth` in
**1–10,000** to replace the guest call-depth ceiling. These are independent of
the instruction, parser, memory, and console budgets; exceeding any active
limit still fails execution. Invalid overrides are rejected before execution.
Register backing storage is bounded separately by the engine and is outside
the reported heap-memory ceiling; a larger register window can substantially
increase process memory. The engine's independent native-stack guard also
continues to apply.
Leaving them unset preserves the profile defaults:

| Profile | Deterministic registers per frame | Throughput registers per frame | Guest call depth |
|---|---:|---:|---:|
| `strict` | 128 | 256 | 32 |
| `balanced` | 256 | 4,096 | Engine default |
| `legacy-risky` | 8,192 | 16,384 | 128 |

For a function that needs more than balanced's 256 registers, an explicit
`max_registers = 2_048` gives it a larger frame while retaining balanced's
capability and trust rules. Effective register and call-depth ceilings are
recorded for each lane under `execution_limits`. Historical receipts that did
not record those two fields leave them absent; replay does not invent values.

No profile—including `legacy-risky`—grants `process_spawn`. That capability is
impossible by default and requires an expiring Ed25519-signed
`ChildProcessSpawn` token bound to the complete resolved policy/config plus a
validated Linux Bubblewrap backend. Missing, malformed, expired, or
policy-mismatched grants fail before guest execution. Profile-governed `run`
always rejects external Node/Bun paths because they cannot claim this
containment contract. The signer is anchored outside project configuration at
the fixed, root-owned `/etc/franken-node/process-spawn-trust-anchor.pub` as exactly 64
lowercase hexadecimal Ed25519 public-key characters; the file and every path
ancestor must be non-writable by group/other, so a project cannot declare its
own trusted signer.

Packaging profiles (`local`, `dev`, `enterprise`) live in
[`packaging/profiles.toml`](packaging/profiles.toml) and govern installer
metadata, not runtime behavior.

### Read a native parser refusal

Imagine a dependency fails before the first log message. Does the engine
reject its syntax, or did the parser run out of tokens? Both attempts can
return exit code 1 with empty guest output. The answer determines whether
to minimize a source fragment or investigate the cost of parsing the module.

Try three inputs in a fresh directory with `franken-node` and `jq` on
`PATH`. The subshell keeps the example's operator state separate from the
project. Each `run` is expected to fail. Save stdout for JSON and leave
the CLI diagnostics on stderr.

```bash
(
  set -eu
  lab="$(mktemp -d)"
  export XDG_STATE_HOME="$lab/state"
  mkdir "$lab/project"
  cd "$lab/project"
  franken-node init --profile balanced --out-dir . --json | jq .command
  printf '%s\n' "console.log('hello');" > app.js
  printf '%s\n' "function incomplete( {" > invalid.js
  printf '%s\n' "console.log('unreachable'); continue;" > early.js

  FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS=1 franken-node run app.js \
    --policy balanced --runtime franken-engine --json > ../limit.json || test "$?" -eq 1
  franken-node run invalid.js --policy balanced --runtime franken-engine \
    --json > ../invalid.json || test "$?" -eq 1
  franken-node run early.js --policy balanced --runtime franken-engine \
    --json > ../early.json || test "$?" -eq 1

  jq '{refusal_stage, tokens: .receipt.parser_budget.max_token_count,
       effects: .host_effect_ledger.effect_count, captured_output}' \
    ../limit.json ../invalid.json ../early.json
  franken-node ops incident-coverage --json |
    jq '{authenticated_parser_refusals, authenticated_receipts,
         unresolved_native_sessions, retained_population_complete, source_errors}'
  printf 'Private example directory %s\n' "$lab"
)
```

| Input | `refusal_stage` | Token ceiling | `effects` | What happened |
|---|---|---:|---|---|
| `app.js` | `frozen_module_parse_limit` | 1 | `null` | Valid source exhausts its budget during module preparation. |
| `invalid.js` | `frozen_module_parse` | 65,536 | `null` | The parser reaches the end of an unfinished declaration. |
| `early.js` | `traced_entry_parse` | 65,536 | `0` | A static check rejects `continue` outside a loop. The engine already allocated a trace. |

**The difference between `null` and `0` matters.** Here `jq` projects an
absent ledger as `null`. The first two runs have no final engine ledger to
count. In the third, the worker supplies a signed empty ledger. Its list of
entries is empty, the four effect counters are zero, and the chain head is
the initial all-zero digest. The preceding `console.log` never executes.

The [native dispatcher](crates/franken-node/src/ops/engine_dispatcher.rs)
classifies failures at the point where they occur. `frozen_module_parse`
identifies source preparation. `entry_parse` and `traced_entry_parse`
distinguish entry checks before and after trace allocation. A `_limit`
suffix identifies resource exhaustion at the corresponding stage. A
guest throwing an error with the same words cannot set this field.
Parsing a later import during guest execution falls outside this category.

For a persisted refusal, compare `refusal_stage` with
`dispatch.invocation_settings.parser_refusal` and the parser budget in the
receipt with the one in the invocation settings. The parent checks the raw
worker response before accepting the refusal. Guest output, admitted host
activity or a replay payload conflicts with the claim that execution never
started. When the stage requires a ledger, the parent also verifies its
signature against the session identity. These checks occur before the CLI
renders JSON. Reading the JSON alone cannot authenticate a copied file.

In this example `ops incident-coverage` reports `authenticated_parser_refusals: 2`,
`authenticated_receipts: 1` and `unresolved_native_sessions: 2`.
The [coverage calculation](crates/franken-node/src/main.rs)
checks each early refusal against the signed denial, receipt snapshot,
protected session identity, project admission, failed worker outcome and
empty provider journal. This explains the missing ledger. It leaves the
supervisor's effect status unknown, so `retained_population_complete` stays
false even with `source_errors: []`. The traced refusal follows the signed
run-record path. None of the three provides a replay of guest execution.

---

## Runtime Lane Scheduler

The runtime separates concurrent work into **scheduler lanes** so that
hot-path work cannot starve control-critical work and so that bulk
maintenance cannot push real-time deadlines past their SLO. There are
two related layers:

**The four logical lanes** (`runtime::lane_scheduler::SchedulerLane`):

| Lane | Carries | Stable label |
|---|---|---|
| `ControlCritical` | Epoch transitions, barrier coordination, marker writes | `control_critical` |
| `RemoteEffect` | Remote computation invocations, artifact uploads | `remote_effect` |
| `Maintenance` | Garbage collection, compaction, cleanup tasks | `maintenance` |
| `Background` | Telemetry export, log rotation, low-priority housekeeping | `background` |

Each lane has a built-in priority order (top to bottom above) so that
`ControlCritical` work always wins arbitration against `Background` work
when both are runnable.

**Named lane configs** (`[runtime.lanes.<name>]` in `franken_node.toml`)
parameterize the concrete bulkhead each task class is routed through.
Common configurations:

```toml
[runtime.lanes.cancel]
max_concurrent = 12
priority_weight = 100
queue_limit = 24
enqueue_timeout_ms = 25
overflow_policy = "reject"

[runtime.lanes.realtime]
max_concurrent = 24
priority_weight = 60
queue_limit = 48
enqueue_timeout_ms = 75
overflow_policy = "enqueue-with-timeout"
```

Task classes are stable identifiers (`runtime::lane_scheduler::TaskClass`)
that the runtime maps to lanes via mapping rules. Built-in classes
include `epoch_transition`, `barrier_coordination`, `marker_write`,
`remote_computation`, `artifact_upload`, `artifact_eviction`,
`garbage_collection`, `compaction`, `telemetry_export`, and
`log_rotation`. Operators can inspect or exercise lane behavior with:

```bash
franken-node runtime lane status --json
franken-node runtime lane assign epoch_transition --trace-id ops-poke
```

The lane assignment path is deterministic: the same task class with the
same timestamp routes to the same lane. The lockstep oracle and replay
engine depend on that property to work across runs.

---

## Network Egress and SSRF Policy

`security::ssrf_policy` and `security::network_guard` together enforce
**egress policy** as a runtime default. Every guest network call on the
`run` path transits the SSRF policy gate before any socket opens. `run`
executes guests only in the native engine; external node/bun runtimes are
refused under the governed profiles.

The policy is configured in `franken_node.toml`:

```toml
[security.network_policy]
ssrf_enforcement = "block"     # none | monitor | block
```

Mechanics:

- **CIDR awareness.** `CidrRange` represents IPv4 CIDR blocks; the gate
  rejects connections to any IP that falls inside a deny CIDR before the
  socket opens. `is_private_ip` blocks the standard private ranges
  (`10/8`, `172.16/12`, `192.168/16`) and loopback by default unless an
  explicit allowlist entry permits them.
- **Allowlist entries.** `AllowlistEntry` items pin a hostname (or CIDR),
  optional port, and the connector ID that may use it. The allowlist is
  scoped per connector so a misbehaving extension cannot piggyback on
  another extension's permissions.
- **DNS rebinding defense.** `check_ssrf_resolved_ips` re-validates
  every resolved IP from a hostname after DNS resolution; a hostname
  that allow-listed against `1.2.3.4` but suddenly resolves to
  `127.0.0.1` is rejected.
- **Policy receipts.** Each enforcement decision can emit a
  `PolicyReceipt` and a `SsrfAuditRecord` that lands in the evidence
  ledger so post-mortems can reconstruct exactly which endpoint was
  reached, denied, or rebound.
- **Capability binding.** `franken-node remotecap issue --endpoint <e>`
  pins capability tokens to specific endpoints; the gate refuses use of
  a token at any other endpoint regardless of the operation requested.
- **Enforcement modes.** `ssrf_enforcement` is `block` (default), `monitor`
  or `none`. On the native `run` path `monitor` currently enforces exactly
  like `block`; an allow-and-record mode is not implemented yet. Only
  `none` disables the gate.
- **TLS for guest `https` egress.** A guest `https.*`/`fetch(https://…)`
  call performs a real TLS handshake in the engine's network mechanism
  (rustls; certificate verification against the built-in webpki roots).
  `tls_extra_roots_pem_path` under `[security.network_policy]` ADDS
  operator trust anchors (private CAs) to the webpki roots — it never
  replaces them, and a missing or unparseable bundle fails closed
  (certificate verification simply fails for hosts signed by those
  anchors; verification is never weakened or skipped).

Network allowlist parsing is fuzz-covered
(`fuzz_targets/network_allowlist_entry_*`) and the rebind path is
exercised by the connector interop suites.

---

## Command Reference

`franken-node --help` prints the full surface. The following tables list
every leaf command available in the current build.

### Core lifecycle

| Command | Purpose |
|---|---|
| `franken-node init` | Bootstrap config, policy profile, and `.franken-node/state/` workspace metadata. Flags: `--profile`, `--config`, `--out-dir`, `--overwrite`, `--backup-existing`, `--scan`, `--state-dir`, `--no-state`, `--json` (`franken-node/init-cli/v1`; failures `franken-node/init-error-cli/v1`). |
| `franken-node run <app_path>` | Run app under policy-governed runtime controls. A directory runs its entry file as `node <dir>` does: package.json `main` (as given, with `.js`, or its `index.js`), else `index.js`; a `main` outside the directory is refused. The app path is handler-required so `--json` failures emit `franken-node/run-error-cli/v1` instead of a human clap error. Flags: `--policy`, `--config`, `--runtime` (auto\|node\|bun\|franken-engine), `--engine-bin`, `--compat-preflight`, `--json` (early failures `franken-node/run-error-cli/v1`; blocked preflight prints JSON then exits 1). External Node/Bun selections fail closed; use `verify lockstep` for comparison. |
| `franken-node doctor` | Local diagnostics: config/profile, close-condition, evidence snapshot, workspace pressure, bwrap. Exits 1 when the overall verdict is `fail` (after printing the full report) and 0 for `pass`/`warn`. Workspace pressure (host load, builds, disk) is advisory in this command and never fails it; `doctor workspace-pressure` gives the full signal. `--policy-activation-input` is a snapshot JSON file (not a live guardrail probe). Flags: `--config`, `--profile`, `--policy-activation-input`, `--verbose`, `--json` (early failures `franken-node/doctor-error-cli/v1`), `--structured-logs-jsonl`, `--screen` (the operator screen: frankentui summary and checks panels, width from `COLUMNS`; excludes `--json`). |

### Migration

| Command | Purpose |
|---|---|
| `franken-node migrate audit <path>` | Inventory migration risk. The project path is handler-required so `--json` failures emit `franken-node/migrate-error-cli/v1` instead of a human clap error. Flags: `--format` (json\|text\|sarif), `--json` (alias for `--format json`), `--out`. |
| `franken-node migrate autopilot <path>` | Capture and audit the project, prepare rewrites, and compare every captured test and its filesystem effects under Node, Bun, and this native product. Requires `--execute --bun-bin <absolute-path>`. Defaults to a validated preview that does not install source edits or recover transactions; `--apply` installs only the measured candidate using the packed durable transaction journal and returns its exact rollback identity. Optional `--rollout` signs fresh installed-project validation and attempts Canary admission using the existing confidence and recovery gates. Linux only. Flags: `--execute`, `--bun-bin`, `--apply`, `--rollout`, `--signing-key`, `--rollout-signing-key`, `--out`, `--json`. |
| `franken-node migrate rewrite <path>` | Apply migration transforms. `--emit-rollback` writes an unsigned JSON `MigrationRollbackPlan` (not Ed25519-signed) plus `.migrate-backup/` snapshots. The project path is handler-required so `--json` failures emit `franken-node/migrate-error-cli/v1` instead of a human clap error. Flags: `--apply`, `--emit-rollback`, `--json`. |
| `franken-node migrate rollback <path>` | Inspect native rewrite history or select an exact transaction with `--transaction <ID>`. Add `--journal-sha256 <digest>` to check the reviewed journal under the writer lock. Preview is the default. Only `--apply` restores files. The handler requires the project path so `--json` can report a missing path as `franken-node/migrate-error-cli/v1`. |
| `franken-node migrate validate <path>` | Rerun static migration checks and enforce the resolved migration policy. With `require_lockstep_validation=true` (strict/balanced defaults), execute captured tests on Node, Bun and native franken-node and compare outputs and workspace effects. Captured three-runtime validation currently requires Linux. Missing tests/runtimes or inconclusive evidence cannot fall back to a passing smoke test. `--static-only` reports static scope without executing code; it does not satisfy runtime validation. The project path is handler-required so `--json` failures emit `franken-node/migrate-error-cli/v1`. Flags include `--format` (json\|text), `--json`, `--static-only`, and `--bun-bin` (explicit three-runtime selection). |
| `franken-node migrate rollout <path>` | Drive the progressive rollout state machine (shadow → canary → ramp → default) with fail-closed gates. `--action` is `promote` (default), `rollback`, or `status`. `--stage` overrides the target stage and `--ramp-pct` applies in ramp stage. The state machine records stages and evidence. It does not start or route traffic to instances. Default promotion requires an [authenticated three-runtime cohort](docs/migration_rollout_source_recovery.md) in `--lockstep-report <path>`. A single-entry comparison lacks measured cohort confidence. `--force` can override the threshold or proceed without evidence. It still validates supplied evidence and source bindings. A promotion without evidence clears `lockstep_verified`. `--no-auto-rollback` disables automatic rollback on verification failure. The project path is handler-required so `--json` failures emit `franken-node/migrate-error-cli/v1` instead of a human clap error. Other flags include `--migration-id` and `--json`. |
| `franken-node migrate kit-plan` | Generate archetype migration plans, activation transcripts, and optional source-fix / product minimization reports. With `--project-path`, inspect `project_scanner.static_readiness`, `policy`, and the first 64 operation sites. The scan reports missing profile grants without executing the application. Configured write roots or output files, environment allowlists and process policies appear under `policy.scoped_capabilities` when relevant. Native execution must still check the specific operation. Flags include `--archetype`, `--project-path`, `--transaction-id`, `--capsule`, `--capsule-sha256`, `--minimize`, `--bun-bin`, `--minimized-output`, and `--json`. |
| `franken-node migrate scan-sources --json` | Parse captured JS/TS text from stdin as a JSON array, for example `[{"extension":"js","text":"process.env.MODE"}]`. Each response row carries the UTF-8 input digest and operation spans. Batches accept 1–128 sources, up to 8 MiB and 65,536 sites. Use `python3 scripts/project_scanner.py ./app --franken-node /absolute/path/to/franken-node --json` for the same parser with Python's dependency inventory. Without an explicit binary the standalone Python scanner labels its results `regex_estimate`. |
| `franken-node migrate-report <path>` | Export one-command migration assessment with the same resolved runtime validation policy and explicit static scope as `migrate validate`. The project path is handler-required so `--json` failures emit `franken-node/migrate-error-cli/v1`. Flags: `--format` (json\|html), `--json` (alias for `--format json`), `--output`, `--static-only`, `--bun-bin`. |

For a complete checked migration in one process:

```bash
# Run the comparison and inspect the candidate without changing the project.
franken-node migrate autopilot ./app --execute --bun-bin /opt/bun/bin/bun --json

# Re-capture, re-validate, then install that exact candidate.
franken-node migrate autopilot ./app --execute --bun-bin /opt/bun/bin/bun --apply --json

# Retain transaction_id and journal_sha256 from checked_rewrite.transaction.
# Preview restoration against those values. Add --apply to restore.
franken-node migrate rollback ./app --transaction "$TXN" --journal-sha256 "$PIN" --json
```

Autopilot uses the existing captured test inventory and native dependency
admission. Missing tests, unresolved dependency review findings, reference
disagreement, changed source inputs, or any incomplete runtime/filesystem
comparison prevent installation. A preview refuses unfinished rewrite recovery
and never opens the transaction writer. Node must be discoverable by the
validation runner, and Bun and the native executable must have distinct bytes
from both other runtimes. `--execute` approves trusted project code running in
disposable workspaces; those workspaces are not an OS sandbox. Passing the
captured suite is not release certification or proof of untested behavior.

To check an installation without changing it, [sign a fresh validation of the
installed project](docs/migration_validation_attestation.md#verify-an-installed-rewrite).
In that project, run `franken-node verify migration "$TXN" --journal-sha256 "$PIN" --attestation "$REPORT" --json`.
The verifier checks the applied files and original backups under the writer
lock, authenticates the report and checks the current project against the
measured inputs. It leaves rollout state and source files untouched.

To include signed Canary admission in the same invocation:

```bash
franken-node migrate autopilot ./app --execute --bun-bin /opt/bun/bin/bun --apply \
  --rollout --signing-key /secure/validation.seed \
  --rollout-signing-key /secure/rollout.seed \
  --out /reports/app-installed-validation.json --json
```

Provision the independent public trust anchors at
`app/.franken-node/keys/migration-validation.pub` and
`app/.franken-node/keys/migration-rollout.pub` beforehand. Each contains the
corresponding Ed25519 public key in lowercase hexadecimal. The selected private
keys must be owner-only, single-link regular files containing a 32-byte raw seed,
outside the project. The external report's parent directory must exist, and the
report path must be new. Autopilot checks both authorities and the output before
running tests or installing rewrites; it never creates its own trust anchor.

After checked installation, the returned transaction ID becomes the migration
ID. Autopilot initializes signed Shadow state bound to that exact journal, then
runs a fresh Node/Bun/native comparison of the installed project and publishes
its signed report. This second measurement is necessary because the durable
rewrite journal and rollout state are part of the captured input identity.
The controller then attempts Canary with its existing confidence policy: the
conditional Wilson 95% lower bound must reach 0.90. A small suite can pass every
test while still lacking sufficient confidence; test independence is not
established by this bound. No confidence override is available in autopilot.

The JSON result keeps `checked_rewrite.transaction`, the signed `attestation`,
the actual `rollout` state, `phase`, and `errors` as each becomes available.
A later rollout refusal exits nonzero even if rewrites were installed. Complete
signed native-regression evidence can invoke the controller's pinned automatic
source restoration; insufficient confidence or an infrastructure error does
not itself authorize restoration. The original installation receipt remains
available for an explicit `migrate rollback`. An unchanged candidate has no new
transaction to bind, so `--rollout` refuses instead of selecting an older one.
Canary records the admitted rollout stage; it does not route live traffic.

`migrate rewrite <path> --apply --verify` checks captured dependency metadata
and installed package identities before differential execution. Its npm 11
compatibility path gives `npm-shrinkwrap.json` precedence over `package-lock.json`,
including when the ignored lockfile is stale or malformed. Root scalar
`overrides` can select supported registry ranges and replacement forks such as
`"vulnerable": "npm:@maintained/fork@^2"`, including `$dependency` references to
aliased direct dependencies. The replacement's name and range are checked at the
original dependency's installation location in both the lockfile and actual
installed tree; raw declarations remain unchanged. Direct dependency conflicts
retain npm's exact-spec `EOVERRIDE` behavior. Version-qualified root selectors
such as `"vulnerable@^1": "npm:@maintained/fork@^2"` are also supported: a rule
matches the original declared dependency range, then the selected replacement's
identity and version are checked. This works across npm lockfile versions 1–3,
including scoped packages, aliases, and hoisted or nested installation locations.
Selectors for one package must be disjoint, and each original request must match
at most one rule; ambiguous overlaps require review even when one rule is a
literal no-op. At most 64 sibling selectors per package are admitted.

Runtime-backed `migrate validate`, the validation section of `migrate-report`,
and checked rewrites can accept platform-omitted optional dependencies from
npm v2/v3 lockfiles. Only native-addon and install-script findings on exact,
nonlinked pins marked `optional: true` can be resolved this way: a no-follow
filesystem check must prove each installation directory absent, the complete
staged dependency inventory must still pass, and the absence is checked again.
The report retains the original findings under `omitted_optional_dependencies`.
A missing required dependency, a present package (including an empty directory
or dangling link), an unproved pin, and every other metadata finding still
require review. `migrate audit`, the audit section of `migrate-report`, and
`migrate validate --static-only` retain the metadata findings. Before executing
a suite or smoke command, runtime validation recaptures the installation and
checks its metadata against the original audited hashes. Required lockstep
still needs a nonempty test inventory.

Ancestor-scoped rules such as `"parent": {"vulnerable": "npm:@maintained/fork@^2"}`
also apply through logical dependency edges, so a descendant can be hoisted into
the root `node_modules` without losing its parent-specific repair. Nested
ancestors and version-qualified ancestor keys are supported. A package rule's
`"."` value controls replacement of that package itself; omitting `"."` uses the
key's version range, while literal `"*"` or `""` makes its self replacement a
no-op. The same exact-spec direct-dependency constraint still applies. Root
workspace links establish ancestry from their captured real manifests; an
override can repair their descendants without replacing the local workspace.

Closest scoped rules take precedence over inherited rules, including explicit
no-ops. Shared installations may inherit comparable parent/child rule contexts;
incomparable contexts, including conflicts encountered during refinement,
require review. Consumers with dependencies but no captured logical root path
also require review. Rule depth, package count, edge propagation, and elapsed
time remain bounded; cycles do not create extra authority. Opaque requests
requiring version comparison, nonregistry sources, omitted alias ranges,
dist-tags, and bundled or nested-shrinkwrap contexts still require review.
Workspace and installed-package manifests cannot redefine the root's overrides.

On Linux, trust dependency queries use that same captured override authority,
including scoped ancestry, the replacement fork's identity, and its locked version. Reports keep
the original dependency request alongside the effective override. The topology
commitment binds the complete selected root rules, including unused entries and
resolved `$dependency` references; later queries do not reopen package metadata.
Unsupported override contexts and conflicting captured identities fail closed.

Bun text-lock projects also support root scalar registry `overrides` and
`resolutions`, checked against both the lock graph and actual hoisted or isolated
installations. The presence of `overrides`, including an empty object, takes
precedence over `resolutions`. Every selected rule must match `bun.lock.overrides`,
including unused rules; original dependency declarations and input hashes remain
unchanged. Bun permits direct dependency replacement and treats literal `*` as an
active replacement. A scalar rule can redirect a registry range to an explicit
fork such as `"original": "npm:@maintained/fork@^2"`. The lockfile and installed manifest
must identify the fork at the original dependency's lookup location. Dependencies
already declared as versioned `npm:` aliases keep their original requirements.
Nested or version-qualified rules, reference/catalog replacements, nonregistry
sources and contextual workspace replacements still require review. Lifecycle,
native-addon, patch and trusted-dependency checks remain in force.

The shared Unix workspace selector accepts bounded brace alternatives such as
`{apps,packages}/*`, `packages/{core,{cli,api}}` and `packages/{,group/}core`,
alongside literal paths, `*` and standalone `**`. Alternatives and overlapping
selectors share one descriptor-relative directory walk, and each manifest is
captured once. Checked migration requires a match for each authored selector,
rather than for every alternative. Expanded alternatives count against the
existing pattern limit. Numeric brace ranges, negation and other unsupported
glob dialects still require review; symlink and reserved-directory restrictions
remain in force.

### Verification

| Command | Purpose |
|---|---|
| `franken-node verify module <id>` | Verify a franken_node crate-src module contract (`api`, `cli`, …). Not guest JS conformance. The module id is handler-required so `--json` failures emit `verifier-cli-contract-v1` instead of a human clap error. Flags: `--json`. |
| `franken-node verify source-graph [<project> <entrypoint>]` | Capture the bounded static module graph without executing guest code, or reconstruct it offline with `--replay-source-capsule PATH --expected-capsule-hash sha256:HEX`. Emits a content commitment without publisher or execution authority. Supports `--json` (`franken-node/module-source-graph/v3`), `--allow-contained-symlinks`, repeatable `--conditions` and `--write-source-capsule NEW_PATH`. Replay retains the original capture options and rejects live-capture arguments. Plain capture and replay exit 1 on an incomplete static graph. Explicit capsule export can exit 0 with `fully_resolved: false` when the engine validates all remaining requests as builtins or sealed lookup outcomes. Missing/unsafe input errors use `franken-node/verify-source-graph-error-cli/v1`. Unix only. |
| `franken-node verify migration <id>` | Check a local migration record and its post-conditions. On Linux, supply an exact transaction ID, `--journal-sha256 <digest>` and `--attestation <report>` together to verify a signed, installed rewrite. The handler requires the ID so `--json` can report a missing ID as `verifier-cli-contract-v1`. Both modes report `live_rewrite=false` and `source=local_evidence_record`. |
| `franken-node verify compatibility <target>` | Probe a concrete runtime (`node`, `bun`, `franken-node`). Profile names (`strict`, `balanced`, `legacy-risky`) fail closed and do not auto-PASS. The target is handler-required so `--json` failures emit `verifier-cli-contract-v1` instead of a human clap error. `node`/`bun` smoke is `console.log`; `franken-node` smoke is fixture JS through the embedded engine (`run --console-only`), not `--version` alone. Flags: `--json`. |
| `franken-node verify corpus <path>` | Verify corpus schema and coverage. The corpus path is handler-required so `--json` failures emit `verifier-cli-contract-v1` instead of a human clap error. Flags: `--json`. |
| `franken-node verify lockstep <path>` | Compare runtimes in lockstep. Default `--runtimes bun,franken-node`. Use `--runtimes node,bun,franken-node` only when `node` is real Node.js. The triad requires all three observations to agree. `--conditions NAME` is repeatable. On Linux, [`--compare-filesystem`](#compare-what-an-application-leaves-on-disk) compares final project changes in private copies. `--emit-fixtures` writes divergence fixtures. `--json` suppresses the progress banner. The handler requires the project path so early failures emit `franken-node/verify-lockstep-error-cli/v1` in JSON mode. |
| `franken-node verify release <path>` | Verify release artifact signatures. The release path and `--key-dir` are handler-required so `--json` failures emit `franken-node/verify-release-error-cli/v1` instead of a human clap error. **Fails closed without `--key-dir`.** Flags: `--json` (`franken-node/verify-release-cli/v1`; early failures `franken-node/verify-release-error-cli/v1`). |
| `franken-node verify transparency-log <path>` | Verify a complete retained chain from a JSONL export or `.franken-node/state/evidence-ledger.db`. `--public-key` verifies contents and predecessor-bound signatures; legacy standalone signatures leave chain history `unproven` with nonzero exit. `--expected-head-hash <64 lowercase hex>` additionally checks a trusted, separately retained checkpoint and requires `--public-key`. Empty or oversized logs fail closed. JSON: `franken-node/verify-transparency-log-cli/v1`; handler failures: `franken-node/verify-transparency-log-error-cli/v1`. |
| `franken-node verify recovery-runbook` | Generate a recovery runbook from a `--readiness-input` snapshot (not a live broker). Flags: `--json` (early failures `franken-node/verify-recovery-runbook-error-cli/v1`). |
| `franken-node verify vef-proof <bundle>` | Verify an Ed25519-signed VEF receipt-window proof bundle against `--trusted-public-key <path>` (or the initialized workspace key), recompiling policy constraints and verifying receipt-chain checkpoints, proof-service commitment, Ed25519 signature, sealed evidence capsule, SDK embedding, verification gate, and control-transition gate. Unauthenticated reference backends and self-asserted public keys fail closed. Flags: `--trusted-public-key`, `--now-ms`, `--json` (`franken-node/verify-vef-proof-cli/v1`). |
| `franken-node verify zk-attestation <bundle>` | Verify a zero-knowledge Ristretto255 compliance attestation bundle (`zka-ristretto255-v3.0`) without disclosing witness values; requires independently retained `--trusted-params-sha256`. Flags: `--trusted-params-sha256`, `--now-ms`, `--json`. |

### Trust and supply chain

| Command | Purpose |
|---|---|
| `franken-node trust card <id>` | Show trust profile for one extension. The extension id is handler-required so `--json` failures emit `franken-node/trust-error-cli/v1` instead of a human clap error. Flags: `--json`. |
| `franken-node trust list` | List extensions; filter by `--risk`, `--revoked`. `--json` emits `franken-node/trust-list-cli/v1` (`schema_version`, `command`, `count`, `cards`, even when empty); failures emit `franken-node/trust-error-cli/v1`. |
| `franken-node trust scan [path]` | Populate trust cards from captured npm/Bun dependencies. A plain rescan skips existing cards. `--audit` checks every captured exact version, reports per-version coverage, and retains findings across partial results; clearing risk requires complete authenticated evidence for the same artifact and retained version scope. `--deep` enriches single-version metadata. `--refresh` explicitly records changed artifacts while retaining prior risk and containment. Flags: `--deep`, `--audit`, `--refresh`, `--json` (`franken-node/trust-scan-cli/v1`; failures `franken-node/trust-error-cli/v1`). |
| `franken-node trust observe <observation.json> --collector-key <public-key-file>` | Verify collector-attested measurements for an exact package artifact, append a durable observation stream, and apply BPET camouflage findings to its signed trust card. Repeated observations are idempotent. `--json` emits `franken-node/behavioral-ingestion/v1`. See [the measurement and signing contract](docs/TRUST_BEHAVIORAL_OBSERVATIONS.md). |
| `franken-node trust sync` | Refresh trust-card cache and npm vulnerability state from OSV; `--force` to ignore caches. `--json` emits `franken-node/trust-sync-cli/v1`. |
| `franken-node trust revoke [<id>]` | Revoke one extension card, or choose `--publisher-public-key <file>` / `--artifact-sha256 <full-digest>` to deny authenticated native artifacts in this project's signed registry, including running sessions. Exactly one target is required. Optional `--receipt-signing-key`, `--receipt-out`. `--json` emits the revoked card or `franken-node/trust-execution-revocation-cli/v1`; failures use `franken-node/trust-error-cli/v1`. |
| `franken-node trust quarantine` | Quarantine a suspicious artifact in the local trust-card registry and publish the quarantine to the fleet store: the local file transport, or the live coordinator when `[fleet] control_plane_url` is set (every agent polling it applies the quarantine). `--artifact` is handler-required so `--json` failures emit `franken-node/trust-error-cli/v1` instead of a human clap error. `--json` emits `franken-node/trust-quarantine-cli/v1`. |
| `franken-node trust graph` | Ecosystem reputation graph from the verified trust-card registry and the project's `package-lock.json`: publisher→extension and lockfile `depends_on` edges, effective trust after named propagation rules (R1 revoked → 0; R2 quarantined ≤ 100; R3 at most 200 above the weakest dependency; R4 publishers with a revoked/quarantined extension capped at 400 and their extensions at publisher + 300), an explanation per lowered score, untracked dependencies reported as coverage gaps, and card-version transitions with the audit records that caused them. `--extension <id>` adds that extension's blast radius (every extension whose trust rests on it). `--immunize` synthesizes DGIS immunization barrier catalogs, topological risk-surface snapshots, BPET-DGIS priority escalations, BPET phenotype trust-surface assessments, and deterministic complexity-budget replay checks. `--json` emits `franken-node/trust-graph-cli/v1`. |
| `franken-node trust vef-prove` | Compile a VEF policy definition, build a checkpointed execution-receipt chain, schedule and generate a receipt-window proof bound to an Ed25519 signature (`ed25519-receipt-window-v1`), seal an SDK evidence capsule, and evaluate verification + control-transition gates. Flags: `--policy-id`, `--actor-identity`, `--artifact-identity`, `--policy-file`, `--signing-key`, `--validity-ms`, `--now-ms`, `--output`, `--json` (`franken-node/vef-signed-proof-bundle/v1`). |
| `franken-node trust calibrate-conformal` | Calibrate split-conformal (`q_{1-alpha}`) risk/anomaly advisories with conservative `n < n_min` strict fallback and Ed25519-signed receipts. `--behavioral-scope <scope.json>` creates a signed benign-score model for `trust graph --immunize`, requiring original `--samples` and an explicit `--signing-key`. Other flags: `--builtin-benign-corpus`, `--include-bpet-benchmark`, `--alpha-bp`, `--min-samples`, `--evaluate`, `--aci-learning-rate-bp`, `--out`, `--json`. |
| `franken-node trust ecosystem-telemetry` | Ingest privacy-governed ecosystem telemetry, detect anomalies, and export authoritative Section 13 health metrics. Flags: `--points-file`, `--compromise-report`, `--min-aggregation-k`, `--deviation-threshold-pct`, `--enable-collection`, `--exported-at`, `--json`. |
| `franken-node trust fabric-convergence-audit` | Audit gossip trust-fabric convergence, compiled claim scoreboards, ecosystem registry/reputation, revocation freshness tiers, adversarial campaign gates, and isolation-rail routing. Flags: `--fleet-nodes`, `--workload-risk-score`, `--revocation-age-secs`, `--claim-text`, `--trace-id`, `--json`. |
| `franken-node trust governance-audit` | Audit suspicious-artifact challenge verification, publisher stake gating/slashing, and extension intent firewall policies. Flags: `--artifact-id`, `--expected-proof-hash`, `--submitted-proof-hash`, `--publisher`, `--stake-amount`, `--risk-tier`, `--slash-evidence-hash`, `--extension-id`, `--json`. |
| `franken-node trust provenance-and-cohort-audit` | Audit SLSA/Sigstore provenance admission gates, cohort-aware BPET phenotype baselines, VEF claim coverage gates, and degraded-mode override audit schemas. Flags: `--artifact-id`, `--builder-id`, `--min-coverage`, `--trace-id`, `--json`. |
| `franken-node trust resolution-receipt` | Issue or verify an Ed25519-signed package resolution admission receipt with capability-budget metering. Flags: `--verify`, `--trusted-public-key`, `--signing-key`, `--receipt-id`, `--package-name`, `--requested-range`, `--module-graph-hash`, `--policy-profile`, `--json`. |
| `franken-node trust sign-declassification` | Sign an exact, TTL-bounded `[[security.ifc.declassify]]` network sink rule with the project operator Ed25519 key. Flags: `--sink`, `--label`, `--actor`, `--purpose`, `--ttl-secs`, `--issued-at-ms`, `--signing-key`, `--json`. |
| `franken-node trust zk-attest` | Issue a zero-knowledge Ristretto255 compliance attestation (`zka-ristretto255-v3.0`) over a private witness. Flags: `--policy-id`, `--issuer`, `--verifier-key-id`, `--epoch`, `--challenge-nonce`, `--threshold`, `--range-bits`, `--allowlist`, `--json`. |
| `franken-node trust release` | Release a local trust-card hold with `--artifact <extension-id or sha256:prefix>`, preserving fleet quarantine owners and permanent revocation, or release a sentinel run-target record with `--app`. Exactly one target, `--operator-id`, and `--reason` are required. Artifact releases bind operator/rationale into signed card history and report remaining containment. `--json` emits `franken-node/trust-artifact-release-cli/v1` for artifacts or `franken-node/trust-release-cli/v1` for apps; failures emit `franken-node/trust-release-error/v1`. |
| `franken-node trust-card show <id>` | Show a card from the **local** trust-card registry JSON (not a live HTTP API). The extension id is handler-required so `--json` failures emit `franken-node/trust-card-error-cli/v1` instead of a human clap error. Flags: `--json`. |
| `franken-node trust-card export <id> --json` | Export trust card as canonical JSON. The extension id is handler-required so `--json` failures emit `franken-node/trust-card-error-cli/v1` instead of a human clap error. |
| `franken-node trust-card list` | List with filters: `--publisher`, `--query`, `--page`, `--per-page`. Flags: `--json` (`franken-node/trust-card-list-cli/v1`; failures `franken-node/trust-card-error-cli/v1`). |
| `franken-node trust-card compare <left> <right>` | Compare two trust postures. Left and right ids are handler-required so `--json` failures emit `franken-node/trust-card-error-cli/v1` instead of a human clap error. Flags: `--json` (`franken-node/trust-card-compare-cli/v1`). |
| `franken-node trust-card diff <id> <left_version> <right_version>` | Diff one card across versions. Id and versions are handler-required so `--json` failures emit `franken-node/trust-card-error-cli/v1` instead of a human clap error. Flags: `--json` (`franken-node/trust-card-diff-cli/v1`). |
| `franken-node trust-card reputation` | Score ecosystem reputation graph nodes and edges from the local trust-card registry. Flags: `--extension`, `--decay-steps`, `--json`. |

`trust graph --immunize --calibration model.json --calibration-trust-key
/trusted/calibration.pub` consumes a signed benign-score model under an
independently supplied key. It verifies the exact scorer binary, recomputes the
threshold from retained original scores, and requires the entire assessed
trajectory to be held out from calibration. The report adds typed conformal
advisories while keeping compromise probabilities and planner loss explicitly
uncalibrated. See [scoped behavioral calibration](docs/TRUST_BEHAVIORAL_OBSERVATIONS.md#apply-scoped-benign-calibration).

### Remote capabilities

| Command | Purpose |
|---|---|
| `franken-node remotecap issue` | Issue a local Ed25519 capability token. Does **not** perform the scoped network operation. `--scope` and `--endpoint` are handler-required so `--json` failures emit `franken-node/remotecap-error-cli/v1` instead of a human clap error. Optional: `--ttl`, `--issuer`, `--operator-approved`, `--single-use`. Flags: `--json` (`franken-node/remotecap-issue-cli/v1`). |
| `franken-node remotecap verify` | Verify a capability token without using it. `--token-file`, `--operation`, and `--endpoint` are handler-required so `--json` failures emit `franken-node/remotecap-error-cli/v1` instead of a human clap error. Flags: `--json` (`franken-node/remotecap-verify-cli/v1`). |
| `franken-node remotecap use` | Authorize a scoped network operation against a token (dry-run). Does not perform the HTTP request. `--token-file`, `--operation`, and `--endpoint` are handler-required so `--json` failures emit `franken-node/remotecap-error-cli/v1` instead of a human clap error. Flags: `--json` (`franken-node/remotecap-use-cli/v1`). |
| `franken-node remotecap invoke` | Perform one bounded native HTTP(S) request authorized by `network_egress`, with current durable revocation checks, single-use replay protection and signed prepared/terminal evidence. Required: `--token-file`, `--endpoint`. Optional: `--method`, `--body-file`, `--content-type`, `--timeout-ms`, `--max-response-bytes`, `--config`, `--receipt-signing-key`, `--trace-id`. `--json` returns `franken-node/remotecap-invoke-cli/v1`, including the bounded response body as base64. Requires `engine` and `http-client`. |
| `franken-node remotecap revoke` | Revoke a capability token. Required: `--token-file`. Flags: `--json` (`franken-node/remotecap-revoke-cli/v1`). |

### Fleet quarantine control plane (file transport or live HTTP coordinator)

Every fleet command, and `trust quarantine`, talks to one of two stores:

- **File transport (default).** The node's own WAL-durable fleet store;
  JSON reports `transport=file`, `live_control_plane=false`,
  `activated_source=file_transport_not_live`.
- **Live coordinator.** When `[fleet] control_plane_url` (or
  `FRANKEN_NODE_FLEET_CONTROL_PLANE_URL`) names a node running
  `fleet serve`, commands use its HTTP API with the bearer token from
  `[fleet] control_plane_token_path` (or
  `FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH`). Reports carry
  `transport=http`, `live_control_plane=true`,
  `activated_source=http_control_plane_live` and `control_plane_url`. A
  missing token, a refused token or an unreachable coordinator is an error;
  there is no silent fallback to the local store. Plaintext `http://` is
  accepted only for loopback; reach a remote coordinator over `https://`.

| Command | Purpose |
|---|---|
| `franken-node fleet serve` | Run the live coordinator: serves this node's durable fleet store over HTTP (fastapi_rust listener on the asupersync runtime). Routes: `GET /v2/fleet/health` (open), `GET/POST /v2/fleet/actions`, `GET/POST /v2/fleet/nodes`, `GET /v2/fleet/state` (bearer token, constant-time compare). V2 preserves coordinator append order; upgrade coordinator and agents together because legacy routes are refused before mutation. Validates every record, caps bodies at 64 KiB, stamps heartbeats with its own clock. Flags: `--bind` (default `127.0.0.1:9440`; port 0 picks a free port, printed first on stdout), `--token-file` (default `.franken-node/keys/fleet-control-plane.token`), `--generate-token` (create a 0600 256-bit token), `--allow-non-loopback` (plaintext listener; only behind TLS termination or an encrypted overlay), `--max-requests`, `--json` (JSONL `FLEET_HTTP_LISTENING` / `FLEET_HTTP_REQUEST` / `FLEET_HTTP_SHUTDOWN` events). |
| `franken-node fleet status` | Show fleet/quarantine state from the configured store. `activated` is true only when a live coordinator answered. Flags: `--zone`, `--verbose`, `--json`, `--screen` (the operator screen: frankentui summary, node-heartbeat and pending-convergence panels drawn from the same report, width from `COLUMNS`; excludes `--json`). |
| `franken-node fleet sessions` | Inspect this operator's durable local native-session inventory, pending admissions, observed worker termination and unknown effects. JSON includes retained signed panic details and the parent-observed effect journal. Flags: `--project <directory>`, `--json`. Requires the native engine. |
| `franken-node fleet hold` | Publish a durable native-admission maintenance owner for `--zone <zone\|all>`, with `--reason`. `--id` makes retries refer to the same owner; `--wait` requires fresh terminal drain observations with admission still fenced. Flags: `--json`. |
| `franken-node fleet resume` | Remove only the maintenance owner selected by `--hold <action-id>`, retaining its original zone. `--wait` checks application; other owners can keep admission fenced. Optional: `--reason`, `--json`. Does not start workloads. |
| `franken-node fleet describe <node>` | Describe one fleet node with zone context and incident state. Flags: `--zone`, `--json`. |
| `franken-node fleet release` | Retire one fleet quarantine incident with signed receipts and application convergence. Preserves local quarantine, other scoped incidents, and permanent revocation. `--zone` disambiguates a shared incident ID; `--zone all` selects its global scope. `--incident` is handler-required so `--json` failures emit `franken-node/fleet-error-cli/v1`. |
| `franken-node fleet reconcile` | Reconcile the fleet-action log and wait for convergence. Times out fail-closed (same as `fleet release`). Flags: `--json`. |
| `franken-node fleet agent` | Pull fleet actions, apply them to this node's trust-card registry, and push a heartbeat each cycle. `--zone` is handler-required so `--json` failures emit `franken-node/fleet-error-cli/v1` instead of a human clap error. Flags: `--node-id`, `--poll-interval-secs`, `--max-cycles`, `--once`, `--json`. |
| `franken-node fleet policy publish` | Publish a validated restrictive executable runtime policy (`--file` with the `FleetRuntimePolicy` fields) to an exact `--zone` or `all`, with a positive, increasing `--revision`. `--hold <owner>` atomically requires fresh, terminal maintenance observations and retains the publication evidence. Publication is not an application acknowledgement. Flags: `--json`. |
| `franken-node fleet policy rollout` | [Perform a guarded policy rollout](docs/fleet_policy_rollout.md): hold admission, publish a restrictive policy, await exact acknowledgements, and release only this operation's hold. `--require-certified-quiescence --zone all` requires signed enrolled-supervisor epochs at publication and resume through the HTTP coordinator. Retry the same `--id`, `--zone`, `--revision`, `--file`, and certification mode to recover committed stages. One `--timeout-seconds` budget covers connection and progress; `--json` emits a signed stage report. |
| `franken-node fleet certify-quiescence` | Commit a coordinator epoch only after every enrolled supervisor certifies a fresh terminal native-session population under retained admission holds. Flags: `--initiator`, `--reason`, `--trace-id`, `--stale-after-secs`, `--json`. |
| `franken-node fleet export-epoch` | Retrieve a retained signed epoch commit without advancing the epoch or changing maintenance holds (requires coordinator operator token). Flags: `--epoch` or `--id`, `--json`. |
| `franken-node fleet policy status` | Show this project's durable fleet policy for new run admission, with applied revisions and the complete executable policy. Flags: `--json`. |

Native supervisors durably record admission before starting a worker. The local
inventory retains the product-signed session nonce and root identity, engine
security epoch, project and entrypoint, dependency identities, and the digest of
any active fleet policy. Worker completion and interruption first retain an
immutable signed outcome receipt bound to that exact admission, then update
the inventory database. If the database update fails or the supervisor crashes
after retaining the receipt, `fleet agent` reconciliation recovers the exact
authenticated observation. `fleet sessions` remains read-only. A crash before
a complete receipt is retained leaves the admission unresolved; a missing PID
or elapsed deadline cannot resolve it. Recovery preserves unknown effects and
unproven worker or descendant termination, which continue to hold the fence.

Validated native panics also retain `panic_evidence` in the signed outcome,
including cleanup status and the complete reconciled host-effect journal
observed by the parent. The panic message is limited to a UTF-8 prefix of
4,096 bytes; its original byte count and SHA-256 digest commit to the full
message. `fleet sessions --json` exposes these details after restart. Historical
outcomes without this optional field continue to verify. If optional details
fail validation or exceed the storage bound, the original panic classification
is retained and the run reports the forensic error. Provider-return markers
still carry no finalized allowed/denied outcome or replay certification, and
retaining them never clears an unknown-effect classification.

```bash
franken-node fleet sessions --json
franken-node fleet sessions --project /srv/application --json
```

The records live in the existing protected runtime-evidence directory outside
guest source, using durable SQLite transactions. Admissions are bounded to
16,384 retained records and 256 MiB of reserved database record bytes; each pending
admission reserves 5 MiB for its maximum outcome, covering the existing effect
journal and diagnostic bounds. Separate signed provider-journal files each have
a 4 MiB limit; that storage is additional to the database record budget. The
database byte limit can be reached before the record limit. Capacity exhaustion
refuses new workers while retaining
earlier obligations. The inventory never evicts a session to make room for another.

This command reports local supervisor observations, with
`quiescence_certified: false`. A reaped worker and an unknown external effect can
appear in the same record. Interrupted effect entries retain request commitments
and the existing incomplete-journal evidence; they do not claim rollback or a
final host-effect receipt. Earlier identity captures without lifecycle records
are listed separately, including when a project filter cannot attribute them.
These records supply the retained local population for fleet drain
reconciliation; they do not replace node enrollment or certify a fleet epoch.

With the native engine enabled, `fleet agent` fences new native admissions before
applying a changed nonempty action snapshot and retains the exact session
population that must drain. The live supervisor observes that fence through its
existing cooperative stop path. Admission and fence transitions share a database
transaction conflict boundary; a run whose final authority check predates the
fence cannot launch after it. One agent owns reconciliation for each canonical
local project. The initial empty action snapshot requires no cancellation.

Agent polls and node heartbeats expose `native_session_drain`, including the
action checkpoint, population digest, terminal/pending/indeterminate counts, and
`fence_held`. The agent withholds a healthy application acknowledgement until
the retained population is accounted for and the snapshot's actions have been
applied. Reaped workers require a verified final effect ledger with no failed
attempts and either an explicit absence of process-spawn authority or a proven
empty containment boundary. Missing outcomes, historical identities with no
lifecycle record, unknown process authority, and unresolved external effects
keep admission fenced. A completed drain reopens admission under the applied
policy unless an explicit maintenance owner holds it closed; polling the same
snapshot does not cancel newly admitted work.
Indeterminate effects currently have no automatic reconciliation path; restarting
the agent cannot clear those retained obligations.

A caught native panic can finish local drain accounting when its supervisor
reconciles a complete, empty host-effect journal, observes successful cleanup and
worker reap, and had explicitly withheld process-spawn authority. The signed
outcome remains `panicked`, with `no_admitted_host_effects`; it is not a healthy
run. Panics with any admitted host effect, incomplete evidence, uncertain cleanup
or process authority retain unknown effects and continue to hold the fence.

Agent restart resumes the retained snapshot and population. Later quarantine
and revocation actions still apply while an older drain is unresolved; releases
and subsequent policy transitions wait for their own snapshot. Lost, reordered,
or rewritten action history is refused rather than resetting the fence. This
also means a legacy file action log cannot be compacted past a retained
checkpoint; the durable and HTTP action stores retain the required history.
The checkpoint reports local observations, not a distributed epoch barrier or
independent fleet-quiescence certificate. Enrolled HTTP nodes bind it to the
authenticated heartbeat; file and shared-bearer modes retain their existing
weaker authentication boundaries.

Require completed local drain observations before accepting reconciliation:

```bash
franken-node fleet reconcile --require-native-drain --json
```

The gate retains every affected node seen since the command's first snapshot
and requires each node's complete population to match the current ordered
action checkpoint. Heartbeats must be younger than the configured convergence
timeout; future timestamps, missing or legacy observations, pending or
indeterminate sessions, uncovered zones, and lost or rewritten history cannot
pass. Empty action histories and snapshots with no affected nodes cannot
produce success; an observed node may legitimately have zero native sessions.
A successful v2 convergence receipt signs the per-node counts and population
digests, action checkpoints, freshness threshold, and file-store path or HTTP
coordinator URL. It explicitly keeps `fleet_quiescence_certified=false` because
local admission fences may already have reopened. Ordinary reconciliation
continues to emit v1 receipts. A timeout emits no success receipt; inspect
`fleet status --json` for the outstanding node observations.

For maintenance that must keep admission closed after draining, use an explicit
hold. Run the agents continuously, then publish and wait from the operator:

```bash
franken-node fleet hold --zone us-east --id rollout-2026-11-10 \
  --reason "replace the admitted runtime" --wait --json

# Perform maintenance only after outcome=held and evidence.complete=true.
# Resume this owner when maintenance is complete; no workload is restarted.
franken-node fleet resume --hold rollout-2026-11-10 --wait --json
```

Without `--wait`, the command reports publication and any current observations;
publication alone does not mean agents have drained. A waiting hold succeeds only
when every observed participant has a fresh, exact action checkpoint and a fully
terminal native population with its admission fence still held. Such nodes
report `health: maintenance`, distinct from ordinary healthy/open admission.
Unknown effects and missing or stale nodes continue to block readiness. A held
fence also keeps `fleet reconcile --require-native-drain` pending.

Native admission and the live control observer honor holds on the selected
project and every enclosing project, including the ancestry of an independent
deployment operator. An absolute nested entrypoint or a launch from a child
directory therefore remains covered by its parent's hold and native-session
census. Overlapping parent and child holds must each be explicitly resumed;
releasing one owner cannot reopen the other's scope. A stale launch captured
before a parent drain is refused even if that drain has already completed.

In the default engine-enabled product, migration validation and lockstep
reference processes also consult this protected admission fence. Private staging
retains the original project's control ancestry; capsule execution uses its
current storage scope. Linux supervision polls these controls while a leg runs
and stops the leg when a refusal is observed. Static-only inspection remains
available. Reference processes are not added to the native drain census by this
check, so it does not establish certified fleet quiescence. Standalone tools
built without the engine continue to enforce safe mode only.

Hold ownership is the immutable action ID. Repeating `fleet hold` with the same
`--id`, zone, and reason reuses the action. A resumed ID cannot be reactivated.
Resuming one owner preserves all other active owners, including fleet-wide holds;
the receipt reports `owner_resumed_admission_still_held` until no other owner
remains. A global owner must be resumed globally, using its original ID. Repeated
resume calls reuse the original resume action and do not drain newly admitted
work. At most 64 owners may be active in one retained fleet history.

Agents persist hold ownership together with the retained drain and recover it
on restart. Resumption cannot skip unresolved sessions or actions that failed to
apply. The signed `franken-node/fleet-maintenance-receipt/v1` binds the exact
publication, owner, transport, freshness threshold, action checkpoints, retained
node identities, and drain observations. Timeout or observation failure returns
a nonzero exit with the published owner ID still available in JSON; it does not
undo the action. `admission_resumed` describes reopening the local native fence;
quarantine, revocation, policy, and deployment checks still apply. These are local
supervisor observations with `fleet_quiescence_certified=false`, not a committed
distributed epoch. Use enrolled HTTP node credentials for authenticated remote
observations, and upgrade coordinator and agents together before publishing the
new action variants.

To commit a distributed epoch for the enrolled native-session population, keep
admission held across every enrolled zone and request certification from the
configured HTTP coordinator:

```bash
franken-node fleet hold --zone all --id epoch-maintenance-2026-11-20 \
  --reason "replace the admitted runtime across the fleet" --wait --json
franken-node fleet certify-quiescence --initiator release-operator \
  --reason "all enrolled native populations drained before replacement" \
  --id certify-rollout-2026-11-20 \
  --trace-id rollout-2026-11-20 --stale-after-secs 30 --json

# Complete maintenance while the hold stays active, then reopen admission.
franken-node fleet resume --hold epoch-maintenance-2026-11-20 --wait --json
```

`fleet certify-quiescence` requires the coordinator's operator token and node
enrollment with a pinned `supervisor_public_key_hex` for every participant. It
checks the full enrolled population, including missing nodes. A missing, stale,
unfenced, pending, indeterminate, or invalidly signed drain refuses certification
and leaves the last committed epoch unchanged. The command uses the configured
convergence timeout when `--stale-after-secs` is omitted; the coordinator caps
the effective freshness window at 300 seconds. Local file transport cannot
provide this certification.

The coordinator rechecks the earliest heartbeat and signed-drain expiry
immediately before committing the epoch. If verification or persistence work
consumes that validity window, or the coordinator clock moves backward, the
staged epoch and certificate are rolled back. Obtain fresh signed observations
before retrying an uncommitted operation; a new heartbeat alone cannot renew an
older drain signature.

Success emits `franken-node/fleet-quiescence-cli/v1` JSON containing the complete
validated `evidence` and `certificate`, including participant identities, signed
drain observations, retained hold IDs, the action-log commitment, and the old and
new epoch. The coordinator commits that evidence with its authenticated durable
epoch before returning it. Enrollment authority comes from the configured
coordinator; this report is not a separate public-key attestation by an
independent verifier. The certificate covers the recorded native-session
population, not uncensused reference processes or remote effect completion.

Certification leaves all holds active. Supply `--id` for retryable maintenance:
repeat the exact same command after a lost response or coordinator restart to
recover the original committed epoch, evidence, and public proof. This requires
the coordinator's separately provisioned signing key. The operation ID and a
SHA-256 commitment to the original request are covered by the certificate's
coordinator signatures. Changing the initiator, reason, trace, requested freshness,
or action-log precondition under that ID fails without advancing the epoch.
When `--trace-id` is omitted, it defaults to `--id`, making the command repeatable.

A retry reports `already_committed: true`. Its original timestamp and population
remain historical: recovery neither renews quiescence nor asserts that admission
is still held, and it does not roll back a newer committed epoch. New work needs
a new operation ID and fresh signed observations. Without `--id`, each successful
request still commits a new epoch; `--trace-id` alone is only audit correlation.
Keep the returned certificate with the maintenance record.

Use the hold as an atomic precondition when publishing an executable fleet policy:

```bash
franken-node fleet policy publish --zone us-east --revision 2 \
  --file runtime-policy.json --hold rollout-2026-11-10 --json

# Agents apply the policy while admission remains fenced. Repeat the original
# hold to wait for the new action checkpoint before explicitly resuming it.
franken-node fleet hold --zone us-east --id rollout-2026-11-10 \
  --reason "replace the admitted runtime" --wait --json
franken-node fleet resume --hold rollout-2026-11-10 --wait --json
```

The durable store checks the exact full action log, the hold's original zone,
and every retained or newly observed participant in the transaction that commits
the policy and its receipt. Missing, stale, future, nonterminal, or unfenced
observations refuse publication. Heartbeat freshness uses the configured
convergence timeout, capped at 300 seconds. The HTTP route requires node
enrollment; a shared operator bearer cannot provide node observations for this
guard. All participating writers must use the upgraded transport.

Guarded JSON output uses `franken-node/fleet-policy-publish-cli/v2` and includes
`guarded_publication`. Repeating the same file, revision, zone, and hold recovers
the original receipt after a lost response, including after the hold has been
resumed. Its `accepted_at` and evidence describe the original publication;
`already_published: true` does not assert current maintenance readiness. An
ordinary policy publication cannot later acquire a guarded receipt. The receipt
is retained transaction evidence, not an independent signature or a global
epoch certificate. Publication neither releases the hold nor proves policy
application; `activated` and `fleet_quiescence_certified` remain false.

A responsive worker can now finish a cooperative stop requested by live control.
Its inventory outcome is `control_stopped` only after the supervisor observes
worker exit and verifies a final signed effect ledger. The outcome retains the
ledger's counts and digest as `final_ledger_observed`. A hard stop or an unusable
final response retains `interrupted` evidence instead. Neither outcome proves
that a remote service completed or reversed an admitted request.
`unknown_effect_sessions` also counts sessions whose final ledger contains a
failed attempt, including cancellation after a request reached its peer.
Final-ledger recovery during a control stop also supports an unused child-process
grant: the complete signed journal must contain no process attempt, and the
supervisor must observe the process containment empty before the inventory can
finish draining that session. Any process receipt still retains unknown effects
after cleanup, because process receipts do not yet establish every child's
terminal outcome. Failed host-I/O attempts also remain indeterminate. Failed
execution journals with unfinished reservations are not signed as complete, and
process cancellation, timeout, or partial output never proves a pre-dispatch
denial. The private supervisor/worker protocol is now v8; configured worker
executables must be upgraded with the supervisor, and older workers are refused
before guest execution. These rules apply to newly supervised runs and do not
recertify older process outcomes or establish fleet-wide quiescence.

```bash
# coordinator
franken-node fleet serve --bind 127.0.0.1:9440 --generate-token
# every other node (token copied from the coordinator)
export FRANKEN_NODE_FLEET_CONTROL_PLANE_URL=http://127.0.0.1:9440
export FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH=/etc/franken-node/fleet.token
franken-node fleet agent --node-id edge-1 --zone us-east --poll-interval-secs 10
franken-node trust quarantine --artifact npm:@acme/auth-guard --json
franken-node fleet status --json   # transport=http, live_control_plane=true
```

### Incident replay and forensics

| Command | Purpose |
|---|---|
| `franken-node incident bundle` | Export a deterministic incident bundle. `--id` is handler-required so `--json` failures emit `franken-node/incident-error-cli/v1`. Reads `--evidence-path` or `<project-root>/.franken-node/state/incidents/<slug>/evidence.v1.json`. `run` automatically signs captured source evidence when SSRF checks, a denied host effect, or Sentinel trips; the incident id is `INC-RUN-<host-effect chain head>`. Captured sources must authenticate against the configured receipt authority before export. An export signing-key override does not replace that authority. Explicit operator-authored inputs remain supported; JSON reports `source_authenticated`. `--verify` checks the generated bundle. Flags: `--json`. |
| `franken-node incident replay` | Verifies recorded bundle integrity by default; `--execute` also re-executes captured native guest inputs. `--bundle` is handler-required so `--json` failures emit `franken-node/incident-error-cli/v1` instead of a human clap error. **Also fails closed without `--trusted-public-key` or `--key-dir`.** Flags: `--execute`, `--json`. |
| `franken-node incident counterfactual` | Select a trusted `--bundle`. The default `--model synthetic` scores risk under `--policy`. The `production` model compares recorded host effects under `strict`, `balanced` or `legacy-risky` with invocation scope held fixed. Include both `--trusted-run-public-key` and `--trusted-runtime-public-key` to verify original authority. Production promotion requires verified host policy. The `native` model uses signed captured inputs and explicit restrictions. See the incident example above. The report digest binds the model. Use `--json` for structured output and errors. |
| `franken-node incident list` | List recorded incidents. Filter: `--severity`. Flags: `--json` (failures `franken-node/incident-error-cli/v1`). |
| `franken-node incident sessions` | Discover authenticated retained native-session admissions, outcomes and provider journals. Includes signed admissions whose inventory database or row is missing or safely readable but corrupt; source errors remain explicit. Flags: `--project`, `--session`, `--json`. |
| `franken-node incident capture` | `--from-run <receipt-id\|receipt-path>` verifies the product-signed run record, receipt snapshot, engine ledger and session identity before sealing incident evidence. An existing source is returned as `already_captured` only after its signature and run bindings authenticate. Alternatively, `--from-session <UUID>` exports original signed supervisor observations, including interrupted, panicked and pending sessions, to a private `.fnforensics.json` artifact for independent offline verification. Session exports accept `--out`; run captures accept `--severity`. Both accept `--json`; session exports use `franken-node/incident-forensics-cli/v1`, run captures use `franken-node/incident-capture-cli/v1`. |

#### How a run receipt identifies a failed attempt

Two invocations can print the same output under different permissions.
For example, one build can write only `report.txt` while a second can
write any ordinary file inside `reports/`. When the worker installs an
explicit scope, the receipt records the effective write grant and the
sorted directory and file names. Those fields participate in both the
receipt ID and its content hash, including when a later operation fails.

The [receipt builder](crates/franken-node/src/cli_handlers/run.rs) computes these
values in order for `franken-node/run-execution-receipt/v1`.

1. Serialize the receipt core as compact JSON in field order with an empty
   `receipt_id`. Omit absent optional fields according to the schema.
   At this point the core has no `incident_capture` or `receipt_hash`.
2. Hash the bytes prefixed by `run_execution_receipt_identity_v1:` with
   SHA-256. Hash the resulting `sha256:<lowercase hex>` string again and
   take its first 16 digest bytes. Set the UUID version to 8 and the RFC
   variant bits to obtain the receipt ID.
3. Insert that ID. If a tripped control qualifies for automatic incident
   capture, include the incident ID and evidence path. Hash the resulting
   core with the separate prefix `run_execution_receipt_v1:`. The final
   `receipt_hash` covers the incident reference as well.

Start with the original serialized record when checking these values.
Sorting JSON keys or inserting `null` for an omitted field changes the
bytes. Matching a digest alone cannot establish who produced the record.
`incident capture --from-run` checks the receipt against the authenticated
snapshot, so editing just the declared output list breaks verification.

`run --json` reports the location of the receipt in `receipt_path` after
that run rotates files. Retention orders receipts by day and filename,
so a new receipt can go straight into `archive/`. Later runs can move an
active file there too. Save the `receipt_id` for later use with
`incident capture --from-run`, which searches both locations. Rotation
preserves the original signed reference and receipt bytes.

### Long-term verifiability (LTV)

| Command | Purpose |
|---|---|
| `franken-node ltv attest` | Build self-contained long-term verification evidence from a signature-verified incident bundle: the bundle (plus, with `--run-report`, its run's host-effect chain hashes) becomes Merkle leaves, the root is re-attested and threshold-cosigned by operator witness keys. **Required: `--bundle`, `--out`, at least one `--witness-key`, an independently approved `--witness-anchor`, and a bundle trust anchor (`--trusted-public-key` or `--key-dir`).** The witness anchor supplies the crypto-suite policy and pins the witness keys/group/threshold; the completed evidence must satisfy that authority before any output is written. Handler-required arguments preserve structured `--json` failures (`franken-node/ltv-error-cli/v1`). |
| `franken-node ltv verify-as-of` | Re-verify LTV evidence offline through the verifier SDK (`verify_as_of_ltv`): inclusion, re-attestation chain, witness threshold, trusted crypto-suite validity/compromise policy, and anteriority against `--as-of`. Fails closed (non-zero exit) on any failed assertion. Required: `--evidence` and `--witness-anchor`. Both are handler-required so `--json` failures emit `franken-node/ltv-error-cli/v1` instead of a human clap error. Flags: `--json`. |

An LTV witness anchor contains `witness_group_id`, `witness_policy_id`,
`threshold_config` (including public signer keys), and a required `suite_records`
array. Each suite record specifies `crypto_suite`, `valid_from_unix_seconds`,
`valid_until_unix_seconds`, and `compromised_at_unix_seconds`; the last two may be
`null` when the independently approved policy has no such cutoff. Provision this
anchor through your policy authority before attestation or verification. A
candidate's embedded records cannot authorize themselves, and deleting or
changing a compromise cutoff in the candidate cannot override the trusted
policy. Historical anchors without suite policy must be explicitly updated by
that authority. Successful offline verification establishes the claim under the
selected policy snapshot; it does not establish that the snapshot is the latest
revocation information.

### Runtime, safe-mode, and proofs

| Command | Purpose |
|---|---|
| `franken-node runtime lane status` | Emit the *local default* lane policy and an empty telemetry snapshot (not a running node). Flags: `--json` (failures `franken-node/runtime-error-cli/v1`). |
| `franken-node runtime lane assign <task_class>` | Assign one task class through a fresh default lane scheduler; the assignment is not persisted to a live node. Flags: `--json` (failures `franken-node/runtime-error-cli/v1`). |
| `franken-node runtime epoch` | Read the local coordinator's authenticated durable epoch using its configured operator token file, then optionally compare `--peer-epoch`. Requires a previously committed fleet epoch; an unsigned `seqlock.page` cannot establish authority. Supplying `--local-epoch` instead selects caller-integer simulation and makes no live-control claim. Flags: `--peer-epoch`, `--json` (failures `franken-node/runtime-error-cli/v1`). |
| `franken-node runtime region-quiescence-audit` | Inspect direct worker cleanup with `--session <uuid>`. Exercise region closure with `--self-test-fixture` and optional `--drain-budget-ms`, `--elapsed-drain-ms`, `--voi-budget-units` or `--inject-durability-violation`. Both modes support `--trace-id`, `--structured-logs-jsonl` and `--json`. |
| `franken-node runtime supervision-audit` | Inspect a direct worker with `--session <uuid>`. Exercise restart and cancellation policies with `--self-test-fixture` and optional `--strategy`, `--max-restarts`, `--window-ms`, `--failures`, `--drain-timeout-ms`, `--subsystem` or `--policy-id`. Both modes support `--trace-id`, `--structured-logs-jsonl` and `--json`. |
| `franken-node safe-mode enter` | Enter safe mode and block new runs within this directory and its descendants using persisted unsigned JSON operator state (not Ed25519-signed). `--reason`, `--operator-id`, and `--trust-state-hash` are handler-required so `--json` failures emit `franken-node/safe-mode-cli/v1` instead of a human clap error. Reasons: `explicit-flag`, `environment-variable`, `config-field`, `trust-corruption`, `crash-loop`, `epoch-mismatch`. Flags: `--json`. |
| `franken-node safe-mode status` | Inspect persisted unsigned JSON safe-mode state. Flags: `--json` (`franken-node/safe-mode-cli/v1`). |
| `franken-node safe-mode exit` | Exit safe mode after explicit operator confirmation. `--operator-id` is handler-required so `--json` failures emit `franken-node/safe-mode-cli/v1` instead of a human clap error. Required: `--confirm`. `--trust-state-consistent`, `--no-unresolved-incidents`, and `--evidence-ledger-intact` are **operator attestations**, not independently verified checks. Flags: `--json`. |
| `franken-node proofs queue status` | Inspect proof queue, proof status, and worker readiness from `--input`/`--receipt` snapshots (`live_queue=false`, `queue_source=validation_readiness_snapshot`). Not a live broker. Flags: `--json`. |
| `franken-node proofs workers restart` | Validate and emit a restart-*request* artifact. Does **not** restart a process unless `--execute` is set and `FRANKEN_NODE_PROOF_WORKER_RESTART_EXECUTOR` is bound. `--operator-id`, `--operator-role`, and `--reason` are handler-required so `--json` failures emit `franken-node/proofs-error-cli/v1` instead of a human clap error. Required: `--confirm`. Flags: `--json`. |

### Deployments and crash-loop recovery

All `deploy` commands run in the deployment root, sign their records with its
receipt signing key, and emit `franken-node/deploy-cli/v1` with `--json`
(`deploy run`: `franken-node/deploy-run-cli/v1`). See
[Deployments and crash-loop recovery to a known-good release](#deployments-and-crash-loop-recovery-to-a-known-good-release).

| Command | Purpose |
|---|---|
| `franken-node deploy install <name>` | Admit an immutable release project through its publisher-signed source-graph approval. Required: `--release-dir`, `--entrypoint`, `--registry-artifact`, `--publisher-public-key` (outside the release). Optional `--release-id` (default: artifact version) and `--source-policy live\|capsule` (default: `live`). Capsule releases execute authenticated captured sources without retaining their source files. |
| `franken-node deploy activate <name>` | Re-verify an admitted release and append a signed, hash-chained activation (the pointer). Required: `--release`, `--operator-id`. |
| `franken-node deploy policy <name>` | Set the signed crash-loop policy: `--on-crash-loop contain\|rollback`, `--restart operator\|automatic` (default `operator`), `--operator-id`. |
| `franken-node deploy run <name>` | Verify and run the active release natively; record readiness on a healthy run; on a validated crash loop apply the policy (signed recovery record, pointer switch to the newest verified known-good release, optional single restart). Optional `--retire-on-activation` interrupts this run when its admitted activation or retained transition history changes; it does not start the replacement. Program args after `--`. |
| `franken-node deploy status <name>` | Show the policy, committed activations and recoveries, pending transaction digest, superseded attempts, and per-release readiness and crash-loop marks. |
| `franken-node deploy reconcile <name>` | Finish a retained, signed activation transaction after an interrupted write. Requires `--operator-id`. Supply `--expected-pending-digest` to complete only the intent you inspected. Rechecks the release and, for rollback, the current recovery policy and readiness. Never starts a workload. |
| `franken-node deploy supersede <name>` | Replace an exact pending transaction with a freshly verified admitted release. Required: `--expected-pending-digest` (from status), `--release`, `--operator-id`, `--reason`. Retains abandoned attempts and their evidence; never starts a workload. |
| `franken-node deploy supervise <name>` | Supervise the active release across crash-only microreboots with e-process post-rollback verification. Use `--probe-rollback <digest>` for fresh guest runs on a specific committed rollback. The mutually exclusive `--follow-activation` starts a newer committed activation after an authenticated clean retirement, within `--max-runs`. Other flags include `--post-rollback-probes`, `--e-process-alpha`, `--cooldown-ms`, `--retire-on-activation`, `--json`. |

### Ops and diagnostics

| Command | Purpose |
|---|---|
| `franken-node ops session-inventory status` | Inspect this operator's native-session inventory capacity: retained sessions, pending outcomes, actual JSON payload bytes, reserved bytes, utilization, and recovery command. Read-only; requires the native engine. Flags: `--json` (`franken-node/native-session-capacity/v1`). |
| `franken-node ops session-inventory recover` | Authenticate retained signed supervisor outcomes and atomically restore missing database projections. Reports recovered sessions, reclaimed reservations, and before/after accounting. Missing receipts remain pending. Requires the native engine. Flags: `--json` (`franken-node/native-session-capacity-recovery/v1`). |
| `franken-node ops session-inventory compact` | Seal authenticated clean completed exit-0 sessions into an Ed25519-signed Merkle cold archive (`--archive-dir`) and/or explicitly finalize aged orphaned pending reservations (`--finalize-orphaned-pending --confirm --operator-id <id> --reason <reason>`) with honest signed `SupervisionIncomplete`/`Unknown` outcomes without discarding incident evidence. Requires the native engine. Flags: `--archive-dir`, `--max-sessions`, `--finalize-orphaned-pending`, `--min-pending-age-secs`, `--confirm`, `--operator-id`, `--reason`, `--json` (`franken-node/ops-session-inventory-compact/v1`). |
| `franken-node ops session-inventory drain-status` | Inspect the separate row and byte limits for local fleet drain history without creating a store or signing authority. Flags: `--json` (`franken-node/native-session-drain-history/v1`). |
| `franken-node ops session-inventory compact-drains` | Durably archive authenticated superseded released drain generations before retiring their active database rows. Keeps the latest generation for every project and all held, unapplied, or unproven obligations. Required: `--operator-id <id>`, `--reason <reason>`. Flags: `--max-drains` (default 256), `--json` (`franken-node/native-session-drain-compact/v1`). |
| `franken-node ops health-check` | Process health from compile-time git SHA, evidence-ledger flush mtime, and persisted session files under `.franken-node/state/sessions` (not a live SessionManager). Flags: `--json` (`franken-node/ops-health-check-cli/v1`; `session_count_source=persisted_session_files`). |
| `franken-node ops resource-governor` | Advise whether validation should run / defer / deduplicate. Default observation is a live procfs sample; `--process-snapshot` is a fixture. Human output names `source=`. Flags: `--json`. |
| `franken-node ops validation-readiness` | Report validation evidence freshness from `--input`/`--receipt` snapshots, or an empty default snapshot when omitted. Human and `--json` name `input_source` and `live_broker=false`. Not a live broker. |
| `franken-node ops validation-closeout` | Render closeout summary from a `--receipt` snapshot (not a live broker). `--bead-id` and `--receipt` are handler-required so `--json` failures emit `franken-node/ops-error-cli/v1` instead of a human clap error. Flags: `--json`. |
| `franken-node ops config-audit` | Audit active config across profiles. Flags: `--json` (`franken-node/ops-config-audit-cli/v1`). |
| `franken-node ops metrics` | Emit operator metrics (Prometheus by default). Flags: `--json` (`franken-node/ops-metrics-cli/v1`). |
| `franken-node ops incident-coverage` | Native replay input availability over retained durable run decisions, discoverable run records, and protected native-session admissions/outcomes. Authenticated security outcomes determine the incident population; retained denied-effect summaries preserve incidents whose run files are missing without granting replay credit. `bundle_coverage` counts trusted bundles matching their captured source; `replay_coverage` additionally requires the exact native inputs authenticated by the original run receipt. `--min-coverage <0..1>` refuses empty, unauthenticated, or unresolved populations, including interrupted sessions even when the replay ratio is 1.0. JSON includes `retained_population_complete`, `unresolved_native_sessions`, `native_session_inventory`, `replay_scope`, and `native_reexecution_performed=false`. Inspection does not execute replay or establish deletion-resistant historical completeness. Flags: `--json` (`franken-node/ops-incident-coverage-cli/v3`). |
| `franken-node ops compat-corpus-run` | Run the committed compatibility corpus through bun + native franken-engine lockstep and write the digest-bound results artifact. `--corpus-root` and `--out` are handler-required so `--json` failures emit `franken-node/ops-error-cli/v1` instead of a human clap error. `--policy` selects the profile the franken leg runs under (default `legacy-risky`, the artifact of record). The artifact's `run_provenance` block records the binary's sha256, the embedded git revision, the policy and the host's CPU count and load. Flags: `--json` (`franken-node/ops-compat-corpus-run-cli/v1`), `--require-node-reference`, `--policy`, `--case-timeout-secs`. |
| `franken-node ops proof-carrying-evidence` | Produce a 3-effect host-IO evidence chain from a real native-engine run. This is an **additional L1 conjunct**, not a substitute for corpus ≥95%. L1 GREEN still requires the compatibility corpus floor. Flags: `--json`, `--out`, `--merge-corpus`, `--merge-l1-verdict`. |
| `franken-node ops evidence-index` | Build and query the bounded metadata-only repo evidence index, failing closed on protected paths. Flags: `--root`, `--query`, `--bead-id`, `--tag`, `--limit`, `--probe-source`, `--json`. |
| `franken-node ops swarm-handoff` | Evaluate deterministic read-only swarm handoff readiness, overlap risk, and blocker templates. Flags: `--input`, `--root`, `--trace-id`, `--candidate-bead`, `--candidate-path`, `--json`. |
| `franken-node ops swarm-scenario` | Execute or list deterministic swarm scenarios over file-backed fleet, replay, and timeline contracts. Flags: `--scenario`, `--spec`, `--workspace`, `--list`, `--json`. |
| `franken-node ops fault-schedule-audit` | Run deterministic virtual transport fault campaigns and DPOR control-plane schedule exploration. Flags: `--seeds`, `--messages-per-run`, `--dpor-time-budget-secs`, `--json`. |
| `franken-node ops storage-schema-audit` | Materialize and independently introspect the 21-domain `sqlmodel` DDL, then inventory live workspace schemas. Require explicit live evidence with `--require-live [all\|telemetry,fleet_state,trust_card_registry,native_sessions]`; an empty inventory is unqualified. Flags: `--workspace`, `--require-live`, `--bootstrap-telemetry`, `--structured-logs-jsonl`, `--json` (`franken-node/ops-storage-schema-audit-cli/v2`). |
| `franken-node ops dgis-fixture-suite` | Check fragility fixtures and seed graph invariants. Use `--self-test-fixture`, `--fixture-file` or `--seed-file`. Optional `--graph-file` checks a saved graph and `--proof-receipts` evaluates broker outcomes. Supports `--json`. |
| `franken-node ops operator-console` | Run the interactive `frankentui::Model` operator console over live workspace `doctor` and `fleet` stores (`--keys` event script or `--interactive-stdin` event loop). Flags: `--workspace`, `--zone`, `--keys`, `--interactive-stdin`, `--width`, `--height`, `--structured-logs-jsonl`, `--json`. |
| `franken-node ops contract-and-transport-audit` | Audit live operator JSON output contracts alongside W3C trace correlation, anti-amplification bounds, control-frame decode guardrails, pre-staging budgets, and strict loop checkpoint guards. Flags: `--workspace`, `--trace-id`, `--json`. |
| `franken-node doctor workspace-pressure` | Probe local disk, memory, RCH slots, and build counts; apply balanced/conservative/permissive pressure policy. Default human report is stdout. `--human-output <path>` writes that report to a file (not a boolean flag). Flags: `--json`, `--output`, `--human-output`, `--conservative`, `--permissive` (failures `franken-node/doctor-error-cli/v1`). |
| `franken-node doctor expected-loss-actions` | Rank live observations or a saved `doctor workspace-pressure --json` report (`--from-report`) by value of information. Match `recovery_guidance` to each recommendation by `action_id`. Its `recovery_preflights` explain which checks passed, failed or remain unknown. Doctor never executes `inspection_argv`. Running a status command yourself can take a lock. Imported reports supply no commands, and doctor withholds deployment commands for unverifiable history. Options include `--top-k` (default 5), `--operator`, `--conservative`, `--permissive` and `--json`. |
| `franken-node doctor close-condition` | Emit dual-oracle close-condition receipt. Human output names declared L1 `pass_rate`, `node_canonical_observation_passes`, `node_canonical_unscored_fail_ids`, and `child_process_native_eval_aborts` (those remain fail; not recategorized as pass). Flags: `--json` (failures `franken-node/doctor-error-cli/v1`). |
| `franken-node doctor evidence-readiness` | Report evidence readiness from an `--input` snapshot (not a live broker). `--input` is handler-required so `--json` failures emit `franken-node/doctor-error-cli/v1` instead of a human clap error. Flags: `--json`. |
| `franken-node doctor process-spawn-readiness` | Securely resolve (or accept `--bubblewrap-path` for) a root-owned, non-setuid, non-writable Bubblewrap binary and run a bounded functional user/PID/cgroup/IPC/UTS namespace probe. Returns non-zero with `unavailable` or `unsupported`; readiness by itself does not grant `process_spawn` or replace the signed opt-in. Flags: `--bubblewrap-path`, `--json` (failures `franken-node/doctor-error-cli/v1`). |

#### Storage schema inventory and live qualification

`ops storage-schema-audit` reports model validation and live qualification
separately. The model check executes the generated DDL in an isolated in-memory
FrankenSQLite database, independently reads the resulting schema, and compares
it with the expected model. Live inspection opens existing databases read-only
and never applies the reported remediation DDL.

```bash
# Informational inventory; an empty workspace remains unqualified.
franken-node ops storage-schema-audit --workspace ./project --json

# Require all four store identities to be initialized, readable, and drift-free.
franken-node ops storage-schema-audit --workspace ./project --require-live --json

# Qualify only the explicitly requested subset.
franken-node ops storage-schema-audit --workspace ./project \
  --require-live telemetry,fleet_state --structured-logs-jsonl --json
```

Store paths are relative to the selected workspace's `.franken-node/state`:

| Identity | Candidate database paths |
|---|---|
| `telemetry` | `frankensqlite/telemetry.db` |
| `fleet_state` | `fleet/fleet-state.db`, `fleet-state.db` |
| `trust_card_registry` | `trust-card-registry.v1.db` |
| `native_sessions` | `native-sessions.db` |

The live profile describes schemas at these workspace paths. It does not
certify row contents, durability, or native-session stores in an operator's
separate XDG state directory.

The report lists expected, observed, uninitialized, unreadable, and drifted
identities and their paths. Both fleet files are inspected when both exist;
`live_store_count` counts unique observed identities and `live_database_count`
counts successfully introspected files. An unreadable or drifted alternative
prevents `fleet_state` qualification. Any present unreadable or drifted store
fails the command, even when it is outside the requested subset.

| Situation | Exit status | `ok` | Live qualification |
|---|---|---|---|
| Healthy but empty or partial inventory, without `--require-live` | 0 | `false` | `unqualified` |
| Every store in the requested profile is healthy | 0 | `true` | `qualified`, with explicit `required_store_ids` |
| Full healthy inventory | 0 | `true` | `qualified`, `all_stores_qualified=true` |
| A required identity is uninitialized | Nonzero | `false` | `unqualified` |
| Any present store is unreadable or drifted | Nonzero | `false` | `failed` |
| Generated model DDL fails materialization or differs from expectation | Nonzero | `false` | Live result is reported separately |

`inventory_ok` records whether model validation and inspection succeeded.
Consumers enforcing a live gate should use `--require-live`, check `ok`, and
inspect `live_qualification.scope` and `required_store_ids`. Repeating the flag
unions the requested identities; `all` selects all four. Unknown or empty
profile values are rejected. `--bootstrap-telemetry` explicitly permits
initializing telemetry; it does not initialize or qualify the other stores.

#### Native-session inventory capacity

When a run refuses admission because its native-session inventory is full,
inspect the operator-wide accounting and recover any retained signed outcomes:

```bash
franken-node ops session-inventory status --json
franken-node ops session-inventory recover --json
franken-node ops session-inventory status --json
```

`actual_bytes` counts the stored admission and outcome JSON payloads.
`reserved_bytes` additionally reserves the maximum outcome size for each
`pending_null_outcomes` entry. A small stored payload can therefore consume
the full admission budget. `pct_full` reflects the larger of session-count
and reserved-byte utilization; these counters do not establish worker liveness.

`recover` authenticates existing supervisor outcome receipts against the
existing local product authority and their exact admissions, then restores
only missing database projections in one transaction. Invalid signatures or
conflicting records refuse recovery. The report includes `recovered_sessions`,
`reclaimed_reserved_bytes`, and complete `before`/`after` accounting.

Missing receipts remain pending regardless of age or PID state under `recover`.
Recovered failed or interrupted outcomes retain their original uncertainty.
Recovery does not archive or delete sessions, release fleet fences, raise
capacity limits, or certify quiescence; `quiescence_certified` remains false.
When operators need to reclaim capacity from clean completed sessions or
SIGKILL'd supervisors lacking signed outcomes, `ops session-inventory compact`
seals authenticated clean sessions into an Ed25519-signed Merkle cold archive
(`--archive-dir`) and/or explicitly records honest signed
`SupervisionIncomplete`/`Unknown` outcomes for aged orphaned pending rows
(`--finalize-orphaned-pending --confirm --operator-id <id> --reason <reason>`)
without discarding incident evidence.

A clean completed session is eligible for retirement only when its worker was
reaped, its final ledger has no denied or failed effects, and process accounting
shows either explicit absence of spawn authority or an observed empty admitted
containment. Unknown spawn authority and uncontained descendants keep their hot
evidence, even before any fleet drain begins. The JSON compaction report uses
this same rule for `before.clean_completed_sessions` and
`after.clean_completed_sessions`.

New cold archives use `franken-node/native-session-cold-archive/v2` and retain
each session's original product-signed runtime identity. Before retiring hot
rows or sidecars, compaction writes, verifies and syncs both the operator's
export and a private content-addressed copy in protected runtime evidence.
Historical run-ledger authentication and incident capture can therefore use
the retained identity even if the operator moves the exported archive.
Forensic discovery merges authenticated hot and cold observations, checks
remaining files after interrupted retirement, and reports conflicting or
corrupt evidence. Safely retired sessions stay outside the live drain census.
If an older v2 archive contains an unresolved process obligation whose hot
records were already retired, its authenticated identity remains an
indeterminate obligation in new or held drain censuses. An archive signature
does not create a new admission or terminal outcome, release that obligation,
or retroactively revoke a previously released historical census.

Rerunning `compact --archive-dir <dir>` also completes interrupted retirement
of previously archived sessions. It authenticates the retained archive and every
remaining sidecar, requires the same terminal process accounting as new
archives, refuses active leases or held drain obligations, and syncs the
evidence directories before reporting reclaimed capacity. The JSON and
human reports distinguish `retired_archived_sessions` and
`retired_archived_sidecars` from newly archived sessions; `--max-sessions`
bounds both groups together.

Archive files are limited to 64 MiB; use `--max-sessions` for smaller batches.
Protected retention is also bounded and refuses overflow without retiring hot
evidence. Legacy v1 archives remain independently verifiable, but cannot restore
identities already discarded by older compaction. Neither archive version
reconstructs original admission/outcome receipt signatures or certifies replay,
quiescence or complete history. See the
[cold-archive verification contract](sdk/verifier/NATIVE_SESSION_FORENSICS.md).

#### Fleet drain history capacity

Fleet drain generations have a separate retention budget from native sessions.
When that history reaches its row or byte limit, inspect and archive settled
generations with:

```bash
franken-node ops session-inventory drain-status --json
franken-node ops session-inventory compact-drains --max-drains 256 \
  --operator-id ops-team --reason "Retain settled fleet history" --json
```

Compaction verifies each original signed census and terminal supervisor
observation, writes a product-signed archive under protected runtime evidence,
syncs it, and only then retires the matching active database rows. It always
keeps the latest generation for every project, preserving monotonic admission
revisions. Held, unapplied, unsigned, or nonterminal drains remain active.
Corrupt or contradictory signed evidence refuses compaction.

The report includes before/after row and byte usage, newly `archived_drains`,
and `retired_archived_drains` recovered after an interrupted retirement.
Rerunning the command authenticates previously published archives and completes
their outstanding retirements before archiving new history. `--max-drains`
bounds both groups together; each archive is additionally limited to 16 MiB.
Protected archive retention is bounded, and exhaustion leaves active evidence
intact. These archives establish historical local terminal accounting, not
current fleet quiescence or permission for new execution.

Auditors can authenticate the resulting archive independently, using the
product root key enrolled separately from the artifact:

```bash
franken-verifier verify --format native-session-drain-archive \
  --trusted-key-hex "$ENROLLED_PRODUCT_ROOT_PUBLIC_KEY" \
  --expected-drain-archive-sha256 "$RETAINED_ARCHIVE_SHA256" \
  < drain-archive.json
```

The optional digest pins the exact retained archive bytes. Verification checks
the archive envelope and every original census and terminal-state signature.
Returned facts omit private project paths, node identities, session nonces and
operator text. The result explicitly leaves current quiescence, complete
history and retention of newer active generations unproven. See the
[independent drain archive contract](sdk/verifier/NATIVE_SESSION_FORENSICS.md#independently-verify-compacted-drain-history).

### Registry, bench, debug

| Command | Purpose |
|---|---|
| `franken-node registry publish <package>` | Admit a signed artifact into the **local on-disk** registry (not npm or a live control-plane publish). The package path and `--version` are handler-required so `--json` failures emit `franken-node/registry-publish-error/v1` instead of a human clap error. **Required: `--version` and `--signing-key`** (raw Ed25519 32-byte key; hex, base64, or supported JSON wrapper). Optional: `--max-active-artifacts`. `--json` emits `franken-node/registry-publish-cli/v1`. |
| `franken-node registry search <query>` | Search stored active inventory. Filter the internal score with `--min-assurance`. Use `--require-hosted-build`, `--builder-policy` and `--build-attestation` for platform verification. `--json` emits `franken-node/registry-search-cli/v1` or `franken-node/registry-error-cli/v1`. |
| `franken-node registry verify <id>` | Check local integrity and optionally require hosted provenance with the same build flags as search. Check exit status and `ok` for the overall result. `--json` emits `franken-node/registry-verify-cli/v1` or `franken-node/registry-error-cli/v1`. |
| `franken-node registry gc` | Archive older registry artifacts. Optional: `--keep`. `--json` emits `franken-node/registry-gc-cli/v1`. |
| `franken-node bench run` | Run the current native binary, Node.js and Bun on the same built-in workload; all three runtimes are required. Live scenarios: `runtime-startup` (default), `json-array-reduce`. Flags: `--samples`, `--warmups`, `--timeout-ms`, `--budget-ms`, `--seed`, `--node-bin`, `--bun-bin`, `--output`, `--json`. `--fixture-mode` explicitly selects the separate deterministic fixture suite and conflicts with live execution options. JSON is always on stdout; `--json` suppresses the human summary. Reports carry a SHA256 `provenance_hash`, not an Ed25519 signature. |
| `franken-node debug explain` | Walk a signed decision-receipt through verification steps. `--receipt` is handler-required so `--json` failures emit `franken-node/debug-error-cli/v1` instead of a human clap error. `--json` emits machine-readable per-step results (`franken-node/debug-explain-cli/v1`). |
| `franken-node debug evidence` | Inspect verifier evidence artifacts. `--artifact` is handler-required so `--json` failures emit `franken-node/debug-error-cli/v1` instead of a human clap error. `--kind` accepts `auto`, `node-replay-capsule`, `provenance-attestation`, `vef-evidence-capsule`. `--json` emits machine-readable diagnostics. |
| `franken-node debug trace` | Trace a policy-activation fixture through `doctor_policy_activation` (not live guest execution). `--policy` and `--input` are handler-required so `--json` failures emit `franken-node/debug-error-cli/v1` instead of a human clap error. `--json` emits machine-readable trace (`franken-node/debug-trace-cli/v1`). |

> [!NOTE]
> Commands that declare `--json` emit machine-readable output. That flag
> is **not** on every subcommand. `bench run` always writes the JSON
> report (`provenance_hash` SHA256 content hash, not Ed25519-signed) to
> stdout; `--json` is accepted for operator/agent wrappers and suppresses
> the human summary on stderr.
> Many JSON-capable commands also accept `--structured-logs-jsonl` for
> event-coded diagnostics on stderr (see [Structured Logging and
> Observability](#structured-logging-and-observability)), and
> `--trace-id <id>` to correlate log events across processes.

The built-in examples for `runtime supervision-audit`, `runtime region-quiescence-audit`,
`trust governance-audit`, `trust fabric-convergence-audit`, `trust provenance-and-cohort-audit`,
`ops fault-schedule-audit` and `ops contract-and-transport-audit` require
`--self-test-fixture`. These exercises report `source: synthetic_self_test_fixture`
and `live_state_backed: false`. Use `migrate kit-plan --project-path .` to scan a project
or supply a pinned capsule for minimization. `ops dgis-fixture-suite` accepts
`--fixture-file` or `--seed-file` alongside its built-in examples. Both commands
require `--self-test-fixture` when you supply no input. Explicit inputs take
precedence and failed reads stop the command. A project scan reports the
archetype template separately from observed capabilities. Only the explicit
kit self-test runs the sample activation, cohort, device registration and
reference signature checks. A successful scan can still find migration blockers.

For a native run, copy `dispatch.runtime_evidence_identity_capture.session_nonce`
from the JSON report into `SESSION`. Both commands read the same retained
admission, signed outcome and provider journal under the local product root.

```bash
franken-node runtime supervision-audit --session "$SESSION" --json
franken-node runtime region-quiescence-audit --session "$SESSION" --json
```

In the `franken-node/runtime-worker-audit-cli/v1` report, `ok` covers the direct
worker and its local provider calls only. Check `outcome_kind` separately for
guest success. PIDs label the original supervisor and its direct child. Times
are monotonic milliseconds since spawn. A sent cancellation does not prove
acknowledgment, and a forced cleanup request does not prove termination.
`reaped_before_control` identifies a control change observed after the child
had already exited. External outcomes, sibling restart windows and whole-tree
quiescence remain unverified even when local accounting succeeds.

The commands exit nonzero for missing or inconsistent evidence, including a
torn journal or a prefix shorter than the signed provider count. Use a verifier
that understands v2 native outcome receipts. Older v1 receipts remain readable
but lack worker history. Session mode never fills gaps with self-test events
and rejects simulation flags. It requires the original retained evidence.

`ops dgis-fixture-suite` reports separate sources for the fragility fixtures,
the graph seed and the proof receipts. All results are offline. A file containing
a copy of a built-in fixture is still fixture evidence. The graph check compares
typed nodes, directed edges, deduplicated observations and observed time bounds
against the seed. Pass `--graph-file graph.json` to check a saved `WindowedGraph`
against the same expectations. A missing edge fails the command.

Without receipts the fixture checks can pass while proof economics remain
`unavailable`. To require a measurement, add `--proof-receipts receipts.json`
with a JSON array of fresh validation-broker execution receipts for one revision.
The CLI checks receipt and request identities, timing and execution outcomes.
Its report identifies the input by SHA-256. Empty, stale, duplicate, incomplete
or mixed-revision inputs and SLO breaches fail the command. The CLI and JSONL
diagnostic retain the outcome separately from the graph result. These checks
do not authenticate the receipt issuer or qualify a release.

Add `--structured-logs-jsonl` to these commands or to `bench run` for evidence
classification and input provenance on stderr. Use `--json` to keep human
summaries out of the diagnostic stream. For the [six-workload runtime comparison](#comparing-a-command-with-node-and-bun),
`scripts/bench_runtime_vs_node.py --require-faster-than-bun` requires the upper
95% bootstrap bound on the median time ratio to be strictly below 1.0 against
live Bun for every workload. The Node acceptance criteria also apply.
This comparison takes at least 368 measured runs per runtime and workload,
plus warmups. At that sample size each tail of the p99 order-statistic interval
has probability at most 2.5% under independent sampling. For a shorter
exploratory run, use `--require-bun --runs 30` and check
`warm_dispatch.p99_ci95.actual_coverage` before interpreting the interval.

> [!WARNING]
> **Fail-closed commands.** `incident replay` and `incident
> counterfactual` refuse to run without `--trusted-public-key` or
> `--key-dir`. `registry publish` refuses without `--version` and
> `--signing-key`. `verify release` refuses without `--key-dir`.
> `safe-mode enter` requires `--reason`, `--operator-id`, and
> `--trust-state-hash`. There are no built-in trust roots and no
> implicit defaults; this is intentional, not an ergonomics gap.

---

## Configuration

`franken_node.toml` (discovered from the working directory, the
project root, or the path passed to `--config`):

```toml
# Runtime profile: strict | balanced | legacy-risky
profile = "balanced"

[compatibility]
# API compatibility mode for migration and runtime dispatch
mode = "balanced"
# Divergence receipts are always recorded in production profiles
emit_divergence_receipts = true
# TTL for signed compatibility receipts
default_receipt_ttl_secs = 3600

[migration]
# Enable automatic rewrite suggestions
autofix = true
# Require captured Node/Bun/native agreement for runtime migration validation.
require_lockstep_validation = true

[trust]
# Revocation freshness requirements by action class
risky_requires_fresh_revocation = true
dangerous_requires_fresh_revocation = true
# Quarantine defaults
quarantine_on_high_risk = true

[replay]
# Persist high-severity replay artifacts
persist_high_severity = true
# Deterministic bundle export format version
bundle_version = "v1"
# Maximum permitted replay capsule freshness window
max_replay_capsule_freshness_secs = 3600

[registry]
# Enforce signature and provenance gates
require_signatures = true
require_provenance = true
minimum_assurance_level = 3

[fleet]
# Optional override for the persisted fleet transport state root
state_dir = ".franken-node/state/fleet"
# Fleet convergence timeout for quarantine/release operations
convergence_timeout_seconds = 120

[observability]
# Stable metrics namespace for automation
namespace = "franken_node"
emit_structured_audit_events = true

[remote]
# Default TTL for remote idempotency entries
idempotency_ttl_secs = 604800

[security]
# Maximum degraded-mode duration before suspension
max_degraded_duration_secs = 3600

# Child-process spawning has no profile default. An operator-issued opt-in is
# represented by [security.child_process_spawn] plus its nested .token table.
# The token subject must equal the policy subject reported by trusted issuance
# tooling after all non-recursive fields below are populated, and the signature
# must cover the CapabilityToken content hash. The operator trust anchor is a
# separate keyring file; it is never accepted from this project config.
# backend = "bubblewrap"
# binary_path = "/usr/bin/bwrap"
#
# Process execution authority is also explicit and token-bound: each command
# alias resolves without PATH lookup to one exact canonical executable and
# SHA-256 digest. The cwd jail, environment vocabulary, shell choice, and
# resource ceilings below are all part of the signed policy subject.
#
# [security.child_process_spawn.execution_policy]
# jailed_cwd_root = "/srv/franken-node/apps/example"
# allow_shell = false
# allowed_env_keys = ["LANG"]
# fixed_env = { LANG = "C.UTF-8" }
#
# [security.child_process_spawn.execution_policy.allowed_executables.true]
# path = "/usr/bin/true"
# sha256 = "<64 lowercase hexadecimal characters>"
#
# [security.child_process_spawn.execution_policy.limits]
# max_children = 4
# max_executable_path_bytes = 4096
# max_executable_bytes = 134217728
# max_argv_count = 128
# max_argv_bytes = 65536
# max_env_count = 128
# max_env_bytes = 65536
# max_cwd_bytes = 4096
# max_prelaunch_bytes = 131072
# max_request_bytes = 16777216
# max_stdin_bytes = 1048576
# max_output_bytes = 4194304
# max_runtime_millis = 30000

[security.network_policy]
# SSRF enforcement mode: none | monitor | block
ssrf_enforcement = "block"
# Keep the legacy boolean guard enabled while migrating older configs.
ssrf_protection_enabled = true
block_cloud_metadata = true
audit_blocked_requests = true

[engine]
# Optional path override for the franken_engine binary
# binary_path = "/usr/local/bin/franken-engine"

[runtime]
# Preferred runtime: auto | node | bun | franken-engine
preferred = "auto"
# Global cap on in-flight network-bound operations
remote_max_in_flight = 50
# Retry hint when bulkhead is saturated
bulkhead_retry_after_ms = 50
# Optional static process metadata reads in native entrypoint code, including
# supplied process.argv values and process.platform. Omitted: denied in
# strict/balanced, allowed in legacy-risky. Explicit false denies every profile.
# allow_process_shape = true
# Also FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE; environment overrides TOML.
# Replay capture retains supplied arguments and this bounded grant. It does
# not grant environment values, filesystem, network, or child-process access.
# Snapshot only these named host values for the guest. Captured replay can
# retain the values it reads. Choose non-secret settings.
# environment_allowlist = ["EXAMPLE_MODE"]
# Optional guest output directories, relative to the admitted project root.
# Create them before running; roots and their ancestors must be real directories.
# Nonempty roots grant fs_write in strict/balanced and restrict writes in every
# profile, including legacy-risky. Omission preserves the profile default.
# filesystem_write_roots = ["out", "cache"]
# Optional individual data outputs on Unix. Parent directories must exist.
# The two lists share a 64-grant limit. Keep file names outside write roots.
# filesystem_write_files = ["result.json", "summary.txt"]
# Instruction budget for one `run` in the native engine (optional; default
# strict 200M, balanced 1B, legacy-risky 5B). Also
# FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS. The wall-clock timeout still applies.
# max_instructions = 1_000_000_000
# Optional per-frame register and guest call-depth ceilings on both lanes.
# Accepted ranges: registers 1..=65_536; call depth 1..=10_000.
# max_registers = 2_048
# max_call_depth = 128
# Also FRANKEN_NODE_RUNTIME_MAX_REGISTERS and
# FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH; environment overrides TOML.
# Optional positive execution ceilings on both native lanes; omitted values
# preserve the engine defaults listed under Runtime Profiles.
# max_heap_objects = 200_000
# max_total_memory_bytes = 100_663_296
# max_console_entries = 2_000
# Accounted memory excludes console and is not process RSS. Console bytes
# retain the separate fixed engine ceiling; overflow fails without eviction.
# Independent per-module parser limits, including required/imported modules.
# Defaults are listed under Runtime Profiles. Accepted override ranges:
# source bytes 1..=2_097_152; tokens 1..=131_072. Invalid values fail closed.
# A balanced-profile opt-in for larger npm modules, without changing profile:
# max_parse_tokens = 131_072
# max_parse_source_bytes = 1_048_576
# Also FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS and
# FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES; environment overrides TOML.

[runtime.lanes.cancel]
max_concurrent = 12
priority_weight = 100
queue_limit = 24
enqueue_timeout_ms = 25
overflow_policy = "reject"

[runtime.lanes.realtime]
max_concurrent = 24
priority_weight = 60
queue_limit = 48
enqueue_timeout_ms = 75
overflow_policy = "enqueue-with-timeout"

[thresholds]
# Algorithmic/statistical thresholds (all optional, with safe defaults)
max_failure_rate = 0.05
min_quality_score = 0.8
max_variance_pct = 5.0
regression_threshold_pct = 10.0
```

`franken-node init` writes starter configuration files with the active
profile and, unless `--no-state` is supplied, bootstraps the default state
layout under `--state-dir`, `--out-dir`, or the current directory, in that
order. The config is written to `--out-dir`, or else beside that state: state
bootstrap signs the trust-card registry with the config's registry key, so the
two must travel together. Only `init --no-state` without `--out-dir` prints
the resolved starter TOML to stdout instead of writing it. `franken-node ops config-audit --json` prints the resolved
configuration with profile overlays applied.

---

## Crate Features

The `frankenengine-node` crate ships a granular feature surface. Defaults
include native execution, HTTP/process helpers and the fleet HTTP server;
additional product surfaces opt in explicitly.

| Feature | Default | Purpose |
|---|---|---|
| `engine` | ✅ | Links the sibling `frankenengine-engine` and `frankenengine-extension-host` crates. |
| `host-allocator` | ✅ | Selects `mimalloc` with `no_thp` as the CLI global allocator. |
| `http-client` | ✅ | Outbound HTTP client support (`ureq`, `url`). |
| `external-commands` | ✅ | External command/process helpers (`which`, `ctrlc`). |
| `fleet-control-plane-server` | ✅ | Live `fleet serve` HTTP coordinator on fastapi_rust/asupersync over the durable fleet store; implies `http-client`. |
| `extended-surfaces` | opt-in | Legacy umbrella over the granular product features below. |
| `control-plane` | opt-in | API middleware, fleet operations, control-plane functionality. |
| `policy-engine` | opt-in | Security policies, guardrail monitors, hardening state machines. |
| `remote-ops` | opt-in | Remote operations, distributed coordination, eviction sagas. |
| `admin-tools` | opt-in | Enterprise governance, migration tools, administrative functionality. |
| `verifier-tools` | opt-in | Verifier-specific tooling, economy, and SDK surfaces. |
| `advanced-features` | opt-in | Claims, conformance, encoding, extensions, federation, performance, and repair surfaces. |
| `test-support` | opt-in | Shared test helpers (enables `control-plane` and `admin-tools`). |
| `loom-models` | opt-in | Library-level `#[cfg(loom)]` helpers for explicit Loom invocations. |
| `asupersync-transport` | **default** | Direct `asupersync` `Cx`-checkpointed control-lane transport for `franken-node fleet agent` (with receipted degraded fallback). |
| `compression` | opt-in | Gzip/deflate support via `flate2`. |
| `cbor-serialization` | opt-in | CBOR encoding support via `ciborium`. |
| `blake3` | opt-in | Optional BLAKE3 hashing support. |
| `profiling` | opt-in | Per-hot-path latency histograms via `hdrhistogram`; absent from default builds. |

```bash
# Enable everything except packaging extras
cargo build --release -p frankenengine-node --features extended-surfaces

# Build the engine-enabled CLI with Rust's default allocator
cargo build --release -p frankenengine-node --no-default-features --features engine
```

With `--no-default-features` alone, the CLI drops its direct allocator
dependency and omits the engine. Adding `engine` still brings in
`mimalloc` through the pinned sibling. Add `host-allocator` to select
it as the CLI's global allocator. Neither switch removes the JavaScript
and TypeScript parsers or isolates host services.

Automatic OCI runtime discovery in `PlatformCapabilities::probe` requires
Unix and `external-commands`. The probe checks the executable and its
parent directories for root ownership and safe permissions. It skips
symlinks and runs `--version` with a clean environment. A host without
automatic discovery can pass explicit capabilities to `select_backend`.
Selection returns `IsolationError::BackendUnavailable` if none qualify.

---

## Architecture

```mermaid
flowchart TB
    fn["<b>franken_node</b><br/>compatibility, migration, trust UX, ops<br/>verifier SDK, fleet control,<br/>recorded incident bundles"]
    asu["<b>asupersync</b><br/>default runtime for fleet server &amp;<br/>Cx-checkpointed fleet agent transport"]
    ftui["<b>frankentui</b><br/>Elm/Bubbletea operator-console Model<br/>&amp; bordered doctor/fleet Frame screens"]
    fapi["<b>fastapi_rust</b><br/>default fleet HTTP listener<br/>authenticated durable-store routes"]
    feng["<b>franken_engine</b><br/>native JS / TS runtime<br/>+ extension host"]
    fsql["<b>frankensqlite</b><br/>published fsqlite dependency<br/>durable trust, fleet and evidence stores"]

    fn --> ftui
    fn --> fapi
    fn --> feng
    fn --> fsql
    fapi --> asu

    classDef product fill:#1f6feb,color:#fff,stroke:#0a3b91,stroke-width:1px;
    classDef plane fill:#5b3cc4,color:#fff,stroke:#3a2780,stroke-width:1px;
    classDef substrate fill:#27c93f,color:#0b1020,stroke:#1d8e2c,stroke-width:1px;
    classDef store fill:#f0c674,color:#0b1020,stroke:#a8884c,stroke-width:1px;
    class fn product;
    class asu,ftui,fapi plane;
    class feng substrate;
    class fsql store;
```

### Repository layout

| Path | Purpose |
|---|---|
| `Cargo.toml` | Workspace manifest (`crates/franken-node`, `crates/franken-security-macros`, `sdk/verifier`) |
| `crates/franken-node/src/main.rs` | Binary entrypoint and CLI dispatch |
| `crates/franken-node/src/cli_handlers/` | Command implementations and shared CLI helpers |
| `crates/franken-node/src/lib.rs` | Library exports, bounded I/O helpers, lock utilities |
| `crates/franken-node/src/cli.rs` | Stable CLI argument shapes (the contract downstream tests assert) |
| `crates/franken-node/src/config.rs` | Config discovery, profile resolution, CLI override merging |
| `crates/franken-security-macros/` | Internal proc-macro helpers |
| `sdk/verifier/src/lib.rs` | Public verifier-facing SDK (`frankenengine-verifier-sdk`) |
| `docs/specs/**` | Product contracts (gates, schemas, runbooks) |
| `tests/**`, `crates/franken-node/tests/**` | Integration, conformance, contract, e2e, golden, security, perf tests |
| `scripts/check_*.py` | About 450 Python validators for contracts, conformance, evidence and release checks |
| `.github/workflows/` | 57 legacy workflow definitions retained as static references. This repository uses `/dsr` for CI and releases. |
| `packaging/profiles.toml` | Packaging profile metadata (`local`, `dev`, `enterprise`) |

### Core source domains

| Domain | What lives there |
|---|---|
| `cli`, `config`, `main` | CLI surface, profile resolution, structured logging |
| `runtime/` | Epoch transitions, lane scheduler/router, safe-mode controller, bulkhead, resource governor, lockstep harness, hardware planner, speculation |
| `control_plane/` | Control epoch barriers, fork detection, audience tokens, MMR proofs, marker stream, divergence gate, evidence replay gate, key-role separation |
| `security/` | Constant-time comparisons, revocation freshness, threshold signatures, remote capabilities, sandbox policy compiler, SSRF policy, sybil defense, zk attestation, challenge flow, DGIS, BPET |
| `supply_chain/` | Trust cards, certification, camouflage assessment, attestation manifest |
| `migration/` | Migration audit, rewrite, validate, BPET migration gate, deterministic audit logs |
| `replay/` | Time-travel engine, replay verdicts, divergence detection |
| `tools/` | Replay bundle builder with fsync-backed durability |
| `vef/` | Verifiable Execution Fingerprint: proof service, generator, scheduler, verifier, receipt chain |
| `dgis/` | Dependency Graph Immune System: contagion simulator, fragility model, SPOF detection |
| `atc/` | Autonomous Trust Control surface contract and fingerprinting |
| `federation/` | Privacy-preserving cross-deployment threat learning, ATC↔BPET↔DGIS bridges |
| `observability/` | Evidence ledger, durability violation detection, witness ref tracking |
| `ops/` | Validation broker / planner / proof cache / debt ledger, doctor, evidence index, cleanup executor |
| `extensions/`, `registry/` | Signed extension publication, schema enforcement, GC, search |
| `connector/` | Adapter layer (CRDT, lease coordinator, durability, ecosystem compliance, rollout state, verifier SDK glue) |
| `remote/`, `api/` | Remote capability lifecycle, fleet quarantine API surface, session auth |
| `storage/` | `frankensqlite` adapter, retrievability gate, cleanup receipts |
| `verifier_economy/`, `claims/`, `encoding/`, `repair/` | Reputation/staking, claim compiler, canonical serialization, recovery orchestration |
| `sdk/verifier/` | External verifier SDK (bundle, capsule, counterfactual, top-level `lib.rs`) |

---

## Trust-State Lifecycle

A trust card moves through a small set of operationally meaningful
phases. These labels are descriptive, not enum variants in the source.
What the source models concretely is the card's
`user_facing_risk_assessment`, `revocation_status`, `audit_history`,
`camouflage_hints`, and `reputation_trend`; the diagram below shows
how those fields evolve over the lifecycle of a single card. The
registry separately validates the card snapshot under a
`SnapshotSourceContext` (`TrustedFile` for local loads, `UntrustedNetwork`
for remote refreshes), which picks the validation strategy without
being stored on the card itself.

```mermaid
stateDiagram-v2
    [*] --> Seeded: franken-node trust scan
    Seeded --> Active: trust sync (refresh from OSV)
    Active --> Consumed: revocation gate passes,<br/>action executes
    Active --> Refused: revocation frontier stale,<br/>signed refusal receipt
    Consumed --> RiskBumped: CamouflageHint severity<br/>crosses threshold
    Active --> RiskBumped: same
    RiskBumped --> RevokedQuarantined: trust quarantine /<br/>trust revoke
    Active --> RevokedQuarantined: same
    Consumed --> RevokedQuarantined: same
    RevokedQuarantined --> Active: fleet release<br/>(after remediation)
    Refused --> Active: trust sync --force
```

Every transition is recorded in the card's `audit_history` and (for
fleet-visible transitions) in the evidence ledger. A card's full history
is replayable: an auditor can reconstruct exactly which decisions ran
under which snapshot.

---

## Trust-Native Primitives

Every primitive below is implemented in `crates/franken-node/src/` and
has integration or conformance tests under `tests/` and
`crates/franken-node/tests/`. Being implemented is not the same as being
used: the last column says whether a command of the default binary (default
features) actually calls it, from a static trace of the command handlers on
2026-09-25 (bd-reality-20260923-26n9r.14). "Library only" means compiled but
reached by no command; `feature:` means compiled only with that opt-in
feature.

| Primitive | Module | Properties | Reached by the default CLI |
|---|---|---|---|
| **Trust cards** | `supply_chain::trust_card` | Publisher identity, risk assessment, audit history, version tracking, camouflage hint, HMAC-signed snapshots, trusted-vs-untrusted source context | Yes: `trust`, `trust-card`, `run` preflight. Camouflage marks come from `trust observe` and from `trust scan --deep` release-history drift |
| **Revocation freshness gates** | `security::revocation_freshness{_gate}` | SafetyTier-based (Standard/Risky/Dangerous) age policies; `now >= expires_at` fail-closed semantics; bound to capability issuance | Yes: `run` preflight, `remotecap issue`, and `trust fabric-convergence-audit` |
| **Fleet quarantine state machine** | `api::fleet_quarantine`, `control_plane::fleet_transport`, `control_plane::fleet_http_server`, `control_plane::fleet_transport_http` | `QuarantineScope`, `FleetAction` (quarantine/revoke/release), signed `DecisionReceipt`, `ConvergencePhase` tracking, durable transport, live HTTP coordinator | Partly: `fleet serve/agent/status/release/reconcile` and `trust quarantine` run over the durable store or a live coordinator with signed decision receipts; `FleetControlManager` and the release-quorum logic are library only |
| **Ecosystem reputation graph (IBD-9)** | `supply_chain::trust_graph`, `tools::reputation_graph_apis` | Publisher / extension / lockfile-dependency graph with rule-based propagation, blast radius, plus weighted reputation scoring (`rga-v1.0`), temporal decay (`DECAY_FACTOR = 0.95`), neighbor/subgraph extraction, and SHA-256 content-hashed snapshots | Yes: `trust graph` and `trust-card reputation` |
| **Deterministic incident replay** | `replay::time_travel_engine`, `tools::replay_bundle`, `storage::cas` | `WorkflowTrace` capture, environment snapshot, schema versioning, `ReplayVerdict`, CAS-backed side-effect verification, `StepNavigator` forward/backward cursor + prefix digests, fsync-backed durable serialization | Yes: `incident bundle/replay` (`--inspect-steps` and `--step <SEQ>` run `TraceBuilder` + `ReplayEngine::verify_replay_from_cas` + `StepNavigator`), `run` incident capture |
| **Counterfactual simulator** | `tools::counterfactual_replay`, `replay::time_travel_engine` + `sdk/verifier` | Re-decide a recorded incident under an alternative `--policy`; emit diff of decisions, blocked actions, and evidence | `incident counterfactual`: `--model production` re-decides run-captured host effects with the run path's per-profile capability table; `--model synthetic` scores recorded evidence. `time_travel_engine` is reached via `incident replay --inspect-steps/--step` |
| **Compatibility lockstep oracle** | `runtime::lockstep_harness`, `api::compat_gate` | `verify lockstep` defaults to Bun+franken dyad; corpus L1 treats Node as spec (matching only Bun stays fail; `child_process` aborts remain fail) | `lockstep_harness`: yes (`verify lockstep`). `compat_gate`: `feature:control-plane` |
| **Migration autopilot** | `migration::*`, BPET migration gate | Audit → rewrite → validate → rollout; Ed25519-signed `migrate rollout` transitions synced with `DeploymentStore`; unsigned JSON `MigrationRollbackPlan`; default `strict`/`balanced` `migrate validate` runs three-runtime Node/Bun/native comparison (`--static-only` skips execution) | `migration::*`: yes (`migrate`). BPET migration gate: `feature:admin-tools` |
| **Signed extension registry** | `supply_chain::extension_registry`; `registry::*`, `extensions::artifact_contract` | Ed25519-signed artifacts, capability-envelope commitments (`MacaroonCapabilityEnvelope`) verified against independently retained required-prefix checkpoints (`CapabilityEnvelopeCheckpoint`), schema enforcement, assurance levels, GC, search | Yes: `registry`, `run --registry-artifact`, and `deploy` enforce `extensions::artifact_contract` + `supply_chain::extension_registry`. `registry::*`: `feature:admin-tools` |
| **Threshold signature verification** | `security::threshold_sig` | k-of-n quorum, cached configurations, domain-separated and constant-time verification | Library only |
| **MMR proofs** | `control_plane::mmr_proofs` | Merkle-Mountain-Range inclusion/prefix proofs, raw-hash internals, rebuild/sync from marker streams | Library only |
| **Audience tokens** | `control_plane::audience_token` | Expiry, attenuation, domain separation, token chains with depth/root/leaf accessors, replay-resistant nonce window | Library only |
| **Fork detection** | `control_plane::fork_detection` | State-vector hashing, rollback proofs, marker-proof verifier, `DetectionResult` (`Converged`/`Forked`/`GapDetected`/`RollbackDetected`) | Library only |
| **Control epoch barriers** | `control_plane::control_epoch`, `epoch_transition_barrier`, `fleet_transport::SeqlockControlPage` | Validity-window policy, `EpochRejectionReason` enum, enrolled supervisor Ed25519 drain attestations, authenticated durable epoch journal, 80-byte seqlock cache | Yes: `fleet serve` (`POST /v2/fleet/epoch-barrier` commits held-population evidence and the epoch atomically) and `runtime epoch` (authenticates the durable epoch; explicit `--local-epoch` selects caller-integer simulation) |
| **Operator copilot (IBD-8)** | `security::copilot_engine`, `ops::doctor` | Value-of-Information (`VoI = L_wait - L_act`) action ranking over observed workspace pressure, incidents, safe-mode containment, stale trust state, quarantines, and pending deployments | Yes: `doctor expected-loss-actions` (`--from-report` and live `.franken-node/` probe) |
| **Zero-knowledge compliance attestations** | `security::zk_attestation` | Zero-trusted-setup Ristretto255 Pedersen commitments + Fiat–Shamir CDS94 Schnorr OR-proofs with authenticated validity windows (`zka-ristretto255-v3.0`) | Yes: `trust zk-attest` and `verify zk-attestation`; verification requires independently approved parameters through `--trusted-params-sha256` |
| **Evidence ledger** | `observability::evidence_ledger` | Append-only Ed25519-signed decision log, hash-chain prev-entry linkage, replay-attack detection, bounded capacity with eviction, optional spill-to-disk | Yes: `run` (including preflight refusals), `trust revoke`, `trust quarantine`, `trust release` and `fleet release` append signed, hash-chained entries to `.franken-node/state/evidence-ledger.db` (fleet decisions go beside the fleet state directory); `verify transparency-log` checks it |
| **Remote capability tokens** | `security::remote_cap`, `remote::*` | Scope-bound, single-use-optional Ed25519 tokens with endpoint binding | Yes: `remotecap`, `trust scan --deep/--audit`, `trust sync`, `init` |
| **DGIS adversarial topology** | `security::dgis`, `dgis::*` | Dependency contagion simulator, fragility model, SPOF detection, immunization planner | `trust scan --deep` scores maintainer fragility. `ops dgis-fixture-suite --self-test-fixture` evaluates ten fragility fixtures and verifies a deterministic seed graph. |
| **BPET evolution risk scorer** | `security::bpet`, `migration::bpet_migration_gate` | Phenotype feature extraction, calibration benchmark, exchangeability transfer, topology risk delta during rollout | Yes: `trust observe` records BPET camouflage signals on trust cards and `trust calibrate-conformal --include-bpet-benchmark` emits signed `bpet.calibration_artifact.v1` + exchangeability transfer reports (`bpet_migration_gate`: `feature:admin-tools`) |
| **ATC adversarial trajectory checker** | `security::trajectory_gaming` + `federation::atc_*` | Camouflage detection severity, ATC participation weighting, reciprocity tracking | Partly: `trust observe` authenticates collector-attributed package measurements and persists BPET camouflage findings on trust cards; federation weighting/reciprocity remains gated (`feature:advanced-features`) |
| **VEF execution receipts** | `vef::*` | Ed25519 + binary Merkle-transparency proof service (`Ed25519MerkleTransparencyV1`), generator, scheduler, verifier, linked receipt chain, fail-closed verification | Yes: `trust vef-prove` and `verify vef-proof` run the full constraint compiler, receipt chain, scheduler, `Ed25519MerkleTransparencyV1` proof service, evidence capsule, and control-transition gate; `debug evidence` verifies `vef::evidence_capsule` |
| **Verifier SDK** | `sdk/verifier` (`frankenengine-verifier-sdk`) | Independent bundle replay, capsule verification, counterfactual reasoning outside the producing runtime | Yes: `ltv attest/verify-as-of` call it; incident bundles the CLI writes verify with its `verify_incident_bundle`; it also builds standalone |

### Verify ZK compliance under approved parameters

Supply the parameter digest retained from your trusted policy or issuance
workflow when verifying a candidate proof:

```bash
franken-node verify zk-attestation attestation.json \
  --trusted-params-sha256 "$APPROVED_ZK_PARAMS_SHA256" \
  --json
```

The digest must contain exactly 64 lowercase hexadecimal characters. It binds
the policy statement, threshold or allowlist relation, verifier key identifier,
epoch, and challenge nonce. A valid proof under a different or weaker policy
is rejected even when it uses the same policy identifier. Missing, malformed,
or mismatched pins cannot produce a successful verification result.

`trust zk-attest --json` reports `params_sha256`, and its human output includes
the same digest. Retain that value separately when the policy and issuance
operation are trusted. Reading a digest from an untrusted candidate and passing
it straight back as the approval pin does not establish trust. A successful
verification reports `verified_params_sha256`; rejected evidence omits it.

The v3 proof authenticates its generation and expiration times. Historical v2
proofs require regeneration. The command verifies the approved cryptographic
statement and its validity interval; it does not discover remote revocations
or establish that a workload executed.

---

## The Trust Gradient

Trust in franken-node is graduated rather than binary. The diagram is
the full model for a signed extension; not every command passes every
gate. `run` checks the dependency's trust card, the revocation frontier
and the runtime profile. Registry admission, provenance and capability
scope apply to the `registry` and `remotecap` commands, not to npm
dependencies at `run`. The gates layer:

```mermaid
flowchart TD
    A["Publisher identity<br/>Ed25519 signing key"] --> B["Signed artifact in registry<br/><code>--signing-key</code>, <code>--version</code>"]
    B --> C["Provenance + assurance check<br/><code>require_provenance</code>, <code>minimum_assurance_level</code>"]
    C --> D["Trust card snapshot<br/>publisher, version, audit history, camouflage"]
    D --> E["Revocation freshness gate<br/><code>SafetyTier</code> vs. frontier age"]
    E --> F["Capability scope<br/>audience token + endpoint binding"]
    F --> G["Runtime policy profile<br/>strict | balanced | legacy-risky"]
    G --> H["Decision receipt<br/>run outcomes appended to the evidence ledger"]

    classDef identity fill:#1f6feb,color:#fff,stroke:#0a3b91;
    classDef storage fill:#5b3cc4,color:#fff,stroke:#3a2780;
    classDef policy fill:#f0c674,color:#0b1020,stroke:#a8884c;
    classDef audit fill:#27c93f,color:#0b1020,stroke:#1d8e2c;
    class A,B identity;
    class C,D storage;
    class E,F,G policy;
    class H audit;
```

Each layer can fail closed independently. The gate-by-gate decomposition
is what enables the counterfactual simulator to answer "would tightening
*one* gate have prevented this?" rather than just "was this incident
preventable?".

The same model in words:

1. **Identity.** Every publish path requires an Ed25519 signing key and
   an explicit `--version`. There is no anonymous publish path.
2. **Storage integrity.** The registry recomputes the artifact hash on
   read and verifies the signature in constant time.
3. **Provenance.** `registry.require_provenance = true` rejects
   artifacts that did not arrive with attestation metadata.
4. **Reputation.** Trust cards aggregate what scans and syncs observe
   (vulnerabilities, typosquats, package age, maintainer fragility).
   Camouflage assessment raises a card's risk from `trust observe`
   measurements and from `trust scan --deep` release-history drift.
5. **Currency.** Revocation freshness gates refuse risky and dangerous
   actions when the local frontier is older than policy allows.
6. **Audience.** Capability tokens are bound to specific endpoints and
   operations; a token issued for one endpoint cannot be used at
   another.
7. **Profile.** The operator-selected runtime profile sets thresholds
   for every gate above, all at once.
8. **Audit.** Decisions leave receipts: every `run` writes a SHA-256
   execution receipt, `trust revoke`/`trust quarantine`/`incident bundle`
   export signed decision receipts with `--receipt-out`, `fleet
   release/reconcile` sign their decision and convergence receipts, and
   sentinel escalations are signed. Each `run` also appends a signed,
   hash-chained entry (receipt id and hash, exit code, containment
   verdict, host-effect chain head) to the durable evidence ledger, as do
   preflight refusals, `trust revoke`/`quarantine`/`release` and `fleet
   release`; `verify transparency-log .franken-node/state/evidence-ledger.db
   --public-key .franken-node/keys/receipt-signing.pub` checks the chain.

---

## Remote Capability Operations

A capability token is bound to a specific **remote operation** plus an
endpoint. The operation vocabulary is enumerated in
`security::remote_cap::RemoteOperation`:

| Operation | Canonical name | Used for |
|---|---|---|
| `NetworkEgress` | `network_egress` | Generic outbound network calls |
| `FederationSync` | `federation_sync` | Pulling federated state from a peer deployment |
| `RevocationFetch` | `revocation_fetch` | Pulling fresh revocation frontiers |
| `RemoteAttestationVerify` | `remote_attestation_verify` | Verifying an attestation served by a remote service |
| `TelemetryExport` | `telemetry_export` | Shipping telemetry to an external sink |
| `RemoteComputation` | `remote_computation` | Off-host compute (e.g., remote proof generation) |
| `ArtifactUpload` | `artifact_upload` | Publishing artifacts to a remote registry |

The capability gate also tracks a `ConnectivityMode`:

- `Connected`: outbound network is permitted under policy.
- `LocalOnly`: every remote operation fails closed regardless of the
  capability token; useful in safe mode or for offline replays.

The CLI signs grants with Ed25519. `FRANKEN_NODE_REMOTECAP_KEY` overrides
the project's `.franken-node/keys/remotecap-signing.key`. A missing key or
an empty override prevents issuance. The [RemoteCap contract](docs/specs/remote_cap_contract.md)
defines key derivation and the signed bytes. Reissue older shared-secret
grants before using them with the CLI.

`RemoteScope` aggregates the set of allowed operations on a token.
Single-use tokens (`remotecap issue --single-use`) burn their scope
after one accepted use; reuse fails closed. `remotecap use` is a consuming
authorization dry-run; `remotecap verify` checks without consuming.

`remotecap invoke` performs one HTTP(S) exchange using a token with
`network_egress` scope and the resolved project's network policy:

```bash
franken-node remotecap issue --scope network_egress \
  --endpoint https://hooks.example.com/events --single-use \
  --operator-approved --json > capability.json
franken-node remotecap invoke --token-file capability.json \
  --endpoint https://hooks.example.com/events --method POST \
  --body-file event.json --content-type application/json --json
```

GET and HEAD carry no body; POST, PUT, PATCH and DELETE accept a body file
up to 1 MiB. The response limit includes HTTP headers and framing, with a
default and maximum of 1 MiB. The default 10-second network deadline spans
DNS, connection, request transmission and response reading; `--timeout-ms`
accepts 1 through 60,000 milliseconds. DNS/address pinning and TLS use the
same native provider as guest egress. Private destinations remain subject
to the configured SSRF policy. The request contains fixed headers plus an
optional Content-Type; it does not inherit proxy settings, cookies or
authentication headers. Redirects and application retries are disabled.
Canonical URL paths reject encoded routing delimiters. Query values are
transmitted unchanged, subject to the existing token endpoint validation.

Before dispatch, the command requires a receipt signing key and durably
records the exact request commitment and network-policy digest in
`.franken-node/state/evidence-ledger.db`. Admission serializes with the
project's durable revocation store, consumes single-use authority and checks
expiry again after storage waits. A later revocation prevents subsequent
admission; it does not cancel a request already admitted. The terminal
signed entry links the prepared entry to either a complete observed HTTP
response or an indeterminate outcome. JSON includes the bounded response
body and its digest; the ledger retains hashes and lengths without storing
the response body. Verify entries against the operator's independently
trusted receipt key.

A 2xx response with a durably recorded terminal entry is CLI success. It
does not establish that a remote transaction committed. Non-2xx responses,
network failures, truncated or oversized responses, and failed terminal
evidence publication return nonzero with their observed state. A prepared
entry without a terminal successor remains unresolved after interruption.
Single-use tokens stay spent after uncertain outcomes; the command never
automatically repeats the operation.

---

## Capability Artifact Format

Extensions that want to declare exactly what capabilities they expect
ship a **capability artifact** alongside their package. The format is
governed by `extensions::artifact_contract` with
`SCHEMA_VERSION = "capability-artifact-v1.0"`. The shape:

| Type | Purpose |
|---|---|
| `CapabilityEntry` | One requested capability with bounded inputs (`ARTIFACT_TOKEN_INPUT_POLICY`) |
| `CapabilityContract` | The full list of `CapabilityEntry` items the extension declares; subject to `ARTIFACT_CAPABILITY_LIST_POLICY` length bounds |
| `ExtensionArtifact` | The wire-format artifact: contract + signature + provenance metadata |
| `AdmissionDenialReason` | Typed refusal reason emitted when the registry refuses admission |

The module exports stable `event_codes`, `error_codes`, and `invariants`
sub-modules so a SIEM filter or auditor can pin on the codes without
parsing message text. Admission is fail-closed: every refusal produces
a typed `AdmissionDenialReason` and (where appropriate) a signed
decision receipt.

`franken-node registry publish` accepts the artifact alongside the
package; `franken-node registry verify <id>` recomputes the contract
hash and validates the signature in constant time.

---

## How the Primitives Work

### Trust cards

A trust card is a per-extension record carrying publisher identity, audit
history, version chain, vulnerability state, camouflage assessment, and
revocation status. Cards are HMAC-signed snapshots; the registry loads
them under a `SnapshotSourceContext` of either `TrustedFile`
(operator-managed local loads, lazy validation) or `UntrustedNetwork`
(remote refreshes during `trust sync`, eager pre-parse signature check
and a hard JSON size cap). The card itself carries `card_hash` and
`registry_signature` so its integrity is verifiable regardless of which
context loaded it.

Camouflage assessment is produced by `security::bpet::camouflage_detector`
and surfaced through `security::trajectory_gaming::CamouflageHint`, whose
`kind` is one of `PhaseShift`, `Dropout`, `DistributionMismatch`, or
`GradualCreep`. Each hint carries a numeric `severity` and an evidence
map. `supply_chain::trust_card::apply_camouflage_assessment` raises the
card's risk class when severity crosses the configured threshold. Hints
accumulate across snapshots so future evaluations see the trajectory, not
just the latest sample.

### Revocation freshness gates

`security::revocation_freshness` defines a `SafetyTier` enum (Standard,
Risky, Dangerous) and a per-tier maximum age policy. Before a risky or
dangerous action runs, the runtime asks: is the local revocation frontier
fresher than `policy.max_age_for(tier)`?

- The **revocation frontier** is a value recorded in the durable trust
  registry: the time of the last `trust sync --force` in which every trust
  signal was fetched from the network without error. It is never inferred
  from file timestamps, which the database rewrites even on read-only access.
  A missing frontier counts as stale.
- `run` applies the gate when it admits a dependency on the strength of
  its trust card, both at preflight and again at execution time (TOCTOU
  recheck). `strict` maps to Dangerous (5 min) and refuses a stale or
  missing frontier (`revocation_stale`). `balanced` maps to Risky (1 h) and
  admits with a preflight warning instead. `legacy-risky` is Standard, with
  no age floor.
- Declared dependencies with no trust registry at all block `run` under
  `strict`/`balanced` (`registry_missing`); `legacy-risky` warns.
- A dependency whose trust card is High or Critical risk (known advisories
  from `trust sync`/`trust scan --audit`, or a suspected typosquat) blocks
  `run` under `strict` (`high_risk`). `balanced` admits it with a preflight
  warning.
- `remotecap issue` is always Dangerous: it needs a frontier recorded within
  the last 5 minutes in the working directory's registry. The local
  revoked-token list (`remotecap revoke`) is authoritative and is not
  treated as a freshness signal.
- If the gate fails the action does not execute; the operator gets an
  explicit `revocation freshness gate denied …` error and a
  `trust sync --force` recommendation.

### Threshold signatures (k-of-n)

`security::threshold_sig` verifies signatures where any **k of n** named
signers must produce a valid Ed25519 signature over the canonical message
form. The verification path:

1. Canonicalize the input with a domain separator (`b"threshold_sig_verify_v2:"`).
2. Length-prefix each variable-length field individually.
3. Decode each presented signature and run the Ed25519 verify in constant
   time against the corresponding cached public key.
4. Tally successes; require at least `k`. Tally is bounded by `n` and
   uses `saturating_add` to defeat overflow-based bypass.

The verification path is the `verify_threshold` / `verify_threshold_cached`
public API in `security::threshold_sig`; the cached form pre-decodes the
signer set once and re-uses it across many verifications of the same
quorum.

### MMR proofs (Merkle Mountain Range)

`control_plane::mmr_proofs` maintains an append-only log shaped as an MMR.
Each leaf is the canonical hash of an evidence entry; each peak is a
binary tree over the leaves under it. Two proofs are supported:

- **Inclusion**: Given a leaf and the current peaks, prove the leaf is at
  position `i`. Verifier reconstructs the peak hashes from sibling hashes
  along the path and compares against the published root.
- **Prefix**: Given a prior root at size `s1` and the current root at
  size `s2 >= s1`, prove the log only ever grew (the prefix at `s1` is
  unchanged). Verifier reconstructs old peaks from new ones and bagged
  intermediate hashes.

Hash inputs are domain-separated (`b"mmr_proofs_leaf_v1:"`,
`b"mmr_proofs_node_v1:"`, `b"mmr_proofs_v1:"`) and length-prefixed.
Internal storage uses raw hashes to avoid per-step allocation in proof
generation.

### Audience tokens

`control_plane::audience_token::AudienceBoundToken` binds a credential to
one or more **audiences** (the intended recipient service identifiers).
The canonical fields:

- `token_id`, `issuer`: bounded-length identifiers.
- `audience: Vec<String>`: every recipient that may legitimately accept
  this token. A relying party whose identity is not in the list rejects
  it.
- `capabilities: BTreeSet<ActionScope>`: granted action scopes,
  strictly attenuated on each delegation.
- `issued_at`, `expires_at`: UTC millis; fail-closed when
  `now >= expires_at`.
- `nonce`: replay-detection nonce. The runtime consults a bounded
  recently-seen window so replays are caught even if the issuer reuses an
  ID across epochs.
- `parent_token_hash: Option<String>`: the hash of the parent token
  (`None` for root tokens). A sub-token inherits and may only attenuate.
- `max_delegation_depth: u8`: caps how many further delegations are
  allowed; `0` means the token cannot be further delegated.

The signature is verified in constant time against the issuer's public
key. The canonical preimage begins with the domain separator
`b"audience_bound_token_signature_v1:"`, then length-prefixes every
variable-length field (token_id, issuer, each audience entry, each
capability label, nonce, parent hash) and little-endian-encodes the
numeric fields.

### Fork detection

`control_plane::fork_detection` maintains a **state vector** (a hash
commitment over each replica's observable state at a given epoch) plus
a parent-hash chain that pins the rollback boundary. On each tick, the
runtime compares its state vector against peers received via the control
plane and emits one of four `DetectionResult` outcomes:

- `Converged`: both replicas share identical state at the same epoch.
- `Forked`: same epoch but different state hashes. The runtime emits a
  divergence receipt for replay.
- `GapDetected`: epoch difference exceeds one. Reconciliation is
  required before further decisions can be issued.
- `RollbackDetected`: the parent-hash chain is broken, indicating an
  unauthorized rollback. The runtime refuses to accept the offending
  state and the operator must investigate.

Each detection result carries a stable label (`CONVERGED`, `FORKED`,
`GAP_DETECTED`, `ROLLBACK_DETECTED`) suitable for logs and metrics. Only
`Converged` is treated as safe; the other three trigger evidence emission
and gate subsequent decisions.

### Control epoch barriers

`control_plane::control_epoch` defines a monotonic epoch counter that
advances on every control-plane transition (policy change, fleet action,
schema migration). Each artifact carries an epoch field. Before applying
an artifact:

1. The validity window check confirms the artifact's epoch is acceptable
   relative to the current epoch.
2. Counter arithmetic uses `saturating_add` to defeat overflow-based
   bypass.
3. Rejected artifacts emit a typed `EpochRejectionReason`, one of
   `InvalidArtifactId`, `FutureEpoch`, or `ExpiredEpoch`, and are
   recorded as `EpochArtifactEvent` entries so post-mortems can trace why
   the artifact was refused. Each variant maps to a stable label
   (`EPOCH_REJECT_INVALID_ARTIFACT_ID`, `EPOCH_REJECT_FUTURE`,
   `EPOCH_REJECT_EXPIRED`) for downstream consumers.

### DGIS contagion simulator

`dgis::contagion_simulator::simulate` takes a `ContagionGraph` (defined
in the sibling module `dgis::contagion_graph` with `ContagionEdge` and
`EdgeKind` types) plus an `initial_infected: &[NodeId]` slice and a
`SimulatorConfig`, and simulates adversarial spread against a configured
`ContagionProfile`. Each tick advances an `InfectionState`
tracking per-node exposure (`exposure_of(node)`), the set of currently
infected nodes, and a saturating step counter. The simulator is
**deterministic**: a fixed seed and profile yield an identical
`SimulationTrace`, so a snapshot can be replayed bit-exactly.

Termination is classified by `TerminationReason` and reported alongside
the trajectory. The simulator sits next to two complementary DGIS
modules in the same crate: `dgis::fragility_model` (whose
`FragilityFactor`, `FragilityScore`, `MaintainerProfile`, and
`PublisherProfile` types classify per-node brittleness against
maintainer / publisher signals) and `dgis::spof_detection` (which
consumes the fragility model to pinpoint single points of failure).
A separate `security::dgis::update_copilot` module produces
`TopologyRiskMetrics` that the BPET subsystem can ingest via
`security::bpet::dgis_fusion`; the BPET evolution risk scorer described
below operates on those topology metrics rather than on the contagion
simulator's `InfectionState` directly.

### BPET evolution risk scorer

`trust observe` connects signed, collector-attributed package measurements to
the BPET camouflage detector and durable trust cards. Four comparable samples
enable trajectory analysis; observed camouflage can raise the package's risk.
The command checks an independently pinned collector key, exact version and
artifact bindings, measurement continuity, and observation replay protection.
See [Signed behavioral observations](docs/TRUST_BEHAVIORAL_OBSERVATIONS.md) for
the CLI, collector signing API, units, and storage limits. Native application
effect ledgers and package candidates do not establish which dependency made
each call, so this surface consumes isolated-package collector observations.

`security::bpet::evolution_risk_scorer::compute_risk_score` takes a
`FeatureVector` of four normalized features (each in `[0.0, 1.0]`):

- `drift` — distributional drift of the observed behavior
- `regime_shift` — probability that behavior has crossed a regime
  boundary
- `hazard` — current hazard rate from the extension's reliability
  baseline
- `provenance` — confidence in the publisher / supply-chain provenance
  inputs

It applies a `WeightingPolicy` (also four-dimensional, validated to be
finite, non-negative, and sum-to-one within `SUM_TOLERANCE`) and emits
an `ExplanationVector` plus a `ConfidenceInterval`. Companion modules
extend the surface: `phenotype_extractor` (lifts evidence into
`ExtractedFeature::{Known, Partial, Unknown}` annotations), `dgis_fusion`
(folds `security::dgis::update_copilot::TopologyRiskMetrics` into the
scorer's inputs), `trust_surface_integration` (mutates trust cards via
`trust_card_mutation_from_guidance` and produces adversary-posterior
updates), and `federation::bpet_atc_bridge` (carries the scorer output
into the federation layer).

`migration::bpet_migration_gate` is an independent admission gate that
operates on `TrajectorySnapshot`/`TrajectoryDelta` inputs via
`evaluate_admission` and `evaluate_rollout_health`; a sufficient delta
versus the prior version raises the migration's required assurance level
before the gate will admit it.

### VEF execution receipts

`vef::*` produces **Verifiable Execution Fingerprints**: a hash-linked
chain of signed receipts over execution segments. The chain is built from
`ReceiptChainEntry` items, each containing:

- `index`: monotonic position in the chain.
- `prev_chain_hash`: the prior entry's chain hash, so any tampering
  breaks every downstream entry.
- `receipt_hash`: canonical hash over the entry's `ExecutionReceipt`
  (which carries the segment's inputs, outputs, and worker identity).
- `chain_hash`: `H(prev_chain_hash || receipt_hash)` for this entry.
- `appended_at_millis`, `trace_id`: for correlation.

`ReceiptCheckpoint` entries periodically commit the chain head plus an
inclusive index range so partial verification is cheap. Verification
(`vef::receipt_chain::verify_integrity`, `verify_entries_and_checkpoints`)
recomputes each `chain_hash` and matches it against the recorded value;
`vef::proof_verifier` then checks the per-receipt signatures.
`sdk/verifier` consumes these so an external party can validate a
sequence of segments without trusting the producer.

### Time-travel replay engine

`incident replay` re-derives recorded bundle integrity by default, invokes
`replay::time_travel_engine` (`TraceBuilder` + `ReplayEngine::verify_replay_from_cas`
+ `StepNavigator`) for step-by-step inspection via `--inspect-steps` and `--step <SEQ>`,
and runs `ops::native_replay` + the native execution orchestrator for live captured
guest re-execution via `--execute`. The `replay::time_travel_engine` module captures
a `WorkflowTrace`: the sequence of
steps, their inputs and outputs, the environment snapshot at the start of
the workflow, schema version metadata, and the side-effect declarations
required to reproduce them. Its replay re-executes the trace against the
same schema version and produces a `ReplayResult` whose `verdict` is one
of:

- `ReplayVerdict::Identical`: every step's output and side-effects
  matched the captured values.
- `ReplayVerdict::Diverged(count)`: `count` steps diverged; details
  appear as `Divergence` entries indexed in the result.

Each `Divergence` carries a typed `DivergenceKind`:

- `OutputMismatch`: output bytes differ.
- `SideEffectMismatch`: declared/observed side-effects differ.
- `FullMismatch`: both output and side-effects differ.
- `ClockDrift { expected_ns, actual_ns, drift_ns, tolerance_ns }`:
  timestamp drift exceeded the tolerance window.

Bundle export is fsync-backed and uses an atomic-rename TempFileGuard, so
crash recovery leaves either the prior bundle or the new one; never a
torn write.

---

## Incident Bundle Anatomy

A `.fnbundle` produced by `franken-node incident bundle` is a single
canonical JSON artifact (keys sorted, no floats) built from an incident
evidence package (`.franken-node/state/incidents/<id>/evidence.v1.json`).

Captured source packages retain their evidence fields at the top level and add
`source_signature`. This Ed25519 seal covers the complete canonical source:
events, metadata, detector, severity, trace, evidence references, and run receipt
and host-effect chain bindings. Its signature domain is separate from bundle
signatures. The configured receipt-signing authority authenticates the source
before export; `--receipt-signing-key` selects the exported bundle signer and
does not replace that source authority. Missing or invalid source signatures,
duplicate JSON keys, and unknown source-schema fields are rejected.

Recorded native runs also bind a complete `receipt_snapshot` to their run
metadata and engine ledger under a product record signature. Capture verifies
this record and the engine's session identity, signature, and effect chain.
Editing both advertised receipt hashes or substituting receipt metadata cannot
satisfy that binding. Existing unsigned run records must be recreated by a
fresh run before they can supply authenticated runtime capture. A fresh run
can repeat effects and cannot establish the history of the original attempt.

For `incident capture --from-run`, a bare receipt ID selects the matching
record in the project's active or archived receipt store. Use an explicit
path such as `./copy` to select a file whose name also looks like an ID.

Native execution failures with a recovered dispatch report pass through the same
SSRF quarantine, Sentinel enforcement, receipt persistence, and automatic incident
capture as successful executions. Throwing after a denied effect cannot skip those
controls. The receipt commits the original `execution_failure` before its identity
and hash are derived, and the durable run decision records the failed attempt as
`Deny`. A recovered ledger retains its independently verified engine identity and
can be captured and bundled later; an unavailable finalized ledger remains absent.

For these failures, `run --json` preserves the
`franken-node/run-failure-effect-evidence/v2` envelope and its `error`,
`captured_output`, and `host_effect_ledger`, adding `receipt`, `receipt_path`, and
`dispatch`. The command still exits nonzero. If receipt persistence itself fails,
the envelope retains the original failure and console and reports
`persistence_error`, without inventing a persisted receipt. `--console-only`
continues to emit the guest streams without receipt or incident notices.

On an ordinary failure, check `effect_evidence.status`. A `verified_ledger`
means the command reopened the saved receipt and authenticated its run
record and session ledger. Count each entry once by receipt, session and
sequence. The top-level and dispatch ledgers represent the same chain.
An `unknown` status includes a reason code and supplies no verified counts.
Zero recorded entries can also follow an early capability refusal. For
terminal file write denials, `receipt.write_refusal.stage` distinguishes a
`capability_gate` refusal before admission from a `recorded_denial` with
its own host effect sequence number.

The CLI reports `external_state` as `unobserved`. The counters
`completed_fs_write_operations`, `denied_fs_write_operations` and
`failed_fs_write_operations` count requests requiring write authority.
They include operations such as rename and truncate. A successful direct
write commits to the target path in `args_hash` and the submitted bytes in
the pre-state, result and post-state hashes. For a metadata operation,
the arguments include the operation and path, the pre-state hash covers
input data, and the result and post-state hashes cover the typed response.
These hashes cannot establish the resulting file contents or how many
identical appends are visible now. Check the destination before retrying.

Native timeouts also retain an execution receipt. Its `interruption_evidence`
binds the parent-observed write-ahead journal before receipt identity and hashing.
The signed durable `Deny` decision includes that journal, the complete
`run_receipt_snapshot`, and the authenticated session identity context, so the
observation remains inspectable if the separate receipt file becomes unavailable.
The decision signs the parent's observation; session identity alone does not
authenticate a finalized engine outcome. An unmatched admission remains
`interrupted_indeterminate`, a provider-return marker remains `provider_returned`,
and `replay_certified` stays false, including when worker cleanup is unproven.

Timeout JSON retains the `franken-node/native-effect-interruption-evidence/v1`
fields and adds `error`, `receipt`, `receipt_path`, and `dispatch`.
`guest_output_available: false` makes clear that the interrupted worker did not
supply its final console response. Receipt-storage failure retains the journal
and original timeout error with a separate `persistence_error`. Interrupted runs
remain nonzero failures, produce no fabricated finalized host-effect ledger or
automatic replay capture, and remain visible as source errors in incident
coverage. `incident capture --from-run` explicitly refuses to certify them.

Native host-I/O admissions now survive supervisor loss. Before starting a
worker, the supervisor creates a private signed journal bound to the original
signed session admission. For each filesystem or network provider call that
passes the existing policy gates, the worker sends its sequence and request
commitment, then waits. The supervisor signs, appends and synchronizes that
admission before acknowledging the exact request over the authenticated
control channel. Only that acknowledgment releases the provider. A storage,
transport or acknowledgment failure refuses the call; cancellation and lost
parent liveness wake a waiting worker without granting it permission.

Provider-return markers are retained separately after the call returns. A
crash between admission and a retained return leaves an indeterminate call,
even if the external operation actually completed. The journal is bounded to
2,048 effect events and 4 MiB, and reserves room for a return before admitting
another call. Storage synchronization runs outside the supervisor's deadline
loop. The private worker protocol is v9; older configured workers cannot
accept this acknowledgment contract.

The retained supervisor evidence can be exported separately, including after
the original application or project has been moved. Select a session UUID from
`incident sessions --json`, which also reports verified durable-journal counts,
or retain the UUID from the original run's identity capture, then choose an
operator-controlled destination:

```bash
franken-node incident capture --from-session SESSION_UUID \
  --out /srv/operator-evidence/session.fnforensics.json --json

franken-verifier verify --format native-session-forensics \
  --trusted-key-hex "$TRUSTED_PRODUCT_ROOT_HEX" \
  < /srv/operator-evidence/session.fnforensics.json
```

`TRUSTED_PRODUCT_ROOT_HEX` is the independently trusted 32-byte product-root
public key in hexadecimal. The verifier does not select a trust anchor from the
artifact. It authenticates the original admission commitment and, when present,
the original supervisor outcome signature without consulting the runtime,
workspace, database or network. Nested duplicate JSON keys, altered commitments,
cross-session outcomes and inconsistent journal states are rejected. Its bounded
summary includes the session, project, observation state and effect counts; the
private panic text and request commitments remain in the artifact.

Exports containing a retained journal use
`franken-node/native-session-forensics/v2` with a 32 MiB artifact limit;
historical v1 exports remain supported with their original 16 MiB limit. The
verifier authenticates each journal record, its hash-chain predecessor and its
binding to the admission, and checks agreement with any signed terminal
observation. A final incomplete line can leave a verified prefix with
`trailing_partial_record: true`; a malformed complete record is rejected.

Before admitting a new worker, the supervisor also atomically retains the full
canonical admission body alongside its signed commitment. Retention is bounded
to 16,384 files and 256 MiB, including abandoned publications; exhaustion refuses
admission without discarding evidence. This independent body lets session export
survive a missing inventory database, a missing session row, or an unreadable
SQLite database. The original product-root identity, admission signature, signed
outcome, journal and frozen sources are still authenticated. A readable
contradictory or malformed row, damaged retained evidence, or an unsafe database
path or permission refuses export.

The export CLI reports `inventory_projection` as `matched`, `missing_database`,
`missing_admission`, or `unreadable_database`; the last includes a bounded
`inventory_diagnostic`. Preserve the session UUID and independently trusted
public key with the original run. Older sessions without a retained admission
body still require their original valid database row.

Discovery also scans the bounded retained admission directory, so operators can
find original session UUIDs even after inventory loss:

```bash
franken-node incident sessions --project /srv/application --json
```

The listing combines remaining database rows with independently authenticated
admissions, without duplicating sessions or repairing the database. Missing or
unreadable projections remain explicit source errors. Present contradictory
rows and unsafe database paths refuse recovery. An invalid outcome leaves its
valid admission visible as `outcome_unverified`; a missing signed outcome stays
`pending_liveness_unknown`. Project filtering follows signature verification,
and the original project directory need not still exist. These discovered
records also feed incident listings and coverage inspection; recovery grants no
replay, quiescence or historical-completeness claim.

Session export opens existing protected evidence read-only. It does not create
replacement authority, repair the inventory or retry an effect. Publication uses
an owner-only staged file, a durable sync and an atomic no-clobber operation;
existing output is preserved. Without `--out`, the destination is
`INC-SESSION-<UUID>.fnforensics.json` in the current directory. `--from-session`
and `--from-run` are mutually exclusive, and `--severity` applies only to run
capture because session export preserves the original signed observations.

A missing signed outcome yields a `pending` export, including any independently
verified durable journal, even if an unsigned database projection claims
completion. Missing admission authority,
corrupt retained evidence or disagreement with a signed outcome refuses export.
These artifacts establish authenticated supervisor observations. They carry
`replay_certified: false`, `quiescence_certified: false` and
`historical_completeness: false`, and do not increase incident replay coverage.
If the parent dies before retaining its terminal outcome, the durable provider
prefix remains exportable and the session stays pending. It cannot certify that
a worker or external effect has stopped. Journal scope is
`host_io_provider_calls`; process spawning and the captured environment snapshot
use separate paths. Original replay sources are not recovered from this journal,
and a signed prefix alone cannot establish that later records were never lost.

Live controls can also stop a worker cooperatively. When that worker returns a
valid final response within the bounded drain period, the interruption envelope
additionally exposes `verified_final_host_effect_ledger`, also retained in
`dispatch.host_effect_ledger` and the signed durable run decision. This is the
worker's separately verified final ledger; the parent's WAL entries keep their
original meaning. The original control refusal still makes the run fail, and
replay certification remains unavailable. The final ledger is emitted even if
receipt persistence fails. A cancellation observed after an admitted network
call is recorded as a failed attempt with potentially unknown external effects,
never as a pre-execution denial.

An explicit `--evidence-path` can still import operator-authored evidence;
the export reports `source_authenticated: false`. Captured-store files and inputs
that contain source signatures or runtime-run claims still require source
authentication, including when an explicit path is supplied. Listing a corrupted
captured source reports it as invalid, and repeated capture authenticates an
existing source before returning `already_captured`.

`ops incident-coverage` measures retained durable run decisions and discoverable
run records, derives incident eligibility from authenticated security outcomes,
and matches captured sources to their signed bundles. Missing files associated
with retained decisions remain visible. Clean successful Node/Bun runs are
excluded from native-ledger checks only by their authenticated durable decisions,
never by an editable receipt runtime label; JSON counts those exclusions separately.
A requested coverage floor fails when
the measured population is empty, unreadable, or unauthenticated. Its reported
`population_scope` does not establish historical completeness after deletion
or rollback of the local inventory and trust material.

Durable decisions use `chain-v1:<hex>` Ed25519 signatures. A distinct signing
domain binds the entry contents and its exact predecessor before the append
transaction commits. Deleting a middle entry and editing the next link therefore
invalidates the signature, even when the remaining hash links match. The
in-memory ledger refuses to fill in or normalize a predecessor covered by this
signature. Standalone content signatures retain their existing contract.

`verify transparency-log --public-key` requires an empty predecessor at genesis
and authenticated links throughout the retained chain. JSON reports
`chain_links_authenticated`, `unbound_signature_entries`, and `head_hash`.
An older log with valid standalone signatures has `signatures_verified: true`
but `status: "unproven"` and exits nonzero; coverage refuses to treat that log as
an authenticated inventory. Existing rows are preserved and never silently
re-signed into proof of a history that was not authenticated at append time.

A genuine older prefix still has valid signatures. To detect that rollback,
retain an authenticated `head_hash` separately and supply it later with
`--expected-head-hash`. A matching authenticated chain reports
`checkpoint_verified: true`; a different or truncated head reports a checkpoint
error and exits nonzero. The checkpoint establishes the expected retained head,
not freshness beyond the operator's trusted observation. Without a checkpoint,
`valid` establishes the retained chain only. The verifier rejects logs exceeding
its 10,000-entry limit instead of silently checking a truncated window.

The exported bundle's fields (`tools::replay_bundle::ReplayBundle`):

| Field | Purpose |
|---|---|
| `bundle_id`, `incident_id`, `created_at` | Stable identifiers; `bundle_id` and `created_at` are derived deterministically from the timeline. |
| `policy_version` | The policy version recorded with the evidence. |
| `timeline` | Ordered `TimelineEvent`s: `sequence_number`, `timestamp`, `event_type`, `payload`, `causal_parent`. |
| `initial_state_snapshot` | The captured state at the start of the window. |
| `manifest` | Event count, time span, chunk count, compressed size, and `decision_sequence_hash` over timeline + initial state + policy version. |
| `chunks` | Gzip-sized `BundleChunk` segments of the timeline. |
| `evidence_refs`, `trust_artifact_refs` | Relative pointers to the evidence behind each event (omitted when empty). |
| `integrity_hash` | `SHA-256("replay_bundle_hash_v1:" ‖ canonical JSON of every field above)`. |
| `signature` | Ed25519 over `"replay_bundle_sig_v1:" ‖ u64_le(len) ‖ integrity_hash`, with the signer's public key, key id, source and trust scope. |

`incident replay` recomputes the integrity hash, verifies the signature
against the operator-supplied trust anchor, and re-derives the
decision-sequence hash from the recorded timeline. This default mode reports
`replay_kind: recorded_trace`. With `--execute`, a bundle carrying authenticated
native replay inputs also re-executes the captured guest and reports its
separate `execution_result`; the supported comparison scopes are described in
[Re-execute captured native JavaScript](#re-execute-captured-native-javascript).

Independent verification: `frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle`
re-derives the integrity hash and the decision-sequence hash from the raw
JSON, rejects unknown (unsigned) fields, and verifies the Ed25519 signature
strictly under a public key **the verifier supplies**. The key embedded in the
bundle is accepted only if it equals that anchor. Conformance:
`sdk/verifier/tests/cli_incident_bundle.rs` (a real CLI-produced bundle) and
`incident_bundle_integrity_conformance_sdk_independently_verifies_product_bundle`.

Counterfactual mode (`incident counterfactual --policy <p>`) re-scores the
recorded decision trace under a different policy's thresholds with the
labelled `synthetic` executor. It does not execute the program again, and
the bundle itself is unchanged.

### Reconstruct an interrupted request

Suppose a job writes a marker file, issues an HTTP request, then writes a
second marker from the response callback. You find the first marker, the
server saw a request, and the second marker is missing. Before retrying,
identify the original session and see how far its supervisor got.

```bash
franken-node incident sessions --project . --json |
  jq '{source_errors, sessions: [.records[] | {
    session: .admission.session_nonce, status, outcome: .outcome.kind,
    admitted: .durable_journal.admitted_provider_calls,
    returned: .durable_journal.returned_provider_calls,
    indeterminate: .durable_journal.indeterminate_provider_calls,
    partial_tail: .durable_journal.trailing_partial_record
  }]}'
```

The [interruption tests](crates/franken-node/tests/run_console_exit_e2e.rs)
exercise this sequence with a loopback server that holds the response open.
After the request reaches the server, the supervisor has two admissions
and one return. The file write accounts for that return. The network call
accounts for the one indeterminate operation.

| Where observation stopped | Original `run` terminal state | What `incident sessions` can establish |
|---|---|---|
| Supervisor times out while the worker waits | `timeout_indeterminate` | Signed `interrupted` outcome, `terminal_observation` |
| Worker exits before returning a result | `worker_exit_indeterminate` | Signed `interrupted` outcome, `terminal_observation` |
| Supervisor dies before signing an outcome | No terminal receipt | `pending_liveness_unknown` with the retained journal prefix |

Two admissions minus one recorded return leaves one question for the
operator. Did the downstream service commit the operation? Even a complete
journal of the supervisor's observations cannot answer that. Check the
service's request log or idempotency record before repeating a mutation.
A missing callback only tells you where the guest stopped making observable
progress. Preserve the session export even when there is no completed run
to bundle.

### Inspect an inventory without repairing it

The inventory database makes sessions searchable. The separately signed
admission body describes what the supervisor admitted. Keeping both lets
an operator investigate a missing row while preserving evidence of a
disagreement. A readable row that contradicts a signed admission stops
export. Choosing whichever copy looks more convenient would hide the
disagreement.

The [inventory reader](crates/franken-node/src/ops/native_session_inventory.rs)
has to account for the database's own locking protocol. Even opening a
schema can start a fresh database generation and write its identity into a
coordination file. During inspection the reader holds the existing namespace
gate, opens the private database without following a final symlink on Unix,
and takes a shared lease on the existing generation. The database handle
must then open against the same file identity. Copying identical SQLite
bytes into a replacement file cannot establish that identity.

| Observation | How to interpret the export |
|---|---|
| `matched` | The database projection agrees with the authenticated admission. Check the terminal observation separately. |
| `missing_database` or `missing_admission` | The retained signed body provides the admission. Preserve the reported gap alongside the export. |
| `unreadable_database` | Read `inventory_diagnostic`. The signed evidence was usable despite a diagnosed projection failure. |
| A busy gate, absent lease for a present database, unsafe path or identity mismatch | Inspection stops. Keep the database and its coordination files together and investigate the cause. |

For example, the reader confirms a missing `native_sessions` table by
querying the catalog on the same connection. For a malformed file header
it requires exclusive access, checks for a write-ahead log, shared memory
or rollback journal, and reads the header again from the same file identity.
A recovery sidecar could contain competing evidence. The reader refuses
that combination. `ops session-inventory recover` is a separate operation
that can write authenticated outcomes back to the inventory.

---

## Epoch Transition Barrier

The **epoch transition barrier** primitive
(`control_plane::epoch_transition_barrier`) drains in-flight work when
a policy change, key rotation, schema bump, or fleet release advances.
The default local file transport does not coordinate multiple nodes
(`live_control_plane=false`); with a live `fleet serve` coordinator
(`POST /v2/fleet/epoch-barrier` via `fleet certify-quiescence` / `fleet policy rollout`),
epoch transitions commit held-population evidence atomically across enrolled nodes.

The barrier moves through ordered `BarrierPhase` states; each participant
acknowledges the phase with a `DrainAck`. The barrier carries:

- `BarrierId`: opaque identifier for the in-flight barrier.
- `ParticipantId`: per-node identity expected to drain and acknowledge.
- `SCHEMA_VERSION = "eb-v1.0"`: pinned schema for the barrier payload.
- `DEFAULT_BARRIER_TIMEOUT_MS` and `DEFAULT_DRAIN_TIMEOUT_MS`: hard
  upper bounds on how long the barrier waits before aborting.
- An `event_codes` module exporting stable codes for every phase
  transition.
- An `error_codes` module exporting stable codes for every refusal or
  abort condition.

If the timeout fires before all participants acknowledge, the barrier
emits an `AbortReason` and refuses to advance the epoch. The runtime
falls back to the prior epoch and the operator gets a structured event
naming the participant that failed to drain. The barrier fails closed: advancement only happens when every
participant acknowledges in time.

This is the mechanism that makes "policy rollout" a transactional
operation across the fleet rather than a best-effort broadcast.

---

## Anti-Entropy Reconciliation

Replicas in a fleet zone may temporarily disagree on observable state
(network partition, slow follower, missed marker). `runtime::anti_entropy`
runs a deterministic reconciliation cycle that re-converges replicas
without violating the linearizability of their decision logs.

Each cycle emits stable event codes from
`runtime::anti_entropy::event_codes` so a SIEM filter can pin them
without parsing message text:

| Event | Code | Meaning |
|---|---|---|
| Cycle started | `FN-AE-001` | A new reconciliation cycle began |
| Delta computed | `FN-AE-002` | The deltas between local and peer state vectors were computed |
| Record accepted | `FN-AE-003` | A peer record was accepted into the local state |
| Record rejected | `FN-AE-004` | A peer record was refused (schema, signature, or epoch violation) |
| Cycle completed | `FN-AE-005` | The cycle reached a stable terminating state |
| Fork detected | `FN-AE-006` | Reconciliation surfaced a fork; emits a divergence receipt |
| Cycle cancelled | `FN-AE-007` | The cycle was cancelled by an operator or supervisor |
| Replay idempotent | `FN-AE-008` | A replayed cycle had no observable effect (idempotency proof) |

Refusal conditions have matching stable error codes
(`ERR_AE_INVALID_CONFIG`, `ERR_AE_EPOCH_VIOLATION`, `ERR_AE_PROOF_INVALID`,
`ERR_AE_FORK_DETECTED`, `ERR_AE_CANCELLED`, `ERR_AE_BATCH_EXCEEDED`).
The reconciler is benchmarked under `anti_entropy_insert_bench` so
regressions surface in CI.

---

## Key-Role Separation

`control_plane::key_role_separation` enforces that the same Ed25519 key
cannot serve two distinct roles in the protocol. The `KeyRole` enum has
four variants — `Signing` (authenticate control-plane messages and
attestations), `Encryption` (protect confidential payloads in transit
and at rest), `Issuance` (create delegation tokens and authority
certificates), and `Attestation` (sign operator attestation payloads),
each carrying a fixed 2-byte role tag. A `KeyRoleBinding` records which
key fingerprint maps to which role; a `KeyRoleRegistry` rejects any
operation that attempts to mix roles.

Operational consequences:

- A key compromise in one role does not silently compromise another.
  Stealing an `Encryption` key cannot be used to issue `Signing`
  artifacts like decision receipts.
- Role binding is enforced in constant time so a probe cannot leak
  whether a given key is "almost" the wrong role.
- The registry emits a typed `KeyRoleSeparationError` on every refused
  binding and a `KeyRoleEvent` for every accepted one, so the audit
  trail is complete.

End-to-end coverage lives in `tests/e2e_key_role_separation_registry.rs`
and `tests/security/threshold_signature_verification.rs`.

---

## Decision Receipt Anatomy

A signed decision receipt is the smallest atomic unit of accountability
in franken-node. Anything an operator does (release a quarantine,
quarantine an artifact, revoke a publisher, promote a counterfactual,
restart a proof worker) produces one. The unsigned payload is the
`Receipt` struct (`security::decision_receipt::Receipt`); the on-the-
wire artifact is `SignedReceipt`, which flattens `Receipt` and adds the
signer / chain / signature triple.

`Receipt` fields:

| Field | Purpose |
|---|---|
| `receipt_id` | Unique stable identifier for this receipt |
| `action_name` | The action that was decided (e.g. `fleet.release`, `trust.revoke`) |
| `actor_identity` | Identity that authorized the action |
| `timestamp` | RFC 3339 issuance time; monotonicity validated against the prior receipt |
| `signature_version` | Pinned signature scheme/version committed into the canonical payload |
| `nonce` | Per-receipt nonce; defeats receipt-reuse attacks |
| `audience` | Audience binding; defeats cross-context receipt abuse |
| `input_hash` | Canonical hash over the decision's inputs |
| `output_hash` | Canonical hash over the decision's outputs |
| `decision` | Outcome enum: `Approved`, `Denied`, or `Escalated` |
| `rationale` | Human-readable explanation for the outcome |
| `evidence_refs` | List of opaque string pointers (path-like or registry-defined IDs) backing this decision |
| `policy_rule_chain` | Ordered list of policy rule IDs that produced this outcome |
| `confidence` | f64 confidence score (canonicalized so NaN/Inf never appear) |
| `rollback_command` | The exact command an operator would run to reverse the decision |
| `previous_receipt_hash` | Hash of the prior receipt in the chain (None for the chain root) |

`SignedReceipt` adds:

| Field | Purpose |
|---|---|
| `signer_key_id` | Stable identifier for the key that signed this receipt |
| `chain_hash` | `H(previous_chain_hash || canonical(Receipt))`; tampering breaks every downstream receipt |
| `signature` | Ed25519 signature over the canonical preimage, verified in constant time |

The canonical preimage is domain-separated and length-prefixed, so two
receipts can never share a signature input by accident. Receipts are
written atomically (TempFileGuard + fsync of the containing directory),
so a crash leaves either the prior receipt or the new one; never a
torn write. The hash chain (`previous_receipt_hash` + `chain_hash`)
binds the receipt log into a tamper-evident sequence; an auditor only
needs the chain head and the per-receipt signatures to verify the whole
history.

---

## Determinism and Replay Architecture

Deterministic replay only works if every input is captured and every
non-deterministic source is intercepted. franken-node enforces this
through four overlapping layers:

1. **Schema version registry.** `schema_versions.rs` enumerates every
   serialized artifact (trust card snapshot, decision receipt, evidence
   entry, replay capsule, migration bundle, audience token, MMR proof,
   threshold-sig payload, fleet decision receipt) with an integer schema
   version. Schemas are immutable once shipped; migrations are explicit
   version bumps with upgrade and downgrade helpers.
2. **Canonical serialization.** Every artifact has a single canonical
   byte form. Field order is fixed, integers are little-endian,
   variable-length fields are length-prefixed, and a domain separator
   prefixes the entire payload. Signatures are computed over the
   canonical bytes; verification recomputes them from the parsed
   structure.
3. **Captured environment.** `WorkflowTrace::environment_snapshot`
   includes the policy profile, active feature flags, deterministic clock
   discipline policy, and the resolved configuration hash. Replay refuses
   to run if any of these has drifted (or, in counterfactual mode, the
   policy delta is recorded explicitly as the experimental change).
4. **Side-effect declarations.** Each step declares the set of
   side-effects it intends to perform (file write, network call, registry
   query). The runtime records the actual side-effects observed. Replay
   compares declared vs. observed and refuses to run a step whose
   side-effect set has drifted.

The four layers compose: a replay bundle that includes a captured trace,
an environment snapshot, schema versions, and side-effect declarations
can be replayed years later, on a different machine, with bit-exact
results, provided the schema versions are still registered.

---

## Threat Model

What franken-node defends against, mapped to the primitive that enforces
the defense:

| Threat class | Example | Defense |
|---|---|---|
| Supply-chain forgery | Adversary publishes a same-named artifact with a tampered binary | Registry requires Ed25519 signature; `registry verify` recomputes the artifact hash and verifies the signature in constant time |
| Dependency poisoning | Compromised transitive npm dep ships a malicious payload | OSV refresh on `trust sync`; revocation freshness gates fail closed for risky actions when the frontier is stale |
| Typosquatting | Adversary publishes `lodahs`, `@evil/express` | `trust scan` compares each dependency against a pinned list of popular npm names (one edit away, scope or separator confusion, look-alike characters) and raises a match to High risk with the reason on the card. `run` under `strict` refuses High/Critical dependencies (`high_risk`); `balanced` admits them with a preflight warning; `legacy-risky` ignores risk. The seed list is small and curated, so a typosquat of an unlisted package is not caught. |
| Revocation race | Adversary issues a sensitive action between revocation publication and local cache refresh | `risky_requires_fresh_revocation = true` + `dangerous_requires_fresh_revocation = true` block actions whose tier requires fresher state |
| State divergence / fork attack | Adversary feeds two nodes inconsistent control-plane state | Fork detection state vectors; rollback proofs; `RollbackDetected` and `Forked` outcomes gate subsequent decisions |
| Replay attack on tokens | Adversary re-uses a captured audience token | Bounded nonce window + `now >= expires_at` fail-closed + constant-time signature verification |
| Timing side-channel | Adversary extracts a signing key by measuring verification time | `security::constant_time::ct_eq{,_bytes}` (backed by `subtle`) on every signature, hash, MAC, content-hash, trace-id, action-id check |
| Hash-collision / canonicalization mismatch | Adversary crafts two inputs that pipe-collide under a delimiter-based hash | Domain separators (`b"<module>_<function>_vN:"`) + length-prefixed variable-length fields throughout |
| Counter overflow | Adversary forces a u64 counter to wrap and bypass a check | `saturating_add` / `saturating_sub` on every counter, sequence, epoch, and timestamp |
| Parser-bomb DoS | Adversary submits an artifact that explodes on parse | `bounded_read{,_to_string}` enforce per-file size caps before parse; capacity-critical `Vec` paths use `push_bounded` |
| Auth-failure memory DoS | Adversary triggers per-source-IP tracking growth | `AuthFailureLimiter` caps source-IP cardinality |
| Torn writes on crash | Power loss between rename and fsync corrupts durable state | TempFileGuard atomic-rename + directory fsync on every durable write |
| Trajectory gaming | Adversary slowly drifts a benign extension into a malicious one | Camouflage assessment scores trajectory deltas; ATC reciprocity catches asymmetric contribution; BPET evolution risk gates rollouts |
| Schema downgrade | Adversary submits an old-schema artifact to bypass a new check | Schema version pinning in `schema_versions.rs`; epoch barriers reject artifacts outside the validity window |
| Verifier collusion | Producer signs its own claims and asks you to trust them | `frankenengine-verifier-sdk` runs outside the producing runtime; receipts are linked, signed, and independently verifiable |
| Memory unsafety | Use-after-free, buffer overflow | `#![forbid(unsafe_code)]` lint forbidance + Rust borrow checker |
| CAS poisoning / EffectReceipt splice | Adversary rewrites content-addressed bytes, back-dates an effect, or splices a forged receipt into a host-effect chain | CAS read-time hash verification plus domain-separated, length-prefixed `EffectReceipt` hashes and chain-link recomputation; regression anchors: `crates/franken-node/tests/cas_effect_receipt_conformance.rs` and `crates/franken-node/src/runtime/effect_receipt.rs` |
| Declassification-authority abuse | Adversary forges, over-scopes, expires, or replays a declassification receipt at the wrong sink or epoch | Declassification receipts bind schema, sink policy, forbidden label set, actor, purpose, epoch, revocation freshness, and canonical receipt id; regression anchors: `crates/franken-node/src/security/lineage_tracker.rs` and `tests/security/exfiltration_sentinel_scenarios.rs` |
| MCP mutation abuse | Agent or sub-agent escalates scope, delegates beyond the parent token, omits rollback evidence, or replays a stale mutation session | Mutating MCP tools require audience-bound capability chains, attenuated delegation, rollback commands, signed action receipts, and session digest verification; regression anchors: `crates/franken-node/src/api/mcp.rs` and `crates/franken-node/tests/mcp_control_surface_contract.rs` |
| LTV witness collusion / crypto-suite downgrade | Witnesses collude to re-attest stale evidence or submit an artifact under a weaker `crypto_suite` discriminator | TNR release gates must require suite-discriminator binding, witness independence checks, and fail-closed re-attestation evidence before LTV claims ship; current related regression anchors: `crates/franken-node/tests/threshold_sig_quorum_metamorphic.rs` and `docs/specs/crypto_trait_abstraction.md` |
| Conformal calibration and Sentinel signal poisoning | Adversary contaminates the Phase-0 corpus or correlated Sentinel signals to widen or narrow BPET coverage | Signed calibration artifacts, canonical corpus records, verifier recomputation, poisoning/Sybil policy thresholds, and Sentinel quarantine interplay; regression anchors: `tests/security/bpet_calibration_benchmark.rs`, `docs/policy/signal_poisoning_sybil_defense.md`, and `docs/policy/risk_signal_poisoning_sybil.md` |
| Fleet-log equivocation / quorum replay | Partitioned validators race catch-up, replay quorum certificates, or double-count duplicate attestations | Canonical action hashing, distinct-validator quorum accounting, equivocation fault receipts, decision-receipt tamper rejection, and threshold-signature replay tests; regression anchors: `crates/franken-node/src/api/fleet_quarantine.rs`, `tests/security/threshold_signature_verification.rs`, and `crates/franken-node/tests/threshold_sig_quorum_metamorphic.rs` |

**Out of scope**: explicit non-goals so operators know what to layer on
top:

- **Network-level DoS protection.** franken-node has internal bulkheads
  and bounded resource governance, but it is not a load balancer or WAF.
- **Filesystem-level mandatory access control.** SELinux, AppArmor, or
  equivalent should remain in place.
- **Hardware-attested execution.** SGX/TDX integration is a separate
  layer; the verifier SDK is designed to compose with hardware attestation
  but does not require it.
- **Source-code provenance for the application itself.** franken-node
  validates extension provenance; application source provenance is the
  caller's responsibility.

---

## Schema Versioning Policy

`schema_versions.rs` is the single authoritative registry of every
serialized artifact's schema version and the upgrade/downgrade helpers
between versions. The policy:

- **Immutability after release.** Once a schema version ships, its
  canonical byte form is frozen. Bug fixes that change byte output are
  schema bumps, not patches.
- **Explicit migrations.** Every bump requires registering an upgrade
  helper from `vN → vN+1` and (where feasible) a downgrade helper from
  `vN+1 → vN`. Verifiers that pin an older version can still consume
  newer artifacts when the downgrade path is non-lossy; when it is
  lossy, the verifier explicitly refuses.
- **Refusal on unknown.** A bundle or capsule whose schema version is
  not registered fails verification. There is no "best effort"
  deserialization.
- **Golden coverage.** Every shipped version has a golden test in
  `tests/golden/` whose bytes lock the canonical encoding. Changing the
  bytes without a version bump fails CI.
- **Cross-artifact consistency.** When two artifacts must agree (e.g. a
  decision receipt references a trust card snapshot), both must use
  schema versions that the runtime can reconcile. The validity window
  check on epochs enforces this for control-plane artifacts.

Pinned versions, immutability, golden bytes, and refusal on unknown
together make replay deterministic across time and across machines.

---

## Cryptographic Primitives

| Purpose | Primitive | Source crate |
|---|---|---|
| Asymmetric signing / verification | Ed25519 | `ed25519-dalek` |
| Constant-time comparison | `subtle::ConstantTimeEq` | `subtle` (via `security::constant_time`) |
| General hashing | SHA-256 | `sha2` |
| Optional fast hashing | BLAKE3 | `blake3` (feature-gated) |
| Keyed hashing / snapshots | HMAC-SHA-256 | `hmac` |
| Key derivation | HKDF-SHA-256 | `hkdf` |
| Random nonces / IDs | OS RNG | `rand` (cryptographic backend) |
| Secret zeroization | `Zeroize` derive | `zeroize` |
| Canonical CBOR (optional) | `ciborium` | feature-gated |
| Replay-bundle compression | Gzip via DEFLATE | `flate2` (feature-gated) |

Every signature and every keyed-hash input begins with a domain
separator: a literal byte string of the form
`b"<module>_<operation>_v<version>:"`, so a valid signature for one
protocol context can never be reused in another.

---

## State Layout

`.franken-node/` is created by `franken-node init` (unless `--no-state`
is supplied). Override the state location with `--state-dir`, or
`FRANKEN_NODE_FLEET_STATE_DIR` for the fleet subtree specifically. The
bootstrap layout is:

| Path | Purpose |
|---|---|
| `.franken-node/state/` | State root |
| `.franken-node/state/incidents/<incident-id>/evidence.v1.json` | Signed captured incident source, authenticated before listing or bundle export |
| `.franken-node/state/run-ledgers/<day>/<receipt-id>.json` | Product-signed run metadata, complete execution receipt snapshot, and engine-signed host-effect ledger |
| `.franken-node/state/execution-receipts/` | Transient execution receipts; excluded from version control by the generated `.gitignore` |
| `.franken-node/state/fleet/` | Durable fleet transport state (signed decision receipts, per-node convergence) |
| `.franken-node/state/registry/` | Local registry artifact store root |
| `.franken-node/state/registry/artifacts/` | Active signed extension artifacts |
| `.franken-node/state/registry/archive/` | Archived artifacts retained after `registry gc` |
| `.franken-node/state/migrations/` | Migration audit, rewrite, and validate outputs |
| `.franken-node/state/trust-card-registry.v1.db` | Durable trust-card registry store (WAL frankensqlite; the legacy `.v1.json` pair is a one-time import source only) |
| `.franken-node/state/trust-card-registry.v1.db.authority` | Durable takeover marker: retained separately from the database so database loss cannot re-enable legacy JSON import |
| `.franken-node/safe-mode/state.json` | Unsigned JSON safe-mode controller; an active scope blocks new runs and interrupts running native sessions with admitted entrypoints in this directory or its descendants. `--state-dir` can address a standalone controller; only the conventional ancestor paths govern `run`. |
| `.franken-node/keys/` | Signing key material; excluded from version control by the generated `.gitignore` |
| `.franken-node/keys/receipt-signing.key` | Default Ed25519 seed (mode 0600) for decision receipts, captured incident sources, run-ledger records, incident bundles, close-condition receipts and evidence-ledger entries, used when neither `--receipt-signing-key`, `FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH` nor `security.decision_receipt_signing_key_path` is set |
| `.franken-node/keys/receipt-signing.pub` | Matching public key (hex), for `verify transparency-log --public-key` and `incident replay --trusted-public-key` |
| `.franken-node/state/evidence-ledger.db` | Durable evidence ledger: one signed, hash-chained entry per `run` (WAL frankensqlite) |
| `.franken-node/keys/remotecap-signing.key` | RemoteCap signing key (mode 0600), used when `FRANKEN_NODE_REMOTECAP_KEY` is unset |
| `.franken-node/remotecap/trust-scan-token.json` | Default trust-scan egress token (mode 0600, git-ignored), used when `FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN` is unset |

Additional subtrees are materialized lazily by individual subsystems
(`.franken-node/safe-mode/state.json` unsigned JSON, proof pipeline
snapshots, evidence ledger, validation-broker receipt files, cleanup
audit) as those subsystems are exercised; the bootstrap above is the
minimum layout that `franken-node init` creates up-front.

An initialized trust registry must remain readable and authentic. If its
database disappears, loses its signed snapshot/high-water rows, or becomes
corrupt, trust commands and dependency execution refuse to proceed, including
under `legacy-risky`. `init` and `trust scan` do not replace that lost authority
with an empty registry or reimport the retained legacy JSON. Restore the
original durable authority from a consistent backup; keep the takeover marker
with the database. The legacy-risky missing-registry allowance applies only
when no prior authority remains at the project path.

### Guest access to operator files

Captured module loading and guest `HostIo` filesystem calls reserve the
`.franken-node` and `franken_node.toml` path components, including ASCII case
variants, for the operator. Ordinary `fs_read` or `fs_write` grants do not
authorize access to these paths. Reserved source spellings are checked before
canonicalization. The conventional state/config roots at the selected source
and invocation directories retain their physical destinations, so selecting an
ordinary-named alias cannot erase those controls. The active configuration file
and explicitly configured receipt-signing key, TLS trust roots, fleet token,
and fleet state paths are also retained in the authenticated native-worker
requirements, including their selected and resolved spellings.

When `runtime.frozen_modules` is unset, native execution automatically selects
captured module loading if operator state is reachable from the project root.
The bounded admission scan uses metadata only; uncertain aliases or an exhausted
scan require capture. Explicitly setting `runtime.frozen_modules = false`
refuses such a run instead of granting the engine's live module loader access
to operator files. The worker repeats admission before preparing source.
Applications admitted this way must satisfy the captured graph's existing
resolution requirements: computed module routes may fail admission, and
contained workspace/package symlinks require the existing
`runtime.frozen_module_symlinks = true` opt-in.

The live filesystem guard checks transfer destinations as well as sources,
refuses mutations of protected ancestors, and admits descriptor operations only
for files opened through the guard. Explicitly selected files remain protected
before they exist. Ordinary paths, successful effects, filesystem error
semantics, and supervisor cancellation still use the actual engine provider.
Live filesystem access to multiply linked regular files is conservatively
refused because a pathname alone cannot establish that another link is not
operator state.

This boundary covers captured modules and `HostIo`; an explicitly authorized
native child process has a separate filesystem view and is **not** covered by
this guard. Child-only mount exclusions remain necessary before claiming the
same protection for allowed external utilities. Source capture preserves
ordinary package-manager hardlinks. Physical identity checks cover the operator
paths retained for this run; arbitrary host-created hardlinks or targets of
unselected nested operator-state aliases require explicit enrollment. Neither the
metadata admission scan nor the product path guard claims atomic exclusion
against another host process concurrently changing the filesystem.

Native-runtime evidence authority is deliberately outside this project tree,
because the project directory is also the guest filesystem sandbox root.
`<user-state>` is `XDG_STATE_HOME` when set, otherwise
`$HOME/.local/state` (`LOCALAPPDATA` is also recognized on Windows):

| Path | Purpose |
|---|---|
| `<user-state>/franken-node/runtime-evidence/keys/product-root.key` | Owner-only persistent product root; never serialized into the execution child |
| `<user-state>/franken-node/runtime-evidence/identity-captures/<verification-key>.json` | Product-root-signed public identity capture for one short-lived native-engine evidence key |

These directories are created lazily with owner-only permissions. Native
startup fails closed if the resolved user-state directory is inside the guest
project root. A process-spawn-enabled Bubblewrap worker masks the complete
runtime-evidence directory with a fresh `tmpfs`, then exposes only a read-only
snapshot of its opened executable under that mask. Parent-owned keys and other
session state remain hidden from allowed child utilities. The snapshot preserves
the executable's bytes across replacement of its installed pathname and avoids
resolving `/proc/self/exe` after Bubblewrap has become the current process.
Each contained launch stages one executable copy; the protected state filesystem
must permit execution, and a `noexec` mount causes startup to fail closed. Normal
supervisor cleanup removes the snapshot after reaping the worker.

Every durable write goes through an atomic-rename + directory-fsync
TempFileGuard; readers take an `fs2` advisory lock when consistency
across multiple writers is required (see `lib.rs::lock_utils`).

---

## Environment Variables

`franken-node` reads configuration in this precedence: CLI flags → environment
variables → the selected profile block in `franken_node.toml` → base values in
that file (resolved by `--config` or default discovery) → built-in safe
defaults. Environment variables follow the `FRANKEN_NODE_<SECTION>_<KEY>`
convention. The most common:

| Variable | Equivalent config | Notes |
|---|---|---|
| `FRANKEN_NODE_PROFILE` | `profile` | `strict`, `balanced`, or `legacy-risky` |
| `FRANKEN_NODE_RUNTIME_PREFERRED` | `runtime.preferred` | `auto`, `node`, `bun`, or `franken-engine` |
| `FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE` | `runtime.allow_process_shape` | Controls static process reads in native code and its dependencies. The profile supplies the default. Replay retains the grant and the supplied arguments. |
| `FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS` | `runtime.max_instructions` | Instruction budget for one `run` (> 0); replaces the profile default |
| `FRANKEN_NODE_RUNTIME_MAX_REGISTERS` | `runtime.max_registers` | Registers per call frame on both native lanes (1–65,536); replaces profile defaults |
| `FRANKEN_NODE_RUNTIME_MAX_CALL_DEPTH` | `runtime.max_call_depth` | Guest call depth on both native lanes (1–10,000); replaces the profile default |
| `FRANKEN_NODE_RUNTIME_MAX_HEAP_OBJECTS` | `runtime.max_heap_objects` | Positive allocation ceiling on both native lanes; not a live-object count |
| `FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES` | `runtime.max_total_memory_bytes` | Positive engine-accounted memory ceiling in bytes; excludes console text and is not RSS |
| `FRANKEN_NODE_RUNTIME_MAX_CONSOLE_ENTRIES` | `runtime.max_console_entries` | Positive console-entry ceiling on both lanes; overflow fails and the fixed byte ceiling still applies |
| `FRANKEN_NODE_RUNTIME_MAX_PARSE_SOURCE_BYTES` | `runtime.max_parse_source_bytes` | Source bytes per entry/required/imported JavaScript module (1–2,097,152); replaces the profile default |
| `FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS` | `runtime.max_parse_tokens` | Tokens per entry/required/imported JavaScript module (1–131,072); replaces the profile default |
| `FRANKEN_NODE_RUNTIME_MODULE_CONDITIONS` | `runtime.module_conditions` | JSON string array, for example `["development","react-server"]`; additional package exports/imports conditions. `[]` clears configured conditions. |
| `FRANKEN_NODE_ENGINE_BINARY_PATH` | `engine.binary_path` | Override the resolved `franken_engine` binary path |
| `FRANKEN_NODE_COMPATIBILITY_MODE` | `compatibility.mode` | API compatibility mode |
| `FRANKEN_NODE_COMPATIBILITY_EMIT_DIVERGENCE_RECEIPTS` | `compatibility.emit_divergence_receipts` | `true`/`false` |
| `FRANKEN_NODE_REPLAY_BUNDLE_VERSION` | `replay.bundle_version` | Pin replay bundle format |
| `FRANKEN_NODE_REPLAY_MAX_REPLAY_CAPSULE_FRESHNESS_SECS` | `replay.max_replay_capsule_freshness_secs` | Freshness window for replay capsules |
| `FRANKEN_NODE_FLEET_STATE_DIR` | `fleet.state_dir` | Override the fleet transport state root |
| `FRANKEN_NODE_FLEET_NODE_ID` | `fleet.node_id` | Default `fleet agent` node ID |
| `FRANKEN_NODE_FLEET_POLL_INTERVAL_SECONDS` | (none) | Default `fleet agent` poll interval |
| `FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS` | `fleet.convergence_timeout_seconds` | Fleet release / reconcile timeout |
| `FRANKEN_NODE_DOCTOR_POLICY_ACTIVATION_INPUT` | `doctor --policy-activation-input` | Fallback path to policy-activation snapshot JSON (not a live probe); the CLI flag takes precedence |
| `FRANKEN_NODE_REGISTRY_REQUIRE_SIGNATURES` | `registry.require_signatures` | Fail-closed if unset |
| `FRANKEN_NODE_REGISTRY_REQUIRE_PROVENANCE` | `registry.require_provenance` | Fail-closed if unset |
| `FRANKEN_NODE_REGISTRY_MINIMUM_ASSURANCE_LEVEL` | `registry.minimum_assurance_level` | 1-5 |
| `FRANKEN_NODE_REMOTE_IDEMPOTENCY_TTL_SECS` | `remote.idempotency_ttl_secs` | Remote-cap idempotency window |
| `FRANKEN_NODE_OBSERVABILITY_NAMESPACE` | `observability.namespace` | Metrics namespace |
| `FRANKEN_NODE_OBSERVABILITY_EMIT_STRUCTURED_AUDIT_EVENTS` | `observability.emit_structured_audit_events` | `true`/`false` |
| `FRANKEN_NODE_MIGRATION_AUTOFIX` | `migration.autofix` | Autofix toggle |
| `FRANKEN_NODE_MIGRATION_REQUIRE_LOCKSTEP_VALIDATION` | `migration.require_lockstep_validation` | Require captured Node/Bun/native output and workspace-effect agreement for runtime `migrate validate` and `migrate-report`; doctor WARNs when false. Explicit static-only results remain static assessments. |
| `FRANKEN_NODE_SECURITY_MAX_MERGE_DECISIONS` | (security cap) | Bounded decision history |
| `FRANKEN_NODE_BENCHMARK_MIN_THROUGHPUT_OPS` / `..._MAX_LATENCY_MS` / `..._MIN_AGGREGATE_SCORE` | bench thresholds | Bench gate parameters |
| `RUST_LOG` | (none) | `tracing-subscriber` filter expression for diagnostic logging |

Run `franken-node ops config-audit --json` to see the resolved
configuration with all environment-variable overlays applied.

---

## Structured Logging and Observability

franken-node has two distinct logging surfaces. **`tracing-subscriber`
diagnostics** are filtered with the standard `RUST_LOG` syntax for
internal debugging; **`--structured-logs-jsonl`** is a stable,
command-specific event stream intended for SIEM ingestion.

```bash
RUST_LOG=info,frankenengine_node=debug \
    franken-node init --profile balanced --scan \
    --structured-logs-jsonl --trace-id rollout-2026-05-16-canary
```

Each `--structured-logs-jsonl` line is a single canonical JSON object
with a fixed shape per command, carrying a stable `event_code`:

```json
{
  "timestamp": "2026-05-16T14:22:31.118Z",
  "level": "info",
  "event_code": "INIT-001",
  "message": "init command started",
  "trace_id": "rollout-2026-05-16-canary",
  "span_id": "init-bootstrap",
  "surface": "CLI-INIT"
}
```

Event codes are command-prefixed (`INIT-001`/`INIT-002`/`INIT-003`,
`RUN-001`/`RUN-002`/`RUN-003`/`RUN-004`, `DR-*` for doctor,
`FLEET-005`, `DR-TRUST-004`, `DR-MIGRATE-005`, …) so a downstream
filter can pin the codes it cares about without parsing the message
text. The `surface` field identifies the command family (e.g.
`CLI-INIT`, `CLI-RUN`, `CLI-DOCTOR`).

`franken-node ops metrics --format prometheus` exports operational
signals under the namespace `franken_node_*` (configurable via
`[observability].namespace`). The metric surface is stable; consumers
can pin directly against the names. Current names emitted by the CLI:

| Metric | Type | Labels | Surface |
|---|---|---|---|
| `franken_node_health_pass` | gauge | — | 1 when this CLI `ops health-check` passed (compiled git SHA plus a local ledger/receipt file); not per-surface daemon liveness |
| `franken_node_process_uptime_seconds` | gauge | — | Uptime of this CLI process (`ops metrics` / `ops health-check`); not a long-running node daemon |
| `franken_node_active_session_count` | gauge | — | Count of files under `<project>/.franken-node/state/sessions` (same source as `ops health-check`; not a live SessionManager) |
| `franken_node_build_info` | gauge | `version`, `git_sha` | Always 1; labels carry version info |
| `franken_node_last_successful_evidence_ledger_flush_timestamp_seconds` | gauge | — | Last successful evidence ledger flush (epoch seconds) |
| `franken_node_evidence_ledger_spill_entries` | counter | — | Entries spilled from the evidence ledger to durable storage |
| `franken_node_incident_evidence_files` | gauge | — | Incident evidence files on disk |
| `franken_node_execution_receipts` | counter | — | Execution receipts emitted |
| `franken_node_fleet_active_quarantines` | counter | `zone` | Active quarantines per fleet zone |
| `franken_node_fleet_node_records` | gauge | — | Tracked fleet node records |
| `franken_node_revocation_filter_entries` | gauge | — | Current entries in the cuckoo revocation filter |

The evidence ledger is a stronger consistency surface than metrics:
every signed decision lives there with witness traces and is queryable
through `ops/evidence_index`. Metrics are for dashboards; the ledger is
for audits.

---

## Output Contracts

Every command that accepts `--json` emits a stable, schema-versioned
shape. Downstream automation can rely on these shapes; CI integration
tests assert them against goldens.

**Decision receipt** (`fleet release`, `trust revoke`, `trust quarantine`,
`incident counterfactual --promote`). The on-the-wire shape is
`SignedReceipt`, which flattens `Receipt`:

```json
{
  "receipt_id": "rec-2026-0042",
  "action_name": "fleet.release",
  "actor_identity": "ops-1",
  "timestamp": "2026-05-16T14:22:31.118Z",
  "signature_version": "ed25519-v1",
  "nonce": "9d4f3a…",
  "audience": "fleet:prod-us-east",
  "input_hash": "sha256:abc…",
  "output_hash": "sha256:def…",
  "decision": "approved",
  "rationale": "incident INC-2026-0007 remediated and verified",
  "evidence_refs": ["INC-2026-0007/timeline.jsonl", "INC-2026-0007/quarantine-receipt.json"],
  "policy_rule_chain": ["fleet.release.requires_remediation", "fleet.release.requires_operator"],
  "confidence": 0.99,
  "rollback_command": "franken-node trust quarantine --artifact …",
  "previous_receipt_hash": "sha256:1234…",
  "signer_key_id": "operator-2026-05",
  "chain_hash": "sha256:5678…",
  "signature": "<base64-ed25519>"
}
```

**Trust card** (`trust card`, `trust-card export`). The on-the-wire
shape is the canonical-key-order serialization of
`supply_chain::trust_card::TrustCard` (`trust-card export` requires
`--json` and pipes through `to_canonical_json`):

```json
{
  "schema_version": "trust-card-v1.0",
  "trust_card_version": 14,
  "previous_version_hash": "sha256:1234…",
  "extension": { "extension_id": "npm:@example/plugin", "version": "2.4.1" },
  "publisher": { "publisher_id": "pub-example", "display_name": "Example Org" },
  "certification_level": "silver",
  "capability_declarations": [],
  "behavioral_profile": {
    "network_access": true,
    "filesystem_access": false,
    "subprocess_access": false,
    "profile_summary": "documented"
  },
  "revocation_status": { "status": "active" },
  "provenance_summary": {
    "attestation_level": "verified",
    "source_uri": "https://registry.example/@example/plugin/2.4.1",
    "artifact_hashes": ["sha256:abc…"],
    "verified_at": "2026-05-15T09:11:02Z"
  },
  "reputation_score_basis_points": 7350,
  "reputation_trend": "stable",
  "active_quarantine": false,
  "dependency_trust_summary": [],
  "last_verified_timestamp": "2026-05-15T09:11:02Z",
  "user_facing_risk_assessment": { "level": "medium", "summary": "…" },
  "audit_history": [
    {
      "timestamp": "2026-05-15T09:11:02Z",
      "event_code": "TRUST_CARD_UPDATED",
      "detail": "scan completed",
      "trace_id": "trust-scan-2026-05-15"
    }
  ],
  "derivation_evidence": null,
  "camouflage_hints": [],
  "card_hash": "sha256:5678…",
  "registry_signature": "<HMAC-SHA-256>"
}
```

`revocation_status` is a serde-tagged enum: `{"status": "active"}` for
active cards, or `{"status": "revoked", "reason": "...", "revoked_at":
"..."}` for revoked ones. `certification_level` is one of `unknown`,
`bronze`, `silver`, `gold`, `platinum`; `reputation_trend` is one of
`improving`, `stable`, `declining`; `user_facing_risk_assessment.level`
is one of `low`, `medium`, `high`, `critical`.

**Lockstep verdict**. The following illustration summarizes a divergence
in the [L1 runner design](docs/L1_LOCKSTEP_RUNNER.md). For the standalone
CLI use the fields in the table below the illustration.

```json
{
  "schema_version": "v1",
  "runtimes": ["bun", "franken-node"],
  "excluded_runtimes": [
    {
      "name": "node",
      "reason": "excluded because this host provides Bun's node wrapper rather than a real Node.js binary"
    }
  ],
  "status": "divergent",
  "divergences": [
    {
      "fixture": "tests/cases/async-iter-001",
      "node_hash": "sha256:…",
      "bun_hash": "sha256:…",
      "franken_node_hash": "sha256:…",
      "first_diverging_step": 12
    }
  ]
}
```

| Standalone command result | Fields to read |
|---|---|
| In-place comparison, `nvo-v1.0` | `runtimes` maps runtime IDs to entries. `checks[].outcome` holds either `Agree.canonical_output` or `Diverge.outputs`. `verdict` is `"Pass"` on agreement. |
| Private workspaces, `franken-node/lockstep-workspace/v1` | The same check structure includes the delta digest in each output frame. `workspace.input_sha256` binds the staged inputs. `workspace.deltas` maps runtime IDs to measurements. |
| Early refusal, `franken-node/verify-lockstep-error-cli/v1` | `error` describes the failed prerequisite or execution. There is no comparison verdict. |

Use the workspace report to diagnose one entry. The rollout reader
rejects this schema for promotion and automatic recovery. For a rollout,
measure the installed tree with [`migrate validate --attest`](docs/migration_validation_attestation.md)
and store the signed report outside that tree. Default promotion checks
the lower end of the cohort's 95% Wilson interval against 0.90. A single
successful run gives too little evidence for that threshold.

#### Test a candidate binary against a directory of scripts

The [continuous lockstep gate](scripts/check_lockstep_validation.py)
answers a narrower question about small, self-contained JavaScript
programs. Each top-level `*.js` file is one case. The filename stem
identifies the case and the directory name identifies the family. Each
runtime receives the same source as `case.js` in a fresh directory.
Use the [project runner](#compare-projects-with-node-and-bun) for imports
that need the rest of a package.

```bash
trial="$(mktemp -d)"
mkdir "$trial/core"
printf '%s\n' 'console.log([1, 2, 3].map(x => x * 2).join(","))' > "$trial/core/map.js"
python3 scripts/check_lockstep_validation.py --execute-live \
  --fixtures-dir "$trial/core" --franken-node-bin ./target/release/franken-node \
  --output-artifact "$trial/report.json" --jsonl-log "$trial/events.jsonl" --json
jq '{passed, blocking_reasons, per_family_scores, timing_anomalies}' "$trial/report.json"
```

An explicit binary path selects exactly that executable, relative to
the calling directory. With no path, the script checks the release
build, the debug build and then `PATH`. The default live comparison uses
Node, Bun and the native `legacy-risky` policy. It compares process
results and persistent filesystem effects and applies a 100 ms timing
budget relative to Node. A slow leg can therefore block even when all three print
`2,4,6`. Network activity is unobserved.

For a repeat run, pass an independently retained report to
`--baseline` and choose fresh output paths. The gate checks overall
and family pass rates against the supplied scores. A missing family is
a regression. A baseline needs at least one numeric score in the range
0 through 100. An optional `--receipts` file contains a JSON array or
an object with a `receipts` array, with at most one entry per case ID.
The gate checks a requested exception against the measured divergence,
family and expiration. A timing exception needs explicit permission.
Unreadable inputs, duplicate keys and ambiguous case IDs stop the
live run before its first `runtime_invoked` event. A passing directory
of examples establishes agreement only for those cases.

#### Check a saved corpus measurement

The same script can inspect a saved run without executing guest code.
Pass the results file to `--evaluate-corpus`. Omitting the path uses
[the checked-in measurement](artifacts/13/compatibility_corpus_results.json).
Expect a nonzero exit for that measurement.

```bash
evidence="$(mktemp -d)"
python3 scripts/check_lockstep_validation.py --evaluate-corpus \
  --output-artifact "$evidence/gate.json" --json || test "$?" -eq 1
jq '{passed, total_cases, passed_cases, blocking_reasons, per_band_scores,
     timing_anomalies_count, first_divergence: .divergences[0]}' "$evidence/gate.json"
```

Two hashes answer different questions. The **result digest** sorts
case ID, API family, band, risk band and status. It can stay the same
when a runtime slows down. The **runtime observations digest** also
binds runtime versions, topology, stream hashes and lengths, truncation,
termination and elapsed milliseconds. The gate recomputes both and
requires unique case IDs with typed observations from all three runtimes.
For example, copying a successful row twice cannot increase coverage.

The CLI requires at least 1,000 cases. It compares unrounded counts
against the overall 95% threshold, the 80% family floor and the band
floors of 99% for core, 95% for high-value and 90% for edge. The native
compatibility score follows Node. The continuous lockstep gate also
checks Bun agreement. A failed status, a mismatch or a delay over
budget needs a corresponding divergence receipt. Receipts leave the
raw pass counts intact. A receipt binds to the measured run, so a
different timing digest requires fresh review. Incomplete execution
and truncated streams cannot be waived.

The saved example has 545 passing statuses out of 560. Its core band
has 249 of 254, or 98.03%. At the default 100 ms budget, 559 cases
exceed the time allowance relative to Node. Those include the 15
cases with differing observations. Adding the two counts would count
some cases twice. These are measurements from the saved artifact.
Use a fresh run for a different build or host. The checker validates
receipt fields, binding and expiry. It does not authenticate a signer
or certify a release.

**WorkflowTrace library verdict** (`replay::time_travel_engine`). Its `ReplayResult`
serializes to this shape, with `verdict` rendered as `"identical"` or
`"diverged"` (the `Diverged` variant carries a `usize` count):

```json
{
  "schema_version": "ttr-v1.0",
  "trace_id": "INC-2026-0042",
  "verdict": "identical",
  "steps_replayed": 4711,
  "replay_duration_ns": 8521033,
  "divergences": []
}
```

For a divergent replay, the `verdict` field serializes as
`{"diverged": <n>}` (the `Diverged(usize)` variant; external tagging
under `#[serde(rename_all = "snake_case")]`) and the `divergences`
array carries one or more entries, each with a typed `DivergenceKind`:
`output_mismatch`, `side_effect_mismatch`, `full_mismatch`, or
`clock_drift` with `expected_ns`, `actual_ns`, `drift_ns`,
`tolerance_ns`.

**Counterfactual diff** (`incident counterfactual`). The structured
report is built by `incident_counterfactual_report_json` in
`crates/franken-node/src/main.rs` and pins the schema to
`"franken-node/incident-counterfactual-report/v1"`. Promotion fields
are `null` unless `--promote` was supplied with a signing key:

```json
{
  "schema_version": "franken-node/incident-counterfactual-report/v1",
  "timestamp": "2026-05-16T14:22:31.118Z",
  "bundle_id": "INC-2026-0042.fnbundle",
  "incident_id": "INC-2026-0042",
  "bundle_created_at": "2026-05-16T14:22:31.118Z",
  "bundle_integrity_hash": "sha256:abc…",
  "policy": "strict",
  "evidence_refs": ["INC-2026-0042/timeline.jsonl"],
  "total_decisions": 4711,
  "changed_decisions": 17,
  "severity_delta": -3,
  "counterfactual_digest": "sha256:def…",
  "counterfactual": { },
  "promotion_contract": null,
  "promotion_contract_digest": null,
  "promotion_signature": null
}
```

JSON shapes are versioned; bumping a `schema_version` is a deliberate
change and must land alongside a golden update under `tests/golden/`.

---

## Operator Glossary

| Term | Meaning |
|---|---|
| **Trust card** | Per-extension record with provenance, risk, audit history, camouflage assessment, revocation state. HMAC-signed. |
| **Decision receipt** | Signed record of a policy decision (quarantine, release, revoke, counterfactual promotion). Includes actor, action, subject, evidence refs. |
| **Evidence ledger** | Append-only signed log of decisions and observations, with witness traces. |
| **Marker stream** | Ordered stream of control-plane markers used to anchor MMR proofs and detect forks. |
| **Audience token** | Signed credential bound to a specific relying party (audience), with attenuation chain. |
| **Audience binding** | Property that a token's signature is only valid for the audience named in the canonical payload. |
| **Validity window** | Range of epochs (centered on the current epoch) within which an artifact is acceptable. Outside the window → fail closed. |
| **Lane** | Runtime execution lane (e.g., `cancel`, `realtime`) with its own concurrency cap, priority weight, and overflow policy. |
| **Epoch** | Monotonic control-plane counter advanced on every policy change, fleet action, or schema migration. |
| **Capsule** | A bounded, versioned, signed structure carrying an artifact and its provenance (for example, a replay capsule). |
| **Bundle** | A self-contained, deterministic snapshot exported for offline use (for example, an incident bundle). |
| **Convergence** | The state in which all nodes in a fleet zone have applied a control action. Tracked per-node. |
| **Safe mode** | Operator-authorized degraded mode that suspends capability issuance and refuses new decisions pending investigation. |
| **Divergence receipt** | Signed record of behavioral disagreement across runtimes during lockstep validation. |
| **Camouflage assessment** | Trajectory-based risk score detecting an extension that drifts from benign to malicious. |
| **MMR proof** | Inclusion or prefix proof in a Merkle Mountain Range; cheaper than a full Merkle tree on append-only logs. |
| **VEF receipt** | Verifiable Execution Fingerprint: a linked, signed receipt over an execution segment. |
| **Fragility** | DGIS classification of a dependency-graph node based on maintainer/publisher patterns and SPOF properties. |
| **ATC reciprocity** | Federation property: a participant's access tier should be proportional to its contribution. |
| **Revocation frontier** | The set of currently-revoked artifacts at a given timestamp; checked for freshness on risky actions. |
| **Idempotency window** | Time-bounded de-duplication window for remote operations. |

---

## Doctor Walkthrough

`franken-node doctor` is the primary diagnostic command. It exercises
policy activation, evidence readiness, environment health, and policy
decision routing in one pass.

### What it checks

Behind `doctor` is the `WorkspacePressureDoctor` (`ops::doctor`), which
classifies the workspace into a `DoctorStatus`:

| Status | Label | Meaning |
|---|---|---|
| `Healthy` | `HEALTHY` | No pressure detected. |
| `Warning` | `WARNING` | Minor issues; monitor but continue. |
| `Degraded` | `DEGRADED` | Significant pressure; action recommended. |
| `Critical` | `CRITICAL` | Immediate action required. |

The doctor consumes a `WorkspacePressureInputs` snapshot (free disk
bytes, target-dir bytes, active builds, memory pressure ratio, RCH
status, file-reservation count, agent-mail coordination health) and
produces a `DoctorOutput` carrying:

- `schema_version`, `timestamp`: pinned schema version and report
  generation time.
- `status`: one of the four `DoctorStatus` levels above.
- `summary`: one-line human-readable state.
- `resources`: a `ResourceSummary` with the inspected values plus
  human-readable strings (free disk bytes/human, target-dir bytes/human,
  active builds, memory pressure ratio, RCH status, active reservations,
  coordination health).
- `policy_decisions`: a `BTreeMap<String, PolicyDecisionSummary>` keyed
  by work-class, each summary carrying `work_class`, `admission`, and
  `reason_code` for the routing decision.
- `recommended_actions`: a `Vec<RecommendedAction>` with
  `priority` (`"high"`, `"medium"`, `"low"`), `action`, `explanation`,
  `command`, and `impact` per action.
- `diagnostics`: operator-readable detail messages.
- `metadata`: machine-readable annotations.

### Reading a doctor report

```bash
franken-node doctor --verbose --json | jq '{schema_version, overall_status, status_counts, checks: [.checks[] | {code, status}]}'
```

For workspace-pressure specifically:

```bash
franken-node doctor workspace-pressure --json | jq '{schema_version, status, free_disk_human: .resources.free_disk_human, recommended_actions: [.recommended_actions[] | {priority, action}]}'
franken-node doctor workspace-pressure
franken-node doctor workspace-pressure --human-output pressure.txt
franken-node doctor workspace-pressure --json --conservative > pressure.json
```

`--conservative` keeps the threshold tight (recommend earlier);
`--permissive` only relaxes thresholds in known-clean environments.

### Other doctor subcommands

- `franken-node doctor close-condition --json [--receipt-signing-key …]`
  emits a dual-oracle close-condition receipt.
- `franken-node doctor evidence-readiness --input broker-snapshot.json --json`
  reports evidence freshness from that `--input` snapshot (not a live
  broker).
- `franken-node doctor --policy-activation-input <fixture>` exercises
  the policy activation contract against a checked-in snapshot JSON
  (not a live guardrail probe), useful for catching drift between the
  policy code and the spec.
- `franken-node doctor process-spawn-readiness --json` securely resolves (or
  accepts `--bubblewrap-path` for) a root-owned, non-setuid, non-writable
  Bubblewrap binary and runs a bounded functional user/PID/cgroup/IPC/UTS
  namespace probe. It returns non-zero with `unavailable` or `unsupported`;
  readiness by itself does not grant `process_spawn` or replace the signed
  opt-in.

`doctor` is the single best command to run before opening a support
ticket: its output (or `--json` artifact) is everything an investigator
needs.

---

## Validation Broker Architecture

Library modules (`ops::validation_broker`, `ops::validation_planner`,
`ops::validation_proof_cache`, `ops::validation_proof_coalescer`,
`ops::validation_proof_debt_ledger`) model the evidence pipeline between
RCH workers, the proof cache, and operator close-out flows. The default
CLI does **not** start a live broker daemon: `ops validation-readiness`,
`ops validation-closeout`, and `proofs queue status` inspect `--input` /
`--receipt` snapshot files (`live_broker=false`).

### Components

| Component | Purpose |
|---|---|
| **Validation broker** | Front door for evidence: accepts proof submissions, deduplicates, and emits receipts. |
| **Validation planner** | Plans the proof-class lanes a piece of work needs to traverse (e.g. cargo check, source-only audit, full conformance). |
| **Proof cache** | Memoizes proof results by canonical input hash; subject to GC and freshness gates. |
| **Proof coalescer** | Merges concurrent in-flight proofs targeting the same hash so the cluster never duplicates expensive work. |
| **Proof debt ledger** | Tracks proof obligations that have not yet been satisfied, with priority and deadline metadata. |
| **Evidence index** | Searchable surface over the evidence ledger for ops queries. |

### Flow

```text
operator ──► validation-planner ──► proof lanes (RCH workers + local)
                  │                          │
                  v                          v
            debt ledger              proof coalescer
                                              │
                                              v
                                       proof cache
                                              │
                                              v
                                  validation broker (receipt)
                                              │
                                              v
                                      evidence ledger
```

### Operator surface

| Command | What it does |
|---|---|
| `franken-node ops validation-readiness --input broker-snapshot.json --json` | Reports per-lane freshness vs. policy from an `--input` snapshot (`live_broker=false`). `--json` emits the schema-versioned readiness report. |
| `franken-node ops validation-closeout --bead-id <id> --receipt <r> --json` | Renders the closeout summary from a `--receipt` snapshot (not a live broker). `--json` emits the schema-versioned closeout report. |
| `franken-node ops resource-governor --process-snapshot <p> --requested-proof-class <c> --json` | Advises whether the proof lane should run, defer, or dedupe. `--json` emits the schema-versioned governor decision. |
| `franken-node verify recovery-runbook --readiness-input <input> --json` | Generates a runbook from that readiness snapshot (not a live broker). `--json` emits the schema-versioned runbook report. |

Snapshot receipts carry the canonical input hash, the proof-class lane
that produced them, the worker identity, the policy profile in force,
and an issuance timestamp. Inspecting those files is not proof that a
live broker is running.

---

## Building a franken-node Extension

A franken-node-compatible extension is a Node/Bun-style package plus a
signed publication manifest. The publish path is fail-closed: an
unsigned, unversioned package cannot be admitted to the registry under
the default profile.

Minimum requirements:

1. **Package layout.** Build your Node package, then archive its
   `package.json` and entrypoint into a single artifact file such as
   `dist/plugin.tgz`. `registry publish` reads file bytes; it does not
   package a directory for you.
2. **Ed25519 signing key.** A 32-byte raw private key. franken-node
   accepts the key file in hex, base64, or a supported JSON wrapper.
   Generate a random 32-byte seed in an accepted encoding; store it under
   `.franken-node/keys/` (the bootstrap layout `.gitignore`s this
   directory).
3. **Explicit version.** `--version <semver>` on `registry publish`;
   there is no implicit "latest".
4. **Source metadata.** Run from your Git checkout with a committed source
   revision and an `origin` URL. The local publisher collects that metadata
   and signs its publication manifest and provenance with the supplied key.
   This is local operator publication, not independent build attestation
   or external publisher authorization.

End-to-end publish + verify:

```bash
# From the extension's Git checkout, with package.json and index.js built:
mkdir -p dist
tar -czf dist/plugin.tgz package.json index.js

# One-time: create a publisher seed without overwriting an existing key.
# Keep the key private; OpenSSL's Ed25519 PEM output is not accepted here.
umask 077
mkdir -p .franken-node/keys
(set -o noclobber; openssl rand -hex 32 > .franken-node/keys/publisher.ed25519)

# Publish a file into the local on-disk registry.
franken-node registry publish ./dist/plugin.tgz \
    --version 1.2.3 \
    --signing-key .franken-node/keys/publisher.ed25519 \
    --json > publish.json

# Use the actual extension_id returned by publish (not an npm package name).
extension_id=$(python3 -c 'import json; print(json.load(open("publish.json"))["extension_id"])')
franken-node registry verify "$extension_id" --json

# Filter by the internal registry score on a 1–5 scale.
franken-node registry search plugin --min-assurance 2

# Periodic GC of older lineage entries
franken-node registry gc --keep 5
```

For long-lived publisher identities, rotate the signing key on a regular
cadence and update the corresponding trust card snapshot via
`trust scan --audit` so dependents see the rotation in their next
`trust sync`.

### What the registry does on publish

1. Read the bounded package and compute its SHA-256 digest.
2. Record the Git origin, full revision and working tree status. Sign the
   manifest and publisher provenance under a single publisher role. A
   local signature makes no SLSA Build claim.
3. Enforce the resolved `registry.minimum_assurance_level` before storing
   anything. A complete active local publication scores 5 with a clean
   checkout and 4 with a dirty checkout. The score reflects metadata and
   integrity. Untracked keys, build outputs or redirected reports inside
   the source checkout can make it dirty. Keep them outside it or in
   ignored directories when a clean source observation is required.
4. Verify the exact package, manifest and publisher signatures, then
   persist the entry under `.franken-node/state/registry/artifacts/`.
   Admission counters describe this publication. Search reads the stored
   inventory and excludes generated examples. Damaged, revoked or
   provenance-free entries remain visible at the diagnostic floor of 1.
5. Reject a full lineage at `--max-active-artifacts`. Run GC explicitly
   before publishing again.

`franken-node registry gc` moves stale artifacts to
`.franken-node/state/registry/archive/` rather than deleting them, so an
operator can always recover a prior version.

### Verify an independently attested build

The JSON `build` object separates `asserted_slsa_level` in the stored
manifest from `verified_slsa_level` established for this invocation.
An internal `assurance` of 5 can coexist with a verified Build level of 0.
The [SLSA v1.2 Build requirements](https://slsa.dev/spec/v1.2/build-requirements)
require a hosted platform and authentic provenance at level 2. First
assess that platform independently and retain its policy outside the
package and registry. A second key alone cannot establish hosting.

```bash
franken-node registry verify "$extension_id" --require-hosted-build \
    --builder-policy "$trusted_policy" --build-attestation "$dsse" --json
franken-node registry search plugin --min-assurance 4 --require-hosted-build \
    --builder-policy "$trusted_policy" --build-attestation "$dsse" --json
```

Use an operator-controlled JSON policy with these exact fields. Replace
the placeholders with independent pins for the intended build.

```json
{
  "schema_version": "franken-node/hosted-build-policy/v1",
  "publisher_public_key_hex": "<32-byte Ed25519 publisher public key in lowercase hex>",
  "builder_public_key_hex": "<different 32-byte platform public key in lowercase hex>",
  "package_name": "plugin",
  "version": "1.2.3",
  "builder_id": "<platform builder URI>",
  "build_type": "<build type URI>",
  "invocation_id": "<exact platform invocation ID>",
  "source_repository_url": "<credential-free Git origin>",
  "vcs_commit_sha": "<full lowercase Git revision>",
  "input_sha256": "<lowercase SHA-256 of the source input>",
  "external_parameters": {}
}
```

The verifier accepts a bounded, single-signature [DSSE envelope](https://github.com/secure-systems-lab/dsse)
of type `application/vnd.in-toto+json` containing an in-toto v1 statement
with predicate type `https://slsa.dev/provenance/v1`. It matches the sole
subject's filename and SHA-256 against the stored package. The sole
resolved dependency must bind the origin URI and both `gitCommit` and
`sha256` digests. The builder, invocation, build type and entire string-valued
external parameter map must match the policy. Supply both files together.
Their presence requires a match even without the flag. Without proof the
hosted flag rejects verification and yields no search matches. Dirty,
archived or inactive entries cannot qualify. The CLI reports level 2 only
under the supplied trust assumptions. Verification neither executes the
package nor confers permission to run it.

**Existing records.** Historical same-key publisher and builder signatures
can still pass local integrity while all links remain valid. They cannot
satisfy an independent role or a hosted minimum on their own. The verifier
never rewrites a manifest. Obtain a platform statement for the exact clean
artifact or publish a freshly attested version. Keep prior artifacts and
policy pins for rollback and verify them against their own evidence. An
expired or revoked signature still fails. Removing the hosted requirement
would change the admission decision and requires a separate policy choice.

---

## Integration Patterns

franken-node is designed to drop into existing operations stacks.
Common integrations:

### CI/CD pipelines

The following YAML illustrates an application team's integration. For this
repository, `/dsr` runs CI and release automation. The workflow files here
serve as static references. To check the CLI documentation locally with a
built binary, run `python3 scripts/check_readme_cli_drift.py --bin "$(command -v franken-node)" --json`.
It walks the command tables and queries the binary's help. The
[quick example](scripts/check_readme_quick_example.sh) and the
[offline trust scenario](scripts/demo_readme_scenario.sh) exercise behavior.
Each script accepts the binary path as its first argument.

```yaml
# GitHub Actions: audit + default Bun+franken dyad (not L1 Node spec)
- name: franken-node migration audit
  run: |
    franken-node migrate audit . --format sarif --out audit.sarif

- name: franken-node lockstep dyad
  run: |
    # Default dyad is not the L1 spec. Matching only Bun stays fail.
    # On runners with real Node.js, use --runtimes node,bun,franken-node
    # (Node is then the spec).
    franken-node verify lockstep . --runtimes bun,franken-node \
        --emit-fixtures

- name: Upload SARIF for code scanning
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: audit.sarif
```

The exit code of `migrate audit`, `verify lockstep`, and `verify
release` is `0` on pass and non-zero on fail; CI integration is
straightforward.

### Container orchestration

In a Kubernetes-style deployment, run `franken-node fleet agent --zone
<zone> --poll-interval-secs 30` as a long-lived sidecar or daemonset.
The agent polls the **local file-transport** action log (not a live
control plane) and applies records with bounded retries. Liveness can be
tied to `franken-node ops health-check --json` (compiled git SHA plus
local ledger/receipt files, not per-surface daemon liveness). Readiness
can be tied to `franken-node ops validation-readiness --input
<snapshot> --json`; omitting `--input` uses an empty default snapshot
(`live_broker=false`), not a live broker.

### Monitoring stack

Scrape `franken-node ops metrics --format prometheus` from your
Prometheus deployment under the `franken_node_*` namespace. Useful
alerts against the currently-emitted surface:

- `franken_node_health_pass == 0`: this CLI `ops health-check` failed
  (missing compiled git SHA or no local ledger/receipt file), not
  per-surface daemon liveness.
- `time() - franken_node_last_successful_evidence_ledger_flush_timestamp_seconds > 600`:
  evidence ledger has not flushed in the last 10 minutes.
- `rate(franken_node_evidence_ledger_spill_entries[5m]) > 0`: the ledger
  is spilling at a non-zero rate (capacity pressure).
- `sum(franken_node_fleet_active_quarantines) > 0`: any quarantine is
  currently active across any zone.
- `absent(franken_node_process_uptime_seconds)`: the `ops metrics`
  scrape is down (this is a CLI scrape, not a node daemon heartbeat).

### SIEM / audit pipelines

Ship the JSONL emitted by `--structured-logs-jsonl` to Splunk, Elastic,
or your SIEM of choice. The `trace_id` field is intended for cross-
process correlation. For long-term audit, copy
`.franken-node/state/evidence-ledger/` (when materialized) and signed
decision receipts into immutable storage.

### Package registries

`franken-node trust scan` inventories declared dependencies across the root
and captured workspaces, including development dependencies and reachable
transitive requirements. It uses `npm-shrinkwrap.json` when present, otherwise
`package-lock.json`, and follows the nearest captured installation at each
dependency location. Versions and integrity hashes come from that same capture;
an unrelated hoisted package cannot supply a nested package's evidence. An npm
alias is checked under its actual target identity (`npm:package-name`).

`run` uses the same traversal for production, optional, and peer requirements
from its selected project authority, excluding development-only branches.
Known revoked or quarantined transitive identities therefore reach the existing
profile-specific admission checks. These are bounded metadata checks: a lockfile
does not authenticate installed source bytes or enumerate undeclared dynamic
imports. Missing optional or peer targets remain visible as declared identities.

The native worker receives every identity considered by preflight over its
authenticated control channel and rereads current signed trust state before
loading the entrypoint. A card that becomes revoked, quarantined, or High/Critical
risk during worker startup is evaluated under the selected profile again; required
cards and registries cannot silently disappear. Previously untracked identities
are rechecked too. A legacy-risky run whose registry was unavailable still checks
any valid registry that appears before execution, and revocations block every
profile. The native supervisor continues rechecking this admitted dependency set
while the guest runs and interrupts it when the same profile rules deny current
trust state. This does not intercept each module import or attribute undeclared
dynamic code to a package identity.

Trust cards are keyed by package identity. When reachable installations contain
multiple versions, or mix a pinned version with an unresolved requirement, a new
card reports `multiple-or-unresolved`, has at least Medium risk, and carries a
warning. Single-version `--deep` metadata is unavailable for that card.
`--audit` checks each distinct captured exact version under the actual package
name, including nested npm installations and Bun aliases. Repeated placements
of the same version produce one query. Known versions are still checked when
another placement is unresolved; ranges and registry-selected latest releases
never stand in for the missing version.

With `--audit --json`, each item's `audit_coverage` contains per-version status
(`clean`, `vulnerable`, `failed`, or `not_queried`), findings, unresolved metadata,
and `coverage_complete`. A failed request does not discard findings from other
versions. The plan allows up to 4,096 distinct queries and 128 captured versions
per package; exceeding a plan bound fails before network access. Auditing has
a shared five-minute deadline, after which remaining versions are reported as
unqueried. Partial coverage never authorizes clearing known vulnerability risk.

Positive findings update signed risk without silently changing an existing
card's version or provenance. Their signed evidence scope retains the union of
observed versions and known vulnerability IDs. A subsequent clean `trust sync`
for just one card version cannot clear findings that cover other versions or
unresolved placements. Even a complete clean audit still needs authenticated
default-endpoint evidence and the existing exact-artifact checks to lower risk;
quarantine, revocation, and independent behavioral findings retain their authority.

`trust sync --json` reports `incomplete_version_scopes` when a single-card query
cannot cover the retained version set. Such queries may add findings, but a
forced sync advances the signed revocation freshness frontier only when there
are no network errors, refused clearances, or incomplete version scopes. Use
`trust scan --audit` against the captured project to check its installed versions.

`--deep` fetches package metadata from the public npm registry
(`registry.npmjs.org`) and dependent counts from `api.deps.dev`; those
two hosts, over HTTPS, are the only ones the scan will contact, so
private registries and npm registry mirrors are not supported.
Scoped names such as `@scope/package` are supported and encoded as one URL
component. Offline packuments use `@scope__package.json`; their top-level
`name` must match the actual package identity, so colliding fixture filenames
cannot supply another package's publisher or integrity metadata. A selected
release's own `name` and `version`, when supplied, must also match. A missing or
malformed pinned release is refused without falling back to `dist-tags.latest`.
`--audit` and `trust sync` query OSV (`api.osv.dev`, or
`FRANKEN_NODE_OSV_QUERY_URL`; during `trust sync` a clean answer from a
non-default endpoint is refused as a reason to lower a card's risk). The
`[registry]` section in `franken_node.toml` governs the local extension
registry's signature and provenance requirements, not npm.

---

## The Engine-Split Contract

franken-node is a **product layer**: The JavaScript/TypeScript runtime
internals live in the sibling repository
[`franken_engine`](https://github.com/Dicklesworthstone/franken_engine).
The boundary is enforced by the
[Engine Split Contract](docs/ENGINE_SPLIT_CONTRACT.md) and a duplicate-
implementation CI gate.

| franken_engine owns | franken_node owns |
|---|---|
| Native runtime internals (VM, parser, AST, interpreter, GC) | Compatibility capture from Node/Bun ecosystems |
| Policy semantics and trust primitives at the VM level | Migration and operator experience (audit, rewrite, validate, rollout) |
| Typed runtime-evidence authority and verification-identity contracts | Persistent product-root custody, per-session authority provisioning, signed identity capture, and worker-response reconciliation |
| Bayesian sentinel inference and containment actions | Extension ecosystem and trust distribution (registry, trust cards, reputation) |
| Native Rust execution (no V8/QuickJS bindings) | Packaging, rollout, and fleet control plane (local WAL store by default; live `fleet serve` HTTP coordinator opt-in) |
| | Product-layer policy controls and verification surfaces |
| | L1 Product Oracle (Node is the compatibility spec; matching only Bun stays fail; `child_process` native-eval aborts remain fail) |
| | Multi-node fleet quarantine, policy rollout, and epoch-quiescence coordination (`fleet serve` / `fleet agent` / `fleet certify-quiescence`) |

The split keeps the verifier SDK auditable: a third party can verify
product-layer claims (trust, migration, replay, fleet) without having to
audit the engine internals, and vice versa. The engine is a `Cargo.toml`
path dependency on a sibling checkout (`../franken_engine`). A path
dependency pins nothing: a build uses whatever that checkout contains, so
reproducing a binary needs the engine commit recorded alongside it.

For native runs, the product parent retains a persistent evidence root outside
the execution child, provisions a fresh short-lived engine signing authority
per session, and persists a root-signed public identity capture. The child
receives only the session authority; the parent rejects any returned evidence
identity that does not match its signed capture. Verifiers must obtain the
product root independently—the root embedded in a capture is not a trust
anchor. See the
[runtime-evidence authority handoff](docs/ENGINE_SPLIT_CONTRACT.md#runtime-evidence-authority-handoff-bd-fzpkz).

---

## Security Posture

The `frankenengine-node` crate enforces these properties at the source level
and across the test surface:

- `#![forbid(unsafe_code)]` in both `lib.rs` and `main.rs`; no `unsafe`
  blocks are permitted.
- **Constant-time comparison** for every signature, hash, MAC, content-hash,
  trace-id, and action-id check via `security::constant_time::{ct_eq, ct_eq_bytes}`
  (backed by the `subtle` crate).
- **Saturating arithmetic** on every counter, sequence, epoch, and
  timestamp computation that could meaningfully overflow.
- **Bounded `Vec` growth** via `push_bounded` (defined in `lib.rs`); raw
  `Vec::push` is gated out of capacity-critical contexts. Zero-capacity
  paths clear rather than panic.
- **Domain-separated, length-prefixed hashing** with
  `b"<module>_<function>_vN:"` domain prefixes and explicit length-prefix
  framing on each variable-length input.
- **Atomic rename + directory fsync** for all durable writes (decision
  receipts, replay bundles, fleet transport state, control-epoch state).
- **Bounded file reads** through `bounded_read{,_to_string}` (defaults
  reject parser-bomb inputs above policy limits).
- **Bounded source-IP cardinality** in `AuthFailureLimiter` so brute-force
  and connection-exhaustion vectors cannot grow unbounded source tracking.
- **Fail-closed expiry** (`now >= expires_at`), fail-closed signature
  verification, fail-closed trust-anchor requirements on `incident replay`
  and `verify release`.
- **Schema version pinning** in `schema_versions.rs` with upgrade and
  downgrade helpers for every serialized artifact.
- **Contract checks** under `scripts/check_*.py` verify evidence, golden
  artifact integrity, claim gates (ATC, BPET, DGIS, VEF), and execution
  normalization. Run the relevant validator locally or through `/dsr`.

---

## Testing and Verification

- The [source census](docs/ARCHITECTURE_OVERVIEW.md#test-organization) counts
  about 5,000 Rust test attributes across `tests/`, `crates/franken-node/tests/`
  and `sdk/verifier/tests/`, plus about 25,000 inline attributes across the
  workspace. Recompute the figures with
  `python3 scripts/check_claims_manifest.py --ci --check-honesty`.
- **Which tests run depends on the package, features and target.** The CLI
  suites `fleet_cli_e2e`, `trust_cli_e2e` and `migrate_cli_e2e` require
  `--features test-support`. Many conformance tests require
  `--features advanced-features`. The node library and CLI inline tests
  are compiled out of a default `cargo test`. Enable them with
  `--cfg franken_node_inline_tests` and select `--lib` or `--bin franken-node`.
- Loom-based concurrency interleaving tests for the auth failure limiter,
  operator process-start initialization, evidence-ledger append ordering,
  and the remote-cap replay token set.
- Property and metamorphic suites for storage, control-lane policy,
  control-epoch, trust card, replay window, replay bundle event reorder,
  time-travel, artifact signing, decision-receipt round trip, activation
  pipeline, epoch-key derivation, threshold-signature quorum,
  evidence-ledger chain order, canonical serializer, and observability
  witness.
- Adversarial trust-card forgery, supply-chain poisoning, and BPET
  adversarial evolution suites under `tests/security/`.
- Mock-free end-to-end pipelines for transparency inclusion, migration,
  revocation registry, incident bundle lifecycle, trust-card lifecycle,
  control-epoch lifecycle, quarantine-registry lifecycle, evidence-ledger
  lifecycle, fork-detection lifecycle, marker-stream lifecycle, audience
  token chain, MMR proofs, evidence-replay gate, divergence gate, key-role
  separation, control-lane scheduler, cancellation protocol,
  epoch-transition barrier, and provenance gate.
- Criterion benchmarks under `[[bench]]` for Cuckoo revocation, BLAKE3,
  replay-bundle gzip, trust-card canonical encoding, proof-verifier gate,
  anti-entropy insert, threshold-signature verify, and a consolidated
  `perf_wins` suite.

Run focused suites:

```bash
rch exec -- cargo test -p frankenengine-node --features test-support --test fleet_cli_e2e
rch exec -- cargo test -p frankenengine-node --features test-support --test verify_release_cli_e2e
rch exec -- cargo test -p frankenengine-node --features test-support --test doctor_policy_activation_e2e
RUSTFLAGS="--cfg franken_node_inline_tests" RCH_ENV_ALLOWLIST=RUSTFLAGS rch exec -- cargo test -p frankenengine-node --lib --features test-support ops::close_condition::tests::
```

For the verifier SDK in isolation:

```bash
rch exec -- cargo test -p frankenengine-verifier-sdk
```

### Compare projects with Node and Bun

The [project runner](scripts/project_compat_runner.py) checks whether an
application produces the expected exit code, output bytes and files under
each native policy. For example, a build can print the right message and
leave the wrong file on disk. `--compare-filesystem` also checks for changes
outside the declared outputs.

Run this Bash example from the repository root with Python 3, Node, Bun,
`franken-node` and `jq` on `PATH`. It runs up to four independent projects
at once. Only run trusted code. Each runtime gets a fresh project directory,
but the reference programs can access the host and network.

```bash
set -o pipefail
results="$(mktemp -d)"
python3 scripts/project_compat_runner.py --corpus-dir fixtures/compatibility/projects \
  --bin franken-node --node node --bun bun --policy all --jobs 4 \
  --compare-filesystem --frozen-module-symlinks --artifacts-dir "$results/matrix" |
  jq 'if .policy_summaries then
    {verdict, selected_case_count, case_jobs, rows: .transcript.rows,
     policies: (.policy_summaries | map_values({
       passing_cases, failing_cases, inconclusive_cases
     }))}
  else . end'
```

Each project runs once under each reference. The runner compares those
observations with separate `balanced`, `strict` and `legacy-risky` runs,
each with its own configuration and session state. The matrix passes only
if every selected project passes under all three policies. Omit
`--policy all` for the default `balanced` comparison.

Exit 1 means the comparison did not pass. [Read the verdicts](#read-a-project-verdict)
in `$results/matrix/report.json` to distinguish a policy refusal, a missing
observation and a disagreement between references. Exit 2 indicates an
invalid request or a missing prerequisite. Each invocation needs a fresh
artifact directory.

The example allows [contained package links](#capture-binary-data-and-linked-packages)
for projects that declare them. It requests no write grants. To test a build
with permission to publish specific outputs, [repeat the comparison with a
reviewed scope](#replay-a-reviewed-set-of-output-permissions).

#### Choose how many projects run at once

`--jobs N` accepts 1 through 8 and defaults to 1. It limits how many
independent entries can run at once during local graph review, offline npm
scanning and application execution. Within an entry, the references and
native policies run in sequence.
Keep the default when projects share a port, a database or other external
state. If a case hits the default 10-second deadline under load,
[repeat that case in isolation](#separate-a-deadline-from-a-guest-failure)
before diagnosing a runtime failure. For [runtime benchmarks](#comparing-a-command-with-node-and-bun),
measure the same workload on each runtime without overlapping project runs.

When a batch requires graph review, every entry must pass before any
offline scans begin. All scans must finish and the staged inputs must
pass inspection before any requested network refresh. Refreshes run one
at a time. No application starts until the whole batch passes its checks.
`--prepare-only` requires one job. Parallel runs reject the case ID
`node_modules` because a directory with that name could affect another
project's module lookup.

The runner updates `report.json` as each case finishes, even if an earlier
case is still running. Results stay in corpus order. At the end,
`observations.jsonl` contains one row per selected case and policy in that
order. Both files include `case_jobs` when the requested limit exceeds one.
On Ctrl+C or SIGTERM, the runner stops active process groups and records
unstarted work as `NOT_RUN`.

#### Choose reference runtimes

To compare two Node release lines in the same campaign, pass
`--node /path/to/node24 --node-current /path/to/node26` alongside `--bun`.
The report records each binary's version and digest. If the references
disagree on exit, stream bytes, delivery completeness or declared output
files, the case is inconclusive under every native policy with a completed
comparison.
`disagreements_with_primary_node` identifies which reference and observation
differed. Check the Node version when diagnosing Blob, dotenv and Web
stream cases. Some expectations depend on the release line.

To qualify a particular build, append `--expect-source PRODUCT_SHA ENGINE_SHA`
with the two full lowercase Git commits from the build record. The runner checks
the candidate's compiled source pair with `ops health-check --json` before it
stages a project and records the probe, expected commits and binary digest.
This check compares build metadata and does not attest the build itself.

#### Count the projects in a comparison

The [project directory](fixtures/compatibility/projects) contains **180
projects in 30 manifests**. The default `corpus.json` selects 42 of them.
Check the denominator before comparing rates across runs. The same loader
that prepares a campaign can validate every manifest and check for duplicate
case IDs without launching a runtime.

```bash
python3 - <<'PY'
from pathlib import Path
from scripts.project_compat_runner import load_corpus_directory

root = Path("fixtures/compatibility/projects")
corpus = load_corpus_directory(root)
print(len(list(root.glob("*.json"))), "manifests")
print(len(corpus["cases"]), "unique projects")
PY
```

| What the report counts | Field | Full collection with `--policy all` |
|---|---|---:|
| Projects loaded from the manifests | `corpus_case_count` | 180 |
| Projects selected after applying any `--case` filters | `selected_case_count` | 180 |
| Rows in the transcript, including unstarted work | `transcript.rows` | 540 |

Use `policy_summaries.balanced` for the default profile and the top-level
`passing_cases` for projects that pass under every requested policy. Each
project counts once toward that total. The [API corpus](#reading-an-api-corpus-run)
has a separate set of cases and scores.

To check the fixture expectations against Node without requiring the
native binary, run the corpus tests on a POSIX host with Node on `PATH`.

```bash
python3 -m unittest discover -s tests -p test_project_compat_corpus.py
```

#### Check event delivery across modules

The [event projects](fixtures/compatibility/event-projects.json) exercise
`events.on()` without output grants. The CommonJS producer keeps 131 events
in flight, then closes while the consumer still has work to do. The ES
module starts with two waiting reads and emits 260 records followed by
an error. The consumer checks the order, the identity of the error and
listener cleanup.

Run both projects against the native binary, Node and Bun under all three
policies. Each of the six rows includes the module graph, worker audit,
signed decision and replay result.

```bash
trial="$(mktemp -d)"
python3 scripts/project_compat_runner.py \
  --corpus fixtures/compatibility/event-projects.json \
  --bin target/release/franken-node --node node --bun bun --policy all \
  --verify-native-graph --verify-native-ledger --verify-native-replay \
  --compare-filesystem --artifacts-dir "$trial/events"
```

#### Repeat an exact project selection

Two invocations can each run ten cases from the same corpus and have
no cases in common. Use both digests when investigating a regression.
`corpus_sha256` binds the entire collection. `selection_sha256` binds
the ordered list of selected IDs and their individual case digests.
The loader uses manifest order, so swapping two `--case` options has no
effect. Unknown and duplicate IDs stop the run before runtime probes.

This Bash 4+ example repeats the [project comparison](#compare-projects-with-node-and-bun)
from the saved selection. It checks both digests before running any of the
programs. Use `--jobs 1` to investigate a failure without competing projects.

```bash
set -o pipefail
previous="${results:?Run the project comparison first}/matrix/report.json"
mapfile -t ids < <(jq -r '.selection[].id' "$previous")
cases=()
for id in "${ids[@]}"; do
  cases+=(--case "$id")
done
python3 scripts/project_compat_runner.py \
  --corpus-dir fixtures/compatibility/projects "${cases[@]}" \
  --expect-corpus-sha256 "$(jq -r .corpus_sha256 "$previous")" \
  --expect-selection-sha256 "$(jq -r .selection_sha256 "$previous")" \
  --baseline-report "$previous" --policy all --jobs 4 \
  --compare-filesystem --frozen-module-symlinks \
  --bin franken-node --node node --bun bun --artifacts-dir "$results/repeat" |
  jq '{verdict, selected_case_count, reference_baseline, provenance_errors, detail}'
```

`--baseline-report` checks the reference roles, versions and executable
hashes. Supply `--node-current` again if the baseline includes it. Match
the link policy, filesystem comparison, output grants and watchdog limits
separately. Use `--expect-source` to pin the native build's source pair.

The baseline reader accepts up to 4 MiB including whitespace. The runner
writes `--policy all` reports as compact JSON. Keep the original file for
the baseline digest and use `jq . "$previous"` to read it. If a detailed
report exceeds the limit, a smaller report can supply the baseline only
after you verify that its reference versions and executable hashes match
the full report. Take the corpus and selection digests from the full report.

The reference launcher also preserves the guest argument vector. Bun
consumes a separator immediately after the script name. To deliver a
literal leading `--` to an application, the Bun command supplies two.
Node receives one. An interior `--` stays in its original position.
Compare the arguments the guest observes when inspecting different
command lines in the watchdog receipts.

#### Capture a text project with ordinary files

To compare a local application with its installed dependencies, save a capture
contract such as `case.json` for an application that prints `42`:

```json
{
  "schema_version": "franken-node/project-compat-capture/v1",
  "id": "answer-service", "category": "local-project", "entry": "src/main.cjs",
  "sources": ["src", "package.json", "node_modules/is-number"],
  "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0}
}
```

```bash
python3 scripts/project_compat_runner.py --project-dir ./app --project-contract ./case.json \
  --bin ./target/release/franken-node --node node --bun bun --policy all \
  --artifacts-dir /tmp/answer-comparison
```

The runner reads each listed file or directory tree before starting the
runtimes. Include every input the application needs, including installed
dependencies. This example uses relative names and UTF-8 file contents,
up to 256 files and 1 MiB per case. [Binary files and package links](#capture-binary-data-and-linked-packages)
have their own representations. Special files and empty directories cannot
be captured. Each runtime starts in its own copy.
Replay from `/tmp/answer-comparison/corpus.json` with `--corpus` and supply
the original report's `corpus_sha256` to `--expect-corpus-sha256` to verify
the frozen inputs and expectations before the next run.

#### Compare several entry points in one checkout

Repeat `--project-contract` to exercise, for example, the CommonJS and ESM
exports of the same installed package. Give each contract a distinct `id`.
List both `main.cjs` and `main.mjs` in both `sources` arrays. Set each
`entry` and `expected` for its own program. Arguments, stdin and conditions
can also differ.

```bash
python3 scripts/project_compat_runner.py --project-dir ./app \
  --project-contract ./commonjs.json --project-contract ./module.json \
  --verify-installed-cache ./offline-cache --verify-node-resolution --verify-native-replay \
  --bin ./target/release/franken-node --node node --bun bun --jobs 2 \
  --artifacts-dir /tmp/both-entries
```

The runner reads the shared sources once and checks the installation once.
The same approach works with either archive cache below. Source order can
differ, but the selected paths must match. Every entry gets a fresh workspace
and its own observations. By default each copy counts toward the 4 MiB limit
on `corpus.json`. All contracts must validate, even if `--case ID` selects
only some of them. With `--jobs 2` either entry can finish first. The
report lists them in contract order. Retain `selection_sha256` alongside
the corpus digest and use `--expect-selection-sha256` to require the same
ordered subset on a later run.

Add `--share-project-files` to a `--project-dir` capture to store the files,
package links and npm tree digest once in `corpus.json`. This is useful
when many entry points or argument sets use the same dependencies.
The `franken-node/project-compat-shared-corpus/v1` format keeps the snapshot
under `project`. Individual cases cannot override it. The same 1 MiB project,
256-file, 256-case and 4 MiB manifest limits apply. Each case still runs
in its own workspace.

Replay the saved file with `--corpus`, or use `--prepared-project` after
`--prepare-only`. Both detect the format automatically. The corpus digest
binds the chosen representation. Equivalent full cases have identical case
and selection digests in both formats. Collections with different projects
count the expanded cases against the combined manifest limit.

Supply each review pin, cache location, runtime path and policy only once.
The installer, scanner and runner reject duplicate values even when they
agree. When composing commands, keep the reviewed settings in one place.
You can still repeat `--archive` during installation and use multiple
contracts, case selections and output grants during comparison.

#### Check which package files Node selects

Two installations can print identical output while loading different
versions of a dependency. Add `--verify-node-resolution` to an npm
comparison to check the paths before running the application. This implies
`--verify-native-graph`. After reconstructing the native source capsule,
the runner passes the ordered requests and importer paths to each Node
reference in a separate copy of the captured project. It uses
`createRequire(...).resolve()` and `import.meta.resolve()` with the case's
conditions and global search paths disabled. Node must support
`--experimental-import-meta-resolve` and honor an explicit parent URL.
Bun still compares application behavior only.

The check covers reported literal file requests, builtins and supported
lookup errors. For literal `import.meta.resolve()` requests the runner
compares the URL result separately. It removes the staging directory and
checks the serialized file URL, including percent escapes, repeated or
trailing slashes, query strings and fragments. It compares `node:` URLs
exactly. A URL may point to a directory or missing file.
Resolving it never loads that target or proves that it can be imported.
Ordinary imports still require a matching file or supported resolution error.

For `require.resolve(name, {paths: [...]})`, Node receives the original
importer and the captured search directories in order. An empty list
stays empty. An empty directory name in the graph denotes the project
root. For a relative filename the native graph records a separate lookup
per directory, including misses and alternatives the guest may never try.
The comparison checks each of those lookups independently.

For a captured `__dirname + "/file"` request the base is the importer's
directory. A captured POSIX `path.join` or `path.resolve` request already
contains the normalized path relative to the graph root. The runner
reconstructs the absolute operand inside the staged project and preserves
a trailing slash so Node can distinguish `pick/` from `pick.js`.

For `require(require.resolve(name))` and loads through a simple `const`
filename, the runner links the load to the exact lookup in the same
source file. Node repeats that lookup with its original search order,
then resolves its own selected filename. This can catch a different
choice even when both files have identical contents. The filename must
be a single, unambiguous ASCII identifier used directly by the loader.
If the lookup site has several possible names or the binding cannot be
checked against the source, the comparison stops before running the guest.

The check cannot discover omitted edges or tell whether execution takes a
conditional branch. An empty graph, an unsupported request such as
`require.resolve.paths()` or an external URL, an incomplete probe or a
mismatch stops the entire selection before any application code runs.
This applies to both direct comparisons and `--prepared-project` runs.
Preparation itself never starts Node.

See `module_graph_review.node_resolution` in the report or
`observations.jsonl`. Its `url_requests`, `search_path_requests`,
`dirname_requests` and `resolved_filename_requests` counts are included
in `edges`.
A reference's `first_mismatch` is a zero-based index
into the native graph's `edges` and the corresponding answer array in
`<case>/graph-review/reference-resolution/execution/stdout.log`. The
optional second Node uses `node_current-resolution`.

#### Run a locked npm project directly from cached archives

For a clean checkout, list just the application inputs in the capture
contract. The scanner and runner can read npm v2 or v3 lockfiles and
assemble the dependency tree in memory. Both use the
[offline installer's](#install-locked-application-dependencies-offline)
archive checks and package restrictions. Choose one cache source.

- `--from-locked-cache DIR` reads the installer's SHA-512 named archives.
- `--from-npm-cache DIR` reads npm content objects under
  `DIR/_cacache/content-v2/sha512`. Pass the cache root, usually `$HOME/.npm`.

Both modes ignore the checkout's root `node_modules`. They leave the source
and cache untouched during assembly. A missing or corrupt object stops the
comparison. No package manager, registry lookup or lifecycle script is
involved in assembly. **Only execute applications and packages you trust.**
The reference runtimes can access files and the network.

First inspect the migration findings and dependency selection without
executing the guest.

```bash
trial="$(mktemp -d)"
python3 scripts/project_scanner.py ./app --from-npm-cache "$HOME/.npm" \
  --franken-node "$PWD/target/release/franken-node" --scan-package-sources \
  --json > "$trial/scan.json"
jq '{summary, archive_dependencies, package_sources}' "$trial/scan.json"
```

After review, pin the selected package paths and file bytes for the run.
This example checks the native source graph and worker evidence.

```bash
tree="$(jq -er '.archive_dependencies.tree_sha256' "$trial/scan.json")" &&
python3 scripts/project_compat_runner.py --project-dir ./app --project-contract ./case.json \
  --from-npm-cache "$HOME/.npm" --expect-npm-tree-sha256 "$tree" --verify-native-graph \
  --bin ./target/release/franken-node --node node --bun bun --artifacts-dir "$trial/run"
```

The tree pin also works with an installed capture or a frozen corpus.
It covers one selected dependency tree. To pin the application source,
manifest, lockfile and expectations together, use `--expect-corpus-sha256`
with a previously reviewed corpus. On a fresh archive or installed-tree
check, [`--expect-install-sha256`](#prepare-a-portable-npm-cache)
also checks the dependency metadata and selection flags.
The scanner retains risk findings for
omitted packages. Use the same `--omit-dev`, `--omit-optional` and
`--no-bin-links` selections for both commands. The runner's 256-file
and 1 MiB limits include dependencies. Each runtime receives a fresh copy.
Archive checks appear under `archive_dependencies` in the scan, run report
and observations. A later corpus replay makes no fresh archive claim.
See [scanning package sources](#scan-verified-package-sources) for how
unused files affect the static assessment.

#### Prepare a project before launching any guest

Use `--prepare-only` to export the native source graph of each selected
entry and check that its capsule reconstructs in an empty directory.
For multiple contracts or a collection, supply `--case ID` for every
entry to review. Selected entries must share identical captured files,
package links and dependency tree. The saved `corpus.json` includes
**all** cases, including unselected files and expectations.
`--prepared-project` automatically replays exactly the reviewed selection
in corpus order. It refuses to add or drop an entry.

Preparation runs the selected `franken-node` verifier offline. It needs no
Node or Bun executable and starts no application, trust scan or refresh.
`PREPARED` records the inputs that passed these checks. It says nothing
about application behavior, compatibility or admission under strict policy.

```bash
umask 077
trial="$(mktemp -d)"
python3 scripts/project_compat_runner.py --project-dir ./app --project-contract ./case.json \
  --from-npm-cache "$HOME/.npm" --prepare-only --bin ./target/release/franken-node \
  --artifacts-dir "$trial/prepared" > "$trial/review.json" &&
jq '{verdict, preparation_sha256, corpus_sha256, selection, npm_refresh_inventory, module_graph_review}' \
  "$trial/review.json"
```

To prepare the [two-entry example](#compare-several-entry-points-in-one-checkout)
from an installed tree, use both contract paths and their declared IDs.
Here the IDs are `config-require` and `config-import`.

```bash
umask 077
trial="$(mktemp -d)"
python3 scripts/project_compat_runner.py --project-dir ./app \
  --project-contract ./commonjs.json --project-contract ./module.json \
  --case config-require --case config-import --verify-installed-cache ./offline-cache \
  --prepare-only --bin ./target/release/franken-node \
  --artifacts-dir "$trial/prepared" > "$trial/review.json" &&
jq '{verdict, preparation_sha256, selection, npm_refresh_inventory, module_graph_reviews}' \
  "$trial/review.json"
```

Inspect `module_graph_reviews` by case ID for a multi-entry preparation.
The single `--frozen-module-graph-hash` option applies only to one case.
The preparation digest binds the whole selection and each graph separately.

Inspect the captured files and any unresolved imports. For npm inputs,
`npm_refresh_inventory` lists the versions in the whole lock, including
omitted packages, and flags multiple versions and missing optional requests.
It grants no network permission. Keep the reviewed `preparation_sha256`
separately. It covers the exact bytes of `preparation.json`. Never take a
replacement pin from the directory you are checking.

After review, use the saved pin to compare the frozen project. For two
independent entries, `--jobs 2` checks both capsules concurrently. Both
must match before either application runs. Only run trusted code.
Reference runtimes can access files and the network.

```bash
pin="$(jq -er 'select(.verdict == "PREPARED") | .preparation_sha256' \
  "${trial:?Set trial to the directory containing review.json}/review.json")" &&
python3 scripts/project_compat_runner.py --prepared-project "$trial/prepared" "$pin" \
  --bin ./target/release/franken-node --node node --bun bun --verify-native-replay --jobs 2 \
  --artifacts-dir "$trial/run"
```

Transfer `preparation.json`, `corpus.json` and the selected capsules.
For one case, keep `graph-review/source.capsule`. For several, keep
`graph-review/<case-id>/source.capsule` for every selected case. Each
capsule must be owned by the current user with a single link and no group
or other permissions. The runner checks the same binary digest, repeats
any `--expect-source` check and reconstructs every pinned graph and capsule
before the first trust refresh or guest launch. A mismatch in the last
entry also stops the first one. Repeat any output grants, staged directories
and module symlink setting explicitly.
The report and observations record the pin under `prepared_input`. To authorize
a fresh trust lookup, follow the separate
[npm refresh instructions](#refresh-npm-trust-for-a-strict-comparison).

#### Compare a verified offline npm installation

For an application prepared with the [offline installer](#install-locked-application-dependencies-offline),
list just the application inputs in the capture contract. For the example
above, set `"sources": ["src"]`. The following command also captures
`package.json`, the npm lock and the entire installed `node_modules` tree.

```bash
python3 scripts/project_compat_runner.py --project-dir ./app --project-contract ./case.json \
  --verify-installed-cache "$HOME/.cache/franken-packages" --require-native-receipt \
  --bin ./target/release/franken-node --node node --bun bun --policy all \
  --artifacts-dir /tmp/answer-locked-comparison
```

Each policy starts with a fresh trust registry. The command above keeps a
strict refusal in the results and exits unsuccessfully if any policy fails.
For example, strict mode blocks untracked dependencies before guest execution,
even when the installed bytes match the lock. Check the strict candidate's
`execution/stderr.log` and the [dependency policy](#check-dependency-policy).
The runner never imports your trust database. Revocation refresh requires
an explicit [network opt-in](#refresh-npm-trust-for-a-strict-comparison).

Add `--scan-installed` to run `init --scan` offline in each fresh native
project. This works with either cache source, a verified installation or a
replay containing the full captured npm tree. Before running any application,
the runner checks the scan's project, profile and item counts for every
selected entry and policy, then rechecks the staged inputs. On a scan
failure, the runner stops scheduling entries and waits for active scans.
The report retains each observed failure. `blocked_case` identifies the
first failing entry in corpus order, and its `blocked_policy` identifies
the failing profile. No application runs in that batch.
Successful execution requires a native receipt. Inspect
`setup.trust_scan` in each observation for card, lockfile and warning counts.
The scan covers manifest and lockfile metadata, including development and
optional dependencies omitted from the installed tree. A successful scan
leaves strict mode free to deny execution if revocation data is stale or absent.
Add [`--verify-native-ledger`](#verify-the-signed-run-decision) to distinguish
that refusal from an untracked dependency without relying on stderr.

Only run trusted applications and packages. The runner verifies the installation
against the offline archives before launching any runtime, then compares the
captured bytes with the verified manifest, lock and tree digests. It checks
the staged dependencies again after candidate initialization. A partial
package selection, a second `node_modules` under a selected application source
directory, links or inputs beyond the capture limits stop the comparison.
Choose a new artifact directory outside the project and cache, with no
ancestor containing `node_modules` that could supply a missing package.
For these captures and replays the runner disables Node's global module search
paths and Bun's automatic package installation. The app can still run arbitrary
code and access the network.

`report.json` and `observations.jsonl` record the fresh check under
`installed_dependencies`. Repeat the installer's `--omit-dev`, `--omit-optional`
and `--no-bin-links` selections alongside `--verify-installed-cache`. The
report records the selected flags and their respective counts in
`omitted_dev_count`, `omitted_optional_count` and `omitted_bin_link_count`.
Check the runtime verdict separately. For a replay use `--corpus` and
`--expect-corpus-sha256` without the cache or installation options.
The retained corpus preserves the package tree digest, including an empty
installation. Replays check those frozen inputs without claiming a fresh
observation of the original project or cache.

#### Refresh npm trust for a strict comparison

Use `--refresh-npm-trust LOCK_SHA256` only if you have permission to send
**all locked npm package names and exact versions** to the default OSV
service. This includes development and optional dependencies omitted from
the staged tree. Each selected entry and policy gets its own fresh
enrollment and network requests. Two entries with `--policy all` perform
six independent refreshes. Leave the option out for offline enrollment
with `--scan-installed`.

First review the lock and package selection without executing the app.

```bash
trial="$(mktemp -d)"
python3 scripts/project_scanner.py ./app --from-npm-cache "$HOME/.npm" \
  --franken-node "$PWD/target/release/franken-node" --json > "$trial/scan.json" &&
jq '{archive_dependencies, packages: [.dependencies[] | {name, version, package_path}]}' "$trial/scan.json"
```

If you approve that disclosure and trust the application and packages,
pin the reviewed lock and tree separately. Use the same selection flags
for both commands. The following example retains private replay material.

```bash
lock="$(jq -er .archive_dependencies.lock_sha256 "$trial/scan.json")" &&
tree="$(jq -er .archive_dependencies.tree_sha256 "$trial/scan.json")" &&
python3 scripts/project_compat_runner.py --project-dir ./app --project-contract ./case.json \
  --from-npm-cache "$HOME/.npm" --expect-npm-tree-sha256 "$tree" \
  --refresh-npm-trust "$lock" --policy strict --verify-native-replay \
  --bin ./target/release/franken-node --node node --bun bun --artifacts-dir "$trial/run"
```

To compare another entry in the same project, add a second
`--project-contract ./module.json` to the comparison command. Use distinct
case IDs and the same source list. Use `--case ID` to narrow the selection.
All selected cases must share identical captured files, package links and
dependency tree, including when replaying a frozen corpus. An empty lock,
multiple versions of one package or a wrong lock digest stops the comparison
before runtime launch.

The runner probes runtime versions, completes any requested graph checks,
then verifies the staged inputs and `init --scan` cards for every selected
entry and policy before the first trust lookup. Each gets a separate
`trust sync --force --json`. A partial refresh or a blocked revocation
frontier stops further refreshes and prevents **all** application runs,
including Node and Bun, even when sync exits zero.

Check `setup.trust_scan` and `trust_refresh.trust_sync` in
`observations.jsonl`. On a preflight failure, look for `blocked_case` in
`report.json` and, for a policy-specific failure, `blocked_policy` in
that case's result. Policies marked `NOT_RUN` may have completed setup.
Their guests did not run. After successful refreshes, the runner rechecks
all staged inputs before starting the references and checks each candidate
again before native execution. Native policy still decides admission. Only run trusted
applications. This ordering does not sandbox reference runtimes. Installed
captures, frozen corpora and prepared projects require the same explicit
refresh option on each run.

#### Require native execution evidence

Pass `--require-native-receipt` on both runs to require local execution
evidence for each selected policy. On Unix the runner checks for an empty
receipt store after initialization, then looks for exactly one new record
along the captured path from the project root to the entry directory.
It checks the v1 checksum, date and UUID filename, UTC execution interval,
entry, engine, profile, policy, exit code and requested output grants.
Explicit grants require a receipt at the project root. A receipt reporting
an execution failure or interruption prevents a pass.

Both reports record `native_receipt_required` and the candidate's
`native_receipt` status. A matched record includes the SHA-256 of the file.
If only the required native receipt check fails, that policy gets `ERROR`.
Guest differences and output grant failures remain visible
as `FAIL` when the references agree with the contract. The check establishes
local consistency. It cannot authenticate the writer or establish which
source revision produced the executable. Use `--expect-source` to check
the embedded product and engine revisions separately.

#### Verify the signed run decision

Use `--verify-native-ledger` to require a signed decision for each native
execution receipt. This option requires Python's `sqlite3` module.
For example, compare the policies offline against an already captured npm
application.

```bash
trial="$(mktemp -d)"
saved=/tmp/answer-locked-comparison
python3 scripts/project_compat_runner.py --corpus "$saved/corpus.json" \
  --expect-corpus-sha256 "$(jq -er .corpus_sha256 "$saved/report.json")" \
  --bin ./target/release/franken-node --node node --policy all \
  --scan-installed --verify-native-ledger --artifacts-dir "$trial/decisions"
jq -c '{id,policy,verdict,phase,decision:.candidate.native_ledger.status,
        violations:.candidate.native_ledger.violation_kinds}' \
  "$trial/decisions/observations.jsonl"
```

Inspect the observations even when the comparison exits 1. A signed
`preflight_denied` decision gives the phase `trust_preflight` and counts
by violation kind. For example, `untracked` means a card is missing and
`revocation_stale` means the runtime lacks current revocation data.
A refusal still fails the comparison, even if the contract expects exit 1.
The runner never retries the guest or refreshes trust for this check.
See `native_ledger_counts` in `report.json` for every selected policy,
including entries that never reached verification.

The runner pins the public key from fresh initialization and checks an
initially empty ledger. It copies the database and any write-ahead log
(up to 4 MiB each) into the private artifacts and runs
`verify transparency-log` on both the database and its single decision.
Both checks must authenticate the same chain head. For a completed run,
the signed decision must also identify the exact receipt, entry, policy,
engine and exit code. Missing or invalid evidence alone yields `ERROR`.
This verifies the local decision under the project key. It provides
neither an independent historical checkpoint nor publisher identity.
Keep the artifact directory private. The raw decision can contain package
names and local paths. The transcript includes only the decision category,
counts, hashes and process summaries. Replay capture remains a separate opt-in.

#### Check what happened to the native worker

Add `--audit-native-worker` to check a guest invocation against its execution
receipt and retained supervisor observations. In the candidate's isolated
state directory the runner compares `fleet sessions --project` with
`incident sessions --project`. Both must identify the same single admission
and terminal outcome. The runner checks the launch time window and supervisor
PID, then compares the retained provider journal with both
`runtime supervision-audit` and `runtime region-quiescence-audit`. For frozen
runs it also checks the retained source capsule's graph hash against the receipt.

Look under `candidate.worker_audit` in the report or transcript. A
`matched` result accounts for the direct worker and local provider calls.
An execution failure still fails the comparison. A policy denial before
launch can leave both inventories empty, recorded as `missing`.
`retained_session_status` distinguishes a recovered outcome, an incomplete
record, and conflicting evidence. None can qualify the worker as matched.

Inspect `observations` for each command's exit status and output digests.
When available, refused audits report the observed cancellation, forced
cleanup request and reap times in milliseconds. The `failed_effect_count`
field counts failures in the terminal ledger. The `indeterminate_provider_calls`
field counts calls without a recorded return. A denied effect can occur
before a provider call, and a provider return cannot confirm the external
outcome. Raw reports stay under `candidate/worker-audit/`. These views share
one supervisor history and cannot establish restart behavior or full region
quiescence.

#### Require the reviewed native module graph

Use `--verify-module-graph` to inspect and pin each selected application
before its first guest runs. For example, replay the saved installation with
offline trust scanning and a separate graph check.

```bash
saved=/tmp/answer-locked-comparison
python3 scripts/project_compat_runner.py --corpus "$saved/corpus.json" \
  --expect-corpus-sha256 "$(jq -er .corpus_sha256 "$saved/report.json")" \
  --baseline-report "$saved/report.json" --verify-module-graph --scan-installed \
  --audit-native-worker \
  --bin ./target/release/franken-node --node node --bun bun --policy all \
  --artifacts-dir /tmp/answer-scanned-comparison
```

The runner stages a separate copy for `verify source-graph`, uses the
native package root, conditions and link policy, recomputes the v3 hash
and checks the reported source and package bytes against the capture.
Each native policy must execute with that pin and return a matching receipt.
Both reports keep the shared `module_graph_review` even if a policy blocks
execution. An incomplete review stops that case before Node, Bun or the native
guest starts. Check `incomplete_requests` for unresolved, nonliteral or
runtime-required requests such as builtins. The full graph or command error
is in `<case-id>/graph-review/execution/stdout.log`.

For applications that use native builtins or catch package lookup errors,
choose `--verify-native-graph`. The two review options are mutually exclusive.

```bash
python3 scripts/project_compat_runner.py --verify-native-graph \
  --case builtin-through-dependency --case package-exports-encapsulation \
  --bin ./target/release/franken-node --node node \
  --artifacts-dir /tmp/native-graph-comparison
```

Before any guest runs, the engine must accept every literal request and
export a new private `<case-id>/graph-review/source.capsule`. This file
contains source bytes. Keep the artifact directory private. The runner
recomputes the capsule digest, replays it from an empty directory and
compares the entire graph against the export and the captured inputs.
Unsupported builtins, nonliteral requests, missing static imports and
pin mismatches stop the case before execution.

Check `module_graph_review.fully_resolved` and `incomplete_requests` for
requests that remain outside static resolution. For those graphs the export
must succeed with `capsule_closure_verified` and source-only replay must
return the same graph with exit 1. The runner pins the graph for each
policy and enables `--audit-native-worker`. It checks the graph receipt
and compares the admitted capsule digest, byte count and graph hash with
the reviewed capsule. A matching capsule grants no write access. Failed
worker audits still block a pass, even when output files match. Check
`candidate.worker_audit.observations` for reported failed effect counts.

The automatic pin checks consistency within a run. It cannot establish
publisher identity or prior approval. To require an independently retained
pin too, combine either option with `--frozen-module-graph-hash` for one case.
A mismatch stops the comparison before any guest executes.

To test whether a completed project run can be reproduced from its signed
incident, opt into `--verify-native-replay`. This enables native graph
review, worker audits and filesystem comparison. It adds `--capture-replay`
only to the native guest. The example grants a single output file to one
case and uses a new private directory for all artifacts.

```bash
trial="$(mktemp -d)"
python3 scripts/project_compat_runner.py --verify-native-replay \
  --bin ./target/release/franken-node --node node --wall-time-ms 25000 \
  --case esm-relative-linking --case filesystem-json-roundtrip \
  --grant-output filesystem-json-roundtrip result.json \
  --artifacts-dir "$trial/replay"
jq '.native_replay_counts' "$trial/replay/report.json"
```

**Keep the entire directory private.** It contains signing keys, source,
arguments, captured I/O, raw command logs and incident bundles. Capture is
off by default. Choose a location and retention period suitable for those
inputs. The runner limits each receipt, ledger and parsed command report
to 4 MiB and each bundle to 64 MiB. The per-command time and stream limits
also apply.

The runner pins the initialized project's public receipt key before launch,
checks the authenticated local worker session and uses a separate exporter.
It runs `incident replay --execute --require-policy-equivalence` with all
three public keys, fresh verifier state and an empty working directory.
It compares the returned timeline with the original ledger and checks that
the replay workspace remains empty.

`candidate.native_replay` records the last phase, status, command timings
and evidence digests. `native_replay_counts` includes every selected case
for each policy. An ineligible run lacks a successful audited execution.
An unobserved case has no replay result, for example after a failed graph
review. Only `matched` demonstrates guest and policy replay for that run.
Reference disagreements and guest failures retain their own verdicts.
This local check cannot establish deployment readiness, historical coverage
or the outcome of external effects.

Pass `--frozen-modules` to the comparison runner to request captured module
execution for every native case, including installations without package
links. This also requires a fresh native receipt. The candidate's
`native_module_graph` in both reports records the observed graph hash,
module and route counts, and contained-link policy. A graph check that
fails despite matching behavior yields `ERROR`. Reference commands stay
unchanged.

To require a particular graph, review the output of
`franken-node verify source-graph ./app src/main.cjs --json` for the
intended application and retain its `input_hash` separately. Use that
reviewed value as `GRAPH_HASH` on a fresh comparison or a replay.

```bash
saved=/tmp/answer-locked-comparison
python3 scripts/project_compat_runner.py --corpus "$saved/corpus.json" \
  --expect-corpus-sha256 "$(jq -er .corpus_sha256 "$saved/report.json")" \
  --baseline-report "$saved/report.json" --frozen-module-graph-hash "$GRAPH_HASH" \
  --bin ./target/release/franken-node --node node --bun bun --policy all \
  --artifacts-dir /tmp/answer-reviewed-graph
```

`--frozen-module-graph-hash` implies `--frozen-modules` and accepts one
selected case. Use `--case` to select it in a larger corpus. The runtime
checks the graph before executing the application. The runner compares
the receipt with the same pin afterward. Keep this value separate from
the installed tree digest. An edit to the application entry can change
the graph while every installed package stays byte-for-byte identical.

To test the installer and both conditional exports against a native build
under all three policies, run the following from the repository root.
The unscanned multi-version fixtures still encounter strict refusals.

```bash
FRANKEN_NODE_BIN=./target/release/franken-node python3 -m pytest -q \
  tests/test_install_locked_packages.py -k test_native_installed
```

To test strict enrollment and authenticated replay separately, use an npm
cache containing the public JSON5 2.2.3 archive. Setting the second
variable opts this test into a live OSV query for that name and version.

```bash
FRANKEN_NODE_BIN=./target/release/franken-node \
FRANKEN_TEST_LIVE_OSV_NPM_CACHE="$HOME/.npm" python3 -m pytest -q \
  tests/test_install_locked_packages.py -k test_native_npm_refresh_live_strict_replay
```

#### Capture binary data and linked packages

The runner has two explicit representations for inputs outside that
ordinary-file example.

* **Bytes.** In the [binary filter](fixtures/compatibility/projects/binary-io.corpus.json),
  `{"base64":"AP8="}` represents the two header bytes `00 ff`. The filter
  appends four stdin bytes and writes the frame to stdout. The expected
  stdout is `00 ff 80 00 c1 fe` and stderr is `00 c1`. Decoding the streams
  as text could collapse distinct invalid byte sequences into the same
  replacement character. The comparator checks the bytes. Capture uses
  the binary form for invalid UTF-8 or embedded NULs.
* **Package links.** The [workspace fixtures](fixtures/compatibility/projects/workspace-links.corpus.json)
  describe each logical package path and its physical target in
  `package_links`. Capture both the link and the target tree, including
  its `package.json`. Link text must be the canonical relative path.
  Add `--frozen-module-symlinks` to the runner to exercise native contained
  links for those cases. The limit of 256 entries counts files and links
  together. The 1 MiB file budget counts decoded bytes.

The workspace examples test opposite requirements for module identity.
The npm example needs the application and its worker to share one counter.
An increment through the worker must make the application print `42`.
The pnpm example needs two physical versions of `@fixture/value` to
stay distinct. The service and application should print `service-v1 app-v2`.
A cache keyed only by the requested package name cannot distinguish those
versions. A cache keyed only by the spelling of a path can instantiate the
same workspace package twice.

Run the two projects with Node and Bun as independent references. This
example requires both reference executables and `franken-node` on `PATH`,
plus Python's `sqlite3` module for [signed decisions](#verify-the-signed-run-decision).

```bash
set -o pipefail
trial="$(mktemp -d)"
python3 scripts/project_compat_runner.py \
  --corpus fixtures/compatibility/projects/workspace-links.corpus.json \
  --bin "$(command -v franken-node)" --node "$(command -v node)" --bun "$(command -v bun)" \
  --policy all --jobs 2 --frozen-module-symlinks --compare-filesystem \
  --verify-native-ledger --artifacts-dir "$trial/workspaces" |
  jq '.results[] | {id, profiles: (.profiles | map_values({
    verdict, contained_links: .candidate.frozen_module_symlinks_override,
    decision: .candidate.native_ledger.status
  }))}'
```

The runner adds `--frozen-modules --frozen-module-symlinks` to the native
command for cases declaring package links. Check
`frozen_module_symlinks_override` when comparing results. Under the
default link policy these fixtures can stop at `ERR_UNSUPPORTED_MODULE_FILE`
before session admission. That diagnostic describes a refusal to follow a
link. It says nothing about where the target actually resides. In the
contained-link run, look for `contained_links: true`, a `matched` signed
decision and a `PASS` verdict on each of the six project and policy pairs.

#### Check stream completion across profiles

A pipeline can deliver its last chunk before the destination closes. These
three [projects](fixtures/compatibility/projects) check what reaches disk.
One sends single-byte reads through Web text codecs and back to a file.
Another composes a Unicode transform in an ES module and writes a receipt
after the pipeline resolves. The third pairs a Node reader with a Web
writer and checks that the reply file has closed before writing `complete.txt`.

Run the projects serially from the repository root on Unix with Bash and
`jq`. The five `--grant-output` arguments name the files each project can publish.

```bash
set -o pipefail
results="$(mktemp -d)"
python3 scripts/project_compat_runner.py --corpus-dir fixtures/compatibility/projects \
  --bin franken-node --node node --bun bun --policy all \
  --verify-native-graph --verify-native-ledger --compare-filesystem \
  --case bridge-package-file-text-roundtrip --grant-output bridge-package-file-text-roundtrip output.txt \
  --case compose-esm-unicode-file-chain --grant-output compose-esm-unicode-file-chain output.txt \
  --grant-output compose-esm-unicode-file-chain receipt.txt \
  --case mixed-pair-cjs-protocol --grant-output mixed-pair-cjs-protocol reply.txt \
  --grant-output mixed-pair-cjs-protocol complete.txt \
  --artifacts-dir "$results/streams" |
  jq -r '.results[] | .id as $id | .profiles | to_entries[] |
    .key as $profile | .value | [$id, $profile, .verdict, .candidate.outcome,
      .candidate.native_ledger.status, .candidate.native_module_graph.status,
      .candidate.worker_audit.status, .candidate.filesystem_delta.status] | @tsv'
```

Look for nine rows, one per project and profile. Each successful row reads
`PASS`, `completed`, three `matched` checks and `complete` after the project
and profile names. A [signed decision](#verify-the-signed-run-decision)
can match a run that exited with an error. Check the verdict and the
candidate's `differences` in `streams/report.json` before treating the
output as complete.

#### Compare final workspace effects

`--compare-filesystem` takes bounded snapshots before and after each
execution. The [observer](scripts/project_workspace_effects.py) sorts the
union of paths, then retains entries whose type, mode, size or content
digest differs. It hashes a link's target text without following the link.
Each snapshot allows 4,096 entries, 16 MiB of file and link data and
64 levels below the root. An incomplete observation cannot establish an
empty delta.

Look at `filesystem_delta.comparison_scope` before interpreting
`comparison_delta`. The observer skips Git metadata and the root
`.franken-node` directory. For a captured subdirectory entry, the runner
retains changes to that entry's own `.franken-node` directory separately
when the boundary is absent or a directory in both snapshots. A file or
link at the boundary remains in the comparison. Two equal final snapshots
can hide a temporary file created and removed during execution. For the
order of admitted operations, inspect the [session journal](#reconstruct-an-interrupted-request).

#### Read a project verdict

Start with `provenance_errors` and check that all selected projects have
results. Then open the failing row in `report.json`. A shared reference
problem can affect every policy for the same project.

| Verdict | What to inspect first |
|---|---|
| `ERROR` | Setup, missing evidence or an incomplete filesystem observation. Check the watchdog receipt before interpreting guest behavior. |
| `REFERENCE_FAILED` | The selected references failed a frozen expectation. Inspect the reference `differences` and recorded versions. |
| `INCONCLUSIVE` | The reference observations diverged. `reference_disagreements` lists the channels on which they differed. |
| `FAIL` in a profile | The candidate differed after the references passed. Inspect its exit, stream hashes, declared files and any filesystem delta. |
| `CANCELLED` | Execution was interrupted. Check the watchdog receipts for the active processes. |
| `NOT_RUN` | The guest did not start. Check for cancellation, `provenance_errors` or a blocked entry in the batch. |
| `PASS` | The observations matched for this case and policy under the recorded inputs and comparison scope. |

The summary groups `ERROR`, `REFERENCE_FAILED` and `FAIL` under
`failing_cases`. It counts `INCONCLUSIVE` separately. For a completed
three-policy project, the runner takes the first applicable verdict in
this order, from `ERROR` through `REFERENCE_FAILED`, `FAIL`, `INCONCLUSIVE`
and finally `PASS`. Read the individual profiles before attributing an
overall failure to a language feature.

#### Find the first failing stage across profiles

Use the transcript from the [project comparison](#compare-projects-with-node-and-bun)
to find non-passing cases in the default profile. Join records across
runs on `id`, `case_sha256` and `policy`. The two link modes are separate
experiments. Compare `frozen_module_symlinks_requested` with
`frozen_module_symlinks_override` to see which guests used the option.

```bash
(
cd "${results:?Run the project comparison first}/matrix" || exit 1
printf '%s  observations.jsonl\n' "$(jq -r '.transcript.sha256 | sub("^sha256:"; "")' report.json)" \
  | sha256sum --check
jq '.transcript | {rows, phase_counts}' report.json
jq -c 'select(.policy == "balanced" and .verdict != "PASS") |
  {id, phase, verdict, campaign_verdict, reference_disagreements,
   outcome: .candidate.outcome, differences: .candidate.differences}' observations.jsonl
)
```

For example, a timeout can leave an incomplete filesystem observation.
The `candidate_execution` phase points to the watchdog outcome first.
A completed run with different file contents lands in
`candidate_comparison`. A `reference_disagreement` means the references
observed different behavior. The full report preserves every difference,
even when the summary names a single phase. These phases describe the
runner's evidence. They cannot identify an internal engine failure from
stderr alone.

Each line carries executable digests, the source check result, stream
hashes, byte counts and elapsed milliseconds for the legs that ran.
With filesystem comparison enabled, inspect the raw, comparison and
scope hashes together. Local paths, command arguments, captured bytes
and exception details stay in the underlying artifacts. A case can match
even if a binary changes later in the run. Check `campaign_verdict`
and `provenance_error_count` before using any individual result.
The file digest detects a mismatch with the report. It provides no
signer authentication.

#### Trace a missing output file

The [filesystem round trip](fixtures/compatibility/projects/corpus.json)
is a small example of why that distinction matters. The entry point
calls a dependency and prints `wrote` after the call returns. The
dependency reads `{"value":21}` from `input.json`, doubles the value and
writes `{"answer":42}` with a trailing newline to `result.json`. The
contract also requires `unexpected.txt` to stay absent.

The comparison below expects a nonzero exit under the default grants.
It uses the same inputs and references for all three profiles.

```bash
results="$(mktemp -d)"
python3 scripts/project_compat_runner.py \
  --case filesystem-json-roundtrip --policy all --compare-filesystem \
  --bin "$(command -v franken-node)" --node "$(command -v node)" --bun "$(command -v bun)" \
  --artifacts-dir "$results/write" || test "$?" -eq 1
jq '.results[0].profiles | map_values({
  verdict, exit: .candidate.exit_code, result: .candidate.files["result.json"],
  changes: .candidate.filesystem_delta.comparison_delta.changed_paths,
  differences: .candidate.differences
})' "$results/write/report.json"
```

| Execution | Exit | Stdout | `result.json` | Compared paths changed |
|---|---:|---|---|---:|
| Node and Bun | 0 | `wrote` and a newline | 14 expected bytes | 1 each |
| Native `legacy-risky` | 0 | `wrote` and a newline | 14 expected bytes | 1 |
| Native `balanced` and `strict` | 1 | Empty | Absent | 0 each |

Open the watchdog receipt at `candidate.receipt_path` for the balanced
run and read the file named by `stderr_path`. The diagnostic
`capability denied: fs:write` explains five differences at once. The write
failed, so there is no result file, the final directory differs, the caller
never printed `wrote`, stderr contains a diagnostic and the process exited
with an error. The absence check for `unexpected.txt` still passes.
The comparator keeps the failed verdict because the application contract
requires the file. The policy decision can be correct at the same time.

If the project owner intends this dependency to publish `result.json`,
[grant that one output](#write-one-result-beside-the-input) and check the
receipt. The default comparison above remains reproducible because each
candidate starts with a fresh project and the selected profile's defaults.

#### Repeat a project with an explicit output permission

On Unix, the project runner can configure the same file permission in
each private native project. Use the retained corpus and selection
from the round trip above to keep the application, expected bytes and
reference executables fixed.

```bash
previous="$results/write/report.json"
python3 scripts/project_compat_runner.py \
  --corpus "$results/write/corpus.json" --case filesystem-json-roundtrip \
  --expect-corpus-sha256 "$(jq -r .corpus_sha256 "$previous")" \
  --expect-selection-sha256 "$(jq -r .selection_sha256 "$previous")" \
  --baseline-report "$previous" --policy all --compare-filesystem \
  --grant-output filesystem-json-roundtrip result.json \
  --bin "$(command -v franken-node)" --node "$(command -v node)" --bun "$(command -v bun)" \
  --artifacts-dir "$results/scoped"
jq '{output_grants, output_grants_sha256,
     profiles: (.results[0].profiles | map_values({
       verdict, differences: .candidate.differences,
       result: .candidate.files["result.json"],
       delta: .candidate.filesystem_delta.comparison_delta.sha256
     }))}' "$results/scoped/report.json"
```

The runner records which case may write which path. After `init` it
passes the names to `run` as individual `--grant-output` arguments.
Grant options leave the generated configuration, source project, captured
corpus, reference workspaces and other cases alone. In this example all
three native profiles can publish the same report. An authorization for
`unexpected.txt` alone leaves `result.json` unwritable under `balanced`.

Repeat `--grant-output CASE_ID PATH` for each reviewed destination.
Include temporary names that the application actually writes. The
runner never derives permission from expected bytes. An input may be
named only if the case also asserts its final state in `expected.files`.
Native path validation and publisher restrictions still apply. The
parent must exist and a file grant cannot authorize a directory tree
or a rename. Supplying even one name also confines the normally broader
`legacy-risky` write scope for that case.

An explicit grant enables filesystem comparison across the run.
Check the declared file assertions and the measured delta together.
An intermediate file left behind can cause a mismatch even when the
published bytes are correct. Conversely, a file created and removed
between snapshots leaves no final delta. In `observations.jsonl`,
`requested_output_count` describes this case and `output_grants_sha256`
binds the whole run's sorted permission map. A null digest means the
runner requested no output permissions. The digest identifies the
request. Use the runtime receipt to confirm admission.

```bash
project="$results/scoped/filesystem-json-roundtrip/balanced/candidate/project"
jq '{profile, runtime_used, exit_code, filesystem_write_policy}' \
  "$project"/.franken-node/state/execution-receipts/*/*.json
```

In the scoped round trip, `filesystem_write_policy` records
`granted: true`, an empty `roots` array and exactly one name in `files`.
Check the exit code separately. For instance, an application can write
`release.txt.pending` and then fail to rename it. The receipt can show
the requested file grants even though the destination was never
published. If a parent directory was missing during admission, a
failure receipt can omit the policy entirely. A configuration error
can stop the command before it creates any execution receipt.

##### What counts as a scoped match

A program can produce the right bytes with far more authority than it
needs. For each native case with an explicit grant, the runner starts
with an empty execution receipt store and checks the single record left
by the command. It reads through directory descriptors, refuses links,
bounds the record size and rejects duplicate JSON keys. It removes
`receipt_hash` and hashes the compact v1 payload in field order with
the prefix `run_execution_receipt_v1:`. The separate SHA-256 in
`candidate.output_grant_receipt` identifies the bytes on disk, including
the embedded hash.

| Receipt status | What to check |
|---|---|
| `matched` | The native engine, entry, policy, profile, exit code, execution window and exact scope agree. Check guest results and final file changes separately. |
| `mismatch` | A readable record has a different identity, outcome or scope. A failed admission may omit the scope. |
| `missing` | The receipt store is empty. Consult the candidate's stderr and the setup result. |
| `invalid` | Inspect the store for extra records, links, an unreadable or oversized file, malformed JSON or a failed integrity check. |

Only `matched` can satisfy the grant check. Missing or invalid setup
can also prevent a candidate observation entirely. This check detects
inconsistency in a local run. Anyone able to fabricate the whole record
can recompute an unkeyed hash. Verify signed evidence separately when
the producer is outside your trust boundary.

##### Start the same build with and without a writable directory

The [directory discovery project](fixtures/compatibility/projects/corpus.json)
walks `templates/` recursively and copies the two text files into
`generated/`. It leaves a third, non-text input alone. A file grant
cannot create the missing parent. Prepare that directory on every leg,
then vary just the native permission. Run from the repository root with
the three executables on your path.

```bash
trial="$(mktemp -d)"
case_id=directory-discovery-copy-build
python3 scripts/project_compat_runner.py \
  --corpus-dir fixtures/compatibility/projects --case "$case_id" \
  --bin "$(command -v franken-node)" --node node --bun bun \
  --policy balanced --stage-output-dir "$case_id" generated \
  --expect-output-grants-sha256 none --artifacts-dir "$trial/control" \
  > "$trial/control.json" || test "$?" -eq 1
control="$trial/control/report.json"
jq -e '.results[0] | .verdict == "FAIL" and .reference.differences == []
  and .bun.differences == [] and .candidate.exit_code == 1' "$control"
python3 scripts/project_compat_runner.py \
  --corpus "$trial/control/corpus.json" --case "$case_id" \
  --bin "$(command -v franken-node)" --node node --bun bun \
  --baseline-report "$control" --policy balanced \
  --expect-corpus-sha256 "$(jq -r .corpus_sha256 "$control")" \
  --expect-selection-sha256 "$(jq -r .selection_sha256 "$control")" \
  --expect-staged-output-dirs-sha256 "$(jq -r .staged_output_dirs_sha256 "$control")" \
  --stage-output-dir "$case_id" generated --grant-output-root "$case_id" generated \
  --artifacts-dir "$trial/writable" > "$trial/writable.json"
jq '{verdict, requested_root_count, staged_output_dir_count,
     receipt: .candidate.output_grant_receipt}' "$trial/writable/observations.jsonl"
```

In the control, the reference builds succeed and the balanced native
run lacks write authority. In the second run, look for a matched
receipt, one prepared directory, one requested root and a passing
comparison. Inspect `generated/a.txt` and `generated/b.txt` under
`$trial/writable/$case_id/candidate/project`. The two trees start with
an empty directory, so creating the directory itself contributes no
change to either delta.

Use `--stage-output-dir CASE_ID DIR` for fresh empty directories only.
It grants nothing. A root must be either explicitly prepared or present
in the captured inputs. In the latter case the contract must assert the
final state of every captured file under it. A directory grant covers
new names too, so check the entire observed delta for stray files.
The runner rejects overlaps between file and directory grants. Both
preparation and permission options enable filesystem comparison.
The per-case transcript counts file requests in `requested_output_count`,
directory permissions in `requested_root_count` and extra empty
directories in `staged_output_dir_count`. A case can have a count of zero
even when another case contributes to a campaign digest.

To repeat a scoped result, supply `--expect-output-grants-sha256` from
`output_grants_sha256` as well. Either output digest option accepts
`none` to require an empty request of that kind. The runner checks these
pins before probing the executables. Each map keys sorted paths by case
ID. File-only requests hash the file map. When roots are present the
hash covers an object with `files` and `roots` maps. The staging digest
always covers its own map. All three use the runner's sorted, two-space
indented ASCII JSON with a final newline. This separation lets you
change authority deliberately while pinning the starting layout.

An import failure can also leave expected output files missing.
In [the Unicode buffer fixture](fixtures/compatibility/projects/buffer-validation.corpus.json),
`buffer-validation-esm-unicode-window` starts with an import of `node:fs`.
If the engine reports `failed to lower module 'node:fs'`, read the rest
of the message before investigating write permissions.

The engine's `check_import_flow_bound` compares the highest information
label the imported module can produce with the bound assumed by the
importer. For example, a ceiling of `TopSecret` cannot flow to an
`Internal` bound. The import fails before the application can use the
module. A grant to write a particular path answers a separate question.
The label describes a potential flow. It does not mean that the program
read a secret or disclosed one.

#### Replay a reviewed set of output permissions

On Unix, `--output-scope FILE SHA256` takes the place of individual
`--grant-output`, `--grant-output-root` and `--stage-output-dir` arguments.
The [project collection scope](fixtures/compatibility/project-output-scope.json)
keeps permissions outside the projects. It stages six empty directories
and requests 216 filenames and five directory grants across 137 of the
180 cases. Review the paths before using the pin below. For example,
`directory-discovery-copy-build` gets two named outputs in `generated/`.
`filesystem-copy-package-template` gets the whole staged directory to
create a nested tree. All grants are relative to the named case's private
copy and apply to every selected native policy.

This Bash example compares all three policies with the same staged
directories. The control requests no write grants. The second run asks for
the reviewed scope. Both runs check the native graph and signed decision.
Use two distinct Node release lines, one at `/usr/bin/node` and the other
as `node` on `PATH`, alongside Bun and `franken-node`. Exit 1 preserves
the observations for inspection when a comparison fails.

```bash
trial="$(mktemp -d)"
common=(--corpus-dir fixtures/compatibility/projects --policy all --jobs 4
        --verify-native-graph --verify-native-ledger
        --frozen-module-symlinks --compare-filesystem
        --bin franken-node --node /usr/bin/node --node-current node --bun bun
        --wall-time-ms 25000
        --expect-staged-output-dirs-sha256 sha256:8f79b51b960a3af948477514a7ca4c7964b3439396b998cf213ad0ed805ee8f7)
python3 scripts/project_compat_runner.py "${common[@]}" \
  --artifacts-dir "$trial/control" --expect-output-grants-sha256 none \
  --stage-output-dir directory-discovery-copy-build generated \
  --stage-output-dir filesystem-copy-package-template generated \
  --stage-output-dir fs-callback-async-filtered-build dist \
  --stage-output-dir fs-callback-async-filtered-build stage \
  --stage-output-dir glob-predicate-discovery-copy-build dist \
  --stage-output-dir recursive-readdir-callback-template-build dist \
  > "$trial/control.json" || test "$?" -eq 1
python3 scripts/project_compat_runner.py "${common[@]}" \
  --artifacts-dir "$trial/scoped" --baseline-report "$trial/control/report.json" \
  --output-scope fixtures/compatibility/project-output-scope.json \
  sha256:26826aca8ad0a330ed3c8c121b2d2c078e1feacf97517313db82ea55fa7ed39c \
  > "$trial/scoped.json" || test "$?" -eq 1
jq '{verdict, selected_case_count, rows: .transcript.rows,
     profiles: (.policy_summaries | map_values({
       passing_cases, failing_cases, inconclusive_cases
     })), output_scope_sha256, output_grants_sha256, staged_output_dirs_sha256}' \
  "$trial"/{control,scoped}/report.json
```

Compare the same project and policy in both transcripts. A narrower
grant can prevent a write that `legacy-risky` allows by default. Check
both gains and losses. A signed decision can match the recorded run
even when the program produces the wrong output or the worker audit
cannot account for every effect.

For your own run, extract the requests from an existing report and review
the resulting file. Each map uses case IDs as keys and arrays of relative
paths as values. Use an empty object for a map with no entries.

```bash
jq '{schema_version: "franken-node/project-output-scope/v1",
     corpus_sha256, selection_sha256, output_grants: (.output_grants // {}),
     output_roots: (.output_roots // {}), staged_output_dirs: (.staged_output_dirs // {})}' \
  "$trial/scoped/report.json" > "$trial/review.json"
sha256sum "$trial/review.json"
```

Keep the approved `sha256:` value separately. It covers the exact file
bytes, including whitespace. The runner checks it before parsing, then
checks the full corpus and ordered selection digests before probing
runtimes. Even an edit to an unselected project changes the corpus digest.
Both the report and each observation record `output_scope_sha256` alongside
the normalized grant and staging digests. A grant receipt confirms which
permissions the runtime admitted. Check the worker audit and filesystem
comparison too, since a program can exit successfully with failed effects.

For a failed write, inspect `candidate.native_receipt.write_refusal` in
`observations.jsonl`. A `capability_gate` refusal came before host admission.
A `recorded_denial` includes the zero-based sequence of the terminal
denied write. The runner checks the paired run ledger and receipt snapshot.
When worker audits are enabled, `candidate.worker_audit.write_refusal_ledger_matched`
reports whether the ledger also agrees with the supervisor's retained
commitment. This consistency check does not verify signatures.

The optional `write_refusal_reason` on the receipt distinguishes an operation
requiring directory authority (`write_directory_required`), a destination
outside the grant (`outside_write_scope`), and an attempted change to a
parent of protected state (`operator_state_ancestor`). The report omits
free-form provider messages. An unknown reason stays unclassified.

#### Separate a deadline from a guest failure

The project runner gives each supervised execution 10,000 ms by default.
The [watchdog](scripts/runtime_invoke_watchdog.py) records
`wrapper_deadline_exceeded` when that clock runs out. The runtime's final
exit code may then describe how the supervisor stopped it. A timeout alone
cannot establish a deadlock or an unsupported API. With
`--compare-filesystem`, an incomplete execution leaves the final workspace
comparison incomplete too.

To investigate, select the same ID with `--case`, pass the saved
`corpus.json` through `--corpus`, and pin its digest with
`--expect-corpus-sha256`. Keep the same executables, policy and comparison
options. Use a fresh artifact directory and a separate deadline such as
`--wall-time-ms 60000`. If this run reaches a write denial, you have a
specific operation to inspect. If it produces the expected file and output,
you have evidence for a different time budget. Preserve the original
deadline result in either case.

### Follow a package through resolution

When a dependency works under Node and fails under a native policy, first
separate **which file was selected**, **which bytes were captured** and
**which operations were allowed**. A package version alone cannot answer
any of those questions.

The [conditional package fixture](fixtures/compatibility/projects/package-conditions.corpus.json)
puts three paths through the resolver into one program. Run it from the
repository root with both executables on `PATH`.

```bash
results="$(mktemp -d)"
python3 scripts/project_compat_runner.py \
  --corpus fixtures/compatibility/projects/package-conditions.corpus.json \
  --bin "$(command -v franken-node)" --node "$(command -v node)" \
  --policy all --compare-filesystem --artifacts-dir "$results/matrix"
jq '.results[] | {id, profiles: (.profiles | map_values({
  verdict, differences: .candidate.differences,
  changed_paths: .candidate.filesystem_delta.changed_paths
}))}' "$results/matrix/report.json"
```

The expected line is `development-worker esm cjs`. Each word tests a
different decision in the same graph.

1. The private import `#flavor` selects `development`, then `worker`,
   reaching `worker.mjs` instead of either default branch.
2. The package imports its own `conditional-app/adapter` export. The
   active `worker` branch contains an `import` target, `adapter.mjs`.
3. A CommonJS consumer calls `require` on that same package specifier.
   The `require` target selects `adapter.cjs`.

If the third word repeats the second, inspect how the resolver distinguishes
the loading operation when it caches a result. If the first word is `default`,
inspect the active conditions and the order of the nested branches. An
empty `differences` list and zero changed paths are expected here. For a
project that intentionally writes files, inspect the compared filesystem
deltas. Matching output can coexist with a different file on disk.

For an actual package run with a captured graph, inspect its `run --json`
output. Save that output as `run.json` and use the following query.

```bash
jq '.receipt | {
  graph: .native_module_graph.graph_input_hash,
  inventory: .package_attribution.graph_input_hash,
  packages: [.package_attribution.packages[]? | {
    package_id, manifest_identity,
    loaded: [.loaded_modules[]? | {origin_path, source_sha256}]
  }]
}' run.json
```

Require both graph hashes to be present and equal before comparing the two
views. Match the manifest digest to the file at `manifest_identity.relative_path`
and each source digest to the bytes at its recorded `origin_path` in the
captured project. That identifies the package inputs. A package that imports
`http` is a candidate for a network effect. Establishing which module actually
made the call would also require a caller witness.

#### Distinguish an incomplete graph from a syntax error

The [source registry](crates/franken-node/src/supply_chain/module_source_registry.rs)
compares the independently supplied graph digest with the captured input
hash. It then checks whether the captured modules and their dependencies
can be supplied to the engine. A matching digest can identify an incomplete
graph exactly. For example, a module containing `eval(source)` can parse
successfully while the analyzer cannot determine what the string will load.

An `ERR_MODULE_REGISTRY_INCOMPLETE` diagnostic can name the unresolved
request, an unanalyzed file or the first three analysis diagnostics with
a count of additional findings. Start with the named importer and source
location. A policy grant for file reads cannot tell the analyzer what
source a computed string represents.

There is a subtle case here. In strict mode, an illegal binding of
`eval` can trigger the analyzer's concern about dynamic code and also
violate a language rule. When all dependency edges resolve and the only
diagnostics are `JAVASCRIPT_PARSE_ERROR` or `DYNAMIC_CODE_OR_LOADER`,
the [engine resolver](crates/franken-node/src/supply_chain/module_engine_resolver.rs)
can ask the native parser to check the affected JavaScript modules.
It checks each implicated module at most once in this pass. A confirmed
syntax error or parser limit gives the caller a more specific refusal.
A successful parse leaves the original graph refusal in force. This
explains why two programs containing `eval` can have different outcomes
in a [Test262 case log](#interpret-the-case-log).

An explicit ECMAScript module can contain two independent errors. Consider
`import { x, y as x } from './missing.js'`. The two bindings named `x`
conflict before the engine has anything to link. Once the source pin
matches, the resolver can confirm an early syntax error in the entry
itself, even when the file is absent. A well-formed
`import './missing.js'` still requires a provider. Neither case runs
the entry's first statement. This distinction matters to editors that
decide whether to point at a declaration or offer to locate a package.

The same distinction applies inside functions. A static import declaration
in a function body is invalid even if the function is never called. In
`const read = () => { import x from './missing.js' }`, creating the file
would leave the syntax error in place. The call expression
`import('./missing.js')` has different grammar. Its target still needs to
satisfy the resolver and runtime policy.

#### Why a jump can fail before the loop starts

The static analyzer tracks enclosing labels while walking the syntax tree.
Each name records whether the statement it labels is a loop. Consecutive
labels share a target. A block introduces a different target, even when
its only statement is a loop.

```js
// orders.js
let total = 0
orders: for (const order of [[1, 2], [3, -1, 4], [5]]) {
  let subtotal = 0
  for (const quantity of order) {
    if (quantity < 0) continue orders
    subtotal += quantity
  }
  total += subtotal
}
console.log(total)
```

`franken-node run orders.js --script --console-only` prints `8`. The middle
order contributes nothing, including the `3` seen before the negative
quantity. Put braces around the outer loop immediately after `orders:` and
`continue orders` becomes a syntax error. A `break` could still leave the
block. The analyzer drops each label when its statement ends and starts
with an empty set on entry to a function. These rules also apply on paths
that never execute, such as `while (false) { break missing }`.

#### Reading an exception from guest code

A program that enters its body can still fail after writing output. For
example, a service might throw an instance of an application constructor
that does not inherit from `Error`.

```js
// stock.js
function OutOfStock(sku) { this.message = sku }
OutOfStock.prototype.toString = function () { console.log('formatting') }
try {
  console.log('checking')
  throw new OutOfStock('sku-17')
} finally {
  console.log('checked')
}
```

`franken-node run stock.js --script --console-only` writes `checking` and
`checked` on separate lines, then exits unsuccessfully. The exception
diagnostic includes `[object OutOfStock]: sku-17`. The formatter never
calls the supplied `toString`. It can recover a public constructor name
by matching the allocation's function index and the instance prototype
against the originating module. The index alone is ambiguous because
each module numbers its functions independently. A plain object carrying
a `constructor` field has no such allocation record. It keeps the
generic `[object]` description. See [incident replay](#incident-replay-and-forensics)
for the evidence retained when execution ends at an exception.

#### Distinguishing an Error from an imitation

A catch block can receive any JavaScript value. Matching
`exception.message` can run arbitrary guest code, and
`exception instanceof Error` follows a mutable prototype chain.
The Node 26 target exposes [`Error.isError`](https://tc39.es/ecma262/multipage/fundamental-objects.html#sec-error.iserror)
for the narrower question of whether an object carries the internal
state of an error.

Save this as `fault.cjs` and run
`franken-node run fault.cjs --frozen-modules --console-only`.

```js
class OutOfStock extends Error {}
const fault = new OutOfStock("sku-17");
const imitation = Object.create(Error.prototype);
const held = Error.isError;
console.log(held(fault), held(imitation), held(new Proxy(fault, {})));
Object.setPrototypeOf(fault, null);
console.log(fault instanceof Error, held(fault));
let reads = 0;
Object.defineProperty(imitation, "message", {get() { reads++; return "sku-17"; }});
console.log(held(imitation), reads);
console.log(TypeError.isError(new RangeError()), held(Error.prototype));
```

```text
true false false
false true
false 0
true false
```

The check reads a private field of the object in the heap. Constructing
the subclass through `super()` sets that field. Inheriting from
`Error.prototype` alone leaves it absent. Changing an instance's
prototype cannot erase the field, and a proxy has its own identity.
Even a revoked proxy returns `false` without invoking a trap. The
counter shows that the getter never runs. That distinction matters
when handling an exception from an extension that controls its own
properties.

#### Calling a function that can return a value or throw

Suppose a price calculator can return an amount, throw a validation
error, or switch to an asynchronous lookup. A caller can use one
promise-based interface for all three cases. Save this as `quote.js`
in an initialized workspace.

```js
const history = [];
function quote(units, rate) {
    history.push(units);
    if (units < 0) throw new RangeError("units");
    return units * rate;
}
const bill = Promise.try(quote, 6, 7);
const invalid = Promise.try(quote, -1, 7);
console.log(history.join(","));
Promise.all([bill, invalid.catch(error => error.name)])
    .then(([amount, reason]) => console.log(amount, reason));
```

```bash
franken-node run quote.js --script --console-only
# 6,-1
# 42 RangeError
```

Both calls to `quote` have run by the time the first line prints.
The second call throws synchronously, and `Promise.try` turns that
exception into a rejection. The handler and the final `then` run as
promise jobs. A callback that returns a promise or another object
with a callable `then` uses the ordinary resolution machinery.

The Node 26 execution target uses the
[ECMAScript 2025 order for Promise.try](https://262.ecma-international.org/16.0/index.html#sec-promise.try).
It first asks the receiver to construct the result promise and provide
its resolve and reject functions. A constructor failure can therefore
prevent the callback from running. Given `const p = Promise.resolve(7)`,
`Promise.try(() => p)` produces a distinct promise that follows `p`.
This identity check distinguishes that behavior from the
[draft algorithm](https://tc39.es/ecma262/multipage/control-abstraction-objects.html#sec-promise.try).

Replay records the builtin target. The engine retains the callback
arguments and the pending promise while guest code runs, including
across collection. A thrown JavaScript value keeps its identity and
data label. An exhausted instruction budget still stops the execution.

#### See when asynchronous cleanup finishes

When a job acquires several resources, each cleanup can return a
plain value, a promise or an object with a callable `then`. An
`AsyncDisposableStack` waits for the most recently registered cleanup
before invoking the previous one. That ordering matters when, for
example, a buffered writer needs to flush before its output closes.

Save this as `release.js` and run
`franken-node run release.js --script --console-only` on the Node 26
target.

```js
const events = [];
const stack = new AsyncDisposableStack();
stack.defer(() => { events.push("last"); return 19; });
stack.use(null);
stack.defer(() => ({
    get then() {
        events.push("get");
        return resolve => { events.push("call"); resolve(1); };
    }
}));
const pending = stack.disposeAsync();
events.push("caller");
pending.then(
    value => console.log(value, events.join(","), stack.disposed),
    reason => console.log("rejected", reason.name, reason.message)
);
```

The line reads `undefined get,caller,call,last true`. The top cleanup
returns an object whose `then` getter runs immediately. The caller
gets the pending promise before the job invokes the returned function.
The null resource still introduces an asynchronous step. The first
cleanup registered runs last and returns a number. The stack waits for
that result and fulfills with `undefined`. Its `disposed` flag prevents
another call from releasing the same resources twice.

#### Close each row and keep the output open for the batch

A resource declared in the initializer of a three-part `for` loop
belongs to the whole loop. A resource declared inside the body belongs
to one iteration. This makes it possible to skip a record with
`continue` or finish early with `break` while keeping the cleanup next
to the acquisition. Save this as `rows.js` and run
`franken-node run rows.js --script --console-only` on the Node 26 target.

```js
const log = [];
function track(name) {
    return { [Symbol.dispose]() { log.push("close " + name); } };
}
let i = 0;
for (using input = track("input"), output = track("output"); i < 3; i++) {
    using row = track("row " + i);
    if (i === 0) continue;
    log.push("write " + i);
    break;
}
console.log(log.join(", "));
```

```text
close row 0, write 1, close row 1, close output, close input
```

The skipped row closes before the update expression runs. The second
row closes when the body exits. The loop then releases its resources in
reverse order. If opening the output throws, the engine still releases
the input. An async function can use `await using` to wait for that
cleanup before a caller observes the failure.

Keep `await`, `using` and the first binding name on the same line.
A multiline comment containing a line break counts as a line break
here. The dependency scanner follows calls in every initializer, in
the condition and update, and in the body. It records their positions
in the original source so the captured graph and replay refer to the
same bytes, including comments and non-ASCII text.

#### Read one field from two log formats

A log collector may see both `level=warn` and `[info]`. Give the field
the same name in each alternative so the collector can read
`groups.level` without testing which format arrived. Save this as
`fields.js` and run `franken-node run fields.js --script --console-only`.

```js
const line = "🚲 level=warn [info]";
const field = /level=(?<level>[a-z]+)|\[(?<level>[a-z]+)\]/dg;
for (const hit of line.matchAll(field)) {
    const [start, end] = hit.indices.groups.level;
    console.log(hit.groups.level, start, end, line.slice(start, end));
}
console.log(line.replace(field, "<$<level>>"));
```

```text
warn 9 13 warn
info 15 19 info
🚲 <warn> <info>
```

The `d` flag asks for the start and exclusive end of every capture.
The bicycle occupies two UTF-16 code units. Passing those offsets
directly to `slice` selects the original text. The first match uses
capture 1, the second uses capture 2, and each `indices.groups.level`
points to the corresponding numbered pair. The replacement token
`$<level>` reads the same field.

The parser checks whether two groups with the same name
[could participate together](https://tc39.es/ecma262/multipage/text-processing.html#sec-mightbothparticipate).
For example, `/(?<a>x)(?<a>y)/` is a syntax error. A `|` inside an
unrelated group cannot separate those two declarations. The parser
indexes names as it reads them and tracks the capture numbers in
completed branches of each enclosing choice. At a repeated name it
checks the preceding declaration against those ranges. The lookup
cost depends on nesting depth, even when the pattern has thousands
of names.

The matcher keeps each numbered slot. A
[named backreference](https://tc39.es/ecma262/multipage/text-processing.html#sec-backreferencematcher)
such as `\k<level>` selects the slot that participated. If none did,
the reference matches the empty string. The matcher shares the
candidate list across references and counts the work of inspecting
it against the search budget.

#### What two regular expressions can share

The compiled pattern answers a different question from the match
cursor. To see the distinction, save this as `cursor.js` and run
`franken-node run cursor.js --script --console-only`.

```js
const first = /([a-z]+)([0-9]+)/g;
const second = new RegExp(first.source, "g");
const saved = first.exec("ab5 cd23");
console.log(saved[1], first.lastIndex, second.lastIndex);
console.log(second.exec("x4")[2], first.lastIndex, second.lastIndex);
console.log(first.exec("ab5 cd23")[2], saved[2]);
console.log(first.exec("ab5 cd23"), first.lastIndex, second.lastIndex);
```

```text
ab 3 0
4 3 2
23 5
null 0 2
```

The two expressions can share the same matcher in one interpreter.
The automaton learns transitions as it searches. Reusing its bounded
transition cache saves building the same states at each `exec` call.
The two JavaScript objects still have independent `lastIndex` values.
The failed global match resets only the first cursor, and the original
capture array still contains `"5"` after later searches.

The cache keys include both the pattern and flags. One interpreter keeps
at most 32 entries. Sources longer than 16 KiB bypass it. A cached
automaton has a 1 MiB program limit and a 512 KiB lazy transition cache
limit. A pattern that exceeds the compilation limit for reuse can still
run under the ordinary compilation limits. Patterns that need JavaScript
backtracking semantics use a separate matcher with a per-search work
budget. A global operation shares its allowance across its matches.

#### Choose the environment for a JavaScript entry

The same source bytes can have different meanings in a CommonJS wrapper,
a standalone ECMAScript Script and an ECMAScript module. A command-line
program usually wants package resolution and Node's entry behavior.
A language test or a snippet intended to run in a global environment
can select `run --script`.

| Entry | Top-level `this` | Where `var score` lives | Top-level `return` |
|---|---|---|---|
| CommonJS, such as `app.cjs` | Initial exports object | Local to the wrapper | Returns from the wrapper |
| Global Script, selected by `--script` | Global object | Global variable environment | Syntax error |
| ECMAScript module, such as `app.mjs` | `undefined` | Module environment | Syntax error |

Try both forms in a fresh directory. The strict directive applies to the
same code in each run. Global lexical declarations such as `let` and
`const` still do not create properties on `globalThis`.

```bash
mkdir scope-example
cd scope-example
franken-node init --profile balanced --out-dir .
cat > scope.js <<'JS'
"use strict";
var score = 42;
function value() { return score; }
console.log(this === globalThis, globalThis.score, typeof globalThis.value);
JS
franken-node run scope.js --runtime franken-engine --frozen-modules --console-only
# false undefined undefined
franken-node run scope.js --script --console-only
# true 42 function
```

The native supervisor records the entry choice before admitting the
worker. The worker checks that choice against the graph it reconstructs.
Imported files still follow their own package and extension rules.
The Script goal supplies no CommonJS wrapper parameters and grants no
extra filesystem, environment or code-generation authority. JSON data
and TypeScript inputs keep their separate ingestion rules.

You can inspect the graph without running the script. From the same
directory, compare its pin with the receipt from a run that requires
that exact graph.

```bash
pin=$(franken-node verify source-graph . scope.js --script --json | jq -er .input_hash)
franken-node run scope.js --script --frozen-module-graph-hash "$pin" --json |
  jq -e --arg pin "$pin" '
    .receipt.native_module_graph |
    .script_entry == true and .graph_input_hash == $pin'
```

Changing the execution goal changes this commitment even if the file
digest stays the same. A captured replay also records the parser goal
and whether the engine installed a CommonJS environment. During offline
execution those settings have to agree with the captured record. A
replay of a source capsule gets the choice from the capsule itself.

#### Empty files and statements with no effect

An empty JavaScript file can be a package's optional initialization
hook. A file containing just a license comment can still be the target
of an import. Both are valid programs with no instructions from the
author. The parser charges the original bytes against the source limit
and preserves the file span. For a statement-free file the compiler
represents completion with an empty block covering that span. This
lets the ordinary lowering, evidence and replay paths handle it without
inventing a guest statement or editing the source bytes.

An empty file, a line of spaces and a comment consequently produce
distinct source hashes even when all three exit successfully with no
console output. A missing file still fails resolution. A bare empty
extension payload cannot acquire file identity just by setting a name.

#### Where the first line ends

An executable script can begin with a hashbang. In JavaScript, the first
LF, CR, line separator (U+2028) or paragraph separator (U+2029) ends that
comment. CRLF counts as a single line ending. This matters even when the
script runs through `franken-node run` and the operating system never
interprets the hashbang.

Consider a command that starts with `#!/usr/bin/env node`, a lone CR and
then `require('./settings.cjs')`. A scanner that waits for LF can mistake
the entire request for a comment. The engine would see a dependency that
the captured graph omitted. The [scanner](crates/franken-node/src/supply_chain/module_source_graph.rs)
gives its parser a view in which the first line ends in LF. For either
three-byte Unicode separator it uses two spaces and LF. The first token
on the second line stays at column one and every subsequent byte offset
still indexes the original file. The graph digest, source capsule and
engine input retain the original bytes. A missing dependency on line
two is still a missing dependency.

#### A zero byte inside a token

U+0000 can occur literally inside a JavaScript string, template, comment
or regular expression. A loader that treats it as the end of the file can
lose a dependency from the rest of the line. The scanner gives its syntax
parser a same-width control character at that position. U+0001 has the same
lexical role and cannot form an identifier, a quote or whitespace.

The parser returns byte ranges. The graph reads the corresponding names
and paths from the original file. For example, a zero byte in a requested
path cannot select a file whose name contains U+0001. The source hash
distinguishes the two bytes, and replay uses the exact string seen by
the program. A literal zero in the middle of a three-character string
still yields zero from `charCodeAt(1)`.

#### The spelling of a name and the bytes in the file

A JavaScript name can mix literal characters and Unicode escapes. A
source graph needs the exact bytes that arrived. A parser needs to
recognize that two spellings can refer to the same binding.

```js
const π = 21;
class Circle {
  #π = 2 * \u03c0;
  value() { return this.#\u03c0; }
}
console.log(new Circle().value());  // 42
```

The parser decodes the escape before checking its position in the
name. It uses the same Unicode `ID_Start` and `ID_Continue` tables for
ordinary bindings and private fields, with the extra characters that
JavaScript admits. For example, `$` and `_` can start a name. The
zero-width joiner U+200D can follow the first character. Writing that
joiner as `\u200D` does not make it valid in the first position.

Here `#π` and `#\u03c0` refer to one field. Declaring both in the
same class body as separate fields is a syntax error. Replacing the
escape with its literal spelling changes the file's digest even when
the program still prints 42. A verifier can therefore distinguish
the two source files without assigning different meanings to the names.

#### When the next line supplies an argument

Save this program as `calls.js` and run `franken-node run calls.js --script`
from an initialized project. It prints `42`.

```js
var answer = function twice(n) { return n * 2 }
(21)
var lookup = { answer }
["answer"]
console.log(lookup)
```

The first closing brace completes a function expression. The next
line calls it, so `answer` holds the return value. The second closing
brace completes an object literal. The bracket on the next line reads
the property named `answer`. Put a semicolon after that second brace
and `lookup` holds the whole object. The bracketed line then constructs
an array whose value the program discards.

The parser tracks which statement owns a closing brace while it scans
the line. A function declaration or an ordinary block ends there. A
block-bodied arrow needs parentheses around the arrow to call it
immediately. One more distinction matters for `async`. A function named
`async` can take an argument list on the following line, but a line
break between the modifier and the parameters of an async arrow is a
syntax error. The parser keeps that break until it sees what follows
the closing parenthesis. This also applies to a break inside a block
comment, even when both sides of the comment contain code.

#### Export names and local bindings

An ES module can use a keyword as a public name. It can also publish
a value under the name of a built-in without reading that built-in.
Create `names.mjs` with the following two lines.

```js
const result = 42
export { result as if, result as eval }
```

In the same directory, save the consumer as `consume.mjs`.

```js
import * as names from "./names.mjs"
console.log(names.if, names.eval)
```

`franken-node run consume.mjs --frozen-modules` prints `42 42`. The
namespace has two names for one local binding. Only `result` is read
in the export list. In contrast, `export { eval as result }` would
refer to a local binding named `eval`. The source scanner examines
that side of the alias for references to loaders and dynamic code.

For a named import, put the public name first and choose the local
name after `as`. Save this second consumer as `select.mjs` next to
`names.mjs`.

```js
import { if as answer, eval as count } from "./names.mjs"
console.log(answer + count)
```

`franken-node run select.mjs --frozen-modules` prints `84`. Both reads
follow the binding in `names.mjs`. The two local names stay distinct
even if the exporting module updates that binding. Writing `if as answer,
eval as answer` would declare the same local name twice. That is an
early error, so a log statement placed before the import would never run.

The scanner can retry an ambiguous import or export using a temporary
copy of the parser input. It keeps every byte offset fixed. A keyword
must land exactly in a public name field. For a re-export such as
`export { if as predicate } from "./names.mjs"`, both names refer to
module interfaces. Omitting `from` makes the first name a local
reference, where the keyword `if` is invalid. The scanner still checks
local aliases, calls and the path of every imported module. A
separator after an anonymous default declaration must sit immediately
after the same complete body. The retry needs a clean JavaScript tree
and counts against the graph budget. Module identity, source capsules
and execution all use the original bytes. A dependency inside a
generator body is still part of the graph even if the program never
calls the generator.

#### Where an exported value comes from

An export list can precede the declarations it names. Create
`rate.mjs` with these lines.

```js
export {rate as cost, tax};
const rate = 40;
if (true) { var tax = 2; }
console.log(rate + tax);
```

`franken-node run rate.mjs --frozen-modules --console-only` prints
`42`. The two public names are `cost` and `tax`. The declarations the
engine has to find are `rate` and `tax`. The first is a module constant.
The second is a `var` declared in a block and bound in the module.
Replacing `var` with `let` makes `tax` local to that block, so the
export fails before the body can print anything.

The analyzer collects declarations and imports across the module,
then checks each local export against those names. This separates
whether a binding exists from when its value becomes available.
An ambient global such as `Number` by itself cannot satisfy
`export {Number}`. A clause such as `export {rate as cost} from
"./prices.mjs"` names a binding in another module. Resolving it
requires the dependency, even if a local variable also has that name.

#### Imported names inside asynchronous loops

A module can use `value` and `done` for its own data. They are also
the property names returned by an iterator's `next()` method. Those
two uses stay separate, even when a synchronous array supplies the
values of a `for await` loop.

Create `data.mjs`.

```js
console.log("linked");
export const value = 42;
export const done = 7;
```

In the same directory, save this as `collect.mjs`.

```js
import {value, done} from "./data.mjs";
export {};
export {} from "./data.mjs";
const read = () => { const value = 1; return value; };
let sum = 0;
for await (const item of [value, done]) sum += item;
console.log(sum, read(), value);
```

Running `franken-node run collect.mjs --frozen-modules --console-only`
prints the following lines.

```text
linked
49 1 42
```

The import and the re-export both request `data.mjs`. Its body runs
once. An empty export list publishes zero names, so repeating it
cannot create a duplicate export. A list with a source still makes
the loader resolve and evaluate that dependency.

The loop awaits both elements and adds the imported numbers. The
arrow creates a separate lexical environment for its own `value`.
During static analysis the checker sets aside the enclosing function's
set of constants and starts with an empty set for the inner body. On
return it restores the same set. A module with thousands of small
functions avoids copying the growing list of surrounding constants
into every function. Declaring `value` again at the module level still
causes a syntax error before either file runs.

#### Seeing an export before it has a value

Two modules can import one another. Each side needs the names the other
publishes while one or both bodies are still waiting to run. The same
ordering is visible in a single file that imports its own namespace.
Save this example as `cycle.mjs` in an initialized project.

```js
import * as view from './cycle.mjs'
console.log('count' in view, Object.getOwnPropertyNames(view).join(','))
try {
  console.log(view.count)
} catch (error) {
  console.log(error.name)
}
export let count
console.log(Object.hasOwn(view, 'count'), view.count)
count = 42
console.log(view.count)
```

```sh
franken-node run cycle.mjs --runtime franken-engine --frozen-modules --console-only
```

```text
true count
ReferenceError
true undefined
42
```

The linker records the declaration before the body executes. A name
query can see `count` immediately. Reading its value before the `let`
statement reaches the temporal dead zone and throws. The declaration
then initializes the binding to `undefined`, a value that the namespace
can return. The final assignment reaches the same binding, so the
importer observes `42` without resolving the module again.

| Operation during the cycle | What it needs |
|---|---|
| `'count' in view`, `Reflect.has` | Membership in the linked export set |
| `Reflect.ownKeys`, `Object.getOwnPropertyNames` | Ordered keys, even when a value is pending |
| `view.count`, `Reflect.get` | An initialized binding |
| `Object.hasOwn`, `Object.getOwnPropertyDescriptor`, `Object.keys` | A property descriptor, which includes the current export value |

A namespace is useful for diagnosing startup order because these
operations distinguish three situations. A missing name reads as
`undefined` and fails the membership test. A pending binding passes
the membership test and throws on a read. An initialized binding can
both pass the test and return `undefined`. If initialization order
matters, moving a read into an exported function lets its caller
choose when to observe the binding.

The cost of publishing a binding matters for generated modules with
hundreds of named exports. For an ordinary name the engine accounts
for the old and new value, its information-flow label and any new
descriptor. Unchanged entries cancel out of the memory calculation.
When the current allocation plus a second copy and the incoming
entry fit the budget, that bound covers both temporary projections.
Near the limit, the engine computes both projections explicitly.
Array-index keys and names with unpaired UTF-16 surrogates also take
the full calculation because their storage can change the accounting
for other keys. A refused write leaves the prior value and label intact.

#### When a dynamic scope only looks up data

In a non-strict JavaScript script, `with (point) { x += 1 }` can change
which object receives the write. A source graph only needs to know
whether that lookup can change a module request. The scanner checks
the entire script once when it encounters a `with` statement. It looks
on both sides of the statement because an earlier alias or a later
request can depend on a binding changed inside the block.

The analysis admits simple data lookups while refusing loader references,
dynamic code, escaped identifier spellings and calls, construction or
computed access through the dynamic scope. Nested scopes share the same
analysis. The extra traversal counts against the AST budget and every
admitted scope consumes a site. The native parser still enforces the
language rules for strict code and modules. For new source, ordinary
property access such as `point.x += 1` makes the intended receiver explicit.

#### Check dependency policy

Under `strict`, distinguish an untracked dependency from stale revocation
information. `trust scan . --json` can create a card. Check its risk and
the refresh result from `trust sync --force --json` separately. A scan
alone cannot establish that the revocation information is fresh. A refresh
can contact external services, so keep this step separate from an offline
compatibility experiment.

### Compare installed packages offline

The [npm probe](scripts/probe_npm_ecosystem.sh) runs a directory entry
point and eight package calls on Node, Bun and `franken-node`. Each runs
against the same multi-dependency manifest. Set `NODE_MODULES_DIR` to the
absolute path of a trusted, unpacked `node_modules` tree containing the
direct pins below and all their dependencies. Pass `--node-modules-dir`
to skip installation. Without it, the probe runs `bun install`.

Use an isolated environment with loopback networking for Express. The
probe gives each process a separate project, home and state directory.
The reference programs can still access the host filesystem and network.

| Direct pins | What the guest exercises |
|---|---|
| `ms@2.1.3`, `minimist@1.2.8` | Duration parsing and formatting, option parsing and positional arguments |
| `semver@7.6.3`, `dayjs@1.11.13` | Version ranges and ordering, calendar arithmetic and formatting |
| `lodash@4.17.21`, `uuid@9.0.1` | Collection and string operations, identifier generation and validation |
| `commander@12.1.0`, `express@4.21.2` | Explicit command arguments and a real HTTP request to an ephemeral loopback port |

```bash
out="$(mktemp -d)"
status=0
bash scripts/probe_npm_ecosystem.sh \
  --bin "$(command -v franken-node)" \
  --node "$(command -v node)" --bun "$(command -v bun)" --jobs 4 \
  --node-modules-dir "${NODE_MODULES_DIR:?set the trusted node_modules path}" \
  --out-jsonl "$out/packages.jsonl" || status=$?
printf 'Probe exit %s, results in %s\n' "$status" "$out"
jq -s '{directory: .[] | select(.probe == "dir_entry") | .match,
        packages: [.[] | select(.probe != "dir_entry") |
                   {probe, version, match, node_match, bun_match,
                    reference_disagreements, decision: .native_ledger.status}]}' \
  "$out/packages.jsonl"
```

The probe checks each direct manifest name and version. `modules_sha256`
covers relative paths, file contents and permitted relative executable
links under `.bin`. For repeat runs, use `--expect-modules-sha256` with a
reviewed `sha256:…` value to reject a different tree before running code.
The digest identifies the tree supplied by the operator. Package provenance
requires an independent trust decision. To pin the native executable's
embedded revisions, pass `--expect-source PRODUCT_SHA ENGINE_SHA` with two
full commit hashes. Check `verified_source` in the output. It is null when
you omit the pins.

`--jobs` accepts 1 through 8 and defaults to 1. It overlaps independent
cases and preserves the order of the JSONL rows. Each case runs Node
with global lookup disabled, Bun with automatic installation disabled,
then the native `franken-engine` runtime under `balanced`. Node and Bun
each have 15 seconds and the native guest has 20. Use the per-process
times for diagnostics. For runtime speed comparisons, use the
[interleaved benchmark](#comparing-a-command-with-node-and-bun).

`node_match` and `bun_match` compare native stdout with each reference.
Both processes in a pair must exit zero with complete output and identical
nonempty stdout. The comparator checks bytes before trimming for display.
When the displayed strings look identical, compare the stdout digests and
byte counts. `reference_disagreements` lists differences between Node and
Bun. A three-way `match` also requires matching stderr, a matching native
execution receipt and a verified signed admission in the fresh project's
ledger. Inspect `native_ledger.status` for denials.

The UUID guest prints validity, version and length so fresh random
identifiers have comparable results. Express must print
`200 {"ok":true,"msg":"pong"}` followed by a newline.

A completed report has nine rows. The directory case selects `dir_entry.js`
through `package.json` and prints `dir-entry:60000`. It has its own verdict
outside the eight-package denominator. A mismatch still produces all rows
and exits nonzero. Choose a new output file for every run. Setup failure,
cancellation or detected input drift stops publication.

#### Find the builtins a package actually calls

Use `--builtin-usage` to separate a hot call site from a method used once
in many places. This mode requires a reviewed offline tree digest,
Node with `util.getCallSites` and Python's `cryptography` package. Run
from the repository root in the same isolated environment. The probe
prints a public key and selection digest before the first workload.
Retain both separately from the report.

```bash
out="$(mktemp -d)"
status=0
bash scripts/probe_npm_ecosystem.sh \
  --bin "$(command -v franken-node)" --jobs 4 \
  --node-modules-dir "${NODE_MODULES_DIR:?set the trusted node_modules path}" \
  --expect-modules-sha256 "${MODULES_SHA256:?set the reviewed sha256: digest}" \
  --builtin-usage "$out/usage.json" > "$out/run.log" || status=$?
cat "$out/run.log"
printf 'Probe exit %s\n' "$status"
key="$(awk '/^Usage signing key / {print $4}' "$out/run.log")"
python3 -m scripts.npm_builtin_usage "$out/usage.json" --public-key "$key" |
  jq '.by_api_and_workload | to_entries | sort_by(-.value.calls)[] |
      {api: .key, sites: .value.sites, calls: .value.calls,
       in_failed_workloads: .value.mismatched}'
```

The probe finishes all three scored runs for every case before starting
fresh Node processes for the eight packages. The [observer](scripts/npm_builtin_usage.cjs)
wraps [selected CommonJS methods and constructors](scripts/npm_builtin_usage.py)
in 14 builtin families. It counts calls made directly by installed code,
including transitive dependencies. Calls from the entry script and Node
internals are excluded. A site identifies an API, relative file, line
and column by hash. A shared site counts once across workloads and each
invocation adds to `calls`. The directory control has no call weight.

The probe discards counts if the observed process fails, produces
different stdout or stderr, or lacks a complete valid count file.
Check `missing_profiles` before interpreting a zero. A missing profile
makes the probe exit nonzero. The usage receipt omits guest output,
arguments and source paths. An explicitly requested `--out-jsonl` file
still includes guest output. The verifier checks the Ed25519 signatures
on the selection and report and recomputes the totals. Each run uses a
fresh key, so independent trust requires a separate record of that key.

`matched`, `mismatched` and `inconclusive` describe the **whole
workload**. A failed application may have stopped before its first
builtin call. The report keeps all measured calls in
`api_weights.unknown` until there is direct evidence for those
operations. This eight-package selection has no popularity ranking
and cannot establish coverage of the top 1,000 npm packages.

### Run a Test262 slice

The [Test262 runner](scripts/run_test262_slice.py) asks how two real
executables handle the same ECMAScript cases. Use it to narrow down a
language failure before investigating a larger application. A Test262
module can isolate a binding error without involving a package registry,
a lockfile or an HTTP server.

Use Python 3 with PyYAML, Git, `jq`, Node and a native build of
`franken-node`. Start at the repository root with `TEST262_ROOT` set to the
absolute path of a trusted [Test262 checkout](https://github.com/tc39/test262/tree/d0c1b4555b03dd404873fd6422a4b5da00136500)
at `d0c1b4555b03dd404873fd6422a4b5da00136500`. Clear runtime overrides
such as `NODE_OPTIONS`, `NODE_PATH` and `FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS`.
Each worker has a temporary project directory. Node retains its host
permissions, so choose an isolated environment for the measurement.

The runner stages up to 64 cases per project. A fresh project and
session inventory serve the next group. This bounds the number of
staged files and live session records by the worker count even on a
full corpus. The case log still grows with the selection. Case numbers
come from the selection order, so a slow worker cannot change another
case's entry name or position in the report.

The first invocation below gives the health probe a local run record.
The runner initializes its own worker projects. Both output paths point
outside the source trees so the checked-in measurements stay intact.

```bash
(
  set -eu
  repo="$PWD"
  bin="$(command -v franken-node)"
  out="$(mktemp -d)"
  printf 'Private results directory %s\n' "$out"
  export XDG_STATE_HOME="$out/state"
  mkdir "$out/project"
  cd "$out/project"
  "$bin" init --profile balanced --out-dir . --json | jq .command
  printf '%s\n' 'console.log(42);' > check.js
  "$bin" run check.js --policy balanced --runtime franken-engine --console-only
  "$bin" ops health-check --json | jq '{pass, git_sha, sibling_git_shas}'

  python3 "$repo/scripts/run_test262_slice.py" \
    --test262-root "$TEST262_ROOT" --franken-node-bin "$bin" \
    --node-bin "$(command -v node)" --profile balanced \
    --target-cases 1200 --module-cases 64 --built-in-cases 240 \
    --workers 4 --timeout-secs 5 \
    --output-json "$out/summary.json" --output-jsonl "$out/cases.jsonl"

  jq '{provenance, categories: .selection_policy.by_category,
       totals, case_log_sha256}' "$out/summary.json"
  jq -s 'group_by([.node_pass, .franken_pass]) | map({
    node: .[0].node_pass, native: .[0].franken_pass, count: length
  })' "$out/cases.jsonl"
  jq -r 'select(.registry_diagnostic != null) |
    [.registry_diagnostic, .test_id, .franken_detail] | @tsv' "$out/cases.jsonl"
)
```

**Reading a graph refusal.** A failed case has a short
`franken_stderr_excerpt`. The first diagnostic can fall beyond the
240-character cutoff. The runner records that code separately in
`registry_diagnostic` and counts it once in the summary's
`registry_diagnostics`. For example, `DYNAMIC_CODE_OR_LOADER` means the
scanner could not admit a use of dynamic code or a loader into the
closed graph. Check the cited source before investigating a missing
package. A null field means there was no recognized leading code.

These counts describe a subset of the failures. A case that stops at
source admission remains a failure even when it expected a syntax
error. A parse-negative test requires evidence from the parser.

**How selection works.** The runner reads the metadata at the top of
each file before running either engine. It groups eligible files by
top-level subdirectory, with separate quotas for language scripts, language
modules and built-ins. Setting both supplemental quotas to zero selects
only scripts. Adding them leaves the selected script IDs intact.

For the language sample, each directory receives up to five places when
that allocation fits. A small quota reduces the initial allocation. The
runner distributes the remaining places in proportion to each directory's
unused capacity. It assigns whole shares first, then the largest fractional
remainders, breaking ties by directory name. Within a sorted pool of `n`
files assigned `k` places, it takes zero-based positions `floor(i × n / k)`
for `i` from zero through `k − 1`. For ten files and three places that
means positions 0, 3 and 6. This spreads the sample across filenames
without consulting earlier outcomes. A quota larger than the eligible pool
fails before execution.

For example, take two directories `a` and `b` with 15 and 23 eligible
files and a quota of 31. Five places each leave 21 places to divide over
10 and 18 unused files. The exact shares are 7½ and 13½. Both fractional
parts are the same, so `a` gets the last place. The final counts are 13
and 18. The runner compares integer remainders with a common denominator
to preserve that tie through the calculation.

Read `selection_policy.skipped_by_reason` alongside the totals. A case
requiring the `$262` host API or a sibling fixture can be outside the
eligible pool. Annex B and `intl402` are outside the selected directories.
Small directories can receive a larger share of the sample than their share
of the entire suite. The reported rate describes the executed cases only.

**What each engine sees.** A raw case keeps its own source. Otherwise the
runner assembles the strict-mode directive when required, `sta.js`,
`assert.js`, requested includes, the async completion helper when needed,
and the test body. `source_sha256` covers the assembled bytes. Each selected
file runs once per engine. The runner does not expand every eligible script
into both strict and non-strict variants.

Some tests ask for `detachArrayBuffer.js`. This Test262 include delegates
to the host to detach a buffer while other objects still point at it.
The runner supplies that one operation to both runtimes before loading
the include. It captures the intrinsic `detached` getter, `transfer`
method and `Reflect.apply` so a test can replace those properties without
changing the host operation. A transfer to a zero-length destination
detaches the original backing store. Even a buffer that started out
empty becomes detached. Detaching it again leaves it detached.

This distinction matters to programs that share a buffer between a
`Uint8Array` and a `DataView`. After transfer, the typed array reports
zero elements and the data view's byte-length getter throws a
`TypeError`. A test can trigger the transfer during argument conversion
and check which operation sees the detached buffer. The summary records
the number of cases using the adapter in
`selection_policy.detach_array_buffer_host_cases`. Their source hashes
include its exact text. Raw tests keep their original bytes and the
runner still excludes direct dependencies on the rest of the host API.

For a Script case, Node runs the bytes in `vm.runInThisContext` and
the native command selects `--script`. This is observable even for
programs without imports. For example, a test of the property descriptor
for `this.Infinity` needs the global object. Running inside a Node file
wrapper would ask the exports object for that property. The runner
checks the executable's support for the flag before measuring and
records `provenance.script_goal` alongside each case's `goal`.

**Why module filenames matter.** Some modules import their own bindings.
If `self.js` contains `import { value as imported } from "./self.js"`,
both names must refer to the same binding even when `value` changes after
initialization. Each module runs under its original basename in a separate
directory with a `{"type":"module"}` package manifest. Both engines receive
the same relative path. The native command always specifies `--frozen-modules`
so a nested package boundary cannot change the graph requirement. Look for
`provenance.frozen_modules` in the summary.

A second copy would create a second module instance,
and two unrelated tests named `self.js` must never resolve to each other.
This arrangement handles self-imports. Cases requiring sibling fixtures
still appear in the selection exclusions.

Node compiles parse negatives with `vm.Script` for scripts and `--check`
on the module entry for modules. The native leg requests the
[structured parser refusal](#read-a-native-parser-refusal). A passing native
parse negative requires the expected error class, a matching refusal stage,
consistent receipt and dispatch settings and empty guest streams. A parser
limit, policy denial or missing module cannot satisfy a syntax expectation.
For a traced refusal the runner checks the shape and agreement of the empty
ledgers. The native parent performs signature verification. Other negative
tests use the error class inferred from stderr. Positive async cases require
the completion marker on a line of its own as well as a successful exit.
An exception name printed to stdout or a process killed by a signal cannot
satisfy a negative expectation.

### Interpret the case log

The runner exits successfully when it produces a measurement, even if some
cases fail. Keep the summary and JSONL together. Check the log's SHA-256
against `case_log_sha256`, then compare `test_id`, `goal` and `source_sha256`
before interpreting a changed result. The runner checks the selected
JavaScript trees for local edits and records both executable digests.
It checks the checkout revision and binary digests again after execution.
These checks do not attest how the binaries were built.

Source hashes cover the UTF-8 bytes sent to each runtime. The runner
preserves CR, CRLF, LF and Unicode separators in both tests and harness
includes. For a `raw` case, compare the hash directly with the original
file. For other cases the hash includes the assembled harness and any
strict-mode directive. Opening a line-terminator test in a text editor
that normalizes newlines can change the program under investigation.

`provenance.engine_pin_source` distinguishes a revision embedded in the
binary (`binary`) from an explicit `--franken-engine-commit` supplied for a
build without a pin (`operator_declaration`). Conflicting revisions stop
the run. An absent pin and absent declaration leave the revision `unknown`.
The current state of a sibling source directory cannot identify the engine
linked into an executable.

For a worked example, apply the last `jq` expression to the
[checked-in 1,200-case log](artifacts/compat/test262_language_slice_cases.jsonl).
Its [summary](artifacts/compat/test262_language_slice.json) identifies the
product build at `7cfc22cd05`. This example uses the script-only population.

| Node | Native | Cases | Where to start |
|---|---|---:|---|
| Pass | Pass | 1,090 | Keep these IDs as the common passing population. |
| Pass | Fail | 96 | Read `franken_detail`, then inspect the first diagnostic for the failing source. |
| Fail | Pass | 2 | Check the reference version, test goal and expected exception. |
| Fail | Fail | 12 | Investigate the harness and each runtime's failure independently. |

The native pass rate is `(1,090 + 2) / 1,200 = 91.00%`. The rate restricted
to Node passes is `1,090 / (1,090 + 96) = 91.91%`. Subtracting the two
engines' pass counts would give 94 and hide the two disagreements in the
opposite direction. Keep all four cells when comparing revisions.
`full_suite_claim_allowed` remains false. Release qualification uses the
[close-condition oracle](#the-close-condition-oracle).

---

## Honesty Manifest

The headline claims in this README obey the same rule as decision receipts
and benchmark reports: **claims require evidence, and the evidence is
re-verifiable outside the producing runtime.** Two committed artifacts back
them:

- [`docs/honesty_manifest_evidence.json`](docs/honesty_manifest_evidence.json)
  — the **census**: a per-source snapshot of the committed tree from which each
  claim is derived (one `{source, count}` entry per `.rs` file that contributes
  `#[test]` attributes, one per registered fuzz target, one per validator
  script, etc.). This is the "committed tree snapshot" any third party can
  regenerate from source.
- [`docs/honesty_manifest.json`](docs/honesty_manifest.json) — the **signed
  manifest**: for each claim it binds the recomputed value, the README's pinned
  value, a drift tolerance, and a `sha256` `evidence_digest` over the matching
  census entry, plus a single `corpus_digest` over all claims and a detached
  Ed25519 signature over the canonical unsigned payload.

The verifier SDK recomputes the whole chain with zero trust in the producer:

```rust
use frankenengine_verifier_sdk::honesty_manifest::{
    verify_honesty_manifest, HonestyTrustAnchor,
};

let manifest = std::fs::read("docs/honesty_manifest.json")?;
let evidence = std::fs::read("docs/honesty_manifest_evidence.json")?;
let verified = verify_honesty_manifest(
    &manifest, &evidence, &HonestyTrustAnchor::HarnessDefault,
)?;
println!("verified {} headline claims", verified.claim_count);
```

`verify_honesty_manifest` (1) verifies the Ed25519 signature against the pinned
reproducible harness key — or an operator-supplied trust anchor for a
re-signed production manifest; (2) recomputes every claim value from the
census and checks each `evidence_digest`; (3) enforces the README-claim
tolerance band; and (4) checks the `corpus_digest` commits to exactly the claim
set presented. Flipping a single census count, recorded value, or signature
byte makes it fail closed.

Two CI layers keep the manifest honest. `scripts/check_claims_manifest.py
--check-honesty` continuously checks the committed census against the *live*
tree (no crypto required), so headline numbers cannot silently drift; the
verifier-SDK conformance test
(`sdk/verifier/tests/honesty_manifest_recompute.rs`) performs the load-bearing
Ed25519 + recompute verification on every cargo test run. Regenerate after a
deliberate change with:

```bash
python scripts/check_claims_manifest.py --update-honesty
```

---

## Conformance Harnesses

Conformance harnesses are stronger than tests: they encode protocol
contracts as runnable code that produces signed evidence. The major
categories shipped in `tests/conformance/`:

| Harness | Asserts |
|---|---|
| `cancellation_protocol_conformance` | Cooperative cancellation completes within bounded time and produces a typed termination receipt |
| `connector_lifecycle_transitions` | The connector state machine respects the published transition diagram for every pair of states |
| `connector_protocol_harness` | Connectors implement the protocol contract on the wire (feature `advanced-features`) |
| `verifier_sdk_capsule_replay` | The verifier SDK's replay path produces the same verdict as the runtime for every fixture capsule |
| `verifier_session_monotonic` | Verifier sessions are monotonic: a sealed session cannot be reopened or rewritten |
| `idempotency_key_derivation` | Idempotency keys are deterministic functions of canonical inputs (feature `extended-surfaces`) |
| `control_policy_evidence_required` | Every control-plane decision is accompanied by evidence references the verifier can recompute |
| `replay_bundle_integrity_conformance` | Replay bundles round-trip through serialize/sign/verify without semantic loss |
| `replay_trace_canonical_conformance` | Replay traces serialize to the canonical form independent of insertion order |
| `replay_coverage_gate_conformance` | Replay coverage artifacts conform to the documented gate schema |
| `incident_bundle_integrity_conformance` | `.fnbundle` artifacts pass the same integrity gauntlet on read as on write |
| `frankensqlite_adapter_conformance` | The frankensqlite storage adapter honors the documented isolation and durability semantics |
| `fleet_decision_contract_harness` | Fleet decision receipts conform to the contract shape, including evidence refs |
| `canonical_serializer_conformance` | All serialized artifacts produce the documented canonical bytes |

Conformance results are emitted as signed artifacts, so an external
verifier can recompute the same verdict on the same input.

---

## Adversarial Test Suites

`tests/security/` is a focused adversarial-corpus surface. Each suite is
deliberately constructed to violate an invariant; the runtime must
refuse cleanly.

| Suite | Adversary's goal |
|---|---|
| `adversarial_trust_card_forgery` | Forge a trust card snapshot that bypasses HMAC verification |
| `adversarial_supply_chain_poisoning` | Smuggle a malicious dependency past the registry gates |
| `bpet_adversarial_evolution_suite` | Drift a benign extension into malicious behavior without tripping camouflage detection |
| `dgis_quarantine_containment` | Find a contagion path that escapes DGIS quarantine |
| `dgis_fragility_spof` | Cause an SPOF cascade that the fragility model fails to catch |
| `dgis_graph_ingestion` | Inject a malformed dependency graph that confuses the topology audit |
| `dgis_contagion_simulator` | Find a contagion trajectory the simulator misses |
| `dgis_adversarial_suite` | Bundle of adversarial graph-topology attacks |
| `threshold_signature_verification` | Defeat k-of-n verification by replay, malleability, or partial signature |
| `obligation_tracked_channels` | Leak obligations across cancellation boundaries |
| `anti_amplification_harness` | Use the protocol as an amplification vector |
| `camouflage_detector` | Defeat camouflage detection with a structured trajectory |
| `exfiltration_sentinel_scenarios` | Exfiltrate state past the runtime's sentinels |
| `signed_lineage_graph_builder` | Construct a lineage graph that passes the builder but fails downstream verification |
| `dgis_immunization_planner` | Defeat immunization planning by exploiting brittleness of the recommendation |

Each suite is paired with a fixture corpus under `fixtures/` and runs as
part of the normal `cargo test` invocation. New suites land alongside
new threat models so the test surface keeps pace with the threat model.

---

## Operational Runbooks

The runbook set under [`docs/runbooks/`](docs/runbooks/) covers the
incident classes that recur in operation. Each is a short, action-
ordered playbook.

| Runbook | When to consult |
|---|---|
| `epoch_transition_failure.md` | Epoch advancement aborted or stalled at the barrier |
| `evidence_ledger_divergence.md` | Two replicas disagree on the evidence ledger contents |
| `fleet_quarantine_activation.md` | A fleet-wide quarantine has been issued and must converge |
| `mass_revocation_event.md` | Bulk revocation hit a sensitive number of extensions at once |
| `obligation_leak_incident.md` | Obligations were not released within the SLA window |
| `cancel_timeout_incident.md` | A cooperative cancel did not complete within the timeout |
| `proof_pipeline_outage.md` | The VEF proof pipeline became unavailable |
| `proof_lane_readiness_blockers.md` | Specific proof lanes are blocked from readiness |
| `region_quiescence_breach.md` | A region failed to quiesce within the quiescence window |
| `telemetry_bridge_operator_guide.md` | Detailed reference for the telemetry-bridge integration |
| `trust_state_corruption.md` | The local trust-card registry has been corrupted |

The runbook index lives at `docs/runbooks/README.md`.

---

## Migration Pipeline Stages

`franken-node migrate` is a four-stage pipeline with explicit outputs
between stages. Each output is a deterministic artifact: rerunning the
same stage on the same input produces the same bytes.

```mermaid
flowchart LR
    src["source code<br/>Node / Bun project"] --> audit["AUDIT<br/><code>migrate audit</code>"]
    audit --> auditOut["migration-audit.json<br/>(SARIF / JSON / text)"]
    auditOut --> rewrite["REWRITE<br/><code>migrate rewrite --apply</code>"]
    rewrite --> rewriteOut["transformed source<br/>+ rollback-plan.json"]
    rewriteOut --> validate["VALIDATE<br/><code>migrate validate</code>"]
    validate --> validateOut["validation receipt<br/>(conformance + lockstep)"]
    validateOut --> rollout["ROLLOUT<br/><code>fleet release</code>"]
    rollout --> rolloutOut["fleet release receipts<br/>(signed, per-zone convergence)"]

    classDef stage fill:#1f6feb,color:#fff,stroke:#0a3b91;
    classDef artifact fill:#f0c674,color:#0b1020,stroke:#a8884c;
    class src,audit,rewrite,validate,rollout stage;
    class auditOut,rewriteOut,validateOut,rolloutOut artifact;
```

Stage details:

1. **Audit** (`migrate audit <path> --format json|text|sarif --out <p>`)
   walks the source tree, classifies each finding, and emits a
   deterministic inventory. SARIF output is the recommended format for
   CI integration because it's natively understood by GitHub Code
   Scanning and most IDEs.
2. **Rewrite** (`migrate rewrite <path> --apply --emit-rollback <p>`)
   applies the planned transforms. Without `--apply` the command is a
   dry-run. `--emit-rollback` writes an unsigned JSON
   `MigrationRollbackPlan` (not Ed25519-signed) plus `.migrate-backup/`
   snapshots so the transformation can be unwound from file contents.
3. **Validate** (`migrate validate <path>`) reruns static migration
   audit checks and honors `migration.require_lockstep_validation`.
   The strict and balanced defaults require the captured project tests
   to agree on Node, Bun and native franken-node, including persistent
   workspace changes. Captured three-runtime validation currently runs on
   Linux; static assessment remains available on other platforms.
   Bun is discovered outside the project on absolute `PATH` entries,
   or selected explicitly with `--bun-bin /absolute/bun`.
   Missing tests, unavailable runtimes, reference disagreement and failed
   native execution are non-passing results. For a project without a
   discovered test suite, explicitly select an entry in
   `.franken-node/migration-tests.json`, for example
   `{"schema_version":"franken-node/migration-tests/v1","tests":["index.cjs"]}`.
   `--static-only` executes no code and reports `validation_scope=static`,
   `lockstep_performed=false`; even a static PASS does not establish
   runtime readiness. Disabling the requirement retains the paired-suite
   or native-smoke path, while explicit `--bun-bin` still selects all three
   runtimes. These comparisons execute trusted project code with the
   selected runtimes' authority; workspace copies are not an OS sandbox.
   The result is scoped behavioral evidence, not release certification.
4. **Rollout** uses the configured fleet store (the local file
   transport, or a `fleet serve` coordinator):
   `franken-node fleet release --incident <migration-id>` emits the
   signed release receipt and waits for fleet convergence.

### Find the operation in source

Before granting a project access to the environment, find out which
expressions actually refer to the host. A string literal, a parameter named
`process`, and a read from the global `process` object can all contain the
same characters. You can try the scanner directly without a package
manifest, installed dependencies or a runnable entry point.

```bash
franken-node migrate scan-sources --json <<'JSON'
[
  {"extension":"js","text":"const fs = require('fs'); fs.readFileSync('input.txt');"},
  {"extension":"js","text":"function f(process) { return process.env.MODE; }"},
  {"extension":"js","text":"const label = 'process.env.MODE'; console.log(process.env.MODE);"},
  {"extension":"js","text":"let read = require('fs').readFileSync; read = choose(); read('input.txt');"}
]
JSON
```

The result carries `executed: false`. Each row in `sources` has the input
extension, a SHA-256 digest of the UTF-8 text and an `operations` array.
Here is how to read the four rows in order.

| Expression of interest | Reported operation | UTF-8 byte range | Reason |
|---|---|---|---|
| `fs.readFileSync('input.txt')` | `fs.readFileSync` | `[26, 54)` | The local binding points to the built-in module. |
| `process.env.MODE` inside `f` | None | — | The parameter shadows the global. The caller supplies its value. |
| `process.env.MODE` inside `console.log` | `process.env` | `[46, 57)` | The scanner locates the actual property access and ignores the quoted text. |
| `read('input.txt')` | `unresolved.builtin_call` | `[56, 73)` | Reassignment means the initial alias no longer identifies the callee reliably. |

The [Rust scanner](crates/franken-node/src/supply_chain/project_scanner.rs)
walks the syntax tree to collect declarations, writes and candidate
operations. It resolves calls after collecting the bindings so a declaration
later in the same block can shadow a name at an earlier use. It marks
reassigned bindings conservatively. Passing a built-in function to another
function can produce `unresolved.builtin_argument` because the recipient
may store it, invoke it or ignore it. A parse failure or exhausted analysis
budget produces an unresolved finding, which carries high risk.

For an editor, use `line_number` as a one-based navigation hint. To
highlight the exact expression, verify the digest and slice the original
bytes from `byte_range.start` up to, but excluding, `byte_range.end`.
Counting Unicode characters or normalizing CRLF first can move the highlight.
An unresolved whole-file finding can lack a source range.

For a directory, [the Python scanner](scripts/project_scanner.py) adds the
dependency inventory. Supply an absolute path to the executable you trust.

```bash
python3 scripts/project_scanner.py ./app \
  --franken-node "$(command -v franken-node)" --json |
  jq '{scanner, summary, review: [.api_usage[] | select(.api_family == "unresolved")]}'
```

The driver sends bounded batches of captured text to the binary and checks
the schema, row count, extension and digest before associating results
with paths. `summary.unresolved_sites` is separate from
`summary.total_apis_detected`. Check both. A report marked `regex_estimate`
comes from the standalone text scan. Even a clean syntax-tree scan cannot
predict every runtime value or authorize an effect.

#### Scan verified package sources

The default directory scan skips `node_modules` and includes dependency
metadata in the risk assessment. Add `--scan-package-sources` to include
JavaScript and TypeScript from the selected packages. Supply the native
parser and one of `--verify-installed-cache`, `--from-locked-cache` or
`--from-npm-cache`. The scanner uses the verified archive bytes in memory.
Installed verification also requires the local files to match those bytes.

```bash
python3 scripts/project_scanner.py ./app --from-npm-cache "$HOME/.npm" \
  --franken-node "$(command -v franken-node)" --scan-package-sources --json |
  jq '{summary, package_sources, review: [.api_usage[] | select(.package_path)]}'
```

Each package finding carries its lockfile placement in `package_path`, a
logical `source_file` under `node_modules`, and the file's `source_sha256`.
The path can be absent on disk. Use `package_sources.tree_sha256` to pin
the selection when [running the project](#run-a-locked-npm-project-directly-from-cached-archives).

Readiness includes all selected files with the listed extensions, even
unused bundles, tests and command sources. A critical finding can make the
scan report `not-ready` even when the entry point runs successfully.
Omitted dependencies retain their metadata findings. The scan does
not execute the project or establish which files the entry point loads.
The combined source scan allows 20,000 files, 4 MiB per file, 128 MiB
total and 65,536 operation sites. Invalid UTF-8, an exceeded limit or a
failed parser stops the scan without a readiness verdict.

### Install locked application dependencies offline

On a POSIX host, [the offline installer](scripts/install_locked_packages.py)
builds an ordinary `node_modules` directory for a fresh application. It runs
separately from the runtime and uses the Python standard library. Start with
a trusted application manifest, its npm v2 or v3 lock and the exact local gzip tar
archives identified by that lock. Point `--cache` outside the project.
If npm has already cached the archives, pass the directory that contains
`_cacache` as a read-only source.

```bash
python3 scripts/install_locked_packages.py ./app --cache "$HOME/.cache/franken-packages" \
  --npm-cache "$HOME/.npm" --json
```

Keep the project, installer cache and npm cache in separate directories.
The installer reads only missing SHA-512 objects from npm's `content-v2`
store, using the lock digests. It ignores the npm index. A missing object
fails the install unless you supply that archive explicitly. Corrupt
installer cache entries fail even when npm has a valid copy.

An installer cache containing every selected archive can be mounted
read-only. Importing missing objects still needs a writable installer
cache. The project directory must be writable for a new installation.

You can also supply individual archives, alone or with `--npm-cache`.

```bash
python3 scripts/install_locked_packages.py ./app --cache "$HOME/.cache/franken-packages" \
  --archive ./vendor/server-1.0.0.tgz --archive ./vendor/router-2.0.0.tgz --json
python3 scripts/install_locked_packages.py ./app --cache "$HOME/.cache/franken-packages" \
  --verify-only --json
python3 scripts/project_scanner.py ./app --verify-installed-cache "$HOME/.cache/franken-packages" --json
```

Supply one `--archive` per uncached digest. Filenames are incidental. The
installer compares the compressed bytes with the lock's SHA-512 integrity
value, checks the package manifest and writes verified objects as
`<sha512-hex>.tgz`. The JSON report counts new objects in `cache_imports`
and the subset read from npm in `npm_cache_imports`. For another fresh copy
with the same lock, omit both `--npm-cache` and `--archive`. Omit them for
`--verify-only` as well. The tool rechecks the cache on each use. It never fetches a
`resolved` URL, calls a package manager or runs an install hook.

#### Prepare a portable npm cache

Use `--cache-only` to validate and collect the selected archives on a
machine that already has the packages. The source checkout can be read-only.
This mode ignores any existing `node_modules`. A successful `cache_ready`
result describes the proposed installation. It makes no claim about an
installed tree. This example omits development dependencies and uses
packages as libraries without creating command links.

```bash
trial="$(mktemp -d)"
cache="$trial/packages"
python3 scripts/install_locked_packages.py ./app --cache "$cache" --npm-cache "$HOME/.npm" \
  --cache-only --omit-dev --no-bin-links --json > "$trial/review.json" &&
jq '{outcome, install_sha256, packages, omitted_dev}' "$trial/review.json"
```

Review the packages and retain `install_sha256` independently. Copy the
cache and matching application to the deployment host. On that host,
set `cache` to the transferred directory and use the separately retained
digest as `pin`. For a local trial with a fresh copy in `./deploy`, run

```bash
pin="$(jq -er 'select(.outcome == "cache_ready") | .install_sha256' "$trial/review.json")" &&
python3 scripts/install_locked_packages.py ./deploy --cache "$cache" --omit-dev --no-bin-links \
  --expect-install-sha256 "$pin" --json &&
python3 scripts/install_locked_packages.py ./deploy --cache "$cache" --omit-dev --no-bin-links \
  --expect-install-sha256 "$pin" --verify-only --json &&
python3 scripts/project_scanner.py ./deploy --verify-installed-cache "$cache" --omit-dev --no-bin-links \
  --expect-install-sha256 "$pin" --json
```

The 64 lowercase hex digits bind the exact `package.json` bytes, lockfile
name and bytes, `--omit-dev`, `--omit-optional`, `--no-bin-links` and the
verified dependency paths and contents. Moving the cache or project keeps
the pin valid. Even whitespace in a manifest or a flag change that selects
the same files changes the pin. A mismatch stops the installer before
importing archives or staging files. Cancellation during cache import may
leave verified objects that a retry can reuse.

The scanner and [project runner](#run-a-locked-npm-project-directly-from-cached-archives)
also report `install_sha256` under `archive_dependencies` or
`installed_dependencies`. Both accept `--expect-install-sha256` with
`--from-locked-cache`, `--from-npm-cache` or `--verify-installed-cache`.
Use the [preparation digest](#prepare-a-project-before-launching-any-guest)
to replay an entire reviewed project without the cache.

#### Select which dependencies to install

`--omit-dev` follows locked routes from the application without the root
`devDependencies` edges. Packages still reachable through normal, optional
or peer requests stay installed, even when a development tool also uses them.
The installer checks the full lock and rejects conflicting `dev`, `optional`
or `devOptional` flags before opening the cache. Its `omitted_dev` array
lists the excluded paths.

If the application can run without optional packages, use `--omit-optional`
to skip their archives. This excludes paths reachable only through
`optionalDependencies` or optional peers. A package that a development
tool requires and the application uses optionally stays installed with
either flag alone. Use both flags to omit it.

```bash
python3 scripts/install_locked_packages.py ./deploy --cache "$cache" --omit-dev --omit-optional --json
python3 scripts/install_locked_packages.py ./deploy --cache "$cache" --omit-dev --omit-optional --verify-only
python3 scripts/project_scanner.py ./deploy --verify-installed-cache "$cache" --omit-dev --omit-optional --json
```

With both flags, the installer lists development-only paths in `omitted_dev`
first and any additional exclusions in `omitted_optional`. The `routes`
array describes the installed tree. A missing optional target appears as
`null`. If removing a nested copy exposes a package higher in the tree,
its identity and version must satisfy the request. The application still
needs to handle a missing import itself.

Only supply archives for retained packages. The installer skips archives
used exclusively by omitted packages and makes no claim about their bytes.
The scanner still reports risks for the entire lock. Changing the selection
never prunes or expands an existing tree in place.

Some libraries also publish command-line tools. If your application imports
the library and does not need the commands on its search path, use
`--no-bin-links`. Repeat it when verifying the installation. You can combine
it with either or both omission flags.

```bash
cache="$HOME/.cache/franken-packages"
python3 scripts/install_locked_packages.py ./app --cache "$cache" --npm-cache "$HOME/.npm" --no-bin-links --json
python3 scripts/install_locked_packages.py ./app --cache "$cache" --no-bin-links --verify-only --json
python3 scripts/project_scanner.py ./app --verify-installed-cache "$cache" --no-bin-links --json
```

By default a selected dependency with a `bin` declaration stops installation.
With `--no-bin-links`, its lock entry and archive must agree on each command
name and target. A string declaration uses the unscoped package name, even
when the application imports it through an alias. The installer accepts a
leading `./` on a package-relative path and requires the target to be an
ordinary file in that archive. It refuses implicit `directories.bin` mappings.
It preserves the file bytes, creates no `.bin` links and checks that no
installed file has executable permission. This does not prevent an interpreter
from loading a script by path. The installer reports the command map under
each affected package's `bin` field. `omitted_bin_link_count` counts commands
per installed placement, including multiple names for one file.

- Use one `package-lock.json` or `npm-shrinkwrap.json` with
  `lockfileVersion` 2 or 3 and a root entry in `packages`. The installer
  reports the version in `lockfile_version` and uses `packages` to locate
  each dependency. It checks direct, development, nested, scoped,
  aliased and peer dependencies. Missing optional routes appear with a null
  target. The default installation requires a verified archive for every
  package present in the lock.
- For v2, the installer also requires `"requires": true` and checks the
  nested `dependencies` tree against every placement before opening the
  cache, even for omitted packages. Names, versions, archive locations,
  integrity values, flags and ordinary and optional requests must agree.
  Peer requests come from `packages`. The nested tree adds no packages
  to the install. A dependency-free v2 lock can omit that tree.
- Each locked version must be a stable numeric triple. Requests support
  partial versions and trailing wildcards (`4`, `1.2.x`, `*`), caret and
  tilde ranges, comparison operators, space-separated intersections,
  inclusive hyphen ranges and `||` alternatives. For example, `>= 2.1.2 < 3`
  accepts `2.1.2` and excludes `3.0.0`. The installer checks the nearest
  locked placement. It never searches for a different version to make a
  range fit. Tags, prereleases, build metadata and malformed alternatives
  stop the installation even when another alternative matches.
- An optional peer may be absent. If present, its version must satisfy the
  request. An optional annotation with no peer request must still match
  the archive manifest and creates no dependency route.
- Overrides, workspace links, bundled dependencies, platform filters,
  native addons and lifecycle work require separate handling. These
  declarations are checked across the lock even for omitted packages. A tool
  excluded from the installation can declare a `bin` command without
  requiring `--no-bin-links`.
- Supply ordinary tar files and directories under `package/`. Links, special
  entries, extended headers and embedded `node_modules` are refused. Limits
  include 2,000 placements, 50,000 files, 16 MiB per compressed archive,
  64 MiB per expanded archive and 256 MiB for the installed file contents.
- Use an operator-controlled workspace and cache. Cooperating writers take
  advisory locks. The installer stages in a private `.franken-install-*`
  directory beside the destination, even when the cache is on another
  mount. It verifies the staged files, rechecks the manifest and lock,
  then publishes by one directory rename. It verifies
  an existing tree in place and refuses any mismatch. To change versions,
  install into a fresh application directory.
- `SIGINT` and `SIGTERM` request cancellation. `--timeout` sets a cooperative
  deadline in seconds. Checks continue through tree hashing and verification.
  An interruption before publication can leave private staging directories
  and verified cache objects. Retry with the same install pin and selection
  flags. The installer uses a fresh stage and reuses verified archives.
  If you lost the response after publication, check the tree with
  `--verify-only` and the same pin.

The JSON report includes dependency routes, archive identities and a
`tree_sha256` over sorted relative paths and file content hashes.
`--verify-only` requires the existing tree and never populates the cache.
The scanner's optional `installed_dependencies` section confirms package
placements and bytes. It preserves the scanner's risk findings. Use the
[project compatibility runner](#compare-a-verified-offline-npm-installation)
to compare conditional exports and behavior under the intended runtime and policy.

### Native smoke sequences

On Linux, when the resolved migration policy permits native smoke and the captured
project has no test inventory, a declared smoke script can run a bounded sequence:

```json
{
  "scripts": {
    "smoke": "node scripts/prepare.cjs && node generated/check.cjs"
  }
}
```

Each command runs on native franken-node in the same private captured workspace.
The first command may create the next command's entrypoint. Targets are resolved
immediately before their turn, while the complete command plan is fixed before
execution. The original checkout remains outside that working copy.

The planner accepts literal runtime invocations and declared `npm run` /
`npm run-script` delegation joined by `&&`. It also resolves `npm test` and
`npm start` when the corresponding script is declared in the same package.
For example, `npm test -- 'two words' && npm start -- --port 0` forwards
each argument list to its respective script. Quoted operators, empty arguments
and guest argument separators retain their argument boundaries; forwarded npm
arguments reach the final command of the delegated script. On Linux,
`migrate validate --include-npm-script-hooks` and
`migrate-report --include-npm-script-hooks` also plan the selected script's
declared `pre<name>` and `post<name>` commands. The order is pre, main, post.
Only the main script receives forwarded arguments. A delegated npm script gets
its own pre/post sequence. Implicit hooks do not acquire hooks of their own.
This explicitly selects npm's hook-enabled behavior for native smoke. No npm
installation or ambient npm configuration is needed. Without the flag, a
nonempty hook requires review. Unsupported commands, shell expansion, other
control operators and delegation cycles
refuse the complete plan before any command starts. Plans are bounded to 64
runtime steps, 16 nested script delegations and 1,000 expanded tokens.

The sequence shares one 10-second runtime deadline and retains the original
project's operator controls across all steps, including generated entrypoints. A process failure,
policy refusal, timeout or invalid native receipt stops the sequence before the
next target is resolved. Each successful step's emitted native receipt must match
its persisted receipt before another step may overwrite that file.

Successful validation reports expose `runtime_smoke`. A sequence uses
`franken-node/migrate-validate-runtime-smoke/v2` with ordered step records for
the target, arguments, exit status, stream hashes and native receipt digest.
Single-command smoke retains its v1 receipt. These receipts describe native smoke;
the required Node/Bun/native inventory comparison continues to enforce its own
policy and cannot be satisfied by smoke success.

`franken-node migrate-report` produces a single-document operator
assessment that summarizes the audit and (if run) the validation result
in HTML or JSON. It honors the same migration validation policy and supports
`--bun-bin` and `--static-only`; a static assessment never reports that runtime
rollout prerequisites have passed.

---

## Operator Quick Reference

A one-table cheatsheet for common operator flows. Each entry expands
into the corresponding section above.

| Goal | Command |
|---|---|
| Adopt | `franken-node init --profile balanced --scan` |
| Audit a project | `franken-node migrate audit . --format sarif --out audit.sarif` |
| Compare Bun+franken dyad (not L1 Node spec) | `franken-node verify lockstep . --runtimes bun,franken-node` |
| Compare with real Node as spec | `franken-node verify lockstep . --runtimes node,bun,franken-node` (only when `node` is real Node.js; matching only Bun stays fail) |
| Seed trust cards | `franken-node trust scan . --deep --audit` |
| Refresh trust | `franken-node trust sync --force` |
| Run in strict mode | `franken-node run ./app --policy strict` |
| Inspect a card | `franken-node trust card npm:@example/plugin --json` |
| List high-risk | `franken-node trust list --risk high --json` |
| Quarantine an artifact | `franken-node trust quarantine --artifact sha256:…` |
| Lift quarantine | `franken-node fleet release --incident INC-… --json` |
| Reconcile fleet | `franken-node fleet reconcile --json` |
| Snapshot incident | `franken-node incident bundle --id INC-… --verify` |
| Verify recorded incident | `franken-node incident replay --bundle …fnbundle --trusted-public-key …pub` |
| Re-execute captured native guest | `franken-node incident replay --bundle …fnbundle --trusted-public-key …pub --execute` |
| Run a counterfactual | `franken-node incident counterfactual --bundle … --trusted-public-key … --policy strict` |
| Diagnose environment | `franken-node doctor --verbose --json` |
| Workspace pressure | `franken-node doctor workspace-pressure` (human stdout; `--human-output <path>` writes a file) |
| Publish an extension | `franken-node registry publish ./dist/plugin.tgz --version 1.2.3 --signing-key …` |
| Verify a release | `franken-node verify release ./release-dir --key-dir ./trusted-keys` |
| Issue capability | `franken-node remotecap issue --scope … --endpoint … --ttl 300` |
| Audit config | `franken-node ops config-audit --json` |
| Export metrics | `franken-node ops metrics --format prometheus` |
| Enter safe mode | `franken-node safe-mode enter --reason … --operator-id … --trust-state-hash …` |

---

## Fuzzing and Differential Testing

`fuzz/fuzz_targets/` ships 146 registered cargo-fuzz harnesses targeting the
adversarially-exposed surfaces: parsers, deserializers, signature
verifiers, lifecycle inputs, canonical encoders, transcript readers. A subset
is undergoing API-drift remediation; the verification-target compile census
(`.github/workflows/verification-target-compile-gate.yml`) builds them with
`--keep-going` and tracks the compiling ratio. Representative harnesses:

- `fuzz_canonical_serializer_roundtrip`: every canonical encoder must
  satisfy `decode(encode(x)) == x` for arbitrary inputs.
- `fuzz_canonical_serializer_deserialize`: every deserializer must
  refuse malformed bytes without panicking.
- `fuzz_constant_time_comparison`: `ct_eq` is exhaustively probed for
  observable timing or branch leakage on adversarial inputs.
- `fuzz_capability_token_parser`: adversarial inputs to the capability
  token parser cannot crash, allocate without bound, or accept invalid
  tokens.
- `fuzz_connector_lifecycle_inputs`: the connector state machine
  refuses every malformed transition input.
- `fuzz_compromise_reduction_report_json`: adversarial JSON cannot
  exploit the compromise-reduction report parser.
- `fuzz_api_request_deserialization`: control-plane API request
  parsing is closed under adversarial bytes.
- `fuzz_config_toml_parse`: adversarial TOML cannot crash or trigger
  unbounded allocation in the config loader.

`fuzz/regression/` stores promoted, delta-shrunk failure inputs under
`fuzz/regression/<target>/` indexed by `fuzz/regression/manifest.json`
(alongside the 5 historical `shim`/`migration` category seeds retained under
`legacy_category_seeds`), while `fuzz/corpus/<target>/` provides non-empty
domain-matched seed corpora across all 146 registered cargo-fuzz targets
(`bd-fuzz-regression-corpus-f28ac`, `bd-reality-20260923-26n9r.38`). Both
`scripts/check_fuzz_regression_corpus.py` and
`crates/franken-node/tests/remote_capability_gate_fuzz_regression.rs` enforce
and replay every promoted crasher and per-target seed corpus in
`verification-target-compile-gate.yml`. Coverage data lives in
`fuzz/coverage/`; raw discovery crashers live in `fuzz/artifacts/`. The
static `mutants-gate.yml` definition documents the mutation check. To report
a score, run `cargo-mutants` and retain the outcomes. Each focused module
must discover inline tests, and the score must meet the registered
`MUTATION_SCORE_FLOOR_BP`. A surviving mutant identifies a behavior that
the current tests may miss.

### Effective coverage, not a raw count

A raw test *count* is Goodhart-bait, so the honest "tests" signal is
**effective coverage**, expressed as three recomputable parts rather than a
single token count:

1. **Registered test surfaces** for `cargo test -p frankenengine-node`
   (thousands registered; the flagship CLI e2e suites require `--features
   test-support`, most conformance families `--features advanced-features`,
   and node library unit tests require the dedicated inline lane).
   The Honesty Manifest recomputes source counts from the committed tree
   ([Honesty Manifest](#honesty-manifest)); those counts do not establish
   discovery, execution, or success. Retain actual test-run results separately.
2. **Mutation adequacy** — the fraction of seeded mutants the suite catches,
   to be measured by `mutants-gate.yml` against the registered floor (hosted
   execution remains unverified; see above).
   Mutation score measures whether the tests would *catch a regression*, which a
   count cannot.
3. **A pass-rate confidence interval** — the verifier SDK exposes the Wilson
   score interval (`honesty_manifest::wilson_score_interval_bp`) so an auditor
   can bound the executed-test pass rate from a measured `(passed, trials)`
   pair (e.g. 95/100 → a 95% lower bound of ~88.8%), rather than trusting a bare
   "all green."

The configured gate computes its score from run outcomes rather than a score
baked into the committed manifest. A measured score requires a completed run;
the source count and interval calculation remain separately recomputable.

---

## Profile Differences in Detail

Profile selection changes concrete behavior. The salient differences:

| Behavior | `strict` | `balanced` | `legacy-risky` |
|---|---|---|---|
| Stale or missing revocation frontier at `run` (trusted deps) | refuse (5 min) | warn (1 h) | no floor |
| High/Critical-risk dependency at `run` | refuse (`high_risk`) | warn | ignored |
| Auto-quarantine of dependencies | after an SSRF violation or sentinel escalation | same | warn-only |
| Lockstep evidence to leave rollout Shadow | required | required | required (all profiles; `--force` bypasses and is recorded) |
| Divergence receipts | always emitted | emitted in production | optional |
| `registry.require_signatures` | required | required | may be relaxed |
| `registry.require_provenance` | required | required | may be relaxed |
| Compatibility mode | tightest | balanced | permissive |
| Guest file writes (`fs.writeFileSync` and friends, confined to the project root) | denied unless scoped by `runtime.filesystem_write_files` or `runtime.filesystem_write_roots` | denied unless scoped by either list | allowed by default, confined to the declared scope when either list is nonempty |
| Allowlisted process reads in the native entrypoint and dependencies (`process.argv`, `process.platform`, disconnected `process.stdin`) | denied unless `runtime.allow_process_shape=true` | denied unless `runtime.allow_process_shape=true` | allowed unless `runtime.allow_process_shape=false` |
| Named `process.env` values | denied by default, select names in `runtime.environment_allowlist` | same | same |
| Pure builtins (JSON, Error, Number, `path` string operations) | allowed | allowed | allowed |
| Compatibility corpus pass rate (560 cases; committed `artifacts/13/compatibility_corpus_results.json` is `legacy-risky` on 2026-11-18; back-to-back 3-profile comparison was last measured 2026-09-26) | 70.71% (2026-09-26 snapshot; `http` 3/50 because `strict` denies network egress) | 78.93% (2026-09-26 snapshot, `fs` 2/50 because guest writes require explicit authority) | **97.32% (545/560, 2026-11-18 committed triad; RED because `core` is 249/254 = 98.03% < 99.0%)** (up from 86.61% on 2026-09-26) |
| SSRF default | block | block | block |
| Safe-mode auto-entry on crash-loop | after 3 validated native engine panics for one entrypoint in 60 s; a `deploy` policy can then roll back to a verified known-good release | same | same |
| Camouflage severity threshold for risk bump (`trust scan --deep` release-history drift) | 0.50 | 0.67 | 0.90 (`trust observe` findings use the card's fixed 0.50) |

The profile string is canonicalized at load time and recorded in every
decision receipt; replays under a different profile produce a
counterfactual diff, not a bug.

#### Read a policy file through a file handle

On Unix the native worker accepts numeric `O_RDONLY` in
`node:fs/promises.open` under file-read permission. A caller can combine it
with `O_NONBLOCK` and `O_NOCTTY`. The worker opens a regular file beneath
the project root, checks protected paths, and records the open, metadata,
reads and close separately. The handle can’t change file contents, mode
or timestamps, even inside a writable output directory. The JavaScript
verifier uses this path to read bounded signed-session policies.

Other numeric flag combinations don’t qualify for this read path.
String-mode opens and synchronous descriptor operations keep their
existing permission checks and replay records.

#### Write one result beside the input

Suppose a build reads `input.json` and produces `result.json` beside it.
Giving the build a writable project root would put the input and the
program itself in reach. On Unix, `runtime.filesystem_write_files` lets
the operator name the result directly. The permission covers code loaded
by the application, including dependencies. Choose destinations you are
willing to let that code create, overwrite, append to or truncate.

Run this example in a fresh directory with `franken-node` and `jq` on
your path. The profile section adds the permission only to `balanced`.

```bash
mkdir output-example && cd output-example
franken-node init --profile balanced
cat >> franken_node.toml <<'TOML'

[profiles.balanced.runtime]
filesystem_write_files = ["result.json"]
TOML
printf '%s\n' '{"value":21}' > input.json
cat > build.cjs <<'JS'
const fs = require('node:fs');
const input = JSON.parse(fs.readFileSync('input.json', 'utf8'));
fs.writeFileSync('result.json', JSON.stringify({answer: input.value * 2}) + '\n');
JS
franken-node run build.cjs --runtime franken-engine --json |
  jq '.receipt.filesystem_write_policy'
cat result.json
```

The receipt shows `{"granted":true,"roots":[],"files":["result.json"]}`.
The file contains `{"answer":42}` followed by a newline. A write to
`input.json`, `result.json.bak` or `result.json/part` falls outside the
grant. To inspect the project without running it, use
`franken-node migrate kit-plan --project-path . --json`. A detected
`fs_write` under `project_scanner.policy.scoped_capabilities` means the
worker still has to check the destination at execution time.

| What the program does | Scope to choose |
|---|---|
| Overwrites a known report beside its inputs | Name the report in `filesystem_write_files`. Its parent must already exist. |
| Writes a temporary file and renames it into place | Put both names inside a dedicated directory in `filesystem_write_roots`. Listing two files grants no rename permission. |
| Creates subdirectories, copies templates, removes stale files or adjusts permissions | Give it an existing output directory. A file grant covers contents only. |
| Produces a root-level summary and a tree of assets | Combine `filesystem_write_files = ["summary.json"]` with `filesystem_write_roots = ["assets"]`. |

Use normalized project-relative names with at most 64 components and
4,096 bytes per name. The two lists share a limit of 64 distinct grants.
File declarations cannot contain hidden components, overlap a directory
grant or name an ancestor of another output. A profile override replaces
the corresponding list. Check both lists when narrowing inherited settings.
With both lists empty, each profile uses its default write authority.

The worker checks the parent directories at admission and compares their
device and inode numbers on subsequent requests. The final name may be
absent or refer to a single-link regular file. The worker checks that
condition again before a path-based data write. This allows creation on
the first run and replacement of the contents on later runs. Symlinks,
hard-linked outputs and protected operator paths fail admission. On hosts
without the Unix identity checks, the worker refuses exact file grants.

#### Publish a file and an asset tree in one invocation

Use `--grant-output FILE` and `--grant-output-root DIR` when the next
invocation needs specific outputs. Repeat either option as needed.
**Supplying either option replaces both configured lists for that run.**
For example, a file-only invocation drops any inherited directory
grants. A later invocation without these options uses the resolved
configuration again. The flags leave `franken_node.toml` untouched.
Deployment runs with an admitted configuration pin refuse overrides.

This example puts the temporary asset and its destination under the
same directory. The guest can rename the asset there. The summary
only needs a content write. Start in a fresh directory on Linux with
Node, Bun, `strace`, `jq` and the native CLI available.

```bash
mkdir publication-example && cd publication-example
franken-node init --profile balanced
mkdir dist
cat > publish.cjs <<'JS'
const fs = require('node:fs');
fs.writeFileSync('dist/page.tmp', 'hello\n');
fs.renameSync('dist/page.tmp', 'dist/page.txt');
fs.writeFileSync('report.txt', 'one page\n');
console.log('published');
JS
franken-node verify lockstep publish.cjs --runtimes node,bun,franken-node \
  --compare-filesystem --grant-output report.txt --grant-output-root dist --json |
  jq '{verdict, request: .workspace.requested_native_outputs,
       changed: (.workspace.deltas | map_values(.changed_paths))}'
test ! -e dist/page.txt && test ! -e report.txt
franken-node run publish.cjs --runtime franken-engine \
  --grant-output report.txt --grant-output-root dist --json |
  jq '.receipt.filesystem_write_policy'
cat report.txt dist/page.txt
```

Expect two changed paths on each leg. The temporary name is gone
before the final snapshot. Only the direct run publishes into your
working directory. Its receipt lists `["report.txt"]` under `files`
and `["dist"]` under `roots`. Put host options before the `--` separator.
For a name beginning with a dash, use the single argument
`--grant-output=--report`. After the separator the same text is a guest
argument and conveys no authority.

#### Diagnose a refused write

The point at which a build stops matters. If `generated/README.txt` is an
individual output and `generated` is missing, admission stops before guest
code runs. Create the parent directory first. If the application writes a
file and then tries to rename it, the first operation can succeed before
the second one fails. The worker checks each operation separately. A failed
run can therefore leave a staging file behind.

For example, consider a publisher that writes `release.txt.pending` and
renames it to `release.txt`. Even if both names appear in
`filesystem_write_files`, a rename changes directory entries. Put the two
names in a dedicated output directory and grant that directory if the
publisher needs to perform the rename. Keep the final destination and the
staging path in mind when checking a failed build.

For an ungranted write capability, the native error names the two settings
to review. For a refused filesystem operation, the signed effect ledger
can identify the policy decision even when the interpreter reports a generic
capability failure. The worker includes the terminal filesystem denial in
that error without copying the requested path or the file contents into the
policy explanation.

For a failed write, compare `receipt.filesystem_write_policy` with
`dispatch.invocation_settings.filesystem_write_policy`. A value of
`granted: true` means the application received the write capability.
The installed scope still decides whether it may write this destination.
A failed invocation can therefore show a grant and a denied effect
together without a completed `engine_decision`. If admission stops before
the provider is installed, the receipt omits the scope.

#### Work inside an output directory

Projects that need generated files can declare output directories while keeping
the `balanced` profile. Create the directories before execution, then add them
to `franken_node.toml`:

```toml
[runtime]
filesystem_write_roots = ["out", "cache"]
```

Each root is a normalized project-relative directory, with at most 64 roots and
64 path components per root. The native worker refuses missing directories,
symlink roots or ancestors, and replaced directory identities. A nonempty
list of roots or files grants the filesystem write capability in `strict`
and `balanced` and confines writes in every profile, including `legacy-risky`,
to the declared subtrees and individual outputs. Publisher capability
ceilings still apply.

For directory grants, writes, appends, truncation, directory creation,
metadata mutations and both rename operands must stay within the declared
roots. Copying a readable source
into an output directory is allowed. Symlinks cannot redirect a write outside
the roots; multiply linked files are refused. Declared roots cannot be renamed
or removed, while recursive creation of an already-existing root is allowed.
The scope excludes operator state, VCS directories, `node_modules`, package
manifests, lockfiles, and package-manager configuration, even beneath an output
directory. Recursive mutations also check existing descendants. Checks run
before write-ahead effect admission and preserve the engine's filesystem errors
for permitted operations.

The engine requires the write capability to open a descriptor, even for
reading. With scoped writes active, a read-only open can still consume an
ordinary readable input outside the output directories. The worker records
the authority at open time against the descriptor number. Passing a writable
path to a later descriptor operation cannot authorize changes to that input.
A writable descriptor for an individual output can write, truncate and sync
the file. Changing its mode or timestamps requires directory authority.
Ordinary path-based reads retain their existing read permissions. Signed child
processes keep their separately admitted filesystem policy. These checks do
not provide an atomic boundary against an independent host process concurrently
changing the filesystem.

Completed native decisions and run receipts for explicitly scoped runs expose
`filesystem_write_policy` with the effective `granted` flag, exact `roots`
and a sorted `files` list when individual outputs are declared. The receipt
hash and identity bind the full report. An absent report denotes historical
or unreported state.
Offline native replay continues to consume captured outcomes without repeating
host writes; it does not certify unrecorded filesystem policy state.

#### Read process metadata

For entrypoint scripts that need their arguments while retaining balanced
policy, set `[runtime] allow_process_shape = true` or run:

```bash
FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE=true franken-node run app.js -- alpha beta
```

The grant applies to the entrypoint, nested functions and loaded source
dependencies. They can read the actual supplied argument strings through
`process.argv`. Keep secrets out of the arguments. The engine provides a
fixed `platform` and `arch` and a synthetic `pid`. Other allowlisted fields
may be unpopulated. The grant excludes raw or aliased `process`, computed
property access, environment values, files, network access and spawning.

Some command-line tools accept a filename and only use standard input when
you omit it. In a native run, `process.stdin` is a disconnected byte stream
shared within the guest realm. Reading it requires the process grant and
timer permission. Calling `resume()` and listening for `data` and `end`
delivers EOF without any input bytes. The guest has no file descriptor for
the host terminal or the private worker pipe. Pass a filename explicitly
and grant the required file access to process real input.

The `process` and `node:process` module exports are narrower than the global
object. Use `require('node:process').nextTick` or
`import { nextTick } from 'node:process'` to schedule callbacks. The scheduler
checks timer permission. Reading `argv` or `execArgv` on the module object
checks process metadata permission when the getter runs. Importing the
module grants no access to the host environment, exit or signal operations.

### Pass arguments explicitly

A library can request process metadata without mentioning `process` in
its source. For example, `util.parseArgs` consults the process arguments
when the caller omits `args`. A refusal at that point can be resolved
inside a library that already has the intended input. Pass the tokens
directly so that the calling application decides which arguments cross
the boundary.

```js
const { parseArgs } = require('util');
const { values } = parseArgs({
  args: ['--verbose'],
  options: { verbose: { type: 'boolean' } }
});
console.log(values.verbose);
```

Save this as `args.cjs` in an initialized project. With no process-shape
grant, `franken-node run args.cjs --policy strict --runtime franken-engine --console-only`
prints `true`. Supplying `args: []` explicitly asks the parser to use an
empty argument vector. Omitting `args` asks it to discover one.

For an environment read such as `process.env.MODE`, inspect the separate
environment policy. The native diagnostic can report both a rejected
information flow and an ungranted environment access found in the entry
source. The [source inventory](#find-the-operation-in-source) helps locate
that access. It cannot establish which value would have reached an output.

#### Read and edit a Content-Type header

Use `MIMEType` from `node:util` to separate the media type from its
parameters. The parser lowercases the type, subtype and parameter names.
It preserves the first value when a name occurs twice.

```js
const { MIMEType } = require('node:util');
const mime = new MIMEType('Application/Problem+JSON; Charset=UTF-8; charset=ignored');
mime.params.set('profile', 'urn:api;v=1');
console.log(mime.essence);
console.log(String(mime));
```

Save this as `mime.cjs` in an initialized project. Running
`franken-node run mime.cjs --policy strict --runtime franken-engine --console-only`
prints these two lines.

```text
application/problem+json
application/problem+json;charset=UTF-8;profile="urn:api;v=1"
```

The quotes keep the semicolon inside the profile value. Read the value
with `mime.params.get('profile')`. When preparing several edits, keep
`const params = mime.params` and serialize the header once at the end.
The map stays live. An iterator sees later insertions and skips entries
deleted before it reaches them.

The native engine shares Content-Type parsing and quoting with Fetch.
The selected Node profile controls malformed input recovery. Parsing,
validation and serialization count against the execution budget.
A call to `params.set` with a carriage return or line feed throws
`ERR_INVALID_MIME_SYNTAX` and leaves the previous value intact.
The [CommonJS and ES module examples](fixtures/compatibility/projects/util-mime.corpus.json)
show how to keep a published file intact when validation fails.

#### Parse dotenv text without reading the host environment

`node:util` exports `parseEnv` for both CommonJS and ES modules. Pass
the configuration text directly. Reading a file still requires the
corresponding filesystem permission.

```js
const { parseEnv } = require('node:util');
const config = parseEnv([
  'export PORT=3000',
  'APP=worker',
  'PORT=4040 # local override',
  'ROOT=${HOME}'
].join('\n'));
console.log(config.APP, config.PORT, typeof config.PORT, config.ROOT);
```

In an initialized project, save this as `config.cjs` and run
`franken-node run config.cjs --policy strict --runtime franken-engine --console-only`.
It prints `worker 4040 string ${HOME}`. The last assignment wins.
Values stay strings, shell expressions stay literal and each call
returns a fresh object without modifying `process.env`.

When comparing generated JSON, check key order as well as values.
The parser publishes keys in Unicode scalar order. JavaScript enumerates
array-index keys first in numeric order. A runtime that preserves input
order can produce different bytes for the same settings. The
[dotenv projects](fixtures/compatibility/projects/dotenv.corpus.json)
exercise layered configuration, quoted lines, CLI overrides and
prototype-sensitive keys.

#### Expose one environment setting

For a guest that reads a build mode, add the following setting under
the existing `[runtime]` heading in `franken_node.toml`.

```toml
environment_allowlist = ["EXAMPLE_MODE"]
```

The dispatcher grants `env_read` for a nonempty list and takes a
snapshot of the named values present at launch. A lookup of an unlisted
name cannot read its host value. The configuration accepts up to 4,096
names of at most 4,096 bytes each. Empty names, NUL, `=` and the
`FRANKEN_NODE_INTERNAL_` prefix are refused. Present values must be valid
UTF-8. A profile-specific list replaces the base list.

This entry reads two names without printing either value.

```js
void process.env.EXAMPLE_MODE;
void process.env.OTHER_MODE;
console.log("checked");
```

Save it as `check.cjs` in an initialized project. With only `EXAMPLE_MODE`
allowlisted, the following command prints `checked` on successful native
execution.

```bash
EXAMPLE_MODE=preview OTHER_MODE=unlisted \
  franken-node run check.cjs --policy balanced --runtime franken-engine --console-only
```

Permission to read a value and permission to send it to an output
are separate decisions. The static process metadata grant alone cannot
expose either variable. With `--capture-replay`, the host effect transcript
can contain the value returned by a read. Use non-secret inputs for
reproducible examples and protect replay artifacts accordingly.

Packages often check for an environment before they read a setting. In
`if (typeof process === 'object' && process.env) void process.env.EXAMPLE_MODE`,
the first two tests inspect the shape of the guest runtime. The compiler
sends the result of the second lookup directly to a conditional jump.
Neither test asks the host for a value. If both succeed, the body makes
one named read, which requires the same permission and produces the same
record as a standalone read. A short circuit before that read leaves no
entry for it in the transcript.

The distinction depends on how the expression is used. A branch consumes
its input immediately. In `const settings = process.env || {}` the object
could escape into `settings`, so the branch rule cannot apply. Assigning,
passing or enumerating the ambient environment remains outside the grant.
An ordinary parameter called `process` follows JavaScript lookup rules,
including any getters defined by the caller.

The number of host calls can itself disclose a setting. With
`EXAMPLE_MODE=preview` and the grant above, the following statements
make two independent reads. The host effect ledger has two entries.

```js
void process.env.EXAMPLE_MODE;
void process.env.EXAMPLE_MODE;
```

In `if (process.env.EXAMPLE_MODE) void process.env.EXAMPLE_MODE;`,
the host could learn whether the first result was truthy simply by
watching for a second request. With the nonempty value above, the
runtime refuses that request with `env:read:confidentiality`. The
failure report retains the first completed read. With an empty or
absent value the branch ends after one read. A program that needs to
check the same setting more than once can save the first result in a
local variable. That value keeps its confidentiality label.

### Check the settings supplied to the engine

Native dispatch reports expose `invocation_settings`: the parser budgets,
execution ceilings for both lanes, and `process_shape_read_allowed` grant
actually supplied to the engine. These settings survive typed invocation
failures, including parsing/lowering failures and uncaught guest exceptions,
and are bound into the persisted receipt and any signed run record. Failed
attempts leave the selected lane and completed containment decision absent.
The snapshot proves which settings were supplied, not that guest instructions
ran. Startup failures, interrupted workers, panics, and telemetry failures may
still have no reported settings; historical absence also remains unknown.

Native replay capture supports this bounded process-shape grant in strict and
balanced profiles. It retains the supplied `process.argv` strings and restores
them during offline execution, together with the original grant. The engine's
fixed `platform` and synthetic `pid` do not depend on the replay host. Captured
arguments may contain secrets, just like captured source and I/O. This does not
grant environment reads, child processes or module loading. Those require
their separate explicit capability and capture paths described in
[native replay](#re-execute-captured-native-javascript). Statically lowered
builtin facades can still use their recorded I/O transcript.

---

## The Close-Condition Oracle

`franken-node doctor close-condition` prints a diagnostic verdict without a
signing key. To export a signed receipt, run
`franken-node doctor --structured-logs-jsonl close-condition --json --receipt-signing-key PATH`.
This writes `artifacts/oracle/close_condition_receipt.json` in the current
workspace. Release qualification additionally requires `--release-mode` and
authenticated `/dsr` evidence. See
[`docs/DUAL_ORACLE_CLOSE_CONDITION.md`](docs/DUAL_ORACLE_CLOSE_CONDITION.md).

Three oracle dimensions must all be GREEN:

| Dimension | Owner | Validates | Artifact |
|---|---|---|---|
| **L1 Product Oracle** | Track 10.2 | Targeted compatibility corpus vs Node (spec). Bun is a second reference; matching only Bun stays fail. `child_process` native-eval aborts remain fail (not recategorized as pass). | `artifacts/oracle/l1_product_verdict.json` |
| **L2 Engine-Boundary Oracle** | Track 10.17 | Engine split checks and digest-bound Test262 case observations | `artifacts/oracle/l2_engine_boundary_verdict.json` and `artifacts/oracle/l2_engine_verdict.json` |
| **Release Policy Linkage** | Track 10.2 | Release gates consume both verdicts and enforce pass-through | `artifacts/oracle/release_policy_verdict.json` |

The gate is conjunctive:

```text
PASS if and only if
    L1.verdict == "GREEN"
    AND L2.verdict == "GREEN"
    AND release_policy.verdict == "GREEN"
```

No partial success is accepted; an `AMBER` or `RED` verdict on any
dimension blocks the close condition **for shipping**. CI section 10.N
runs `check_oracle_close_condition.py --consistency-mode` so an honest L1
RED (corpus below 95%) can merge while the ship gate stays fail-closed.
Declaring L1 GREEN below the corpus floor is still FAIL in both modes.
See [`docs/DUAL_ORACLE_CLOSE_CONDITION.md`](docs/DUAL_ORACLE_CLOSE_CONDITION.md)
(Consistency mode vs release/ship mode).

The committed L2 language slice is **RED** at 1,092/1,200 (91.00%) on
2026-12-11. The two L2 verdicts must agree on every field except `notes`.
Both bind the raw observation log through `evidence.case_log_sha256`.
The 1,092 passes include 215 tests that correctly raised an expected
exception. Each such pass must record exit 1 and match the declared phase
and exception type. Positive cases require exit 0 and `ok`.

**Release caution.** The published Linux x86_64 v0.2.0 binary can report
L2 GREEN from four passing split checks while the Test262 verdict is RED
or missing. Use the current checkout's `python3 scripts/check_oracle_close_condition.py --json`
for local checks. Release qualification still requires authenticated
`/dsr` evidence.

The 2026-11-18 L1 report in `artifacts/13/compatibility_corpus_results.json`
records **`545/560` (`97.32%`)** overall (`0` IFC refusals, `11/16` families at `100%`
including `child_process 30/30` and `tls 40/40`, all `16/16` families `>= 80%`), but the
`core` band is `249/254` (`98.03% < 99.00%` threshold) and release checks require `--min-cases 1000`.
Do not read a GREEN L1 from backfill artifacts.

### Reading an API corpus run

The [API fixtures](crates/franken-node/tests/fixtures/compat_corpus/README.md)
and the [application projects](fixtures/compatibility/projects) answer
different questions. An API case isolates one behavior, such as what
`fs.readFileSync` returns after a write. A project can also require the
right output files and check for other changes to the working tree.
Equal console output alone cannot establish that a build published its
result. Use the [project comparison](#compare-projects-with-node-and-bun)
for that question.

The checkout contains 1,046 API cases across 16 families. Several directories
can contribute to one family. For instance, `path_projects` exercises package
resolution inside the `path` family. Count the inputs separately from the rows
in the historical report. To measure the default application profile, run
this from the repository root with Node, Bun, `franken-node` and `jq` on
your path. The CLI accepts relative input and output paths. A fresh directory
also prevents a previous report from supplying its thresholds and metadata.

```bash
corpus=crates/franken-node/tests/fixtures/compat_corpus
jq -s '{cases: (map(.cases | length) | add), families: (map(.api_family) | unique | length)}' \
  "$corpus"/*/manifest.json
out=$(mktemp -d compat-run.XXXXXXXX) || exit 1
franken-node ops compat-corpus-run \
  --corpus-root "$corpus" --policy balanced --require-node-reference \
  --out "$out/results.json" --json
jq '{policy: .corpus.policy_mode, totals, blocked: .ci_gate.release_blocked}' "$out/results.json"
jq '.failing_tests_tracking[0] as $failure | .per_test_results[] |
    select(.test_id == $failure.test_id) |
    {test_id, reason: $failure.reason, runtime_observations}' "$out/results.json"
```

The runner stages the captured inputs separately for each runtime. With
`--require-node-reference`, the native run and Node must both exit successfully.
They must agree on termination and the byte counts and digests of stdout and
stderr separately. Moving bytes from stdout to stderr changes the observation.
A Bun disagreement can coexist with a passing Node match, but a timeout or
truncated stream on **any** of the three legs prevents a pass. Elapsed time
helps diagnose a slow case and stays out of the equality comparison.

#### Distinguishing builds and policies offline

When two builds report the same version but behave differently, run
[`compat_diagnostics.py`](scripts/compat_diagnostics.py) separately from the
full suite. Supply trusted executable paths and independently recorded
SHA-256 values as 64 lowercase hex digits. Repeat `--candidate` for up to
eight distinct builds. Use a disposable machine suitable for executing the
selected binaries. The generated projects use loopback HTTP and attempt a
local write without an explicit grant.

```bash
run=$(mktemp -d)
python3 scripts/compat_diagnostics.py \
  --node "$NODE_BIN" "$NODE_SHA256" --bun "$BUN_BIN" "$BUN_SHA256" \
  --candidate local "$FRANKEN_NODE_BIN" "$PRODUCT_SHA256" \
  --output-dir "$run/live"
jq '{decision,unknowns,pairs:.observed.unresolved,minima:.observed.minimum_sets}' "$run/live/diagnosis.json"
```

Three batches run seven guest programs against Node, Bun and each product
profile. An eighth question checks whether the migration scanner ignores
an HTTP call mentioned only in a comment and a string. Each invocation has
a five-second limit. A policy denial can be correct even when the references
succeed. Inspect `attempts.jsonl` for the cause, native execution marker,
output hashes, command, exit and duration. Guest output and generated
configuration contents stay private.

Exit 0 means every pair was distinguishable with complete, stable answers.
Exit 1 means `unknown`. Read the report in either case. Exit 2 indicates
invalid inputs or an operational error. To recompute from retained data,
pass `--replay "$run/live/attempts.jsonl" "$ATTEMPTS_SHA256"` with a fresh
`--output-dir` and the digest from the original invocation. The offline
reader also accepts `--archive "$LAB_ZIP" "$LAB_SHA256"` for the historical
ambition lab packet. It never executes archive contents.

An unrecognized command or missing native marker cannot distinguish a
pair. Historical failure encodings appear separately under
`descriptive_only`. The report lists all shortest distinguishing sets,
the pairs lost when a question is removed and the minimum Hamming distance
for complete observations. A distance of one means a single changed answer
can erase a distinction. Always inspect the stream result even if the
minimum set omits it. Diagnostics never route requests, change policy,
skip corpus cases or grant release credit.

#### Reducing a strict stream overflow

Use the same pinned binaries to investigate a pipeline that reaches its
sink and then fails before its completion callback.

```bash
python3 scripts/stream_pipeline_reducer.py \
  --node "$NODE_BIN" "$NODE_SHA256" --bun "$BUN_BIN" "$BUN_SHA256" \
  --candidate local "$FRANKEN_NODE_BIN" "$PRODUCT_SHA256" \
  --seed 1 2 --output-dir "$run/stream"
jq '.results["local/strict"]' "$run/stream/reduction.json"
```

The seed specifies the number of input chunks and identity transforms.
The reducer tests up to 64 variants in three batches. It retains a smaller
case only when both references complete in order and the native strict
run consistently prints exactly `x\n` before overflowing at depth 32.
A partial search retains the best reproducer observed. The original
four-stage fixture, callback trace, deep recursion and ungranted file
write run separately. Stack sampling can change depth. Generated frame
locations alone cannot tell you whether the guest or stream implementation
spent the budget.

Exit 0 means the strict failure reproduced with both safety controls
observed for every candidate. Exit 1 covers a completed seed, a partial
search or inconclusive evidence. Exit 2 indicates invalid input or an
operational error. Inspect `attempts.jsonl` for the individual results.

#### Why the Node version belongs in a compatibility report

The [readable stream fixture](crates/franken-node/tests/fixtures/compat_corpus/stream_ext/0023_stream_readable_read.js)
for `tc::stream::0023` pushes `r1` and `r2` before ending the stream. Its
`readable` handler calls `read()` until the buffer is empty and joins
the chunks with a comma. The separator makes chunk boundaries visible.

| Runtime | Line printed | Bytes including newline |
|---|---|---:|
| Node 24.11.1 | `r1r2` | 5 |
| Node 26.15.0 | `r1,r2` | 6 |
| Bun 1.4.5 | `r1,r2` | 6 |
| Native `balanced` at `c29a9df8a` with engine `5db9457fd` | `r1r2` | 5 |

All four exit successfully. With Node 24 as the reference the native
result passes the API comparison. With Node 26 it fails. Neither triad
has unanimous output, so the continuous lockstep gate flags a difference
in both runs. To investigate a version split, keep the same native binary,
run with each Node version on `PATH` and compare the observations by
`test_id`. Check `corpus.reference_runtimes` before interpreting a change
in the pass count.

The product selects the Node 26 builtin behavior for native execution.
Replay records this choice under `runtime.execution.node_builtins` in
the capture's `payload_json`. The selection controls specific operations
such as reading raw bytes. The separately installed `node` executable
supplies the reference observations in a compatibility run.

#### Why a three-byte read can leave a one-byte view

Save this as `prefix.cjs` and run `franken-node run prefix.cjs` in an
initialized project. The queue holds three buffers of two bytes each.

```js
const { Readable } = require('node:stream');
const input = new Readable({ read() {} });
const middle = Buffer.from('cd');
const last = Buffer.from('ef');
input.push(Buffer.from('ab'));
input.push(middle);
input.push(last);
input.push(null);

console.log(input.read(0), input.readableLength);        // null 6
console.log(String(input.read(3)), input.readableLength); // abc 3
middle[1] = 90;
console.log(String(input.read()), input.readableLength);  // Z 2
console.log(input.read() === last, input.read());         // true null
```

An unsized read consumes a single queued raw chunk. A sized read can
cross chunk boundaries. Here it uses both bytes of the first buffer
and only the first byte of `middle`. The remaining byte shares storage
with `middle`, so assigning 90 changes the next result to `Z`. The last
buffer passes through intact. The sum of the lengths alone would miss
both the shared storage and the identity of the last chunk.

Object mode delivers one object at a time. With `setEncoding('utf8')`,
the decoder can combine text across chunks. In particular, a chunk
boundary may fall inside a multibyte character. Choose a test that
observes the same mode and read sizes as the application.

The loopback socket check exercises a different part of the stream API.
[`tc::net::0032`](crates/franken-node/tests/fixtures/compat_corpus/net/0032_net_socket_instanceof_duplex.js)
checks the relationship between `net.Socket` and `stream.Duplex`.
The interpreter keeps the original constructor identity when the stream
module loads. Replacing the public `Duplex` export later does not change
the prototype of an existing socket. A successful prototype check alone
says nothing about whether an outbound connection is permitted.

#### Reading a corpus failure

Join the failure explanation to the observations by `test_id`, as the last
query does. The `engine_crash` category in `failing_tests_tracking` also
includes policy refusals. For example, `tc::fs::0001` writes `greet.txt`
before reading it back. Under the default `balanced` policy, look for
`capability denied: fs:write` in the reason and an ordinary exit with code 1
in the native observation. The case still fails the comparison. To test
the application with permission to write that file, use a separate
[scoped run](#write-one-result-beside-the-input).

The command reports whether it produced a results file. Check the file
against the case count, family and band thresholds before interpreting a
high percentage. For example, a single successful package case scores 100%
and leaves entire bands unmeasured. Use the same shell and output directory
to evaluate the report.

```bash
python3 scripts/check_compatibility_corpus_pass_gate.py \
  --report "$out/results.json" --min-cases 1000 --json
```

This checks a local report. Release qualification also requires the bound
charter summary, engine evidence and authenticated release linkage. The
historical artifact uses `legacy-risky`, the default for `ops compat-corpus-run`.
Keep `--policy balanced` explicit when investigating the behavior of an
ordinary `franken-node run`.

---

## Performance Characteristics

Benchmarks live under `crates/franken-node/benches/` and run through
[Criterion](https://github.com/bheisler/criterion.rs). The current
`[[bench]]` set:

| Benchmark | What it measures |
|---|---|
| `cuckoo_revocation_bench` | Insert / lookup throughput against the Cuckoo-filter revocation index |
| `blake3_performance_bench` | BLAKE3 throughput on the franken-node hashing call sites (feature `blake3`) |
| `replay_bundle_gzip_bench` | Compression and integrity-check round-trip on replay bundles |
| `trust_card_canonical_bench` | Canonical encode/decode of a trust card snapshot |
| `proof_verifier_gate_bench` | VEF receipt verification under the gate path |
| `anti_entropy_insert_bench` | Anti-entropy log insert (feature `advanced-features`) |
| `threshold_sig_verify_bench` | k-of-n Ed25519 verify with cached public keys |
| `crypto_scheme_bench` | Ed25519 sign/verify throughput across `Ed25519Scheme` and preparsed signer/verifier fast paths |
| `perf_wins` | Consolidated suite tracking historical wins to defend against regressions |
| `evidence_ledger_performance` | Append, eviction, and serialization throughput on `EvidenceLedger` |
| `vef_proof_chain_bench` | VEF receipt-chain hashing and proof generation hot paths (`vef::proof_generator` + `vef::receipt_chain`) |
| `migrate_tree_sitter_bench` | Tree-sitter JavaScript/TypeScript parse throughput for `migrate audit` corpora |
| `dgis_large_graph_bench` | Large-graph contagion simulation step throughput (`dgis::contagion_graph` / `contagion_simulator`) |

```bash
cargo bench -p frankenengine-node
cargo bench -p frankenengine-node --bench threshold_sig_verify_bench
```

Hot-path discipline is enforced by `tests/hot_path_perf_budget_contract.rs`
(feature `policy-engine`): performance budgets for the most-traveled
paths are encoded as conformance assertions, and a regression fails CI.

### Where compilation spends time

An entry passes through the native parser, scope and binding resolution,
effect and information-flow analysis, and bytecode generation. Large
generated files stress each stage in different ways. A list of thousands
of declarations can take longer to compile than to execute.

* **Syntax and provenance.** The parser can return a syntax tree, or it
  can produce a stream of parse events with locations and fingerprints.
  Consumers asking only for the tree avoid encoding and hashing a second
  representation of each statement. The explicit event interface retains
  the source label, ordering and per-event evidence. The parser applies
  its input and recursion budgets on both paths.
* **Bindings.** Hoisting can reserve an identifier before a declaration
  supplies its kind. Looking for the missing declaration in all previous
  entries takes up to `n(n − 1)/2` comparisons over a flat list of `n`
  names. The compiler stores declarations in order. When IDs are dense,
  the ID indexes that list directly. An out-of-order insertion or removal
  builds an ordered lookup table with logarithmic search cost. The list
  still determines emission order. Reserved names, legal redeclarations
  and reads in the temporal dead zone remain distinct cases.
* **Block scope.** A generated file can have thousands of declarations
  followed by many small blocks. Copying all visible names on entry and
  scanning them on exit would make the work grow with the product of those
  two counts. Each block instead records the first change in membership
  for a name it introduces or invalidates. On exit, a block-local marker
  disappears and an invalidated global alias stays invalidated. Inner
  blocks can reuse the same spelling without sharing a binding ID.
  The analysis of crypto object aliases also borrows the outer name table
  until it discovers an alias that requires another pass.
* **Witness hashes.** The compiler needs the exact digest of each
  intermediate representation. The same canonical writer can send
  bytes into a vector for export or stream them directly into SHA-256
  for the next pass. It can visit nested operations and scopes without
  holding a second module-sized tree of maps. A sorted binding table
  streams in place. For unordered input the writer sorts references
  using the canonical tie breakers. The order of operations and the
  order of capability entries remain significant.

The [encoder tests](https://github.com/Dicklesworthstone/franken_engine/blob/348ce5f6bb2896a21fdcb12570bd335453a74802/crates/franken-engine/src/ir_contract/canonical/tests.rs)
in the sibling engine compare both output paths with an independently
materialized representation. They exercise nested functions, duplicate
binding IDs, unusual UTF-16 strings, negative zero and floating-point
bit patterns. Matching console text alone would miss a changed module
digest, which can break replay even for an otherwise correct program.

#### How a realm gets its globals

Startup builds a global object before the first guest instruction can
read it. Several groups of built-ins contribute to this object. For
example, `Symbol` has a position among the initial properties and also
appears in the list of constructors. A property has one position in
the result, determined by its first occurrence.

The engine computes the ordered list of unique names once per process.
For each realm it looks up the values that the selected target exposes.
This lets the object allocator build a single layout with slots in
insertion order. Keeping every intermediate layout would copy the
first key once per property, the second almost as often, and so on.
The shared list contains no guest values. Replacing a global in one
realm leaves the initial values in another realm alone.

Save this as `globals.js` and run
`franken-node run globals.js --script --console-only`.

```js
const keys = Object.getOwnPropertyNames(globalThis);
const d = Object.getOwnPropertyDescriptor(globalThis, "Symbol");
console.log(keys.indexOf("Symbol") === keys.lastIndexOf("Symbol"),
            d.value === Symbol, d.writable, d.enumerable, d.configurable);
const original = Symbol;
globalThis.Symbol = 37;
console.log(Symbol, globalThis.Symbol, Object.keys(globalThis).includes("Symbol"));
globalThis.Symbol = original;
console.log(typeof Symbol.iterator, Symbol === original);
```

The first line prints `true true true false true`. The built-in is
writable and configurable, and enumeration skips it. The second line
prints `37 37 false`, showing how a bare name follows a write through
`globalThis`. Restoring the original value produces `symbol true`.

#### Following a mutation through shared objects

Consider two objects that hold references to the same array.

```js
const items = [];
const cart = { items, currency: { code: "USD" } };
const order = { lines: items };
order.lines.push("notebook");
console.log(cart.items.length); // 1
```

An observer of `cart.items` can see a write through `order.lines`. That
write tells us nothing about the contents of `cart.currency`. Treating
every object connected to the cart as an alias would also propagate the
write into the currency object.

The compiler represents a binding by its scope and binding ID. A directed
edge points from a container to a member. An exact alias has edges in
both directions. The analysis first follows edges down from the mutation
targets, then follows reverse edges up to containers that can observe the
write. It never turns back down into unrelated siblings during the second
walk. Visit marks bound both walks in the presence of cycles.

After propagating a label, the compiler remembers how much work is
already covered for a later write. Discovering another container can make
that information stale. If the compiler discovers `cart` after processing
the array, for example, the next write has to reach `cart` even if the
array's own label stays the same.

Many new edges can lead into the same group of objects. The compiler
can reuse a completed walk when it establishes the same upper bound on
the group's remembered propagation levels. A different bound or a write
that raises a level past the bound invalidates those marks. The bound
applies only to the shortcut. It never lowers a data label or authorizes
an operation. The [alias graph tests](https://github.com/Dicklesworthstone/franken_engine/blob/9204abe84f5ae556e0dbcf480e2100b5f95889c5/crates/franken-engine/src/lowering_pipeline/inline_tests.rs)
compare each mutation against a separate implementation that walks the
full graph.

#### Looking up a builtin while JavaScript is running

A program can read the name and arity of a function, save it in a
variable, then replace the property that originally held it.

```js
const original = String.fromCharCode;
String.fromCharCode = function custom(a, b) { return a + b; };
console.log(String.fromCharCode.name, String.fromCharCode.length); // custom 2
console.log(String.fromCharCode(10, 32));                        // 42
console.log(original.name, original.length, original(90));        // fromCharCode 1 Z
```

Lowering maps a pair such as `String` and `fromCharCode` to an engine
operation. The interpreter sometimes needs the reverse mapping. Scanning
all combinations of constructors and member names for every call makes
that cost proportional to the size of the builtin catalogue, even for
a loop that calls one function.

The interpreter builds an ordered index once per process from the same
tables used by lowering. When two names map to the same operation, the
first matching definition determines the owner used for metadata. The
index contains fixed spellings only. Global bindings, property values,
receivers and capabilities still come from the active execution. A
module function can have a display name without being available as a
global function.

The function itself can also carry properties. Save this as `held.cjs`
and run `franken-node run held.cjs --frozen-modules --console-only`.

```js
const held = Array.isArray;
held.note = "function";
Array.note = "constructor";
let reads = 0;
Object.defineProperty(held, "count", { get() { return ++reads; } });

Array.isArray = () => false;
console.log(Array.note, held.note, held.count, held.count);
console.log(held([]), Array.isArray([]));

delete held.note;
Array.isArray = held;
console.log(Array.isArray.note, Array.isArray.count);
```

```text
constructor function 1 2
true false
undefined 3
```

The first line distinguishes two objects with a property called `note`.
The second shows why replacing a method leaves a saved reference usable.
On the third line the restored method sees the deletion, and its getter
has run three times. Caching a property value would lose those effects.

The interpreter locates the storage for a built-in function using a key
derived from its kind and serialized identity. For a known constructor or
static operation with no captured state, that key is identical on every
lookup. Two fixed sets of names bound the space for remembered SHA-256
digests. Each execution uses the key to find its own live property storage.
Binding a receiver or capturing an iterator introduces private state, so
those functions keep their individual identities. Guest-supplied names
cannot grow either set.

These feature tests run under `run --script`.

```js
console.log(typeof Atomics.pause, Atomics.pause.length);  // function 0
console.log(Object.prototype.toString.call(Reflect));     // [object Reflect]
console.log(typeof eval, eval.name, eval.length);         // function eval 1
```

In the recorded Node 26 target, `Atomics.pause()` supplies a processor
hint and returns `undefined`. It accepts an integral number or
`undefined`. Passing a string or an object throws a `TypeError` without
calling the object's conversion methods. The operation provides no
timer, scheduling guarantee or memory synchronization.

The source scanner recognizes passive inspections such as `typeof eval`,
`eval === eval` and reads of the function's name, arity or prototype.
An application can ask whether the function exists. Executing a string
and passing the evaluator to another function would require reasoning
about code outside the captured source graph. The frozen path refuses
those uses even inside a conditional guarded by a feature check.

#### Decoding a path without splitting it twice

Suppose a route uses a single segment to carry a user-supplied key.
The key `u/v` travels as `u%2Fv`. A router can locate the literal
slashes in the encoded path and then use `decodeURIComponent` on
the selected segment. Decoding the whole path that way before
splitting it turns one key into two segments. `decodeURI` leaves
an escaped slash in place, along with reserved delimiters such as
`?` and `=`. It preserves the original hex case of those escapes.

Save this as `decode.cjs` and run
`franken-node run decode.cjs --frozen-modules --console-only`.

```js
const value = "u%2Fv%3fw%3D%F0%9F%9A%80%2520";
console.log(decodeURI(value));
console.log(decodeURIComponent(value));
const raw = "\uD800%2f%41\uDC00";
const part = decodeURIComponent(raw);
console.log(part.length, part.charCodeAt(0), part.charCodeAt(3));
let errors = 0;
for (const bad of ["%+1", "%c0%80", "%ED%A0%80", "%F4%90%80%80", "%E2\uD800%82%AC"]) {
    try { decodeURIComponent(bad); }
    catch (e) { if (e instanceof URIError) errors++; }
}
console.log(errors);
```

```text
u%2Fv%3fw%3D🚀%20
u/v?w=🚀%20
4 55296 56320
5
```

The final `%20` on the first two lines comes from `%2520`. The
decoder consumes `%25`, writes a percent sign and copies the original
digits `20`. Its input cursor only moves forward. An application
that decodes the result again would turn those three characters into
a space.

Ordinary text can travel in contiguous spans between percent signs.
At an escape, the first octet determines how many more octets belong
to that Unicode scalar. The decoder reads each hex pair once, checks
the continuation bits and rejects overlong forms, surrogate encodings
and values above U+10FFFF. The rocket takes four octets and contributes
two UTF-16 code units to the JavaScript result.

JavaScript strings can also contain isolated surrogate code units.
The third line shows that the original units at either end survive
decoding, even though a percent escape that tries to encode a
surrogate throws a `URIError`. For strings with isolated units, a read
cursor and a write cursor share a UTF-16 buffer. One escape consumes
at least three units and writes at most three, including preserved
delimiters. The write cursor can never overwrite unread input.

#### What an array keeps when its length shrinks

A rolling window can discard samples by assigning a shorter `length`.
Looking at every retained element for each assignment would turn a series
of one-element trims into quadratic work. A sparse array poses another
problem. The distance between two elements can be billions of positions.

Save this example as `trim.cjs` and run
`franken-node run trim.cjs --frozen-modules --console-only`.

```js
const recent = [3, 5, 7, 11, 13];
Object.defineProperty(recent, "unit", { value: "ms" });
recent.shift();
const seen = [];
for (const key in recent) {
    seen.push(key);
    if (key === "0") recent.length = 2;
}
console.log(seen.join(","), recent.join(","), recent.unit);

const samples = [10, 20, 30, 40, 50, 60];
Object.defineProperty(samples, "unit", { value: "ms" });
Object.defineProperty(samples, "2", { configurable: false });
samples["02"] = "label";
samples[4294967294] = "last";
samples[4294967295] = "name";
console.log(samples.length, samples.unit);
console.log(Reflect.set(samples, "length", 1), samples.length);
console.log(Object.keys(samples).join(","), samples[2], samples[3]);
console.log(samples["02"], samples[4294967295], samples[4294967294]);
```

```text
0,1 5,7 ms
4294967295 ms
false 3
0,1,2,02,4294967295 30 undefined
label name undefined
```

In the first array, `shift()` moves the front of the window. The keys
visible to the loop still start at zero. Shortening the array removes the
last two indices from the pending iteration and leaves the unit intact.

In the second array, `4294967294` is the largest array index. Setting it
raises the length to `4294967295`. That number used as a property key is
an ordinary name, as is `"02"`. Neither disappears when the length shrinks.
The `false` result is worth checking in application code. The write removes
the high indices before it encounters the protected element at index 2.
It leaves the array at length 3.

The engine finds the highest blocking element from explicit property
attributes. It uses that result to determine the actual cutoff. Packed
storage gives the exact range of deleted indices directly, even with a
shifted front. Storage with holes checks which slots are occupied, and a
sparse ordered map can seek to the cutoff. The runtime uses the removed
keys to update active iterators, information-flow labels and descriptors.
Maps with additional key-order metadata retain the full bookkeeping needed
to preserve the order of the surviving properties.

#### Search a numeric window without copying its contents

Save this as `readings.js` and run
`franken-node run readings.js --script --console-only`.

```js
const readings = [17, 0, 5, 0, 8];
readings.shift();
console.log(readings.indexOf(0, 1), readings.lastIndexOf(0, -3));
console.log(readings.includes(0, -1), readings.indexOf(17));
const gaps = [1, NaN, -0, 4];
console.log(gaps.includes(NaN), gaps.indexOf(NaN), gaps.lastIndexOf(+0));
```

```text
2 0
false -1
true -1 2
```

After `shift()`, the live values are `[0, 5, 0, 8]`. The forward
search starts at index 1 and finds the second zero. The reverse search
starts three positions from the end and finds the first zero. Neither
can see the discarded 17. The last line shows why a membership check
and an index search need different equality rules. `includes` uses
SameValueZero, which accepts `NaN` as a match. Both index searches use
strict equality. All three treat the two signs of zero as equal.

The engine can scan the requested part of a packed integer or floating
point array directly. It reads the length first, converts the optional
starting index, then checks the live storage. That order is observable.
An object's `valueOf()` can change the length or install a getter while
supplying the index. If the range contains a hole, the engine must check
the prototype. If an element has a security label, the result must
reflect the elements actually visited. A match before a later getter
or confidential value stops the search before that element is read.

#### Keeping a factory tied to its original class

A program can replace a constructor while old instances and factories
remain in use. Save this as `packets.js` in an initialized project and
run `franken-node run packets.js --script --console-only`.

```js
class Packet {
  static encode(data) { return new Packet(data); }
  constructor(data) { this.data = data; }
  original() { return Packet; }
}
const V1 = Packet;
const read = () => Packet;
Packet = class V2 {};
const saved = V1.encode("record");
console.log(saved.data, saved.original() === V1, read() === Packet);
console.log(saved instanceof V1, saved instanceof Packet);
```

The two lines are `record true true` and `true false`. Inside the factory,
`new Packet(data)` uses the constructor that defined the method. The
separate `read` closure follows the outer variable to the new class.
A reference to the original constructor is therefore enough to keep
constructing the original type.

The lowering pass checks the class body, constructor defaults, heritage
and computed keys for the class name. A definition that uses its name
gets a private immutable binding. Each evaluation creates a fresh cell,
so methods saved across trips through a loop keep independent identities.
Reading that name during `extends` or key evaluation raises a
`ReferenceError`. Static initializers see the constructor. An assignment
to the private binding raises a `TypeError`. The mutable declaration
outside the class becomes available only when static initialization
finishes successfully.

#### Giving an iterator a local name

The shared iterator prototype exposes `constructor` and
`Symbol.toStringTag` through accessors. This matters when an application
freezes the common prototype but wants each iterator to describe itself.

```js
const base = Iterator.prototype;
Object.freeze(base);
const child = Object.create(base);
child[Symbol.toStringTag] = "Stream";
child.constructor = 17;
console.log(child[Symbol.toStringTag], child.constructor);
console.log(base[Symbol.toStringTag], base.constructor === Iterator);
```

In a fresh program the two lines are `Stream 17` and `Iterator true`.
The setter checks the receiver. A missing own key becomes a writable,
enumerable, configurable data property on the child. An existing own
key uses ordinary assignment, so a custom setter can still run. A proxy
can observe the descriptor check followed by a definition or a write.
Calling the shared setter on the prototype itself throws a `TypeError`.

#### Reading a changing data source with `Array.from`

An array-like object can supply a count and a set of numbered properties
without implementing an iterator. This is useful for data that arrives
one sample at a time. Save this as `samples.js` in an initialized project
and run `franken-node run samples.js --script --console-only`.

```js
const source = { length: 4, 0: 12, 2: 18 };
const history = [];
const samples = Array.from(source, (value, i) => {
    history.push(i);
    if (i === 0) source[1] = 15;
    if (i === 1) source.length = 2;
    return { i, value: value ?? null };
});
console.log(history.join(","), samples.length);
console.log(samples.map(s => s.value ?? "missing").join(","));
```

```text
0,1,2,3 4
12,15,18,missing
```

The array-like path reads the length once and each element in turn.
The first mapper call supplies the next reading in time for index 1.
The second changes an ordinary property named `length`. The original
count still controls the loop, and property 2 still holds 18. The
missing fourth reading reaches the mapper as `undefined`. If the source
provides a callable `Symbol.iterator`, the iterator controls when
collection ends instead.

The engine can isolate a mapper while the caller's registers stay
parked. Garbage collection follows references up to the last register
that might hold a value, including any left by a deeper call. The
remaining slots are already clear. On return, the engine accounts for
the outgoing call, drops extra argument slots and clears the values and
security labels before retaining the storage for another call. A bounded
pool keeps at most two spare register files. A nested mapper can throw
and unwind without exposing that storage to the next callback.

For a sequence of numeric offsets the interesting work is the arithmetic
inside each callback. Save this as `offsets.js` and run
`franken-node run offsets.js --script --console-only`.

```js
const offsets = Array.from({length: 2049}, (_, i) => 37 * i + 5);
console.log(offsets[0], offsets[1024], offsets[2048]);
const signed = Array.from(offsets, (x, i) => i % 2 ? -x : x);
console.log(signed[1], signed[2], signed[2047], signed.length);
const ratios = Array.from([1, 2, 0, -0], x => 1 / x);
console.log(ratios.join(","));
```

The first line prints `5 37893 75781`. The alternating signs on the
second line give `-42 79 -75744 2049`. The third line prints
`1,0.5,Infinity,-Infinity`. The last two values expose a distinction
between positive and negative zero that an integer-only shortcut can lose.

The interpreter can evaluate a short sequence of register operations
while leaving the caller in place. It checks the callable's origin,
public labels, callback depth and the space that an ordinary saved
frame would need. A small local register file holds tentative values.
A completed return commits the result and charges the guest instructions
and register writes. A callback that needs a property lookup, a captured
variable, a cancellation check or a sampled call runs through the
ordinary dispatcher. Keeping the decision inside the visit means the
next element still comes from the live input.

#### How a counted loop can do less work on the host

Save this as `score.js` and run `franken-node run score.js --script --console-only`
in an initialized project. The first line is a sum of squares reduced
modulo 777037. The second line checks a descending loop, signed zero
and a zero divisor.

```js
let total = 4;
for (let i = 1; i < 20000; ++i) {
    total = (total + i * i) % 777037;
}
console.log(total);
let descending = 0;
for (let k = 10050; k >= 0; --k) descending += k;
let remainder = 1;
for (let n = 384; n >= -10; --n) remainder = ((n - 1) * 0) % 8;
let x = 40;
for (let j = 0; j <= 100; ++j) x = (x + j) % (20 - j);
console.log(descending, Object.is(remainder, -0), Number.isNaN(x));
// 487470
// 50506275 true true
```

A direct interpreter must fetch an operation, read tagged values,
compute a result and write a tagged value for every trip. Even the test
that decides to repeat the loop needs a comparison and a branch. For
the first loop, the compiler can leave the multiplier, the running sum
and the loop counter in a handful of registers. The interpreter can
then reason about one straight path back to the start.

The [integer loop evaluator](https://github.com/Dicklesworthstone/franken_engine/blob/bca7c431b902be79b4578b17a18056c356b8df45/crates/franken-engine/src/baseline_interpreter/integer_loop.rs)
checks the actual instructions, register values and limits at that
point. The counter must move by one toward a fixed bound. The body
can use a small set of arithmetic and bitwise operations. It cannot
call a function, look up a property or allocate an object. Incoming
numbers have to be exact JavaScript integers. Registers that are
overwritten before their first read can serve as scratch space.

There are three ways to evaluate a qualifying body.

1. For a general integer recurrence, execute its operations in order
   on a small, private array of integers. This avoids converting every
   intermediate back to an interpreter value.
2. For an additive recurrence, check whether the increment is a
   polynomial of degree at most two in the trip number. Bound every
   intermediate, including temporary sums before a remainder operation.
   An eligible nonnegative sum can use a fixed positive modulus. The
   interpreter can then calculate the sum of many increments at once.
3. For a rolling calculation that multiplies the previous result by a
   fixed positive integer before adding a polynomial and taking a
   remainder, combine adjacent runs of steps by repeated doubling.

For the second method, let `a`, `b` and `c` be the first three increments
of the current batch. The sum of the first `n` increments is

```text
n·a + n(n−1)/2 · (b−a) + n(n−1)(n−2)/6 · (c−2b+a)
```

The differences work because the second difference of a quadratic
is constant. The proof of the degree comes from the operations in
the body. Three samples alone could give the wrong answer for a
higher-degree expression. The interpreter uses wide integer arithmetic
for the sum, then runs the final trip in the original order to rebuild
every live temporary and the final condition.

The budget still counts the guest instructions. A batch spans at most
4,096 trips, polls for cancellation at completed loop jumps and stops
short of a tier-promotion event. The regular interpreter accounts for
the crossing itself. An observation hook or a failed numeric check
can prevent batching. For example, replacing
`-0` with integer zero would change the second line above. If a check
fails before publication, execution resumes from the original registers.

#### Reading a starting value from a file

Save this as `series.cjs` in an initialized project with the balanced
profile. The two calls use the same public loop bound. Only the first
depends on the file contents.

```js
const seed = Number(require('node:fs').readFileSync('input.txt', 'utf8'));
function series(initial) {
    let value = initial;
    for (let i = 0; i < 25000; ++i) value = (value * 37 + i * i) % 777037;
    return value;
}
console.log(series(seed), series(3));
```

```bash
printf '11' > input.txt
franken-node run series.cjs --frozen-modules --console-only
# 439692 16671
```

The read produces one host effect. The interpreter checks the labels of
the registers the loop uses. A temporary can hold a private product and
then a public comparison result. To batch whole trips, the interpreter
checks that each destination regains its starting label by the jump back
to the loop body. If a label still propagates between trips, execution
continues one instruction at a time until the labels settle. Custom labels
in the calculation keep it on the ordinary path. Both calls draw from the
same instruction budget.

#### Rolling calculations and the limits of exact arithmetic

The order of inputs matters in a rolling checksum. Multiplying the
running value by 83 gives earlier inputs more weight than later ones.
Swapping two inputs can change the result even if their sum stays
the same. Save the following example as `rolling.cjs` in an initialized
project.

```js
let saved = 7;
for (let i = 1; i <= 20003; ++i) saved = (saved * 83 + i) % 777037;
let down = 1;
for (let k = 5027; k > 0; --k) down = (6 * down + k * k) % 70;
let near = 4503599627370495;
for (let j = 9; j < 140; ++j) near = (near * 2 + j) % 19;
console.log(saved, down, near);
```

```bash
franken-node run rolling.cjs --frozen-modules --console-only
# 540349 21 0
```

In the first loop, suppose the value before step `i` is `s`. One step
produces `83s + i`, reduced modulo 777037. Substituting that expression
into the next step gives `83²s + 84i + 1` under the same modulus. The
pair still has a fixed multiplier and a polynomial in the starting
index. Two pairs make a group of four. Four and two and one cover
seven steps in their original order.

The evaluator stores a multiplier and three coefficients for each
group, using the basis `1`, `k` and `k(k−1)/2` for the offset `k`
from the start of the batch. This also covers the second loop, whose
increment is the square of a decreasing counter. Combining groups
requires no modular inverse. The technique works even when the
multiplier and the modulus share a factor, as 6 and 70 do here.

The third loop shows why checking only the final remainder would be
wrong. At the first step, doubling `4503599627370495` is exact.
Adding nine produces a mathematical sum of `9007199254740999`.
JavaScript rounds it to `9007199254741000` before taking the
remainder. That first remainder is 18. Keeping the exact mathematical
sum would give 17 and the loop would print 3 instead of 0.
The evaluator checks the largest possible intermediate using both
the initial value and the range of later remainders. If it cannot
prove exactness, ordinary JavaScript arithmetic determines the result.
The small divisor alone gives no such guarantee.

The entry instruction matters as well. A `for` loop can start with
its comparison. A `do … while` loop runs its body first. When a batch
starts at a comparison, each completed trip includes a taken branch
and resumes at the next comparison. The interpreter still runs the
final false test. This keeps the instruction count, scratch registers
and replay position meaningful at a budget or cancellation boundary.

#### Resuming arithmetic after a call

Some programs do a small amount of arithmetic on each reading and
call a function to get the next one. Consider a meter that changes
its calibration partway through a batch. Save this as `gain.js` in
an initialized workspace.

```js
var raw = 0, total = 0, signature = 7, reads = 0;
globalThis.gain = 2;
for (var sample = 0; sample < 256; sample++) {
    if (sample === 160) {
        Object.defineProperty(globalThis, "gain", {
            configurable: true,
            get() { reads++; return 3; }
        });
    }
    raw = Math.abs((sample % 16) - 8);
    total += raw * gain;
    signature = (signature * 31 + total + sample) % 65521;
}
console.log(total, signature, reads);
```

```bash
franken-node run gain.js --script --console-only
# 2432 46196 96
```

Each group of sixteen samples sums to 64 before calibration. The first
ten groups contribute `10 × 64 × 2` and the last six contribute
`6 × 64 × 3`. The signature also depends on the order in which the
readings arrived. The last number counts how many times the getter
ran. Using a saved value of `gain` after the switch would get both the
total and the read count wrong.

The `--script` goal matters here. A top-level `var` can name a property
of the global object. Code can change that property through another
reference, install a getter, or replace it with a read-only property.
The interpreter can remember where a value lives while it checks
that the same scope and object layout still apply. It reads the live
value each time. A getter requires ordinary property lookup and can
run arbitrary JavaScript before the next addition.

Ordinary dispatch can read one property directly, too. When a record
stores its names in a shared table and its values in numbered slots,
building a separate map to borrow one value would copy every property.
The next write to a counter would invalidate that map. The interpreter
instead takes an owned copy of the selected value and its label. An
accessor or an object requiring an observation hook goes through
ordinary property access. A read of a classified value still carries
its label even if the value equals the original public value.

For a method such as `position() { return this.pos; }`, the interpreter
can load the receiver and read its field in one compact instruction
block. Each instruction still counts against the budget. The interpreter
remembers a likely slot number for the field and checks its name on the
current receiver before reading it. Two records can store `pos` in
different slots, even when they share the same method.

```js
function position() { return this.pos; }
const a = {source: "left", pos: 3, position};
const b = {pos: 5, source: "right", position};
console.log(a.position(), b.position());  // 3 5
a.pos = 7;
console.log(a.position());                // 7
delete a.pos;
Object.setPrototypeOf(a, {pos: 17});
console.log(a.position());                // 17
```

The last read follows the prototype. If a getter replaces the field,
the getter runs on each read. A derived constructor that reads `this`
before calling `super()` still raises a catchable `ReferenceError`.

For an assignment such as `count = count + 1` in a Script, the runtime
must establish both that the name exists and that the property accepts
the write. Once local bindings have been ruled out, a single slot lookup
can establish both facts for a writable public data property. This is
safe when no callback or observation can intervene. The interpreter
checks the slot again on every assignment, so freezing the global object
between iterations takes effect on the next write. It also checks the
cost of the replacement value before publishing it and records the
reference for the garbage collector.

The compiler marks stretches of straight-line instructions inside
loops where several reads and writes can share the cost of entering
the optimized interpreter. These stretches end before a call or
branch. On return from a call, the interpreter can enter another
stretch without waiting for the loop to start over. A failed check
leaves the next instruction to ordinary dispatch and preserves all
the work completed so far.

The instruction budget includes the cost of resolving global
properties. The compiler sums those costs before admitting a stretch
of instructions. If the remaining budget is too small or a checkpoint
falls inside it, ordinary dispatch can stop at the precise instruction.
Replaying the capture checks the charged work and the sequence of
property observations as well as the three numbers printed here.

#### Three calls per reading

Suppose two meters report the sample number plus different offsets.
The tally starts at four and adds both readings at each step. Save this
as `tally.js` in an initialized workspace.

```js
function tally(n) {
    function add(x, y) { return x + y; }
    let sum = 4;
    for (let i = 0; i < n; ++i) {
        sum += add(add(i, 3), add(i, 7));
    }
    return sum;
}
console.log(tally(0), tally(20000));
```

```bash
franken-node run tally.js --script --console-only
# 4 400180004
```

The two inner calls produce `i + 3` and `i + 7`. The outer call adds
them, so sample `i` contributes `2i + 10`. Summing the arithmetic
progression gives `4 + n(n - 1) + 10n` for a nonnegative integer `n`
in the exact range. That gives an independent way to check both
numbers. The second tally makes 60,000 calls to `add` in 20,000 trips.
A counter that advances once per trip would miss two thirds of the
calls when deciding where to take a sample or promote a hot function.

The interpreter can batch calls when each site uses the same fixed
function and its body only needs a small window of integer registers.
Each invocation gets fresh argument slots. A later call can reuse the
physical slot that held the first reading, so the proof gives each
arithmetic result a distinct identity. Copying a value preserves that
identity until the copy itself is overwritten.

With one running total and a predictable counter, the interpreter can
apply the counted-loop calculation to a prefix of the batch. It checks
the range of intermediate results, including values that a later
instruction discards. It runs the last trip in order to recover all
the caller and callee registers. This matters when an instruction
budget ends immediately after a return.

For example, after 14 samples the total is `326`. On the last trip,
`i` was 13, so the final call received `16` and `20` and returned
`36`. A debugger stopped just after that return can distinguish the
running total from those three values. The control stack has stepped
back into `tally`, while the register file still contains the callee's
last values. Entering the next call clears the old window, including
any extra slots left by a wider call. This makes a stop between calls
reproducible even when consecutive functions use different amounts of
scratch space.

The batch stops short of an observable call, promotion or budget
boundary. Checkpoints still cover the charged instructions. A canceled
batch leaves the interpreter at its original loop test. If the proof
cannot establish exact arithmetic, the interpreter can evaluate the
individual operations, including cases where JavaScript produces
negative zero or leaves the safe integer range.

#### How a branch can carry a data label

A program can disclose something about a file without printing any
of its bytes. In this example the only value added to `alarms` is the
constant one. The choice to add it depends on an input row.

```js
const fs = require('node:fs');
const rows = fs.readFileSync('events.txt', 'utf8').split('\n');
let alarms = 0;
for (let i = 0; i < rows.length; i++) {
    if (rows[i] === 'down') alarms++;
}
console.log(alarms);
```

In an initialized project with permission to read `events.txt`, save
the program as `alarms.cjs`. With four input lines containing `up`,
`down`, `up` and `down`, running
`franken-node run alarms.cjs --frozen-modules --console-only` prints
`2` under the balanced profile. The host sees one read. Repeating the
four lines 256 times produces 512 alarms and still requires one read.
A fresh run reads the current file. A replay of a captured run uses
the observed bytes even if the file now contains a different sequence.

The interpreter tracks the label on a branch condition. For a
non-public condition it joins that label with the current execution
context. Assignments made under the branch carry the resulting label,
so a confidentiality check on an output can account for the decision
that produced it. The label on a stored result survives the end of
the branch.

To find where the paths meet, the interpreter models possible jumps,
fallthrough, exception handlers and exits as a control-flow graph.
The first point every path from the branch to the exit must pass
through is its **immediate postdominator**. The interpreter finds
these points by walking the graph backward from a common exit and
intersecting paths until the answers stabilize. Reaching the join in
the right call frame ends that branch's influence on subsequent
instructions. This matters when an independent public message follows
a decision based on protected data.

Checking many rows uses the same graph. During one dispatch the
instruction sequence is immutable, so the first labelled branch can
compute a fingerprint for the whole graph. Later branches reuse it
to look up their own join points. An invocation of another module
has its own fingerprint. The interpreter can rebuild an evicted table
from the instructions. It always reads the condition and its current
label again.

#### Which bytes a file receipt describes

Suppose a file contains an `A`, a musical symbol and a line feed. A
buffer, a JavaScript string and a file receipt answer different questions
about those contents. To see the distinction, save this as `notes.cjs`
in an initialized balanced workspace.

```js
const fs = require('node:fs');
const raw = fs.readFileSync('notes.txt');
const text = fs.readFileSync('notes.txt', 'utf8');
console.log(raw.length, text.length, raw.toString('utf8') === text,
            raw.toString('latin1').length, raw.toString('ascii').charCodeAt(1));
```

```bash
printf 'A\360\235\204\236\n' > notes.txt
franken-node run notes.cjs --frozen-modules --console-only
```

The output is `6 4 true 6 112`. The musical symbol 𝄞 (U+1D11E)
occupies four UTF-8 bytes and two UTF-16 code units. Together with
`A` and the line feed, that gives six bytes and four JavaScript string
positions. Latin-1 maps each byte to a single code unit. The ASCII
decoder clears the high bit, so the first byte of 𝄞 becomes
`0xf0 & 0x7f`, or 112.

For well-formed UTF-8, the interpreter can compute the JavaScript
length while looking at eight bytes at a time. Each byte that starts a
character contributes one unit. A four-byte lead contributes a second
unit. Continuation bytes contribute zero, even when they fall in the
next group. This works for a character split across groups because its
lead byte alone determines its contribution. Invalid UTF-8 first goes
through replacement decoding. The normal memory limit applies before
the interpreter takes a shorter path for all-ASCII data.

Inspect the two reads with the following command.

```bash
franken-node run notes.cjs --frozen-modules --capture-replay --json |
  jq '.dispatch.host_effect_ledger.entries[].receipt |
      {seq, args_hash, pre_state_hash, result_hash, post_state_hash}'
```

The receipts have sequence numbers 0 and 1. In each, `args_hash`
commits to the path `notes.txt`. The other three hashes commit to the
six bytes observed by that read. To reproduce a digest, concatenate the
ASCII bytes of `storage_cas_content_hash_v1:`, the eight-byte unsigned
little-endian length and the bytes themselves. Hash the result with
SHA-256. For this file the result starts with `43fa3dc52b25e858`.

The receipt builder borrows the recorded buffers and can reuse a digest
within one read. It hashes the next read independently, even when the
path matches. A request that sends and receives data has separate input
and output commitments. Replaying a captured run uses its observed bytes
even if the file has since changed. If shutdown or evidence signing
fails, the orchestrator retains those observations for the failure
receipt, including the original order of any process operations.

#### Which names and prototypes survive a call

In a named function expression the inner name refers to the function
itself. A nested function can still see that binding after the outer
call returns.

```js
"use strict";
const run = function task() {
    return () => { task = 42; };
};
try {
    run()();
} catch (error) {
    console.log(error.name); // TypeError
}
```

The compiler keeps one lookup table of the parent's captured names
for use by sibling functions. It carries the identity of an immutable
name through intermediate functions, including a function that never
reads the name itself. A parameter or a variable with the same spelling
can own a different, writable cell. In sloppy code a write to the
private name still evaluates the right-hand side and produces a
result, but the binding keeps its value.

Object creation has its own timing rules. The following program runs
under the same Script goal.

```js
function* rows(x = (rows.prototype = proto, 42)) {
    yield x;
}
const proto = Object.create(rows.prototype);
const first = rows();
rows.prototype = {};
console.log(Object.getPrototypeOf(first) === proto, first.next().value); // true 42

function Total(a, b) { this.n = a + b; }
const Bound = Total.bind(null, 40);
Bound.prototype = Total.prototype;
class Answer extends Bound {}
const answer = new Answer(2);
console.log(answer.n, answer instanceof Answer); // 42 true

console.log(delete "💚"[2], Reflect.deleteProperty(new String("💚"), "1")); // true false
```

* A default parameter can replace a generator function's prototype.
  Each call observes that prototype after the parameters initialize
  and before the first `next()`. Assigning a different prototype later
  leaves the earlier instance alone.
* A bound constructor can serve as a class parent when its `prototype`
  is an object or `null`. Construction forwards the saved arguments and
  the derived class as `new.target`. The bound receiver plays no part.
* The string has two UTF-16 code units. Index 2 is absent. Index 1 is
  an own property that cannot be deleted. Reflection and proxy checks
  use the same descriptors, even though the runtime can represent
  these characters without storing a property for each position.

#### The same word in two scopes

The word `yield` can name a parameter in a non-strict script and
introduce a suspension in a generator in the very same file. In
`prices.js` the arrow adds one to the price and the generator yields
the adjusted price. The line break inside the comment separates two
increments through automatic semicolon insertion.

```js
var rate = yield => yield + 1;
var row = {price(yield) { return rate(yield); }};
function* prices() { yield row.price(41); }
var count = 0;
count++ /* two statements
*/ count++;
console.log(prices().next().value, count);
```

```bash
franken-node run prices.js --script --console-only
# 42 2
```

The source goal matters. Strict code and ECMAScript modules reserve
`yield`. The graph scanner needs to find imports and loaders before
execution, even in a file where a word has more than one grammatical
role. If its first parse fails, it can retry with a same-width name
outside generator bodies and expose line breaks inside complete block
comments. A retry must parse cleanly and put every affected token in
the expected role at its original byte offset.

The temporary view belongs to the scanner. The engine parses and runs
the original bytes, and those bytes determine the source digest in the
replay capsule. For example, adding `if (false) require(name)` still
leaves the graph unresolved. The scanner has no fixed module name to
record for that call.

#### When a name or an escape needs context

The line break after `get` below separates a field from a generator
method. A tag can also inspect the spelling of an otherwise invalid
escape. The cooked segment is `undefined`, and the raw segment retains
the backslash.

```js
function inspect(parts) {
  console.log(parts[0] === undefined, parts.raw[0]);
}
inspect`\xg`;
class Batch {
  get
  *rows() { yield 42; }
}
const batch = new Batch();
console.log(Object.hasOwn(batch, "get"), batch.rows().next().value);
```

In Script mode the two lines are `true \xg` and `true 42`. The scanner
can mark a field boundary in its private view only if it can identify
both the field and the generator in the same class body. For an invalid
hex or Unicode escape it must locate an escape inside the arguments of
a tag. It leaves substitution expressions and computed method names
visible to the dependency walk. A loader call there still needs a
resolvable target. The execution engine receives the original bytes,
which is what lets the tag read the exact raw spelling.

#### When a generator call throws before yielding

Opening a generator can run application code. In `inbox.js` the caller
has an earlier selection and tries to replace it with a new batch.

```js
const earlier = {}, missing = {};
let selected = earlier, backup;
function* retry() { yield 42; }
function fail() {
    backup = retry();
    throw missing;
}
async function* rows([first = fail()]) { yield first; }
try {
    selected = rows([]);
} catch (error) {
    console.log(error === missing, selected === earlier);
}
const saved = backup.next().value;
const extras = [];
console.log(...[saved], ...extras.length ? extras : [7]);
```

Running `franken-node run inbox.js --script --console-only` prints
`true true` followed by `42 7`. Even for an async generator, the
parameter default runs during the call. Its exception reaches the
surrounding `catch` before an iterator can be returned. The assignment
leaves `selected` alone. Work that the initializer already performed
still counts, including the independent generator saved in `backup`.

The compiler can place a call's result directly in the register for
the assignment destination. The interpreter waits until the parameters
and prototype have been evaluated before writing the result and its
information-flow label there. A failed call can release its own unused
slot only if doing so leaves later allocations intact.

The final line also illustrates how the parser reads an argument list.
The second spread takes the whole conditional expression as its operand.
With an empty `extras`, it contributes the single value 7. A spread
cannot stand alone as a statement, even inside a branch that never runs.

#### Taking a prefix from several iterables

An importer might have many batches of values and only need the first
few. With the recorded Node 26 target, `Iterator.concat` can join the
batches without allocating an array for the combined input. A consumer
can stop in the middle of a batch.

```js
function* batch(name, start) {
    console.log("open", name);
    try {
        yield start;
        yield start + 1;
    } finally {
        console.log("close", name);
    }
}
const pages = Iterator.concat([], batch("A", 20), batch("B", 30));
console.log(pages.take(1).map(n => n * 2).toArray().join(","));
// open A
// close A
// 40
```

Creating `pages` reads each input's `Symbol.iterator` method once, from
left to right. This step can run a getter or reject an invalid input
before the consumer asks for anything. The helper keeps the methods
and their receivers in a private array that the collector traces and
the runtime charges to the heap budget. A later assignment can change
the data read by a method, while replacing the method itself leaves
the saved reference intact.

The first request opens the empty array, observes its end and advances
to A. The next request to `take(1)` reaches the limit and closes A.
That runs the generator's `finally` block. B's body never runs. The
helper retains one active iterator at a time. Its bookkeeping space
grows with the number of inputs, even when an input can produce an
unbounded sequence. Calling `toArray()` without a finite limit still
requires space for every value the consumer collects.

The runtime checks cancellation as it advances across empty inputs.
The decision to cross an input boundary can itself depend on labeled
data. A label on a `done` result follows that decision into subsequent
reads, including reads from a different batch.

[Iterator.concat](https://tc39.es/ecma262/multipage/control-abstraction-objects.html#sec-iterator.concat)
distinguishes a consumer closing the sequence from an input that
fails during a step. If an input's `next()`, `done` or `value` throws,
the exception propagates and the helper finishes. It makes no extra
call to that input's `return()`. A cleanup routine that must run on
producer failure belongs inside the producer.

#### How repeated JSON records share their layout

Consider a feed of records that each have a name, a count and a nested
array. The values vary, but the field names and their insertion order
often repeat.

```js
const text = '[{"name":"oak","count":1,"tags":["a"]},' +
             '{"name":"elm","count":2,"tags":["b"]}]';
const rows = JSON.parse(text);
rows[1].count++;
rows[0].tags.push('c');
console.log(JSON.stringify(rows));
// [{"name":"oak","count":1,"tags":["a","c"]},{"name":"elm","count":3,"tags":["b"]}]
```

The parser uses a stack of unfinished containers. While reading an
unescaped ASCII field name it can borrow a slice of the input, even
when the value opens another object or array. Decoding an escaped
field name needs its own text. The finished record owns its data and
can outlive the input string.

A **shape** describes the names, attributes and slot positions of an
object's fields. Adding `name`, then `count`, then `tags` follows a
sequence of transitions between shapes. Each shape remembers the first
destination it reached. The next record can follow that edge by checking
the destination's final key and attributes. An ordered map holds the
other branches. A different insertion order can lead to different slot
positions. Repeating a key within one record replaces its value without
moving the key to the end.

During serialization the engine can read a plain record's live slots
in order using that shared descriptor. Each nested record needs a
cursor into its shape. The two rows still own independent counts and
arrays. Indexed properties, unusual descriptors, getters and custom
`toJSON` behavior require their own handling. This matters for observable
effects such as a getter changing a later field while a record is being
serialized.

The information-flow check also follows object references in packed
arrays and named slots. It can skip a numeric array's element storage
because numbers cannot refer to other objects. The array's own label
and any named properties still participate. Two fields pointing at
the same child incur two edge visits. The visited set prevents a cycle
from causing endless descent, and keeping the edge order makes a
budget refusal reproducible.

#### Parsing the same document twice

Without a reviver, each parse of a JSON document creates fresh objects
and arrays. Save this as `copies.cjs` and run
`franken-node run copies.cjs --frozen-modules --console-only`.

```js
const source = { name: 'oak', tags: ['red'], note: 'x'.repeat(1200) };
const wire = JSON.stringify(source);
const a = JSON.parse(wire);
const b = JSON.parse(wire);
a.tags.push('gold');
console.log(a.tags.join(','), b.tags.join(','), source.tags.join(','));
console.log(JSON.stringify(a) === wire, JSON.stringify(b) === wire);
```

The program prints

```text
red,gold red red
false true
```

For plain public data, the engine can reuse work when the program
keeps the exact string returned by `JSON.stringify`. A successful
parse without a reviver can supply a layout for the next parse.
The engine copies the fields and redirects each reference to a fresh
child. A write through an alias invalidates the affected layout.

When the two trees occupy separate heap chunks, the engine reserves
space for consecutive objects together. It stops at either chunk boundary
and checks cancellation before copying each object. If a reference leads
outside the original tree, the engine discards the partial copy and reads
the document normally.

After a second traversal verifies all the data references, the garbage
collector can preserve a saved rendering if every object in its range
survives. It checks the parsed copy separately. The saved information
keeps neither the string nor the objects alive. Reusing the result
still consumes the recorded instruction budget and checks cancellation
at each step.

#### How the parser handles a mixed column

A feed sometimes switches from numeric codes to text in the middle of
a row. This example also alternates between two types of record. Save
it as `codes.cjs` and run `franken-node run codes.cjs --frozen-modules`.

```js
const rows = JSON.parse(
    '[{"id":1,"codes":[7,8,"XY",""]},' +
    '{"id":2,"note":0,"note":1},' +
    '{"id":3,"codes":[9,"ab\\tcd","123456","1234567"]}]'
);
const codes = rows[0].codes;
codes.shift();
console.log(Object.keys(rows[1]).join(","), rows[1].note);
console.log(JSON.stringify(codes), JSON.stringify(rows[2].codes));
```

The program prints

```text
id,note 1
[8,"XY",""] [9,"ab\tcd","123456","1234567"]
```

Each record starts at the same layout after `id`. A known transition
from that layout to `id, codes` proves that `codes` occupies a fresh
slot. The engine can append there without looking through the fields
already present. A hit also requires the live descriptor to match
the transition's source. A numeric layout ID alone can be reused
after a table reset. An alternate field such as `note` takes its own
branch. Repeating `note` overwrites its slot and leaves the key order
alone.

For the first `codes` array, two 32-bit integers occupy eight bytes of
element storage. The first string widens the two existing slots to
eight bytes apiece and adds a third eight-byte slot. The engine checks
the entire 16-byte increase against the memory budget before it writes.
The empty string needs one more slot. These counts describe the element
storage only. The array object, parser stack and input have separate
costs.

In the ASCII parser, up to six decoded bytes of text can fit in a
tagged slot. The tag records the type and length, so an empty string
stays distinct from an absent element. The two final codes straddle
that storage limit. The longer one refers to separately held string
data. Both remain ordinary JavaScript strings.

#### Keeping a long caption and an exact decimal in one record

A report can carry a long caption assembled from pieces and a number
whose last digits matter to the next reader. A JavaScript string can
represent that caption exactly. Converting the decimal to a JavaScript
number on the way to the wire can discard digits.

Save this example as `amounts.cjs` and run
`franken-node run amounts.cjs --frozen-modules`.

```js
const part = "A🎵".repeat(512);
const caption = part + part;
const amount = "1." + "0".repeat(2048) + "7";
const row = { caption, amount: JSON.rawJSON(amount) };
const wire = JSON.stringify(row);
const copy = JSON.parse(wire);
console.log(caption.length, copy.caption === caption);
console.log(wire.endsWith('"amount":' + amount + "}"), copy.amount === 1);
```

```text
3072 true
true true
```

Each `A🎵` occupies three UTF-16 code units and five UTF-8 bytes.
The caption therefore has 3,072 code units and 5,120 bytes. The engine
can represent the concatenation as a tree with two references to the
same piece. It keeps both lengths on the string. When the property
store checks whether a value fits in the six-byte payload of a slot,
the byte count alone rules this one out. Asking for contiguous text
at that point would copy both pieces even if the program went on to
read only `caption.length`.

The JSON writer can visit the pieces in order, escape their contents
and write both occurrences. Sharing a piece saves storage while the
caption is in memory. It still appears twice in the serialized text.
The runtime charges traversal scratch and output space against the
memory budget. An operation that needs contiguous bytes can still
materialize the string.

`JSON.rawJSON(amount)` validates a JSON primitive and preserves its
spelling. The suffix check tests the exact decimal on the wire,
including every zero and the final seven. The last comparison also
prints `true` because ordinary `JSON.parse` rounds that value to the
nearest representable number, which is 1. If readers need the digits
after parsing, agree on a string field or use a decimal-aware reader.

#### How a packed array becomes JSON

An array such as a list of coordinates or a pair of tags can hold
its values in consecutive slots. Removing the first element with
`shift()` can advance the start of the live range. A serializer that
starts at the beginning of the backing allocation would accidentally
put the removed point back in the output.

Save this as `points.cjs` and run `franken-node run points.cjs --frozen-modules`.

```js
const pair = [99, -0, 1.25, Infinity];
pair.shift();
const row = JSON.parse('{"r":1,"id":2,"\\u0072":4}');
row.values = [undefined, pair, 'a"b', pair];
row.note = undefined;
console.log(JSON.stringify(row));
pair[1] = 9;
console.log(JSON.stringify(row.values));
pair.push(row);
try { JSON.stringify(row); }
catch (error) { console.log(error.name); }
```

The program prints

```text
{"r":4,"id":2,"values":[null,[0,1.25,null],"a\"b",[0,1.25,null]]}
[null,[0,9,null],"a\"b",[0,9,null]]
TypeError
```

The two spellings of `r` decode to one key. The second value wins and
the first occurrence sets the key's position. The array starts with
negative zero after the shift. Both signs of zero print as `0`.
Non-finite numbers and `undefined` elements take a `null` slot, while the
object's `note` field disappears. Serializing the same array twice
visits its live values twice. Closing a loop through a parent that is
still being serialized raises a `TypeError`.

For a plain array the engine checks the prototype, labels, length,
ancestor chain and other conditions that could require an observable
property access. It can then append consecutive scalar values to the
output buffer. An upper bound on the space for each value includes
separators, quotes and escapes. A short array can fit entirely inside
the space already paid for by its parent.

At a nested object, a possible buffer growth or a work check, the
traversal resumes at the first unread slot. It remembers whether it
already wrote an element so that the next comma appears exactly once.
The output path checks work in intervals of 256 bytes. A closing
bracket can reach that boundary before the next value check. Keeping
that distinction makes a tight instruction budget behave the same
whether the array fits in one pass or needs a traversal frame.

Consider three records with fields in the same order. Their `slot`
values are an array, a number and the first array again. A serializer
can share the field names across all three. It still has to look at the
live value in each slot to decide whether to descend into another
container. A record with a nested value can skip the sizing pass for
an all-scalar record. The middle record can still use that pass. The
last visit to the array incurs its own work charge, even when the array
has already appeared in the output.

#### Why a shared record can appear twice

A batch often contains a record on its own and a second record that
refers to it. Treating every repeated object as a cycle would reject
such a batch. You can see the difference with `batch.cjs` and
`franken-node run batch.cjs --frozen-modules`.

```js
const first = { id: 1, items: [7] };
const second = { id: undefined, items: first };
const third = { label: 'sale', items: [8] };
const batch = [first, second, third, first];
console.log(JSON.stringify(batch));
first.items.push(second);
try { JSON.stringify(batch); }
catch (error) { console.log(error.name); }
```

```text
[{"id":1,"items":[7]},{"items":{"id":1,"items":[7]}},{"label":"sale","items":[8]},{"id":1,"items":[7]}]
TypeError
```

The serializer walks the data depth first. Its stack records the path
from the root to the current value. Finishing the first record takes it
off that path, so the second record can refer back to it. The call to
`push` creates a path from `first` through its array to `second` and back
to `first` while the first visit is still active.

The first two records have the same keys in the same order. For plain
records with a shared shape descriptor, the engine can keep those keys
in a stack slot between visits. Each visit starts with a fresh position
and reads the current object's values. That is why the second record
omits `id` and starts directly with `items`. The third record has the
same number of fields but a different descriptor, so it gets its own
key order. Accessors and custom `toJSON` methods take the general path
where property reads can execute JavaScript.

### What a second invocation can reuse

A command-line tool that opens a file pays for more than the read. The
worker may first have to parse the engine's implementation of `fs`, lower
it to instructions, derive information-flow limits and determine which
CommonJS names it exports. For a tool that reads a few bytes that work
can dominate the entire command.

On Linux the supervisor can give the worker a private directory for
compiled **engine builtins**. The engine stores an immutable module
factory in its third intermediate representation (IR3). The key binds
the builtin, its syntax, the semantic lowering context, the import bounds
and an executable fingerprint. A record also carries the IR schema,
instruction locations, static flow ceilings and the work and memory
accounting for the CommonJS export scan. A hit saves compilation. The
worker still instantiates the module in the current realm, checks the
import and capabilities, charges the guest budget and performs the read.

The key distinguishes two kinds of input. The JavaScript that implements
the native modules is fixed when the engine is built. Cargo watches
`crates/franken-engine/src/lowering_pipeline` in the engine checkout.
The build hashes the JavaScript files in sorted filename order with
SHA-256. It starts with `franken-engine.native-facade-sources.v1`, then
feeds the byte length and bytes of each filename followed by the byte
length and bytes of its source. Each length is an unsigned 64-bit
little-endian integer. The lengths distinguish different divisions of
the same byte sequence between names and contents.

The resulting 32 bytes travel with the executable. That saves each
short-lived worker from allocating a buffer and hashing all the builtin
sources on its first import. A change to a shared helper invalidates the
identity even for a module that reaches that helper indirectly. The
worker separately checks the actual cache file, key, declared size and
payload digest before decoding. A guest input file remains a live read
and its contents belong in the effect receipt.

Try reading a file, changing it, and reading it again. Each command
launches its own worker. The output should progress from `a` to `ab`,
with two different receipt IDs and one allowed effect in each ledger.

```bash
(
  set -eu
  bin="$(command -v franken-node)"
  lab="$(mktemp -d)"
  export XDG_STATE_HOME="$lab/state"
  mkdir "$lab/project"
  cd "$lab/project"
  "$bin" init --profile balanced --out-dir . --json > "$lab/init.json"
  cat > read.cjs <<'JS'
const fs = require('fs');
console.log(fs.readFileSync('input.txt', 'utf8'));
JS
  printf a > input.txt
  "$bin" run read.cjs --policy balanced --runtime franken-engine --json > "$lab/first.json"
  printf b >> input.txt
  "$bin" run read.cjs --policy balanced --runtime franken-engine --json > "$lab/second.json"
  jq '{output: .dispatch.captured_output.stdout, receipt: .receipt.receipt_id,
       effects: .dispatch.host_effect_ledger.effect_count,
       decision: .dispatch.host_effect_ledger.entries[0].receipt.policy_outcome.outcome}' \
    "$lab/first.json" "$lab/second.json"
)
```

The directory is `$XDG_STATE_HOME/franken-node/runtime-evidence/native-ir3-v3`
when `XDG_STATE_HOME` is set. It must be an owned directory with mode
`0700` under the protected state root. The supervisor ignores a caller's
`FRANKEN_NATIVE_CACHE_DIR` when choosing this location. A checksum can
detect a torn write. The directory's isolation is what keeps a project
from supplying executable instructions.

Each `.frkncir3` file contains a version, a key digest, a SHA-256 digest
of the payload and its byte count. Version 3 packs instructions, exact
JavaScript strings, function descriptors, shared source text and source
locations. Older versions stay in their own directories. The loader opens
the file without following symlinks, checks the open descriptor and rejects hard links,
excess permissions, short reads and trailing bytes. The key binds the
factory to the executable and the engine's lowering inputs. Two programs
can share a compiled factory and still see different file contents.

The cache also records the compiler's SHA-256 digest of the canonical
IR3 module. When a callback becomes hot, the interpreter hashes the
loaded instructions and metadata again and checks the rest parameters
before using an optimized plan. If the digest differs, the callback
continues in the baseline interpreter. Entries created before the compiler
digest was added have different keys and stay unused.

Common instructions use a one-byte operation code and fixed-width
little-endian operands. Instructions that need richer data keep their
position in the stream and their full representation in a side table.
The loader checks both counts. It also reconstructs each function's
range in the original shared source text. For example, an inner function
and its enclosing function can refer to overlapping bytes of one file.
Charging for two separate strings could make a program exceed its memory
budget on a cache hit. The loader recomputes the memory charge for the
reconstructed program and falls back to compilation if it differs.

Set `FRANKEN_NATIVE_CACHE=0` on a run to measure with disk reuse disabled.
Replay capture, independent replay and workers using child-process
containment bypass disk reuse. An unavailable directory or a damaged
record sends the worker through normal compilation. Application sources,
live exports, file contents, permission decisions and receipts stay out
of these records.

#### Preparing builtins before a first launch

On Linux, [prepare_builtins.py](scripts/prepare_builtins.py) reads an
application's static source graph and loads the requested standard modules
in parallel. Use the same account, executable and state directory as the
application. This example assumes an initialized application in a separate
directory and a checkout in the current directory.

```bash
python3 -I scripts/prepare_builtins.py "$HOME/invoices" daily.cjs \
  --out-dir "$HOME/invoice-preparation" --jobs 3
(cd "$HOME/invoices" && franken-node run daily.cjs --runtime franken-engine --json)
```

Choose a fresh output directory outside the application. It contains
private, initialized projects with their own signing material and run
receipts. Keep it private. The tool never launches the application.
It groups related imports such as `fs` and `node:fs/promises`, then runs
fixed CommonJS programs that inspect the types of known exports. Each
program has to finish in the native engine with an empty host-effect ledger.
The JSON output lists the graph hash, module groups and receipt paths.
No requested builtins means an empty run list.

The selection covers file, stream, event, string decoder, utility, path,
buffer and assertion modules. An unresolved dependency, a computed
request the graph cannot resolve or a builtin outside the tool's list
stops preparation. Reuse depends on the compiler context and cache
validation at launch. A preparation receipt proves that a loader ran.
The application still needs its own admission, permissions and receipt.

This is most useful on a fresh installation with several expensive
independent imports. A single import can take longer overall once you
count the extra process and graph scan. Skip this step when the cache is
already warm or the application runs with cache reuse disabled.

#### Reusing compiled dependencies in a fresh worker

On Linux a frozen application can also reuse the compiler's work when
its analyzed JavaScript and TypeScript dependencies total at least 8 KiB.
The entry point and JSON data do not count toward that threshold.
Each launch admits a new session. The worker verifies the graph, resolves
the import and checks the current permission before looking up a compiled module. The entry
point still goes through the full compiler and produces fresh evidence.

The supervisor derives a separate authentication key for the running
image, project, entry and admitted graph. It sends that key to the worker
over the private session socket. The worker checks the exact source,
resolved identity, parsing mode and limits, lowering context and import
bounds. It authenticates the packed bytes before decoding any instruction
and checks the reconstructed program against the compiler's digest.
Changing a dependency or tightening a parser limit forces fresh compilation.

The worker checks the current flow ceiling, charges memory and CommonJS
export discovery, links the module and runs its initializer in the new
realm. When a work or memory limit might interrupt export discovery, the
original scan determines the first failure. Reading a data file still
reads the live file and produces a new host-effect receipt.

These records can contain application literals and function source. They
stay under `prepared-modules-v1` in the protected runtime evidence root.
The directory requires mode `0700` and holds 16 replaceable slots of at
most 8 MiB each, with mode `0600`. Within one graph, dependencies smaller
than 8 KiB share a single slot with up to 256 programs. The worker publishes
the group after successful execution and authenticates the whole group
before reading its index. Larger modules use the other slots individually.
A missing, damaged or displaced entry causes a fresh compilation.
`FRANKEN_NATIVE_CACHE=0`, publisher approval,
child-process containment, replay capture and independent replay bypass
this store. Other platforms compile directly.

#### Loops in imported code

A package can build a lookup table when it loads and export a function
that uses the table. Importing the same module twice in one run reuses its
initialized exports. A fresh worker runs the initializer again.

The worker starts a synchronous initializer in the interpreter. When a
branch first jumps backward, an eligible module can use its own verified
execution plan. A loop inside an unused export incurs no table compilation
at load time. Instruction observers can still see every step.

The initializer and its exported functions share the entry's instruction
budget. The engine can group iterations of a counted arithmetic loop under
a control label when every write preserves its information-flow label. It
charges every instruction and stops before a cancellation check or a change
to the control label.

#### Rechecking a large application on launch

The supervisor captures the application's dependency graph before it
admits a native session. When a frozen graph contains at least 8 KiB of
analyzed JavaScript or TypeScript, or its capsule exceeds 256 KiB, the
worker receives the report, capsule length and digest. The code total
includes the entrypoint and all analyzed dependencies. The worker opens
the project itself, checks the file contents, manifests, symlink targets,
metadata and missing paths, and reconstructs the capsule digest. The
graph must match the supervisor's pin. If the shortcut fails, the worker
runs the full scanner against that same pin.

On Linux, the supervisor can also reuse the analysis from a previous
launch. It authenticates a signed report before decoding it, then checks
the current graph options, any operator pin and every live observation.
Changing a dependency or creating a previously absent file causes a fresh
scan. The report contains paths, hashes and resolution details. Source
bytes stay in the separately retained forensic capsule.

The protected runtime evidence directory holds up to 64 replaceable
`native-source-graph-v1-*.hint` files of at most 512 KiB each. Each
signature binds the report to the running executable and project entry.
A damaged or unavailable hint costs a scan. Set `FRANKEN_NATIVE_CACHE=0`
to disable cross-launch reuse. Publisher approvals, replay capture and
child-process containment bypass these hints. Each launch still checks
current policy and trust, signs a new admission before spawning the
worker, journals effects and publishes its own outcome and receipts.

#### A filesystem import has two distinct checks

```js
import { readFileSync as read } from "node:fs";
console.log(read("input.txt", "utf8"));
```

First, the module loader checks the information that can reach the
importer through the builtin's exports. An object can expose data through
a getter, and calling an arbitrary getter to find out what it returns
could itself change the program. The filesystem namespace includes
lazy getters for its stream constructors. The engine recognizes these
from their original module, code and position in the namespace. Before
using them it checks the live stream dependencies and the applicable
information-flow limits. Moving a getter to a different property or
substituting a constructor does not carry over that recognition.

Second, the host checks the requested operation on the resolved file.
Importing `readFileSync`, including through a local alias, supplies no
write access. A successful import followed by an access refusal is
therefore a different result from a refusal to expose the namespace.
Check the stage of the error and the recorded host effects when
diagnosing the difference. During offline replay the recorded read
supplies the bytes even if the live file has since changed.

### Why a short script opens the session inventory

The supervisor checks whether an operator has fenced the project or
an enclosing directory. It records an obligation before the worker can
start, then records what happened when the worker stopped. This is how
an operator can distinguish a finished script from one whose supervisor
disappeared.

The [admission transaction](crates/franken-node/src/ops/native_session_inventory.rs)
reads the table names and kinds with `PRAGMA table_list`. In the ordinary
three-table inventory this answers the schema question directly. Building
a temporary representation of `sqlite_master` in the pinned storage
engine can require looking through occupied database pages to find an
unused root. A partial schema, a view or an extra table takes the full
catalog query. Both paths still inspect the applicable drain rows and
enforce capacity. The private file checks, signed records and durable
commit remain part of the launch time.

Both the inventory and the evidence ledger use write-ahead logs.
Opening them includes checking the frames accumulated since the last
checkpoint. Development builds compile the WAL decoder at optimization
level 2 so each four-byte read can be inlined. Use `release-perf` for
comparisons with another runtime.

When `run` discovers its configuration automatically, it reads the file
again to locate the receipt signing key. It reuses the parsed TOML only
when the bytes match. It resolves the signing settings again and reads
the key from disk. An explicit `--config` path or a deployment pin follows
its own launch checks.

### Shipping local CommonJS code as one entry

If a command spends most of its time in a loop inside a required file,
try building a single entry with [the offline CommonJS linker](scripts/link_commonjs.cjs).
The interpreter can then use the entry's execution plan for functions
from the whole application. The supervisor still starts a worker and
records a receipt on every launch. For small jobs that fixed cost can
outweigh any savings. Time both forms with the inputs you actually use.

Use this for **reviewed application code with one trust boundary**.
The deployment unit is the generated file. Review and approve it as a
unit. The signed run covers that file and its runtime effects. It does
not attest to the original files individually. Keep the original module
graph when you need separate module provenance, distinct information-flow
labels, package policy or independent updates.

For example, put these files in the same source directory.

```js
// scores.cjs
exports.sum = function sum(n) {
  let total = 0;
  for (let i = 0; i < n; ++i) total += i * i;
  return total;
};
```

```js
// report.cjs
const scores = require('./scores.cjs');
console.log(scores.sum(100000));
```

In an initialized project containing those files, point `FRANKEN_NODE_REPO`
at the checkout and `FRANKEN_NODE_ACORN_JS` at a local copy of Acorn
8.17.0's `dist/acorn.js`. The build tool uses Node and verifies the
parser's SHA-256 before loading it. It reads the application without
executing it. Only the generated file and franken-node are needed to run
this example.

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" \
  "$FRANKEN_NODE_ACORN_JS" report.cjs daily.cjs
franken-node run daily.cjs --policy balanced --frozen-modules --console-only
```

The linker prints a JSON manifest with the output SHA-256 and each
input's relative name and digest. The same input list is embedded in the
artifact. The run prints `333328333350000`. Use `--capture-replay --json`
in place of `--console-only` for signed replay. Build from a stable source
tree and choose a fresh output name each time. Rebuild when any input changes.

* Use literal relative `require` calls with explicit `.cjs` names under
  the entry directory. Each module runs on first use, shares its exports
  with later callers and retries initialization if it throws. Builtins
  such as `require('node:fs')` still load at runtime under the run policy.
  The linker reads even conditionally imported files. The engine can
  reject a missing permission while preparing the combined entry, before
  the program reaches the corresponding `require`.
* The linker accepts up to 256 files and 4 MiB of UTF-8 input. Normal
  entry parser, memory and instruction limits apply to the combined
  file. The wrapper code also consumes instructions.
* Keep symlinks, dynamic loading, loader introspection and paths derived
  from `__dirname` or `__filename` under the ordinary loader. Package
  imports also need the ordinary loader, with one exception for
  [command entries](#running-an-existing-commonjs-command-with-several-argument-lists).
  The linker handles `exports` and
  `module.exports`, reserves identifiers beginning with `__frankenLink`
  and rejects unsupported wrapper references. Stack locations and the
  entry path in `process.argv` refer to the artifact.
* The linker calls module initializers directly when they do not use
  the wrapper's `this`. When the module reads `this`, even inside an
  arrow function, it receives the original exports object.

#### Keeping a numeric loop in the native evaluator

A helper call on every iteration can keep an otherwise simple calculation
in the general interpreter. For public numeric inputs, the linker's
`--inline-arithmetic` option can substitute the helper's expression at the
call site. This gives the engine a chance to evaluate the loop in groups
of iterations. The linker leaves the calculation itself to the runtime.

Save this example as `series.cjs` in an initialized project. It computes a
sum of squares with a running remainder.

```js
function series(length, divisor) {
  const n = +length, d = +divisor;
  const addSquare = (s, i) => (s + i * i) % d;
  let total = 0;
  for (let i = 0; i < n; ++i) total = addSquare(total, i);
  return total;
}
console.log(series(12000000, 1000003));
```

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --inline-arithmetic \
  "$FRANKEN_NODE_ACORN_JS" series.cjs calculate.cjs
franken-node run calculate.cjs --runtime franken-engine --console-only
```

The manifest reports `"inlined":1` and the program prints `983797`.
The helper keeps its original closure. The generated code copies the
immutable value of `d` into a local constant before the loop so the
worker can use it without reading the closure on each iteration. The
loop computes the same expression in the same order. The worker decides
at runtime whether the values fit a fast path.

The linker looks in one block for a `const` arrow or anonymous function
with a single arithmetic return, a numeric `let` accumulator immediately
before a counted `for` loop and a single assignment in the loop. Arguments
must be numeric literals or known numeric bindings. A unary plus in an
initializer makes conversion explicit. The linker never adds one.
Getters, unknown coercions, reassigned helpers and calls with side effects
stay in the source. Check the manifest for the number of substitutions.

The entry can also call a helper from a local CommonJS file. For example,
put `exports.add = (s, i) => s + i * i;` in `math.cjs` and link this entry
with the same option.

```js
const math = require('./math.cjs');
let score = 0;
for (let i = 0; i < 1000; ++i) score = math.add(score, i);
console.log(score);
```

The dependency must export just one function through `exports.name` or
`module.exports`. Its arithmetic may use only parameters and numeric
literals. The import, numeric accumulator and loop must be consecutive
top-level statements. The linker keeps the actual load. It emits both
loops and uses the original call when the module is already cached or the
named property is inherited. The manifest counts these guarded sites
even when the original call runs. This optimization is disabled for
`--commands`.

Review the artifact as its own program. Function source text, call frames
and instruction counts can differ. The worker applies budgets and records
replay against the generated program. For short runs, process startup
and linking can cost more than the saved calls.

#### Skipping iterations in exact integer reductions

Use `--fold-reductions` for a long counted loop with one numeric result.
It works on a single invocation, including one whose inputs arrive at
runtime. For example, save this as `score.cjs` in an initialized project.

```js
function score(length, weight) {
  const n = +length, k = +weight;
  let total = 17;
  for (let i = 0; i < n; ++i) {
    total = (37 * total + i * (i + k) + 4) % 1000003;
  }
  return total;
}
console.log(score(12000000, 5));
```

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --fold-reductions \
  "$FRANKEN_NODE_ACORN_JS" score.cjs fast-score.cjs
franken-node run fast-score.cjs --runtime franken-engine --frozen-modules --console-only
# 623625
```

The linker looks for a `let` total immediately before a zero-based
`for` loop with a strict upper bound and unit increment. A plain sum
such as `total += (i + 1) * (i + 1)` uses a fixed number of operations.
An update of the form `total = (a * total + b * i * i + c * i + d) % m`
uses blocks of 1, 2, 4 and more iterations. Each block expresses its
result in terms of its starting index and total. Composing a block with
itself doubles the covered distance, so even twelve million iterations
need only 24 rounds. The linker accepts sums and products in different
groupings and reads coefficients from literals or immutable numeric
bindings in the same block.

The manifest reports how many loops have a guarded alternative in
`folded`. The program checks for nonnegative integers, a positive modulus
up to 33,554,432 for remainder updates and enough precision for every
intermediate result. When a check fails it runs the original loop.
Calls, getters and extra statements in the loop prevent folding. Link
once and measure both forms on representative inputs. For short runs,
loading the extra code can cost more than the saved iterations. The
instruction budget and signed replay cover the generated program.

#### Computing independent totals over one range

Save this as `metrics.cjs`. Each result depends on its own previous value
and the position in the range. Neither needs the other result.

```js
function metrics(length) {
  const n = +length;
  let a = 1, b = 2;
  for (let i = 0; i < n; ++i) {
    a = (37 * a + i) % 100003;
    b = (5 * b + i * i) % 777037;
  }
  console.log(a, b);
}
metrics(75000);
```

```bash
franken-node run metrics.cjs --runtime franken-engine --console-only
# 28670 348372
```

In the native evaluator, up to four independent integer results can share
one counted loop. The evaluator traces the operations that produce each
result backwards through the registers. Two totals may use the same
intermediate, such as `i * i`. An update like `b += a` introduces a
dependency and prevents independent evaluation. Every intermediate must
pass the range checks, even one whose value is later discarded. The final
iteration runs in the original order to restore the temporary registers.
The instruction budget covers the original loop.

For a separate deployment experiment, the CommonJS linker can give
each total its own loop. Use a fresh output filename.

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --split-reductions \
  "$FRANKEN_NODE_ACORN_JS" metrics.cjs separate.cjs
franken-node run separate.cjs --runtime franken-engine --console-only
# 28670 348372
```

The manifest reports `"split":1` for one distributed loop. This option
accepts two to four distinct numeric `let` bindings immediately before
a counted loop. Each statement updates one total using only that total,
the counter, numeric literals and known numeric constants. Calls, property
reads and cross-dependencies keep the loop together. When combining
options, put `--split-reductions` after `--inline-arithmetic`.

To fold each independent total where possible, use
`--split-reductions --fold-reductions`. For `metrics.cjs` the manifest
reports `"split":1` and `"folded":2`. Each total has its own precision
check. For example, a sum that requires rounding on each addition can
keep its loop while the other total uses a formula.

The separate loops repeat the counter increments and comparisons, so
the artifact can exhaust a budget that admits the original program.
Measure both forms with representative inputs. Short ranges can cost
more to link than they save in execution.

#### Summing periodic samples

Save this example as `samples.cjs`. It keeps separate sums of squares
for even and odd sample positions.

```js
function samples(length) {
  const n = +length;
  let even = 7, odd = 11;
  for (let i = 0; i < n; ++i) {
    if (i % 2 === 0) even = (even + i * i) % 1000003;
    else odd = (odd + i * i) % 700001;
  }
  console.log(even, odd);
}
samples(100001);
```

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --split-reductions \
  "$FRANKEN_NODE_ACORN_JS" samples.cjs sums.cjs
franken-node run sums.cjs --runtime franken-engine --frozen-modules --console-only
# 686509 655114
```

The linker emits one small function for each selected remainder. Its
loop counts by one and computes the original index once per sample.
The even loop visits 50,001 positions and the odd loop visits 50,000.
Each function receives its starting total, sample count and any numeric
constants it uses. This keeps the active values close together in the
evaluator's registers and removes the branch from the loop. The
generated program has its own instruction count, budget check and
replay record.

Start the counter at zero and use `i < n` with `++i` or `i++`. Use
`if (i % period === remainder)` with integer literals and a common
period of at least two. Up to four distinct remainders can each update
one independent total. You can omit positions entirely, such as taking
only positions 1 and 4 in each group of five. An `else` can cover the
last remaining position in one chain. For bounds outside the nonnegative
safe integers, the artifact runs the original loop. Short ranges and
simple additions can still be faster without linking.

With `--split-reductions --fold-reductions`, the linker also checks
each subsequence for an exact reduction. For odd squares it evaluates
the update at indices 1, 3 and 5 to recover the quadratic in the sample
number. A subsequence with fewer than three positions keeps its loop.
The outer range check still covers the entire original loop.

#### Computing overlapping subproblems once

Suppose a route can advance one block east, one block north or one
block diagonally. The number of routes to a corner depends on the
counts at three neighboring corners. A recursive implementation
visits some corners many times.

Save this example as `routes.cjs` in an initialized project.

```js
const routes = (east, north) => {
  if (east === 0 || north === 0) return 1;
  return routes(east - 1, north) + routes(east, north - 1)
       + routes(east - 1, north - 1);
};
console.log(routes(11, 12));
```

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --tabulate \
  "$FRANKEN_NODE_ACORN_JS" routes.cjs counted.cjs
franken-node run counted.cjs --runtime franken-engine --frozen-modules --console-only
# 103274625
```

The manifest reports `"tabulated":1`. The worker computes 156 counts
in row order, storing just one row and the preceding diagonal value.
Each invocation starts fresh. The linker never runs the application.

Use `--tabulate` for public numeric inputs. Put it last among the linker
options. The linker recognizes named function expressions, anonymous
functions or arrows assigned to a `const`, and top-level function
declarations whose name occurs only in direct calls elsewhere in the
file. Each needs one or two leading coordinates, a base case and at least
two distinct recursive steps. Extra numeric parameters such as a rate
or a modulus can follow the coordinates, up to four parameters in all.
Every recursive call must pass each extra parameter through unchanged
in the same position. The body can use a conditional expression or an
`if` with a direct return followed by a return. Both results must use
only numeric literals, parameters, arithmetic and proven recursive
calls in the step. The base case must cover every decrement. Captures,
property reads and other calls leave the function alone.

For one positive integer up to 4,095, the generated loop retains up to
eight earlier values. For two positive integers up to 127 each, a step
can subtract one from either or both coordinates. Other arguments take
the original body. The generated code keeps the order of arithmetic
within a result. It can evaluate unused cells, so measure sparse cases
and short inputs before deploying. Review, budget and replay the
generated file as its own program.

### Running an existing CommonJS command with several argument lists

Use `--commands` when you have a backlog of calls to the same synchronous
command. The entry can read `process.argv` and write to the console as
usual. It needs no exported function. The supervisor admits the program
once and records one receipt for the entire list.

Save this as `total.cjs` in an initialized project. It prints a label and
the sum of squares below a limit, reduced modulo a supplied number.

```js
const label = process.argv[2];
const limit = +process.argv[3];
const modulus = +process.argv[4];
let total = 0;
for (let i = 0; i < limit; ++i) total = (total + i * i) % modulus;
console.log(label, total);
```

Link the entry once using the pinned [Acorn parser](#shipping-local-commonjs-code-as-one-entry).
Give the artifact exactly one JSON argument. Each inner array holds
the strings you would put after the original entry's name.

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --commands \
  "$FRANKEN_NODE_ACORN_JS" total.cjs totals.cjs
FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE=true \
  franken-node run totals.cjs --runtime franken-engine --frozen-modules --console-only \
  -- '[["north","1000000","1000003"],["east","10","17"],["south","4","5"]]'
# north 999989
# east 13
# south 4
```

The driver validates all 1–256 argument arrays before starting the first
command. Strings cannot contain NUL. The executable and artifact path
occupy slots zero and one. Arguments are public and can appear in process
listings and replay captures. Each invocation gets its own argument
array, entry exports and cache of linked local modules. A local module
sees the same arguments as its caller.

Only direct `process.argv` reads are supported. Keep process aliases,
other process APIs, asynchronous work and global state out of these
commands. The entry may use literal bare module names such as `fs` or
`@scope/library`. The manifest lists these under `external`. The native
loader resolves them at the artifact's location under the normal import
policy. Deploy the artifact beside the entry to keep the same package
lookup. External packages and builtins are shared and receive no private
argument array. Use libraries that take their inputs explicitly.

Commands share one realm, effect ledger and execution budget. Output
appears in order without an extra separator. An uncaught exception stops
the list, and earlier effects may already have occurred. Use separate
launches for independent permissions, receipts or failure recovery. A
single short command usually costs less to run directly.

### Processing a batch in one supervised run

When related jobs share one policy and one trust boundary, the application
can process them together. The supervisor admits the program once, starts
one worker and issues a single run receipt. All jobs share the same heap,
time limit and instruction budget. Use separate runs when jobs need
independent state, failure handling or receipts.

For example, save this as `ranges.cjs`. Each triple gives an inclusive
start, exclusive end and positive modulus. The program returns the sum
of squares modulo that number for each range in input order.

```js
function sumSquares(start, stop, modulus) {
  let total = 0;
  for (let i = start; i < stop; ++i) total = (total + i * i) % modulus;
  return total;
}

const ranges = JSON.parse(process.argv[2]);
if (!Array.isArray(ranges) || ranges.length > 32) throw new RangeError('batch');
const sums = [];
for (const range of ranges) {
  if (!Array.isArray(range) || range.length !== 3 ||
      !range.every(Number.isSafeInteger) || range[0] < 0 ||
      range[1] < range[0] || range[1] > 2000000 ||
      range[2] < 1 || range[2] > 2147483647) throw new RangeError('range');
  sums.push(sumSquares(range[0], range[1], range[2]));
}
console.log(JSON.stringify(sums));
```

In an initialized project, allow this invocation to read its arguments.
Use public inputs because arguments can appear in process listings and
replay captures.

```bash
FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE=true \
  franken-node run ranges.cjs --policy balanced --frozen-modules --console-only \
  -- '[[37,980789,677],[23490,1009898,2027],[34281,984326,733]]'
```

The output is `[543,1284,180]`. An invalid range stops the whole run
before the program prints any results. For an auditable run, replace
`--console-only` with `--capture-replay --json`.

### Sharing a launch across concurrent Python calls

When several callers have work ready at once, the
[asyncio client](scripts/supervised_calls.py) can send their requests to
one JavaScript function in a single supervised run. This saves the cost of
starting a worker and issuing a receipt for each request. It helps most
with a backlog of CPU work. A lone request still pays for a full launch.

In an initialized project, save this synchronous CommonJS export as
`rolling.cjs`. Each call weights earlier terms by a power of `factor`.

```js
module.exports = function rolling(job) {
  let value = job.seed;
  const n = job.length, factor = job.factor, modulus = job.modulus;
  for (let i = 0; i < n; ++i) value = (value * factor + i * i) % modulus;
  return value;
};
```

Build the entry once using the [offline linker](#shipping-local-commonjs-code-as-one-entry).
The export takes one JSON value and returns a JSON value. Reserve the
console for the generated driver. The client leaves process permissions
to the operator. Grant access to arguments only for **public inputs**.
Other processes and replay captures may see the entire batch.

Save this as `run_jobs.py` and use Python 3.11 or later.

```python
import asyncio
from scripts.supervised_calls import SupervisedCalls

async def main():
    async with SupervisedCalls(".", "calls.cjs") as calls:
        jobs = [
            dict(seed=11, length=1000000, factor=6, modulus=17370),
            dict(seed=11, length=1000010, factor=83, modulus=777037),
        ]
        results = await asyncio.gather(*(calls.submit(job) for job in jobs))
        print([r.value for r in results])  # [3921, 400469]
        print(results[0].receipt_path)

asyncio.run(main())
```

```bash
node "$FRANKEN_NODE_REPO/scripts/link_commonjs.cjs" --calls \
  "$FRANKEN_NODE_ACORN_JS" rolling.cjs calls.cjs
PYTHONPATH="$FRANKEN_NODE_REPO" FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE=true \
  python3 run_jobs.py
```

`submit` snapshots its input immediately. Submit before awaiting to let
calls share a run. The client starts work on the next event-loop turn,
then collects arrivals while each run finishes. It splits the queue at
`batch_size` (default 64, range 1–256) or 64 KiB of UTF-8 argument data.
It raises `asyncio.QueueFull` at 256 waiting calls. Each result includes
its zero-based `index`, the batch `size` and the shared `receipt_path`.
Use `capture_replay=True` to capture a whole run for replay.

To require the same reviewed application on every launch, pass
`graph_hash` with the approved `input_hash` from
`franken-node verify source-graph . calls.cjs --json`. This hash covers
the graph. The linker's SHA-256 covers only the artifact bytes.

Keep one client per trust boundary. Calls in a run execute in order and
share module state, permissions and resource limits. A thrown exception,
an asynchronous return or malformed output fails the entire batch with
`CallError`. Prior effects may already have happened. The client never
retries a failed batch. Cancelling a waiter abandons its answer and leaves
the submitted work in order. Exiting the context drains accepted work.
If the supervisor dies by signal or exceeds the client's outer timeout
(six minutes by default), the client stops and refuses queued work.
Check the run outcome before submitting those inputs again.

### Keeping a CommonJS module loaded between dependent calls

When the next input depends on the previous answer, a batch cannot
collect both in advance. [`ResidentCalls`](scripts/supervised_calls.py)
keeps one standalone `frankenctl` process open. The module loads once
and its exports share a heap, module state and timers.

Use this interface for a reviewed program with public arguments in
one trust domain. **It runs outside the franken-node supervisor.** It
does not apply project admission policy or issue product receipts.
Use [`SupervisedCalls`](#sharing-a-launch-across-concurrent-python-calls)
when those guarantees are required.

Save this module as `score.cjs`. Its second call will use the first
call's result as its starting value.

```js
exports.score = function (seed, count, modulus) {
  let total = seed;
  for (let i = 0; i < count; ++i) total = (total + i * i) % modulus;
  return total;
};
```

Run the following with Python 3.11 or later, the repository on
`PYTHONPATH` and the sibling engine's `frankenctl` on `PATH`. Choose a
fresh output directory for each session.

```python
import asyncio
from scripts.supervised_calls import ResidentCalls

async def main():
    async with ResidentCalls("score.cjs", "score-run") as calls:
        first = await calls.call("score", 7, 1000000, 1000003, budget=10000000)
        second = await calls.call("score", first, 960173, 700001, budget=10000000)
    print(first, second)  # 999996 526625

asyncio.run(main())
```

Calls execute one at a time. Return one JSON value and keep the console
quiet. Each call defaults to 100,000 instructions and a 30-second
timeout. The client accepts up to 64 KiB per request, 4 MiB of requests
and 4,096 calls per session. A timeout, cancellation in flight, exception
or invalid reply ends the session without retrying the call.

The client checks the chain of requests and replies as they arrive.
Treat results as provisional until the context exits with
`calls.completed` true. At that point the client has matched the chain
and every request against `score-run/report.json`. To re-execute the
session with its accompanying public trust snapshot, run

```bash
frankenctl replay run --trace score-run/report.json --mode strict \
  --trust-snapshot score-run/trust.json \
  --expected-trust-digest "$(jq -r .evidence_trust_snapshot_digest score-run/report.json)"
```

This checks local reproducibility. For independent verification, obtain
the expected trust digest from a trusted source outside the report.

### Live runtime benchmarks

On Linux, `bench run` executes the current `franken-node` binary, Node.js
and Bun against the same built-in JavaScript workload. Every measured
round contains all three runtimes in a seeded shuffled order. The native
workspace is initialized once before timing, and native runs explicitly
select `franken-engine` with the balanced policy. Each sample measures the
complete process invocation, including startup and the product's normal
policy and receipt work.

```bash
# Require all three real runtimes; Node.js and Bun are discovered on PATH.
franken-node bench run --scenario runtime-startup \
    --samples 20 --warmups 2 --output bench.json --json

# Compare an identical array/reduce workload with explicit reference binaries.
franken-node bench run --scenario json-array-reduce \
    --node-bin /usr/bin/node --bun-bin /opt/bun/bin/bun \
    --samples 30 --seed 42 --timeout-ms 10000 --budget-ms 300000 --json

# Run the deterministic fixture suite without measuring live runtimes.
franken-node bench run --scenario secure-extension-heavy --fixture-mode --json
```

Live runs require three distinct executable identities and successful
invocations with exact expected stdout. Missing runtimes, aliased binaries,
output mismatch, nonzero exit, output overflow or timeout fail the campaign;
they never produce a synthetic replacement score. Runtime initialization,
version checks and measured runs share a total time budget. The default
per-invocation timeout is 10 seconds and the campaign budget is 5 minutes.
`--samples` accepts 3–4096, `--warmups` accepts 0–128,
`--timeout-ms` accepts 1–300000, and `--budget-ms` accepts 1–3600000.
The built-in workloads exercise startup and a small pure JavaScript program;
they do not measure the full compatibility corpus, migration throughput or
compromise resistance.

The `franken-node/triad-benchmark/v2` report retains raw timings, runtime
identity and invocation evidence, p50/p95/p99 estimates, and paired
comparisons. An unavailable finite quantile confidence bound is `null`;
small sample sets cannot establish a bounded p99 tail interval. Stderr
evidence is retained separately and is not a claim of cross-runtime stderr
parity.

Reports carry a SHA256 `provenance_hash`, not an Ed25519 signature.
A verifier can recompute the hash over the report body; independently
authenticating the producer or asserting a headline performance advantage
requires additional evidence. Fixture reports remain explicitly labeled
`fixture_only` and are not live runtime measurements.

### Comparing a command with Node and Bun

The [six-workload runner](scripts/bench_runtime_vs_node.py) measures
separate process launches. Start at the repository root with three
distinct executables on `PATH`. Use the same policy for each comparison.

```bash
out="$(mktemp -d)"
python3 scripts/bench_runtime_vs_node.py \
  --bin "$(command -v franken-node)" --node "$(command -v node)" \
  --bun "$(command -v bun)" --require-bun --policy balanced \
  --warmup 5 --runs 30 --out "$out/timings.json"
jq -r '.workloads | to_entries[] | [.key, .value.verdict,
  .value.franken_median_ms, .value.node_median_ms, .value.bun_median_ms,
  .value.franken_vs_bun_median_ratio] | @tsv' "$out/timings.json"
```

| Workload | What the program does | Useful comparison |
|---|---|---|
| `hello` | Prints one line | Startup, admission and finalization |
| `json_roundtrip` | Repeatedly serializes and parses 2,000 records | Object allocation, string handling and JSON processing |
| `compute_loop` | Accumulates a modular sum over a million iterations | Arithmetic and interpreter dispatch |
| `fs_read` | Loads `fs` and reads a 1 MiB UTF-8 file | Builtin compilation, filesystem effects and decoding |
| `require_pkg` | Loads a local package and computes a checksum | CommonJS resolution and execution |
| `loopback_http` | Gets a response from a local server | Network admission, callbacks and response handling |

The first launch for each workload has its own `cold_start_ms` in
`runtimes`. Operating-system caches may already be warm. Each workload's
`sampling_order` records the runtime order for the first launch, warmups
and measured rounds. The runner compares exact stdout bytes and requires
successful exits. A failed warmup or measured attempt identifies the
runtime, phase, iteration and completed sample counts. An invalid workload
receives no speed ratio.

Read `franken_vs_bun_median_ratio` as native time divided by Bun time.
A value of 1.5 means a command took 50% longer than Bun at the median.
Check `franken_vs_bun_ratio_ci95` to see how tightly the samples constrain
that estimate. The HC-003 verdict uses the upper end of the **Node**
median-ratio bootstrap interval, with a ceiling of 1.10 on every workload.
The runner writes the report even when the ratio fails and returns exit
code 1 in that case. An execution or provenance error can return 2.

To require a speed advantage over Bun, use `--require-faster-than-bun`.
The runner interleaves all three binaries and collects at least 368
measured launches per runtime per workload for the p99 interval. The
upper bound of the 95% median-ratio interval against Bun must be strictly
below 1.0 on **all six workloads**. Check both `bun_verdict` and the
top-level HC-003 `verdict`. Both must pass for exit 0.

```bash
set -o pipefail
out="$(mktemp -d)"
python3 scripts/bench_runtime_vs_node.py \
  --bin "$(command -v franken-node)" --node "$(command -v node)" \
  --bun "$(command -v bun)" --require-faster-than-bun --policy balanced \
  --warmup 5 --runs 400 --out "$out/comparison.json" --json |
  jq '{verdict, bun_verdict, detail, intervals: (.workloads // {} |
    map_values(.franken_vs_bun_ratio_ci95))}'
```

For a slow `fs_read`, add `--include-load-controls` to the 30-run example.
After the six scored workloads, the runner uses a fresh workspace for
eight diagnostic programs with live Node and Bun. Compare `plain` and
`string_only` with `path_only`, `fs_only` and `node_fs_only` to isolate
the cost of loading a builtin. Then compare one 8,191-byte read, one
1 MiB read and eight 1 MiB reads. These results live in
`load_controls.workloads`. They contribute to neither speed verdict.
An incomplete or invalid set of controls returns exit 2.

For a slow `json_roundtrip`, run the engine's replay checks from the
sibling `franken_engine` checkout with a matching release build.

```bash
out="$(mktemp -d)"
FRANKENCTL_BIN="$PWD/target/release/frankenctl" \
  python3 -m scripts.e2e.json_parse_replay --out "$out/json"
```

In `json/events.jsonl`, compare `live-trees-1400` and `live-trees-34000`.
Both programs keep the same objects alive while allocating different
amounts of temporary data. In watched mode, `watch_hits` counts eligible
lookups and `copied_trees` counts finished copies. Expect two of each
in both programs. These checks isolate the engine. Use the six-workload
runner above for end-to-end timings.

On Linux, a separate launcher measures each invocation from process
creation through `wait4`. Under each runtime, compare `cold_maxrss_kb`
with `cold_launcher_rss_kb` and pair `rss_kb.samples_kb` with
`rss_kb.launcher_samples_kb` by index. If a peak is at or below the
launcher's own high-water mark, treat it as an upper bound on the
runtime's peak resident memory.

Compare the executable hashes and both compiled source revisions in
`host` before comparing reports. The runner probes the product binary
in an empty directory and checks executable hashes again after timing.
`--franken-engine-commit` asserts the revision you expect to measure.
A conflicting pin stops the measurement. The script can sign its
report with the temporary workspace's receipt key or a caller-supplied
`--signing-key`. Trust in the signer requires an independently known key.

### Measuring startup code placement on Linux

A supervised run loads the executable twice. The supervisor admits the
session, then a separate worker runs the guest. On Linux GNU with ELF lld,
you can place code used by both processes together at link time. The
default build uses the linker's normal order.

Use Linux perf, GNU nm and readelf with a symbolized `release-perf`
binary. Record one successful run per file, using short, representative
commands in an initialized project.
Keep a different application for evaluation. For example, from the
repository root with `app` as the project directory, set `bin` to the
absolute path of the training executable and run

```bash
profiles="$(mktemp -d)"
record_launch() {
  (cd app && perf record -q -e 'cycles/period=10007/u' \
    -e 'page-faults/period=1/u' -d -o "$profiles/$1.data" -- \
    "$bin" run "$2" --policy balanced --console-only)
}
record_launch tally tally.cjs
record_launch report report.cjs
record_launch before read-file.cjs
python3 scripts/profile_startup_layout.py --binary "$bin" \
  --out startup.order "$profiles/tally.data" "$profiles/report.data"
python3 scripts/profile_startup_layout.py --binary "$bin" \
  --inspect startup.order "$profiles/before.data"
```

Train before replacing or moving the executable. The reader matches
the recorded path and ELF build ID. Each process votes once per Rust
function. Functions seen in more processes come first, with ties decided
by their first observed positions. Keep the recordings private. The order
file contains only source revisions and symbol names.

Use the same compiler, features, linker and profile for both builds.
Make the order file available at the build host's workspace root.
The build checks the node and engine revisions and passes the order
only to the `franken-node` binary.

```bash
RCH_ENV_ALLOWLIST=FRANKEN_NODE_STARTUP_ORDER \
  FRANKEN_NODE_STARTUP_ORDER=startup.order \
  rch exec -- cargo build --locked --profile release-perf -p frankenengine-node --bin franken-node
```

Set `bin` to the candidate, run `record_launch after read-file.cjs` and
inspect `"$profiles/after.data"` with the same order file. Under `placement`,
compare the count of matched symbols, the pages containing their entry
points and the number of backward address steps in the requested order.
The reader checks the symbol table independently of sampling. A tighter
layout can itself generate fewer page faults and fewer observed functions.
Check the per-process sample counts for workload coverage. Measure actual
latency with the six-workload comparison above, outside `perf`, with
live Bun and Node in both runs. Unset `FRANKEN_NODE_STARTUP_ORDER` for
the default layout.

### Comparing complete applications

The [installed application runner](scripts/bench_installed_apps.py) launches
the published CLIs for Acorn, Babel's parser, Esprima, js-yaml, Semver,
markdown-it, TypeScript and uuid. Inputs include Commander's source, the js-yaml
loader, a full workflow document, every package version in Cargo.lock, this
README, a TypeScript SDK source file and the project's URL. Each runtime gets
private on-disk state, read-only package and input mounts, and a network
namespace with no external connection. No package installation happens
during the run.

Use Linux with bubblewrap, Python 3.11 or later and Python cryptography.
Supply the exact unpacked trees listed in the script's `PINS` under
`--packages` as `name@version` directories, or use the installed Bun cache
layout. The `--modules` directory also supplies js-yaml 4.1.1 and
`@oh-my-pi/pi-ai` 18.22.2 for their source files.

```bash
out="$(mktemp -d)"
python3 scripts/bench_installed_apps.py --bin "$(command -v franken-node)" \
  --packages "$HOME/.bun/install/cache" --modules "$HOME/.bun/install/global/node_modules" \
  --out-dir "$out/default"
```

Default mode checks one fresh launch per application. For a separate run
with 131,072 parser tokens and 256 MiB of engine memory, add
`--large-inputs --warmup 5 --runs 30` and use a new output directory.
Keep both reports. `report.json` retains failed applications and the process
diagnostics. Only successful runs with identical output, empty stderr and
verified native ledger signatures receive timing ratios. The uuid CLI loads
an ES module graph and emits a single UUID, so its timings include little
output processing. Python independently checks the version 5 result.
The report includes the signed module and route counts for each successful
application. An invalid application makes the command exit 1.
The directory contains private signing
keys, so share only the reviewed report.

---

## Reproduction Playbook

The claims in this README are reproducible. Substitute your own project
paths and trust anchors where indicated.

```bash
# Default Bun+franken dyad (not the L1 Node spec; matching only Bun stays fail)
franken-node verify lockstep ./my-app \
    --runtimes bun,franken-node \
    --emit-fixtures
# When node is real Node.js, Node is the spec:
# franken-node verify lockstep ./my-app --runtimes node,bun,franken-node --emit-fixtures

# Reproduce a live three-runtime benchmark report (requires Node.js and Bun)
franken-node bench run --scenario json-array-reduce --output bench.json
# Recompute the SHA256 provenance_hash over the report body (tamper-evident
# content hash, not an Ed25519-signed SDK attestation).

# Reproduce an incident bundle and replay verdict
franken-node incident bundle --id INC-2026-0007 \
    --evidence-path ./incidents/INC-2026-0007/evidence.v1.json \
    --verify
franken-node incident replay --bundle ./INC-2026-0007.fnbundle \
    --trusted-public-key ./keys/replay-trust-anchor.pub

# Reproduce a registry publish + verify cycle
franken-node registry publish ./dist/plugin.tgz \
    --version 1.2.3 \
    --signing-key .franken-node/keys/publisher.ed25519 --json > publish.json
extension_id=$(python3 -c 'import json; print(json.load(open("publish.json"))["extension_id"])')
franken-node registry verify "$extension_id" --json

# Reproduce the doctor activation telemetry (checked-in fixture)
franken-node doctor --verbose --json \
    --policy-activation-input ./fixtures/policy_activation/doctor_policy_activation_pass.json

# Reproduce a counterfactual diff
franken-node incident counterfactual --bundle ./INC-2026-0007.fnbundle \
    --trusted-public-key ./keys/replay-trust-anchor.pub \
    --policy strict --json
```

Run `python3 scripts/reproduce.py --dry-run --json` to check the eight
[headline claim mappings and tracked inputs](docs/headline_claims.toml)
offline. The [reproduction playbook](docs/reproduction_playbook.md) shows
how to run a single procedure or a full campaign in a fresh directory.
The v3 report distinguishes a successful procedure from evidence for its claim.
Set `FRANKEN_NODE_BIN` to the build under test. HC-001 runs the full
compatibility corpus with Node and Bun. HC-002 exercises signed admission
and revocation. HC-004 checks a real migration and rollback. The runner
uses private project directories and retains redacted observations.

---

## Reference Documentation Index

Beyond the README, the most-used reference documents under
[`docs/`](docs/) are:

| Document | Purpose |
|---|---|
| [`PRODUCT_CHARTER.md`](docs/PRODUCT_CHARTER.md) | What franken_node is, what it isn't, governance, and decision rules |
| [`ENGINE_SPLIT_CONTRACT.md`](docs/ENGINE_SPLIT_CONTRACT.md) | Hard boundary between franken_node and franken_engine |
| [`ARCHITECTURE_OVERVIEW.md`](docs/ARCHITECTURE_OVERVIEW.md) | Diagrammatic and prose architecture |
| [`CAPABILITY_OWNERSHIP_REGISTRY.md`](docs/CAPABILITY_OWNERSHIP_REGISTRY.md) | Which crate owns which capability |
| [`DUAL_ORACLE_CLOSE_CONDITION.md`](docs/DUAL_ORACLE_CLOSE_CONDITION.md) | Three-oracle ship gate |
| [`COMPATIBILITY_BANDS.md`](docs/COMPATIBILITY_BANDS.md) | Behavior bands across compatibility modes |
| [`L1_LOCKSTEP_RUNNER.md`](docs/L1_LOCKSTEP_RUNNER.md) | Reference for the lockstep oracle |
| [`L2_ENGINE_BOUNDARY_ORACLE.md`](docs/L2_ENGINE_BOUNDARY_ORACLE.md) | Reference for the engine-boundary oracle |
| [`COMPATIBILITY_MODE_POLICY.md`](docs/COMPATIBILITY_MODE_POLICY.md) | How modes map to runtime behavior |
| [`reproduction_playbook.md`](docs/reproduction_playbook.md) | How to reproduce headline claims |
| [`COMMIT_STANDARDS.md`](docs/COMMIT_STANDARDS.md) | Commit message standards for this repo |
| [`runbooks/README.md`](docs/runbooks/README.md) | Index of operational runbooks |
| [`specs/`](docs/specs/) | 100+ contract specifications, one per gate/protocol |
| [`adr/`](docs/adr/) | Architecture decision records |
| [`planning/`](docs/planning/) | Relocated MODE_OUTPUT reports under `docs/planning/modes/` |
| [`progress/`](docs/progress/) | Relocated BD implementation memos (`BD_IWA3Z`, `BD_P9MPD5`, `BD_P9MPD7`, `BD_SH95A`) |

Spec documents are part of the product contract: changes there must
land alongside the corresponding `scripts/check_<gate>.py` and
`.github/workflows/<gate>.yml` changes.

---

## Common Pitfalls

Things operators wish they had known on day one:

1. **The engine-split contract is enforced.** Building from source
   without the sibling `franken_engine` checkout will fail at link
   time. Use the one-line installer unless you specifically need source
   builds.
2. **`legacy-risky` is a migration aid, not a long-term mode.** It
   relaxes revocation freshness, provenance, and signature gates so a
   legacy codebase can adopt incrementally. Leaving it in production
   defeats the trust-native premise.
3. **`incident replay` will refuse without a trust anchor.** There are
   no built-in trust roots. `--trusted-public-key <path>` or
   `--key-dir <dir>` is mandatory; if you've never set one, that is
   itself the answer to "why won't replay run?"
4. **`registry publish` requires both `--version` and `--signing-key`.**
   There is no implicit version (it would defeat reproducibility), and
   there is no anonymous publish path.
5. **Develop on `main`.** Follow the [repository instructions](AGENTS.md)
   to keep the legacy URL mirror synchronized after pushing.
6. **`br sync --flush-only` never runs git.** Beads stays non-invasive
   about VCS by design. After `br sync --flush-only` you must
   `git add .beads/` and commit manually.
7. **Bare `bv` launches an interactive TUI.** In automated agent
   sessions or CI, use the robot flags (`bv --robot-plan`,
   `bv --robot-priority`, `bv --robot-insights`) instead.
8. **Cargo work goes through `rch exec`.** Local builds storm a shared
   machine when many agents run simultaneously. `rch` fails open if
   workers are unavailable, so you can always fall back to local
   `cargo` when alone.
9. **The doctor's output is the diagnostic.** Before opening a ticket,
   run `franken-node doctor --verbose --json` and attach the result.
10. **Signed artifacts trump local caches.** When trust state and a
    signed artifact disagree, the runtime trusts the artifact and
    refreshes the cache, not the other way around.

---

## Verifier SDK

The crate `frankenengine-verifier-sdk` (at
[`sdk/verifier/`](sdk/verifier/)) is a small, deliberately stable Rust
API for independent third-party verification. It re-implements the
verification side of the protocol so that a verifier does not need to
trust, or even depend on, the main `frankenengine-node` crate. It builds
and tests on stable Rust from `sdk/verifier/` alone, with no workspace and
no franken-node crates: `cargo test --manifest-path sdk/verifier/Cargo.toml`.
The standalone workflow checks this (`verifier-sdk-standalone.yml`); a
configured workflow is not evidence that hosted Actions are enabled or green.

What it exposes:

- `incident_bundle`: `verify_incident_bundle(bytes, &trusted_signer)`
  independently verifies a `.fnbundle` produced by `franken-node incident
  bundle`. It re-derives the integrity and decision-sequence hashes, rejects
  unsigned fields, and checks the Ed25519 signature under the verifier's own
  anchor.
- `publisher_source`: `verify_publisher_source(manifest_bytes, signature,
  capsule_bytes, &trusted_publisher)` authenticates an exact publisher-signed
  registration and its FNSGCAP1 source capsule. It checks every captured file
  digest and returns source-free identity, capsule counts, and any signed
  execution ceilings. `verify_publisher_source_input` accepts the portable
  transport used by the CLI and language clients. This verification requires
  no product or engine installation.
- `bundle`: the SDK's own `ReplayBundle` byte-stream format (`serialize`,
  `deserialize`, `hash`, `integrity_hash`, `seal`, `sign_bundle`,
  `verify_ed25519_signature`, `verify_signed_bundle`, `verify`). This is a
  separate format from the CLI's `.fnbundle`; use `incident_bundle` for CLI
  output. `bundle::verify` checks integrity only (`integrity_hash`, an unkeyed
  digest; schema `vsdk-replay-bundle-v2.0` carries no "signature" field).
  Authenticity requires `verify_signed_bundle` with a trusted key.
- `capsule`: verify a replay capsule, including schema-version checks
  and side-effect declaration matching.
- `counterfactual`: verify signed counterfactual receipts (it does not
  re-run incidents).
- `honesty_manifest`: independently re-verify the README's headline
  claims. `verify_honesty_manifest` recomputes every claim from the
  committed per-source census, checks each `evidence_digest` and the
  `corpus_digest`, and verifies the manifest's Ed25519 signature against
  the pinned harness key (or an operator-supplied trust anchor) — failing
  closed on any tampered count, value, or signature byte. See
  [Honesty Manifest](#honesty-manifest).
- A top-level `VerifierSdk` plus the `create_verifier_sdk(identity)`
  helper. `VerifierSdk` exposes `verify_claim`, `verify_migration_artifact`,
  `verify_trust_state`, `verify_signed_migration_artifact`,
  `verify_signed_trust_state`, `verify_workflow_execution`,
  `validate_bundle`, `append_transparency_log`, `execute_workflow`,
  `create_session`, `record_session_step`, and `seal_session`.
- Stable result types: `VerificationVerdict`, `VerificationOperation`,
  `ValidationWorkflow`, `TransparencyLogEntry`, `AssertionResult`,
  `VerificationResult`, `SessionStep`, `VerificationSession`,
  `VerifierSdkError`.

The SDK is what a regulator, an auditor, or a research team uses to
validate franken-node's public claims. Its conformance is asserted by
`tests/conformance/verifier_sdk_capsule_replay.rs` and
`tests/conformance/verifier_session_monotonic.rs`.

Python and JS/TypeScript auditors can use the same independent Rust verifier
through its offline executable. Install it with Cargo from the SDK directory
in a standalone distribution (or use `--path sdk/verifier` in this checkout):

```bash
cargo install --path . --bin franken-verifier
franken-verifier verify --format incident-bundle \
  --trusted-key-hex "$AUDITOR_PUBLIC_KEY_HEX" < incident.fnbundle
```

Distribute the executable together with
`bindings/python/franken_verifier.py`,
`bindings/javascript/franken_verifier.mjs` and its adjacent
`franken_verifier.d.mts`. The executable and public anchor must come from
sources the auditor trusts independently of the artifact. No producer
service, product/engine checkout, private signing key, Python package or JS
package installation is required. Python requires 3.10 or later; JavaScript
requires Node 18 or later. Running `.mts` directly additionally requires a
Node version with built-in TypeScript stripping; the consumer test uses Node
26. Both interfaces share the Rust cryptographic implementation; they are
separate language interfaces, not independent cryptographic implementations.

```python
from pathlib import Path
from franken_verifier import verify_artifact, VerifierError

result = verify_artifact(
    Path("incident.fnbundle").read_bytes(),
    auditor_public_key_hex,
    verifier="/trusted/bin/franken-verifier",
)
print(result["scope"], result["facts"]["incident_id"])
```

```javascript
import { readFileSync } from "node:fs";
import { verifyArtifact, VerifierError } from "./franken_verifier.mjs";

const result = await verifyArtifact(
  readFileSync("incident.fnbundle"), auditorPublicKeyHex,
  { verifier: "/trusted/bin/franken-verifier", timeoutMs: 10_000 },
);
console.log(result.scope, result.facts.incident_id);
```

Pass original bytes, without decoding/re-encoding the artifact in Python or
JavaScript. Results bind `artifact_sha256` to those exact input bytes. The
versioned response is `franken-verifier-cli/v1`; errors throw `VerifierError`
with a stable `code` and optional process exit/status diagnostics. The CLI
exits 0 only for authenticated evidence, 1 for refusal and 2 for usage/I/O
errors. Inputs default to a 64 MiB ceiling, with smaller format-specific limits;
native-session forensics v3 supports up to 96 MiB. JSON nesting uses the Rust decoder's
128-level limit, responses are bounded to 64 KiB, and callers can set a
timeout up to 120 seconds (default 10 seconds). The executable is trusted
code, not a sandbox for running arbitrary verifier programs.

| Explicit format | Authenticated scope | Signature input |
|---|---|---|
| `incident-bundle` (default in bindings) | `authenticated_recorded_incident`: signed recorded events, hashes and bounded native-capture metadata | Embedded Ed25519 signature checked under the caller's anchor |
| `native-session-forensics` | `authenticated_supervisor_observations`: original admission, retained journal, optional outcome and v3 source capsule, preserving pending/interrupted states | Original product-root signatures under an independently enrolled key; optional retained session/admission identity pins |
| `native-session-cold-archive` | `authenticated_archived_supervisor_observations`: signed compaction-time observations and independently recomputed ordered Merkle population; v2 also authenticates each retained original runtime identity | Product-root archive and v2 identity signatures; optional retained population root via `expected_archive_root_sha256`, `expectedArchiveRootSha256` or `--expected-archive-root-sha256` |
| `native-session-drain-archive` | `authenticated_historical_released_drains`: retained original signed census and terminal observation for every archived released drain | Product-root envelope, original census and original terminal signatures; optional exact-byte pin via `expected_drain_archive_sha256`, `expectedDrainArchiveSha256` or `--expected-drain-archive-sha256` |
| `capsule` | `authenticated_capsule_content`: independently re-derived signed payload/input hash | Signed SDK capsule JSON with strict fields |
| `signed-bundle` | `authenticated_sdk_replay_bundle`: the distinct canonical SDK bundle format | Required detached `signature_hex` (Python), `signatureHex` (JS) or `--signature-hex` (CLI) |
| `signed-session` | `authenticated_verification_session`: a sealed verification session's ordered steps and recorded verdict | Embedded Ed25519 signature checked under the caller's independent verifier key |
| `resolution-receipt` | `authenticated_resolution_decision`: signed package admission or rejection, profile, capability-budget mode and module-graph commitment | Embedded Ed25519 signature checked under the caller's resolver-authority key |
| `publisher-source` | `authenticated_publisher_source_content`: publisher-signed registration, source-capsule byte integrity, and declared execution ceilings | Required detached registration `signature_hex` (Python), `signatureHex` (JS) or `--signature-hex` (CLI), checked under the caller's publisher key |
| `publisher-source-trust` | `authenticated_publisher_source_trust`: authenticated source, fresh signed revocations, and optional signed version lineage | Publisher signature, independent revocation/provenance authorities, evaluation time, and maximum revocation age |

For incident bundles with retained native sources, Python `graph_report`,
JavaScript/TypeScript `graphReport`, and CLI `--graph-report` independently bind
a source-graph report to the authenticated capture. The clients also pin the
exact caller-read report bytes. This preserves the selected origin scope and
does not certify resolver semantics or guest execution. See
[incident graph verification](sdk/verifier/RUN_ORIGIN.md#independently-recompute-an-incidents-source-graph).

The Rust API and CLI also verify graph reports for pending and interrupted
native-session exports. Cold archives are supported across Rust, CLI and all
three language clients, with explicit bounds and false original-receipt,
replay, quiescence and historical-completeness claims. See
[native-session and cold-archive verification](sdk/verifier/NATIVE_SESSION_FORENSICS.md).

To authenticate a sealed session exported by
`VerifierSdk::export_signed_session`, supply the verifier's independently
trusted public key:

```bash
franken-verifier verify --format signed-session \
  --trusted-key-hex "$TRUSTED_VERIFIER_PUBLIC_KEY_HEX" < signed-session.json
```

Use `format="signed-session"` in Python or `format: "signed-session"` in
JavaScript/TypeScript. The result returns `session_id`, `verifier_identity`,
`created_at`, `final_verdict`, `step_count`, `transcript_hash` and the
signer's public key. Consumers must inspect `facts.final_verdict`: an authentic
failed session returns `verdict: "verified"` with `final_verdict: "fail"`;
an authentic empty session returns `final_verdict: "inconclusive"`.

The CLI checks the schema, caller-selected signer, ordered step indices,
transcript hash, recorded verdict consistency and Ed25519 signature. It rejects
unknown fields, duplicate JSON keys, malformed metadata and more than 1,024
steps. Only the bounded summary crosses the response boundary; individual
artifact bindings and step timestamps are omitted. This authenticates the
signer's recorded decisions. It does not re-execute their underlying checks,
independently verify the private keyed step tags, or establish current
revocation status.

To audit a module-resolution decision, supply the independently trusted
resolver key and the original canonical signed receipt:

```bash
franken-verifier verify --format resolution-receipt \
  --trusted-key-hex "$TRUSTED_RESOLVER_PUBLIC_KEY_HEX" < resolution-receipt.json
```

Use `format="resolution-receipt"` in Python or
`format: "resolution-receipt"` in JavaScript/TypeScript. The result includes
`facts.decision`, `selected_version`, `module_graph_hash`, `policy_profile`,
`capability_budget_mode`, the signed receipt hash and signer identity. A valid
signed rejection has `verdict: "verified"`, `decision: "reject"` and
`selected_version: null`: the signature is authentic and the package remains
rejected. Candidate paths, registry URLs, evidence references and private
decision rationale are not returned. This authenticates the recorded resolver
decision; it does not load packages, grant execution authority or establish
current revocation status.

To audit a publisher-approved source capsule before deployment, pass the exact
signed registration bytes and raw capsule bytes in this transport:

```json
{
  "schema_version": "franken-verifier/publisher-source-input/v1",
  "manifest_base64": "<base64 of the exact signed registration bytes>",
  "capsule_base64": "<base64 of the raw FNSGCAP1 capsule>"
}
```

The existing `registry publish` envelope retains the registration in
`manifest_bytes_b64` and its detached signature in
`extension.signature.signature_bytes`. Preserve the registration bytes;
parsing and re-encoding them changes what was signed. Supply the capsule as
an explicit input and obtain the publisher public key independently of the
envelope. The verifier never opens paths named by an artifact.

```bash
franken-verifier verify --format publisher-source \
  --trusted-key-hex "$TRUSTED_PUBLISHER_PUBLIC_KEY_HEX" \
  --signature-hex "$REGISTRATION_SIGNATURE_HEX" < publisher-source.json
```

In Python, use `verify_artifact(packet_bytes, publisher_key_hex,
format="publisher-source", signature_hex=registration_signature_hex,
verifier="/trusted/bin/franken-verifier")`. In JavaScript or TypeScript,
use `verifyArtifact(packetBytes, publisherKeyHex, {format: "publisher-source",
signatureHex: registrationSignatureHex, verifier: "/trusted/bin/franken-verifier"})`.

Source-only v1 registrations return `runtime_authority: null`. V2 requires the
complete signed authority, including supported capabilities, mandatory engine
capabilities, and bounded positive resource ceilings. All nine numeric ceilings
serialize as decimal strings, preserving full `u64` values across languages.
These are the publisher's ceilings, not grants of operator permissions.

The result binds three distinct inputs: top-level `artifact_sha256` hashes the
original transport bytes; `facts.manifest_sha256` hashes the exact signed
registration; `facts.artifact_sha256` hashes the raw capsule and must match its
signed content hash. `facts.capsule_digest` uses the separate FNSGCAP1 domain.
Each decoded input is bounded to 5 MiB, and the encoded transport has its own
smaller limit than the general 64 MiB verifier input limit. Capsule metadata
reports counts and commitments without source paths, link targets, condition
names, or source content. Metadata-only file observations consume no payload.

`facts.capsule.graph_hash_recomputed` is always `false`: this SDK authenticates
the recorded graph commitment and verifies its retained bytes, without
reconstructing resolution or executing JavaScript. Success does not certify
current revocation, registry lifecycle, provenance, graph completeness, or
enforcement of the declared ceilings. Deployment still performs those applicable
admission and execution checks through the native runtime.

#### Verify publisher revocation and provenance offline

Use `publisher-source-trust` when the audit requires a signed revocation list
and optional signed provenance. Preserve the exact bytes of each signed document:

```json
{
  "schema_version": "franken-verifier/publisher-source-trust-input/v1",
  "manifest_base64": "<exact signed registration bytes, base64>",
  "capsule_base64": "<raw FNSGCAP1 capsule, base64>",
  "revocation_list_base64": "<exact signed revocation list bytes, base64>",
  "revocation_signature_hex": "<detached revocation signature, lowercase hex>",
  "provenance": {
    "chain_base64": "<exact signed provenance chain bytes, base64>",
    "signature_hex": "<detached provenance signature, lowercase hex>"
  }
}
```

Supply the trusted authorities and freshness policy independently of that packet:

```bash
franken-verifier verify --format publisher-source-trust \
  --trusted-key-hex "$TRUSTED_PUBLISHER_PUBLIC_KEY_HEX" \
  --signature-hex "$REGISTRATION_SIGNATURE_HEX" \
  --trusted-revocation-key-hex "$TRUSTED_REVOCATION_PUBLIC_KEY_HEX" \
  --trusted-provenance-key-hex "$TRUSTED_PROVENANCE_PUBLIC_KEY_HEX" \
  --evaluation-time "$EVALUATION_TIME_RFC3339" \
  --max-revocation-age-secs 3600 < publisher-source-trust.json
```

The caller selects the trusted audit time, including a historical time for a
historical audit. Issuance and evaluation times use non-leap RFC3339 with at most
nine fractional digits. The verifier requires `issued_at <= evaluation_time` and an
age strictly less than the positive freshness window, preserving nanosecond
boundaries. It reports `REVOCATION_NOT_YET_VALID`, `REVOCATION_STALE`, or
`PUBLISHER_REVOKED` for those refusals. Numeric package-version matching prevents
leading-zero aliases from escaping revocation, including scoped package names.

For revocation without provenance, omit both the `provenance` member and its
authority option. Either without the other is rejected. Null provenance,
duplicate/unknown fields, embedded policy overrides, noncanonical encodings,
and malformed signatures are rejected. Provenance must bind the same publisher,
package, registration bytes, and source artifact, with hash-linked versions
that strictly increase numerically. Each revocation/provenance document is
bounded to 512 KiB, and a provenance chain contains at most 256 links.

The language bindings expose the same policy. Python accepts
`trusted_revocation_public_key_hex`, optional
`trusted_provenance_public_key_hex`, `evaluation_time`, and
`max_revocation_age_secs`. JavaScript/TypeScript accepts
`trustedRevocationPublicKeyHex`, optional `trustedProvenancePublicKeyHex`,
`evaluationTime`, and `maxRevocationAgeSecs`. Select
`format="publisher-source-trust"` / `format: "publisher-source-trust"` and
supply the detached registration signature as for `publisher-source`.

Pass the maximum age as a canonical positive `u64` decimal **string**, such as
`"3600"`; the returned JSON also uses a string to preserve the full range. The
result places the existing source facts under `facts.source` and adds the exact
revocation/provenance document hashes, authority public keys, issuance/evaluation
times, freshness window, and provenance link count. Clients validate those facts
against the requested authorities and policy and reject a weaker result scope.

The verifier neither consults the host clock nor fetches a newer revocation list.
This scope establishes freshness relative to the selected inputs; it does not
establish that a list is the newest published list, reconstruct the native
module graph, or authorize workload execution.

These scopes do not execute a captured guest or establish original-policy
equivalence. Integrity-only SDK bundles are never returned as authenticated
without their detached signature. Unknown/duplicate fields, invalid UTF-8,
unsupported formats, tampering and foreign anchors fail closed. A native
capture result exposes only digest/size/terminal-state/exchange-count metadata,
not captured source, arguments, exception text or host-I/O values.

`sdk/verifier/tests/language_clients.rs` runs real Python, JavaScript and
TypeScript consumers of a copied distribution. On Linux, `bwrap` hides the
product and engine checkouts; missing runtimes/isolation tools fail the test.
Independent Node-crypto vectors and planted broken-child controls check
signature, canonical-byte, protocol and failure propagation boundaries.

This function runs as the doc-test of `verify_incident_bundle`
(`sdk/verifier/src/incident_bundle.rs`), against a bundle the real CLI wrote:

```rust
use ed25519_dalek::VerifyingKey;
use frankenengine_verifier_sdk::incident_bundle::verify_incident_bundle;

/// Verify a `franken-node incident bundle` output against a signer key the
/// auditor obtained independently (never the key embedded in the bundle).
fn audit(
    bundle_path: &std::path::Path,
    trusted_signer: &VerifyingKey,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = std::fs::read(bundle_path)?;
    let verified = verify_incident_bundle(&bytes, trusted_signer)?;
    println!(
        "verified incident {} ({} events, integrity {})",
        verified.incident_id, verified.event_count, verified.integrity_hash
    );
    Ok(())
}
```

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `lockstep validation failed` | Behavior delta across runtimes | `franken-node verify lockstep ./my-app --emit-fixtures` and inspect generated divergence fixtures. |
| `revocation freshness gate denied …` | Under `strict`, a dependency is being admitted on the strength of its trust card, or a capability is being issued (`remotecap issue`, always 5 minutes), but the registry's recorded revocation frontier is more than 5 minutes old or was never recorded. Under `balanced` the same text appears as a preflight warning (1-hour window) and the run proceeds | `franken-node trust sync --force`. Only a forced refresh in which every trust signal was fetched without network errors records a new frontier; cached answers do not. The frontier is stored in the durable trust registry, not inferred from file timestamps. |
| `artifact rejected: missing attestation` | Registry policy requires provenance proofs | Rebuild artifact with provenance metadata and re-sign before `registry publish`. |
| `quarantine not converged` | One or more nodes did not apply the control action in time | `franken-node fleet status --verbose`, then `franken-node fleet reconcile`. Re-check the convergence timeout in `[fleet]`. |
| `incident replay refused: no trust anchor` | `--trusted-public-key` / `--key-dir` missing on `incident replay` or `incident counterfactual` | Supply an Ed25519 trust anchor; no built-in trust roots exist. |
| `incident replay nondeterministic` | Missing, corrupted, or stale evidence/bundle components | Re-export with `franken-node incident bundle --id <ID> --verify` or ensure `<root>/.franken-node/state/incidents/<slug>/evidence.v1.json` exists. |
| `registry publish refused: missing version` / `missing signing-key` | Fail-closed publish path | Pass `--version <semver>` and `--signing-key <path>` (raw Ed25519 32-byte key; hex, base64, or supported JSON wrapper). |
| `safe-mode entry refused: missing trust-state-hash` | Fail-closed safe-mode entry path | Supply `--reason`, `--operator-id`, and `--trust-state-hash` together. |
| `workspace pressure: defer` from `doctor workspace-pressure` | Disk / memory / build pressure crossed the active policy threshold | Run `franken-node doctor workspace-pressure` (human stdout) for the recommended action set; `--human-output <path>` writes that report to a file. Consider `--conservative` to keep validation gating tight, or `--permissive` only for known-clean machines. |

`franken-node doctor --verbose --json` is the single best diagnostic; it
exercises policy activation, evidence readiness, and environment health in
one pass.

---

## Limitations

- **Legacy profile permits insecure behaviors.** `legacy-risky` exists for
  constrained migration windows. It is not a long-term mode, and it does not
  ambiently permit child-process spawning.
- **Child-process spawning is Linux/Bubblewrap-only and impossible by
  default.** A signed, expiring, resolved-policy-bound `ChildProcessSpawn`
  opt-in and a successful functional backend probe are both mandatory.
  Unsupported operating systems and missing or insecure Bubblewrap binaries
  fail closed. Current runtime-of-record work still withholds the capability
  until the authenticated native worker can prove it was launched inside that
  namespace.
- **Strict profile blocks weak-provenance extensions.** This is intentional
  but can surprise teams whose registries are not yet provenance-clean.
- **Migration rewrites target high-value patterns first.** Niche framework
  macros may still need manual edits; the audit will tell you.
- **Fleet CLI is file-transport by default** (`live_control_plane=false`).
  A partitioned node will not converge until `fleet reconcile`.
- **Single-node mode** stores fleet state locally; multi-node coordination
  runs through one `fleet serve` coordinator. Its listener is plaintext
  HTTP (loopback by default): expose it beyond the host only behind TLS
  termination or an encrypted overlay.
- **Counterfactual simulations** depend on the completeness of the
  telemetry captured during the incident window. Sparse evidence produces
  sparse counterfactuals. The default counterfactual executor is a
  policy-threshold model that re-evaluates the *recorded* decision trace; the
  report labels which executor produced the diff so a synthetic re-evaluation
  is never mistaken for a live re-run.
- **`franken-node run` executes through the in-process franken-engine** and
  surfaces the program's real console output (stdout/stderr) plus an exit code
  derived from the runtime's containment verdict (91 Challenge, 92 Sandbox,
  93 Suspend, 94 Terminate, 95 Quarantine). `run --json` carries the engine's
  reasoning in `dispatch.engine_decision`: the MAP risk state and posterior,
  the expected-loss selector's action, the stopping rule that crossed, and
  the instruction count; human output prints the same as a `why:` line under
  the containment note. A program that throws still prints what it printed
  before the throw, then exits non-zero, as under Node (`run --json` does not
  yet carry that output). An entry runs as an ES module when it is `.mjs`/`.mts`,
  or its nearest package scope declares `"type": "module"`. Untyped `.js`,
  `.ts`, and extensionless entries use the engine's syntax detection after
  the worker admits and reads their source; for example, an `export` declaration
  selects an ES module without requiring a package type. Explicit `.cjs`/`.cts`
  and `"type": "commonjs"` keep CommonJS semantics. Detection honors the configured
  parser budget and keeps the original TypeScript/hashbang ingestion evidence.
  Explicit formats avoid the additional detection parse. A CommonJS entry has
  `require`, `module`, `exports`, `__filename` and `__dirname` and can
  `require('./lib/x')` files inside the project directory, while
  `require('fs')`, `require('path')` and the other supported builtins keep
  routing through the capability-gated host calls. `require('pkg')` resolves
  installed packages the way Node does (the `node_modules` walk-up inside the
  project directory, package.json `exports` with the `require` condition,
  `main`, and `.json` modules). Retained probes of six larger packages
  (lodash, ms/semver, dayjs, uuid, commander, minimist) did not match Node.
  Three pinned tiny packages (`is-number`, `isarray`, `escape-string-regexp`)
  now have offline upstream-source specimens and match published v0.2.0,
  Node and Bun in all three profiles; that is release evidence, not current-
  source or representative ecosystem qualification. Large files can exceed
  the per-file parse budget, some syntax still fails to
  parse, secret-labeled runtime data flows (such as environment or crypto
  material reaching public sinks without an operator-signed
  `[[security.ifc.declassify]]` rule) are refused by the information-flow
  check (plain benign literals like `"password"` are no longer refused), and
  some builtins still exist only as recognized
  call patterns such as `fs.readFileSync(...)`. The native providers listed
  below also expose runtime objects and functions that packages can pass
  around (bd-reality-20260923-26n9r.4).
  With `--frozen-modules`, captured packages can use literal `require`, ESM
  `import`, reexports and `import()` for the engine's native `buffer`, `events`,
  `fs`, `fs/promises`, `os`, `querystring`, `url`, `timers`, `timers/promises`,
  `perf_hooks`, `path`, `path/posix`, `path/win32`, `util`, `util/types`, `assert`,
  `assert/strict`, `string_decoder`, `stream`, `stream/promises`, `module`, `crypto`, `zlib`,
  `worker_threads` and `cluster` providers, including `node:` aliases.
  ESM default exports share the CommonJS objects, and named exports come from
  the same native providers.
  Each route retains its policy and information-flow checks, including cached
  loads. Frozen execution and replay resolve builtins against the captured graph.
  The engine implements a subset of the Node and Bun builtin APIs.
  `cluster.isPrimary` and `worker_threads.isMainThread` are true.
  `cluster.fork()` and `new Worker(...)` cannot spawn processes or threads.

  `node:buffer` checks the exact byte range of a Buffer or typed array.
  Use `isUtf8` or `isAscii` before decoding a record. If a multibyte
  character ends outside the view, `isUtf8` returns `false` even when
  the backing buffer contains the missing bytes.

  ```js
  const { Buffer, isAscii, isUtf8 } = require('node:buffer');
  const frame = Buffer.from([0x21, 0xc3, 0xa9, 0x21]);
  const payload = frame.subarray(1, 3);
  console.log(isUtf8(payload), isAscii(payload), isUtf8(payload.subarray(0, 1)));
  ```

  This prints `true false false`. The two payload bytes encode `é`.
  The first byte alone is incomplete. An empty view passes both checks.
  The [framed records example](fixtures/compatibility/projects/buffer-validation.corpus.json)
  classifies six records from a file and writes the results to
  `classifications.json`.

  `fs.readvSync`, `fs.writevSync`, their callback forms and `FileHandle.readv`
  and `FileHandle.writev` accept arrays of Buffers, typed arrays and DataViews.
  Offsets and counts are in bytes. Adjacent views into the same backing store
  share one byte range. Gaps and overlaps preserve the order of the supplied
  views. A short read leaves the rest of the destination untouched.

  With `const data = Buffer.from('!ABCD!')`, the call
  `fs.writevSync(fd, [data.subarray(1, 3), data.subarray(3, 5)])` requests
  a write of `ABCD` and returns the number of bytes accepted. The caller
  still needs permission to write the destination. File streams retry a
  partial write using the unwritten suffix of the same buffer.

  Within the runtime, a `MessagePort` listener and `receiveMessageOnPort` share
  one queue. If a listener receives `1` and synchronously reads `2`, the next
  event carries `3`. A read from an empty queue returns `undefined`. A queued
  `undefined` arrives inside a `{ message: undefined }` result.

  `events.on(source, 'chunk', { close: ['end'] })` returns an async iterator.
  Each read yields one event's arguments in emission order. A waiting reader
  receives the next event directly. If the producer runs ahead, the iterator
  holds the first event separately and groups the rest in blocks of 128.
  A close drains accepted events before the iterator reports completion.
  For a producer with `pause()` and `resume()`, set `highWaterMark` and
  `lowWaterMark` to control how far it runs ahead. These limits count events.

  TypeScript enums and prefix assertions such as `<number>value` in frozen
  `.ts`, `.mts` and `.cts` modules use the engine's existing normalizer.
  Assertions erase types without converting runtime values; their type-only
  imports never grant filesystem access. Initializer and asserted-expression
  dependencies remain in the pinned graph, and prepared JavaScript must preserve
  those routes and obey the configured parser budget. JSX/TSX syntax, namespace,
  parameter-property and import-equals transforms remain outside frozen-module
  admission.
  Frozen capture also supports immutable top-level request strings such as
  `const target = './adapter.cjs'; require(target)`, earlier constant aliases,
  string concatenation, templates, and bounded conditional or logical string choices.
  The same captured targets work with `require.resolve`, `import()` and
  supported `createRequire` bindings. Capture includes every possible string
  branch; it does not execute conditions or predict the branch that will run.
  Mutable, shadowed, forward-referenced and otherwise unproved bindings remain
  refused, and these expressions grant no access to uncaptured modules.
  Logical `||`, `&&` and `??` requests use only proved primitive-string
  truthiness/nullishness; an unknown operand that can contribute a result
  invalidates the complete request. Syntactically nested loads and dynamic
  code remain visible even in a provably skipped operand.
  Dynamic import attribute capture also supports private top-level constants
  such as `const attributes = {type:'json'}; const options = {with:attributes};
  import('./data.json', options)`, including backward aliases. Every shared
  object's uses must remain within proved aliases, exact `with` containers
  and real import arguments. Mutation, escape, export, shadowing or an early
  reference invalidates the whole sharing group. Named options need an own
  `with` data property; inherited getters and arbitrary option evaluation do
  not supply capture authority. The engine still checks the exact attribute
  map on each actual load.
  Captured CommonJS loaders also support `require.resolve(request, { paths:
  ['./plugins', __dirname + '/fallback'] })`. The literal array can contain up
  to 32 roots, each proved from an immutable string or this
  module's unchanged `__dirname`/`import.meta.dirname` with an optional slash
  suffix. Search order is retained; package self-references and private imports
  keep the original caller's package scope. Literal `{}` retains ordinary
  lookup, while `paths: []` disables ordinary directory search. Mutable option
  containers, computed properties, spreads and array holes remain refused.
  `require.resolve.paths(request)` exposes only the captured project's lookup
  directories and returns `null` for supported builtins. Directory metadata
  relocates with the execution root during replay and does not grant loading
  the reported files. Host-global folders and `NODE_PATH` remain outside this
  authority. Literal directory strings are relative to the admitted project
  root. Package export denials stop explicit-root search. A relative
  explicit-root lookup that encounters an invalid package `main` is refused
  during capture: the pinned engine cannot yet preserve that terminal missing
  module error across its per-root probes.
  Frozen CommonJS modules also support current-module paths such as
  `require(__dirname + '/lib/adapter.cjs')` and
  `require.resolve(__dirname + '/assets/schema.json')`. Chained concatenations
  and template literals can build the suffix from immutable strings, including
  bounded conditional choices. For example, `require(__dirname + '/locales/' +
  language + '.cjs')` captures both files when `language` is an immutable
  choice between `'en'` and `'es'`. A captured ESM `createRequire` loader can
  use `import.meta.dirname` in the same expressions. Every possible suffix
  must start with a slash and pass the existing project-boundary checks.
  Capture proves the unchanged native dirname and pins the exact suffix,
  importer and load-or-metadata purpose. The absolute runtime request relocates
  with each execution or replay root; cached modules still require fresh
  policy authorization using that original request. Resolving a filename does
  not authorize loading it. Paths cannot leave the project, traverse reserved
  operator state, borrow another importer's route, or use live files missing
  from the capsule. Arbitrary absolute strings, mutable or escaped dirname
  bindings, directory aliases, tagged templates and explicit `options.paths`
  combinations remain outside this native-dirname capture form. Ordinary
  proven relative string expressions retain their existing behavior.
  ESM packages can construct a captured loader with
  `createRequire(fileURLToPath(import.meta.url))`. Named, renamed, default and
  namespace imports from `url` or `node:url` are supported, as are earlier
  top-level `const` filename aliases. Capture proves the converter and origin
  bindings; runtime still requires the exact current captured filename and
  authorizes every dependency request. Arbitrary URL inputs, converter mutation,
  shadowing and unproved filename aliases remain refused.
  CommonJS packages can also use `require.main === module` and the equivalent
  strict equality/inequality checks through proven loader aliases to distinguish
  CLI execution from a dependency load. Capture retains dependencies from both
  branches; this support does not expose arbitrary loader properties or allow
  the loader object to escape.
  The `crypto` provider exposes the engine's existing hash/HMAC, key-derivation,
  cipher, key-pair/signature and random functions as ordinary callable exports;
  fresh entropy still requires `random_read` at invocation. The `zlib` provider
  exposes its existing bounded gzip/deflate/Brotli operations, including the
  supported callback APIs. Extracting these functions or passing them through
  another package retains their capability, information-flow and resource checks.
  Frozen module execution can admit contained workspace links with
  `run app.cjs --frozen-modules --frozen-module-symlinks`, or with both
  `runtime.frozen_modules = true` and `runtime.frozen_module_symlinks = true`
  in configuration. Capture rejects links that escape the project, absolute
  targets, and cycles; the default continues to reject module symlinks.

  Select custom package `exports`/`imports` branches with repeatable conditions:
  `franken-node run app.mjs --conditions development --conditions react-server`
  (short form `-C`). This works for both ordinary and frozen native loading.
  Each load retains `node` plus its own `import` or `require` condition; package
  declaration order still decides which matching branch wins. The equivalent
  TOML setting is `runtime.module_conditions = ["development", "react-server"]`.
  Explicit CLI conditions replace the configured list; the environment override
  accepts a JSON array. At most 62 nonempty names of 128 bytes each are admitted,
  with control characters rejected. Conditions select code without granting
  additional capabilities. Frozen captures and offline replay retain the
  condition set, so changing it changes the source-graph commitment.

  Source builds also accept an independently retained source-graph pin:
  `run app.cjs --frozen-modules --frozen-module-graph-hash "$REVIEWED_SOURCE_GRAPH_HASH"`.
  The equivalent configuration is `runtime.frozen_module_graph_hash = "sha256:..."`
  with `runtime.frozen_modules = true`; an explicit CLI pin takes precedence.
  Obtain the full `sha256:` plus 64 lowercase hexadecimal digits without running
  the guest through the product CLI:

  ```sh
  franken-node verify source-graph ./project app.cjs --json
  # Review and retain input_hash as REVIEWED_SOURCE_GRAPH_HASH, then:
  franken-node run ./project/app.cjs --frozen-modules \
    --frozen-module-graph-hash "$REVIEWED_SOURCE_GRAPH_HASH"
  ```

  To pin a directory launch, use the package directory as the verification root.
  The report records the requested directory, the selected source file, the
  package manifest when present, and the earlier candidates the resolver checked.

  ```sh
  cd ./project
  franken-node verify source-graph . . --json
  # Retain the reviewed input_hash from this directory capture.
  franken-node run . --frozen-modules \
    --frozen-module-graph-hash "$REVIEWED_SOURCE_GRAPH_HASH"
  ```

  Directory capture follows package `main` and index selection. A `main`
  that resolves back to the package directory itself requires checking files
  outside that directory, so this form requires an explicit file entrypoint.

  The inspection uses the same bounded source capture as native frozen execution
  and emits its existing `franken-node/module-source-graph/v3` metadata report,
  without source bodies, dependency installation, network access or guest evaluation.
  Exit 0 means the declared static request scope is complete; incomplete captures
  retain diagnostics and exit 1. Runtime completeness and release certification
  remain false. Use the same project root and entrypoint for inspection and execution.
  Native file execution chooses its root from the selected path: an absolute
  entrypoint uses its parent; a relative entrypoint searches for the nearest
  `package.json` or `franken_node.toml` between its parent and the invocation
  directory, falling back to its parent. For a nested packaged entrypoint,
  inspect the package root and run the relative entrypoint from that root.
  Switching that nested path to an absolute path changes the admitted root
  and can invalidate the reviewed pin.
  If inspection needs `--allow-contained-symlinks`, execution also needs
  `--frozen-module-symlinks`. The development `franken-module-graph` tool exposes
  the same capture through `--capture-source-graph`.
  Pass the same repeatable `--conditions` values to `verify source-graph` and
  `run` when reviewing a custom-condition graph. The development inspection
  tool calls this additive option `--additional-condition`; its existing
  `--condition` option continues to replace the complete condition set.
  By default, both loaders honor `module-sync` and `node-addons` in manifest
  order alongside `node` and the load's `import` or `require` condition.
  A `node-addons` branch can select JavaScript. If it selects a native
  `.node` file, the graph remains incomplete and the loader refuses execution.
  Review the graph again if an earlier build selected a different branch.
  Keep that approval outside
  guest-writable source; a configured pin needs an operator-controlled TOML file.
  The native worker checks the pin before preparing or
  evaluating modules, then executes that same captured graph. Changed captured
  source, observed manifests, links or resolution probes require a newly approved pin,
  even when console output would be identical. A graph pin is operator-selected
  source integrity; it supplies neither publisher provenance nor additional
  capabilities. Files the graph never observes are outside this commitment:
  for example, a `.cjs` entry with explicit relative `.cjs` loads need not read
  an unused root `package.json`. Current installed-release qualification remains
  a separate requirement.

  **Publisher-approved frozen source.** The product can also bind this graph to
  an existing signed local registry artifact. Export the exact captured inputs
  as a new private capsule, then publish those bytes with the publisher's signing
  key. Source export never executes the program or overwrites an existing file:

  ```sh
  franken-node verify source-graph /projects/example app.cjs \
    --write-source-capsule /review/example.capsule --json
  franken-node registry publish /review/example.capsule \
    --version 1.2.3 --signing-key /operator/publisher.ed25519 --json
  # Retain the absolute manifest_path from the publish result, then from the project:
  franken-node run app.cjs --frozen-modules \
    --registry-artifact /registry/path/artifact.manifest.json \
    --publisher-public-key /operator/publisher.pub
  ```

  Reconstruct the exact graph report later, even after the original project has
  moved or disappeared, using the independently retained `capsule_digest` from
  the export or authenticated admission:

  ```sh
  franken-node verify source-graph \
    --replay-source-capsule /review/example.capsule \
    --expected-capsule-hash "$REVIEWED_CAPSULE_DIGEST" \
    --json > captured-source-graph.json
  ```

  Replay verifies the complete capsule before rerunning source analysis over
  its retained sources, manifests, symlinks and negative lookup observations.
  It never consults the current project, extracts files or executes guest code.
  The capsule pin differs from the graph's `input_hash`; neither is inferred
  from the candidate file. Capsule reads are bounded, reject symlinks in every
  path component, and refuse pipes and devices without waiting for a writer.
  Original conditions and symlink policy come from the pinned capsule, so live
  capture options cannot be combined with replay. Incomplete captured graphs
  retain their diagnostics and exit 1. The JSON output is the exact graph
  object, ready for `franken-verifier --graph-report` and its language clients;
  its runtime-completeness, execution and release-certification flags remain
  false. A graph witness still requires separately authenticated incident,
  native-session or publisher evidence at the independent verifier boundary.

  Supply a publisher public key independently retained **outside the guest
  project**; an embedded key cannot approve itself. The registry artifact must
  be a complete `FNSGCAP1` source capsule within the registry's 5 MiB artifact
  limit. Both the dispatcher and its authenticated native worker reverify the
  exact retained manifest and capsule using this external key. The worker
  passes that verified in-memory graph directly to the native resolver;
  installed module files are not recaptured or used as a fallback. Replacing
  installed source cannot change the program selected by the signed capsule.
  The entrypoint, additional conditions
  and contained-symlink policy must match the capsule, and an explicit
  `--frozen-module-graph-hash` must agree with it. Manifest, artifact and key
  reads are bounded and reject symlinks in every path component.

  Select the project directory explicitly to run a capsule whose original source
  files or source directories are no longer installed:

  ```sh
  franken-node run . --frozen-modules \
    --registry-artifact /registry/path/artifact.manifest.json \
    --publisher-public-key /operator/publisher.pub --capture-replay --json
  ```

  The existing directory remains the authority for current configuration,
  dependency trust, fleet controls and guest filesystem effects. Its signed
  capsule selects the entrypoint and module bytes, including CommonJS/ESM
  format and recorded optional-module failures. File targets retain ordinary
  installed-path resolution; use the directory form for source-free execution.
  Safe mode checks both the selected and resolved logical source ancestry.
  Sentinel quarantine hashes the actual authenticated entry source even when
  its disk file is absent or different.

  To release that same quarantined capsule after remediation, use its signed
  source approval again. The release records the operator and reason without
  executing the capsule or changing its source identity:

  ```sh
  franken-node trust release --app . \
    --registry-artifact /registry/path/artifact.manifest.json \
    --publisher-public-key /operator/publisher.pub \
    --operator-id oncall --reason 'Reviewed and remediated the finding' --json
  ```

  Package names, placements and observed versions from the signed module
  closure are included in execution trust checks and rederived by the worker.
  Removing a live dependency declaration cannot remove those package identities
  from revocation or quarantine checks. Alias packages retain their signed
  package name, and observed versions are checked against current trust cards.
  This source binding does not assert npm tarball integrity. Live dependency
  metadata checks and current operator/publisher capability ceilings still apply.
  Deployment installation and activation retain their separate live release
  graph verification; this directory mode does not make deployments source-free.

  Native-enabled builds also export and admit capsules containing supported Node
  builtins and captured failures for optional `require()` or `import()` requests.
  These source-free terminal routes use the same admission rules as the native
  loader. The source report retains `fully_resolved: false`; successful explicit
  export adds `capsule_closure_verified: true`. Missing static imports, unknown
  builtin providers and unbounded computed loads remain refused. A dependency
  that appears on disk after capture does not change a sealed optional failure;
  executing it requires a newly approved capsule. Plain frozen runs without a
  publisher capsule continue to capture live source and check any operator pin.
  Capsule admission grants no capabilities and does not replace the worker's
  source preparation or current policy checks.

  The frozen graph report and run receipt retain the authenticated publisher key
  ID, package name/version and artifact hash. The `native_module_graph` receipt
  field participates in both the receipt hash and its deterministic identity;
  the original signed run record authenticates the same receipt snapshot.
  Publisher-approved runs require that signed record to be persisted, even
  without `--capture-replay`. Missing or misconfigured receipt signing authority,
  or failed record persistence, fails the command. This check occurs after
  execution and does not undo guest effects.

  Publications also authenticate their provenance statement against that same
  pinned publisher key. Admission verifies the existing provenance signature,
  its exact registration-byte binding, the publisher and artifact identities,
  and the attestation links using the existing fail-closed chain verifier. The
  run receipt retains `publisher_provenance_sha256`, a commitment to the complete
  authenticated statement, including its signatures. Changing the source
  repository, builder, output hash, claims or links invalidates the publication.
  Link expiry and revocation flags are checked at admission; the CLI currently
  issues links with a 24-hour validity window. Authority-bearing v2 publications
  with expired provenance require fresh valid signatures before another run.

  This is the publisher's authenticated provenance statement. It does not prove
  independent build reproduction or registry-service approval. Unsigned registry
  lifecycle fields confer no authority. A v1 source-only artifact with no
  provenance proof remains explicitly unbound to provenance; partial proofs are
  refused. The v1 source-only contract permits removal of the complete proof;
  use v2 when authenticated provenance is required. A v2 authority-bearing
  artifact requires complete valid provenance,
  including when an attacker removes every proof marker. Existing dependency
  trust-card revocation and quarantine, fleet policy and runtime controls still
  govern execution.

  **Local publisher and artifact revocation.** From the project root, revoke
  the actual publisher key or the complete artifact digest:

  ```sh
  franken-node trust revoke --publisher-public-key /operator/publisher.pub --json
  franken-node trust revoke --artifact-sha256 sha256:<64-hex-artifact-digest> --json
  ```

  These commands persist immutable denials in the existing authenticated trust
  registry, without requiring a dependency trust card. Publisher targets come
  from the supplied Ed25519 key, not a publisher display name. Artifact targets
  match the complete signed capsule digest; short hash prefixes are rejected.
  Revoking a publisher affects all of its approved artifacts in this project;
  revoking one artifact does not revoke a different artifact from that publisher.
  An unrelated key or digest does not block the approved workload.

  Both v1 and v2 publisher-approved runs require an authenticated local trust
  registry, including dependency-free programs and the `legacy-risky` profile.
  `init` creates the empty signed registry. Strict execution also requires a
  fresh signed revocation frontier established by `trust sync --force`; other
  profiles retain their existing freshness warning/denial policy. Missing,
  unreadable, or unauthenticated registry state cannot authorize an approved run.

  The parent and native worker check the exact identities before execution.
  The existing live control observer checks them again on its 250 ms polling
  cycle, using the retained authenticated identity rather than rereading the
  source archive. A matching denial invokes the existing worker stop/reap and
  interrupted-effect recording path. A stalled observer remains subject to its
  existing 10-second observation deadline. These intervals are control policy,
  not measured propagation guarantees. Completed effects are not undone, and
  unknown effects remain indeterminate in the durable session inventory.
  Local release, card refresh, and later registry writes cannot remove these
  retained denials. The commands apply to this project's registry; they do not
  distribute revocations to other projects or provide an external publisher
  revocation feed. Protection against wholesale replacement of operator state
  and independently qualified fleet-wide convergence remain separate work.

  **Publisher-bounded native authority.** To bind execution ceilings to those
  same signed package bytes, supply `--runtime-authority /operator/runtime-authority.json`
  to `registry publish`. The JSON must contain every field below; unknown fields,
  duplicate or unsupported capabilities, missing ceilings and zero limits are refused:

  ```json
  {
    "schema_version": "franken-node/artifact-runtime-authority/v1",
    "policy_revision": "publisher-policy-7",
    "allowed_capabilities": [
      "builtin", "console", "fs_read", "heap_allocate", "module_load", "timer", "vm_dispatch"
    ],
    "allow_process_shape": false,
    "max_instructions": 2000000,
    "max_registers": 1024,
    "max_call_depth": 32,
    "max_heap_objects": 4096,
    "max_total_memory_bytes": 33554432,
    "max_console_entries": 16,
    "max_parse_source_bytes": 65536,
    "max_parse_tokens": 16384,
    "max_parse_recursion_depth": 128
  }
  ```

  This produces a v2 registration manifest whose publisher signature covers
  the source capsule and the complete authority object. Older binaries refuse
  that manifest version. Publishing without the option retains the existing
  v1 source-only contract. Keep the publisher's signing key and the operator's
  independently pinned public key outside guest-writable source.

  The authenticated worker intersects these capabilities and ceilings with its
  current operator, profile, fleet and process-token authority before preparing
  or evaluating the frozen graph. The restrictions apply to loaded modules as
  well as the entrypoint. A broad publisher ceiling cannot relax a tighter
  local limit or manufacture a process-spawn grant. The engine always grants
  `console`, `heap_allocate` and `vm_dispatch`; they must be explicit in the
  signed set. Bound console output with `max_console_entries` rather than
  claiming that omitting `console` disables it. Memory limits describe the
  engine's allocation accounting, not a process-RSS guarantee.

  Publish JSON and the signed run receipt retain the authenticated authority;
  native invocation settings report the effective resource limits. The policy
  revision identifies the signed policy, but does not by itself establish
  freshness, publisher revocation or registry-service endorsement. Those
  broader authority and independent-verification obligations remain open.

  The broader host-effect
  "runtime-of-record" — the full Node/Bun host-API surface with
  capability-metered effects — is still in active development under the
  engine-split program; do not yet rely on it as a complete drop-in for
  arbitrary host-effect workloads.
- **`incident replay` verifies the recorded incident by default.** Explicit
  `--execute` re-executes source and host-I/O captured with `run --capture-replay`.
  Completed guests and certified uncaught-exception prefixes have distinct
  verification scopes; a failed prefix has no completed IR4 witness or final
  instruction-count/nondeterminism comparison. Explicit frozen-module source
  capture is implemented but awaiting current-source native qualification;
  entry-only captures still disable runtime module loading. Ambient environment
  replay and interrupted execution remain unsupported.
  Admitted process replay preserves captured preparation and global effect order
  while refusing live process dispatch.
  Original policy decisions are not certified by the guest replay verdict.
- **Source builds require the sibling `franken_engine` repository** to be
  checked out next to this one (engine-split contract). The one-line
  installer side-steps this by shipping prebuilt binaries.
- **Homebrew is not currently published.** Use the installer or build from
  source.

---

## FAQ

### Is this a drop-in replacement for Node or Bun?

No. The [measured API corpus](artifacts/13/compatibility_corpus_results.json)
records **545/560 (97.32%)** under `legacy-risky`, with zero IFC refusals.
Eleven of 16 families pass every case, including `child_process` (30/30)
and `tls` (40/40). All 16 reach 80%. L1 is **RED** because the `core`
band scores 249/254 (98.03%) against a 99% requirement. Release certification
requires [a measured run of at least 1,000 cases](#reading-an-api-corpus-run).

Check your application under the policy you intend to deploy. The default
`balanced` profile restricts guest file writes and `process.platform`.
The [multi-file project comparison](#compare-projects-with-node-and-bun)
tests package resolution, output and filesystem effects across policies.
Full project qualification is open. For a single entry, `verify lockstep`
defaults to Bun and franken-node. Include real Node.js with
`--runtimes node,bun,franken-node` to require agreement with Node as well.
Inspect divergence receipts before any production rollout.

### Does franken-node require a full rewrite of existing projects?

No. The migration autopilot audits and transforms incrementally, emits
unsigned JSON rollback plans (`--emit-rollback`, not Ed25519-signed), and under
default `strict`/`balanced` profiles runs three-runtime Node/Bun/native
`migrate validate` (`--static-only` runs static checks without executing code;
`verify lockstep` also provides standalone multi-runtime comparison).

### Can I run franken-node without a centralized fleet control plane?

Yes. Default fleet state is the local durable store under
`.franken-node/state/` (`live_control_plane=false`). Multi-node
coordination is opt-in: run `franken-node fleet serve` on one node and
set `[fleet] control_plane_url` (plus `control_plane_token_path`) on the
others.

### What does deterministic replay include?

Replay bundles include the workflow timeline, environment snapshot, policy
decisions, trust artifacts referenced by those decisions, the evidence
ledger entries for the incident window, and signed schema-version metadata
so the bundle can be reproduced exactly under the same runtime version.

### How does franken-node help with supply-chain risk?

It combines Ed25519-signed artifacts, provenance checks, revocation
freshness gates, trust cards (with camouflage and fragility signals), and
local file-transport quarantine (`live_control_plane=false`) as **runtime
defaults** rather than external scanners. Risky and dangerous actions
consult fresh trust state before they execute.

### Do I have to use strict mode?

No. `balanced` is the default for most teams. `strict` is intended for
high-assurance environments and post-incident lockdowns; `legacy-risky` is
intended only for constrained migration windows where insecure compatibility
behaviors must be explicitly enabled by policy.

### What is a "trust card"?

A per-extension record carrying publisher identity, risk assessment, audit
history, version chain, vulnerability state, camouflage assessment, and
revocation status. Cards are HMAC-signed snapshots loaded under a
`SnapshotSourceContext` (trusted-file vs. untrusted-network, which picks
the validation strategy), and consulted by the runtime before risky and
dangerous actions.

### What is the "counterfactual simulator"?

After an incident, `franken-node incident counterfactual --bundle <b>
--policy strict` replays the same captured trace under a different policy
profile and reports the diff of decisions, blocked actions, and evidence
emissions. It answers "would strict mode have caught this?" with a
reproducible artifact.

### Where do I find the public verifier SDK?

The crate `frankenengine-verifier-sdk` lives at
[`sdk/verifier/`](sdk/verifier/) and is deliberately smaller and more
stable than the main product crate. It exposes bundle, capsule, and
counterfactual surfaces for third parties verifying claims independently
of the runtime that produced them.

### How are CI gates organized?

CI and release automation run through `/dsr`. Look up the contract under
`docs/specs/` and run the corresponding `scripts/check_<gate>.py` validator
to reproduce a check. GitHub Actions is disabled. The workflow files serve
as static references for the checks and the paths they cover.

### How does franken-node prevent SSRF and DNS rebinding?

Every outbound network call guest code makes on the native engine path
(the default for `run`) passes through the SSRF policy gate
(`security::ssrf_policy`). The node/bun fallback runtimes, which need the
explicit `FRANKEN_NODE_ALLOW_DEGRADED_RUNTIME_FALLBACK` opt-in, get policy
hints only and are not gated. The gate enforces CIDR-aware deny rules
(including private ranges and loopback by default), checks per-connector
allowlist entries with optional port pinning, and re-validates resolved
IPs after DNS resolution to defeat rebinding.
`[security.network_policy].ssrf_enforcement` is `block` (default),
`monitor` or `none`. `monitor` currently enforces like `block` on the
native `run` path (no allow-and-record mode yet); `none` disables the gate. Capability tokens are
endpoint-bound, so a token issued for `https://api.example.com` cannot be
silently redirected to `http://127.0.0.1:8080`.

### What happens when the runtime enters safe mode?

`franken-node safe-mode enter --reason <reason> --operator-id <id>
--trust-state-hash <hash>` persists unsigned operator state under
`.franken-node/safe-mode/state.json` and blocks new application runs whose
canonical entrypoint is in this directory or any descendant. Admission checks
run in the CLI, the public dispatcher, and again in the authenticated native
worker before source execution. An inactive child scope cannot override an
active ancestor; malformed, oversized, unreadable, and nonregular state also
refuses admission. The error identifies the controlling scope, where the
operator should inspect and recover state.

Already running native sessions retain their admitted entrypoint scopes and
recheck local safe mode, dependency trust, and fleet policy every 250 ms between
completed checks. A disallowed state interrupts the worker and its containment
unit. The supervisor first requests cancellation over the authenticated session
channel, closing admission to new host effects. It allows at most one second for
the worker to drain and return final evidence, bounded further by the session's
original absolute deadline. An unresponsive worker is killed through the existing
containment boundary; reaching the absolute timeout still causes an immediate
hard stop. Parent death or a malformed control frame still aborts the worker.
A fleet update that changes effective instruction, parser, or network
restrictions requires restarting the guest under that policy; equivalent newer
revisions continue while advancing the observed revision floor. Applications
are not automatically restarted. Renaming an already loaded entrypoint does
not change its retained safe-mode scope.

Control reads run on one owned observer per session, independently of the
worker's absolute deadline. If a check cannot complete for 10 seconds, execution
fails closed. The worker is terminated before the supervisor joins an observer
still finishing a store read, so returning the result can take longer than
stopping the guest. `run --json` reports `control_trigger` and
`control_indeterminate` (or `control_cleanup_unproven` if cleanup fails), with
the actual interrupted-effect WAL and a persisted unsuccessful-run receipt.
In-flight provider outcomes remain unknown; containment does not undo effects
already committed. A cooperative stop can retain the provider's signed terminal
failure without proving what a remote server did with its request. Remote fleet
propagation still depends on agent polling,
and a fleet action acknowledgement proves persistence rather than session
quiescence. Live-control interruptions do not increment the panic counter.

The native supervisor automatically enters safe mode after three validated
native engine panic responses for the same entrypoint within 60 seconds. It
records the immutable session nonce and original observation time in the
resolved project root's controller; the controller's `crash_loop_threshold`
and `crash_loop_window_secs` configure those defaults. Guest exceptions,
timeouts, and generic worker exits do not contribute to this panic count.
These are parent-observed panic records. The local safe-mode counter supplies
containment state; independent recovery evidence comes from the protected
signed admission and outcome receipts. A plain `run` performs containment only.
Under `franken-node deploy`, authenticated individual panic observations can
drive a signed recovery to an earlier release (below).

#### Deployments and crash-loop recovery to a known-good release

`franken-node deploy` manages a named application slot in the current
directory (the *deployment root*, whose receipt signing key signs every
deployment record under `.franken-node/state/deployments/<name>/`).

Release admission binds the SHA-256 of the executable as well as its product
version and revision. A rebuild against a different engine, feature set or
compiler cannot reuse an older release's readiness merely because the product
Git revision is unchanged. Linux hashes the running image through
`/proc/self/exe`; other platforms hash the executable path used to launch the
supervised child, without Linux's mapped-image guarantee. Failure to read the
executable refuses admission and execution. Historical records containing only
a version and revision remain inspectable but cannot authorize activation,
reconciliation, recovery or execution under the stronger identity. Re-admit the
release with `deploy install --release-id <new-id>` so its previous signed
record and readiness remain intact.

- `deploy install <name> --release-dir <dir> --entrypoint <file>
  --registry-artifact <manifest> --publisher-public-key <key>` admits one
  immutable release. A release retains its own project directory and
  `franken_node.toml`, plus the source capsule and manifest signed by `registry
  publish`. The default `--source-policy live` re-captures the on-disk source
  graph and requires it to equal the approved pin before each deployment
  transition. Select `--source-policy capsule` to install, activate, run and
  recover from the authenticated capsule even when its original source files
  are absent or have changed. This choice is signed into the release record;
  changing it requires a new admission. Existing records retain `live` policy.
  The release directory, pinned configuration, manifest, capsule, publisher key
  and required current trust state must still be retained. Capsule releases
  preserve safe-mode checks for both the requested entrypoint and its captured
  resolved origin, including contained workspace links, and still enforce
  current publisher and dependency revocations. `--release-id` defaults to the
  artifact version. Capture the capsule with the same contained-symlink policy and
  additional export conditions as the release's effective configuration:
  `runtime.frozen_module_symlinks` and `runtime.module_conditions`, including
  settings in its selected profile. This supports contained npm workspace links
  and condition-selected CommonJS/ESM package exports. Deployment verifies
  those settings against the publisher approval and honors an explicit
  `runtime.frozen_module_graph_hash` pin during installation, activation,
  execution, reconciliation, and recovery. Set them before installation;
  subsequent configuration changes require a new admission. Ambient
  supervisor environment settings cannot replace the pinned release policy.
- `deploy activate <name> --release <id> --operator-id <op>` re-verifies the
  release and appends a signed, hash-chained activation; the newest link is
  the activation pointer.
- `deploy policy <name> --on-crash-loop contain|rollback --restart
  operator|automatic --operator-id <op>` sets the signed policy. Without one
  the deployment is `contain` / `operator`.
- `deploy run <name> [--json] [-- args]` verifies the active release (its
  directory, config bytes, the identical publisher approval, the source graph
  selected by its signed source policy, its current trust admission, and this build) and
  runs it through the complete
  native `run` path with `--frozen-modules` and the publisher approval. The
  child hashes and parses the same bounded configuration buffer against the
  admitted commitment, and checks the complete publisher approval identity
  again before execution. Replacing either input between verification and
  child startup fails closed. Release configuration uses the admitted file
  and its selected profile block; the supervisor's `FRANKEN_NODE_*` and
  `FRANKEN_ENGINE_*` environment overrides are not inherited. A
  healthy run requires exit 0 and an independently authenticated completed
  native outcome before it records readiness for the release. Each child is
  bound to a fresh parent-selected session nonce. The supervisor verifies both
  admission and outcome receipts under the protected runtime root, including
  the exact release, entrypoint and operator scope. Missing, substituted or
  contradictory records cannot establish health or trigger recovery. JSON
  reports retain this check under `observation_authentication`; the child's
  ordinary stdout remains diagnostic input.

  Every authenticated panic is retained in the release's signed health history.
  Crash-window counts use those individual observations and their original
  timestamps; unsigned child counters and edited local crash history cannot
  supply additional panics. Repeated nonces cannot inflate the count, clock
  rollback fails closed, and expired panics do not count toward the current
  window. The operator's configured threshold and window are retained before
  each launch; deployment thresholds are bounded to 511 observations, leaving
  room for a threshold-crossing record in the 512-event health store.
  When an authenticated native engine panic completes
  a crash loop, the supervisor marks the release `crash_looped` and applies the
  policy. `rollback` selects the newest previously activated release that ran
  healthy, never crash-looped, and still verifies. It then appends a
  `crash_loop_rollback` activation; with `--restart automatic` it starts that
  release once immediately. `--json` emits `franken-node/deploy-run-cli/v1`
  with `phase` = `healthy`, `failed`, `crashed`, `contained`,
  `contained_no_known_good`, `contained_effects_indeterminate`, `rolled_back`,
  `resumed_healthy` or
  `resume_failed`, plus the signed `recovery` record (including every refused
  candidate and why). Before an automatic restart, the supervisor rechecks the
  exact activation, current restart policy, operator safe mode and release
  admission while holding the deployment lock through process creation. A
  failed recheck returns `restart_refused` and retains the recovery report.
  If an operator changes the activation while a release is crashing, the
  supervisor retains that release's crash mark and reports
  `contained_activation_changed` without replacing the operator's choice.

  Recovery also retains effect uncertainty. An authenticated panic with any
  admitted host effect, incomplete cleanup, or process-spawn authority cannot
  authorize automatic rollback or restart. It reports
  `contained_effects_indeterminate` and leaves the activation unchanged.
  A no-effects panic requires the parent's fully reconciled empty host-effect
  WAL, successful cleanup, a reaped worker and no process-spawn authority.
  An earlier indeterminate observation remains a blocker even after leaving the
  crash-counting window; a later clean panic cannot erase it. Known-good
  selection, interrupted rollback reconciliation and the final restart gate
  also reject releases with retained indeterminate panic effects.
- `deploy status <name> [--json]` shows the policy, the activation chain,
  each release's readiness and crash-loop marks, and every committed recovery.
  An interrupted signed transition remains inspectable as `pending_activation`,
  including its `transaction_digest` and planned recovery. Abandoned attempts
  remain separately visible as `superseded_activations`, including each planned
  recovery and the replacement attempt's sequence. The active release and
  committed history describe the current pointer. Inspection does not complete
  a transition or grant authority to execute it.
- For a pending crash rollback, `doctor expected-loss-actions --operator <op>
  --json` reports a read-only assessment under `recovery_guidance`. Each
  `franken-node/recovery-preflight/v1` assessment names the checks in bit order
  from low to high. They cover the parsed command, operator and deployment
  scope, signed prior target, current activation chain and policy revision,
  publisher approval, compatible holds and the reserved crash nonce.
  The operator label must match the signed policy and grants no credentials.
  Unknown observations block eligibility, including unreachable fleet state.
  A mask of 127 qualifies only for a live preflight. Reconciliation still
  checks current trust and revocation. The listed stages describe what must
  happen. Safe mode alone supplies no verified inverse.
- `deploy reconcile <name> --operator-id <op> [--expected-pending-digest <digest>]
  [--json]` completes an interrupted
  signed activation transaction. The transaction records the intended
  activation and any crash recovery before the history, recovery receipt and
  active pointer are committed. Reconciliation verifies that intent and the
  exact preceding history, then rechecks the target release against current
  trust. A rollback also requires the recorded recovery policy and known-good
  readiness to remain valid. Altered or missing intent, conflicting records,
  changed source and revoked targets stay contained. Successful reconciliation
  returns `reconciled: true`. Save `pending_activation.transaction_digest`
  from `deploy status --json` before reconciling. With that digest supplied,
  a different or already consumed intent fails under the deployment lock.
  An unpinned retry with no pending transaction returns `reconciled: false`.
  Reconciliation never starts a workload. A completed crash rollback reports
  `recovery_stage` as `pointer_committed`.
- `deploy supervise <name> --probe-rollback <digest> --json` uses that same
  digest after the rollback commits. **This runs the real guest repeatedly.**
  Use it only when repeated execution and its side effects are safe. It
  requires the exact active rollback, unchanged policy, compatible local
  fleet and safe-mode state, and fresh admission. A configured remote fleet
  or missing configured fleet store blocks this local check. The supervisor
  retires on an activation change, even for the same release, and rejects
  `--follow-activation`. Each invocation starts a new health monitor.
  Earlier successes earn no credit. Only sustained health on the pinned
  activation yields `recovery_stage` of `restored` and a `restored_activation`.
  Exhausting `--max-runs` while still observing returns a nonzero exit.
- `deploy supersede <name> --expected-pending-digest <digest> --release <id>
  --operator-id <op> --reason <reason> [--json]` replaces a pending decision
  that cannot or should not complete, such as a rollback whose target was
  revoked or whose recovery policy changed. Copy the digest from
  `pending_activation.transaction_digest` in `deploy status --json`. The exact
  digest prevents an old operator request from replacing a newer decision.
  The replacement must be an installed release that passes current source,
  configuration, publisher, trust and build admission. The original target
  can remain revoked or unavailable.

  The store signs a new intent binding the abandoned transaction, the committed
  predecessor, operator and reason before completing any retained journal
  records. It publishes the replacement pointer last. Abandoned activations
  and planned rollback receipts remain inspectable, retain their original
  identities, and never count as committed activations, completed recoveries
  or known-good history. Their crash nonces and recovery sequence numbers
  remain consumed. An interrupted replacement can be completed by `deploy
  reconcile` or an identical `deploy supersede` retry, after fresh admission.
  If that replacement also becomes inadmissible, use its new pending digest
  to authorize another replacement. Repeating a completed request returns
  `already_committed: true` only while that exact replacement is still current;
  a stale request cannot move the pointer back. This is an operator activation
  and never grants an automatic restart. Inspect the outcome, then use
  `deploy run` explicitly.

An operator can opt a long-running release into retirement on an activation
change:

```bash
franken-node deploy run my-service --retire-on-activation --json
```

The supervisor captures the authenticated activation while holding the deployment
lock and binds the child to the same release directory, configuration and
publisher approval. The child and native worker recheck the restriction before
guest execution, and the existing live-control observer checks it during the
run. A newer activation, including reactivating the same release, retires this
run. Publishing a new durable activation intent also retires it even if the
transition stops before updating the pointer; restoring old pointer bytes
cannot conceal the retained newer history. Missing or malformed state, replaced
deployment directories, and changed history fail closed. The watcher receives
no deployment signing key and cannot authorize a replacement.

Retirement uses the normal native cancellation, termination and reap path.
`phase: "activation_interrupted"` is nonzero, records no readiness and never
triggers crash-loop recovery. Its run report retains the existing signed
interruption evidence and any indeterminate external effects; it does not
certify that every effect was rolled back or that worker quiescence was proven.
A refusal before a native session is admitted instead reports
`outcome: "activation_interrupted", admission_only: true`, without inventing
effect evidence. A change first detected by the worker’s last startup gate
can surface as an ordinary failed run; guest execution is still refused. This
option requires Unix directory handles and is refused on other platforms.
Each activation or transaction history is limited to 32 MiB of committed
record bytes for these checks; exceeding the bound refuses continuation.
The interruption phase means the admitted restriction became invalid, not
that a replacement successfully activated. Inspect `deploy status`, reconcile
an unfinished transition if appropriate, and explicitly run the selected
release. An independently authorized single crash-loop restart captures a fresh
restriction when this option is enabled. Without the flag, `deploy run` retains
its ordinary run-once behavior. `deploy activate` does not wait for running
workers to retire.

To let an existing supervisor follow an operator's newly activated release, opt
in explicitly:

```bash
franken-node deploy supervise my-service --follow-activation --max-runs 6 --json
```

This implies retirement on activation changes. Every retired run and every
replacement consumes one run from the same bounded budget. Following requires
the exact old launch's authenticated native admission and outcome: a
cooperatively stopped, reaped worker; a validated final effect ledger with no
failed effects; and either an explicit absence of process-spawn authority or
the existing containment-empty observation. A process reap alone, an interrupted
effect journal, unknown effects, missing receipts, and unproven descendant
cleanup refuse the replacement. This does not certify replay, exactly-once
external effects, or fleet quiescence.

The successor must be a strictly newer committed activation, including an
explicit reactivation of the same release. It passes the ordinary current
source, configuration, publisher, dependency trust, signed release-health and
operator containment gates again. A pending activation requires operator
reconciliation and a new supervisor invocation. The final locked spawn check
binds the exact selected activation. Refusals return
`phase: "activation_follow_refused"`; exhausting the run budget immediately
after retirement returns `phase: "activation_follow_budget_exhausted"`. Both
exit nonzero without starting any further attempt. The completed retirement
is retained in
`attempts`, and `successor_attempt` identifies a later attempted release when
following proceeds. A replacement still has to finish healthy to produce the
ordinary successful report. A final spawn or supervision error preserves the
retirement and the attempted successor's `supervision_error`; it does not
assert whether an unobserved worker began execution, and never retries it.

Post-rollback health probes remain bound to the exact recovery activation and
release. An operator replacement or same-release reactivation stops that
observation with `phase: "post_rollback_activation_changed"`, even when
`--follow-activation` is enabled. It cannot count the replacement's runs toward
the previous rollback's sustained-health certificate; start a new supervision
invocation for the operator's selected activation.

Recovery switches only the activation pointer. Release directories, the
failed release, its crash records and the activation/recovery history are
kept. Each release is its own run scope, so the crash-loop safe mode stays on
the failed release, which can still be inspected and is still refused by a
plain `run`. An operator safe mode on the deployment root blocks every release,
including releases stored outside that root. The admitted native worker retains
the operator scope alongside its own release scope and the existing live-control
observer rechecks both during execution. Entering operator safe mode interrupts
an already-running external release through the normal containment path;
unfinished effects retain their indeterminate state and this interruption never
counts as a native panic. A missing, moved, edited, re-signed or foreign-build candidate is
refused. So is one that fails its current trust admission: the release's
own authenticated trust registry must be current and must not revoke the
approval's publisher key or exact artifact (`trust revoke --artifact-sha256`
in the release project). With no acceptable candidate the deployment stays
contained (`contained_no_known_good`). An edited pointer, policy or release
record fails its signature, so nothing runs. Limits:
- Releases admitted by another build are never selected; re-admit them after an
  upgrade.
- `--restart automatic` starts the selected release once; it is not a process
  manager that keeps restarting a workload.

Concurrent crash and operator updates share a stable sibling lock and replace
the controller atomically after syncing a temporary file. Explicit recovery
retires recorded crash contributions while retaining recent nonce identities,
so replaying an old observation cannot immediately reactivate safe mode.
Expired observations keep their original times and remain uncounted. If the
clock moves backward, the tracking configuration is invalid, or retaining
recent identities would exceed the bounded history, a distinct
`CrashTrackingFailure` reason activates safe mode. A storage failure is
attached to the original panic error; it is never reported as a successful
counter update. Panic errors also expose this result through `run --json`.

`trust-corruption` and `epoch-mismatch` still require an operator-supplied
reason, and inspection commands remain available. A different in-flight panic first
recorded after recovery can start the fresh window.
Exiting requires `franken-node safe-mode exit --confirm --operator-id <id>`
plus the operator attestations (`--trust-state-consistent`,
`--no-unresolved-incidents`, `--evidence-ledger-intact`), which are not
independently verified by the CLI. A custom `--state-dir` is standalone unless
it addresses one of these conventional ancestor state locations. This local
operator control is unsigned and does not protect against an actor permitted
to replace the operator's state files.

### How do I scale up to many fleet nodes?

Default fleet state is the **local durable store**, not a live cluster.
To span nodes, run `franken-node fleet serve --generate-token` on a
coordinator, copy the token file to every node, and set
`[fleet] control_plane_url` / `control_plane_token_path` (or
`FRANKEN_NODE_FLEET_CONTROL_PLANE_URL` /
`FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH`). `franken-node fleet agent
--zone <zone>` then polls the coordinator and heartbeats into it.
`convergence_timeout_seconds` governs how long `fleet release` and `fleet
reconcile` wait for convergence before failing closed.

### What is the difference between `runtime.lanes` and `SchedulerLane`?

`SchedulerLane` is the four-lane logical priority structure built into
the runtime (`ControlCritical`, `RemoteEffect`, `Maintenance`,
`Background`). `runtime.lanes` is the user-facing TOML table of named
lane configs (e.g. `cancel`, `realtime`) that parameterize concrete
bulkheads. Task classes are mapped to named lanes via mapping rules,
and named lanes inherit the priority order of their containing
`SchedulerLane`. Most operators only configure the named lanes; the
four logical lanes are an internal invariant.

### What's `vectors/CHANGELOG.md` for?

Per-vector test data (golden inputs, canonical fixtures, conformance
seeds) has its own changelog at
[`vectors/CHANGELOG.md`](vectors/CHANGELOG.md). Vector bumps are
governance events because they cross-reference signed conformance
artifacts; keeping their history separate from the main `CHANGELOG.md`
lets operators audit golden drift independently of code drift.

### Where do I find runbooks for specific failure modes?

Operator runbooks live under [`docs/runbooks/`](docs/runbooks/). The proof-lane
readiness blocker runbook
([`docs/runbooks/proof_lane_readiness_blockers.md`](docs/runbooks/proof_lane_readiness_blockers.md))
and the recovery runbook generated by `franken-node verify recovery-runbook`
are the two most-used entry points.

---

## About Contributions

*About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

## License

**MIT License with OpenAI/Anthropic Rider.** This is *not* permissive MIT: the
rider grants no rights to OpenAI, Anthropic, their affiliates, or anyone acting
for them, and prohibits incorporating the software (or any derivative work) into
any dataset, training corpus, evaluation harness, or ML pipeline. See the full
terms in [`LICENSE`](LICENSE).
