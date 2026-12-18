# franken_node external reproduction playbook

Use a prepared checkout to inspect all eight headline claims or run one
procedure offline. The runner needs no private credentials. A recorded
failure, an incomplete result and an invalid report mean different things.

## 1. Environment setup

Start in the root of your canonical Git checkout. The public `git clone`
source is https://github.com/Dicklesworthstone/franken_node.git. Use the
product and engine commits recorded in the campaign you are checking.
For an exploratory run, record the current revisions. Keep the same shell
and working directory for the commands below.

Use Linux x86_64 or macOS arm64 with Git, Bash and Python 3.11 or newer
(includes `tomllib`). For a full run, provision at least four CPU cores,
8 GB RAM and 20 GB free disk plus space for the build cache. Use rustup with
the per-project Rust channel `nightly-2026-09-21` from `rust-toolchain.toml`.
The balanced campaign uses Node.js `v26.15.0` and Bun `1.4.5`. Provide
a prebuilt franken-node for the comparison and Python's `cryptography`
package for Ed25519 signatures. The script uses the prepared
environment and never installs dependencies.

```bash
RUN=$(mktemp -d)
git remote get-url origin
git rev-parse HEAD
python3 --version
rustup show active-toolchain
node --version
bun --version
```

For source qualification, check the three locked sibling revisions in
`packaging/source-siblings.tsv` and the selected engine. This read-only
bootstrap check expects clean repositories and writes its receipt outside
the checkout. If preparing a new environment, the same bootstrap script
without `--verify-only` can fetch absent siblings at the selected revisions.
A refusal leaves the public inspection and local measurement steps available.
Keep the refusal with those results and exclude them from source qualification.

```bash
ENGINE_REF=$(git -C ../franken_engine rev-parse HEAD)
bash scripts/bootstrap_source.sh --workspace "$PWD" --engine-ref "$ENGINE_REF" --receipt "$RUN/source.json" --verify-only
```

## 2. Fixture download and offline checksums

The checkout supplies the fixtures. HC-001 includes all tracked files under
its `corpus_root`. Each `inputs` list in
`docs/headline_claims.toml` names the tracked files needed by that procedure.
The runner compares local bytes to the committed Git blobs and records
SHA-256 digests in `inputs_sha256`, `procedure_sha256` and the campaign.
A missing file, redirected path, or changed byte invalidates that mapping.
Use the committed inputs for the selected revision. There is no separate
fixture generator or network download during planning.

```bash
python3 scripts/check_external_reproduction.py --json
python3 scripts/reproduce.py --dry-run --json > "$RUN/plan.json"
python3 scripts/check_tnr_ci_verification_gate.py --report "$RUN/plan.json" --allow-planned --json
```

Expect eight rows with `run_mode = plan`, `execution_state = planned` and
`result_kind = not_run`. Only the explicit planning check accepts a valid
`PLANNED` report. The external playbook check validates mappings and commands.
Neither check executes the eight procedures.

## 3. Benchmark execution

Select the prepared binary before both runs. First run the migration check.
It should take seconds. A passing pathway inspection returns
`overall_passed = true` and `procedure_result = pass`. The installed
probe below determines the headline result. Continue to the integrity
check even when the runner exits 1.

```bash
export FRANKEN_NODE_BIN="${FRANKEN_NODE_BIN:-$PWD/target/release-local/franken-node}"
python3 scripts/reproduce.py --claim HC-004 --output-dir "$RUN/migration" --json
python3 scripts/check_tnr_ci_verification_gate.py --report "$RUN/migration/reproduction_report.json" --json
```

For the aggregate, keep the same binary. Allow minutes for the comparison and additional time
for any Rust jobs. The default deadline per procedure is 300 seconds.
With no `sbh`, no `rch`, or failed disk admission, module checks are
recorded as skipped and remain unqualified.

```bash
python3 scripts/reproduce.py --skip-install --json --output-dir "$RUN/all"
python3 scripts/check_tnr_ci_verification_gate.py --report "$RUN/all/reproduction_report.json" --json
```

Each execution creates a new directory. Preserve its `reproduction_report.json`
and `artifacts/tnr/` together. The latter holds per-procedure JSON stdout,
`reproduction_transcript.jsonl` and `reproduction_metrics_snapshot.json`.
Start again with a fresh `RUN` to repeat the campaign.
If either checkout moves during execution, the report records both revisions
under `revision_drift` and returns `ERROR`. Individual observations remain
available for diagnosis. Repeat the run with both revisions held fixed.

## 4. Result comparison

The registry supplies `procedure_ref`, `harness_kind`, `measurement_key`,
`evidence_kind` and the pass/fail threshold. These are the current scopes.

| Claim | Successful procedure measurement | What it checks |
|---|---|---|
| HC-001 | `verdict = PASS` | Recorded compatibility checks plus a fresh three-runtime run of the entire project corpus. |
| HC-002 | `verdict = PASS` | Trust-card structure plus installed admission, signature tamper rejection and revocation. |
| HC-003 | `verdict = PASS` | Live six-workload comparison with Node.js and Bun in the same invocation. |
| HC-004 | `overall_passed = true` | Pathway structure plus installed rewrite, restart, guest output and exact rollback. |
| HC-005 | `verdict = PASS` | Security doctrine checks. |
| HC-006 | `verdict = PASS` | Health and rollout module checks. The 50 ms budget needs a separate timing measurement. |
| HC-007 | `verdict = PASS` | Fencing module checks. Identical-input replay still needs an independent observation. |
| HC-008 | `verdict = PASS` | Health and rollout module checks. The complete transition matrix still needs verification. |

HC-001 copies the tracked corpus to a private directory and runs
`ops compat-corpus-run` with `--require-node-reference`. Allow several
minutes. Increase `--timeout-seconds` for slower hosts. Inspect
`artifacts/tnr/HC-001.runtime.json` for the exit and observations.
An executable that rejects multi-file fixtures produces `ERROR` and fails
the evidence check. Keep those fixtures in the inventory. The declared
`corpus_version` must match the captured inputs, including project files.
The original recorded gate stays in force even if the fresh run improves.

Inspect `runtime_measurement` and `artifacts/tnr/HC-002.runtime.json` or
`artifacts/tnr/HC-004.runtime.json` for the additional checks. Both run
generated projects in private temporary directories. HC-002 checks the HMAC
of each card, corrupts a copy of the active card, then revokes the original
and reopens it in a fresh process. HC-004 compares every application file,
including the lockfile, and checks that both generated configuration files
remain unchanged. The reserved state and backup directories are excluded.
It requires the two declared tests on Node, Bun and the native runtime, the
same journal across processes and matching guest output after restoration.
These probes cover the named scenarios only. The observations omit keys,
guest output and project contents.

HC-003 interleaves 30 measured runs after five warmups per runtime and workload,
using the minimum counts in `perf/budgets.toml`. Each workload must
agree on output and exit successfully. To account for variance, the upper
95% bootstrap bound of the candidate to Node median latency ratio must be
at most 1.10 on every workload. Keep failures even when pins differ.
Check `runtime_pins` and `pin_mismatches` before attributing measurements
to a revision. Read `cold_start_verdict` for the separate `ci_dev`
budget. Both the first launch of `hello` and its subsequent median must be
at most 200 ms. Either duration at or above 160 ms triggers a warning.
A passing cold-start check cannot offset a lost comparison.
Keep the same executables in place during validation. An embedded signature
checks consistency under the included key. It does not identify a trusted owner.

For an executed `erp-report.v3` report, check `procedure_result` separately
from `result_kind`. Structural, recorded or module success alone leaves
`missing_evidence`. A missing binary or mismatched build pins cannot earn
a pass. A measured failure stays visible even on an older build.
An error takes precedence over a failed threshold,
which takes precedence over missing evidence. The runner returns 1 for
`ERROR`, `FAIL` or `INCOMPLETE`. Only a fully passing selection returns
0 for execution. Check `claim_filter` before using any aggregate.

The TNR gate checks consistency against this checkout, captured producer
output, ordered events, counters and report digest. Its own `PASS` means
the data agree. Read `reproduction_verdict` for the outcome. A local
consistency check cannot authenticate a producer or qualify a release.
Keep earlier report versions for historical comparison only.

## 5. Troubleshooting

- If Rust is unavailable, check the pinned channel and components. Never
  substitute an unpinned nightly for a campaign.
- For a checksum failure, check the selected commit and local edits to the
  named input. Preserve the observed bytes and obtain the committed version
  before repeating. The compatibility procedure also reads the Beads ledger.
- For a missing runtime, compare executable paths, versions and compiled
  revisions. An absent binary cannot yield a latency measurement.
- For low disk space or an unavailable worker, retain the recorded reason.
  Retry only after build admission succeeds. For a timeout, use a fresh
  directory and a larger positive `--timeout-seconds` value.
- If the report fails integrity checks, verify the product and engine
  revisions, selected procedures and companion files together. Never
  reconstruct missing producer output from a summary.
