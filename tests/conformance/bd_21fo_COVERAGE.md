# bd-21fo Governor Conformance Coverage

The [Cargo test target](bd_21fo_governor_conformance.rs) and the
[report command](../../crates/franken-node/src/bin/bd_21fo_governor_conformance.rs)
run the same 19 cases against the Rust governor. A successful run requires
all seven MUST and all twelve SHOULD cases to pass. Use the report from the
revision under review to determine its status.

## Run the checks

From the workspace root, run the integration target on an admitted RCH worker.
It also starts the registered binary and parses its JSON output.

```bash
rch exec --require-remote -- cargo test --locked -p frankenengine-node --features advanced-features --test bd_21fo_governor_conformance
```

To save the results separately, build the binary and run the returned executable.
Set `CARGO_TARGET_DIR` to an approved private destination before building.

```bash
rch exec --require-remote -- cargo build --locked -p frankenengine-node --features advanced-features --bin bd-21fo-governor-conformance
"$CARGO_TARGET_DIR/debug/bd-21fo-governor-conformance" --json
```

The command writes one report to standard output. Without `--json` it writes
Markdown. A failing check, missing row, skipped case, expected failure,
or inconsistent count prevents a successful exit. The MUST percentage
describes seven cases. A score of 100% still requires checking the twelve
SHOULD results and the process exit code.

## Case inventory

All case IDs start with `BD21FO-`. The JSON object `results` is keyed by
the full ID. Each row includes the requirement, level, elapsed milliseconds
and a tagged result. Failed rows include a reason.

| Level | ID suffix | Observable behavior |
|---|---|---|
| MUST | AC-1 | Shadow evaluation leaves the live values unchanged. Approval precedes dispatch. |
| MUST | AC-2 | A four-limit violation leaves the knob untouched and records rejection evidence. |
| MUST | AC-3 | The governor refuses a change to the engine allocator. |
| MUST | INV-SHADOW | Each proposal has one shadow event, including stale proposals. |
| MUST | INV-ENVELOPE | A valid change followed by an unsafe change preserves the approved value. |
| MUST | INV-REVERT | Two changes unwind newest first. A second breach has nothing left to revert. |
| MUST | INV-BOUNDARY | The public list contains exactly five knobs with expected labels and ranges. |
| SHOULD | EVENT-PROPOSED | A cache change records the old and new values. |
| SHOULD | EVENT-SHADOW | A drain timeout change records evaluation before approval. |
| SHOULD | EVENT-SAFETY | All four inclusive safety limits admit a boundary sample. |
| SHOULD | EVENT-APPLIED | The retry budget changes and the audit identifies the proposal. |
| SHOULD | EVENT-REVERTED | Exceeding memory by one unit restores the prior cache size and leaves evidence. |
| SHOULD | ERR-UNSAFE | An envelope violation returns no dispatch payload. |
| SHOULD | ERR-SHADOW-FAIL | An empty trace ID produces an invalid-proposal rejection. |
| SHOULD | ERR-BENEFIT | An unchanged batch size produces a non-beneficial rejection. |
| SHOULD | ERR-BOUNDARY | An internal adjustment emits one engine-boundary error. |
| SHOULD | ERR-READONLY | A locked retry budget rejects an otherwise valid change. |
| SHOULD | EDGE-AUDIT-CAPACITY | After overflow, every retained event matches its expected ID and order. |
| SHOULD | EDGE-CONCURRENT-SUBMIT | Sequential submissions preserve order. Ten callers racing from one baseline yield one approval and nine stale rejections. |

The tests exercise the governor, its dispatch payload and report generation.
A separate runtime benchmark is required to measure application performance.
