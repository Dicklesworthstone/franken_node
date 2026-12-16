# bd-n9r Verification Summary

**Bead:** `bd-n9r`  
**Section:** `bootstrap`  
**Timestamp (UTC):** `2026-02-22T01:27:17Z`

## Live resolution check on 16 December 2026

The installed `franken-node` build at `d6929765d` passed 50 checks and six
gate tests. Its `init --no-state --json` output applied the profile after
the file base. The previous simulation reversed those two inputs. The CLI
selected `legacy-risky` over the environment's `strict` value. The assurance
level went from 3 in the file to 1 in the profile and 4 in the environment.
The byte-for-byte replay and the missing-binary rejection both passed.

## Delivered

- Central resolver and merge provenance model in `crates/franken-node/src/config.rs`
- CLI surfaces for config/profile overrides in `crates/franken-node/src/cli.rs`
- Integration in `crates/franken-node/src/cli_handlers/init.rs` and `doctor.rs`
- Example profile config fixture at `config/franken_node.profile_examples.toml`
- Config contract doc at `docs/specs/bootstrap_config_contract.md`
- E2E contract gate at `tests/e2e/config_profile_resolution.sh`
- Gate tests at `tests/test_config_profile_resolution_gate.py`

## Original validation runs from February 2026

| Command | Result |
|---|---|
| `tests/e2e/config_profile_resolution.sh` | PASS |
| `pytest -q tests/test_config_profile_resolution_gate.py` | PASS (`4 passed`) |
| `python3 -m py_compile tests/test_config_profile_resolution_gate.py` | PASS |
| `rch exec -- cargo fmt --check` | FAIL (pre-existing workspace formatting drift) |
| `rch exec -- cargo check --all-targets` | FAIL (pre-existing workspace compile debt) |
| `rch exec -- cargo clippy --all-targets -- -D warnings` | FAIL (pre-existing workspace lint/compile debt) |

## Primary Evidence

- `artifacts/section_bootstrap/bd-n9r/contract_checks.json` (`PASS`, `50/50` checks)
- `artifacts/section_bootstrap/bd-n9r/contract_checks.md`
- `artifacts/section_bootstrap/bd-n9r/resolved_config_snapshot.json`
- `artifacts/section_bootstrap/bd-n9r/rch_quality_summary.json`
- `artifacts/section_bootstrap/bd-n9r/verification_evidence.json`
