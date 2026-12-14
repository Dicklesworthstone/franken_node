# bd-1nfu Verification Summary

## Result
PASS (clean executed verification at commit `3e505a19d`)

## Delivered
- `crates/franken-node/src/security/remote_cap.rs` (including fail-closed `validate_endpoint_prefix_lexical` userinfo/IPv6/port hardening in `8cf15bd51`)
- `crates/franken-node/src/security/mod.rs`
- `crates/franken-node/src/security/network_guard.rs`
- `crates/franken-node/src/cli.rs` (adds `remotecap issue` command surface)
- `crates/franken-node/src/main.rs` (adds issue handler + TTL/operation parsing)
- `docs/specs/remote_cap_contract.md`
- `tests/security/remote_cap_enforcement.rs` (including 32-char `osv-trust-sync-remote-cap-secret` OSV CLI authorization test in `8cf15bd51`)
- `artifacts/10.14/remote_cap_denials.json`
- `artifacts/section_10_14/bd-1nfu/check_report_takeover.json`
- `artifacts/section_10_14/bd-1nfu/verification_evidence.json`

## Executed Verification
- `security::remote_cap` inline `--lib` tests (`RUSTFLAGS="--cfg franken_node_inline_tests"`, `--no-default-features --features control-plane`, RCH `vmi1156319` at `3e505a19d`): **85 passed, 0 failed** (`4.67s`, including `issuance_rejects_non_network_or_malformed_endpoint_prefixes` under `not(feature = "http-client")`).
- `remote_cap_enforcement` integration & live CLI security suite (`--no-default-features --features control-plane,http-client --test remote_cap_enforcement`, RCH `vmi1227854` at `3e505a19d`): **30 passed, 0 failed** (`2.13s`, including live `franken-node trust sync --force` OSV egress authorization and `trust scan --deep` offline fail-closed tests).
- `cargo clippy --no-default-features --features control-plane,http-client --lib --test remote_cap_enforcement -- -D clippy::all -A dead_code -A unused_variables` (RCH `vmi1227854`): **exit 0**.
- `rustfmt --edition 2024 --check crates/franken-node/src/security/remote_cap.rs tests/security/remote_cap_enforcement.rs`: **exit 0**.
- `artifacts/section_10_14/bd-1nfu/check_report_takeover.json`: **7/7 PASS**.
- Live `franken-node remotecap issue` fail-closed CLI smoke: refuses missing signing key, refuses missing `--operator-approved` (`exit 1`), and refuses unrefreshed revocation frontier with structured `franken-node/remotecap-error-cli/v1` JSON.

## Key Outcomes
- `RemoteCap` remains provider-issued and centrally enforced for network-bound operations with zero ambient fallback.
- Lexical endpoint validation when `http-client` is disabled now rejects userinfo (`@`), malformed/unclosed IPv6 literals, non-numeric/out-of-range ports, and port `0` fail-closed (`8cf15bd51`).
- Live OSV `trust sync` and `trust scan --deep` boundaries enforce `RemoteCap` prior to any outbound network request.
