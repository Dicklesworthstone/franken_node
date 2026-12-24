# Cross-Platform Parity & Fail-Closed Contract

> Authoritative specification for all `#[cfg(target_os = "linux")]` gates under
> `crates/franken-node/src/`. Enforced by `scripts/check_cross_platform_parity.py`.
> Tracked by `bd-reality-20260923-26n9r.56`.

## Policy & Non-Negotiable Rules

1. **No silent degradation on macOS or Windows:** Every CLI command or library
   capability gated behind `#[cfg(target_os = "linux")]` MUST either:
   - provide an explicit non-Linux cross-platform fallback (`cross_platform_fallback`),
   - fail closed with a structured error stating why Linux containment/kernel support is required (`fail_closed_non_linux`), or
   - be strictly a Linux-only test module (`linux_only_test`).
2. **No undocumented Linux-only gates:** Adding `target_os = "linux"` to any file
   not registered in the matrix below fails `scripts/check_cross_platform_parity.py --strict`.
3. **Platform support summary (matches `README.md`):**
   - **Linux x86_64:** Full runtime, Bubblewrap containment, native replay (`--execute`),
     migration autopilot / group-commit atomic rewrite / rollback, lockstep triad,
     live `bench run`, and `fleet serve` / `fleet agent`.
   - **macOS arm64 & Windows x86_64:** Native `franken-node run` execution (without
     Linux Bubblewrap containment), trust cards, signed registry, verifier SDK,
     replay integrity inspection (`--inspect-steps`), and `fleet` control plane.
     Bubblewrap containment (`--containment`), Linux `openat2`/dirfd group-commit
     atomic rewrites (`migrate autopilot` / `migrate rollback`), Linux `strace`
     lockstep syscall audit, and native `--execute` replay fail closed explicitly
     rather than silently bypassing containment.

## Machine-Checked Gate Matrix (28 Files, 428 Occurrences)

The Linux and Not-Linux columns count the polarity of each Linux predicate.
An odd number of enclosing `not(...)` operators makes it negative, including
inside `any(...)` or `all(...)`. The strict check compares both counts.

<!-- PARITY_MATRIX_START -->
| File | Total | Linux | Not-Linux | Category | Non-Linux Contract | Rationale |
|---|---:|---:|---:|---|---|---|
| `crates/franken-node/src/cli.rs` | 2 | 2 | 0 | `migration_linux_only` | `fail_closed_non_linux` | Linux-only `migrate autopilot` intent validation and unit tests; CLI dispatch rejects autopilot on non-Linux. |
| `crates/franken-node/src/cli_handlers/deploy.rs` | 2 | 1 | 1 | `kernel_and_containment` | `cross_platform_fallback` | Resolves current executable via `/proc/self/exe` on Linux with `std::env::current_exe()` fallback on non-Linux. |
| `crates/franken-node/src/cli_handlers/migrate.rs` | 19 | 12 | 7 | `migration_linux_only` | `fail_closed_non_linux` | Linux-only `migrate kit-plan` tree-tx/capsule/minimize imports and `migrate autopilot`/`rollback` fail-closed dispatch on non-Linux. |
| `crates/franken-node/src/cli_handlers/ops.rs` | 2 | 1 | 1 | `kernel_and_containment` | `cross_platform_fallback` | Resolves current executable via `/proc/self/exe` on Linux with `std::env::current_exe()` fallback on non-Linux for self-hash calculation. |
| `crates/franken-node/src/cli_handlers/run.rs` | 4 | 2 | 2 | `kernel_and_containment` | `cross_platform_fallback` | Linux resolves the native worker via `/proc/self/exe`. Other targets use `std::env::current_exe()`. All receipt publishers lock the receipt root across rotation. Linux, Android and Apple use an atomic no-replace rename. Other targets check for an existing archive entry under the publisher lock before renaming. |
| `crates/franken-node/src/cli_handlers/verify_compat.rs` | 2 | 1 | 1 | `migration_linux_only` | `fail_closed_non_linux` | Linux checks signed validation against a pinned transaction. Other targets refuse this request before local lane lookup. |
| `crates/franken-node/src/lib.rs` | 1 | 1 | 0 | `linux_only_test` | `linux_only_test` | Single Linux-specific unit test (`#[cfg(target_os = "linux")] #[test]`). |
| `crates/franken-node/src/migration/mod.rs` | 86 | 54 | 32 | `migration_linux_only` | `fail_closed_non_linux` | Linux `openat2`/dirfd group-commit rewrite transactions, containment smoke runner, and paired `#[cfg(not(target_os = "linux"))]` fail-closed stubs. |
| `crates/franken-node/src/migration/report_attestation.rs` | 6 | 6 | 0 | `migration_linux_only` | `fail_closed_non_linux` | Attestation signing tied to Linux migration execution receipts; caller `migration/mod.rs` fails closed on non-Linux. |
| `crates/franken-node/src/migration/rollout.rs` | 18 | 15 | 3 | `migration_linux_only` | `fail_closed_non_linux` | Linux supports transaction binding for rollout stages and read-only verification of an applied rewrite. Other platforms reject bound promotion and signed rewrite verification. |
| `crates/franken-node/src/migration/rollout_cohort.rs` | 5 | 4 | 1 | `migration_linux_only` | `fail_closed_non_linux` | Validation-suite cohort evaluation on Linux with `not(target_os = "linux")` refusal. |
| `crates/franken-node/src/migration/rollout_signing_tests.rs` | 2 | 2 | 0 | `linux_only_test` | `linux_only_test` | Linux-only rollout signing unit tests. |
| `crates/franken-node/src/migration/rollout_store.rs` | 1 | 1 | 0 | `linux_only_test` | `linux_only_test` | Includes `rollout_signing_tests.rs` under `#[cfg(all(test, target_os = "linux"))]`. |
| `crates/franken-node/src/migration/smoke_directory.rs` | 1 | 1 | 0 | `migration_linux_only` | `fail_closed_non_linux` | Helper for Linux directory-fd rewrite smoke validation; unreachable on non-Linux due to `migration/mod.rs` gate. |
| `crates/franken-node/src/migration/smoke_sequence.rs` | 8 | 7 | 1 | `migration_linux_only` | `fail_closed_non_linux` | Linux smoke-sequence child runner with explicit `not(target_os = "linux")` fail-closed stub. |
| `crates/franken-node/src/ops/compat_corpus_run.rs` | 28 | 21 | 7 | `kernel_and_containment` | `cross_platform_fallback` | Linux process-group/procfs cleanup & unix permission helpers with `not(target_os = "linux")` fallback execution path. |
| `crates/franken-node/src/ops/engine_dispatcher.rs` | 116 | 102 | 14 | `kernel_and_containment` | `fail_closed_non_linux` | Linux supports Bubblewrap containment, procfs probes and the private native factory cache. Other targets refuse containment and disable that cache. A Linux supervisor can authenticate a large graph report bound to the running inode and recheck all live inputs. It can also grant a fresh worker access to authenticated compiled dependencies scoped to that project and graph. The Linux tests check the aggregate size threshold for that grant. Other targets scan and compile directly. The corpus process authority requires both Linux and the engine feature. For signed system executables the Linux supervisor verifies root ownership and sends the file and ancestor identities over its private channel. The worker must match them on launch even when the namespace hides the owner. Linux can verify clean absolute paths with `openat2` and `NO_SYMLINKS`. Other targets and unresolved paths use standard canonicalization. Linux can poll once for the next provider frame. Other targets group only frames already received. Linux may send a small worker request in one nonblocking write. The queued writer sends any unsent suffix on Linux and the entire request elsewhere. All platforms synchronize signed admissions before acknowledging them. A partial direct control write closes the route. |
| `crates/franken-node/src/ops/native_replay.rs` | 18 | 13 | 5 | `kernel_and_containment` | `fail_closed_non_linux` | The supervised worker requires Linux and the engine feature. Contained replay (`--execute`) and time-travel robot execution fail closed on other platforms. Offline integrity verification stays cross-platform. |
| `crates/franken-node/src/ops/native_session_inventory.rs` | 7 | 6 | 1 | `kernel_and_containment` | `cross_platform_fallback` | Linux enumerates with `rustix::fs::RawDir` and can inspect large directories in 16 KiB batches. Other Unix systems use `Dir::read_from` and partition the collected names. Both paths inspect every entry through EOF and apply the same `statat` checks. Only the Linux supervisor uses the existing ticket root for signed graph hints. |
| `crates/franken-node/src/runtime/executable_identity.rs` | 2 | 1 | 1 | `kernel_and_containment` | `cross_platform_fallback` | Linux `rustix::fs::open` regular-file verification (`O_NOFOLLOW`) with `not(target_os = "linux")` `symlink_metadata` + `File::open` fallback for admitted runtime identity checks. |
| `crates/franken-node/src/runtime/lockstep_harness.rs` | 26 | 9 | 17 | `kernel_and_containment` | `cross_platform_fallback` | Linux `strace` syscall-audit capture, Linux-only `/proc/self/fd` execution pinning, and `--compare-filesystem` workspace capture (`not(target_os = "linux")` fails closed on `--compare-filesystem`) vs cross-platform/Unix pipe-draining fallback (`not(target_os = "linux")`). |
| `crates/franken-node/src/security/impossible_default.rs` | 3 | 2 | 1 | `kernel_and_containment` | `fail_closed_non_linux` | Active Linux containment trust-anchor loader; paired `not(target_os = "linux")` refuses unverified process-spawn containment claims. |
| `crates/franken-node/src/security/isolation_backend.rs` | 25 | 22 | 3 | `kernel_and_containment` | `fail_closed_non_linux` | Bubblewrap (`bwrap`) probing, SHA-256 pinning, and namespace flags require Linux. Linux tests check the fixed probe environment with `external-commands` enabled and refusal of explicit containment paths with it disabled. Other platforms report containment unavailable and fail closed. |
| `crates/franken-node/src/supply_chain/module_dependency_topology.rs` | 19 | 18 | 1 | `module_graph_linux_only` | `cross_platform_fallback` | Linux-only root-override fields in topology capture; `not(target_os = "linux")` omits unsupported override metadata cleanly. |
| `crates/franken-node/src/supply_chain/module_file_resolution.rs` | 2 | 2 | 0 | `module_graph_linux_only` | `cross_platform_fallback` | Linux can pin an absolute directory in one `openat2` lookup with `RESOLVE_NO_SYMLINKS`. Other Unix hosts and ineligible paths check the literal and canonical spellings and open the original directory with `O_NOFOLLOW`. All paths exclude operator state. |
| `crates/franken-node/src/supply_chain/module_graph_capsule.rs` | 3 | 3 | 0 | `module_graph_linux_only` | `cross_platform_fallback` | The Linux supervisor seals the live source bytes once when it verifies a signed source-free report. Other Unix systems seal their fresh capture in inventory retention. Both paths verify identical capsule bytes on disk. Workers check the frame digest without retaining a second payload. |
| `crates/franken-node/src/supply_chain/module_resolution_graph.rs` | 12 | 9 | 3 | `module_graph_linux_only` | `fail_closed_non_linux` | Linux-only captured root-override resolution paths; `not(target_os = "linux")` explicitly detects and refuses unsupported root overrides. |
| `crates/franken-node/src/tools/benchmark_suite.rs` | 8 | 7 | 1 | `kernel_and_containment` | `fail_closed_non_linux` | Live triad process runner (`franken-node` vs `node` vs `bun`) uses Linux pipe-drain/process-group isolation; `not(target_os = "linux")` fails closed on live triad execution. |
<!-- PARITY_MATRIX_END -->

## Portability Roadmap

- **Highest-value portable lift candidates (future work):** `crates/franken-node/src/tools/benchmark_suite.rs`
  (macOS Unix process-group triad runner using existing `unix` pipe drain pattern from
  `crates/franken-node/src/runtime/lockstep_harness.rs`) and `crates/franken-node/src/migration/smoke_sequence.rs` (macOS non-bwrap
  smoke execution with explicit containment-unavailable disclosure).
- **Permanently Linux-kernel-bound:** `security/isolation_backend.rs` (`bwrap` user/mount/net
  namespaces), `ops/engine_dispatcher.rs` containment launch, `migration/mod.rs`
  `openat2`/dirfd atomic swaps, and `runtime/lockstep_harness.rs` `strace` syscall audit.
