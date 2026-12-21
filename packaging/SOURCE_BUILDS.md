# Pinned sibling source builds

Cargo loads sibling path dependencies, including development dependencies during
workspace resolution. An engine-only checkout is not a complete build input.
The shared `scripts/bootstrap_source.sh` stages `franken_engine`, `frankentui`,
`fastapi_rust`, and `sqlmodel_rust` beside a clean, committed `franken_node`
checkout. It needs Git, Bash, and SHA-256 support, not Python, sudo, `/dp` links,
or Cargo source patches.

```bash
bash scripts/bootstrap_source.sh --workspace "$PWD" \
  --engine-ref "$REVIEWED_ENGINE_COMMIT" \
  --receipt /private/build-inputs.tsv
cargo build --release --locked -p frankenengine-node --bin franken-node
bash scripts/bootstrap_source.sh --workspace "$PWD" \
  --engine-ref "$REVIEWED_ENGINE_COMMIT" --verify-only \
  --receipt /private/build-inputs-after.tsv
cmp /private/build-inputs.tsv /private/build-inputs-after.tsv
```

The receipt parent must already exist outside all input repositories, and the
receipt must be new. The caller selects the engine revision. Supporting revisions
come from that node checkout's `packaging/source-siblings.tsv`; they never fall
back to a current branch. For a new engine checkout a branch or tag may be selected
explicitly; the receipt records its resolved commit. Use that commit for subsequent
offline verification. Reproduction also requires the original node commit.

Existing sibling checkouts are reused only when clean, standalone, and already at
the exact selected commit. Dirty repositories, linked roots or manifest parents,
missing manifests, malformed/incomplete locks, and conflicting receipts are refused.
Nothing resets or removes existing source. An interrupted new fetch can leave an
incomplete checkout that must be inspected rather than silently replaced on retry.
`--verify-only` never fetches or moves a branch.

## Check dependency resolution before compiling

After bootstrap, run the following in the workspace with the pinned Rust
toolchain and registry dependencies already cached.

```bash
python3 scripts/check_sibling_lock_coherence.py --locked-offline --json
```

The default check inspects pins, lock entries and static workflow references.
On a static pass, `locked_metadata_status` is `not_run`. Adding
`--locked-offline` runs `cargo metadata --locked --offline` against the
workspace beside the selected `Cargo.lock`. It selects the dated nightly in
this repository's `rust-toolchain.toml`, even when `--cargo-lock` points
at a workspace with a different default. Install that nightly in advance.
Automatic toolchain installation is disabled during the check.

The `cargo_metadata:locked_offline` check reports the channel and the Cargo
and rustc versions. A successful resolution also records the lock digest
and resolved package count. A stale lock or missing cached crate fails
the check. Inspect the Cargo diagnostic and the bootstrap receipt before
changing any pins. A successful resolution still needs the source receipt to
identify the sibling revisions and a separate build to prove compilation.

Add `--strict-single-gen` to reject even the documented temporary version
waivers. Use the overall verdict to check both requirements.

## Installation

`install.sh --method source --node-ref COMMIT --engine-ref COMMIT` uses the selected
node checkout's bootstrap and supporting-source lock, stamps the actual node/engine
commits into the build environment, and builds with `--locked`. It verifies the
same inputs after compilation before entering the existing staged binary health
check and atomic installation. Cargo errors and source changes preserve the old
installed binary. Historical node revisions without the bootstrap contract are
rejected instead of receiving invented floating dependencies.

The source receipt is printed unless `--quiet` is selected; the installer does not
persist it beyond its temporary workspace. Save the installer output when source
provenance is needed. Release and offline-binary installation retain their existing
archive/checksum/signature boundaries.

## Release integration and limits

The release certification job and all four platform builds use the same bootstrap,
engine pin, supporting-source lock, and committed Cargo lockfile. Each verifies its
source receipt after building, before generated campaign outputs modify the source
workspace. Per-platform receipts must byte-match the certification receipt before
signing. The receipt files have checksum sidecars and are included in the existing
Sigstore signing loop. Missing binaries, checksums, receipts, or mismatched source
sets stop publication. Existing compatibility and close-condition gates remain
mandatory; this does not waive their thresholds or alter the release engine pin.

The pinned supporting revisions are source selections, not a claim that the current
source set has passed compilation or release qualification. A stale Cargo lockfile,
API mismatch, or other build failure must be resolved and tested explicitly; do not
remove `--locked` or introduce development-source patches to manufacture success.

Receipts name Git revisions and the supporting-lock digest. They do not capture
ignored/untracked-ignored build inputs, global Git/Cargo configuration, toolchain
and linker images, downloaded registry contents, or host state. Clean-tree checks
are not filesystem locks against a concurrent hostile process. They establish the
observed source selection, not bit-for-bit cross-platform reproducibility or a
standalone release certificate.

## Binary size profiles and ELF section attribution

`packaging/profiles.toml` sets binary size budgets of `local <= 25 MiB` (stripped),
`dev <= 60 MiB`, and `enterprise <= 80 MiB` (stripped), enforced by
`scripts/check_binary_size_budget.py` (`Cargo.toml` defines `[profile.release-enterprise]`
and `[profile.release-local]`, while `[profile.release-perf]` remains untouched).

Measured x86_64 Linux binaries after `main.rs` decomposition (`bd-reality-20260923-26n9r.56`):

- **`release-enterprise`** (default features, `opt-level = 3`, `lto = "thin"`, `strip = "symbols"`):
  **`69,741,384` bytes (`66.51 MiB`)** — **PASS** `enterprise <= 80.00 MiB` (`13.49 MiB` headroom;
  `-42.27 MiB` / `-38.9%` vs unstripped `108.78 MiB` default release; `.text` `46.46 MiB`,
  `.symtab/.strtab` `0`, `0` violations).
- **`release-local`** (`--no-default-features --features engine,external-commands`,
  `opt-level = "z"`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`,
  `sha256:a3ada383acc0c53618cacb9f8bd72817faea673911eb43785a5268cec987649b`):
  **`62,822,776` bytes (`59.91 MiB`)** — **PASS** `dev <= 60.00 MiB` and `enterprise <= 80.00 MiB`,
  **FAIL (`BSB-001`, `+34.91 MiB`)** against `local <= 25.00 MiB` with `0` strippable bytes
  (`has_symtab = false`, `has_debug_sections = false`).
  - ELF attribution of the `59.91 MiB` irreducible static-link floor: `.text` `36.79 MiB`
    (`38,580,560 B`), `.rodata` `9.21 MiB` (`9,661,864 B`), unwind tables
    (`.eh_frame` `8.36 MiB` + `.gcc_except_table` `2.30 MiB` + `.eh_frame_hdr` `1.08 MiB` =
    `11.74 MiB`, retained for `catch_unwind` containment), `.data.rel.ro`/`.got`/`.data`/`.bss`
    `2.16 MiB`.
  - Because `.text` alone (`36.79 MiB`) exceeds `25 MiB` when statically linking `franken_engine`,
    `fsqlite` (with ICU), `tree-sitter`, and `frankentui`, `packaging/profiles.toml` is **not**
    weakened unilaterally; either dynamic component splitting or an explicit owner-approved budget
    revision is required before `local` can report PASS.

## Tests

```bash
python3 -m unittest discover -s tests -p test_source_bootstrap.py -v
python3 -m unittest discover -s tests -p test_release_source_binding.py -v
```

Checkout tests use actual Git repositories and redirect their network URLs to local
remotes. Installer tests substitute only the compiler boundary and explicitly do
not prove Rust compilation. Release-binding tests execute the actual pre-signing
workflow block with real checksum files; they do not sign or publish a release.
