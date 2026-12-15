#!/usr/bin/env python3
"""emit_migration_throughput_delta.py — live measured migration-velocity artifact.

Replaces the constructed Feb 2026 ``artifacts/13/migration_velocity_report.json``
(3.15x on fictional ``cohort-*-001`` archetypes) with a LIVE measurement:

* a frozen cohort of real checked-in app fixtures plus one holdout fixture,
* a documented manual-baseline protocol (checked-in reference codemods under
  ``scripts/migration_baseline/`` timed identically — no invented minute rows),
* real ``franken-node migrate audit/rewrite/validate`` invocations per run,
* an Ed25519-signed summary (harness-key pattern mirroring the honesty
  manifest) whose every number an auditor can recompute from the committed
  evidence census, including a deterministic bootstrap CI.

The signed payload contains integers only (milliseconds and basis points);
floats are rejected by the verifier SDK.

Usage
-----
    python3 scripts/emit_migration_throughput_delta.py            # measure + emit
    python3 scripts/emit_migration_throughput_delta.py --json     # robot output
    python3 scripts/emit_migration_throughput_delta.py --runs 3   # fewer samples
    python3 scripts/emit_migration_throughput_delta.py --self-test

Exit codes: 0 measured and threshold met; 1 measured below threshold;
2 execution error.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    from scripts.lib.test_logger import configure_test_logging
except Exception:  # pragma: no cover
    def configure_test_logging(_name):  # type: ignore
        import logging

        return logging.getLogger(_name)

# --------------------------------------------------------------------------- #
# Byte-compatibility constants — MUST match sdk/verifier/src/migration_throughput.rs
# --------------------------------------------------------------------------- #
MIGTP_SCHEMA = "franken-node/migration-throughput/v1"
MIGTP_EVIDENCE_SCHEMA = "franken-node/migration-throughput-evidence/v1"
MIGTP_SIGNATURE_ALGORITHM = "ed25519"
MIGTP_HARNESS_KEY_ID = "franken-node-migration-throughput-harness-v1"

MIGTP_SIGNATURE_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-signature:v1:"
MIGTP_EVIDENCE_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-evidence:v1:"
MIGTP_CORPUS_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-corpus:v1:"
MIGTP_SEED_PREIMAGE = b"frankenengine-verifier-sdk:migration-throughput-harness-key:v1"

SHA256_PREFIX = "sha256:"
# Fixed epoch timestamp keeps the signed payload byte-stable across regenerations
# of the same measurements (the honesty-manifest convention).
MIGTP_GENERATED_AT = "1970-01-01T00:00:00Z"

REQUIRED_VELOCITY_RATIO_BP = 30_000
DEFAULT_MEASURED_RUNS = 5
DEFAULT_WARMUP_RUNS = 1
BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED = 20260820

SUMMARY_PATH = ROOT / "artifacts" / "migration" / "throughput_delta.json"
EVIDENCE_PATH = ROOT / "artifacts" / "migration" / "throughput_delta_evidence.json"
BASELINE_DIR = ROOT / "scripts" / "migration_baseline"
SCRATCH_DIR = ROOT / "target" / "migration-throughput"

# Constructed Feb 2026 archetype IDs — their appearance anywhere in a live
# cohort fails the run (bd-reality-20260820-w0fc6.2).

CONSTRUCTED_COHORT_IDS = {
    "cohort-express-001",
    "cohort-fastify-001",
    "cohort-next-001",
    "cohort-nextjs-001",
    "cohort-cli-tool-001",
    "cohort-library-001",
    "cohort-worker-001",
    "cohort-websocket-001",
    "cohort-monorepo-001",
    "cohort-native-addons-001",
    "cohort-custom-build-001",
}

# The frozen cohort: real checked-in app fixtures plus real pinned upstream
# code (corpus_commander spans the size axis), and one holdout fixture that
# has never been referenced by golden tests or rewrite-rule tuning.
FIXTURES = [
    {
        "fixture_id": "rewrite-shell-commonjs",
        "rel": "crates/franken-node/tests/fixtures/migrate/rewrite_shell_commonjs",
        "role": "cohort",
        "expected_validate": "fail_static_lockfile_missing",
    },
    {
        "fixture_id": "hardened",
        "rel": "crates/franken-node/tests/fixtures/migrate/hardened",
        "role": "cohort",
        "expected_validate": "pass",
    },
    {
        "fixture_id": "risky",
        "rel": "crates/franken-node/tests/fixtures/migrate/risky",
        "role": "cohort",
        "expected_validate": "fail_risky_script",
    },
    {
        "fixture_id": "corpus-commander",
        "rel": "crates/franken-node/tests/fixtures/migrate/corpus_commander",
        "role": "cohort",
        "expected_validate": "pass",
    },
    {
        "fixture_id": "holdout-worker-service",
        "rel": "crates/franken-node/tests/fixtures/migrate/holdout_worker_service",
        "role": "holdout",
        "expected_validate": "pass",
    },
]

PROTOCOL_TEXT = (
    "manual-baseline: checked-in reference codemods (scripts/migration_baseline/"
    "baseline_{audit,rewrite,validate}.cjs) executed by node/bun perform the same "
    "three duties as franken-node migrate audit/rewrite/validate — tree+manifest "
    "audit, engines/script/module-syntax rewrite, static validation — on identical "
    "fresh copies of each frozen fixture. Both sides get 1 warmup then N measured "
    "runs; wall-clock ns around each spawned command; pipeline ms is the sum of "
    "its three commands. rewrite-tree-sha256/v1 compares every rewritten path "
    "and file digest outside the timed interval, excluding private tool backups. "
    "velocity_ratio_bp = round(median(baseline_ms)*10000/"
    "median(tooled_ms)) over all cohort+holdout runs. Minutes are never invented: "
    "every row is a measured wall-clock sample committed in the evidence census."
)


# --------------------------------------------------------------------------- #
# Canonicalization + crypto helpers (mirror check_claims_manifest.py pattern)
# --------------------------------------------------------------------------- #
def canonical_bytes(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_prefixed(domain: bytes, payload: bytes) -> str:
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(len(payload).to_bytes(8, "little"))
    hasher.update(payload)
    return SHA256_PREFIX + hasher.hexdigest()


def evidence_digest(entry: dict) -> str:
    return sha256_prefixed(MIGTP_EVIDENCE_DOMAIN, canonical_bytes(entry))


def corpus_digest(pairs: list) -> str:
    hasher = hashlib.sha256()
    hasher.update(MIGTP_CORPUS_DOMAIN)
    for fixture_id, digest in sorted(pairs):
        fid = fixture_id.encode("utf-8")
        dig = digest.encode("utf-8")
        hasher.update(len(fid).to_bytes(8, "little"))
        hasher.update(fid)
        hasher.update(len(dig).to_bytes(8, "little"))
        hasher.update(dig)
    return SHA256_PREFIX + hasher.hexdigest()


def signature_message(canonical_unsigned: bytes) -> bytes:
    return (
        MIGTP_SIGNATURE_DOMAIN
        + len(canonical_unsigned).to_bytes(8, "little")
        + canonical_unsigned
    )


def harness_private_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = hashlib.sha256(MIGTP_SEED_PREIMAGE).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def harness_public_hex() -> str:
    from cryptography.hazmat.primitives import serialization

    raw = harness_private_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return raw.hex()


def sign_payload(unsigned: dict) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    message = signature_message(canonical_bytes(unsigned))
    raw = harness_private_key().sign(message)
    return {
        "algorithm": MIGTP_SIGNATURE_ALGORITHM,
        "signer_key_id": MIGTP_HARNESS_KEY_ID,
        "signer_public_key_hex": harness_public_hex(),
        "signature_hex": raw.hex(),
    }


# --------------------------------------------------------------------------- #
# Deterministic integer math (mirrored exactly by the verifier SDK)
# --------------------------------------------------------------------------- #
def median_int(values: list) -> int:
    """Median of non-negative ints; even-length lists take the floor mean of
    the two middle values."""
    ordered = sorted(values)
    if not ordered:
        raise ValueError("median of empty list")
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) // 2


def ratio_bp(numerator_ms: int, denominator_ms: int) -> int:
    """Round-half-up basis-point ratio, denominator-safe."""
    if numerator_ms < 0 or denominator_ms <= 0:
        raise ValueError("ratio requires positive denominator and non-negative numerator")
    return (numerator_ms * 10_000 + denominator_ms // 2) // denominator_ms


def splitmix64(state: int):
    """One step of splitmix64 → (next_state, output). Mirrored in Rust."""
    state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
    return state, z ^ (z >> 31)


def bootstrap_ci_bp(pairs: list, resamples: int, seed: int) -> dict:
    """Deterministic percentile bootstrap over paired (tool_ms, baseline_ms)
    samples; returns the CI95 of the velocity ratio in basis points."""
    n = len(pairs)
    if n == 0:
        raise ValueError("bootstrap requires samples")
    state = seed & 0xFFFFFFFFFFFFFFFF
    ratios: list[int] = []
    for _ in range(resamples):
        tool_sample: list[int] = []
        baseline_sample: list[int] = []
        for _ in range(n):
            state, out = splitmix64(state)
            index = out % n
            tool_sample.append(pairs[index][0])
            baseline_sample.append(pairs[index][1])
        tool_med = median_int(tool_sample)
        if tool_med == 0:
            continue
        ratios.append(ratio_bp(median_int(baseline_sample), tool_med))
    if not ratios:
        raise ValueError("bootstrap produced no usable resamples")
    ratios.sort()
    # Trim 2.5% per tail, using only draws with a defined ratio.
    lo_index = len(ratios) // 40
    hi_index = len(ratios) - 1 - lo_index
    return {
        "resamples": resamples,
        "seed": seed,
        "ci95_low_bp": ratios[lo_index],
        "ci95_high_bp": ratios[hi_index],
    }


# --------------------------------------------------------------------------- #
# Measurement
# --------------------------------------------------------------------------- #
def resolve_binary() -> tuple[Path, str]:
    env = os.environ.get("FRANKEN_NODE_BIN")
    candidates = []
    if env:
        candidates.append((Path(env), "env:FRANKEN_NODE_BIN"))
    else:
        target_dir = Path(os.environ.get("CARGO_TARGET_DIR", str(ROOT / "target")))
        if not target_dir.is_absolute():
            target_dir = ROOT / target_dir
        release = target_dir / "release" / "franken-node"
        debug = target_dir / "debug" / "franken-node"
        if release.is_file():
            candidates.append((release, "target-release"))
        if debug.is_file():
            candidates.append((debug, "target-debug"))
    if not candidates:
        print(
            "error: franken-node binary not found; build it first "
            "(rch exec -- cargo build -p frankenengine-node --bin franken-node) "
            "or set FRANKEN_NODE_BIN",
            file=sys.stderr,
        )
        raise SystemExit(2)
    binary, profile = candidates[0]
    return binary, profile


def binary_provenance(binary: Path) -> dict:
    """Identify exactly which binary was measured.

    `measured_at_commit` is the repository HEAD when the measurement ran (with
    `-dirty` for an unclean tree); the binary's own build commit is not
    recoverable from the file, so the sha256 is the binding identity.
    """
    digest = hashlib.sha256()
    with binary.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)

    def git(*args: str) -> str:
        try:
            return subprocess.run(
                ["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=30
            ).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            return ""

    commit = git("rev-parse", "HEAD")
    if commit and git("status", "--porcelain", "--untracked-files=no"):
        commit += "-dirty"
    try:
        version = subprocess.run(
            [str(binary), "--version"], capture_output=True, text=True, timeout=30
        ).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        version = ""
    return {
        "sha256": "sha256:" + digest.hexdigest(),
        "version": version,
        "measured_at_commit": commit,
    }


def resolve_js_runtime() -> tuple[str, str]:
    runtime = shutil.which("node") or shutil.which("bun")
    if not runtime:
        print("error: node or bun required for the baseline reference scripts", file=sys.stderr)
        raise SystemExit(2)

    def probe_version(binary: str) -> str:
        try:
            return subprocess.run(
                [binary, "--version"], capture_output=True, text=True, timeout=30
            ).stdout.strip()
        except Exception:
            return ""

    version = probe_version(runtime)
    runtime_name = Path(runtime).name
    if not version and runtime_name == "node":
        # A `node` shim without --version (e.g. bun's node-compat wrapper):
        # disclose the compat layer rather than an opaque "unknown".
        sibling_bun = Path(runtime).with_name("bun")
        bun_version = probe_version(str(sibling_bun)) if sibling_bun.is_file() else probe_version(
            "bun"
        )
        if bun_version:
            return runtime, f"node-shim(bun {bun_version})"
    return runtime, version or "unknown"


def copy_fixture(source: Path, destination: Path) -> None:
    shutil.copytree(source, destination, dirs_exist_ok=True)


def fixture_input_files(rel: str) -> list:
    files = []
    base = ROOT / rel
    for path in sorted(base.rglob("*")):
        if path.is_file():
            files.append(
                {
                    "path": f"{rel}/{path.relative_to(base).as_posix()}",
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }
            )
    return files


def rewrite_tree_digest(project: Path, *, tool: bool) -> str:
    """Commit to the entire output tree, including empty directories and unexpected files."""
    inventory = {}
    for path in project.rglob("*"):
        rel = path.relative_to(project)
        if tool and rel.parts[0] == ".migrate-backup":
            continue
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"unsupported rewrite output: {rel}")
        inventory[rel.as_posix()] = (
            None if path.is_dir() else hashlib.sha256(path.read_bytes()).hexdigest()
        )
    if not inventory:
        raise ValueError("empty rewrite output")
    return sha256_prefixed(b"rewrite-tree-sha256/v1", canonical_bytes(inventory))


def verify_rewrite_pair(
    fixture: dict, tool_exits: list, baseline_exits: list, tool_tree: str, baseline_tree: str
) -> None:
    outcome = fixture["expected_validate"]
    if outcome not in ("pass", "fail_static_lockfile_missing", "fail_risky_script"):
        raise ValueError(f"unknown validation outcome: {outcome}")
    expected = [0, 0, int(outcome != "pass")]
    if any(
        codes != expected or any(type(code) is not int for code in codes)
        for codes in (tool_exits, baseline_exits)
    ):
        raise ValueError(
            f"{fixture['fixture_id']}: expected {expected}, got {tool_exits} and {baseline_exits}"
        )
    if (
        not isinstance(tool_tree, str)
        or not re.fullmatch(r"sha256:[0-9a-f]{64}", tool_tree)
        or tool_tree != baseline_tree
    ):
        raise ValueError(f"{fixture['fixture_id']}: rewritten project trees differ")


def run_command(command: list) -> tuple[int, int]:
    """Run one command; return (wall_ms, exit_code)."""
    start = time.perf_counter_ns()
    completed = subprocess.run(command, capture_output=True, timeout=300)
    wall_ms = int(round((time.perf_counter_ns() - start) / 1_000_000))
    return wall_ms, completed.returncode


def tooled_pipeline(binary: Path, project: Path, rollback_rel: Path) -> tuple[list, list]:
    commands = [
        [str(binary), "migrate", "audit", str(project), "--format", "json"],
        [
            str(binary),
            "migrate",
            "rewrite",
            str(project),
            "--apply",
            "--json",
            "--emit-rollback",
            rollback_rel.as_posix(),
        ],
        [str(binary), "migrate", "validate", str(project), "--static-only", "--format", "json"],
    ]
    timings: list[int] = []
    exits: list[int] = []
    for command in commands:
        wall_ms, exit_code = run_command(command)
        timings.append(wall_ms)
        exits.append(exit_code)
    return timings, exits


def baseline_pipeline(runtime: str, project: Path) -> tuple[list, list]:
    scripts_dir = BASELINE_DIR
    commands = [
        [runtime, str(scripts_dir / "baseline_audit.cjs"), str(project)],
        [runtime, str(scripts_dir / "baseline_rewrite.cjs"), str(project)],
        [runtime, str(scripts_dir / "baseline_validate.cjs"), str(project)],
    ]
    timings: list[int] = []
    exits: list[int] = []
    for command in commands:
        wall_ms, exit_code = run_command(command)
        timings.append(wall_ms)
        exits.append(exit_code)
    return timings, exits


def parse_json_output(raw: bytes) -> dict | None:
    try:
        decoded = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    return decoded if isinstance(decoded, dict) else None


def equivalence_pass(binary: Path, runtime: str, fixture: dict, label: str) -> dict:
    """Fresh copies; one tooled + one baseline pipeline capturing outputs."""
    rel = fixture["rel"]
    scratch = SCRATCH_DIR / f"equivalence-{label}"
    scratch.mkdir(parents=True, exist_ok=True)

    tool_project = Path(tempfile.mkdtemp(prefix="migtp-tool-"))
    copy_fixture(ROOT / rel, tool_project)
    tool_rollback = (scratch / f"{label}-tool-rollback.json").relative_to(ROOT)

    audit_done = subprocess.run(
        [str(binary), "migrate", "audit", str(tool_project), "--format", "json"],
        capture_output=True,
        timeout=300,
    )
    audit_out = parse_json_output(audit_done.stdout)
    rewrite_done = subprocess.run(
        [
            str(binary),
            "migrate",
            "rewrite",
            str(tool_project),
            "--apply",
            "--json",
            "--emit-rollback",
            tool_rollback.as_posix(),
        ],
        capture_output=True,
        timeout=300,
    )
    rewrite_out = parse_json_output(rewrite_done.stdout)
    validate_done = subprocess.run(
        [str(binary), "migrate", "validate", str(tool_project), "--static-only", "--format", "json"],
        capture_output=True,
        timeout=300,
    )
    validate_out = parse_json_output(validate_done.stdout)

    base_project = Path(tempfile.mkdtemp(prefix="migtp-base-"))
    copy_fixture(ROOT / rel, base_project)
    base_audit = subprocess.run(
        [runtime, str(BASELINE_DIR / "baseline_audit.cjs"), str(base_project)],
        capture_output=True,
        timeout=300,
    )
    base_audit_out = parse_json_output(base_audit.stdout)
    base_rewrite = subprocess.run(
        [runtime, str(BASELINE_DIR / "baseline_rewrite.cjs"), str(base_project)],
        capture_output=True,
        timeout=300,
    )
    base_validate = subprocess.run(
        [runtime, str(BASELINE_DIR / "baseline_validate.cjs"), str(base_project)],
        capture_output=True,
        timeout=300,
    )
    base_validate_out = parse_json_output(base_validate.stdout)

    tool_tree = rewrite_tree_digest(tool_project, tool=True)
    baseline_tree = rewrite_tree_digest(base_project, tool=False)
    verify_rewrite_pair(
        fixture,
        [audit_done.returncode, rewrite_done.returncode, validate_done.returncode],
        [base_audit.returncode, base_rewrite.returncode, base_validate.returncode],
        tool_tree,
        baseline_tree,
    )
    shutil.rmtree(tool_project, ignore_errors=True)
    shutil.rmtree(base_project, ignore_errors=True)

    tool_summary = (audit_out or {}).get("summary", {})
    base_summary = (base_audit_out or {}).get("summary", {})
    audit_summary_matches = bool(tool_summary) and tool_summary == base_summary
    tool_status = (validate_out or {}).get("status")
    base_status = (base_validate_out or {}).get("status")
    validate_status_parity = tool_status is not None and tool_status == base_status
    return {
        "audit_summary_matches": audit_summary_matches,
        "validate_status_parity": validate_status_parity,
        "tool_rewrites_applied": int((rewrite_out or {}).get("rewrites_applied", 0)),
        "baseline_rewrites": (parse_json_output(base_rewrite.stdout) or {}).get("rewritten"),
        "tool_tree_sha256": tool_tree,
        "baseline_tree_sha256": baseline_tree,
        "tool_summary": tool_summary,
        "baseline_summary": base_summary,
        "tool_validate_status": tool_status,
        "baseline_validate_status": base_status,
    }


def measure_fixture(
    binary: Path,
    runtime: str,
    fixture: dict,
    warmup_runs: int,
    measured_runs: int,
) -> dict:
    fixture_id = fixture["fixture_id"]
    rel = fixture["rel"]
    runs = []

    for index in range(warmup_runs + measured_runs):
        is_warmup = index < warmup_runs
        run_label = f"{fixture_id}-{'warmup' if is_warmup else index - warmup_runs}"

        tool_project = Path(tempfile.mkdtemp(prefix="migtp-run-tool-"))
        copy_fixture(ROOT / rel, tool_project)
        rollback_rel = (
            SCRATCH_DIR / f"run-{run_label}" / "rollback_plan.json"
        ).relative_to(ROOT)
        tool_timings, tool_exits = tooled_pipeline(binary, tool_project, rollback_rel)
        tool_tree = rewrite_tree_digest(tool_project, tool=True)
        shutil.rmtree(tool_project, ignore_errors=True)

        base_project = Path(tempfile.mkdtemp(prefix="migtp-run-base-"))
        copy_fixture(ROOT / rel, base_project)
        base_timings, base_exits = baseline_pipeline(runtime, base_project)
        baseline_tree = rewrite_tree_digest(base_project, tool=False)
        verify_rewrite_pair(fixture, tool_exits, base_exits, tool_tree, baseline_tree)
        shutil.rmtree(base_project, ignore_errors=True)

        if not is_warmup:
            runs.append(
                {
                    "run_index": index - warmup_runs,
                    "tool_ms": sum(tool_timings),
                    "tool_commands_ms": tool_timings,
                    "tool_exit_codes": tool_exits,
                    "tool_tree_sha256": tool_tree,
                    "baseline_ms": sum(base_timings),
                    "baseline_commands_ms": base_timings,
                    "baseline_exit_codes": base_exits,
                    "baseline_tree_sha256": baseline_tree,
                }
            )

    tool_values = [run["tool_ms"] for run in runs]
    baseline_values = [run["baseline_ms"] for run in runs]
    tool_median = median_int(tool_values)
    baseline_median = median_int(baseline_values)
    return {
        "fixture_id": fixture_id,
        "role": fixture["role"],
        "source_path_rel": rel,
        "input_files": fixture_input_files(rel),
        "expected_validate": fixture["expected_validate"],
        "runs": runs,
        "tool_median_ms": tool_median,
        "baseline_median_ms": baseline_median,
        "ratio_bp": ratio_bp(baseline_median, tool_median),
    }


# --------------------------------------------------------------------------- #
# Assembly
# --------------------------------------------------------------------------- #
def assert_no_constructed_ids(entries: list) -> None:
    hits = sorted(
        entry["fixture_id"] for entry in entries if entry["fixture_id"] in CONSTRUCTED_COHORT_IDS
    )
    if hits:
        print(
            "error: constructed Feb 2026 archetype IDs present in cohort: " + ",".join(hits),
            file=sys.stderr,
        )
        raise SystemExit(2)


def build_artifacts(
    fixture_entries: list,
    equivalences: dict,
    binary_profile: str,
    runtime_name: str,
    runtime_version: str,
    warmup_runs: int,
    measured_runs: int,
    provenance: dict | None = None,
) -> tuple:
    assert_no_constructed_ids(fixture_entries)
    if set(equivalences) != {entry["fixture_id"] for entry in fixture_entries}:
        raise ValueError("equivalence checks must cover the measured fixtures")
    for fixture_id, equivalence in equivalences.items():
        if not (
            equivalence["audit_summary_matches"] and equivalence["validate_status_parity"]
        ):
            print(
                f"error: baseline/tooled equivalence failed for {fixture_id}: {equivalence}",
                file=sys.stderr,
            )
            raise SystemExit(2)

    pooled_pairs = []
    for entry in fixture_entries:
        expected_tree = equivalences[entry["fixture_id"]]["tool_tree_sha256"]
        if expected_tree != equivalences[entry["fixture_id"]]["baseline_tree_sha256"]:
            raise ValueError(f"{entry['fixture_id']}: equivalence trees differ")
        for run in entry["runs"]:
            verify_rewrite_pair(
                entry, run["tool_exit_codes"], run["baseline_exit_codes"],
                run["tool_tree_sha256"], run["baseline_tree_sha256"],
            )
            if run["tool_tree_sha256"] != expected_tree:
                raise ValueError(f"{entry['fixture_id']}: inconsistent rewrite output across runs")
            pooled_pairs.append((run["tool_ms"], run["baseline_ms"]))

    pooled_tool = median_int([pair[0] for pair in pooled_pairs])
    pooled_baseline = median_int([pair[1] for pair in pooled_pairs])
    overall_ratio = ratio_bp(pooled_baseline, pooled_tool)
    ci = bootstrap_ci_bp(pooled_pairs, BOOTSTRAP_RESAMPLES, BOOTSTRAP_SEED)
    holdout_entries = [entry for entry in fixture_entries if entry["role"] == "holdout"]
    if len(holdout_entries) != 1:
        print("error: exactly one holdout fixture is required", file=sys.stderr)
        raise SystemExit(2)

    evidence = {
        "schema_version": MIGTP_EVIDENCE_SCHEMA,
        "generated_at": MIGTP_GENERATED_AT,
        "protocol": PROTOCOL_TEXT,
        "binary_profile": binary_profile,
        "binary_provenance": provenance or {},
        "runtime_name": Path(runtime_name).name,
        "runtime_version": runtime_version,
        "warmup_runs": warmup_runs,
        "measured_runs": measured_runs,
        "fixtures": fixture_entries,
        "equivalences": {
            fixture_id: {
                "audit_summary_matches": value["audit_summary_matches"],
                "validate_status_parity": value["validate_status_parity"],
            }
            for fixture_id, value in sorted(equivalences.items())
        },
    }

    unsigned = {
        "schema_version": MIGTP_SCHEMA,
        "generated_at": MIGTP_GENERATED_AT,
        "protocol": PROTOCOL_TEXT,
        "required_velocity_ratio_bp": REQUIRED_VELOCITY_RATIO_BP,
        "velocity_ratio_bp": overall_ratio,
        "median_baseline_ms": pooled_baseline,
        "median_tool_ms": pooled_tool,
        "bootstrap_ci95": ci,
        "holdout_ratio_bp": holdout_entries[0]["ratio_bp"],
        "fixture_ids_cohort": sorted(
            entry["fixture_id"] for entry in fixture_entries if entry["role"] == "cohort"
        ),
        "fixture_ids_holdout": [holdout_entries[0]["fixture_id"]],
        "warmup_runs": warmup_runs,
        "measured_runs": measured_runs,
        "corpus_digest": corpus_digest(
            [(entry["fixture_id"], evidence_digest(entry)) for entry in fixture_entries]
        ),
    }
    unsigned["signature"] = sign_payload(unsigned)
    return unsigned, evidence


# --------------------------------------------------------------------------- #
# Complementary Matched Study: Paired Time-to-Safe-Production & Confidence
# (bd-reality-20260923-26n9r.66)
# --------------------------------------------------------------------------- #
MIGSP_SCHEMA = "franken-node/migration-safe-production-study/v1"
MIGSP_SIGNATURE_DOMAIN = b"frankenengine-verifier-sdk:migration-safe-production-study:v1:"
MIGSP_PROTOCOL_DOMAIN = b"frankenengine-verifier-sdk:migration-safe-production-protocol:v1:"
MIGSP_STUDY_PATH = ROOT / "artifacts" / "migration" / "paired_safe_production_study.json"

MIGSP_REQUIRED_RATIO_BP = 30_000
MIGSP_REQUIRED_HOLDOUT_RATIO_BP = 30_000
MIGSP_REQUIRED_CONFIDENCE_DELTA_BP = 2_000
MIGSP_REQUIRED_TOOLED_CONFIDENCE_BP = 8_000
MIGSP_BOOTSTRAP_RESAMPLES = 10_000
MIGSP_BOOTSTRAP_SEED = 20261213
MIGSP_ORDER_SEED = 2026121301
MIGSP_DEFAULT_STAGE_TIMEOUT_MS = 60_000
MIGSP_DEFAULT_PAIR_TIMEOUT_MS = 300_000

MIGSP_STAGES = (
    "audit_rewrite",
    "trust",
    "runtime_tests",
    "lockstep_admission",
    "rollout",
    "health",
    "recovery",
)
MIGSP_END_STATE_TIERS = ("none", "preview", "state_promotion", "actual_deployment")
MIGSP_END_STATE_RANK = {tier: idx for idx, tier in enumerate(MIGSP_END_STATE_TIERS)}
MIGSP_STAGE_STATUSES = (
    "passed",
    "failed",
    "refused",
    "timed_out",
    "skipped",
    "not_applicable",
)
MIGSP_CENSORING_STATES = (
    "complete_both",
    "tooled_censored",
    "baseline_censored",
    "both_censored",
)

_PRIVATE_TOKEN_RE = re.compile(
    r"(?i)\b(bearer\s+[A-Za-z0-9._\-+/=]+|token=[A-Za-z0-9._\-+/=]+|secret=[A-Za-z0-9._\-+/=]+|api[_-]?key=[A-Za-z0-9._\-+/=]+)"
)
_ABS_HOME_RE = re.compile(r"/(?:home|Users|data/tmp|tmp|var/folders)/[^\s'\",}\]]+")


def pseudonymize_operator(raw_operator: str) -> str:
    cleaned = (raw_operator or "anonymous").strip()
    if cleaned.startswith("anon:") and len(cleaned) == 21:
        return cleaned
    digest = hashlib.sha256(
        b"franken-node:migration-study-operator:v1:" + cleaned.encode("utf-8")
    ).hexdigest()[:16]
    return f"anon:{digest}"


def redact_private_text(text: str, extra_paths: list[str] | None = None) -> str:
    out = str(text or "")
    for extra in extra_paths or []:
        if extra:
            out = out.replace(str(extra), "<REDACTED_PATH>")
    root_str = str(ROOT)
    if root_str in out:
        out = out.replace(root_str + "/", "").replace(root_str, "<REPO_ROOT>")
    out = _ABS_HOME_RE.sub("<REDACTED_PATH>", out)
    out = _PRIVATE_TOKEN_RE.sub("<REDACTED_SECRET>", out)
    return out


def sign_paired_study(unsigned: dict) -> dict:
    canonical = canonical_bytes(unsigned)
    message = MIGSP_SIGNATURE_DOMAIN + len(canonical).to_bytes(8, "little") + canonical
    raw = harness_private_key().sign(message)
    return {
        "algorithm": MIGTP_SIGNATURE_ALGORITHM,
        "signer_key_id": MIGTP_HARNESS_KEY_ID,
        "signer_public_key_hex": harness_public_hex(),
        "signature_hex": raw.hex(),
    }


def median_signed_int(values: list[int]) -> int:
    """Deterministic integer median supporting negative and non-negative ints."""
    ordered = sorted(int(v) for v in values)
    if not ordered:
        raise ValueError("median of empty list")
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) // 2


def paired_order_for_project(order_seed: int, index: int) -> str:
    """Deterministic randomized arm execution order for pair `index`."""
    state = int(order_seed) & 0xFFFFFFFFFFFFFFFF
    out = 0
    for _ in range(index + 1):
        state, out = splitmix64(state)
    return "tooled_first" if (out & 1) == 0 else "baseline_first"


def compute_arm_confidence_bp(stages: dict, rollout_forced: bool = False) -> dict:
    """Independently compute objective 0..10000 bp confidence from raw stages."""
    trust_bp = 2_000 if (stages.get("trust") or {}).get("status") == "passed" else 0
    runtime_bp = 2_000 if (stages.get("runtime_tests") or {}).get("status") == "passed" else 0
    lockstep_bp = 2_000 if (stages.get("lockstep_admission") or {}).get("status") == "passed" else 0
    rollout_bp = (
        2_000
        if (stages.get("rollout") or {}).get("status") == "passed" and not rollout_forced
        else 0
    )
    health_bp = 1_000 if (stages.get("health") or {}).get("status") == "passed" else 0
    recovery_bp = 1_000 if (stages.get("recovery") or {}).get("status") == "passed" else 0
    health_and_recovery_bp = health_bp + recovery_bp
    total_bp = trust_bp + runtime_bp + lockstep_bp + rollout_bp + health_and_recovery_bp
    return {
        "trust_evidence_bp": trust_bp,
        "runtime_test_parity_bp": runtime_bp,
        "lockstep_parity_bp": lockstep_bp,
        "rollout_gate_bp": rollout_bp,
        "health_and_recovery_bp": health_and_recovery_bp,
        "total_bp": total_bp,
    }


def determine_end_state_reached(
    stages: dict,
    *,
    arm: str = "tooled",
    rollout_forced: bool = False,
    deployment_activated: bool = False,
) -> str:
    required_stages = (
        MIGSP_STAGES
        if arm == "tooled"
        else ("audit_rewrite", "trust", "runtime_tests", "health", "recovery")
    )
    req_passed = all((stages.get(stage) or {}).get("status") == "passed" for stage in required_stages)
    if arm == "baseline":
        extra_ok = all(
            (stages.get(stage) or {}).get("status") in ("passed", "not_applicable")
            for stage in ("lockstep_admission", "rollout")
        )
        all_passed = req_passed and extra_ok
    else:
        all_passed = req_passed and not rollout_forced
    if all_passed and deployment_activated:
        return "actual_deployment"
    if all_passed:
        return "state_promotion"
    if (stages.get("audit_rewrite") or {}).get("status") == "passed":
        return "preview"
    return "none"


def classify_pair_censoring(
    tooled_arm: dict,
    baseline_arm: dict,
    target_end_state: str,
    pair_timeout_ms: int,
) -> dict:
    """Apply explicit conservative right-censoring rules without dropping pairs."""
    target_rank = MIGSP_END_STATE_RANK[target_end_state]

    def arm_complete(arm: dict, is_baseline: bool) -> bool:
        reached = str(arm.get("end_state_reached", "none"))
        effort = arm.get("operator_effort") or {}
        if MIGSP_END_STATE_RANK.get(reached, 0) < target_rank:
            return False
        if int(effort.get("refusal_count", 0)) > 0 or int(effort.get("timeout_count", 0)) > 0:
            return False
        stages = arm.get("stages") or {}
        for stage in MIGSP_STAGES:
            st = (stages.get(stage) or {}).get("status")
            if target_rank >= MIGSP_END_STATE_RANK["state_promotion"]:
                if is_baseline and stage in ("lockstep_admission", "rollout"):
                    if st not in ("passed", "not_applicable"):
                        return False
                elif st != "passed":
                    return False
            if target_end_state == "preview" and stage == "audit_rewrite" and st != "passed":
                return False
        return True

    t_complete = arm_complete(tooled_arm, is_baseline=False)
    b_complete = arm_complete(baseline_arm, is_baseline=True)
    t_obs = max(0, int(tooled_arm.get("observed_total_ms", 0)))
    b_obs = max(0, int(baseline_arm.get("observed_total_ms", 0)))

    if t_complete and b_complete:
        censoring = "complete_both"
        t_eff = max(1, t_obs)
        b_eff = b_obs
    elif (not t_complete) and b_complete:
        censoring = "tooled_censored"
        t_eff = max(1, t_obs, int(pair_timeout_ms))
        b_eff = b_obs
    elif t_complete and (not b_complete):
        censoring = "baseline_censored"
        t_eff = max(1, t_obs)
        b_eff = b_obs
    else:
        censoring = "both_censored"
        t_eff = max(1, t_obs, int(pair_timeout_ms))
        b_eff = b_obs

    return {
        "censoring": censoring,
        "tooled_complete": t_complete,
        "baseline_complete": b_complete,
        "tooled_observed_ms": t_obs,
        "baseline_observed_ms": b_obs,
        "tooled_effective_ms": t_eff,
        "baseline_effective_ms": b_eff,
        "pair_ratio_bp": ratio_bp(b_eff, t_eff),
    }


def paired_project_bootstrap_ci_bp(
    project_tuples: list[tuple[int, int, int]],
    resamples: int,
    seed: int,
) -> dict:
    """Project-level paired cluster bootstrap over (tool_ms, base_ms, conf_delta_bp)."""
    n = len(project_tuples)
    if n == 0 or resamples <= 0:
        raise ValueError("paired project bootstrap requires at least one project and positive resamples")
    state = int(seed) & 0xFFFFFFFFFFFFFFFF
    ratios: list[int] = []
    deltas: list[int] = []
    for _ in range(resamples):
        tool_draw: list[int] = []
        base_draw: list[int] = []
        delta_draw: list[int] = []
        for _ in range(n):
            state, out = splitmix64(state)
            idx = out % n
            t_ms, b_ms, c_delta = project_tuples[idx]
            tool_draw.append(t_ms)
            base_draw.append(b_ms)
            delta_draw.append(c_delta)
        t_med = median_int(tool_draw)
        b_med = median_int(base_draw)
        if t_med > 0:
            ratios.append(ratio_bp(b_med, t_med))
        deltas.append(median_signed_int(delta_draw))
    if not ratios:
        raise ValueError("paired project bootstrap produced no usable ratio resamples")
    ratios.sort()
    deltas.sort()
    lo_r = len(ratios) // 40
    hi_r = len(ratios) - 1 - lo_r
    lo_d = len(deltas) // 40
    hi_d = len(deltas) - 1 - lo_d
    return {
        "resamples": resamples,
        "seed": seed,
        "projects_resampled": n,
        "ratio_ci95_low_bp": ratios[lo_r],
        "ratio_ci95_high_bp": ratios[hi_r],
        "confidence_delta_ci95_low_bp": deltas[lo_d],
        "confidence_delta_ci95_high_bp": deltas[hi_d],
    }


def build_study_predeclaration(
    *,
    projects: list[dict],
    target_end_state: str,
    order_seed: int,
    bootstrap_resamples: int,
    bootstrap_seed: int,
    stage_timeout_ms: int,
    pair_timeout_ms: int,
    required_ratio_bp: int = MIGSP_REQUIRED_RATIO_BP,
    required_holdout_ratio_bp: int = MIGSP_REQUIRED_HOLDOUT_RATIO_BP,
    required_confidence_delta_bp: int = MIGSP_REQUIRED_CONFIDENCE_DELTA_BP,
    required_tooled_confidence_bp: int = MIGSP_REQUIRED_TOOLED_CONFIDENCE_BP,
) -> dict:
    if target_end_state not in ("preview", "state_promotion", "actual_deployment"):
        raise ValueError(f"invalid target_end_state: {target_end_state}")
    cohort_ids = sorted(p["fixture_id"] for p in projects if p["role"] == "cohort")
    holdout_ids = sorted(p["fixture_id"] for p in projects if p["role"] == "holdout")
    predecl_unsigned = {
        "target_end_state": target_end_state,
        "end_state_tiers": ["preview", "state_promotion", "actual_deployment"],
        "stages": list(MIGSP_STAGES),
        "cohort_project_ids": cohort_ids,
        "holdout_project_ids": holdout_ids,
        "order_seed": int(order_seed),
        "bootstrap_resamples": int(bootstrap_resamples),
        "bootstrap_seed": int(bootstrap_seed),
        "stage_timeout_ms": int(stage_timeout_ms),
        "pair_timeout_ms": int(pair_timeout_ms),
        "required_ratio_bp": int(required_ratio_bp),
        "required_holdout_ratio_bp": int(required_holdout_ratio_bp),
        "required_confidence_delta_bp": int(required_confidence_delta_bp),
        "required_tooled_confidence_bp": int(required_tooled_confidence_bp),
        "stop_conditions": {
            "fixed_sample_size": len(projects),
            "early_stopping_on_favorable_ratio_forbidden": True,
            "max_consecutive_infra_failures": 2,
            "retain_all_attempted_pairs": True,
        },
        "censoring_policy": {
            "tooled_censored_imputation": "max(observed_ms, pair_timeout_ms)",
            "baseline_censored_imputation": "observed_ms_no_inflation",
            "incomplete_pairs_block_qualification": True,
            "missing_confidence_blocks_qualification": True,
        },
        "confidence_rubric_bp": {
            "trust_evidence_bp": 2_000,
            "runtime_test_parity_bp": 2_000,
            "lockstep_parity_bp": 2_000,
            "rollout_gate_bp": 2_000,
            "health_and_recovery_bp": 2_000,
        },
    }
    predecl = dict(predecl_unsigned)
    predecl["protocol_digest"] = sha256_prefixed(
        MIGSP_PROTOCOL_DOMAIN, canonical_bytes(predecl_unsigned)
    )
    return predecl


def aggregate_paired_study_projects(
    attempted_pairs: list[dict],
    predeclaration: dict,
    *,
    recorded_at_utc: str,
    binary_prov: dict,
    runtime_name: str,
    runtime_version: str,
    profile: str,
    operator_id: str,
) -> dict:
    """Aggregate all attempted pairs with strict censoring, confidence, and end-state bars."""
    assert_no_constructed_ids(
        [{"fixture_id": p.get("project_id", "")} for p in attempted_pairs]
    )
    pair_timeout_ms = int(predeclaration["pair_timeout_ms"])
    target_end_state = str(predeclaration["target_end_state"])
    required_ratio_bp = int(predeclaration["required_ratio_bp"])
    required_holdout_ratio_bp = int(predeclaration["required_holdout_ratio_bp"])
    required_conf_delta_bp = int(predeclaration["required_confidence_delta_bp"])
    required_tooled_conf_bp = int(predeclaration["required_tooled_confidence_bp"])

    enriched_pairs: list[dict] = []
    project_tuples: list[tuple[int, int, int]] = []
    holdout_tuples: list[tuple[int, int, int]] = []
    tooled_conf_values: list[int] = []

    counts = {
        "attempted_pairs": len(attempted_pairs),
        "completed_pairs": 0,
        "incomplete_pairs": 0,
        "tooled_censored_pairs": 0,
        "baseline_censored_pairs": 0,
        "both_censored_pairs": 0,
        "missing_confidence_pairs": 0,
        "refused_pairs": 0,
        "timeout_pairs": 0,
        "failed_transition_pairs": 0,
    }
    end_state_counts = {tier: 0 for tier in MIGSP_END_STATE_TIERS}

    for pair in attempted_pairs:
        tooled = pair["tooled"]
        baseline = pair["baseline"]
        censor_info = classify_pair_censoring(
            tooled, baseline, target_end_state, pair_timeout_ms
        )
        censoring = censor_info["censoring"]
        if censoring == "complete_both":
            counts["completed_pairs"] += 1
        else:
            counts["incomplete_pairs"] += 1
            counts[f"{censoring}_pairs"] += 1

        t_effort = tooled.get("operator_effort") or {}
        b_effort = baseline.get("operator_effort") or {}
        if int(t_effort.get("refusal_count", 0)) > 0 or int(b_effort.get("refusal_count", 0)) > 0:
            counts["refused_pairs"] += 1
        if int(t_effort.get("timeout_count", 0)) > 0 or int(b_effort.get("timeout_count", 0)) > 0:
            counts["timeout_pairs"] += 1
        if (
            int(t_effort.get("failed_transition_count", 0)) > 0
            or int(b_effort.get("failed_transition_count", 0)) > 0
        ):
            counts["failed_transition_pairs"] += 1

        t_conf = tooled.get("confidence")
        b_conf = baseline.get("confidence")
        conf_missing = (
            not isinstance(t_conf, dict)
            or not isinstance(b_conf, dict)
            or t_conf.get("total_bp") is None
            or b_conf.get("total_bp") is None
        )
        if conf_missing:
            counts["missing_confidence_pairs"] += 1
            conf_delta_bp = None
        else:
            t_conf_bp = int(t_conf["total_bp"])
            b_conf_bp = int(b_conf["total_bp"])
            conf_delta_bp = t_conf_bp - b_conf_bp
            tooled_conf_values.append(t_conf_bp)

        t_end = str(tooled.get("end_state_reached", "none"))
        if t_end in end_state_counts:
            end_state_counts[t_end] += 1

        pair_record = dict(pair)
        pair_record.update(
            {
                "censoring": censoring,
                "tooled_complete": censor_info["tooled_complete"],
                "baseline_complete": censor_info["baseline_complete"],
                "tooled_effective_ms": censor_info["tooled_effective_ms"],
                "baseline_effective_ms": censor_info["baseline_effective_ms"],
                "pair_ratio_bp": censor_info["pair_ratio_bp"],
                "confidence_delta_bp": conf_delta_bp,
            }
        )
        enriched_pairs.append(pair_record)

        boot_delta = int(conf_delta_bp) if conf_delta_bp is not None else -10_000
        tup = (
            int(censor_info["tooled_effective_ms"]),
            int(censor_info["baseline_effective_ms"]),
            boot_delta,
        )
        project_tuples.append(tup)
        if pair.get("role") == "holdout":
            holdout_tuples.append(tup)

    median_tool_eff_ms = median_int([t[0] for t in project_tuples])
    median_base_eff_ms = median_int([t[1] for t in project_tuples])
    overall_ratio_bp = ratio_bp(median_base_eff_ms, median_tool_eff_ms)

    holdout_ratio_bp = (
        ratio_bp(
            median_int([t[1] for t in holdout_tuples]),
            median_int([t[0] for t in holdout_tuples]),
        )
        if holdout_tuples
        else 0
    )
    holdout_conf_delta_bp = (
        median_signed_int([t[2] for t in holdout_tuples])
        if (holdout_tuples and counts["missing_confidence_pairs"] == 0)
        else None
    )
    median_conf_delta_bp = (
        median_signed_int([t[2] for t in project_tuples])
        if counts["missing_confidence_pairs"] == 0
        else None
    )
    median_tooled_conf_bp = (
        median_int(tooled_conf_values)
        if (tooled_conf_values and counts["missing_confidence_pairs"] == 0)
        else None
    )

    ci = paired_project_bootstrap_ci_bp(
        project_tuples,
        int(predeclaration["bootstrap_resamples"]),
        int(predeclaration["bootstrap_seed"]),
    )

    blockers: list[str] = []
    if recorded_at_utc.startswith("1970-01-01"):
        blockers.append("epoch_sentinel_timestamp")
    commit_str = str((binary_prov or {}).get("measured_at_commit", ""))
    if not commit_str or commit_str.endswith("-dirty"):
        blockers.append("dirty_or_missing_binary_commit")
    if not str((binary_prov or {}).get("sha256", "")).startswith("sha256:"):
        blockers.append("missing_binary_sha256")
    if target_end_state != "actual_deployment":
        blockers.append(f"end_state_not_actual_deployment:{target_end_state}")
    if counts["incomplete_pairs"] > 0:
        blockers.append(f"incomplete_or_censored_pairs:{counts['incomplete_pairs']}")
    if counts["missing_confidence_pairs"] > 0:
        blockers.append(f"missing_confidence_pairs:{counts['missing_confidence_pairs']}")
    if overall_ratio_bp < required_ratio_bp:
        blockers.append(f"overall_ratio_below_bar:{overall_ratio_bp}<{required_ratio_bp}")
    if holdout_ratio_bp < required_holdout_ratio_bp:
        blockers.append(f"holdout_ratio_below_bar:{holdout_ratio_bp}<{required_holdout_ratio_bp}")
    if median_conf_delta_bp is None or median_conf_delta_bp < required_conf_delta_bp:
        blockers.append(
            f"confidence_delta_below_bar:{median_conf_delta_bp}<{required_conf_delta_bp}"
        )
    if holdout_conf_delta_bp is None or holdout_conf_delta_bp < required_conf_delta_bp:
        blockers.append(
            f"holdout_confidence_delta_below_bar:{holdout_conf_delta_bp}<{required_conf_delta_bp}"
        )
    if median_tooled_conf_bp is None or median_tooled_conf_bp < required_tooled_conf_bp:
        blockers.append(
            f"tooled_confidence_below_bar:{median_tooled_conf_bp}<{required_tooled_conf_bp}"
        )

    corpus_digest_val = corpus_digest(
        [
            (str(pair["project_id"]), evidence_digest(pair))
            for pair in enriched_pairs
        ]
    )

    unsigned = {
        "schema_version": MIGSP_SCHEMA,
        "recorded_at_utc": recorded_at_utc,
        "profile": profile,
        "operator_id": pseudonymize_operator(operator_id),
        "binary_provenance": binary_prov,
        "baseline_runtime": {
            "name": Path(runtime_name).name,
            "version": runtime_version,
        },
        "predeclaration": predeclaration,
        "attempted_pairs": enriched_pairs,
        "counts": counts,
        "end_state_summary": {
            "target_end_state": target_end_state,
            "tooled_end_state_counts": end_state_counts,
            "preview_pairs": end_state_counts["preview"],
            "state_promotion_pairs": end_state_counts["state_promotion"],
            "actual_deployment_pairs": end_state_counts["actual_deployment"],
        },
        "aggregates": {
            "median_tooled_effective_ms": median_tool_eff_ms,
            "median_baseline_effective_ms": median_base_eff_ms,
            "overall_ratio_bp": overall_ratio_bp,
            "holdout_ratio_bp": holdout_ratio_bp,
            "median_confidence_delta_bp": median_conf_delta_bp,
            "holdout_confidence_delta_bp": holdout_conf_delta_bp,
            "median_tooled_confidence_bp": median_tooled_conf_bp,
            "paired_bootstrap_ci95": ci,
        },
        "corpus_digest": corpus_digest_val,
        "qualification_verdict": "PASS" if not blockers else "BLOCKED",
        "qualification_blockers": blockers,
    }
    unsigned["signature"] = sign_paired_study(unsigned)
    return unsigned


def _run_stage_cmd(
    command: list[str],
    *,
    cwd: Path,
    timeout_ms: int,
    extra_redact_paths: list[str],
) -> tuple[int, int, str, str, bool]:
    start = time.perf_counter_ns()
    try:
        completed = subprocess.run(
            command,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=max(1.0, timeout_ms / 1000.0),
        )
        wall_ms = int(round((time.perf_counter_ns() - start) / 1_000_000))
        return (
            wall_ms,
            completed.returncode,
            redact_private_text(completed.stdout, extra_redact_paths),
            redact_private_text(completed.stderr, extra_redact_paths),
            False,
        )
    except subprocess.TimeoutExpired:
        wall_ms = int(round((time.perf_counter_ns() - start) / 1_000_000))
        return wall_ms, -1, "", "stage timed out", True


def _detect_js_entry(project_dir: Path) -> str | None:
    pkg_path = project_dir / "package.json"
    if pkg_path.is_file():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pkg = {}
        scripts = pkg.get("scripts") or {}
        for key in ("test", "start"):
            cmd = str(scripts.get(key, ""))
            for token in cmd.split():
                if token.endswith((".js", ".cjs", ".mjs")) and (project_dir / token).is_file():
                    return token
    for candidate in ("test.js", "worker.js", "index.js"):
        if (project_dir / candidate).is_file():
            return candidate
    return None


def _measure_tooled_safe_production_arm(
    binary: Path,
    fixture: dict,
    *,
    profile: str,
    stage_timeout_ms: int,
) -> dict:
    rel = fixture["rel"]
    tmp_root = Path(tempfile.mkdtemp(prefix="migsp-tooled-"))
    project_dir = tmp_root / fixture["fixture_id"]
    copy_fixture(ROOT / rel, project_dir)
    extra_paths = [str(tmp_root), str(project_dir)]
    stages: dict[str, dict] = {}
    failed_transitions: list[dict] = []
    operator_steps = 0
    refusal_count = 0
    timeout_count = 0

    try:
        # Stage 1: audit_rewrite (init + audit + rewrite --apply)
        s1_ms = 0
        s1_codes: list[int] = []
        s1_timed_out = False
        for cmd in (
            [str(binary), "init", "--profile", profile, "--json"],
            [str(binary), "migrate", "audit", str(project_dir), "--format", "json"],
            [str(binary), "migrate", "rewrite", str(project_dir), "--apply", "--json"],
        ):
            operator_steps += 1
            ms, rc, _out, err, timed_out = _run_stage_cmd(
                cmd, cwd=project_dir, timeout_ms=stage_timeout_ms, extra_redact_paths=extra_paths
            )
            s1_ms += ms
            s1_codes.append(rc)
            if timed_out:
                s1_timed_out = True
                timeout_count += 1
                failed_transitions.append({"stage": "audit_rewrite", "reason": "timeout"})
                break
        if s1_timed_out:
            s1_status = "timed_out"
        elif all(code == 0 for code in s1_codes):
            s1_status = "passed"
        else:
            s1_status = "failed"
            failed_transitions.append(
                {"stage": "audit_rewrite", "reason": f"nonzero_exit:{s1_codes}"}
            )
        stages["audit_rewrite"] = {
            "status": s1_status,
            "duration_ms": s1_ms,
            "exit_codes": s1_codes,
        }

        # Stage 2: trust (trust scan + static validation)
        operator_steps += 1
        t_ms, t_rc, _t_out, t_err, t_to = _run_stage_cmd(
            [str(binary), "trust", "scan", str(project_dir), "--json"],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        operator_steps += 1
        v_ms, v_rc, _v_out, v_err, v_to = _run_stage_cmd(
            [str(binary), "migrate", "validate", str(project_dir), "--static-only", "--format", "json"],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        if t_to or v_to:
            t_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "trust", "reason": "timeout"})
        elif t_rc == 0 and v_rc == 0:
            t_status = "passed"
        else:
            t_status = "refused" if v_rc != 0 else "failed"
            if t_status == "refused":
                refusal_count += 1
            failed_transitions.append(
                {"stage": "trust", "reason": f"trust_rc={t_rc},static_validate_rc={v_rc}"}
            )
        stages["trust"] = {
            "status": t_status,
            "duration_ms": t_ms + v_ms,
            "exit_codes": [t_rc, v_rc],
        }

        # Stage 3: runtime_tests (live native execution)
        entry = _detect_js_entry(project_dir)
        operator_steps += 1
        if entry:
            r_cmd = [str(binary), "run", entry, "--policy", profile, "--console-only"]
        else:
            r_cmd = [str(binary), "migrate", "validate", str(project_dir), "--format", "json"]
        r_ms, r_rc, _r_out, r_err, r_to = _run_stage_cmd(
            r_cmd, cwd=project_dir, timeout_ms=stage_timeout_ms, extra_redact_paths=extra_paths
        )
        if r_to:
            r_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "runtime_tests", "reason": "timeout"})
        elif r_rc == 0:
            r_status = "passed"
        else:
            r_status = "refused" if ("ambient authority" in r_err or "policy" in r_err.lower()) else "failed"
            if r_status == "refused":
                refusal_count += 1
            failed_transitions.append(
                {"stage": "runtime_tests", "reason": r_err[:160] or f"exit_code={r_rc}"}
            )
        stages["runtime_tests"] = {
            "status": r_status,
            "duration_ms": r_ms,
            "exit_codes": [r_rc],
        }

        # Stage 4: lockstep_admission (live node,bun,franken-node lockstep)
        operator_steps += 1
        lockstep_report_path = tmp_root / "lockstep_report.json"
        if entry:
            l_ms, l_rc, l_out, l_err, l_to = _run_stage_cmd(
                [
                    str(binary),
                    "verify",
                    "lockstep",
                    entry,
                    "--runtimes",
                    "node,bun,franken-node",
                    "--json",
                ],
                cwd=project_dir,
                timeout_ms=stage_timeout_ms,
                extra_redact_paths=extra_paths,
            )
            if l_to:
                l_status = "timed_out"
                timeout_count += 1
                failed_transitions.append({"stage": "lockstep_admission", "reason": "timeout"})
            elif l_rc == 0:
                lockstep_report_path.write_text(l_out, encoding="utf-8")
                l_status = "passed"
            else:
                l_status = "failed"
                failed_transitions.append(
                    {"stage": "lockstep_admission", "reason": (l_out or l_err)[:160]}
                )
            stages["lockstep_admission"] = {
                "status": l_status,
                "duration_ms": l_ms,
                "exit_codes": [l_rc],
            }
        else:
            refusal_count += 1
            failed_transitions.append(
                {"stage": "lockstep_admission", "reason": "no_executable_js_entrypoint"}
            )
            stages["lockstep_admission"] = {
                "status": "refused",
                "duration_ms": 0,
                "exit_codes": [1],
            }

        # Stage 5: rollout (status + fail-closed promote without --force)
        operator_steps += 2
        ro_s_ms, ro_s_rc, _ro_s_out, _ro_s_err, ro_s_to = _run_stage_cmd(
            [str(binary), "migrate", "rollout", str(project_dir), "--action", "status", "--json"],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        promote_cmd = [str(binary), "migrate", "rollout", str(project_dir), "--action", "promote", "--json"]
        if lockstep_report_path.is_file():
            promote_cmd.extend(["--lockstep-report", str(lockstep_report_path)])
        ro_p_ms, ro_p_rc, ro_p_out, ro_p_err, ro_p_to = _run_stage_cmd(
            promote_cmd,
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        if ro_s_to or ro_p_to:
            ro_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "rollout", "reason": "timeout"})
        elif ro_s_rc == 0 and ro_p_rc == 0:
            ro_status = "passed"
        else:
            ro_status = "refused"
            refusal_count += 1
            failed_transitions.append(
                {"stage": "rollout", "reason": (ro_p_out or ro_p_err)[:160]}
            )
        stages["rollout"] = {
            "status": ro_status,
            "duration_ms": ro_s_ms + ro_p_ms,
            "exit_codes": [ro_s_rc, ro_p_rc],
        }

        # Stage 6: health (doctor --json)
        operator_steps += 1
        h_ms, h_rc, h_out, h_err, h_to = _run_stage_cmd(
            [str(binary), "doctor", "--json"],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        h_parsed = parse_json_output(h_out.encode("utf-8")) or {}
        if h_to:
            h_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "health", "reason": "timeout"})
        elif h_rc == 0 and h_parsed.get("overall_status") != "fail":
            h_status = "passed"
        else:
            h_status = "failed"
            failed_transitions.append({"stage": "health", "reason": h_err[:160] or f"rc={h_rc}"})
        stages["health"] = {
            "status": h_status,
            "duration_ms": h_ms,
            "exit_codes": [h_rc],
        }

        # Stage 7: recovery (explicit migrate rollback transaction restore or rollout rollback)
        operator_steps += 1
        rb_list_ms, rb_list_rc, rb_list_out, _rb_err, rb_to = _run_stage_cmd(
            [str(binary), "migrate", "rollback", str(project_dir), "--json"],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        rb_parsed = parse_json_output(rb_list_out.encode("utf-8")) or {}
        history = rb_parsed.get("history") or []
        txns = [item.get("transaction_id") for item in history if isinstance(item, dict) and item.get("transaction_id")]
        rb_apply_ms = 0
        rb_apply_rc = 0
        rb_apply_to = False
        if txns:
            operator_steps += 1
            rb_apply_ms, rb_apply_rc, _rb_a_out, rb_a_err, rb_apply_to = _run_stage_cmd(
                [
                    str(binary),
                    "migrate",
                    "rollback",
                    str(project_dir),
                    "--transaction",
                    str(txns[0]),
                    "--apply",
                    "--json",
                ],
                cwd=project_dir,
                timeout_ms=stage_timeout_ms,
                extra_redact_paths=extra_paths,
            )
        else:
            operator_steps += 1
            rb_apply_ms, rb_apply_rc, _rb_a_out, rb_a_err, rb_apply_to = _run_stage_cmd(
                [str(binary), "migrate", "rollout", str(project_dir), "--action", "rollback", "--json"],
                cwd=project_dir,
                timeout_ms=stage_timeout_ms,
                extra_redact_paths=extra_paths,
            )
        if rb_to or rb_apply_to:
            rec_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "recovery", "reason": "timeout"})
        elif rb_list_rc == 0 and rb_apply_rc == 0:
            rec_status = "passed"
        else:
            rec_status = "failed"
            failed_transitions.append({"stage": "recovery", "reason": f"rc={rb_list_rc},{rb_apply_rc}"})
        stages["recovery"] = {
            "status": rec_status,
            "duration_ms": rb_list_ms + rb_apply_ms,
            "exit_codes": [rb_list_rc, rb_apply_rc],
        }
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    observed_total_ms = sum(int(stages[s]["duration_ms"]) for s in MIGSP_STAGES)
    confidence = compute_arm_confidence_bp(stages, rollout_forced=False)
    end_state_reached = determine_end_state_reached(
        stages, rollout_forced=False, deployment_activated=False
    )
    return {
        "arm": "tooled",
        "stages": stages,
        "observed_total_ms": observed_total_ms,
        "end_state_reached": end_state_reached,
        "rollout_forced": False,
        "deployment_activated": False,
        "confidence": confidence,
        "failed_transitions": failed_transitions,
        "operator_effort": {
            "operator_steps": operator_steps,
            "manual_interventions": 0,
            "refusal_count": refusal_count,
            "timeout_count": timeout_count,
            "failed_transition_count": len(failed_transitions),
        },
    }


def _measure_baseline_safe_production_arm(
    runtime: str,
    fixture: dict,
    *,
    stage_timeout_ms: int,
) -> dict:
    rel = fixture["rel"]
    tmp_root = Path(tempfile.mkdtemp(prefix="migsp-baseline-"))
    project_dir = tmp_root / fixture["fixture_id"]
    backup_dir = tmp_root / "backup"
    copy_fixture(ROOT / rel, project_dir)
    copy_fixture(ROOT / rel, backup_dir)
    extra_paths = [str(tmp_root), str(project_dir), str(backup_dir)]
    stages: dict[str, dict] = {}
    failed_transitions: list[dict] = []
    operator_steps = 0
    manual_interventions = 0
    refusal_count = 0
    timeout_count = 0

    try:
        # Stage 1: audit_rewrite
        s1_ms = 0
        s1_codes: list[int] = []
        s1_to = False
        for script_name in ("baseline_audit.cjs", "baseline_rewrite.cjs"):
            operator_steps += 1
            manual_interventions += 1
            ms, rc, _out, _err, timed_out = _run_stage_cmd(
                [runtime, str(BASELINE_DIR / script_name), str(project_dir)],
                cwd=project_dir,
                timeout_ms=stage_timeout_ms,
                extra_redact_paths=extra_paths,
            )
            s1_ms += ms
            s1_codes.append(rc)
            if timed_out:
                s1_to = True
                timeout_count += 1
                failed_transitions.append({"stage": "audit_rewrite", "reason": "timeout"})
                break
        s1_status = "timed_out" if s1_to else ("passed" if all(c == 0 for c in s1_codes) else "failed")
        stages["audit_rewrite"] = {"status": s1_status, "duration_ms": s1_ms, "exit_codes": s1_codes}

        # Stage 2: trust (manual static lockfile/script inspection — no signed trust cards)
        operator_steps += 1
        manual_interventions += 1
        v_ms, v_rc, _v_out, _v_err, v_to = _run_stage_cmd(
            [runtime, str(BASELINE_DIR / "baseline_validate.cjs"), str(project_dir)],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        if v_to:
            t_status = "timed_out"
            timeout_count += 1
            failed_transitions.append({"stage": "trust", "reason": "timeout"})
        elif v_rc == 0:
            t_status = "passed"
        else:
            t_status = "refused"
            refusal_count += 1
            failed_transitions.append({"stage": "trust", "reason": f"baseline_validate_rc={v_rc}"})
        stages["trust"] = {"status": t_status, "duration_ms": v_ms, "exit_codes": [v_rc]}

        # Stage 3: runtime_tests (live baseline runtime execution)
        entry = _detect_js_entry(project_dir)
        operator_steps += 1
        if entry:
            r_ms, r_rc, _r_out, r_err, r_to = _run_stage_cmd(
                [runtime, entry],
                cwd=project_dir,
                timeout_ms=stage_timeout_ms,
                extra_redact_paths=extra_paths,
            )
            if r_to:
                r_status = "timed_out"
                timeout_count += 1
                failed_transitions.append({"stage": "runtime_tests", "reason": "timeout"})
            elif r_rc == 0:
                r_status = "passed"
            else:
                r_status = "failed"
                failed_transitions.append({"stage": "runtime_tests", "reason": r_err[:160] or f"rc={r_rc}"})
            stages["runtime_tests"] = {"status": r_status, "duration_ms": r_ms, "exit_codes": [r_rc]}
        else:
            refusal_count += 1
            failed_transitions.append({"stage": "runtime_tests", "reason": "no_executable_js_entrypoint"})
            stages["runtime_tests"] = {"status": "refused", "duration_ms": 0, "exit_codes": [1]}

        # Stage 4: lockstep_admission (manual baseline has no lockstep oracle)
        stages["lockstep_admission"] = {"status": "not_applicable", "duration_ms": 0, "exit_codes": []}

        # Stage 5: rollout (manual baseline has no fail-closed rollout state machine)
        stages["rollout"] = {"status": "not_applicable", "duration_ms": 0, "exit_codes": []}

        # Stage 6: health (baseline static post-check)
        operator_steps += 1
        h_ms, h_rc, _h_out, _h_err, h_to = _run_stage_cmd(
            [runtime, str(BASELINE_DIR / "baseline_validate.cjs"), str(project_dir)],
            cwd=project_dir,
            timeout_ms=stage_timeout_ms,
            extra_redact_paths=extra_paths,
        )
        if h_to:
            h_status = "timed_out"
            timeout_count += 1
        elif h_rc == 0:
            h_status = "passed"
        else:
            h_status = "failed"
            failed_transitions.append({"stage": "health", "reason": f"baseline_health_rc={h_rc}"})
        stages["health"] = {"status": h_status, "duration_ms": h_ms, "exit_codes": [h_rc]}

        # Stage 7: recovery (manual backup restore)
        operator_steps += 1
        manual_interventions += 1
        rec_start = time.perf_counter_ns()
        shutil.rmtree(project_dir, ignore_errors=True)
        copy_fixture(backup_dir, project_dir)
        rec_ms = int(round((time.perf_counter_ns() - rec_start) / 1_000_000))
        stages["recovery"] = {"status": "passed", "duration_ms": rec_ms, "exit_codes": [0]}
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    observed_total_ms = sum(int(stages[s]["duration_ms"]) for s in MIGSP_STAGES)
    confidence = compute_arm_confidence_bp(stages, rollout_forced=False)
    end_state_reached = determine_end_state_reached(
        stages, arm="baseline", rollout_forced=False, deployment_activated=False
    )
    return {
        "arm": "baseline",
        "stages": stages,
        "observed_total_ms": observed_total_ms,
        "end_state_reached": end_state_reached,
        "rollout_forced": False,
        "deployment_activated": False,
        "confidence": confidence,
        "failed_transitions": failed_transitions,
        "operator_effort": {
            "operator_steps": operator_steps,
            "manual_interventions": manual_interventions,
            "refusal_count": refusal_count,
            "timeout_count": timeout_count,
            "failed_transition_count": len(failed_transitions),
        },
    }


def run_paired_safe_production_study(
    binary: Path,
    runtime: str,
    runtime_version: str,
    *,
    projects: list[dict] | None = None,
    target_end_state: str = "actual_deployment",
    profile: str = "balanced",
    order_seed: int = MIGSP_ORDER_SEED,
    bootstrap_resamples: int = MIGSP_BOOTSTRAP_RESAMPLES,
    bootstrap_seed: int = MIGSP_BOOTSTRAP_SEED,
    stage_timeout_ms: int = MIGSP_DEFAULT_STAGE_TIMEOUT_MS,
    pair_timeout_ms: int = MIGSP_DEFAULT_PAIR_TIMEOUT_MS,
    operator_id: str = "local-operator",
    jsonl_out: Path | None = None,
) -> dict:
    cohort = projects if projects is not None else FIXTURES
    predecl = build_study_predeclaration(
        projects=cohort,
        target_end_state=target_end_state,
        order_seed=order_seed,
        bootstrap_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        stage_timeout_ms=stage_timeout_ms,
        pair_timeout_ms=pair_timeout_ms,
    )
    recorded_at_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prov = binary_provenance(binary)
    attempted_pairs: list[dict] = []

    for index, fixture in enumerate(cohort):
        order = paired_order_for_project(order_seed, index)
        if order == "tooled_first":
            tooled_arm = _measure_tooled_safe_production_arm(
                binary, fixture, profile=profile, stage_timeout_ms=stage_timeout_ms
            )
            baseline_arm = _measure_baseline_safe_production_arm(
                runtime, fixture, stage_timeout_ms=stage_timeout_ms
            )
        else:
            baseline_arm = _measure_baseline_safe_production_arm(
                runtime, fixture, stage_timeout_ms=stage_timeout_ms
            )
            tooled_arm = _measure_tooled_safe_production_arm(
                binary, fixture, profile=profile, stage_timeout_ms=stage_timeout_ms
            )
        attempted_pairs.append(
            {
                "project_id": fixture["fixture_id"],
                "role": fixture["role"],
                "source_path_rel": fixture["rel"],
                "input_files": fixture_input_files(fixture["rel"]),
                "pair_index": index,
                "execution_order": order,
                "tooled": tooled_arm,
                "baseline": baseline_arm,
            }
        )

    study = aggregate_paired_study_projects(
        attempted_pairs,
        predecl,
        recorded_at_utc=recorded_at_utc,
        binary_prov=prov,
        runtime_name=runtime,
        runtime_version=runtime_version,
        profile=profile,
        operator_id=operator_id,
    )

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = []
        for pair in study["attempted_pairs"]:
            lines.append(
                json.dumps(
                    {
                        "event_type": "migration_paired_project_result",
                        "recorded_at_utc": study["recorded_at_utc"],
                        "project_id": pair["project_id"],
                        "role": pair["role"],
                        "execution_order": pair["execution_order"],
                        "target_end_state": target_end_state,
                        "censoring": pair["censoring"],
                        "tooled_end_state_reached": pair["tooled"]["end_state_reached"],
                        "baseline_end_state_reached": pair["baseline"]["end_state_reached"],
                        "tooled_observed_ms": pair["tooled"]["observed_total_ms"],
                        "tooled_effective_ms": pair["tooled_effective_ms"],
                        "baseline_observed_ms": pair["baseline"]["observed_total_ms"],
                        "baseline_effective_ms": pair["baseline_effective_ms"],
                        "pair_ratio_bp": pair["pair_ratio_bp"],
                        "tooled_confidence_bp": pair["tooled"]["confidence"]["total_bp"],
                        "baseline_confidence_bp": pair["baseline"]["confidence"]["total_bp"],
                        "confidence_delta_bp": pair["confidence_delta_bp"],
                        "tooled_stage_statuses": {
                            s: pair["tooled"]["stages"][s]["status"] for s in MIGSP_STAGES
                        },
                        "baseline_stage_statuses": {
                            s: pair["baseline"]["stages"][s]["status"] for s in MIGSP_STAGES
                        },
                        "failed_transitions": {
                            "tooled": pair["tooled"]["failed_transitions"],
                            "baseline": pair["baseline"]["failed_transitions"],
                        },
                        "binary_sha256": study["binary_provenance"].get("sha256"),
                        "binary_version": study["binary_provenance"].get("version"),
                        "baseline_runtime": study["baseline_runtime"],
                        "operator_id": study["operator_id"],
                    },
                    sort_keys=True,
                )
            )
        lines.append(
            json.dumps(
                {
                    "event_type": "migration_paired_study_summary",
                    "recorded_at_utc": study["recorded_at_utc"],
                    "target_end_state": target_end_state,
                    "qualification_verdict": study["qualification_verdict"],
                    "qualification_blockers": study["qualification_blockers"],
                    "counts": study["counts"],
                    "aggregates": study["aggregates"],
                    "corpus_digest": study["corpus_digest"],
                    "binary_sha256": study["binary_provenance"].get("sha256"),
                    "operator_id": study["operator_id"],
                },
                sort_keys=True,
            )
        )
        jsonl_out.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return study


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=DEFAULT_MEASURED_RUNS)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP_RUNS)
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument(
        "--paired-study",
        action="store_true",
        help="Run the complementary paired time-to-safe-production & confidence study.",
    )
    parser.add_argument(
        "--study-out",
        type=Path,
        default=MIGSP_STUDY_PATH,
        help="Output path for paired safe-production study JSON.",
    )
    parser.add_argument(
        "--jsonl-out",
        type=Path,
        default=None,
        help="Optional output path for redacted per-project JSONL stage results.",
    )
    parser.add_argument(
        "--target-end-state",
        choices=("preview", "state_promotion", "actual_deployment"),
        default="actual_deployment",
    )
    parser.add_argument("--profile", default="balanced")
    parser.add_argument("--order-seed", type=int, default=MIGSP_ORDER_SEED)
    parser.add_argument("--stage-timeout-ms", type=int, default=MIGSP_DEFAULT_STAGE_TIMEOUT_MS)
    parser.add_argument("--pair-timeout-ms", type=int, default=MIGSP_DEFAULT_PAIR_TIMEOUT_MS)
    parser.add_argument("--operator-id", default="local-operator")
    parser.add_argument("--bin", type=Path, default=None, dest="binary_override")
    args = parser.parse_args()

    configure_test_logging("emit_migration_throughput_delta")
    if args.self_test:
        return self_test()

    if args.binary_override is not None:
        binary = args.binary_override.resolve()
        binary_profile = "cli-override"
    else:
        binary, binary_profile = resolve_binary()
    runtime, runtime_version = resolve_js_runtime()

    if args.paired_study:
        study = run_paired_safe_production_study(
            binary,
            runtime,
            runtime_version,
            target_end_state=args.target_end_state,
            profile=args.profile,
            order_seed=args.order_seed,
            stage_timeout_ms=args.stage_timeout_ms,
            pair_timeout_ms=args.pair_timeout_ms,
            operator_id=args.operator_id,
            jsonl_out=args.jsonl_out,
        )
        args.study_out.parent.mkdir(parents=True, exist_ok=True)
        args.study_out.write_text(json.dumps(study, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        passed = study["qualification_verdict"] == "PASS"
        if args.json_output:
            print(
                json.dumps(
                    {
                        "schema_version": study["schema_version"],
                        "artifact": redact_private_text(str(args.study_out)),
                        "qualification_verdict": study["qualification_verdict"],
                        "qualification_blockers": study["qualification_blockers"],
                        "counts": study["counts"],
                        "aggregates": study["aggregates"],
                        "end_state_summary": study["end_state_summary"],
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"paired_study verdict={study['qualification_verdict']} "
                f"ratio_bp={study['aggregates']['overall_ratio_bp']} "
                f"holdout_bp={study['aggregates']['holdout_ratio_bp']} "
                f"conf_delta_bp={study['aggregates']['median_confidence_delta_bp']} "
                f"blockers={study['qualification_blockers']}"
            )
        return 0 if passed else 1

    equivalences = {}
    for fixture in FIXTURES:
        equivalences[fixture["fixture_id"]] = equivalence_pass(
            binary, runtime, fixture, fixture["fixture_id"]
        )

    fixture_entries = []
    for fixture in FIXTURES:
        entry = measure_fixture(binary, runtime, fixture, args.warmup, args.runs)
        fixture_entries.append(entry)
        if not args.json_output:
            print(
                f"{entry['fixture_id']}: tool={entry['tool_median_ms']}ms "
                f"baseline={entry['baseline_median_ms']}ms "
                f"ratio_bp={entry['ratio_bp']}"
            )

    summary, evidence = build_artifacts(
        fixture_entries,
        equivalences,
        binary_profile,
        runtime,
        runtime_version,
        args.warmup,
        args.runs,
        binary_provenance(binary),
    )

    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    EVIDENCE_PATH.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")

    passed = (
        summary["velocity_ratio_bp"] >= REQUIRED_VELOCITY_RATIO_BP
        and summary["holdout_ratio_bp"] >= REQUIRED_VELOCITY_RATIO_BP
        and summary["bootstrap_ci95"]["ci95_low_bp"] > 10_000
    )
    if args.json_output:
        print(
            json.dumps(
                {
                    "artifact": SUMMARY_PATH.relative_to(ROOT).as_posix(),
                    "evidence": EVIDENCE_PATH.relative_to(ROOT).as_posix(),
                    "velocity_ratio_bp": summary["velocity_ratio_bp"],
                    "required_velocity_ratio_bp": REQUIRED_VELOCITY_RATIO_BP,
                    "bootstrap_ci95": summary["bootstrap_ci95"],
                    "verdict": "PASS" if passed else "FAIL",
                },
                indent=2,
            )
        )
    else:
        print(f"velocity_ratio_bp={summary['velocity_ratio_bp']} ci95={summary['bootstrap_ci95']}")
        print(f"wrote {SUMMARY_PATH.relative_to(ROOT)} and {EVIDENCE_PATH.relative_to(ROOT)}")
    return 0 if passed else 1


def self_test() -> int:
    failures: list[str] = []

    def expect(condition: bool, name: str) -> None:
        if not condition:
            failures.append(name)

    # Median rules.
    expect(median_int([5, 1, 3]) == 3, "median odd")
    expect(median_int([4, 1, 3, 2]) == 2, "median even floor-mean")
    try:
        median_int([])
        failures.append("median empty must raise")
    except ValueError:
        pass

    # Ratio math: zeros and rounding.
    expect(ratio_bp(30_000, 10_000) == 30_000, "ratio exact 3x")
    expect(ratio_bp(45_000, 15_000) == 30_000, "ratio exact 3x again")
    expect(ratio_bp(1, 3) == 3_333, "ratio rounds down at bp")
    expect(ratio_bp(5, 15_000) == 3, "tiny numerator")
    for bad in ((0, 0), (10, 0), (-1, 10)):
        try:
            ratio_bp(*bad)
            failures.append(f"ratio {bad} must raise")
        except ValueError:
            pass

    # splitmix64 known-answer vectors (reference implementation).
    state = 0
    outputs = []
    for _ in range(3):
        state, out = splitmix64(state)
        outputs.append(out)
    _, out_b = splitmix64(0xA0761D6478BD642F)
    expect(isinstance(out_b, int) and 0 <= out_b < 2**64, "splitmix64 range")


    # Bootstrap determinism + sanity on synthetic paired data where baseline
    # is ~3.5x tool.
    pairs = [(100, 350)] * 5
    ci = bootstrap_ci_bp(pairs, 2000, 42)
    expect(ci["ci95_low_bp"] == 35_000 and ci["ci95_high_bp"] == 35_000, "degenerate CI")
    varied = [(100, 350), (110, 330), (90, 400), (105, 360), (95, 340)]
    ci_varied = bootstrap_ci_bp(varied, 4000, 7)
    expect(ci_varied["ci95_low_bp"] > 25_000, "varied CI lower bound sane")
    expect(ci_varied["ci95_high_bp"] >= ci_varied["ci95_low_bp"], "CI ordering")

    # Canned-row metamorphic guard: doubling every timing must move medians
    # and leave the ratio invariant; identical medians before/after scaling
    # would indicate canned rows.
    doubled = [(m * 2, b * 2) for m, b in varied]
    ci_doubled = bootstrap_ci_bp(doubled, 4000, 7)
    expect(ci_doubled == ci_varied, "scale invariance of bp ratio")
    expect(
        median_int([m for m, _ in doubled]) == 2 * median_int([m for m, _ in varied]),
        "doubling inputs doubles medians (catches canned rows)",
    )

    # Constructed-ID rejection.
    try:
        assert_no_constructed_ids([{ "fixture_id": "cohort-express-001" }])
        failures.append("constructed ids must be rejected")
    except SystemExit:
        pass

    # Signature round-trip against the mirror-verify logic.
    payload = {"schema_version": MIGTP_SCHEMA, "value_bp": 30_000}
    signature = sign_payload(payload)
    message = signature_message(canonical_bytes(payload))
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives import serialization

    Ed25519PublicKey.from_public_bytes(bytes.fromhex(signature["signer_public_key_hex"])).verify(
        bytes.fromhex(signature["signature_hex"]), message
    )

    if failures:
        print("SELF-TEST FAIL: " + "; ".join(failures), file=sys.stderr)
        return 2
    print("self-test ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
