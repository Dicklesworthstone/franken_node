#!/usr/bin/env python3
"""Gate cargo's inline library test harness for bd-rjc2m.21.

A default `cargo test -p frankenengine-node --lib` compiles the inline
`#[cfg(test)]` suite out via `#![cfg(any(not(test), franken_node_inline_tests))]`
and therefore lists 0 tests. The dedicated lane sets
`RUSTFLAGS=--cfg franken_node_inline_tests` and then `cargo test --lib -- --list`
must discover at least one test. `--preflight` only checks that this override
is still wired (Cargo.toml, lib.rs gate, README honesty). This script keeps
the CI check out of ad hoc shell grep so the parser and exit behavior are
unit-tested.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
import uuid
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
TEST_LINE_RE = re.compile(r"^[^\s:].*: test$")
TEST_RESULT_RE = re.compile(
    r"^test (?P<name>.*?)(?: - should panic)? \.\.\. (?P<status>ok|FAILED|ignored)(?:, .*)?$"
)
LIBTEST_SUCCESS_RE = re.compile(
    r"test result: ok\. (?P<passed>\d+) passed; 0 failed; (?P<ignored>\d+) ignored; "
    r"0 measured; \d+ filtered out(?:; finished in \d+(?:\.\d+)?s)?"
)
FN_HEADER_RE = re.compile(r"\bfn\s+(?:r#)?[A-Za-z_][A-Za-z0-9_]*\b")
MACRO_HEADER_RE = re.compile(r"\bmacro_rules!\s*[A-Za-z_][A-Za-z0-9_]*")
TEST_ATTR_RE = re.compile(r"#\s*\[\s*(?:[\w:]+::)?test(?:\s*\([^)]*\))?\s*\]")
DEFAULT_OVERRIDE_CFG = "franken_node_inline_tests"
DEFAULT_MAX_TESTS_PER_SHARD = 500
DEFAULT_SHARD_TIMEOUT_SECONDS = 1800
DEFAULT_RECEIPT_JSONL = Path("artifacts/verification/inline-lib-test-shards.jsonl")
DEFAULT_SHARD_OUTPUT_DIR = Path("artifacts/verification/inline-lib-test-shards")
SCHEMA_LIST = "franken-node/inline-lib-test-gate/v1"
SCHEMA_PREFLIGHT = "franken-node/inline-lib-test-preflight/v1"
SCHEMA_SHARD_PLAN = "franken-node/inline-lib-test-shard-plan/v1"
SCHEMA_SHARD_RECEIPT = "franken-node/inline-lib-test-shard-receipt/v1"
RECEIPT_DIGEST_DOMAIN = b"franken-node:inline-shard-receipt:v1:"


def compute_receipt_sha256(receipt: dict[str, object]) -> str:
    unsigned = {k: v for k, v in receipt.items() if k != "receipt_sha256"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    hasher = hashlib.sha256()
    hasher.update(RECEIPT_DIGEST_DOMAIN)
    hasher.update(len(canonical).to_bytes(8, "little"))
    hasher.update(canonical)
    return f"sha256:{hasher.hexdigest()}"


def verify_receipt_sha256(receipt: dict[str, object]) -> bool:
    claimed = receipt.get("receipt_sha256")
    if not isinstance(claimed, str) or not claimed.startswith("sha256:"):
        return False
    return compute_receipt_sha256(receipt) == claimed


def changed_module_prefixes(changed_files: Sequence[str]) -> list[str]:
    prefixes: set[str] = set()
    src_marker = "crates/franken-node/src/"
    for raw in changed_files:
        norm = raw.strip().replace("\\", "/")
        if not norm.startswith(src_marker) or not norm.endswith(".rs"):
            continue
        rel = norm[len(src_marker) :]
        if rel in {"lib.rs", "main.rs"}:
            continue
        parts = [p for p in rel[:-3].split("/") if p and p != "mod"]
        if parts:
            prefixes.add("::".join(parts))
            prefixes.add(parts[0])
    return sorted(prefixes, key=lambda s: (-s.count("::"), s))


def select_bounded_shards(
    plan: dict[str, object],
    shard_budget: int,
    rotation_key: str = "default",
    changed_files: Sequence[str] = (),
) -> dict[str, object]:
    if shard_budget < 1:
        raise ValueError("shard_budget must be at least 1")
    shards = list(plan.get("shards", []))  # type: ignore[arg-type]
    full_count = len(shards)
    if full_count == 0 or shard_budget >= full_count:
        updated = dict(plan)
        updated["full_total_shards"] = full_count
        updated["selected_shards"] = full_count
        updated["selection_policy"] = "all"
        return updated

    mod_prefixes = changed_module_prefixes(changed_files)
    prioritized: list[dict[str, object]] = []
    remaining: list[dict[str, object]] = []
    for shard in shards:
        targets = shard.get("target_set", [])
        matched = False
        if mod_prefixes and isinstance(targets, list):
            for t_name in targets:
                t_str = str(t_name)
                if any(
                    t_str == pref or t_str.startswith(f"{pref}::")
                    for pref in mod_prefixes
                ):
                    matched = True
                    break
        if matched:
            prioritized.append(shard)
        else:
            remaining.append(shard)

    selected: list[dict[str, object]] = prioritized[:shard_budget]
    slots_left = shard_budget - len(selected)
    if slots_left > 0 and remaining:
        seed_int = int.from_bytes(
            hashlib.sha256(rotation_key.encode("utf-8")).digest()[:8], "little"
        )
        start = seed_int % len(remaining)
        for offset in range(min(slots_left, len(remaining))):
            selected.append(remaining[(start + offset) % len(remaining)])

    selected.sort(key=lambda s: int(s["shard_index"]))
    selected_tests = sum(int(s.get("test_count", 0)) for s in selected)
    updated = dict(plan)
    updated["full_total_shards"] = full_count
    updated["full_total_tests"] = int(plan.get("total_tests", 0))
    updated["selected_shards"] = len(selected)
    updated["total_shards"] = len(selected)
    updated["total_tests"] = selected_tests
    updated["selection_policy"] = "changed_modules_plus_rotating_slice"
    updated["rotation_key"] = rotation_key
    updated["matched_changed_shards"] = min(len(prioritized), shard_budget)
    updated["shards"] = selected
    return updated


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def inline_test_names(cargo_list_output: str) -> list[str]:
    """Return test names from `cargo test --lib -- --list` output."""
    names: list[str] = []
    for raw_line in strip_ansi(cargo_list_output).splitlines():
        line = raw_line.strip()
        if not TEST_LINE_RE.match(line):
            continue
        names.append(line.rsplit(": test", 1)[0])
    return names


def evaluate(cargo_list_output: str, min_tests: int) -> dict[str, object]:
    if min_tests < 1:
        raise ValueError("min_tests must be at least 1")

    tests = inline_test_names(cargo_list_output)
    duplicates = len(tests) - len(set(tests))
    return {
        "schema_version": SCHEMA_LIST,
        "test_count": len(tests),
        "duplicate_count": duplicates,
        "min_tests": min_tests,
        "passed": not duplicates and len(tests) >= min_tests,
        "sample_tests": tests[:10],
    }


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def target_hash(test_names: Sequence[str]) -> str:
    hasher = hashlib.sha256()
    for name in test_names:
        encoded = name.encode("utf-8")
        hasher.update(len(encoded).to_bytes(8, "little"))
        hasher.update(encoded)
    return f"sha256:{hasher.hexdigest()}"


def shell_command(command: Sequence[str]) -> str:
    return " ".join(shlex.quote(part) for part in command)


def common_test_prefix(test_names: Sequence[str]) -> str:
    split_names = [name.split("::") for name in test_names]
    prefix: list[str] = []
    for components in zip(*split_names):
        first = components[0]
        if any(component != first for component in components):
            break
        prefix.append(first)
    return "::".join(prefix)


def group_tests_by_prefix(
    test_names: Sequence[str],
    max_tests_per_shard: int,
    depth: int = 1,
) -> list[list[str]]:
    if max_tests_per_shard < 1:
        raise ValueError("max_tests_per_shard must be at least 1")

    names = sorted(test_names)
    if len(names) <= max_tests_per_shard:
        return [names] if names else []

    buckets: dict[str, list[str]] = {}
    for name in names:
        components = name.split("::")
        key = "::".join(components[: min(depth, len(components))])
        buckets.setdefault(key, []).append(name)

    groups: list[list[str]] = []
    for bucket in buckets.values():
        if len(bucket) <= max_tests_per_shard:
            groups.append(bucket)
            continue
        if all(len(name.split("::")) <= depth + 1 for name in bucket):
            for offset in range(0, len(bucket), max_tests_per_shard):
                groups.append(bucket[offset : offset + max_tests_per_shard])
            continue
        groups.extend(group_tests_by_prefix(bucket, max_tests_per_shard, depth + 1))
    return groups


def shard_command(
    test_filter: str,
    exact: bool,
    rch_bin: str,
    override_cfg: str,
    target_kind: str = "lib",
    bin_name: str = "franken-node",
    features: str = "extended-surfaces,test-support",
    use_rch: bool = True,
    exact_targets: Sequence[str] | None = None,
) -> list[str]:
    target_args = ["--lib"] if target_kind == "lib" else ["--bin", bin_name]
    prefix = [rch_bin, "exec", "--require-remote", "--"] if use_rch else []
    command = [
        *prefix,
        "env",
        "CARGO_INCREMENTAL=0",
        f"RUSTFLAGS=--cfg {override_cfg}",
        "cargo",
        "test",
        "--locked",
        "-p",
        "frankenengine-node",
        *target_args,
        "--features",
        features,
    ]
    if exact and exact_targets and len(exact_targets) > 1:
        command.extend(["--", "--exact", *exact_targets])
    else:
        command.append(test_filter)
        if exact:
            command.extend(["--", "--exact"])
    return command


def build_shard_plan(
    cargo_list_output: str,
    max_tests_per_shard: int = DEFAULT_MAX_TESTS_PER_SHARD,
    rch_bin: str = "rch",
    override_cfg: str = DEFAULT_OVERRIDE_CFG,
    timeout_seconds: int = DEFAULT_SHARD_TIMEOUT_SECONDS,
    target_kind: str = "lib",
    bin_name: str = "franken-node",
    features: str = "extended-surfaces,test-support",
    use_rch: bool = True,
) -> dict[str, object]:
    if timeout_seconds < 1:
        raise ValueError("timeout_seconds must be at least 1")
    if target_kind not in {"lib", "bin"}:
        raise ValueError("target_kind must be 'lib' or 'bin'")

    tests = inline_test_names(cargo_list_output)
    groups = group_tests_by_prefix(tests, max_tests_per_shard)
    total_shards = len(groups)
    plan_id = target_hash(tests)
    shards: list[dict[str, object]] = []
    prefix = "inline-lib" if target_kind == "lib" else f"inline-bin-{bin_name}"

    for index, group in enumerate(groups, start=1):
        raw_prefix = common_test_prefix(group)
        group_set = set(group)
        unambiguous_prefix = bool(raw_prefix) and all(
            (name in group_set) for name in tests if raw_prefix in name
        )
        exact = len(group) == 1 or not unambiguous_prefix
        test_filter = group[0] if len(group) == 1 else (raw_prefix or group[0])
        command = shard_command(
            test_filter,
            exact,
            rch_bin,
            override_cfg,
            target_kind=target_kind,
            bin_name=bin_name,
            features=features,
            use_rch=use_rch,
            exact_targets=group if exact else None,
        )
        shard_id = f"{prefix}-{index:04d}"
        shards.append(
            {
                "shard_id": shard_id,
                "shard_index": index,
                "total_shards": total_shards,
                "test_count": len(group),
                "test_filter": test_filter,
                "exact": exact,
                "target_hash": target_hash(group),
                "target_set": group,
                "command": command,
                "command_display": shell_command(command),
                "timeout_seconds": timeout_seconds,
            }
        )

    return {
        "schema_version": SCHEMA_SHARD_PLAN,
        "plan_id": plan_id,
        "generated_at": utc_timestamp(),
        "target_kind": target_kind,
        "target_name": "frankenengine-node::lib" if target_kind == "lib" else bin_name,
        "features": features,
        "total_tests": len(tests),
        "total_shards": total_shards,
        "max_tests_per_shard": max_tests_per_shard,
        "override_cfg": override_cfg,
        "timeout_seconds": timeout_seconds,
        "shards": shards,
    }


def write_plan_jsonl(plan: dict[str, object], output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        for shard in plan["shards"]:
            line = {
                "schema_version": SCHEMA_SHARD_PLAN,
                "plan_id": plan["plan_id"],
                "generated_at": plan["generated_at"],
                **shard,
            }
            handle.write(json.dumps(line, sort_keys=True) + "\n")


def test_rows_from_run(output: str) -> list[tuple[str, str]]:
    rows = []
    for raw_line in strip_ansi(output).splitlines():
        line = raw_line.strip()
        match = TEST_RESULT_RE.match(line)
        if match:
            rows.append((match.group("name"), match.group("status")))
    return rows


def libtest_result(
    check_id: str,
    result: subprocess.CompletedProcess[str],
    *,
    modules: Sequence[str] = (),
    required_tests: Sequence[str] = (),
    only_passes_under: str | None = None,
    planned_tests: Sequence[str] = (),
) -> dict[str, object]:
    """Require passing rows for every requested module and test, even on exit zero."""
    output = result.stdout + "\n" + result.stderr
    rows = test_rows_from_run(output)
    observed = dict(rows)
    passing = [name for name, status in observed.items() if status == "ok"]
    missing = [
        module for module in modules
        if not any(name.startswith(f"{module}::") and len(name) > len(module) + 2 for name in passing)
    ]
    missing_tests = sorted(set(required_tests).difference(passing))
    planned = set(planned_tests)
    if planned:
        # A libtest listing includes explicitly ignored tests. Require those
        # rows too, but never credit them as passes or accept an all-ignored run.
        missing_tests.extend(sorted(planned.difference(observed)))
    unexpected = [
        name for name, status in rows
        if (planned and name not in planned)
        or (only_passes_under is not None
            and (status != "ok" or not name.startswith(only_passes_under)))
    ]
    summaries = [
        line.strip() for line in strip_ansi(output).splitlines()
        if line.strip().startswith("test result:")
    ]
    summary = summaries[-1] if summaries else ""
    counts = LIBTEST_SUCCESS_RE.fullmatch(summary)
    ignored = sum(status == "ignored" for status in observed.values())
    passed = (
        result.returncode == 0
        and bool(modules or required_tests or planned)
        and len(planned) == len(planned_tests)
        and bool(passing)
        and not missing
        and not missing_tests
        and not unexpected
        and len(rows) == len(observed)
        and "FAILED" not in observed.values()
        and len(summaries) == 1
        and counts is not None
        and counts["passed"] == str(len(passing))
        and counts["ignored"] == str(ignored)
    )
    return {
        "id": check_id,
        "status": "PASS" if passed else "FAIL",
        "details": {
            "returncode": result.returncode,
            "summary": summary,
            "observed_passes": len(passing),
            "observed_ignored": ignored,
            "duplicate_rows": len(rows) - len(observed),
            "missing_modules": missing,
            "missing_tests": missing_tests,
            "unexpected_rows": unexpected,
            **({"observed_results": observed} if planned else {}),
        },
    }


def inline_module_command(root: Path, test_filter: str) -> list[str]:
    """Keep the worker on the workspace compiler even with a shell override."""
    with (root / "rust-toolchain.toml").open("rb") as source:
        channel = tomllib.load(source)["toolchain"]["channel"]
    if not isinstance(channel, str) or not re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", channel):
        raise ValueError("the inline test lane requires the pinned nightly toolchain")
    command = shard_command(test_filter, False, "rch", DEFAULT_OVERRIDE_CFG)
    command.insert(command.index("cargo"), f"RUSTUP_TOOLCHAIN={channel}")
    return [*command, "--", "--format=pretty"]


def run_inline_module_gate(
    root: Path, check_id: str, test_filter: str, *required_modules: str,
    required_tests: Sequence[str] = (),
) -> dict[str, object]:
    """Run the inline harness. Named contracts require only passing rows in scope."""
    try:
        result = subprocess.run(
            inline_module_command(root, test_filter),
            cwd=root, capture_output=True, text=True, timeout=3600, check=False,
        )
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"id": check_id, "status": "FAIL", "details": {"error": str(exc)}}
    return libtest_result(
        check_id, result, modules=required_modules or (test_filter.rstrip(":"),),
        required_tests=required_tests,
        only_passes_under=test_filter if required_tests else None,
    )


def libtest_details(report: dict[str, object]) -> tuple[bool, str]:
    """Present libtest evidence to checkers with a boolean and text detail."""
    details = report["details"]
    if report["status"] == "PASS" and isinstance(details, dict):
        return True, f"{details['observed_passes']} tests passed"
    return False, json.dumps(details, sort_keys=True)


def run_inline_module_tests(root: Path, module: str) -> tuple[bool, str]:
    return libtest_details(run_inline_module_gate(root, module, f"{module}::"))


def stream_summary(text: str, max_chars: int = 1200) -> str:
    lines = [line.strip() for line in strip_ansi(text).splitlines() if line.strip()]
    priority_terms = (
        "error",
        "failed",
        "panic",
        "no space left",
        "os error",
        "could not compile",
        "timed out",
        "timeout",
    )
    selected = [
        line for line in lines if any(term in line.lower() for term in priority_terms)
    ]
    if not selected:
        selected = lines[:8]
    summary = "\n".join(selected)
    if len(summary) > max_chars:
        return summary[: max_chars - 3] + "..."
    return summary


def classify_outcome(exit_code: int, stdout: str, stderr: str) -> str:
    if exit_code == 0:
        return "passed"
    combined = f"{stdout}\n{stderr}".lower()
    if exit_code == 124 or "timed out" in combined or "timeout" in combined:
        return "timeout"
    if "no space left on device" in combined or "os error 28" in combined:
        return "rch_infra_failure"
    if "remote command failed" in combined and "rch" in combined:
        return "rch_infra_failure"
    if "could not compile" in combined:
        return "compile_failure"
    if "test result: failed" in combined or "failed" in combined:
        return "test_failure"
    return "unknown_failure"


def workspace_revision(root: Path) -> str | None:
    """Reusing a prior result requires identifiable, unchanged build inputs."""
    revisions = []
    siblings = ("franken_engine", "frankentui", "fastapi_rust", "sqlmodel_rust")
    for repo in [root, *(root.parent / name for name in siblings)]:
        try:
            identity = subprocess.check_output(
                ["git", "rev-parse", "--verify", "HEAD"], cwd=repo,
                stderr=subprocess.DEVNULL, timeout=15,
            ).decode("ascii").strip()
            dirty = subprocess.check_output(
                ["git", "--no-optional-locks", "status", "--porcelain", "--",
                 ".cargo", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml",
                 "build.rs", "crates", "sdk", "tests", "scripts"],
                cwd=repo, stderr=subprocess.DEVNULL, timeout=15,
            )
        except (OSError, UnicodeError, subprocess.SubprocessError):
            return None
        if dirty or not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", identity):
            return None
        revisions.append(identity)
    return target_hash(revisions)


def latest_shard_receipts(receipt_jsonl: Path) -> dict[str, dict[str, object]]:
    """Later failures and invalid receipts supersede earlier successes."""
    latest = {}
    if not receipt_jsonl.exists():
        return latest
    with receipt_jsonl.open("rb") as source:
        for line in source:
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except (ValueError, RecursionError):
                record = None
            if not isinstance(record, dict) or not isinstance(record.get("shard_id"), str):
                # We cannot tell which attempt a truncated record replaced.
                latest.clear()
            else:
                latest[record["shard_id"]] = record
    return latest


def shard_evidence(targets: Sequence[str], completed: subprocess.CompletedProcess[str]) -> dict:
    report = libtest_result("inline-shard", completed, planned_tests=targets)
    details = report["details"]
    observed = details.pop("observed_results", {})
    passed = report["status"] == "PASS"
    outcome = classify_outcome(completed.returncode, completed.stdout, completed.stderr)
    if not passed and completed.returncode == 0:
        outcome = "incomplete_evidence"
    return {
        "exit_code": completed.returncode,
        "passed": passed,
        "outcome_class": outcome,
        "passed_count": sum(v == "ok" for v in observed.values()),
        "failed_count": sum(v == "FAILED" for v in observed.values()),
        "ignored_count": sum(v == "ignored" for v in observed.values()),
        "stdout_sha256": hashlib.sha256(completed.stdout.encode()).hexdigest(),
        "stderr_sha256": hashlib.sha256(completed.stderr.encode()).hexdigest(),
        "observed_results": observed,
        "libtest": details,
    }


def verified_prior_pass(
    prior: dict, expected: dict, output_dir: Path,
) -> bool:
    """A receipt checksum alone cannot show that the named tests ran."""
    if (not prior or not expected["workspace_revision"]
            or prior.get("passed") is not True
            or any(prior.get(k) != v for k, v in expected.items())):
        return False
    attempt = prior.get("attempt")
    if not isinstance(attempt, str) or not re.fullmatch("[0-9a-f]{32}", attempt):
        return False
    try:
        if not verify_receipt_sha256(prior):
            return False
        streams = []
        for stream in ("stdout", "stderr"):
            path = output_dir / f"{expected['shard_id']}.{attempt}.{stream}.txt"
            if (prior.get(f"{stream}_path") != str(path)
                    or path.is_symlink() or not path.is_file()):
                return False
            streams.append(path.read_bytes().decode("utf-8"))
        actual = shard_evidence(
            expected["target_set"], subprocess.CompletedProcess(expected["command"], 0, *streams)
        )
        # Compare canonical encodings, including JSON booleans versus
        # numeric counts. Python equality alone considers False equal to 0.
        return actual["passed"] and verify_receipt_sha256({**prior, **expected, **actual})
    except (OSError, ValueError, RecursionError):
        return False


Runner = Callable[[Sequence[str], int], subprocess.CompletedProcess[str]]


def default_runner(command: Sequence[str], timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
    )


def timeout_stream(stream: str | bytes | None) -> str:
    if stream is None:
        return ""
    if isinstance(stream, bytes):
        return stream.decode("utf-8", errors="replace")
    return stream


def run_shards(
    plan: dict[str, object],
    receipt_jsonl: Path,
    output_dir: Path,
    resume: bool,
    fail_fast: bool,
    runner: Runner = default_runner,
) -> tuple[int, list[dict]]:
    reports = []
    selected = [name for shard in plan["shards"] for name in shard["target_set"]]
    if (
        not selected
        or len(set(selected)) != len(selected)
        or len(selected) != plan["total_tests"]
        or len(plan["shards"]) != plan["total_shards"]
    ):
        return 1, reports
    output_dir.mkdir(parents=True, exist_ok=True)
    receipt_jsonl.parent.mkdir(parents=True, exist_ok=True)
    previous = latest_shard_receipts(receipt_jsonl) if resume else {}
    attempt = uuid.uuid4().hex
    exit_status = 0

    with receipt_jsonl.open("a", encoding="utf-8") as handle:
        for shard in plan["shards"]:
            shard_id = str(shard["shard_id"])
            identity = {
                "schema_version": SCHEMA_SHARD_RECEIPT,
                "plan_id": plan["plan_id"],
                "workspace_revision": plan.get("workspace_revision"),
                **shard,
            }
            prior = previous.get(shard_id)
            if prior and verified_prior_pass(prior, identity, output_dir):
                reports.append(prior)
                continue

            command = list(shard["command"])
            timeout_seconds = int(shard.get("timeout_seconds", DEFAULT_SHARD_TIMEOUT_SECONDS))
            started_at = utc_timestamp()
            try:
                completed = runner(command, timeout_seconds)
                returncode = completed.returncode
                stdout = completed.stdout or ""
                stderr = completed.stderr or ""
            except subprocess.TimeoutExpired as exc:
                returncode = 124
                stdout = timeout_stream(exc.stdout)
                stderr = timeout_stream(exc.stderr)
                if stderr:
                    stderr = f"{stderr}\n"
                stderr = f"{stderr}command timed out after {timeout_seconds} seconds"
            except OSError as exc:
                returncode, stdout, stderr = 127, "", str(exc)
            ended_at = utc_timestamp()
            stdout_path = output_dir / f"{shard_id}.{attempt}.stdout.txt"
            stderr_path = output_dir / f"{shard_id}.{attempt}.stderr.txt"
            for path, data in ((stdout_path, stdout), (stderr_path, stderr)):
                with path.open("xb") as stream:
                    stream.write(data.encode("utf-8"))
            evidence = shard_evidence(
                shard["target_set"], subprocess.CompletedProcess(command, returncode, stdout, stderr)
            )
            receipt: dict[str, object] = {
                **identity,
                **evidence,
                "attempt": attempt,
                "started_at": started_at,
                "ended_at": ended_at,
                "stdout_path": str(stdout_path),
                "stderr_path": str(stderr_path),
                "stdout_summary": stream_summary(stdout),
                "stderr_summary": stream_summary(stderr),
            }
            receipt["receipt_sha256"] = compute_receipt_sha256(receipt)
            handle.write(json.dumps(receipt, sort_keys=True) + "\n")
            handle.flush()
            reports.append(receipt)

            if not evidence["passed"]:
                exit_status = 1
                if fail_fast or evidence["outcome_class"] in {"rch_infra_failure", "timeout"}:
                    break

    return exit_status, reports


def cargo_lib_test_enabled(cargo_toml: Path) -> bool:
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    enabled = data.get("lib", {}).get("test")
    return isinstance(enabled, bool) and enabled


def cargo_has_bin(cargo_toml: Path, bin_name: str) -> bool:
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    return any(entry.get("name") == bin_name for entry in data.get("bin", []))


def cargo_bin_test_enabled(cargo_toml: Path, bin_name: str = "franken-node") -> bool:
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    for entry in data.get("bin", []):
        if entry.get("name") == bin_name:
            enabled = entry.get("test", True)
            return isinstance(enabled, bool) and enabled
    return False


def summarize_shard_execution(
    plan: dict[str, object],
    reports: Sequence[dict],
    exit_code: int,
) -> dict[str, object]:
    # Count only this invocation's selected, executed or verified shards.
    # A previous rotation or a test skipped by fail-fast cannot contribute.
    selected = {shard["shard_id"]: set(shard["target_set"]) for shard in plan["shards"]}
    merged_results = {
        name: status
        for rec in reports
        for name, status in rec["observed_results"].items()
        if name in selected.get(rec["shard_id"], ()) and (status != "ok" or rec["passed"])
    }
    observed_ok = sum(1 for status in merged_results.values() if status == "ok")
    observed_failed = sum(1 for status in merged_results.values() if status == "FAILED")
    observed_ignored = sum(1 for status in merged_results.values() if status == "ignored")
    return {
        "schema_version": "franken-node/inline-test-execution-summary/v1",
        "target_name": plan.get("target_name", "frankenengine-node::lib"),
        "target_kind": plan.get("target_kind", "lib"),
        "discovered_tests": int(plan.get("total_tests", 0)),
        "executed_tests": observed_ok,
        "failed_tests": observed_failed,
        "ignored_tests": observed_ignored,
        "crash_inputs_replayed": 0,
        "seed_count": 0,
        "total_shards": int(plan.get("total_shards", 0)),
        "full_total_shards": int(plan.get("full_total_shards", plan.get("total_shards", 0))),
        "selection_policy": str(plan.get("selection_policy", "all")),
        "exit_code": exit_code,
    }


def cargo_lints_allow_override_cfg(cargo_toml: Path, override_cfg: str) -> bool:
    data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    check_cfgs = (
        data.get("lints", {})
        .get("rust", {})
        .get("unexpected_cfgs", {})
        .get("check-cfg", [])
    )
    return f"cfg({override_cfg})" in check_cfgs


def lib_rs_uses_override_gate(lib_rs: Path, override_cfg: str) -> bool:
    text = lib_rs.read_text(encoding="utf-8")
    gate = f"#![cfg(any(not(test), {override_cfg}))]"
    return gate in text and "#![cfg(not(test))]" not in text


def readme_documents_inline_lane_compiled_out(readme: Path) -> bool:
    """README must not advertise the 21k inline tests as default cargo test."""
    if not readme.is_file():
        return False
    text = readme.read_text(encoding="utf-8")
    return (
        "franken_node_inline_tests" in text
        and "compiled out" in text.lower()
        and "default `cargo test`" in text
    )


def find_nested_inner_tests_in_file(path: Path) -> list[str]:
    """Return `<path>:<line>` entries for `#[test]` attributes nested inside a Rust `fn` body."""
    src = path.read_text(encoding="utf-8")
    n = len(src)
    i = 0
    line = 1
    stack: list[str] = []
    header_buf: list[str] = []
    findings: list[str] = []

    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            header_buf.append(" ")
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if src[i] == "\n":
                    line += 1
                elif src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                    continue
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                    continue
                i += 1
            header_buf.append(" ")
            continue
        if ch in ("r", "b", "c"):
            j = i
            if src[j] in ("b", "c") and j + 1 < n and src[j + 1] == "r":
                j += 2
            elif src[j] == "r":
                j += 1
            else:
                j = -1
            if j != -1:
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    j += 1
                    closing = '"' + ("#" * hashes)
                    end = src.find(closing, j)
                    if end == -1:
                        line += src[j:].count("\n")
                        break
                    line += src[j:end].count("\n")
                    i = end + len(closing)
                    header_buf.append(' "" ')
                    continue
        if ch == "'" or (ch == "b" and i + 1 < n and src[i + 1] == "'"):
            q = i if ch == "'" else i + 1
            if q + 1 < n:
                if src[q + 1] == "\\":
                    k = q + 2
                    while k < n and src[k] not in ("'", "\n") and k - q <= 12:
                        k += 1
                    if k < n and src[k] == "'":
                        i = k + 1
                        continue
                elif src[q + 2 : q + 3] == "'" and src[q + 1] != "\n":
                    i = q + 3
                    continue
            if ch == "'":
                header_buf.append(ch)
                i += 1
                continue
        if ch == '"':
            i += 1
            while i < n:
                if src[i] == "\n":
                    line += 1
                elif src[i] == "\\":
                    if i + 1 < n and src[i + 1] == "\n":
                        line += 1
                    i += 2
                    continue
                elif src[i] == '"':
                    i += 1
                    break
                i += 1
            header_buf.append(' "" ')
            continue
        if ch == "#" and "fn" in stack and "macro" not in stack:
            match = TEST_ATTR_RE.match(src, i)
            if match:
                findings.append(f"{path}:{line}")
                line += match.group(0).count("\n")
                i = match.end()
                continue
        if ch == "{":
            hdr = "".join(header_buf)
            if MACRO_HEADER_RE.search(hdr):
                stack.append("macro")
            elif FN_HEADER_RE.search(hdr):
                stack.append("fn")
            else:
                stack.append("other")
            header_buf.clear()
            i += 1
            continue
        if ch == "}":
            if stack:
                stack.pop()
            header_buf.clear()
            i += 1
            continue
        if ch == ";":
            header_buf.clear()
            i += 1
            continue
        header_buf.append(ch)
        i += 1
    return findings


def find_nested_inner_tests(src_root: Path) -> list[str]:
    if not src_root.is_dir():
        return []
    findings: list[str] = []
    for path in sorted(src_root.rglob("*.rs")):
        findings.extend(find_nested_inner_tests_in_file(path))
    return findings


def preflight(
    cargo_toml: Path,
    lib_rs: Path,
    override_cfg: str = DEFAULT_OVERRIDE_CFG,
    readme: Path | None = None,
    main_rs: Path | None = None,
    bin_name: str = "franken-node",
) -> dict[str, object]:
    nested_inner_tests = find_nested_inner_tests(lib_rs.parent)
    checks = {
        "cargo_lib_test_true": cargo_lib_test_enabled(cargo_toml),
        "lib_rs_override_gate": lib_rs_uses_override_gate(lib_rs, override_cfg),
        "cargo_lints_allow_override_cfg": cargo_lints_allow_override_cfg(
            cargo_toml, override_cfg
        ),
        "no_nested_inner_tests": not nested_inner_tests,
    }
    if main_rs is not None and (main_rs.is_file() or cargo_has_bin(cargo_toml, bin_name)):
        checks["cargo_bin_test_true"] = cargo_bin_test_enabled(cargo_toml, bin_name)
        checks["main_rs_override_gate"] = (
            main_rs.is_file() and lib_rs_uses_override_gate(main_rs, override_cfg)
        )
    if readme is not None:
        checks["readme_documents_inline_lane_compiled_out"] = (
            readme_documents_inline_lane_compiled_out(readme)
        )
    issues = [name for name, passed in checks.items() if not passed]
    return {
        "schema_version": SCHEMA_PREFLIGHT,
        "passed": not issues,
        "override_cfg": override_cfg,
        "checks": checks,
        "issues": issues,
        "nested_inner_tests": nested_inner_tests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Fail if the dedicated inline-lib lane "
            "(`RUSTFLAGS=--cfg franken_node_inline_tests cargo test --lib -- --list`) "
            "discovers too few tests. Default cargo test --lib is expected to list 0."
        ),
    )
    parser.add_argument(
        "list_output",
        nargs="?",
        type=Path,
        help="Path to captured cargo list output. Reads stdin when omitted.",
    )
    parser.add_argument("--min-tests", type=int, default=1)
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--preflight",
        action="store_true",
        help="Check that the dedicated inline-test override is wired.",
    )
    parser.add_argument(
        "--emit-shard-plan",
        action="store_true",
        help="Emit a resumable shard plan from captured `cargo test -- --list` output.",
    )
    parser.add_argument(
        "--run-shards",
        action="store_true",
        help="Run planned inline-lib shards through rch and emit JSONL receipts.",
    )
    parser.add_argument("--max-tests-per-shard", type=int, default=DEFAULT_MAX_TESTS_PER_SHARD)
    parser.add_argument(
        "--shard-budget",
        type=int,
        default=None,
        help="Optional bounded number of shards to select (changed modules prioritized, plus deterministic rotation).",
    )
    parser.add_argument(
        "--rotation-key",
        default=os.environ.get("GITHUB_SHA", "default"),
        help="Deterministic rotation key (e.g., commit SHA) when --shard-budget is set.",
    )
    parser.add_argument(
        "--changed-files-from",
        type=Path,
        default=None,
        help="Optional newline-delimited changed file list used to prioritize matching module shards.",
    )
    parser.add_argument(
        "--shard-timeout-seconds",
        type=int,
        default=DEFAULT_SHARD_TIMEOUT_SECONDS,
        help="Per-shard subprocess timeout for the RCH cargo command.",
    )
    parser.add_argument(
        "--plan-jsonl-out",
        type=Path,
        help="Optional path for one JSONL shard-plan record per shard.",
    )
    parser.add_argument("--receipt-jsonl", type=Path, default=DEFAULT_RECEIPT_JSONL)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_SHARD_OUTPUT_DIR)
    parser.add_argument(
        "--resume", action="store_true",
        help="Reuse only verified results for the same clean workspace, targets and command.",
    )
    parser.add_argument(
        "--fail-fast",
        action="store_true",
        help="Stop after the first failing shard instead of collecting all failures.",
    )
    parser.add_argument("--rch-bin", default=os.environ.get("RCH_BIN", "rch"))
    parser.add_argument(
        "--no-rch",
        action="store_true",
        help="Run cargo directly instead of wrapping shard commands in `rch exec --`.",
    )
    parser.add_argument(
        "--cargo-toml",
        type=Path,
        default=Path("crates/franken-node/Cargo.toml"),
    )
    parser.add_argument(
        "--lib-rs",
        type=Path,
        default=Path("crates/franken-node/src/lib.rs"),
    )
    parser.add_argument(
        "--main-rs",
        type=Path,
        default=None,
        help="Binary crate root checked during --preflight (defaults to <lib-rs-dir>/main.rs).",
    )
    parser.add_argument(
        "--target",
        choices=("lib", "bin"),
        default="lib",
        help="Cargo inline test target kind (`lib` or `bin`).",
    )
    parser.add_argument(
        "--bin-name",
        default="franken-node",
        help="Binary target name when `--target bin` is selected.",
    )
    parser.add_argument(
        "--features",
        default="extended-surfaces,test-support",
        help="Cargo feature list passed to shard commands.",
    )
    parser.add_argument(
        "--summary-json",
        type=Path,
        help="Optional path for structured shard execution summary JSON.",
    )
    parser.add_argument("--override-cfg", default=DEFAULT_OVERRIDE_CFG)
    parser.add_argument(
        "--readme",
        type=Path,
        default=Path("README.md"),
        help="README path checked for inline-lane honesty during --preflight.",
    )
    args = parser.parse_args(argv)

    if args.preflight:
        resolved_main_rs = (
            args.main_rs if args.main_rs is not None else (args.lib_rs.parent / "main.rs")
        )
        result = preflight(
            args.cargo_toml,
            args.lib_rs,
            args.override_cfg,
            readme=args.readme,
            main_rs=resolved_main_rs,
            bin_name=args.bin_name,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(
                "Inline library test override preflight: "
                f"{'passed' if result['passed'] else 'failed'}"
            )
            for issue in result["issues"]:
                print(f"failed check: {issue}", file=sys.stderr)
        return 0 if result["passed"] else 1

    if args.list_output:
        output = args.list_output.read_text(encoding="utf-8")
    else:
        output = sys.stdin.read()

    if args.emit_shard_plan or args.run_shards:
        discovery = evaluate(output, args.min_tests)
        if not discovery["passed"]:
            print(
                f"Invalid inline test discovery ({discovery['test_count']} rows, "
                f"{discovery['duplicate_count']} duplicates, minimum {args.min_tests})",
                file=sys.stderr,
            )
            return 1
        plan = build_shard_plan(
            output,
            max_tests_per_shard=args.max_tests_per_shard,
            rch_bin=args.rch_bin,
            override_cfg=args.override_cfg,
            timeout_seconds=args.shard_timeout_seconds,
            target_kind=args.target,
            bin_name=args.bin_name,
            features=args.features,
            use_rch=not args.no_rch,
        )
        if args.shard_budget is not None:
            changed_lines: list[str] = []
            if args.changed_files_from is not None and args.changed_files_from.is_file():
                changed_lines = args.changed_files_from.read_text(encoding="utf-8").splitlines()
            plan = select_bounded_shards(
                plan,
                shard_budget=args.shard_budget,
                rotation_key=args.rotation_key,
                changed_files=changed_lines,
            )
        if args.plan_jsonl_out:
            write_plan_jsonl(plan, args.plan_jsonl_out)
        if args.emit_shard_plan:
            if args.json:
                print(json.dumps(plan, indent=2, sort_keys=True))
            else:
                print(
                    "Inline library test shard plan: "
                    f"{plan['total_tests']} tests across {plan['total_shards']} shards"
                )
        if not args.run_shards:
            return 0 if plan["total_shards"] else 1
        plan["workspace_revision"] = workspace_revision(Path(__file__).resolve().parents[1])
        rc, reports = run_shards(
            plan,
            receipt_jsonl=args.receipt_jsonl,
            output_dir=args.output_dir,
            resume=args.resume,
            fail_fast=args.fail_fast,
        )
        if args.summary_json:
            summary = summarize_shard_execution(plan, reports, rc)
            args.summary_json.parent.mkdir(parents=True, exist_ok=True)
            args.summary_json.write_text(
                json.dumps(summary, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
        return rc

    result = evaluate(output, args.min_tests)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"Inline library tests discovered: {result['test_count']} "
            f"(minimum: {result['min_tests']})"
        )
        if not result["passed"]:
            print(
                f"Expected unique inline tests at or above the minimum "
                f"({result['duplicate_count']} duplicate rows).",
                file=sys.stderr,
            )

    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
