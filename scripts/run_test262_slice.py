#!/usr/bin/env python3
"""Execute a deterministic, stratified >=1,000-case official TC39 Test262
language conformance slice through the real `franken-node` binary and live
`node` reference oracle.

Purpose (bd-reality-20260923-26n9r.6):
- Turns ECMAScript language conformance from a small probe list / provisional
  3-vector check into an honest, reproducible, directory-stratified official
  Test262 measurement with full provenance and per-case structured JSONL logs.
- Selection is 100% blind to pass/fail (deterministic uniform stride across
  every `test/language/<subdir>/` directory at the pinned tc39/test262 commit).
  Optional module and built-in samples have independent quotas and never
  displace a case from the original language sample.
- Every selected case runs against BOTH live `node` (verifying harness
  validity) and `franken-node run --policy <profile> --runtime franken-engine
  --frozen-modules`. Script cases also select `--script` so both engines use
  a global environment. Parse and runtime negatives request the native JSON
  failure envelope. Other cases compare console output.
- Negative tests require non-zero exit AND a matching error class (never
  counting capability denials or panics as passing SyntaxError/TypeError tests).
- Never claims full-suite conformance (`full_suite_claim_allowed: false`).
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts import check_oracle_close_condition as oracle
from scripts.project_compat_runner import reject_runtime_overrides

DEFAULT_PINNED_COMMIT = oracle.TEST262_REVISION
SUMMARY_REF = "artifacts/compat/test262_language_slice.json"
CASE_LOG_REF = oracle.DEFAULT_L2_CASE_LOG_REF
SETUP_TIMEOUT_SECS = 30
ASYNC_DONE_SENTINEL = "__TEST262_ASYNC_DONE__"
# Observe the terminal object before Node renders it. A message, a mutable
# name or guest output can contain the name of a different error. Preloading
# keeps the source, entry path, Script global and Module goal unchanged.
NODE_EXCEPTION_OBSERVER = """'use strict';
const { writeFileSync } = require('node:fs');
const { isNativeError, isProxy } = require('node:util').types;
const { getPrototypeOf, getOwnPropertyDescriptor: descriptor } = Object;
const builtins = [Error, EvalError, RangeError, ReferenceError, SyntaxError,
                  TypeError, URIError, AggregateError, globalThis.SuppressedError]
    .filter(Boolean).map(C => [C.prototype, C.name]);
process.once('uncaughtExceptionMonitor', error => {
    if (error === null || typeof error !== 'object' || isProxy(error)) return;
    const proto = getPrototypeOf(error);
    let name;
    if (isNativeError(error)) {
        for (let i = 0; i < builtins.length; ++i) {
            if (builtins[i][0] === proto) name = builtins[i][1];
        }
    } else {
        const ctor = descriptor(globalThis, 'Test262Error')?.value;
        if (typeof ctor === 'function' && !isProxy(ctor) &&
            descriptor(ctor, 'prototype')?.value === proto) name = 'Test262Error';
    }
    if (name) writeFileSync(__filename + '.result', name, {flag: 'wx'});
});
"""

# Test262's detachArrayBuffer.js delegates to a host operation. Capture
# the intrinsics before a test can shadow them. A zero-byte transfer
# detaches the actual backing store, including every existing view.
DETACH_HOST = """const $262 = (() => {
  const proto = ArrayBuffer.prototype;
  const isDetached = Object.getOwnPropertyDescriptor(proto, 'detached').get;
  const transfer = proto.transfer;
  const apply = Reflect.apply;
  return { detachArrayBuffer(buffer) {
    if (!apply(isDetached, buffer, [])) apply(transfer, buffer, [0]);
  } };
})();
"""
FRONTMATTER_RE = re.compile(r"/\*---\s*(.*?)\s*---\*/", re.DOTALL)

# Features requiring host-specific $262 / cross-realm / Atomics agent APIs or
# unstandardized post-ES2024 proposals that do not run standalone without a
# custom $262 host shell. Recorded transparently in `skipped_by_reason`.
UNSUPPORTED_FLAGS = frozenset({"module", "CanBlockIsFalse", "CanBlockIsTrue", "non-deterministic"})
UNSUPPORTED_FEATURES = frozenset(
    {
        "IsHTMLDDA",
        "cross-realm",
        "caller",
        "tail-call-optimization",
        "ShadowRealm",
        "Temporal",
        "decorators",
        "explicit-resource-management",
        "import-attributes",
        "import-assertions",
        "json-modules",
        "source-phase-imports",
        "defer-import-eval",
        "regexp-modifiers",
        "regexp-duplicate-named-groups",
        "regexp-v-flag",
        "resizable-arraybuffer",
        "arraybuffer-transfer",
        "Float16Array",
        "Atomics.waitAsync",
        "SharedArrayBuffer",
        "Atomics",
        "FinalizationRegistry",
        "WeakRef",
        "iterator-helpers",
        "set-methods",
        "uint8array-base64",
    }
)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_frontmatter(source: str) -> dict[str, Any] | None:
    match = FRONTMATTER_RE.search(source)
    if not match:
        return None
    try:
        meta = yaml.safe_load(match.group(1))
    except Exception:
        return None
    return meta if isinstance(meta, dict) else None


def discover_and_select_cases(
    test262_root: Path,
    target_cases: int,
    *,
    module_cases: int = 0,
    builtin_cases: int = 0,
) -> tuple[list[dict[str, Any]], dict[str, int], dict[str, int]]:
    lang_root = test262_root / "test" / "language"
    if not lang_root.is_dir():
        raise SystemExit(f"ERROR: missing test/language directory under {test262_root}")

    skipped_by_reason: Counter[str] = Counter()
    if target_cases <= 0 or module_cases < 0 or builtin_cases < 0:
        raise SystemExit("ERROR: language cases must be positive and supplemental quotas non-negative")
    quotas = {"language": target_cases, "module": module_cases, "built-ins": builtin_cases}
    pools = {category: defaultdict(list) for category in quotas}

    all_files = sorted(lang_root.rglob("*.js"))
    if builtin_cases:
        builtin_root = test262_root / "test" / "built-ins"
        if not builtin_root.is_dir():
            raise SystemExit(f"ERROR: missing test/built-ins directory under {test262_root}")
        all_files.extend(sorted(builtin_root.rglob("*.js")))
    for path in all_files:
        rel = path.relative_to(test262_root / "test").as_posix()
        if path.name.endswith("_FIXTURE.js"):
            skipped_by_reason["fixture_file"] += 1
            continue
        try:
            source = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            skipped_by_reason["non_utf8"] += 1
            continue
        meta = parse_frontmatter(source)
        if meta is None:
            skipped_by_reason["missing_or_invalid_frontmatter"] += 1
            continue

        flags = [str(f) for f in (meta.get("flags") or [])]
        features = [str(f) for f in (meta.get("features") or [])]
        includes = [str(i) for i in (meta.get("includes") or [])]
        negative = meta.get("negative")
        if negative is not None and not isinstance(negative, dict):
            skipped_by_reason["malformed_negative"] += 1
            continue

        category = "built-ins" if rel.startswith("built-ins/") else (
            "module" if "module" in flags else "language"
        )
        bad_flag = next(
            (f for f in flags if f in UNSUPPORTED_FLAGS and not (f == "module" and quotas[category])),
            None,
        )
        if bad_flag is not None:
            skipped_by_reason[f"flag:{bad_flag}"] += 1
            continue
        bad_feat = next((f for f in features if f in UNSUPPORTED_FEATURES), None)
        if bad_feat is not None:
            skipped_by_reason[f"feature:{bad_feat}"] += 1
            continue
        if "$262" in source:
            skipped_by_reason["uses_$262_host_api"] += 1
            continue
        if "_FIXTURE" in source or "dynamic-import" in rel:
            skipped_by_reason["requires_sibling_fixture"] += 1
            continue

        top_subdir = rel.split("/")[1] if len(rel.split("/")) > 2 else "root"
        if category != "language":
            top_subdir = f"{category}/{top_subdir}"
        pools[category][top_subdir].append(
            {
                "test_id": rel,
                "category": category,
                "subdir": top_subdir,
                "path": path,
                "flags": flags,
                "features": features,
                "includes": includes,
                "negative": negative,
            }
        )

    selected = []
    pool_counts = {}
    for category, quota in quotas.items():
        if quota:
            pool = pools[category]
            selected.extend(select_stratified(pool, quota, category))
            pool_counts.update({d: len(pool[d]) for d in sorted(pool)})
    return selected, dict(sorted(skipped_by_reason.items())), pool_counts


def select_stratified(
    eligible_by_dir: dict[str, list[dict[str, Any]]], target_cases: int, category: str
) -> list[dict[str, Any]]:
    total_eligible = sum(len(v) for v in eligible_by_dir.values())
    if total_eligible < target_cases:
        raise SystemExit(
            f"ERROR: only {total_eligible} eligible {category} cases found, need >= {target_cases}"
        )

    # Deterministic, pass/fail-blind stratified allocation across all subdirectories.
    subdirs = sorted(eligible_by_dir.keys())
    alloc: dict[str, int] = {}
    remaining = target_cases
    # Keep the original language allocation whenever it fits. Small probes
    # must not silently run five cases per directory beyond their quota.
    floor = 5
    minimum = sum(min(len(pool), floor) for pool in eligible_by_dir.values())
    if category != "language" or minimum > target_cases:
        floor = min(floor, target_cases // len(subdirs))
    for d in subdirs:
        base = min(len(eligible_by_dir[d]), floor)
        alloc[d] = base
        remaining -= base

    # All fractional shares have the same denominator. Integer remainders
    # preserve ties exactly, including when the whole shares differ.
    if remaining:
        total_cap = total_eligible - sum(alloc.values())
        shares = []
        for d in subdirs:
            cap = len(eligible_by_dir[d]) - alloc[d]
            whole, remainder = divmod(remaining * cap, total_cap)
            alloc[d] += whole
            if remainder:
                shares.append((-remainder, d))
        for _, d in sorted(shares)[:target_cases - sum(alloc.values())]:
            alloc[d] += 1

    selected: list[dict[str, Any]] = []
    for d in subdirs:
        pool = eligible_by_dir[d]
        k = alloc[d]
        if k >= len(pool):
            chosen = list(pool)
        else:
            # Uniform deterministic stride across the lexicographically sorted pool.
            chosen = [pool[(i * len(pool)) // k] for i in range(k)]
        selected.extend(chosen)

    return selected


def load_harness_cache(test262_root: Path) -> dict[str, str]:
    harness_dir = test262_root / "harness"
    cache: dict[str, str] = {}
    for p in harness_dir.glob("*.js"):
        cache[p.name] = p.read_bytes().decode("utf-8")
    return cache


def assemble_script(case: dict[str, Any], harness: dict[str, str]) -> str:
    # CR and CRLF can be the syntax under test. Universal newline mode
    # would silently change the program before either runtime sees it.
    source = case["path"].read_bytes().decode("utf-8")
    flags = set(case["flags"])
    if "raw" in flags:
        return source

    parts: list[str] = []
    if "onlyStrict" in flags:
        parts.append('"use strict";\n')

    # Standard Test262 prelude: sta.js + assert.js + frontmatter includes.
    ordered_includes: list[str] = ["sta.js", "assert.js"]
    for inc in case["includes"]:
        if inc not in ordered_includes:
            ordered_includes.append(inc)
    for inc in ordered_includes:
        if inc not in harness:
            raise FileNotFoundError(f"missing Test262 harness include: {inc}")
        host = DETACH_HOST + "\n" if inc == "detachArrayBuffer.js" else ""
        parts.append(f"// --- harness/{inc} ---\n{host}{harness[inc]}\n")

    if "async" in flags:
        parts.append(
            "function $DONE(err) {\n"
            "  if (err) { throw err; }\n"
            f"  console.log({ASYNC_DONE_SENTINEL!r});\n"
            "}\n"
        )

    parts.append("// --- test case ---\n")
    parts.append(source)
    return "\n".join(parts)


def case_batches(size: int, workers: int) -> list[range]:
    """Keep at most 64 staged cases and their session state per active project."""
    width = min(64, max(1, size // workers))
    return [range(i, min(size, i + width)) for i in range(0, size, width)]


def stage_case(project: Path, number: int, case: dict[str, Any], source: bytes) -> str:
    """Return the same project-relative entry for both engines."""
    if "module" in case["flags"]:
        # A self-import must resolve to the entry itself, including during
        # instantiation. Renaming it or adding a second copy breaks that identity.
        directory = project / f"module_{number}"
        directory.mkdir()
        (directory / "package.json").write_bytes(b'{"type":"module"}\n')
        entry = directory / case["path"].name
    else:
        entry = project / f"case_{number}.js"
    entry.write_bytes(source)
    return entry.relative_to(project).as_posix()


def first_registry_diagnostic(diagnostic: str) -> str | None:
    """Keep the first graph code before truncating a failed case's human excerpt.

    Only the first position is unambiguous. Subsequent text may contain a
    guest-chosen file name with commas or words that resemble another code.
    This field explains a failure and is never used to determine a verdict.
    """
    match = re.search(
        r"^(?:Error: )?(?:Engine execution failed during execution: )?"
        r"Frozen module source admission failed: ERR_MODULE_REGISTRY_INCOMPLETE: "
        r"source delivery requires a closed, analyzed graph with engine-approved "
        r"terminal requirements \(diagnostics: ([A-Z][A-Z0-9_]{0,95}) (?:at|in) ",
        diagnostic,
        flags=re.MULTILINE,
    )
    return match.group(1) if match else None


def classify_error(returncode: int | None, stderr: str, stdout: str, timed_out: bool) -> str:
    if timed_out:
        return "timeout"
    combined = f"{stderr}\n{stdout}"
    if "panicked at" in combined or "RUST_BACKTRACE" in combined:
        return "panic"
    if (
        returncode == 2
        or "error: invalid value" in combined
        or "Usage: franken-node" in combined
        or "must remain outside guest filesystem root" in combined
    ):
        return "cli_or_harness_error"
    lower = combined.lower()
    if "capability denied" in lower or "preflight" in lower or ("ifc" in lower and "blocked" in lower):
        return "capability_or_policy_denied"
    if "err_module_registry_incomplete" in lower:
        return "frozen_module_registry_incomplete"
    if "err_module_engine_parse_limit" in lower or (
        "native execution failed: parse:" in lower and "effective parser limits:" in lower
    ):
        return "parser_limit"
    if re.search(r"\berr_module_engine_parse\b", lower) or "native execution failed: parse:" in lower:
        return "SyntaxError"
    for err_type in (
        "SyntaxError",
        "ReferenceError",
        "TypeError",
        "RangeError",
        "URIError",
        "EvalError",
        "Test262Error",
    ):
        if err_type in combined:
            return err_type
    if any(
        tok in lower
        for tok in (
            "parse error",
            "parse_error",
            "parseerror",
            "syntax error",
            "static semantics",
            "unexpected token",
            "unterminated",
            "expected expression",
            "expected identifier",
            "expected `;`",
            "duplicate parameter",
            "duplicate lexical",
            "cannot assign to",
            "illegal return",
            "illegal break",
            "illegal continue",
        )
    ):
        return "SyntaxError"
    if "reference error" in lower or "not defined" in lower:
        return "ReferenceError"
    if "type error" in lower:
        return "TypeError"
    if "range error" in lower:
        return "RangeError"
    if "interpreter: uncaught exception:" in lower:
        return "uncaught_exception"
    return "other_error"


def evaluate_outcome(
    case: dict[str, Any],
    returncode: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
    *,
    runtime_exception: str | None = None,
) -> tuple[bool, str]:
    if timed_out:
        return False, "timeout"
    flags = set(case["flags"])
    negative = case["negative"]
    if negative is not None:
        expected_type = str(negative.get("type", "")).strip()
        phase = str(negative.get("phase", "")).strip()
        if returncode == 0:
            return False, f"unexpected_exit_0_expected_{expected_type}"
        if returncode is None or returncode < 0:
            return False, "invalid_negative_failure:abnormal_exit"
        if phase == "runtime" and returncode == 1 and runtime_exception:
            if runtime_exception == expected_type:
                return True, f"negative_matched:runtime:{expected_type}"
            return False, f"negative_mismatch:expected_{expected_type}_got_{runtime_exception}"
        # A guest can print an exception name before an unrelated failure.
        observed = classify_error(returncode, stderr, "", False)
        if observed in ("panic", "capability_or_policy_denied", "cli_or_harness_error", "parser_limit"):
            return False, f"invalid_negative_failure:{observed}"
        if phase == "runtime" and observed == expected_type:
            return False, "invalid_negative_failure:missing_runtime_exception"
        if expected_type and observed == expected_type:
            return True, f"negative_matched:{phase}:{expected_type}"
        return False, f"negative_mismatch:expected_{expected_type}_got_{observed}"

    # Positive test case
    if returncode != 0:
        return False, f"unexpected_error:{classify_error(returncode, stderr, stdout, False)}"
    if "async" in flags and ASYNC_DONE_SENTINEL not in stdout.splitlines():
        return False, "async_missing_done_sentinel"
    return True, "ok"


def run_node_case(
    node: str, project: Path, entry: str, case: dict[str, Any], timeout: float
) -> tuple[bool, str]:
    """Keep normal Node termination and collect runtime brands outside stderr."""
    phase = (case["negative"] or {}).get("phase")
    module = "module" in case["flags"]
    if module:
        check_args, run_args = ["--check", entry], [entry]
    else:
        read = "const fs=require('fs'),vm=require('vm'); "
        args = "(fs.readFileSync(process.argv[1],'utf8'), {filename: process.argv[1]});"
        check_args = ["-e", read + "new vm.Script" + args, entry]
        run_args = ["-e", read + "vm.runInThisContext" + args, entry]

    deadline = time.monotonic() + timeout

    def invoke(args: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [node, *args], cwd=project, capture_output=True, text=True,
            timeout=max(0.0, deadline - time.monotonic()),
        )

    observer = None
    try:
        if phase == "runtime":
            # A parse failure must never qualify as a runtime SyntaxError.
            if invoke(check_args).returncode != 0:
                return False, "invalid_negative_failure:reference_parse_failed"
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=project.parent, suffix=".cjs", delete=False
            ) as script:
                script.write(NODE_EXCEPTION_OBSERVER)
                observer = Path(script.name)
            run_args = ["--require", str(observer), *run_args]
        result = invoke(check_args if phase == "parse" else run_args)
    except subprocess.TimeoutExpired:
        return False, "timeout"
    observed = None
    if observer and result.returncode == 1:
        record = Path(str(observer) + ".result")
        if record.is_file() and not record.is_symlink() and record.stat().st_size <= 64:
            observed = record.read_text(encoding="utf-8")
    return evaluate_outcome(
        case, result.returncode, result.stdout, result.stderr, False, runtime_exception=observed
    )


def native_failure_envelope(stdout: str) -> dict[str, Any]:
    try:
        body = json.loads(stdout)
    except (ValueError, RecursionError):
        return {}
    return body if isinstance(body, dict) else {}


def valid_parser_budget(value: Any) -> bool:
    return isinstance(value, dict) and all(
        type(value.get(key)) is int and 0 < value[key] < 2**64
        for key in ("max_source_bytes", "max_token_count", "max_recursion_depth")
    )


def valid_unselected_limits(value: Any) -> bool:
    """Match the two native EngineLaneExecutionLimits before lane selection."""
    if not isinstance(value, dict) or value.get("selected_lane") is not None:
        return False
    for name in ("deterministic", "throughput"):
        lane = value.get(name)
        if not isinstance(lane, dict):
            return False
        for key in (
            "max_instructions", "max_heap_objects", "max_total_memory_bytes",
            "max_console_entries", "max_console_bytes", "max_registers", "max_call_depth",
        ):
            # Historical receipts can omit the two stack bounds.
            if key in ("max_registers", "max_call_depth") and key not in lane:
                continue
            limit = lane.get(key)
            bits = 32 if key in ("max_registers", "max_heap_objects") else 64
            minimum = 0 if key.startswith("max_console_") else 1
            if type(limit) is not int or not minimum <= limit < 2**bits:
                return False
    return True


def has_ledger_signature(ledger: dict[str, Any]) -> bool:
    envelope = ledger.get("signature")
    signature = envelope.get("signature") if isinstance(envelope, dict) else None
    return isinstance(signature, dict) and all(
        isinstance(signature.get(part), list)
        and len(signature[part]) == 32
        and all(type(byte) is int and 0 <= byte <= 255 for byte in signature[part])
        for part in ("lower", "upper")
    )


def valid_runtime_ledger(ledger: Any, dispatch: dict[str, Any]) -> bool:
    """The native parent authenticates the ledger. Check both JSON views and the signer."""
    identity = dispatch.get("runtime_evidence_identity_capture")
    if not isinstance(identity, dict) or not isinstance(ledger, dict) or not has_ledger_signature(ledger):
        return False
    fields = ("producer_id", "verification_key", "key_provenance")
    signer = {k: ledger["signature"].get(k) for k in fields}
    return (
        ledger.get("schema_version") == "host-effect-ledger-v3.0"
        and isinstance(ledger.get("trace_id"), str)
        and bool(ledger["trace_id"].strip())
        and json.dumps(ledger, sort_keys=True)
        == json.dumps(dispatch.get("host_effect_ledger"), sort_keys=True)
        and all(signer.values())
        and json.dumps(signer, sort_keys=True)
        == json.dumps(identity.get("evidence_verification_identity"), sort_keys=True)
        and isinstance(ledger.get("entries"), list)
        and all(type(ledger.get(k)) is int for k in (
            "effect_count", "allowed_count", "denied_count", "failed_count"
        ))
        and ledger["effect_count"] == ledger["allowed_count"] == len(ledger["entries"])
        and ledger["denied_count"] == ledger["failed_count"] == 0
    )


def evaluate_native_negative(
    case: dict[str, Any],
    returncode: int | None,
    stdout: str,
    stderr: str,
    timed_out: bool,
) -> tuple[bool, str]:
    """Match the negative phase against a persisted native failure."""
    if timed_out or returncode == 0:
        return evaluate_outcome(case, returncode, stdout, stderr, timed_out)
    if "panicked at" in stderr or "RUST_BACKTRACE" in stderr:
        return False, "invalid_negative_failure:panic"
    body = native_failure_envelope(stdout)
    if not body or returncode != 1:
        return False, "invalid_negative_failure:cli_or_harness_error"
    dispatch = body.get("dispatch")
    receipt = body.get("receipt")
    error = body.get("error")
    if not (
        body.get("schema_version") == "franken-node/run-failure-effect-evidence/v2"
        and body.get("success") is False
        and body.get("persistence_error") is None
        and isinstance(dispatch, dict)
        and isinstance(receipt, dict)
        and receipt.get("schema_version") == "franken-node/run-execution-receipt/v1"
        and isinstance(error, str)
        and error
        and receipt.get("execution_failure") == error
        and receipt.get("runtime_used") == dispatch.get("runtime") == "franken_engine"
        and type(receipt.get("exit_code")) is int
        and type(dispatch.get("exit_code")) is int
        and receipt.get("exit_code") == dispatch.get("exit_code") == returncode
        and dispatch.get("used_fallback_runtime") is False
        and dispatch.get("terminated_by_signal") is False
    ):
        return False, "invalid_negative_failure:inconsistent_native_failure"
    stage = body.get("refusal_stage")
    if stage in ("frozen_module_parse_limit", "entry_parse_limit", "traced_entry_parse_limit"):
        return False, "invalid_negative_failure:parser_limit"
    settings = dispatch.get("invocation_settings")
    console = body.get("captured_output")
    ledger = body.get("host_effect_ledger")
    if not (
        isinstance(settings, dict)
        and settings.get("parser_refusal") == stage
        and valid_parser_budget(receipt.get("parser_budget"))
        and valid_parser_budget(settings.get("parser_budget"))
        and receipt["parser_budget"] == settings.get("parser_budget")
        and valid_unselected_limits(settings.get("execution_limits"))
        and valid_unselected_limits(receipt.get("execution_limits"))
        and receipt.get("execution_limits") == settings["execution_limits"]
        and isinstance(settings.get("process_shape_read_allowed"), bool)
        and receipt.get("process_shape_read_allowed") is settings["process_shape_read_allowed"]
        and isinstance(console, dict)
        and all(isinstance(console.get(k), str) for k in ("stdout", "stderr"))
        and console == dispatch.get("captured_output")
        and dispatch.get("engine_decision") is None
        and dispatch.get("native_replay") is None
        and receipt.get("interruption_evidence") is None
        and receipt.get("incident_capture") is None
        and receipt.get("native_replay_payload_sha256") is None
    ):
        return False, "invalid_negative_failure:inconsistent_native_failure"
    exception = settings.get("guest_exception")
    if (case["negative"] or {}).get("phase") == "runtime":
        if stage is not None or not isinstance(exception, dict):
            return False, "invalid_negative_failure:missing_runtime_exception"
        if not valid_runtime_ledger(ledger, dispatch):
            return False, "invalid_negative_failure:invalid_runtime_ledger"
        name = exception.get("name")
        if not (
            (exception.get("origin") == "public_constructor" and name == "Test262Error")
            or (exception.get("origin") == "intrinsic" and name in (
                "Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError",
                "TypeError", "URIError", "AggregateError", "SuppressedError",
            ))
        ):
            return False, "invalid_negative_failure:unrecognized_exception_class"
        return evaluate_outcome(case, returncode, "", error, False, runtime_exception=name)
    matched, detail = evaluate_outcome(case, returncode, "", error, False)
    if not matched:
        return False, detail
    if stage == "frozen_module_parse" and not re.search(r"\bERR_MODULE_ENGINE_PARSE\b", error):
        return False, "invalid_negative_failure:inconsistent_parser_stage"
    if stage in ("entry_parse", "traced_entry_parse") and "Native execution failed: parse:" not in error:
        return False, "invalid_negative_failure:inconsistent_parser_stage"
    empty_console = {"stdout": "", "stderr": ""}
    if stage == "traced_entry_parse":
        # The parent validates the ledger signature against the protected
        # session identity. Check that the CLI preserved that exact empty
        # ledger in both views. This runner does not verify signatures itself.
        if not (
            isinstance(ledger, dict)
            # Dict equality in Python treats False and 0 as interchangeable.
            and json.dumps(ledger, sort_keys=True)
            == json.dumps(dispatch.get("host_effect_ledger"), sort_keys=True)
            and ledger.get("schema_version") == "host-effect-ledger-v3.0"
            and isinstance(ledger.get("trace_id"), str)
            and ledger["trace_id"].strip()
            and ledger.get("chain_head_hash") == "sha256:" + "0" * 64
            and ledger.get("entries") == []
            and all(type(ledger.get(k)) is int and ledger[k] == 0 for k in (
                "effect_count", "allowed_count", "denied_count", "failed_count"
            ))
            and has_ledger_signature(ledger)
        ):
            return False, "invalid_negative_failure:invalid_traced_parser_ledger"
    elif ledger is not None or dispatch.get("host_effect_ledger") is not None:
        return False, "invalid_negative_failure:unexpected_parser_ledger"
    if not (
        stage in ("frozen_module_parse", "entry_parse", "traced_entry_parse")
        and exception is None
        and console == empty_console
    ):
        return False, "invalid_negative_failure:missing_native_parser_refusal"
    return True, detail


def get_franken_provenance(franken_bin: Path) -> dict[str, Any]:
    binary_sha256 = sha256_file(franken_bin)
    help_text = subprocess.run(
        [str(franken_bin), "run", "--help"],
        capture_output=True,
        text=True,
        check=True,
        timeout=SETUP_TIMEOUT_SECS,
    ).stdout
    if "--script" not in help_text.split():
        raise ValueError("the measured binary must support run --script for ECMAScript Script cases")
    out = subprocess.run(
        [str(franken_bin), "ops", "health-check", "--json"],
        capture_output=True,
        text=True,
        check=True,
        timeout=SETUP_TIMEOUT_SECS,
    )
    try:
        health = json.loads(out.stdout)
    except json.JSONDecodeError as error:
        raise ValueError("ops health-check returned invalid JSON") from error
    if not isinstance(health, dict) or not isinstance(health.get("sibling_git_shas", {}), dict):
        raise ValueError("invalid ops health-check report")
    ver = subprocess.run(
        [str(franken_bin), "--version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=SETUP_TIMEOUT_SECS,
    ).stdout.strip()
    return {
        "binary_path": str(franken_bin),
        "binary_sha256": binary_sha256,
        "binary_version": ver,
        "build_version": health.get("build_version"),
        "health_check_pass": health.get("pass"),
        "franken_node_git_sha": health.get("git_sha") or health.get("source_git_sha"),
        "franken_engine_commit": health.get("sibling_git_shas", {}).get("franken_engine"),
        "health_summary": {
            k: health.get(k)
            for k in ("pass", "git_sha", "build_version", "pass_source")
            if k in health
        },
    }


def engine_revision(embedded: str | None, declared: str) -> tuple[str | None, str]:
    """Keep operator declarations distinguishable from compiled source pins."""
    if embedded == "unknown":
        embedded = None
    for revision in (embedded, declared):
        if revision is not None and (
            not isinstance(revision, str) or (revision and not re.fullmatch(r"[a-f0-9]{40}", revision))
        ):
            raise ValueError("invalid engine revision")
    if declared and embedded and declared != embedded:
        raise ValueError("engine revision mismatch with the binary's embedded pin")
    if embedded:
        return embedded, "binary"
    if declared:
        return declared, "operator_declaration"
    return None, "unknown"


def clean_test262_revision(root: Path, *, built_ins: bool) -> str:
    """A HEAD pin alone also matches edited cases, preludes and extra fixtures."""
    git = ["git", "-C", str(root)]
    top, commit = subprocess.check_output(
        [*git, "rev-parse", "--show-toplevel", "HEAD"], text=True, timeout=SETUP_TIMEOUT_SECS
    ).splitlines()
    if Path(top).resolve() != root.resolve():
        raise ValueError("--test262-root must be the root of its own checkout")
    inputs = ["harness/*.js", "test/language/*.js"]
    if built_ins:
        inputs.append("test/built-ins/*.js")
    # Git pathspec '*' also matches nested directories. Include ignored inputs
    # because the selector walks the filesystem, not the Git index.
    if subprocess.check_output([
        *git, "status", "--porcelain", "--untracked-files=all", "--ignored", "--", *inputs,
    ], timeout=SETUP_TIMEOUT_SECS):
        raise ValueError("Test262 JavaScript inputs differ from the checkout revision")
    return commit


def publish_l2_snapshot(root: Path, summary: dict[str, Any]) -> str:
    """Write the measured L2 component last, after the immutable run data."""
    prov = summary["provenance"]
    totals = summary["totals"]
    groups = summary["selection_policy"]["by_category"]
    blockers = []
    for field in ("franken_failed", "franken_timed_out", "franken_panics", "node_timed_out"):
        if totals[field]:
            blockers.append(f"{field}={totals[field]}")
    if groups.get("language", {}).get("executed", 0) < oracle.TEST262_MIN_LANGUAGE_CASES:
        blockers.append("Insufficient language cases in the stratified sample")
    verdict = {
        "dimension": "l2_engine_boundary",
        "owner_track": "10.17",
        "timestamp": summary["generated_at_utc"],
        "verdict": "RED" if blockers else "GREEN",
        "source_revision": {
            "schema_version": oracle.SOURCE_REVISION_SCHEMA,
            "franken_node_commit": prov["franken_node_git_sha"],
            "franken_engine_commit": prov["franken_engine_commit"],
        },
        "evidence": {
            "tests_passed": totals["franken_passed"],
            "tests_failed": totals["franken_failed"],
            "tests_skipped": 0,
            "coverage_pct": totals["franken_pass_rate_pct"],
            "details_ref": SUMMARY_REF,
            "case_log_ref": CASE_LOG_REF,
            "case_log_sha256": summary["case_log_sha256"],
            "test262_language_slice": {
                "schema_version": summary["schema_version"],
                "full_suite_claim_allowed": False,
                "by_category": groups,
                **{k: prov[k] for k in (
                    "test262_repo", "test262_commit", "profile", "runtime", "node_version",
                    "node_sha256", "binary_sha256", "health_check_pass", "engine_pin_source",
                    "timeout_secs", "frozen_modules",
                )},
                **{k: v for k, v in totals.items() if k != "elapsed_seconds"},
            },
        },
        "subjects": ["test262_language_conformance_slice"],
        "blocking_findings": blockers,
        "notes": ["Measured Test262 slice only. Split-contract checks and signed release evidence are separate."],
    }
    directory = root / "artifacts" / "oracle"
    # Never leave even a standalone GREEN mirror for an inconsistent run.
    oracle.validate_l2_measurements(directory, verdict)
    directory.mkdir()
    encoded = json.dumps(verdict, indent=2) + "\n"
    with (directory / "l2_engine_verdict.json").open("x", encoding="utf-8") as mirror:
        mirror.write(encoded)
    # Recheck the published mirror and its inputs before committing the primary.
    oracle.validate_l2_evidence(directory, verdict)
    with (directory / "l2_engine_boundary_verdict.json").open("x", encoding="utf-8") as primary:
        primary.write(encoded)
    return verdict["verdict"]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run deterministic official Test262 language slice")
    parser.add_argument("--test262-root", required=True, type=Path)
    parser.add_argument("--expected-commit", default=DEFAULT_PINNED_COMMIT)
    parser.add_argument(
        "--franken-engine-commit",
        default="",
        help="Exact sibling franken_engine commit SHA compiled into --franken-node-bin",
    )
    parser.add_argument(
        "--franken-node-bin",
        type=Path,
        default=ROOT / "target" / "release" / "franken-node",
    )
    parser.add_argument("--node-bin", default=shutil.which("node") or "node")
    parser.add_argument("--profile", default="balanced", choices=["balanced", "legacy-risky", "strict"])
    parser.add_argument("--target-cases", type=int, default=1200)
    parser.add_argument("--module-cases", type=int, default=0, help="Additional language module cases")
    parser.add_argument("--built-in-cases", type=int, default=0, help="Additional test/built-ins cases")
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--timeout-secs", type=float, default=5.0)
    parser.add_argument("--output-json", type=Path)
    parser.add_argument("--output-jsonl", type=Path)
    parser.add_argument(
        "--l2-output-root", type=Path,
        help="Create a new directory with the measured summary, case log and both L2 verdicts",
    )
    args = parser.parse_args()

    if args.workers < 1 or not math.isfinite(args.timeout_secs) or args.timeout_secs <= 0:
        parser.error("workers and timeout must be finite and positive")
    snapshot = args.l2_output_root
    if snapshot is not None:
        if args.output_json or args.output_jsonl:
            parser.error("--l2-output-root cannot be combined with individual output paths")
        if snapshot.exists() or snapshot.is_symlink():
            parser.error("--l2-output-root must be a new directory")
        if args.profile != "balanced" or args.timeout_secs > 5 or args.expected_commit != DEFAULT_PINNED_COMMIT:
            parser.error("L2 requires the pinned Test262 revision, balanced profile and <=5s timeout")
    base = snapshot or ROOT
    args.output_json = args.output_json or base / SUMMARY_REF
    args.output_jsonl = args.output_jsonl or base / CASE_LOG_REF
    summary, cases = args.output_json, args.output_jsonl
    if summary.resolve() == cases.resolve() or (
        summary.exists() and cases.exists() and summary.samefile(cases)
    ):
        parser.error("--output-json and --output-jsonl must be distinct files")

    franken_bin = args.franken_node_bin.resolve()
    if not franken_bin.is_file():
        print(f"ERROR: franken-node binary not found: {franken_bin}", file=sys.stderr)
        return 2

    try:
        reject_runtime_overrides()
        test262_commit = clean_test262_revision(args.test262_root, built_ins=bool(args.built_in_cases))
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    if args.expected_commit and test262_commit != args.expected_commit:
        print(
            f"ERROR: test262 commit mismatch: got {test262_commit}, expected {args.expected_commit}",
            file=sys.stderr,
        )
        return 2

    node = shutil.which(args.node_bin)
    if not node:
        parser.error(f"Node binary not found: {args.node_bin}")
    # Each worker runs from a private project, outside the invocation directory.
    args.node_bin = str(Path(node).resolve())
    for output in (summary, cases):
        if output.exists() and (output.samefile(franken_bin) or output.samefile(args.node_bin)):
            parser.error("output must not overwrite a runtime binary")
    try:
        node_sha256 = sha256_file(Path(args.node_bin))
        franken_prov = get_franken_provenance(franken_bin)
        if node_sha256 == franken_prov["binary_sha256"]:
            parser.error("candidate and reference must be distinct binaries")
        node_version = subprocess.run(
            [args.node_bin, "--version"],
            capture_output=True,
            text=True,
            check=True,
            timeout=SETUP_TIMEOUT_SECS,
        ).stdout.strip()
        # A sibling checkout can advance independently of the executable.
        # Keep an explicit build declaration distinguishable from an embedded pin.
        franken_prov["franken_engine_commit"], franken_prov["engine_pin_source"] = engine_revision(
            franken_prov["franken_engine_commit"], args.franken_engine_commit.strip()
        )
        if snapshot is not None:
            if node_version != "v26.3.0":
                parser.error("L2 requires the live Node v26.3.0 reference")
            if franken_prov["health_check_pass"] is not True:
                parser.error("L2 requires a passing ops health-check in the invocation project")
            if franken_prov["engine_pin_source"] != "binary" or not re.fullmatch(
                r"[a-f0-9]{40}", str(franken_prov["franken_node_git_sha"])
            ):
                parser.error("L2 requires both source revisions embedded in the binary")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    harness = load_harness_cache(args.test262_root)
    selected, skipped_by_reason, pool_counts = discover_and_select_cases(
        args.test262_root,
        args.target_cases,
        module_cases=args.module_cases,
        builtin_cases=args.built_in_cases,
    )

    print(
        f"[test262] commit={test262_commit[:12]} selected={len(selected)} "
        f"subdirs={len(pool_counts)} profile={args.profile} workers={args.workers} "
        f"node={node_version}",
        flush=True,
    )

    t_start = time.monotonic()

    def run_batch(indices: range) -> list[dict[str, Any]]:
        # Bound both the staged sources and the session inventory. Only
        # results outlive this group, even during a full-corpus run.
        with tempfile.TemporaryDirectory(prefix="franken_test262_w_") as name:
            wdir = Path(name)
            proj = wdir / "proj"
            proj.mkdir()
            state_dir = wdir / "state"
            state_dir.mkdir()
            subprocess.run(
                [str(franken_bin), "init", "--profile", args.profile, "--out-dir", "."],
                cwd=str(proj),
                capture_output=True,
                text=True,
                check=True,
                timeout=SETUP_TIMEOUT_SECS,
                env={**os.environ, "XDG_STATE_HOME": str(state_dir)},
            )
            return [run_one(proj, state_dir, i + 1, selected[i]) for i in indices]

    def run_one(
        proj: Path, state_dir: Path, number: int, case: dict[str, Any]
    ) -> dict[str, Any]:
        script = assemble_script(case, harness)
        module = "module" in case["flags"]
        source_bytes = script.encode("utf-8")
        source_digest = hashlib.sha256(source_bytes).hexdigest()
        entry = stage_case(proj, number, case, source_bytes)
        typed_negative = (case["negative"] or {}).get("phase") in ("parse", "runtime")
        case_start = time.monotonic()
        node_pass, node_detail = run_node_case(args.node_bin, proj, entry, case, args.timeout_secs)
        node_timed_out = node_detail == "timeout"

        # 2. Live franken-node execution (relative path inside cwd project root).
        fn_timed_out = False
        t0 = time.monotonic()
        try:
            fn_proc = subprocess.run(
                [
                    str(franken_bin),
                    "run",
                    "--policy",
                    args.profile,
                    "--runtime",
                    "franken-engine",
                    # A module's private package can be a guest root distinct
                    # from the initialized worker. Keep the same closed graph
                    # requirement regardless of where operator files reside.
                    "--frozen-modules",
                    *([] if module else ["--script"]),
                    "--json" if typed_negative else "--console-only",
                    entry,
                ],
                cwd=str(proj),
                capture_output=True,
                text=True,
                timeout=args.timeout_secs,
                env={**os.environ, "XDG_STATE_HOME": str(state_dir)},
            )
            fn_rc, fn_out, fn_err = fn_proc.returncode, fn_proc.stdout, fn_proc.stderr
        except subprocess.TimeoutExpired:
            fn_timed_out = True
            fn_rc, fn_out, fn_err = None, "", "timeout"
        fn_ms = round((time.monotonic() - t0) * 1000.0, 2)
        evaluate = evaluate_native_negative if typed_negative else evaluate_outcome
        fn_pass, fn_detail = evaluate(case, fn_rc, fn_out, fn_err, fn_timed_out)
        failure = native_failure_envelope(fn_out) if typed_negative else {}
        diagnostic = failure.get("error") or fn_err
        trace = hashlib.sha256(
            f"{test262_commit}:{case['test_id']}:{source_digest}:{franken_prov['binary_sha256']}".encode()
        ).hexdigest()

        return {
            "test_id": case["test_id"],
            "case_id": case["test_id"],
            "trace_id": trace,
            "category": case["category"],
            "node_outcome": node_detail,
            "franken_outcome": fn_detail,
            "classification": {
                (True, True): "both_pass",
                (True, False): "native_only_failure",
                (False, True): "reference_only_failure",
                (False, False): "both_fail",
            }[(node_pass, fn_pass)],
            "duration_ms": round((time.monotonic() - case_start) * 1000.0, 2),
            "goal": "module" if module else "script",
            "source_sha256": source_digest,
            "refusal_stage": failure.get("refusal_stage"),
            "subdir": case["subdir"],
            "flags": case["flags"],
            "negative": case["negative"],
            "node_pass": node_pass,
            "node_timed_out": node_timed_out,
            "node_detail": node_detail,
            "franken_pass": fn_pass,
            "franken_detail": fn_detail,
            "franken_exit_code": fn_rc,
            "franken_timed_out": fn_timed_out,
            "franken_ms": fn_ms,
            "registry_diagnostic": (
                first_registry_diagnostic(str(diagnostic)) if not fn_pass and fn_rc == 1 else None
            ),
            "franken_stderr_excerpt": str(diagnostic).strip()[:240] if not fn_pass else "",
        }

    try:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            groups = pool.map(run_batch, case_batches(len(selected), args.workers))
            results = [case for group in groups for case in group]
    except (OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))

    elapsed_s = round(time.monotonic() - t_start, 2)
    try:
        final_commit = clean_test262_revision(args.test262_root, built_ins=bool(args.built_in_cases))
        if (
            final_commit != test262_commit
            or sha256_file(Path(args.node_bin)) != node_sha256
            or sha256_file(franken_bin) != franken_prov["binary_sha256"]
        ):
            parser.error("Test262 revision or runtime binary changed during measurement")
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        parser.error(str(error))
    by_dir: dict[str, dict[str, Any]] = {}
    failure_categories: Counter[str] = Counter()
    registry_diagnostics: Counter[str] = Counter()
    node_passed = 0
    franken_passed = 0
    franken_passed_on_node_passed = 0
    franken_timed_out = 0
    franken_panics = 0

    for subdir in sorted(pool_counts.keys()):
        by_dir[subdir] = {
            "pool_eligible": pool_counts[subdir],
            "executed": 0,
            "node_passed": 0,
            "franken_passed": 0,
            "franken_failed": 0,
            "franken_timed_out": 0,
        }

    for r in results:
        d = by_dir[r["subdir"]]
        d["executed"] += 1
        if r["node_pass"]:
            node_passed += 1
            d["node_passed"] += 1
        if r["franken_pass"]:
            franken_passed += 1
            d["franken_passed"] += 1
            if r["node_pass"]:
                franken_passed_on_node_passed += 1
        else:
            d["franken_failed"] += 1
            failure_categories[r["franken_detail"]] += 1
            if r["registry_diagnostic"] is not None:
                registry_diagnostics[r["registry_diagnostic"]] += 1
            if r["franken_timed_out"]:
                franken_timed_out += 1
                d["franken_timed_out"] += 1
            if "panic" in r["franken_detail"]:
                franken_panics += 1

    for d in by_dir.values():
        denom = d["executed"]
        d["pass_rate_pct"] = round((100.0 * d["franken_passed"] / denom), 2) if denom else 0.0
        d["node_pass_rate_pct"] = round((100.0 * d["node_passed"] / denom), 2) if denom else 0.0

    executed = len(results)
    summary = {
        "schema_version": "franken-node/test262-language-slice/v1",
        "owning_bead": "bd-reality-20260923-26n9r.6",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "proof_state": "measured_stratified_slice",
        "full_suite_claim_allowed": False,
        "host": {
            "platform": platform.platform(),
            "machine": platform.machine(),
            "python_version": platform.python_version(),
        },
        "provenance": {
            "test262_repo": "tc39/test262",
            "test262_commit": test262_commit,
            "node_version": node_version,
            "node_sha256": node_sha256,
            "profile": args.profile,
            "timeout_secs": args.timeout_secs,
            "runtime": "franken-engine",
            "frozen_modules": True,
            "script_goal": "ecmascript-script",
            **franken_prov,
        },
        "selection_policy": {
            "scope": "test/language/**/*.js" + (", test/built-ins/**/*.js" if args.built_in_cases else ""),
            "stratification": "deterministic_uniform_stride_per_top_level_subdir_blind_to_outcome",
            "target_cases": args.target_cases,
            "additional_module_cases": args.module_cases,
            "additional_builtin_cases": args.built_in_cases,
            "by_category": {
                category: {
                    "executed": len(group),
                    "node_passed": sum(row["node_pass"] for row in group),
                    "franken_passed": sum(row["franken_pass"] for row in group),
                }
                for category in sorted({row["category"] for row in results})
                if (group := [row for row in results if row["category"] == category])
            },
            "executed_cases": executed,
            "total_eligible_in_language": sum(n for d, n in pool_counts.items() if not d.startswith("built-ins/")),
            "skipped_by_reason": skipped_by_reason,
            "harness_preloaded": ["sta.js", "assert.js", "frontmatter includes", "$DONE (async)"],
            "detach_array_buffer_host_cases": sum(
                "raw" not in case["flags"] and "detachArrayBuffer.js" in case["includes"]
                for case in selected
            ),
        },
        "totals": {
            "executed": executed,
            "node_passed": node_passed,
            "node_timed_out": sum(r["node_timed_out"] for r in results),
            "node_pass_rate_pct": round(100.0 * node_passed / executed, 2) if executed else 0.0,
            "franken_passed": franken_passed,
            "franken_failed": executed - franken_passed,
            "franken_timed_out": franken_timed_out,
            "franken_panics": franken_panics,
            "franken_pass_rate_pct": round(100.0 * franken_passed / executed, 2) if executed else 0.0,
            "franken_pass_rate_on_node_passed_pct": (
                round(100.0 * franken_passed_on_node_passed / node_passed, 2)
                if node_passed
                else 0.0
            ),
            "elapsed_seconds": elapsed_s,
        },
        "failure_categories": dict(failure_categories.most_common()),
        "registry_diagnostics": dict(registry_diagnostics.most_common()),
        "by_directory": by_dir,
        "case_log_path": CASE_LOG_REF if snapshot is not None
        else str(args.output_jsonl.resolve().relative_to(ROOT))
        if args.output_jsonl.resolve().is_relative_to(ROOT)
        else str(args.output_jsonl),
        "limitations": [
            "Stratified language sample with optional standalone modules and built-ins.",
            "Host API tests, sibling fixtures, annexB and intl402 remain outside this slice.",
        ],
    }

    if snapshot is not None:
        try:
            snapshot.mkdir(parents=True, exist_ok=False)
        except OSError as error:
            parser.error(f"cannot create L2 snapshot: {error}")
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_jsonl.parent.mkdir(parents=True, exist_ok=True)
    mode = "x" if snapshot is not None else "w"
    with args.output_jsonl.open(mode, encoding="utf-8") as f:
        for r in results:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")
    summary["case_log_sha256"] = sha256_file(args.output_jsonl)
    with args.output_json.open(mode, encoding="utf-8") as f:
        f.write(json.dumps(summary, indent=2) + "\n")
    if snapshot is not None:
        try:
            status = publish_l2_snapshot(snapshot, summary)
        except (ValueError, OSError) as error:
            parser.error(f"cannot publish L2 snapshot: {error}")
        print(f"[test262] L2={status} under {snapshot}", flush=True)

    print(
        f"[test262] DONE in {elapsed_s}s: executed={executed}, "
        f"node_passed={node_passed}/{executed} ({summary['totals']['node_pass_rate_pct']}%), "
        f"franken_passed={franken_passed}/{executed} ({summary['totals']['franken_pass_rate_pct']}%), "
        f"panics={franken_panics}, timeouts={franken_timed_out}",
        flush=True,
    )
    print(f"[test262] top failures: {dict(failure_categories.most_common(8))}", flush=True)
    print(f"[test262] wrote {args.output_json} and {args.output_jsonl}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
