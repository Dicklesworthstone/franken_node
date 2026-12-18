#!/usr/bin/env python3
"""External reproduction automation script for franken_node.

Run registered procedures against locally pinned inputs. Inspection is
idempotent. Use a new --output-dir for each evidence-bearing invocation.

Usage:
    python3 scripts/reproduce.py --output-dir run-1 # full run
    python3 scripts/reproduce.py --skip-install     # skip dependency install
    python3 scripts/reproduce.py --dry-run          # list steps only
    python3 scripts/reproduce.py --verbose          # print detailed claim status
    python3 scripts/reproduce.py --json             # structured JSON output
    python3 scripts/reproduce.py --claim HC-001     # single claim
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import time
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts.lib import reproduction_runtime as runtime
from scripts.lib.test_logger import configure_test_logging

ROOT = Path(__file__).resolve().parent.parent
CLAIMS_PATH = ROOT / "docs" / "headline_claims.toml"
PLAYBOOK_PATH = ROOT / "docs" / "reproduction_playbook.md"
REPORT_PATH = ROOT / "reproduction_report.json"
SCHEMA_VERSION = "erp-report.v3"
ARTIFACT_DIR_REL = Path("artifacts") / "tnr"
TRANSCRIPT_FILENAME = "reproduction_transcript.jsonl"
METRICS_FILENAME = "reproduction_metrics_snapshot.json"
DEFAULT_TIMEOUT_SECONDS = 300
SUPPORTED_HARNESS_KINDS = {"python"}
BOOLEAN_THRESHOLD_VALUES = {"true": True, "false": False}
EVIDENCE_KINDS = {"recorded_corpus", "structural", "live_comparison", "module_tests"}
PUBLIC_IDS = {f"HC-{i:03d}" for i in range(1, 9)}
# Producer output contracts, independent of which claim selects the procedure.
# A registry edit cannot silently turn a document or module gate into a benchmark.
PROCEDURES = {
    "scripts/check_compatibility_corpus_pass_gate.py": ("recorded_corpus", "verdict", "bd-28sz"),
    "scripts/check_trust_card.py": ("structural", "verdict", "bd-2yh"),
    "scripts/bench_runtime_vs_node.py": ("live_comparison", "verdict", None),
    "scripts/check_migration_pathways.py": ("structural", "overall_passed", "bd-2f43"),
    "scripts/check_security_doctrine.py": ("structural", "verdict", "bd-ud5h"),
    "scripts/check_health_gate.py": ("module_tests", "verdict", "health_gate_verification"),
    "scripts/check_fencing.py": ("module_tests", "verdict", "fencing_verification"),
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _display_path(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def _sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _revision(root: Path) -> str | None:
    if not (root / ".git").exists():
        return None
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def _local_file(ref: str, root: Path) -> Path:
    if not isinstance(ref, str) or not ref.strip() or Path(ref).is_absolute():
        raise ValueError(f"expected a project-relative file: {ref!r}")
    path = root / ref
    if ".." in Path(ref).parts or path.resolve() != path or not path.is_file():
        raise ValueError(f"missing or redirected input: {ref}")
    return path


def input_hashes(claim: dict[str, Any], root: Path) -> dict[str, str]:
    """Compare local bytes to the committed Git blobs, independent of the index."""
    refs = claim.get("inputs", [])
    if not isinstance(refs, list) or not all(isinstance(s, str) for s in refs):
        raise ValueError("inputs must be a list of relative paths")
    if not refs:
        if claim.get("evidence_kind"):
            raise ValueError("missing required inputs")
        return {}
    if len(set(refs)) != len(refs):
        raise ValueError("duplicate input")
    paths = [_local_file(ref, root) for ref in refs]
    tree = subprocess.run(
        ["git", "--literal-pathspecs", "ls-tree", "-z", "HEAD", "--", *refs],
        cwd=root, capture_output=True, check=True, timeout=15,
    ).stdout
    blobs = {}
    for entry in tree.split(b"\0"):
        if entry:
            meta, name = entry.split(b"\t", 1)
            mode, kind, oid = meta.split()
            if kind == b"blob" and mode in (b"100644", b"100755"):
                blobs[os.fsdecode(name)] = oid.decode()
    hashes = {}
    for ref, path in zip(refs, paths, strict=True):
        oid = blobs.get(ref)
        if not oid:
            raise ValueError(f"untracked input: {ref}")
        data = path.read_bytes()
        header = f"blob {len(data)}\0".encode()
        git_hash = hashlib.new("sha1" if len(oid) == 40 else "sha256", usedforsecurity=False)
        git_hash.update(header)
        git_hash.update(data)
        if git_hash.hexdigest() != oid:
            raise ValueError(f"ERP-004 input differs from HEAD: {ref}")
        hashes[ref] = hashlib.sha256(data).hexdigest()
    if claim.get("runtime_probe") == runtime.API:
        # Pin the complete tracked inventory, including support modules and
        # project files. Untracked files must never be executed by the probe.
        corpus = claim["corpus_root"]
        files = runtime.corpus_files(corpus, root)
        hashes[corpus] = runtime.inventory_digest(input_hashes({"inputs": files}, root))
    return hashes


def _report_digest(report: dict[str, Any]) -> str:
    digest_payload = {
        key: value
        for key, value in report.items()
        if key != "artifact_paths"
    }
    canonical = json.dumps(
        digest_payload,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")


def _build_metrics_snapshot(
    report: dict[str, Any],
    *,
    report_digest_sha256: str,
) -> dict[str, Any]:
    claims = report.get("claims", [])
    result_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for claim in claims:
        result_kind = str(claim.get("result_kind", "unknown"))
        category = str(claim.get("category", "unknown"))
        result_counts[result_kind] = result_counts.get(result_kind, 0) + 1
        category_counts[category] = category_counts.get(category, 0) + 1

    return {
        "schema_version": "tnr-reproduction-metrics.v1",
        "report_schema_version": report.get("schema_version"),
        "run_mode": report.get("run_mode"),
        "verdict": report.get("verdict"),
        "timestamp": _utc_now_iso(),
        "report_timestamp": report.get("timestamp"),
        "report_digest_sha256": report_digest_sha256,
        "claim_count": report.get("claim_count", 0),
        "passed_count": report.get("passed_count", 0),
        "failed_count": report.get("failed_count", 0),
        "error_count": report.get("error_count", 0),
        "missing_evidence_count": report.get("missing_evidence_count", 0),
        "duration_seconds": report.get("duration_seconds", 0),
        "claim_result_counts": result_counts,
        "claim_category_counts": category_counts,
        "claim_ids": [claim.get("claim_id", "unknown") for claim in claims],
        "execution_event_count": len(report.get("execution_log", [])),
    }


def _write_evidence_artifacts(report: dict[str, Any], destination: Path) -> dict[str, str]:
    if report.get("run_mode") != "executed":
        return {}

    artifact_dir = destination / ARTIFACT_DIR_REL
    transcript_path = artifact_dir / TRANSCRIPT_FILENAME
    metrics_path = artifact_dir / METRICS_FILENAME
    transcript_rows = [
        {
            "schema_version": "tnr-reproduction-transcript-event.v1",
            "event_index": index,
            "run_mode": report.get("run_mode"),
            "report_timestamp": report.get("timestamp"),
            "event": event,
        }
        for index, event in enumerate(report.get("execution_log", []))
    ]
    _write_jsonl(transcript_path, transcript_rows)

    report_digest_sha256 = _report_digest(report)
    metrics = _build_metrics_snapshot(
        report,
        report_digest_sha256=report_digest_sha256,
    )
    with metrics_path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(metrics, indent=2, sort_keys=True) + "\n")

    return {
        "transcript_jsonl": str(transcript_path.relative_to(destination)),
        "metrics_json": str(metrics_path.relative_to(destination)),
    }


def _append_execution_log(
    events: list[dict[str, Any]],
    phase: str,
    event: str,
    detail: str | None = None,
    **fields: Any,
) -> None:
    entry: dict[str, Any] = {
        "timestamp": _utc_now_iso(),
        "phase": phase,
        "event": event,
    }
    if detail:
        entry["detail"] = detail
    for key, value in fields.items():
        if value is not None:
            entry[key] = value
    events.append(entry)


def _parse_claims_toml(path: Path) -> list[dict[str, Any]]:
    """Read typed TOML. Malformed or duplicate entries must never disappear."""
    if not path.is_file():
        return []
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    claims = data.get("claim")
    if not isinstance(claims, list) or not claims or not all(isinstance(c, dict) for c in claims):
        raise ValueError("expected nonempty [[claim]] array")
    ids = [c.get("claim_id") for c in claims]
    if any(not isinstance(i, str) or not re.fullmatch(r"HC-\d{3}", i) for i in ids):
        raise ValueError("invalid claim id")
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate claim id")
    if "campaign" not in data and (
        (path == CLAIMS_PATH and (ROOT / "Cargo.toml").is_file())
        or any(str(c.get("procedure_ref")) in PROCEDURES for c in claims)
    ):
        raise ValueError("public procedures require a pinned campaign")
    if "campaign" in data:
        campaign = data["campaign"]
        if not isinstance(campaign, dict) or set(ids) != PUBLIC_IDS:
            raise ValueError("campaign requires all eight distinct public claims")
        if campaign.get("profile") not in ("strict", "balanced", "legacy-risky"):
            raise ValueError("invalid campaign profile")
        for key, prefix in (("node_version", "v"), ("bun_version", "")):
            if not re.fullmatch(prefix + r"\d+\.\d+\.\d+", str(campaign.get(key, ""))):
                raise ValueError(f"missing campaign pin: {key}")
        for claim in claims:
            if not isinstance(claim.get("evidence_kind"), str) or claim["evidence_kind"] not in EVIDENCE_KINDS:
                raise ValueError(f"invalid evidence kind for {claim['claim_id']}")
            claim["campaign"] = campaign
    return claims


def environment_fingerprint() -> dict[str, str]:
    """Capture the environment fingerprint."""
    fp: dict[str, str] = {
        "os": f"{platform.system()} {platform.release()} {platform.machine()}",
        "cpu": platform.processor() or "unknown",
        "python_version": platform.python_version(),
    }
    # Rust version
    try:
        result = subprocess.run(
            ["rustc", "--version"], capture_output=True, text=True, timeout=15, cwd=ROOT,
        )
        fp["rust_version"] = result.stdout.strip() if result.returncode == 0 else "not found"
    except (OSError, subprocess.TimeoutExpired):
        fp["rust_version"] = "not found"
    try:
        result = subprocess.run(
            ["rch", "exec", "--", "cargo", "--version"], capture_output=True, text=True, timeout=15, cwd=ROOT,
        )
        fp["cargo_version"] = result.stdout.strip() if result.returncode == 0 else "not found"
    except (OSError, subprocess.TimeoutExpired):
        fp["cargo_version"] = "not found"

    for runtime in ("node", "bun"):
        try:
            result = subprocess.run(
                [runtime, "--version"], capture_output=True, text=True, timeout=15, cwd=ROOT,
            )
            fp[f"{runtime}_version"] = result.stdout.strip() if result.returncode == 0 else "not found"
        except (OSError, subprocess.TimeoutExpired):
            fp[f"{runtime}_version"] = "not found"

    # Memory
    try:
        import psutil
        fp["memory_gb"] = str(round(psutil.virtual_memory().total / (1024**3)))
    except ImportError:
        fp["memory_gb"] = "unknown"

    return fp


def _stringify_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return str(value)


def _base_claim_result(claim: dict[str, Any]) -> dict[str, Any]:
    return {
        "claim_id": claim.get("claim_id", "unknown"),
        "claim_text": claim.get("claim_text", ""),
        "verification_method": claim.get("verification_method", ""),
        "acceptance_threshold": claim.get("acceptance_threshold", ""),
        "test_reference": claim.get("test_reference", ""),
        "category": claim.get("category", ""),
        "procedure_ref": claim.get("procedure_ref", ""),
        "harness_kind": claim.get("harness_kind", ""),
        "measurement_key": claim.get("measurement_key", ""),
        "evidence_kind": claim.get("evidence_kind", "measurement"),
        **({"runtime_probe": claim["runtime_probe"]} if "runtime_probe" in claim else {}),
        "profile": claim.get("campaign", {}).get("profile", "unspecified"),
    }


def _comparison_schedule(root: Path) -> tuple[int, int]:
    with _local_file("perf/budgets.toml", root).open("rb") as handle:
        meta = tomllib.load(handle).get("meta")
    if not isinstance(meta, dict):
        raise ValueError("missing benchmark budgets")
    runs, warmup = meta.get("min_iterations"), meta.get("warmup_iterations")
    if type(runs) is not int or runs < 30 or type(warmup) is not int or warmup < 5:
        raise ValueError("invalid comparison schedule")
    return runs, warmup


def _claim_command(claim: dict[str, Any], *, root: Path | None = None) -> tuple[list[str], Path]:
    root = root or ROOT
    procedure_ref = claim.get("procedure_ref")
    harness_kind = claim.get("harness_kind")
    missing = [
        field
        for field in ("procedure_ref", "harness_kind", "measurement_key", "acceptance_threshold",
                      "claim_text", "test_reference", "verification_method", "category")
        if not isinstance(claim.get(field), str) or not claim[field].strip()
    ]
    if missing:
        raise ValueError(f"missing mapping fields: {', '.join(missing)}")
    if harness_kind not in SUPPORTED_HARNESS_KINDS:
        raise ValueError(f"unsupported harness kind: {harness_kind}")
    resolved = _local_file(procedure_ref, root)
    if resolved.suffix != ".py" or claim["test_reference"] != procedure_ref:
        raise ValueError("procedure and test reference disagree")
    key = claim["measurement_key"]
    _parse_threshold(claim["acceptance_threshold"], key)
    kind = claim.get("evidence_kind")
    probe = runtime.PROBES.get(procedure_ref)
    if claim.get("runtime_probe") != probe or (probe and (
        kind is None or "scripts/lib/reproduction_runtime.py" not in claim.get("inputs", [])
    )):
        raise ValueError(f"missing or incompatible runtime probe for {procedure_ref}")
    if probe == runtime.API and (
        claim.get("corpus_root") != "crates/franken-node/tests/fixtures/compat_corpus"
        or not re.fullmatch(r"compat-corpus-v3-[a-f0-9]{32}", str(claim.get("corpus_version")))
    ):
        raise ValueError("missing full project corpus or version")
    command = [sys.executable, str(resolved), "--json"]
    if kind is not None:
        contract = PROCEDURES.get(procedure_ref)
        if not contract or (kind, key) != contract[:2] or "campaign" not in claim:
            raise ValueError(f"unrecognized procedure, evidence kind or measurement for {procedure_ref}")
        if key not in {"verdict", "overall_passed"} or claim["acceptance_threshold"] != (
            "overall_passed = true" if key == "overall_passed" else "verdict = PASS"
        ):
            raise ValueError("invalid campaign measurement or threshold")
        if kind == "live_comparison":
            runs, warmup = _comparison_schedule(root)
            command.extend(["--require-bun", "--policy", claim["campaign"]["profile"],
                            "--runs", str(runs), "--warmup", str(warmup), "--budget-profile", "ci_dev"])
            # The benchmark inherits the selected executable from the local
            # environment. Its absolute path and digest are checked on replay.
    return command, resolved


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate key in JSON")
    return data


def _invalid_constant(value: str) -> None:
    raise ValueError(f"invalid JSON number {value}")


def _finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"nonfinite JSON number {token}")
    return value


def strict_json(raw: bytes | str) -> Any:
    try:
        return json.loads(raw, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant,
                          parse_float=_finite_float)
    except RecursionError as exc:
        raise ValueError("JSON nesting exceeds parser limit") from exc


def read_output(raw: bytes | str) -> dict[str, Any]:
    value = strict_json(raw)
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    if value.get("run_mode", "executed") != "executed" or value.get("execution_state", "executed") != "executed":
        raise ValueError("procedure did not execute")
    if value.get("result_kind") in ("not_run", "error", "skipped", "planned") or value.get("verdict") == "PLANNED":
        raise ValueError("procedure did not supply execution evidence")
    return value


def _format_command(command: list[str]) -> str:
    return shlex.join(command)


def _extract_measurement(payload: dict[str, Any], measurement_key: str) -> Any:
    value: Any = payload
    for segment in measurement_key.split("."):
        if not isinstance(value, dict) or segment not in value:
            raise ValueError(f"measurement key not found: {measurement_key}")
        value = value[segment]
    return value


def _coerce_threshold_value(raw: str) -> Any:
    token = raw.strip()
    lowered = token.lower()
    if lowered in BOOLEAN_THRESHOLD_VALUES:
        return BOOLEAN_THRESHOLD_VALUES[lowered]
    if re.fullmatch(r"-?\d+(?:\.\d+)?", token):
        return float(token) if "." in token else int(token)
    return token


def _parse_threshold(threshold: str, measurement_key: str) -> tuple[str, Any]:
    match = re.fullmatch(r"([\w.]+)\s*(<=|>=|==|=|<|>)\s*([^\s=<>]+)", threshold.strip())
    if not match or match[1] != measurement_key:
        raise ValueError(f"invalid threshold for {measurement_key!r}")
    rhs = _coerce_threshold_value(match[3])
    if isinstance(rhs, float) and not math.isfinite(rhs):
        raise ValueError("nonfinite threshold")
    if match[2] not in ("=", "==") and type(rhs) not in (int, float):
        raise ValueError("ordered comparison requires a numeric threshold")
    return match[2], rhs


def _evaluate_threshold(measured_value: Any, threshold: str, measurement_key: str) -> bool:
    operator, rhs_value = _parse_threshold(threshold, measurement_key)
    numeric = type(rhs_value) in (int, float)
    if (numeric and type(measured_value) not in (int, float)) or (
        not numeric and type(measured_value) is not type(rhs_value)
    ):
        raise ValueError(f"wrong measurement type for {measurement_key}")
    if isinstance(measured_value, float) and not math.isfinite(measured_value):
        raise ValueError("nonfinite measurement")
    if measurement_key == "verdict" and measured_value not in ("PASS", "FAIL"):
        raise ValueError(f"unsupported procedure verdict {measured_value!r}")

    if operator == "=":
        operator = "=="

    if operator == "==":
        return measured_value == rhs_value
    if operator == "<=":
        return measured_value <= rhs_value
    if operator == ">=":
        return measured_value >= rhs_value
    if operator == "<":
        return measured_value < rhs_value
    if operator == ">":
        return measured_value > rhs_value
    raise ValueError(f"unsupported threshold operator in '{threshold}'")


def dry_run_steps(claims: list[dict[str, Any]]) -> list[str]:
    """Return the list of steps that would be executed."""
    steps = [
        "1. Environment check: verify OS, toolchain versions, resources",
        "2. Verify tracked local fixtures against HEAD and record SHA-256",
    ]
    for i, claim in enumerate(claims, start=3):
        cid = claim.get("claim_id", "unknown")
        method = claim.get("harness_kind", claim.get("verification_method", "unknown"))
        procedure_ref = claim.get("procedure_ref", "<unmapped>")
        steps.append(
            f"{i}. Verify {cid}: {claim.get('claim_text', '')} [{method}] via {procedure_ref}"
        )
    steps.append(f"{len(claims) + 3}. Generate reproduction report")
    return steps


def _planned_claim(claim: dict[str, Any]) -> dict[str, Any]:
    result = _base_claim_result(claim)
    result["execution_state"] = "planned"
    result["result_kind"] = "not_run"
    try:
        command, resolved = _claim_command(claim)
        result["procedure_sha256"] = _sha256(resolved)
        result["inputs_sha256"] = input_hashes(claim, ROOT)
        result["command"] = _format_command(command)
        result["resolved_procedure_ref"] = _display_path(resolved)
        result["detail"] = "claim mapped successfully; execution not requested"
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        result["detail"] = f"mapping unresolved: {exc}"
    return result


def _module_blocker() -> str | None:
    """The module checkers themselves start RCH Cargo jobs."""
    for tool in ("sbh", "rch"):
        if not shutil.which(tool):
            return f"missing_{tool}"
    try:
        disk = subprocess.run(
            ["sbh", "check", "--need", "20G", "--json"], cwd=ROOT, timeout=15, capture_output=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "disk_preflight_unavailable"
    return "disk_preflight_refused" if disk.returncode else None


def _comparison(
    payload: dict[str, Any], campaign: dict[str, str], started: str, finished: str, root: Path,
) -> dict[str, Any]:
    """Recompute the live comparison from its complete, unrounded samples."""
    from scripts import bench_runtime_vs_node as bench

    host = payload.get("host")
    workloads = payload.get("workloads")
    if (payload.get("schema_version") != bench.SCHEMA_VERSION
            or payload.get("policy") != campaign["profile"]
            or payload.get("ratio_ceiling") != bench.RATIO_CEILING
            or payload.get("bootstrap_seed") != bench.BOOTSTRAP_SEED
            or payload.get("bootstrap_resamples") != bench.BOOTSTRAP_RESAMPLES
            or payload.get("active_runtimes") != ["node", "franken-node", "bun"]
            or not isinstance(host, dict) or not isinstance(workloads, dict)
            or workloads.keys() != bench.WORKLOADS.keys()):
        raise ValueError("incomplete or incompatible live comparison")
    if "signature" in payload and not bench.verify_report_ed25519(payload):
        raise ValueError("invalid benchmark signature")
    generated = datetime.fromisoformat(str(payload.get("generated_at_utc")))
    if not datetime.fromisoformat(started).replace(microsecond=0) <= generated <= datetime.fromisoformat(finished):
        raise ValueError("benchmark predates or follows this attempt")
    pins = {k: host.get(k) for k in (
        "franken_node_sha256", "node_sha256", "bun_sha256", "node_version", "bun_version",
        "franken_node_version", "franken_node_commit", "franken_engine_commit",
    )}
    hashes = [pins[k] for k in pins if k.endswith("_sha256")]
    if any(not re.fullmatch(r"sha256:[a-f0-9]{64}", str(h)) for h in hashes) or len(set(hashes)) != 3:
        raise ValueError("missing or duplicate runtime hashes")
    # Resolve exclusively from the local invocation. Never open a path supplied
    # by an untrusted report, even when it carries a self-signed digest.
    candidate = bench.resolve_binary(bench.default_binary_path())
    if candidate is None or str(candidate) != host.get("franken_node_binary"):
        raise ValueError("missing or different local candidate")
    for runtime, path in (("franken_node", candidate), ("node", shutil.which("node")),
                          ("bun", bench.resolve_bun("bun"))):
        if not path or bench.sha256_file(Path(path)) != pins[f"{runtime}_sha256"]:
            raise ValueError(f"{runtime} executable differs from the measured runtime")
    mismatches = [k for k in ("node_version", "bun_version") if pins[k] != campaign[k]]
    for key, path in (("franken_node_commit", root), ("franken_engine_commit", root.parent / "franken_engine")):
        if not pins[key] or pins[key] != _revision(path):
            mismatches.append(key)
    runs, warmup = _comparison_schedule(root)
    verdicts = {}
    for name, row in workloads.items():
        if not isinstance(row, dict):
            raise ValueError(f"invalid workload {name}")
        exits = [row.get(f"{runtime}_exit_code") for runtime in ("franken", "node", "bun")]
        outputs = [row.get(f"{runtime}_stdout") for runtime in ("franken", "node", "bun")]
        if not all(type(v) is int for v in exits) or not all(isinstance(s, str) for s in outputs):
            raise ValueError(f"missing runtime output or exit for {name}")
        if row.get("verdict") == "INVALID" and row.get("detail"):
            verdicts[name] = "INVALID"
            continue
        if any(exits) or len(set(outputs)) != 1 or not outputs[0]:
            raise ValueError(f"runtime output or exit disagrees for {name}")
        if (row.get("interleave_mode") != "randomized_triad" or row.get("interleave_seed") != bench.INTERLEAVE_SEED
                or type(row.get("runs")) is not int or row["runs"] != runs
                or type(row.get("warmup")) is not int or row["warmup"] != warmup):
            raise ValueError(f"unexpected measurement schedule for {name}")
        samples = [row.get(f"{runtime}_samples_ms") for runtime in ("franken", "node", "bun")]
        for series in samples:
            if not isinstance(series, list) or len(series) != row["runs"] or not all(
                type(v) in (float, int) and math.isfinite(v) and v > 0 for v in series
            ):
                raise ValueError(f"invalid samples for {name}")
        interval = bench.bootstrap_ratio_ci(samples[0], samples[1])
        verdicts[name] = bench.workload_verdict(interval[1])
        if (row.get("ratio_ci95") != list(interval) or row.get("verdict") != verdicts[name]
                or row.get("franken_vs_bun_ratio_ci95") != list(bench.bootstrap_ratio_ci(samples[0], samples[2]))
                or row.get("median_ratio") != round(bench.median_ratio(samples[0], samples[1]), 4)
                or row.get("franken_vs_bun_median_ratio") != round(bench.median_ratio(samples[0], samples[2]), 4)):
            raise ValueError(f"workload verdict or interval mismatch for {name}")
    if payload["verdict"] != bench.overall_verdict(list(verdicts.values())):
        raise ValueError("benchmark verdict does not match workloads")
    cold = bench.evaluate_cold_start_budget(
        workloads, bench.load_perf_budgets(root / "perf/budgets.toml"), "ci_dev", runs, warmup,
    )
    if cold != payload.get("cold_start_budget"):
        raise ValueError("cold-start budget differs from measurements")
    return {"runtime_pins": pins, "binary_path": str(candidate),
            "pin_mismatches": mismatches, "workload_verdicts": verdicts,
            "signature_verified": "signature" in payload, "cold_start_verdict": cold["verdict"]}


def assess_output(
    claim: dict[str, Any], payload: dict[str, Any], exit_code: int,
    started: str, finished: str, root: Path,
) -> dict[str, Any]:
    """Separate producer success from evidence for the headline claim."""
    key = claim["measurement_key"]
    value = _extract_measurement(payload, key)
    if key == "verdict" and value == "ERROR":
        raise ValueError(f"procedure error: {payload.get('detail', 'no detail supplied')}")
    passed = _evaluate_threshold(value, claim["acceptance_threshold"], key)
    fields = {"measured_value": value, "procedure_result": "pass" if passed else "fail"}
    if "result_kind" in payload and payload["result_kind"] != fields["procedure_result"]:
        raise ValueError("procedure contradicts its declared result kind")
    if type(exit_code) is not int or exit_code != (0 if passed else 1):
        raise ValueError("procedure exited non-zero despite meeting the declared threshold"
                         if passed else "procedure exit contradicts its failed threshold")
    kind = claim.get("evidence_kind")
    if kind == "live_comparison":
        if payload.get("claim_id") != claim["claim_id"]:
            raise ValueError("benchmark identifies another claim")
        fields.update(_comparison(payload, claim["campaign"], started, finished, root))
    elif kind is not None:
        checks = payload.get("checks")
        if not isinstance(checks, list) or not checks or not all(isinstance(c, dict) for c in checks):
            raise ValueError("procedure did not report its checks")
        identity = PROCEDURES[claim["procedure_ref"]][2]
        if payload.get("gate" if kind == "module_tests" else "bead_id") != identity:
            raise ValueError("unexpected producer identity")
        if kind == "module_tests":
            states = [c.get("status") for c in checks]
            if not all(s in ("PASS", "FAIL") for s in states):
                raise ValueError("missing typed module checks")
            count = states.count("PASS")
            summary, keys = payload.get("summary"), ("total_checks", "passing_checks", "failing_checks")
        else:
            states = [c.get("passed" if key == "overall_passed" else "pass") for c in checks]
            if not all(type(s) is bool for s in states):
                raise ValueError("missing typed checks")
            count = sum(states)
            if "overall_pass" in payload:
                if payload["overall_pass"] is not passed:
                    raise ValueError("contradictory overall pass")
                summary, keys = payload.get("summary"), ("total", "passing", "failing")
            else:
                summary = payload
                keys = ("total_checks" if key == "overall_passed" else "total", "passed", "failed")
        if (not isinstance(summary, dict) or passed != (count == len(checks)) or any(
            type(summary.get(k)) is not int or summary[k] != expected
            for k, expected in zip(keys, (len(checks), count, len(checks) - count), strict=True)
        )):
            raise ValueError("procedure summary contradicts individual checks")
        fields["checks_observed"] = len(checks)
    if not passed:
        return dict(fields, result_kind="fail", detail="procedure executed but did not meet threshold")
    if kind in {"structural", "recorded_corpus", "module_tests"}:
        return dict(fields, result_kind="missing_evidence",
                    detail=f"{kind} procedure passed, current headline measurement missing")
    if fields.get("pin_mismatches"):
        return dict(fields, result_kind="missing_evidence", detail="runtime pins differ from the campaign")
    if fields.get("signature_verified") is False:
        return dict(fields, result_kind="missing_evidence", detail="benchmark signature unavailable")
    return dict(fields, result_kind="pass", detail="procedure executed successfully and met threshold")


def _finished_event(result: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in result.items() if k not in (
        "claim_text", "test_reference", "category", "verification_method",
    )}


def assess_runtime(
    claim: dict, structural: dict, raw: bytes, started: str, duration: float, root: Path,
) -> dict:
    """Keep structural failures and observed runtime losses even on stale builds."""
    campaign = dict(claim["campaign"], revision=_revision(root),
                    engine_revision=_revision(root.parent / "franken_engine"))
    observation = read_output(raw)
    if claim["runtime_probe"] == runtime.API:
        measurement = runtime.assess_api(observation, claim, campaign, started, duration, root)
    else:
        measurement = runtime.assess(observation, claim["runtime_probe"], campaign, started, duration)
    context = {k: v for k, v in observation.items() if k != "stages"}
    measurement["stage_sha256"] = {
        row["stage"]: hashlib.sha256(json.dumps(
            [claim["claim_id"], campaign, context, row], sort_keys=True, separators=(",", ":"),
        ).encode()).hexdigest()
        for row in observation["stages"]
    }
    result = dict(structural, runtime_measurement=measurement, runtime_sha256=hashlib.sha256(raw).hexdigest())
    if measurement["result_kind"] == "error":
        result.update(result_kind="error", detail="runtime producer failed: " + ", ".join(measurement["failures"]))
    elif result["procedure_result"] == "pass":
        kind = measurement["result_kind"]
        result.update(result_kind=kind, detail={
            "pass": "structural and installed checks passed on the pinned candidate",
            "fail": "installed checks failed: " + ", ".join(measurement["failures"]),
            "missing_evidence": "runtime pins unavailable or different: " + ", ".join(measurement["pin_mismatches"]),
        }[kind])
    return result


def verify_claim(
    claim: dict[str, Any],
    *,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    destination: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Execute the configured verification procedure for a single claim."""
    result = _base_claim_result(claim)
    result["execution_state"] = "error"
    result["result_kind"] = "error"
    events: list[dict[str, Any]] = []
    claim_id = str(result["claim_id"])

    _append_execution_log(
        events,
        "claim",
        "claim_execution_started",
        claim_id=claim_id,
        harness_kind=result["harness_kind"],
        measurement_key=result["measurement_key"],
    )

    start = time.monotonic()
    result["started_at"] = _utc_now_iso()
    try:
        command, resolved = _claim_command(claim)
        result["command"] = _format_command(command)
        result["resolved_procedure_ref"] = _display_path(resolved)
        result["procedure_sha256"] = _sha256(resolved)
        result["inputs_sha256"] = input_hashes(claim, ROOT)
        if claim.get("evidence_kind") == "module_tests" and (reason := _module_blocker()):
            result.update(execution_state="skipped", result_kind="missing_evidence", detail=reason)
            return result, events
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout_seconds,
            cwd=str(ROOT),
        )
        result["exit_code"] = completed.returncode
        result["execution_state"] = "executed"
        result["stdout_sha256"] = hashlib.sha256(completed.stdout).hexdigest()
        result["stderr_sha256"] = hashlib.sha256(completed.stderr).hexdigest()
        if destination is not None:
            output = destination / ARTIFACT_DIR_REL / f"{claim_id}.json"
            output.parent.mkdir(parents=True, exist_ok=True)
            with output.open("xb") as handle:
                handle.write(completed.stdout)
        payload = read_output(completed.stdout)
        derived = assess_output(claim, payload, completed.returncode, result["started_at"], _utc_now_iso(), ROOT)
        if "runtime_probe" in claim:
            if claim["runtime_probe"] == runtime.API:
                observation = runtime.measure_api(
                    claim, result["started_at"], start + timeout_seconds, ROOT,
                    result["inputs_sha256"][claim["corpus_root"]],
                )
            else:
                observation = runtime.measure(
                    claim["runtime_probe"], result["profile"], result["started_at"], start + timeout_seconds,
                )
            raw = (json.dumps(observation, sort_keys=True, allow_nan=False) + "\n").encode()
            if destination is not None:
                with (destination / ARTIFACT_DIR_REL / f"{claim_id}.runtime.json").open("xb") as handle:
                    handle.write(raw)
            derived = assess_runtime(claim, derived, raw, result["started_at"], time.monotonic() - start, ROOT)
        if result["procedure_sha256"] != _sha256(resolved) or result["inputs_sha256"] != input_hashes(claim, ROOT):
            raise ValueError("procedure or inputs changed during execution")
        result.update(derived)
    except subprocess.TimeoutExpired:
        result["detail"] = f"procedure timed out after {timeout_seconds}s"
    except (AttributeError, KeyError, OSError, ValueError, TypeError, OverflowError, RuntimeError,
            subprocess.SubprocessError) as exc:
        result["detail"] = str(exc)
    finally:
        result.setdefault("finished_at", _utc_now_iso())
        result["duration_seconds"] = round(time.monotonic() - start, 6)
        _append_execution_log(events, "claim", "claim_execution_finished", **_finished_event(result))
    return result, events


def campaign_pins(claims: list[dict[str, Any]], root: Path) -> dict[str, Any]:
    if not claims or "campaign" not in claims[0]:
        raise ValueError("missing public campaign")
    revision = _revision(root)
    if not revision:
        raise ValueError("unable to identify committed source")
    hashes = input_hashes(
        {"inputs": ["rust-toolchain.toml", "packaging/source-siblings.tsv", "Cargo.lock",
                    "scripts/bootstrap_source.sh", "scripts/lib/test_logger.py",
                    "scripts/reproduce.py", "scripts/lib/reproduction_runtime.py",
                    "docs/headline_claims.toml", *PROCEDURES]}, root,
    )
    return {
        **claims[0]["campaign"],
        "revision": revision,
        "engine_revision": _revision(root.parent / "franken_engine"),
        "registry_sha256": hashes["docs/headline_claims.toml"],
        "runner_sha256": hashes["scripts/reproduce.py"],
        "bootstrap_sha256": hashes,
    }


def run_reproduction(
    *,
    skip_install: bool = False,
    dry_run: bool = False,
    claim_filter: str | None = None,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute the full reproduction flow."""
    start = time.monotonic()
    execution_log: list[dict[str, Any]] = []
    run_mode = "plan" if dry_run else "executed"
    _append_execution_log(
        execution_log,
        "startup",
        "run_started",
        run_mode=run_mode,
        skip_install=skip_install,
        claim_filter=claim_filter,
    )
    if timeout_seconds <= 0:
        raise ValueError("timeout must be positive")
    claims = _parse_claims_toml(CLAIMS_PATH)
    if not claims:
        raise ValueError("empty or missing claim registry")
    campaign = campaign_pins(claims, ROOT) if "campaign" in claims[0] else None
    _append_execution_log(
        execution_log,
        "startup",
        "claims_loaded",
        claim_count=len(claims),
        claims_path=_display_path(CLAIMS_PATH),
    )

    if claim_filter is not None:
        claims = [c for c in claims if c.get("claim_id") == claim_filter]
        if not claims:
            detail = f"unknown claim id: {claim_filter}"
            _append_execution_log(
                execution_log,
                "startup",
                "claim_filter_not_found",
                detail=detail,
                claim_filter=claim_filter,
            )
            return {
                "schema_version": SCHEMA_VERSION,
                "run_mode": run_mode,
                "verdict": "ERROR",
                "claim_count": 0,
                "passed_count": 0,
                "error_count": 1,
                "claims": [],
                "error": detail,
                "timestamp": _utc_now_iso(),
                "duration_seconds": round(time.monotonic() - start, 2),
                "execution_log": execution_log,
            }
        _append_execution_log(
            execution_log,
            "startup",
            "claim_filter_applied",
            claim_count=len(claims),
            claim_filter=claim_filter,
        )

    if dry_run:
        planned_claims = [_planned_claim(claim) for claim in claims]
        plan_verdict = "PLANNED" if all("command" in c for c in planned_claims) else "ERROR"
        steps = dry_run_steps(claims)
        for claim in planned_claims:
            _append_execution_log(
                execution_log,
                "planning",
                "claim_planned",
                detail=claim.get("detail"),
                claim_id=claim["claim_id"],
                execution_state=claim["execution_state"],
                result_kind=claim["result_kind"],
                command=claim.get("command"),
                resolved_procedure_ref=claim.get("resolved_procedure_ref"),
            )
        _append_execution_log(
            execution_log,
            "reporting",
            "plan_completed",
            verdict=plan_verdict,
            claim_count=len(claims),
        )
        return {
            "schema_version": SCHEMA_VERSION,
            "run_mode": "plan",
            "verdict": plan_verdict,
            "campaign": campaign,
            "claim_filter": claim_filter,
            "steps": steps,
            "claims": planned_claims,
            "claim_count": len(claims),
            "timestamp": _utc_now_iso(),
            "skip_install": skip_install,
            "execution_log": execution_log,
        }

    if output_dir is not None:
        destination = output_dir.absolute()
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
        report_path = destination / "reproduction_report.json"
    else:
        report_path = REPORT_PATH
        destination = report_path.parent
        artifact_dir = destination / ARTIFACT_DIR_REL
        if (report_path.exists() or artifact_dir.is_symlink() or artifact_dir.parent.is_symlink()
                or any((artifact_dir / name).exists() for name in (
                    TRANSCRIPT_FILENAME, METRICS_FILENAME, *(f"{c['claim_id']}.json" for c in claims),
                    *(f"{c['claim_id']}.runtime.json" for c in claims if "runtime_probe" in c),
                ))):
            raise FileExistsError("prior evidence exists, supply a new --output-dir")
    env = environment_fingerprint()
    _append_execution_log(
        execution_log,
        "environment",
        "environment_captured",
        detail="captured environment fingerprint for executed reproduction",
        fingerprint_keys=sorted(env.keys()),
    )
    results = []
    for claim in claims:
        result, claim_events = verify_claim(
            claim, timeout_seconds=timeout_seconds, destination=destination,
        )
        results.append(result)
        execution_log.extend(claim_events)
    # A long run can span independent commits in either checkout. Retain the
    # observations, but never publish a passing selection across revisions.
    changed = {}
    if campaign is not None:
        for key, path in (("revision", ROOT), ("engine_revision", ROOT.parent / "franken_engine")):
            current = _revision(path)
            if current != campaign[key]:
                changed[key] = {"start": campaign[key], "finish": current}
    elapsed = time.monotonic() - start
    passed_count = sum(1 for r in results if r["result_kind"] == "pass")
    failed_count = sum(1 for r in results if r["result_kind"] == "fail")
    error_count = sum(1 for r in results if r["result_kind"] == "error")
    missing_count = sum(1 for r in results if r["result_kind"] == "missing_evidence")

    if error_count or changed:
        verdict = "ERROR"
    elif failed_count:
        verdict = "FAIL"
    elif missing_count:
        verdict = "INCOMPLETE"
    else:
        verdict = "PASS"

    report: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "run_mode": "executed",
        "environment": env,
        "campaign": campaign,
        **({"revision_drift": changed} if changed else {}),
        "claim_filter": claim_filter,
        "claims": results,
        "verdict": verdict,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(elapsed, 2),
        "claim_count": len(results),
        "passed_count": passed_count,
        "failed_count": failed_count,
        "error_count": error_count,
        "missing_evidence_count": missing_count,
        "skip_install": skip_install,
    }

    _append_execution_log(
        execution_log,
        "reporting",
        "report_ready",
        verdict=verdict,
        claim_count=len(results),
        passed_count=passed_count,
        failed_count=failed_count,
        error_count=error_count,
        missing_evidence_count=missing_count,
        report_path=report_path.name,
    )
    report["execution_log"] = execution_log
    artifact_paths = _write_evidence_artifacts(report, destination)
    if artifact_paths:
        report["artifact_paths"] = artifact_paths
    with report_path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(report, indent=2) + "\n")
    return report


def argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="franken_node external reproduction automation"
    )
    parser.add_argument("--skip-install", action="store_true", help="Use the prepared local environment")
    parser.add_argument("--dry-run", action="store_true", help="List steps without executing")
    parser.add_argument("--json", action="store_true", help="Structured JSON output")
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print detailed claim command and status information",
    )
    parser.add_argument("--yes", action="store_true", help="Skip confirmation prompts")
    parser.add_argument("--claim", type=str, default=None, help="Verify a single claim by ID")
    parser.add_argument("--output-dir", type=Path, help="Create this new, private evidence directory")
    parser.add_argument(
        "--timeout-seconds",
        type=int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help="Per-claim procedure timeout in seconds",
    )
    return parser


def main() -> None:
    logger = configure_test_logging("reproduce")
    logger.info("starting reproduce", extra={"argv": sys.argv[1:]})
    args = argument_parser().parse_args()

    try:
        report = run_reproduction(
            skip_install=args.skip_install,
            dry_run=args.dry_run,
            claim_filter=args.claim,
            timeout_seconds=args.timeout_seconds,
            output_dir=args.output_dir,
        )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        report = {"schema_version": SCHEMA_VERSION, "verdict": "ERROR", "error": str(exc)}

    if args.json:
        print(json.dumps(report, indent=2))
    elif "error" in report:
        print(f"Reproduction error: {report['error']}", file=sys.stderr)
    else:
        if report.get("run_mode") == "plan":
            print("=== DRY RUN ===")
            for step in report["steps"]:
                print(f"  {step}")
            print(f"\n{report['claim_count']} claims would be verified.")
            unresolved = [
                claim for claim in report["claims"]
                if claim.get("detail", "").startswith("mapping unresolved")
            ]
            if unresolved:
                print("\nUnresolved claim mappings:")
                for claim in unresolved:
                    print(f"  [{claim['claim_id']}] {claim['detail']}")
            if args.verbose:
                print("\nPlanned claim details:")
                for claim in report["claims"]:
                    print(f"  [{claim['result_kind'].upper()}] {claim['claim_id']}: {claim['claim_text']}")
                    if command := claim.get("command"):
                        print(f"    command: {command}")
                    if resolved := claim.get("resolved_procedure_ref"):
                        print(f"    resolved_procedure_ref: {resolved}")
                    if detail := claim.get("detail"):
                        print(f"    detail: {detail}")
        else:
            verdict = report["verdict"]
            passed = report["passed_count"]
            total = report["claim_count"]
            errors = report.get("error_count", 0)
            print(
                f"Reproduction verdict: {verdict} "
                f"({passed}/{total} claims passed, {report['failed_count']} failed, "
                f"{report['missing_evidence_count']} missing evidence, {errors} errors)"
            )
            for claim in report["claims"]:
                status = claim["result_kind"].upper()
                print(f"  [{status}] {claim['claim_id']}: {claim['claim_text']}")
                if args.verbose or claim["result_kind"] != "pass":
                    if command := claim.get("command"):
                        print(f"    command: {command}")
                    if resolved := claim.get("resolved_procedure_ref"):
                        print(f"    resolved_procedure_ref: {resolved}")
                    print(f"    execution_state: {claim['execution_state']}")
                    if "measured_value" in claim:
                        print(f"    measured_value: {_stringify_scalar(claim['measured_value'])}")
                        print(f"    procedure_result: {claim['procedure_result']} ({claim['evidence_kind']})")
                    if mismatches := claim.get("pin_mismatches"):
                        print(f"    pin_mismatches: {', '.join(mismatches)}")
                    if binary := claim.get("binary_path"):
                        print(f"    binary_path: {binary}")
                    if "exit_code" in claim:
                        print(f"    exit_code: {claim['exit_code']}")
                    if detail := claim.get("detail"):
                        print(f"    detail: {detail}")
                    if stderr := claim.get("stderr"):
                        print(f"    stderr: {stderr}")

    sys.exit(0 if report.get("verdict") in {"PASS", "PLANNED"} else 1)


if __name__ == "__main__":
    main()
