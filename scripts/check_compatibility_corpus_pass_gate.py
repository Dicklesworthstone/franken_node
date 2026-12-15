#!/usr/bin/env python3
"""Verification script for bd-28sz: >=95% compatibility corpus pass gate.

Usage:
    python3 scripts/check_compatibility_corpus_pass_gate.py
    python3 scripts/check_compatibility_corpus_pass_gate.py --json
    python3 scripts/check_compatibility_corpus_pass_gate.py --self-test --json
"""

import argparse
import hashlib
import hmac
import json
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging


BEAD_ID = "bd-28sz"
SECTION = "13"
TITLE = "Concrete target gate: >=95% compatibility corpus pass"

# bd-ihusm: the only corpus provenance the release gate accepts. Anything else
# (or absent) means the pass rate was not produced by a genuine oracle run, so
# the gate fails closed rather than consume synthesized totals as if real.
ONLINE_PROVENANCE = "lockstep-oracle-run"
# Must byte-match crates/franken-node/src/ops/close_condition.rs
# (CCG_RESULT_DIGEST_DOMAIN + compute_compatibility_corpus_result_digest).
_RESULT_DIGEST_DOMAIN = b"ccg_corpus_result_digest_v1:"
RUNTIME_OBSERVATIONS_SCHEMA_VERSION = "ccg-runtime-observations-v1"
_RUNTIME_OBSERVATIONS_DIGEST_DOMAIN = b"ccg_runtime_observations_digest_v1:"
# Must byte-match compat_corpus_run::MAX_LEG_OUTPUT_BYTES.
MAX_RUNTIME_OBSERVATION_STREAM_BYTES = 1_048_576


def compute_result_digest(per_test_results: list[dict]) -> str:
    """Canonical content digest over per-test results. Domain-separated,
    field-separated (US=0x1f), record-separated (RS=0x1e), sorted by row."""
    rows = sorted(
        [
            str(r.get("test_id", "")),
            str(r.get("api_family", "")),
            str(r.get("band", "")),
            str(r.get("risk_band", "")),
            str(r.get("status", "")),
        ]
        for r in per_test_results
    )
    hasher = hashlib.sha256()
    hasher.update(_RESULT_DIGEST_DOMAIN)
    for row in rows:
        for field in row:
            hasher.update(field.encode("utf-8"))
            hasher.update(b"\x1f")
        hasher.update(b"\x1e")
    return f"sha256:{hasher.hexdigest()}"


def _canonical_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("sha256:")
        and len(value) == 71
        and all(char in "0123456789abcdef" for char in value[7:])
    )


def _u64(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= (2**64 - 1)


def _observation_fingerprint(observation: dict) -> tuple:
    return (
        observation.get("stdout_digest"),
        observation.get("stderr_digest"),
        observation.get("stdout_bytes"),
        observation.get("stderr_bytes"),
        observation.get("stdout_truncated"),
        observation.get("stderr_truncated"),
        observation.get("exit_code"),
        observation.get("termination_kind"),
        observation.get("timed_out"),
    )


def _assert_passing_lockstep_observations(test_id: str, runtime_observations: dict) -> None:
    """Node is the spec. Bun may diverge on a passing triad row iff franken
    matches Node (both exit normally with code 0). Dyads require successful
    bun+franken agreement. Equality cannot turn matching crashes into
    compatibility passes. Keep aligned with the Rust live and artifact
    passing_lockstep_observations_are_consistent rule.
    """
    franken = runtime_observations.get("franken-engine-native")
    if not isinstance(franken, dict):
        raise ValueError(
            f"runtime observation row {test_id!r} cannot pass without "
            "franken-engine-native"
        )
    bun = runtime_observations.get("bun")
    if not isinstance(bun, dict):
        raise ValueError(f"runtime observation row {test_id!r} cannot pass without bun")
    if set(runtime_observations) not in (
        {"bun", "franken-engine-native"},
        {"bun", "node", "franken-engine-native"},
    ) or any(not isinstance(value, dict) for value in runtime_observations.values()):
        raise ValueError(f"runtime observation row {test_id!r} has invalid runtime identities")
    if any(
        observation.get(field) is not False
        for observation in runtime_observations.values()
        for field in ("timed_out", "stdout_truncated", "stderr_truncated")
    ):
        raise ValueError(
            f"runtime observation row {test_id!r} cannot pass with timed-out "
            "or truncated evidence"
        )
    node = runtime_observations.get("node")
    reference = node if node is not None else bun
    if _observation_fingerprint(reference) != _observation_fingerprint(franken):
        if node is not None:
            raise ValueError(
                f"runtime observation row {test_id!r} cannot pass unless "
                "franken matches the node reference"
            )
        raise ValueError(
            f"runtime observation row {test_id!r} cannot pass with divergent evidence"
        )
    if any(
        type(observation.get("exit_code")) is not int
        or observation["exit_code"] != 0
        or observation.get("termination_kind") != "exited"
        for observation in (reference, franken)
    ):
        raise ValueError(
            f"runtime observation row {test_id!r} cannot pass without "
            "successful reference and franken exits"
        )


def compute_runtime_observations_digest(data: dict) -> str:
    """Validate and bind one concrete run's typed per-runtime observations.

    Elapsed time is intentionally included, so this digest is run-specific;
    the stable semantic result digest remains the five-field v1 projection.
    """
    corpus = data.get("corpus")
    if not isinstance(corpus, dict):
        raise ValueError("compatibility corpus metadata is missing")
    schema = corpus.get("runtime_observations_schema_version")
    if schema != RUNTIME_OBSERVATIONS_SCHEMA_VERSION:
        raise ValueError(f"unsupported runtime observations schema {schema!r}")
    result_digest = corpus.get("result_digest")
    if not isinstance(result_digest, str):
        raise ValueError("semantic result digest is missing")
    topology = corpus.get("lockstep_topology")
    expected_ids = {
        "dyad": {"bun", "franken-engine-native"},
        "triad": {"bun", "franken-engine-native", "node"},
    }.get(topology)
    if expected_ids is None:
        raise ValueError(f"unsupported runtime observation topology {topology!r}")

    runtime_versions: dict[str, str] = {}
    references = corpus.get("reference_runtimes")
    if not isinstance(references, list):
        raise ValueError("reference runtimes are missing")
    for runtime in references:
        if not isinstance(runtime, dict):
            raise ValueError("reference runtime is not an object")
        runtime_id = runtime.get("runtime_id")
        version = runtime.get("version")
        if not isinstance(runtime_id, str) or not runtime_id:
            raise ValueError("reference runtime_id is missing")
        if not isinstance(version, str) or not version:
            raise ValueError(f"reference runtime {runtime_id!r} version is missing")
        if runtime_id in runtime_versions:
            raise ValueError(f"duplicate runtime identity {runtime_id!r}")
        runtime_versions[runtime_id] = version
    product = corpus.get("product_runtime")
    if not isinstance(product, dict):
        raise ValueError("product runtime is missing")
    product_id = product.get("runtime_id")
    product_version = product.get("version")
    if not isinstance(product_id, str) or not product_id:
        raise ValueError("product runtime_id is missing")
    if not isinstance(product_version, str) or not product_version:
        raise ValueError("product runtime version is missing")
    if product_id in runtime_versions:
        raise ValueError(f"duplicate runtime identity {product_id!r}")
    runtime_versions[product_id] = product_version
    if set(runtime_versions) != expected_ids:
        raise ValueError(
            f"runtime observation versions {sorted(runtime_versions)} do not match "
            f"{topology} topology {sorted(expected_ids)}"
        )

    observation_keys = {
        "elapsed_ms",
        "exit_code",
        "stderr_bytes",
        "stderr_digest",
        "stderr_truncated",
        "stdout_bytes",
        "stdout_digest",
        "stdout_truncated",
        "termination_kind",
        "timed_out",
    }
    observations = []
    seen_test_ids = set()
    per_tests = data.get("per_test_results")
    if not isinstance(per_tests, list):
        raise ValueError("per_test_results are missing")
    for row in per_tests:
        if not isinstance(row, dict):
            raise ValueError("runtime observation row is not an object")
        test_id = row.get("test_id")
        if not isinstance(test_id, str) or not test_id:
            raise ValueError("runtime observation row is missing test_id")
        if test_id in seen_test_ids:
            raise ValueError(f"duplicate runtime observation test_id {test_id!r}")
        seen_test_ids.add(test_id)
        status = row.get("status")
        if status not in {"pass", "fail"}:
            raise ValueError(
                f"runtime observation row {test_id!r} has invalid status {status!r}"
            )
        runtime_observations = row.get("runtime_observations")
        if not isinstance(runtime_observations, dict):
            raise ValueError(f"runtime observation row {test_id!r} is missing an object")
        if set(runtime_observations) != expected_ids:
            raise ValueError(
                f"runtime observation row {test_id!r} keys "
                f"{sorted(runtime_observations)} do not match {topology} topology"
            )
        for runtime_id, observation in runtime_observations.items():
            if not isinstance(observation, dict) or set(observation) != observation_keys:
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} has invalid v1 keys"
                )
            stdout_digest = observation.get("stdout_digest")
            stderr_digest = observation.get("stderr_digest")
            if not _canonical_sha256(stdout_digest) or not _canonical_sha256(stderr_digest):
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} has noncanonical digest"
                )
            stdout_bytes = observation.get("stdout_bytes")
            stderr_bytes = observation.get("stderr_bytes")
            elapsed_ms = observation.get("elapsed_ms")
            if not all(_u64(value) for value in (stdout_bytes, stderr_bytes, elapsed_ms)):
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} has invalid u64 field"
                )
            stdout_truncated = observation.get("stdout_truncated")
            stderr_truncated = observation.get("stderr_truncated")
            timed_out = observation.get("timed_out")
            if not all(
                isinstance(value, bool)
                for value in (stdout_truncated, stderr_truncated, timed_out)
            ):
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} has invalid boolean field"
                )
            if (
                stdout_truncated
                != (stdout_bytes > MAX_RUNTIME_OBSERVATION_STREAM_BYTES)
                or stderr_truncated
                != (stderr_bytes > MAX_RUNTIME_OBSERVATION_STREAM_BYTES)
            ):
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} has inconsistent "
                    "stream truncation state"
                )
            exit_code = observation.get("exit_code")
            if exit_code is not None and not (
                isinstance(exit_code, int)
                and not isinstance(exit_code, bool)
                and -(2**31) <= exit_code <= (2**31 - 1)
            ):
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} exit_code is invalid"
                )
            termination_kind = observation.get("termination_kind")
            consistent = (
                (termination_kind == "timed_out" and timed_out)
                or (termination_kind == "exited" and not timed_out and exit_code is not None)
                or (
                    termination_kind == "signal_or_unknown"
                    and not timed_out
                    and exit_code is None
                )
            )
            if not consistent:
                raise ValueError(
                    f"runtime observation {test_id!r}/{runtime_id!r} termination is inconsistent"
                )
            if status == "pass" and (
                timed_out or stdout_truncated or stderr_truncated
            ):
                raise ValueError(
                    f"runtime observation row {test_id!r} cannot pass with timed-out "
                    "or truncated evidence"
                )
            observations.append(
                (
                    test_id,
                    runtime_id,
                    stdout_digest,
                    stderr_digest,
                    stdout_bytes,
                    stderr_bytes,
                    stdout_truncated,
                    stderr_truncated,
                    exit_code,
                    termination_kind,
                    timed_out,
                    elapsed_ms,
                )
            )
        if status == "pass":
            _assert_passing_lockstep_observations(test_id, runtime_observations)

    hasher = hashlib.sha256()
    hasher.update(_RUNTIME_OBSERVATIONS_DIGEST_DOMAIN)

    def hash_field(label: str, value: bytes) -> None:
        label_bytes = label.encode("utf-8")
        hasher.update(len(label_bytes).to_bytes(8, "big"))
        hasher.update(label_bytes)
        hasher.update(len(value).to_bytes(8, "big"))
        hasher.update(value)

    hash_field("schema_version", schema.encode("utf-8"))
    hash_field("result_digest", result_digest.encode("utf-8"))
    hash_field("topology", topology.encode("utf-8"))
    for runtime_id, version in sorted(runtime_versions.items()):
        hash_field("runtime_id", runtime_id.encode("utf-8"))
        hash_field("runtime_version", version.encode("utf-8"))
    for observation in sorted(observations, key=lambda item: (item[0], item[1])):
        (
            test_id,
            runtime_id,
            stdout_digest,
            stderr_digest,
            stdout_bytes,
            stderr_bytes,
            stdout_truncated,
            stderr_truncated,
            exit_code,
            termination_kind,
            timed_out,
            elapsed_ms,
        ) = observation
        hash_field("test_id", test_id.encode("utf-8"))
        hash_field("runtime_id", runtime_id.encode("utf-8"))
        hash_field("stdout_digest", stdout_digest.encode("utf-8"))
        hash_field("stderr_digest", stderr_digest.encode("utf-8"))
        hash_field("stdout_bytes", stdout_bytes.to_bytes(8, "big"))
        hash_field("stderr_bytes", stderr_bytes.to_bytes(8, "big"))
        hash_field("stdout_truncated", bytes([stdout_truncated]))
        hash_field("stderr_truncated", bytes([stderr_truncated]))
        encoded_exit = (
            bytes([0])
            if exit_code is None
            else bytes([1]) + exit_code.to_bytes(4, "big", signed=True)
        )
        hash_field("exit_code", encoded_exit)
        hash_field("termination_kind", termination_kind.encode("utf-8"))
        hash_field("timed_out", bytes([timed_out]))
        hash_field("elapsed_ms", elapsed_ms.to_bytes(8, "big"))
    return f"sha256:{hasher.hexdigest()}"

SUMMARY = ROOT / "artifacts" / "compat" / "corpus_pass.json"
CONTRACT = ROOT / "docs" / "specs" / "section_13" / "bd-28sz_contract.md"
IFC_REFUSAL_MARKER = "unauthorized flow detected"
REPORT = ROOT / "artifacts" / "13" / "compatibility_corpus_results.json"
DEFAULT_BEADS_JSONL = ROOT / ".beads" / "issues.jsonl"
ACTIVE_BEAD_STATUSES = {"open", "in_progress"}
DEFAULT_MIN_CASES = 500

REQUIRED_EVENT_CODES = ["CCG-001", "CCG-002", "CCG-003", "CCG-004"]
REQUIRED_RISK_BANDS = {"critical", "high", "medium", "low"}
MINIMUM_BAND_FLOORS = {"core": 99.0, "high-value": 95.0, "edge": 90.0}
REQUIRED_BANDS = set(MINIMUM_BAND_FLOORS)
REQUIRED_FAMILIES = {
    "fs",
    "http",
    "net",
    "crypto",
    "stream",
    "buffer",
    "path",
    "os",
    "child_process",
    "cluster",
    "events",
    "timers",
    "url",
    "querystring",
    "zlib",
    "tls",
}
REQUIRED_CONTRACT_TERMS = [
    "INV-CCG-OVERALL",
    "INV-CCG-BAND",
    "INV-CCG-FAMILY-FLOOR",
    "INV-CCG-CORPUS-SIZE",
    "INV-CCG-TRACKING",
    "INV-CCG-REPRODUCIBILITY",
    "INV-CCG-RATCHET",
    "INV-CCG-PROVENANCE",
    "INV-CCG-DIGEST-BINDING",
    "INV-CCG-RUNTIME-OBSERVATIONS",
    "Scenario A",
    "Scenario B",
    "Scenario C",
    "Scenario D",
]


def check_file(path: Path, label: str) -> dict:
    ok = path.exists()
    try:
        display_path = path.relative_to(ROOT)
    except ValueError:
        display_path = path
    return {
        "check": f"file: {label}",
        "pass": ok,
        "detail": f"exists: {display_path}" if ok else f"MISSING: {path}",
    }


def check_contract() -> list[dict]:
    checks = []
    if not CONTRACT.exists():
        checks.append({"check": "contract: exists", "pass": False, "detail": "MISSING"})
        return checks

    text = CONTRACT.read_text(encoding="utf-8")
    checks.append({"check": "contract: exists", "pass": True, "detail": "found"})

    for term in REQUIRED_CONTRACT_TERMS:
        present = term in text
        checks.append({
            "check": f"contract: term {term}",
            "pass": present,
            "detail": "present" if present else "MISSING",
        })
    return checks


def load_report(report_path: Path = REPORT) -> tuple[dict | None, list[dict]]:
    checks = []
    if not report_path.exists():
        checks.append({"check": "report: exists", "pass": False, "detail": "MISSING"})
        return None, checks

    checks.append({"check": "report: exists", "pass": True, "detail": "found"})

    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        checks.append({"check": "report: valid json", "pass": False, "detail": "invalid"})
        return None, checks

    checks.append({"check": "report: valid json", "pass": True, "detail": "valid"})
    try:
        effective_thresholds(data)
    except ValueError as error:
        checks.append({"check": "report: valid threshold policy", "pass": False, "detail": str(error)})
        return None, checks
    return data, checks


def _parse_rfc3339(value: str) -> "datetime | None":
    """Parse an RFC 3339 timestamp; returns None when absent or malformed."""
    if not value:
        return None
    try:
        return datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None


def evaluate_summary_consistency(
    summary: dict,
    observed_rate: float,
    threshold_met: bool,
    results_generated_at: "str | None",
) -> list[dict]:
    """bd-klpse: the public charter-metric summary must agree with the
    measured results artifact it references. Returns named findings; an
    empty list means the summary is fresh and consistent."""
    findings: list[dict] = []
    metric = summary.get("metric") if isinstance(summary.get("metric"), dict) else {}
    reported_pct = metric.get("observed_pct")
    if not isinstance(reported_pct, (int, float)) or isinstance(reported_pct, bool):
        findings.append({
            "finding": "SUMMARY_OBSERVED_PCT_MISSING",
            "detail": "metric.observed_pct is absent or non-numeric",
        })
    elif abs(float(reported_pct) - observed_rate) >= 0.01:
        findings.append({
            "finding": "SUMMARY_OBSERVED_PCT_MISMATCH",
            "detail": f"summary={reported_pct} results={observed_rate}",
        })

    summary_ts = _parse_rfc3339(str(summary.get("timestamp", "")))
    results_ts = _parse_rfc3339(results_generated_at or "")
    if summary_ts is None:
        findings.append({
            "finding": "SUMMARY_TIMESTAMP_UNPARSEABLE",
            "detail": f"summary.timestamp={summary.get('timestamp')!r}",
        })
    elif results_ts is not None and summary_ts < results_ts:
        findings.append({
            "finding": "SUMMARY_STALE_VS_RESULTS",
            "detail": (
                f"summary.timestamp={summary.get('timestamp')} precedes "
                f"results generated_at_utc={results_generated_at}"
            ),
        })

    verdict = str(summary.get("verdict", "")).upper()
    if verdict == "GREEN" and not threshold_met:
        findings.append({
            "finding": "SUMMARY_GREEN_BELOW_FLOOR",
            "detail": "summary verdict GREEN while measured results miss the gate",
        })
    elif verdict not in {"GREEN", "RED", "YELLOW"}:
        findings.append({
            "finding": "SUMMARY_VERDICT_INCONSISTENT",
            "detail": f"summary verdict={summary.get('verdict')!r} is not GREEN/RED/YELLOW",
        })
    return findings


def check_summary(report_path: Path, data: dict | None, results_generated_at: "str | None",
                  summary_path: Path | None = None) -> list[dict]:
    """Filesystem-facing wrapper: load SUMMARY and evaluate it against the
    recomputed rate from `data`. Emits nothing when the report itself is
    unloadable — the report checks already fail for that case."""
    checks: list[dict] = []
    if data is None:
        return checks
    canonical_report = report_path.resolve() == REPORT.resolve()
    if summary_path is None and not canonical_report:
        return [{"check": "summary: report scope", "pass": True,
                 "detail": "custom report only; no charter summary asserted (use --summary to verify a bound summary)"}]
    # The canonical release report always requires the canonical charter
    # metric, even if a caller supplies another summary. Explicit summaries
    # are additional evidence, never a way to bypass the canonical binding.
    selected = [SUMMARY] if canonical_report else []
    if summary_path is not None and all(path.resolve() != summary_path.resolve() for path in selected):
        selected.append(summary_path)
    for selected_path in selected:
        checks.extend(check_bound_summary(selected_path, report_path, data, results_generated_at))
    return checks


def check_bound_summary(summary_path: Path, report_path: Path, data: dict,
                        results_generated_at: "str | None") -> list[dict]:
    checks: list[dict] = []
    if not summary_path.exists():
        checks.append({
            "check": "summary: charter metric artifact exists",
            "pass": False,
            "detail": f"MISSING: {summary_path}",
        })
        return checks
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        if not isinstance(summary, dict):
            raise ValueError("summary must be a JSON object")
    except (OSError, ValueError) as error:
        checks.append({
            "check": "summary: valid json",
            "pass": False,
            "detail": f"unreadable or invalid summary {summary_path}: {error}",
        })
        return checks
    checks.append({"check": "summary: valid json", "pass": True, "detail": str(summary_path)})
    metric = summary.get("metric")
    reference = metric.get("details_ref") if isinstance(metric, dict) else None
    try:
        target = Path(reference) if isinstance(reference, str) and reference else None
        # Existing charter references are repository-relative; explicit
        # external summaries may use an absolute report path.
        bound = target is not None and (target if target.is_absolute() else ROOT / target).resolve() == report_path.resolve()
    except (OSError, ValueError, RuntimeError):
        bound = False
    checks.append({"check": "summary: bound to selected report", "pass": bound,
                   "detail": f"summary={summary_path} details_ref={reference!r} report={report_path}"})

    per_tests = data.get("per_test_results", [])
    observed_rate = pass_rate(
        sum(1 for r in per_tests if r.get("status") == "pass"), len(per_tests)
    )
    gate = evaluate_gate(data)
    findings = evaluate_summary_consistency(
        summary, observed_rate, gate["threshold_met"], results_generated_at
    )
    for finding in findings:
        checks.append({
            "check": "summary: consistent with measured results",
            "pass": False,
            "detail": f"{finding['finding']}: {finding['detail']}",
        })
    if not findings:
        checks.append({
            "check": "summary: consistent with measured results",
            "pass": True,
            "detail": f"observed_pct matches {report_path}",
        })
    return checks



def count_ifc_refusals(data: dict) -> int:
    """bd-kx70h tripwire input: failing cases whose reason carries the
    engine IFC lowering-refusal signature."""
    return sum(
        1
        for row in data.get("failing_tests_tracking", [])
        if IFC_REFUSAL_MARKER in str(row.get("reason", ""))
    )


def check_ifc_regression(
    data: dict | None,
    max_allowed: int = 0,
) -> list[dict]:
    """bd-kx70h task 3 tripwire: any corpus regeneration whose IFC-refusal
    census exceeds the registered floor fails the gate, so a security
    landing that mass-fails compatibility surfaces at gate time instead of
    days later in an artifact refresh."""
    checks: list[dict] = []
    if data is None:
        return checks
    count = count_ifc_refusals(data)
    checks.append({
        "check": f"ifc: refusal census <= {max_allowed}",
        "pass": count <= max_allowed,
        "detail": f"ifc_refusals={count} marker={IFC_REFUSAL_MARKER!r}",
    })
    return checks


def load_beads_status_index(beads_jsonl_path: Path) -> dict[str, str]:
    """Load `{bead_id: status}` from a `.beads/issues.jsonl` ledger."""
    if not beads_jsonl_path.is_file():
        raise FileNotFoundError(f"beads ledger not found: {beads_jsonl_path}")
    statuses: dict[str, str] = {}
    for line_no, raw in enumerate(beads_jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{beads_jsonl_path}:{line_no}: invalid JSON: {exc}") from exc
        if not isinstance(record, dict):
            raise ValueError(f"{beads_jsonl_path}:{line_no}: expected JSON object")
        bead_id = record.get("id")
        status = record.get("status")
        if isinstance(bead_id, str) and bead_id and isinstance(status, str):
            statuses[bead_id] = status
    return statuses


def check_tracking_bead_ownership(
    data: dict | None,
    beads_jsonl_path: Path | None,
) -> list[dict]:
    """bd-bwa93 invariant: every non-passing corpus case must reference an
    existing, non-closed tracking bead in `.beads/issues.jsonl`."""
    if data is None or beads_jsonl_path is None:
        return []
    check_name = "tracking: failing tests reference existing non-closed beads"
    try:
        bead_statuses = load_beads_status_index(beads_jsonl_path)
    except (OSError, ValueError) as exc:
        return [{
            "check": check_name,
            "pass": False,
            "detail": f"unable to read beads ledger {beads_jsonl_path}: {exc}",
        }]

    failures = data.get("failing_tests_tracking", [])
    missing: list[str] = []
    inactive: list[str] = []
    owner_counts: dict[str, int] = {}
    for row in failures:
        if not isinstance(row, dict):
            missing.append("<malformed-row>")
            continue
        test_id = str(row.get("test_id", "<missing-test-id>"))
        bead_id = row.get("investigation_bead_id")
        if not isinstance(bead_id, str) or not bead_id.startswith("bd-"):
            missing.append(f"{test_id}->{bead_id!r}(invalid)")
            continue
        status = bead_statuses.get(bead_id)
        if status is None:
            missing.append(f"{test_id}->{bead_id}(missing)")
        elif status not in ACTIVE_BEAD_STATUSES:
            inactive.append(f"{test_id}->{bead_id}({status})")
        else:
            owner_counts[bead_id] = owner_counts.get(bead_id, 0) + 1

    if missing or inactive:
        problems = sorted(missing) + sorted(inactive)
        return [{
            "check": check_name,
            "pass": False,
            "detail": (
                f"unowned={len(problems)}/{len(failures)} "
                f"problems={problems[:10]}"
            ),
        }]

    owners_summary = ", ".join(
        f"{bid}:{cnt}({bead_statuses[bid]})"
        for bid, cnt in sorted(owner_counts.items())
    )
    return [{
        "check": check_name,
        "pass": True,
        "detail": f"owned={len(failures)}/{len(failures)} owners=[{owners_summary}]",
    }]


def pass_rate(passed: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round((passed / total) * 100.0, 2)


def meets_percentage(passed: int, total: int, threshold: float) -> bool:
    """Decide from the counts. Report percentages are rounded for display."""
    return total > 0 and 100.0 * passed / total >= threshold


def aggregate_by_key(per_tests: list[dict], key: str) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for row in per_tests:
        k = str(row.get(key, ""))
        out.setdefault(k, {"total": 0, "passed": 0})
        out[k]["total"] += 1
        if row.get("status") == "pass":
            out[k]["passed"] += 1
    for value in out.values():
        value["pass_rate_pct"] = pass_rate(value["passed"], value["total"])
    return out


def effective_thresholds(data: dict) -> tuple[float, float, dict[str, float]]:
    """A report can require higher thresholds than the charter floors."""
    if not isinstance(data, dict):
        raise ValueError("report must be an object")
    thresholds = data.get("thresholds", {})
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds must be an object")
    bands = thresholds.get("band_pass_rate_min_pct", {})
    if not isinstance(bands, dict):
        raise ValueError("band_pass_rate_min_pct must be an object")

    def floor(fields: dict, name: str, minimum: float) -> float:
        value = fields.get(name, minimum)
        if type(value) not in (int, float) or not 0 <= value <= 100:
            raise ValueError(f"{name} must be a numeric percentage in 0..100")
        return max(minimum, float(value))

    return (
        floor(thresholds, "overall_pass_rate_min_pct", 95.0),
        floor(thresholds, "per_family_pass_rate_min_pct", 80.0),
        {band: floor(bands, band, MINIMUM_BAND_FLOORS.get(band, 0.0))
         for band in sorted(MINIMUM_BAND_FLOORS.keys() | bands.keys())},
    )


def evaluate_gate(data: dict) -> dict:
    per_tests = data.get("per_test_results", [])
    totals = data.get("totals", {})
    prev = data.get("previous_release", {})
    overall_threshold, family_floor, band_thresholds = effective_thresholds(data)

    total = len(per_tests)
    passed = sum(1 for r in per_tests if isinstance(r, dict) and r.get("status") == "pass")
    recomputed_errored = sum(
        1 for r in per_tests if isinstance(r, dict) and r.get("status") == "error"
    )
    declared_errored = (
        int(totals.get("errored_test_cases", 0))
        if isinstance(totals, dict) and totals.get("errored_test_cases") is not None
        else 0
    )
    errored_count = max(recomputed_errored, declared_errored)
    current_rate = pass_rate(passed, total)
    prev_rate = float(prev.get("overall_pass_rate_pct", 0.0))

    family_breakdown = aggregate_by_key(per_tests, "api_family")
    band_breakdown = aggregate_by_key(per_tests, "band")

    overall_met = total > 0 and meets_percentage(passed, total, overall_threshold)
    low_families = [family for family, counts in family_breakdown.items()
                    if not meets_percentage(counts["passed"], counts["total"], family_floor)]
    low_bands = [band for band, threshold in band_thresholds.items()
                 if band not in band_breakdown or not meets_percentage(
                     band_breakdown[band]["passed"], band_breakdown[band]["total"], threshold)]
    undeclared_bands = sorted(
        band for band in band_breakdown if band not in band_thresholds
    )
    threshold_met = (
        overall_met
        and errored_count == 0
        and not low_families
        and not low_bands
        and not undeclared_bands
    )
    regression = current_rate < prev_rate

    return {
        "current_rate": current_rate,
        "previous_rate": prev_rate,
        "overall_met": overall_met,
        "errored_count": errored_count,
        "low_families": low_families,
        "low_bands": low_bands,
        "undeclared_bands": undeclared_bands,
        "overall_threshold": overall_threshold,
        "family_floor": family_floor,
        "band_thresholds": band_thresholds,
        "threshold_met": threshold_met,
        "regression_detected": regression,
        "release_blocked": (not threshold_met) or regression,
        "family_breakdown": family_breakdown,
        "band_breakdown": band_breakdown,
    }


def check_report(data: dict | None, minimum_cases: int = DEFAULT_MIN_CASES) -> list[dict]:
    if data is None:
        return []

    checks = []
    totals = data.get("totals", {})
    per_tests = data.get("per_test_results", [])
    families = data.get("api_families", [])
    failures = data.get("failing_tests_tracking", [])
    ci = data.get("ci_gate", {})
    reproducibility = data.get("reproducibility", {})

    total = int(totals.get("total_test_cases", 0))
    passed = int(totals.get("passed_test_cases", 0))
    failed = int(totals.get("failed_test_cases", 0))
    errored = int(totals.get("errored_test_cases", 0))
    skipped = int(totals.get("skipped_test_cases", 0))

    checks.append({
        "check": f"corpus: total test cases >= {minimum_cases}",
        "pass": total >= minimum_cases,
        "detail": f"total={total}",
    })

    checks.append({
        "check": "corpus: per_test_results count matches total",
        "pass": len(per_tests) == total,
        "detail": f"per_test={len(per_tests)} total={total}",
    })

    checks.append({
        "check": "totals: count partition is consistent",
        "pass": total == (passed + failed + errored + skipped),
        "detail": f"total={total} partition={passed + failed + errored + skipped}",
    })

    recomputed_passed = sum(1 for r in per_tests if isinstance(r, dict) and r.get("status") == "pass")
    recomputed_failed = sum(1 for r in per_tests if isinstance(r, dict) and r.get("status") == "fail")
    recomputed_errored = sum(1 for r in per_tests if isinstance(r, dict) and r.get("status") == "error")
    recomputed_skipped = sum(1 for r in per_tests if isinstance(r, dict) and r.get("status") == "skip")
    status_counts_match = (
        passed == recomputed_passed
        and failed == recomputed_failed
        and errored == recomputed_errored
        and skipped == recomputed_skipped
    )
    checks.append({
        "check": "totals: status counts match per_test_results",
        "pass": status_counts_match,
        "detail": (
            f"declared=({passed},{failed},{errored},{skipped}) "
            f"computed=({recomputed_passed},{recomputed_failed},{recomputed_errored},{recomputed_skipped})"
        ),
    })

    recomputed_overall = pass_rate(recomputed_passed, len(per_tests))
    reported_overall = float(totals.get("overall_pass_rate_pct", -1.0))
    checks.append({
        "check": "totals: overall pass rate matches recomputation",
        "pass": abs(recomputed_overall - reported_overall) < 0.01,
        "detail": f"reported={reported_overall} computed={recomputed_overall}",
    })

    family_names = {str(f.get("family")) for f in families}
    checks.append({
        "check": "coverage: all required API families present",
        "pass": REQUIRED_FAMILIES.issubset(family_names),
        "detail": f"present={len(family_names)} required={len(REQUIRED_FAMILIES)}",
    })

    per_test_family_names = {str(r.get("api_family")) for r in per_tests}
    checks.append({
        "check": "coverage: per-test family coverage includes required set",
        "pass": REQUIRED_FAMILIES.issubset(per_test_family_names),
        "detail": f"present={len(per_test_family_names)} required={len(REQUIRED_FAMILIES)}",
    })

    tags_valid = all(
        isinstance(r.get("test_id"), str)
        and r.get("api_family") in REQUIRED_FAMILIES
        and r.get("band") in REQUIRED_BANDS
        and r.get("risk_band") in REQUIRED_RISK_BANDS
        and r.get("status") in {"pass", "fail", "error", "skip"}
        for r in per_tests
    )
    checks.append({
        "check": "per-test: required tags and enums valid",
        "pass": tags_valid,
        "detail": "valid" if tags_valid else "invalid tag/value detected",
    })

    observed_risk_bands = {r.get("risk_band") for r in per_tests}
    checks.append({
        "check": "per-test: all risk bands represented",
        "pass": REQUIRED_RISK_BANDS.issubset(observed_risk_bands),
        "detail": f"observed={sorted(observed_risk_bands)}",
    })

    # bd-ihusm: provenance honesty + digest binding. The pass rate is only real
    # if the corpus attests a genuine oracle run and its per-test results are
    # content-bound by a recomputable digest — a fabricated `result_digest` or
    # authored/synthesized provenance fails the gate closed.
    corpus_meta = data.get("corpus", {})
    provenance = corpus_meta.get("provenance")
    checks.append({
        "check": "provenance: corpus attests a genuine oracle run",
        "pass": provenance == ONLINE_PROVENANCE,
        "detail": f"provenance={provenance!r} expected={ONLINE_PROVENANCE!r}",
    })
    declared_digest = corpus_meta.get("result_digest")
    recomputed_digest = compute_result_digest(per_tests) if per_tests else None
    checks.append({
        "check": "provenance: result_digest recomputes from per_test_results",
        "pass": (
            recomputed_digest is not None
            and isinstance(declared_digest, str)
            and hmac.compare_digest(declared_digest, recomputed_digest)
        ),
        "detail": f"declared={declared_digest} computed={recomputed_digest}",
    })
    declared_runtime_observations_digest = corpus_meta.get("runtime_observations_digest")
    runtime_observations_error = None
    try:
        recomputed_runtime_observations_digest = compute_runtime_observations_digest(data)
    except (TypeError, ValueError) as error:
        recomputed_runtime_observations_digest = None
        runtime_observations_error = str(error)
    checks.append({
        "check": "provenance: runtime observations are topology-bound and digest-bound",
        "pass": (
            recomputed_runtime_observations_digest is not None
            and isinstance(declared_runtime_observations_digest, str)
            and hmac.compare_digest(
                declared_runtime_observations_digest,
                recomputed_runtime_observations_digest,
            )
        ),
        "detail": (
            f"error={runtime_observations_error}"
            if runtime_observations_error is not None
            else "declared="
            f"{declared_runtime_observations_digest} "
            f"computed={recomputed_runtime_observations_digest}"
        ),
    })

    gate_eval = evaluate_gate(data)
    checks.append({
        "check": "gate: overall threshold >=95 met",
        "pass": gate_eval["overall_met"],
        "detail": f"current={gate_eval['current_rate']} threshold={gate_eval['overall_threshold']}",
    })

    checks.append({
        "check": "gate: zero errored test cases",
        "pass": gate_eval["errored_count"] == 0,
        "detail": f"errored={gate_eval['errored_count']}",
    })

    low_families = gate_eval["low_families"]
    checks.append({
        "check": "gate: no family below 80%",
        "pass": len(low_families) == 0,
        "detail": "all pass" if len(low_families) == 0 else f"below-floor={low_families}",
    })

    band_thresholds = gate_eval["band_thresholds"]
    for band, threshold in band_thresholds.items():
        observed = gate_eval["band_breakdown"].get(band, {}).get("pass_rate_pct", -1.0)
        checks.append({
            "check": f"gate: band {band} >= {threshold}%",
            "pass": band not in gate_eval["low_bands"],
            "detail": f"observed={observed}",
        })

    failure_ids = {
        r.get("test_id") for r in per_tests if r.get("status") in {"fail", "error"}
    }
    tracking_ids = {f.get("test_id") for f in failures}
    checks.append({
        "check": "tracking: failing tests have bead tracking entries",
        "pass": failure_ids.issubset(tracking_ids),
        "detail": f"failing={len(failure_ids)} tracked={len(tracking_ids)}",
    })

    tracking_shape_ok = all(
        isinstance(f.get("investigation_bead_id"), str)
        and f.get("investigation_bead_id", "").startswith("bd-")
        and f.get("investigation_status") in {"open", "in_progress", "closed"}
        for f in failures
    )
    checks.append({
        "check": "tracking: bead ids and statuses valid",
        "pass": tracking_shape_ok,
        "detail": "valid" if tracking_shape_ok else "invalid tracking entry",
    })

    checks.append({
        "check": "ci gate: report reflects met threshold and non-blocked release",
        "pass": bool(ci.get("threshold_met", False)) and not bool(ci.get("release_blocked", True)),
        "detail": f"threshold_met={ci.get('threshold_met')} release_blocked={ci.get('release_blocked')}",
    })

    checks.append({
        "check": "regression: no pass-rate decrease vs previous release",
        "pass": not gate_eval["regression_detected"],
        "detail": f"current={gate_eval['current_rate']} previous={gate_eval['previous_rate']}",
    })

    report_codes = data.get("event_codes", [])
    for code in REQUIRED_EVENT_CODES:
        checks.append({
            "check": f"events: {code}",
            "pass": code in report_codes,
            "detail": "present" if code in report_codes else "MISSING",
        })

    repro_ok = (
        isinstance(reproducibility.get("deterministic_seed"), str)
        and bool(reproducibility.get("same_inputs_same_digest", False))
        and isinstance(reproducibility.get("external_repro_command"), str)
        and len(reproducibility.get("external_repro_command", "")) > 0
    )
    checks.append({
        "check": "reproducibility: deterministic metadata complete",
        "pass": repro_ok,
        "detail": "complete" if repro_ok else "missing deterministic fields",
    })

    recomputed_family = aggregate_by_key(list(per_tests), "api_family")
    recomputed_band = aggregate_by_key(list(per_tests), "band")
    reversed_family = aggregate_by_key(list(reversed(per_tests)), "api_family")
    reversed_band = aggregate_by_key(list(reversed(per_tests)), "band")
    deterministic = (recomputed_family == reversed_family) and (recomputed_band == reversed_band)
    checks.append({
        "check": "determinism: order-insensitive aggregates",
        "pass": deterministic,
        "detail": "stable" if deterministic else "unstable",
    })

    # Exercise the overall floor independently of case ordering and corpus size.
    # At most 94% can pass the perturbed campaign, even in a growing corpus.
    pass_budget = len(per_tests) * 94 // 100
    perturbed_rows = []
    for row in per_tests:
        if row.get("status") == "pass":
            if pass_budget:
                pass_budget -= 1
            else:
                row = {**row, "status": "fail"}
        perturbed_rows.append(row)
    adv_eval = evaluate_gate({**data, "per_test_results": perturbed_rows})
    checks.append({
        "check": "adversarial: threshold drop blocks release",
        "pass": adv_eval["release_blocked"] and (not adv_eval["threshold_met"]),
        "detail": f"adversarial_rate={adv_eval['current_rate']} blocked={adv_eval['release_blocked']}",
    })

    return checks


def run_checks(
    report_path: Path = REPORT,
    minimum_cases: int = DEFAULT_MIN_CASES,
    summary_path: Path | None = None,
    beads_jsonl_path: Path | None = None,
) -> dict:
    checks = []
    checks.append(check_file(CONTRACT, "contract doc"))
    checks.append(check_file(report_path, "compatibility corpus report"))
    checks.extend(check_contract())
    data, load_checks = load_report(report_path)
    checks.extend(load_checks)
    checks.extend(check_report(data, minimum_cases))
    generated_at = None
    if isinstance(data, dict):
        corpus_block = data.get("corpus")
        if isinstance(corpus_block, dict):
            generated_at = corpus_block.get("generated_at_utc")
    checks.extend(check_summary(report_path, data, generated_at, summary_path))
    checks.extend(check_ifc_regression(data))
    effective_beads_path = beads_jsonl_path
    if (
        effective_beads_path is None
        and report_path.resolve() == REPORT.resolve()
        and DEFAULT_BEADS_JSONL.is_file()
    ):
        effective_beads_path = DEFAULT_BEADS_JSONL
    checks.extend(check_tracking_bead_ownership(data, effective_beads_path))

    passing = sum(1 for c in checks if c["pass"])
    failing = sum(1 for c in checks if not c["pass"])

    return {
        "bead_id": BEAD_ID,
        "title": TITLE,
        "section": SECTION,
        "report_path": str(report_path),
        "summary_path": str(summary_path) if summary_path is not None else (str(SUMMARY) if report_path.resolve() == REPORT.resolve() else None),
        "minimum_cases": minimum_cases,
        "overall_pass": failing == 0,
        "verdict": "PASS" if failing == 0 else "FAIL",
        "summary": {
            "passing": passing,
            "failing": failing,
            "total": len(checks),
        },
        "checks": checks,
    }


def self_test() -> tuple[bool, list[dict]]:
    sample = {
        "totals": {"total_test_cases": 10, "passed_test_cases": 10},
        "per_test_results": [
            {"test_id": "a", "api_family": "fs", "band": "core", "risk_band": "critical", "status": "pass"},
            {"test_id": "b", "api_family": "http", "band": "core", "risk_band": "critical", "status": "pass"},
            {"test_id": "c", "api_family": "querystring", "band": "edge", "risk_band": "low", "status": "pass"},
        ],
        "thresholds": {
            "overall_pass_rate_min_pct": 95.0,
            "per_family_pass_rate_min_pct": 80.0,
            "band_pass_rate_min_pct": {"core": 99.0, "high-value": 95.0, "edge": 90.0},
        },
        "previous_release": {"overall_pass_rate_pct": 90.0},
    }
    checks = []
    checks.append({"check": "self: pass_rate helper", "pass": pass_rate(95, 100) == 95.0})
    checks.append({"check": "self: evaluate gate release blocked", "pass": evaluate_gate(sample)["release_blocked"]})
    # bd-ihusm: cross-language digest pin. This exact vector + digest is
    # asserted by the Rust gate test
    # (doctor_close_condition_e2e::ccg_result_digest_cross_language_pin_bd_ihusm);
    # if either implementation drifts, one side fails.
    digest_vector = [
        {"test_id": "tc::fs::0001", "api_family": "fs", "band": "core", "risk_band": "critical", "status": "pass"},
        {"test_id": "tc::http::0002", "api_family": "http", "band": "high-value", "risk_band": "high", "status": "fail"},
    ]
    expected_digest = "sha256:06e98e8bb825890faefa66f04c5e9682ed86738c3eac75725db7f636881257b0"
    checks.append({
        "check": "self: result_digest cross-language vector",
        "pass": hmac.compare_digest(compute_result_digest(digest_vector), expected_digest)
        and hmac.compare_digest(
            compute_result_digest(list(reversed(digest_vector))), expected_digest
        ),
    })
    # bd-klpse: summary-consistency vectors. Fresh consistent summary -> no
    # findings; stale or divergent summary -> named findings, and a GREEN
    # verdict under the floor is always a finding.
    fresh = {
        "verdict": "RED",
        "timestamp": "2026-08-29T00:00:00Z",
        "metric": {"observed_pct": 69.82},
    }
    ok_fresh = evaluate_summary_consistency(fresh, 69.82, False, "2026-08-28T00:00:00Z") == []
    checks.append({
        "check": "self: summary fresh consistent yields no findings",
        "pass": ok_fresh,
    })
    stale = dict(fresh, timestamp="2026-08-20T00:00:00Z", metric={"observed_pct": 86.43})
    stale_findings = {
        f["finding"] for f in evaluate_summary_consistency(stale, 69.82, False, "2026-08-26T00:00:00Z")
    }
    checks.append({
        "check": "self: summary stale + pct mismatch detected",
        "pass": {"SUMMARY_STALE_VS_RESULTS", "SUMMARY_OBSERVED_PCT_MISMATCH"} <= stale_findings,
        "detail": f"findings={sorted(stale_findings)}",
    })
    green_below = dict(fresh, verdict="GREEN")
    green_findings = {
        f["finding"] for f in evaluate_summary_consistency(green_below, 69.82, False, "2026-08-28T00:00:00Z")
    }
    checks.append({
        "check": "self: summary GREEN below floor blocked",
        "pass": "SUMMARY_GREEN_BELOW_FLOOR" in green_findings,
    })
    # bd-kx70h: IFC-refusal census tripwire counts only marked reasons.
    tripwire_sample = {
        "failing_tests_tracking": [
            {"test_id": "tc::a::0001", "reason": "lowering: unauthorized flow detected at op 3"},
            {"test_id": "tc::b::0002", "reason": "output mismatch vs bun reference"},
        ]
    }
    checks.append({
        "check": "self: IFC refusal census counts marked reasons only",
        "pass": count_ifc_refusals(tripwire_sample) == 1
        and len(check_ifc_regression(tripwire_sample, max_allowed=0)) == 1
        and check_ifc_regression(tripwire_sample, max_allowed=1)[0]["pass"],
    })
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        beads_file = Path(td) / "issues.jsonl"
        beads_file.write_text(
            "\n".join([
                json.dumps({"id": "bd-open-owner", "status": "open"}),
                json.dumps({"id": "bd-closed-owner", "status": "closed"}),
            ]) + "\n",
            encoding="utf-8",
        )
        ok_owner = check_tracking_bead_ownership(
            {"failing_tests_tracking": [{"test_id": "tc::demo::1", "investigation_bead_id": "bd-open-owner"}]},
            beads_file,
        )
        missing_owner = check_tracking_bead_ownership(
            {"failing_tests_tracking": [{"test_id": "tc::url::0024", "investigation_bead_id": "bd-4awsz"}]},
            beads_file,
        )
        closed_owner = check_tracking_bead_ownership(
            {"failing_tests_tracking": [{"test_id": "tc::demo::2", "investigation_bead_id": "bd-closed-owner"}]},
            beads_file,
        )
        checks.append({
            "check": "self: tracking bead ownership rejects missing and closed beads",
            "pass": (
                ok_owner[0]["pass"]
                and not missing_owner[0]["pass"]
                and "bd-4awsz(missing)" in missing_owner[0]["detail"]
                and not closed_owner[0]["pass"]
                and "bd-closed-owner(closed)" in closed_owner[0]["detail"]
            ),
        })
    return all(c["pass"] for c in checks), checks


def main() -> int:
    configure_test_logging("check_compatibility_corpus_pass_gate")
    parser = argparse.ArgumentParser(description=TITLE)
    parser.add_argument("--json", action="store_true", help="emit JSON output")
    parser.add_argument("--self-test", action="store_true", help="run internal checks")
    parser.add_argument(
        "--report",
        type=Path,
        default=REPORT,
        help="compatibility corpus report to validate",
    )
    parser.add_argument("--summary", type=Path,
                        help="also validate a charter summary bound to --report; canonical report always checks its canonical summary")
    parser.add_argument(
        "--min-cases",
        type=int,
        default=DEFAULT_MIN_CASES,
        help="minimum required per-test result count",
    )
    parser.add_argument(
        "--verify-beads-jsonl",
        type=Path,
        default=None,
        help="verify every failing_tests_tracking bead exists and is non-closed in this issues.jsonl",
    )
    args = parser.parse_args()
    if args.min_cases <= 0:
        parser.error("--min-cases must be greater than zero")

    if args.self_test:
        ok, checks = self_test()
        result = {
            "self_test_passed": ok,
            "checks_total": len(checks),
            "checks_passing": sum(1 for c in checks if c["pass"]),
            "checks_failing": sum(1 for c in checks if not c["pass"]),
        }
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print("PASS" if ok else "FAIL")
            for check in checks:
                status = "PASS" if check["pass"] else "FAIL"
                print(f"[{status}] {check['check']}")
        return 0 if ok else 1

    result = run_checks(args.report, args.min_cases, args.summary, args.verify_beads_jsonl)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        verdict = result["verdict"]
        summary = result["summary"]
        print(f"{verdict}: {result['title']} ({summary['passing']}/{summary['total']} checks passed)")
        for check in result["checks"]:
            status = "PASS" if check["pass"] else "FAIL"
            print(f"[{status}] {check['check']}: {check['detail']}")
    return 0 if result["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
