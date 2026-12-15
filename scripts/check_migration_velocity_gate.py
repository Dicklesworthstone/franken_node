#!/usr/bin/env python3
"""Verify the LIVE migration-velocity gate (CLAIM-002, >= 3x throughput).

Subject: the signed, live-measured pair
  artifacts/migration/throughput_delta.json          (signed summary)
  artifacts/migration/throughput_delta_evidence.json (measurement census)
produced by scripts/emit_migration_throughput_delta.py from real
`franken-node migrate audit/rewrite/validate` invocations against the frozen
cohort of checked-in fixtures plus the holdout fixture.

This gate is an INDEPENDENT verifier: it reimplements the canonicalization,
Ed25519 verification, corpus digest, median/basis-point math, and the
splitmix64 bootstrap rather than importing them from the producer, so a green
run is two implementations agreeing. It fails closed when:

* the artifacts are missing, malformed, or carry floats;
* the Ed25519 signature does not verify under the pinned throughput harness
  key (or an operator anchor);
* any census entry's declared medians/ratio disagree with its recorded runs;
* the pooled medians, velocity ratio, or bootstrap CI disagree with the
  census;
* the corpus digest does not commit to the census;
* the frozen fixture inputs no longer match the digests recorded at
  measurement time;
* the holdout contract (exactly one holdout fixture) is violated;
* any constructed Feb 2026 archetype ID (bd-3agp's fictional
  ``cohort-*-001`` cohort) appears in the cohort;
* overall or holdout velocity is below 3.0x, or the CI95 lower bound is at most 1x;
* equal postimages and expected command exits are missing from any timed pair.

The constructed Feb 2026 report (artifacts/13/migration_velocity_report.json)
is NOT evidence and is no longer read by this gate (bd-reality-20260820-w0fc6.2).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402

SUMMARY = ROOT / "artifacts" / "migration" / "throughput_delta.json"
EVIDENCE = ROOT / "artifacts" / "migration" / "throughput_delta_evidence.json"
PAIRED_STUDY = ROOT / "artifacts" / "migration" / "paired_safe_production_study.json"

# Byte-compatibility constants — MUST match
# sdk/verifier/src/migration_throughput.rs and the emitter.
MIGTP_SCHEMA = "franken-node/migration-throughput/v1"
MIGTP_EVIDENCE_SCHEMA = "franken-node/migration-throughput-evidence/v1"
MIGSP_SCHEMA = "franken-node/migration-safe-production-study/v1"
MIGTP_SIGNATURE_ALGORITHM = "ed25519"
MIGTP_HARNESS_KEY_ID = "franken-node-migration-throughput-harness-v1"
MIGTP_SIGNATURE_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-signature:v1:"
MIGTP_EVIDENCE_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-evidence:v1:"
MIGTP_CORPUS_DOMAIN = b"frankenengine-verifier-sdk:migration-throughput-corpus:v1:"
MIGSP_SIGNATURE_DOMAIN = b"frankenengine-verifier-sdk:migration-safe-production-study:v1:"
MIGSP_PROTOCOL_DOMAIN = b"frankenengine-verifier-sdk:migration-safe-production-protocol:v1:"
MIGTP_SEED_PREIMAGE = b"frankenengine-verifier-sdk:migration-throughput-harness-key:v1"
SHA256_PREFIX = "sha256:"
REQUIRED_VELOCITY_RATIO_BP = 30_000
REQUIRED_HOLDOUT_RATIO_BP = 30_000
REQUIRED_CONFIDENCE_DELTA_BP = 2_000
REQUIRED_TOOLED_CONFIDENCE_BP = 8_000
MASK64 = (1 << 64) - 1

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
MIGSP_STAGE_STATUSES = {
    "passed",
    "failed",
    "refused",
    "timed_out",
    "skipped",
    "not_applicable",
}
_UNREDACTED_PRIVATE_RE = re.compile(
    r"(?:/(?:home|Users|data/tmp|tmp|var/folders)/[^\s'\",}\]]+|(?i:\b(?:bearer\s+[A-Za-z0-9._\-+/=]+|token=[A-Za-z0-9._\-+/=]+|secret=[A-Za-z0-9._\-+/=]+)))"
)
_ANON_OP_RE = re.compile(r"^anon:[0-9a-f]{16}$")

EVENT_CODES = {
    "MTP-001",
    "MTP-002",
    "MTP-003",
    "MTP-004",
}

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

CHECKS: list[dict[str, Any]] = []
EVENTS: list[dict[str, Any]] = []


def _check(name: str, passed: bool, detail: str = "") -> bool:
    entry = {
        "check": name,
        "pass": bool(passed),
        "detail": detail or ("found" if passed else "NOT FOUND"),
    }
    CHECKS.append(entry)
    return bool(passed)


def _event(code: str, trace_id: str, message: str) -> None:
    EVENTS.append({"event_code": code, "trace_id": trace_id, "message": message})


def _trace_id(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# Independent verification primitives
# --------------------------------------------------------------------------- #
def _reject_floats(value: Any, path: str = "$") -> str | None:
    if isinstance(value, float):
        return path
    if isinstance(value, list):
        for index, item in enumerate(value):
            hit = _reject_floats(item, f"{path}[{index}]")
            if hit:
                return hit
    elif isinstance(value, dict):
        for key, item in value.items():
            hit = _reject_floats(item, f"{path}.{key}")
            if hit:
                return hit
    return None


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _sha256_prefixed(domain: bytes, payload: bytes) -> str:
    hasher = hashlib.sha256()
    hasher.update(domain)
    hasher.update(len(payload).to_bytes(8, "little"))
    hasher.update(payload)
    return SHA256_PREFIX + hasher.hexdigest()


def _corpus_digest(pairs: list) -> str:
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


def _signature_message(canonical_unsigned: bytes) -> bytes:
    return (
        MIGTP_SIGNATURE_DOMAIN
        + len(canonical_unsigned).to_bytes(8, "little")
        + canonical_unsigned
    )


def _harness_keys():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = hashlib.sha256(MIGTP_SEED_PREIMAGE).digest()
    private = Ed25519PrivateKey.from_private_bytes(seed)
    public_hex = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return private, public_hex


def _verify_signature(unsigned: dict, signature: dict, private, public_hex: str) -> tuple[bool, str]:
    import hmac

    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if signature.get("algorithm") != MIGTP_SIGNATURE_ALGORITHM:
        return False, "algorithm"
    if signature.get("signer_key_id") != MIGTP_HARNESS_KEY_ID:
        return False, "key id"
    embedded = str(signature.get("signer_public_key_hex", ""))
    if not hmac.compare_digest(embedded, public_hex):
        return False, "signer key mismatch"
    message = _signature_message(_canonical_bytes(unsigned))
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(embedded)).verify(
            bytes.fromhex(str(signature.get("signature_hex", ""))), message
        )
    except (InvalidSignature, ValueError):
        return False, "signature invalid"
    return True, "ok"


def _median_int(values: list) -> int:
    ordered = sorted(values)
    if not ordered:
        raise ValueError("median of empty list")
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) // 2


def _ratio_bp(numerator_ms: int, denominator_ms: int) -> int:
    if numerator_ms < 0 or denominator_ms <= 0:
        raise ValueError("ratio requires positive denominator")
    return (numerator_ms * 10_000 + denominator_ms // 2) // denominator_ms


def _splitmix64(state: int) -> tuple:
    state = (state + 0x9E3779B97F4A7C15) & MASK64
    z = state
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & MASK64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & MASK64
    return state, z ^ (z >> 31)


def _bootstrap_ci_bp(pairs: list, resamples: int, seed: int) -> dict:
    n = len(pairs)
    if n == 0 or resamples <= 0:
        raise ValueError("bootstrap requires samples")
    state = seed & MASK64
    ratios: list[int] = []
    for _ in range(resamples):
        tool_sample: list[int] = []
        baseline_sample: list[int] = []
        for _ in range(n):
            state, out = _splitmix64(state)
            index = out % n
            tool_sample.append(pairs[index][0])
            baseline_sample.append(pairs[index][1])
        tool_med = _median_int(tool_sample)
        if tool_med == 0:
            continue
        ratios.append(_ratio_bp(_median_int(baseline_sample), tool_med))
    if not ratios:
        raise ValueError("bootstrap produced no usable resamples")
    ratios.sort()
    lo = len(ratios) // 40
    hi = len(ratios) - 1 - lo
    return {
        "resamples": resamples,
        "seed": seed,
        "ci95_low_bp": ratios[lo],
        "ci95_high_bp": ratios[hi],
    }


# --------------------------------------------------------------------------- #
# Checks
# --------------------------------------------------------------------------- #
def _strict_ints(text: str) -> Any:
    def no_float(raw: str) -> Any:
        raise ValueError(f"float value in signed payload: {raw}")

    return json.loads(text, parse_float=no_float, parse_constant=no_float)


def _rewrite_outputs_match(entry: dict) -> bool:
    runs = entry.get("runs", [])
    outcome = entry.get("expected_validate")
    if not runs or outcome not in ("pass", "fail_static_lockfile_missing", "fail_risky_script"):
        return False
    expected = [0, 0, int(outcome != "pass")]
    digest = runs[0].get("tool_tree_sha256")
    return (
        isinstance(digest, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is not None
        and all(
            run.get("tool_tree_sha256") == run.get("baseline_tree_sha256") == digest
            and all(
                codes == expected and all(type(code) is int for code in codes)
                for codes in (run.get("tool_exit_codes"), run.get("baseline_exit_codes"))
            )
            for run in runs
        )
    )


def run_checks(summary_path: Path = SUMMARY, evidence_path: Path = EVIDENCE) -> dict:
    CHECKS.clear()
    EVENTS.clear()

    _check("file: signed summary", summary_path.is_file(), _rel(summary_path))
    _check("file: evidence census", evidence_path.is_file(), _rel(evidence_path))
    if not (summary_path.is_file() and evidence_path.is_file()):
        return _verdict(
            "FAIL",
            "MTP-004",
            "throughput_delta artifacts missing; run "
            "scripts/emit_migration_throughput_delta.py to measure live",
        )

    try:
        summary = _strict_ints(summary_path.read_text(encoding="utf-8"))
        evidence = _strict_ints(evidence_path.read_text(encoding="utf-8"))
    except (ValueError, json.JSONDecodeError) as exc:
        return _verdict("FAIL", "MTP-004", f"artifact parse/float rejection: {exc}")

    if not (
        _check("summary is object", isinstance(summary, dict))
        and _check("evidence is object", isinstance(evidence, dict))
    ):
        return _verdict("FAIL", "MTP-004", "artifact roots must be objects")
    _check("summary schema", summary.get("schema_version") == MIGTP_SCHEMA)
    _check("evidence schema", evidence.get("schema_version") == MIGTP_EVIDENCE_SCHEMA)

    # Signature over the canonical unsigned payload.
    unsigned = {key: value for key, value in summary.items() if key != "signature"}
    private, public_hex = _harness_keys()
    signature_ok, signature_detail = _verify_signature(
        unsigned, summary.get("signature", {}), private, public_hex
    )
    _check("ed25519 signature under harness anchor", signature_ok, signature_detail)

    # Census structure + per-fixture recompute.
    fixtures = evidence.get("fixtures")
    if not _check("census fixtures list", isinstance(fixtures, list) and len(fixtures) > 0):
        return _verdict("FAIL", "MTP-004", "census fixtures missing or empty")

    exact_trees = "rewrite-tree-sha256/v1" in str(summary.get("protocol", ""))
    trees_match = all(_rewrite_outputs_match(entry) for entry in fixtures)
    _check(
        "matching rewritten trees and expected stage exits on every run",
        exact_trees and trees_match,
        "verified" if exact_trees and trees_match else "missing or unequal rewrite evidence",
    )
    corpus_pairs: list = []
    pooled: list = []
    per_fixture_ok = True
    fixture_ids: list = []
    holdout_ids: list = []
    for entry in fixtures:
        fixture_id = str(entry.get("fixture_id", ""))
        fixture_ids.append(fixture_id)
        if entry.get("role") == "holdout":
            holdout_ids.append(fixture_id)
        runs = entry.get("runs", [])
        tool_values = [int(run.get("tool_ms", 0)) for run in runs]
        baseline_values = [int(run.get("baseline_ms", 0)) for run in runs]
        entry_ok = len(runs) > 0
        if entry_ok:
            tool_median = _median_int(tool_values)
            baseline_median = _median_int(baseline_values)
            ratio = _ratio_bp(baseline_median, tool_median)
            entry_ok = (
                tool_median == int(entry.get("tool_median_ms", -1))
                and baseline_median == int(entry.get("baseline_median_ms", -1))
                and ratio == int(entry.get("ratio_bp", -1))
            )
            pooled.extend((tool, base) for tool, base in zip(tool_values, baseline_values))
        corpus_pairs.append((fixture_id, _sha256_prefixed(MIGTP_EVIDENCE_DOMAIN, _canonical_bytes(entry))))
        per_fixture_ok = per_fixture_ok and entry_ok
    _check(
        "per-fixture medians/ratios recompute from runs",
        per_fixture_ok,
        "" if per_fixture_ok else "declared aggregates disagree with recorded runs",
    )

    # Frozen-input binding: recorded digests must still match the tree.
    frozen_ok, frozen_detail = _check_frozen_inputs(fixtures)
    _check("frozen fixture inputs match recorded digests", frozen_ok, frozen_detail)

    # Corpus digest.
    declared_corpus = str(summary.get("corpus_digest", ""))
    recomputed_corpus = _corpus_digest(corpus_pairs)
    _check("corpus digest commits to census", declared_corpus == recomputed_corpus)

    # Fixture-set + holdout + constructed-ID contracts.
    declared_ids = sorted(
        [str(item) for item in summary.get("fixture_ids_cohort", [])]
        + [str(item) for item in summary.get("fixture_ids_holdout", [])]
    )
    _check("delta fixture ids match census", declared_ids == sorted(fixture_ids))
    _check("exactly one holdout fixture", len(holdout_ids) == 1, f"holdouts={holdout_ids}")
    constructed_hits = sorted(set(fixture_ids) & CONSTRUCTED_COHORT_IDS)
    _check(
        "constructed Feb 2026 archetype cohort rejected (bd-reality-20260820-w0fc6.2)",
        not constructed_hits,
        "constructed ids: " + ",".join(constructed_hits) if constructed_hits else "ok",
    )

    # Pooled aggregates + bootstrap.
    pooled_tool = _median_int([pair[0] for pair in pooled])
    pooled_baseline = _median_int([pair[1] for pair in pooled])
    recomputed_ratio = _ratio_bp(pooled_baseline, pooled_tool)
    _check("pooled medians recompute", pooled_tool == int(summary.get("median_tool_ms", -1)) and pooled_baseline == int(summary.get("median_baseline_ms", -1)))
    _check(
        "velocity ratio recomputes from census",
        recomputed_ratio == int(summary.get("velocity_ratio_bp", -1)),
        f"declared={summary.get('velocity_ratio_bp')}, recomputed={recomputed_ratio}",
    )
    ci_low_bp = 0
    try:
        ci = summary.get("bootstrap_ci95", {})
        recomputed_ci = _bootstrap_ci_bp(
            pooled, int(ci.get("resamples", 0)), int(ci.get("seed", 0))
        )
        ci_low_bp = recomputed_ci["ci95_low_bp"]
        ci_ok = (
            recomputed_ci["ci95_low_bp"] == int(ci.get("ci95_low_bp", -1))
            and recomputed_ci["ci95_high_bp"] == int(ci.get("ci95_high_bp", -1))
        )
        _check("bootstrap CI95 recomputes deterministically", ci_ok)
    except ValueError as exc:
        _check("bootstrap CI95 recomputes deterministically", False, str(exc))

    # Threshold + holdout ratio.
    required = int(summary.get("required_velocity_ratio_bp", 0))
    threshold_ok = _check(
        "required ratio pinned at 3x",
        required == REQUIRED_VELOCITY_RATIO_BP,
        f"required={required}",
    )
    ratio_ok = _check(
        "velocity threshold >= 3x",
        recomputed_ratio >= required,
        f"ratio_bp={recomputed_ratio}, required_bp={required}",
    )
    holdout_entry = next((entry for entry in fixtures if entry.get("role") == "holdout"), None)
    holdout_ratio = int(holdout_entry.get("ratio_bp", 0)) if holdout_entry else 0
    holdout_ok = _check(
        "holdout ratio matches census",
        bool(holdout_entry)
        and int(summary.get("holdout_ratio_bp", -1)) == int(holdout_entry.get("ratio_bp", -2)),
    )
    qualifies = _check(
        "holdout >= 3x and CI95 lower bound > 1x",
        holdout_ratio >= REQUIRED_HOLDOUT_RATIO_BP and ci_low_bp > 10_000,
        f"holdout_ratio_bp={holdout_ratio}, ci95_low_bp={ci_low_bp}",
    )
    _check(
        "measured runs recorded",
        all(len(entry.get("runs", [])) == int(summary.get("measured_runs", -1)) for entry in fixtures),
    )
    _check("protocol documented", bool(str(summary.get("protocol", "")).strip()))

    trace = str(summary.get("corpus_digest", ""))[:16] or _trace_id(summary)
    _event("MTP-001", trace, f"Live velocity metrics recomputed (ratio_bp={recomputed_ratio}).")
    if ratio_ok and threshold_ok and qualifies and all(c["pass"] for c in CHECKS):
        _event("MTP-002", trace, "Velocity and confidence thresholds met.")
    else:
        _event("MTP-003", trace, "Velocity, confidence or evidence checks failed.")
    if signature_ok and frozen_ok and holdout_ok:
        _event("MTP-004", trace, "Signature, frozen-input, and holdout contracts verified.")
    else:
        _event("MTP-004", trace, "Signature/frozen-input/holdout contract violation detected.")

    computed = {
        "overall_velocity_ratio": recomputed_ratio / 10_000.0,
        "required_velocity_ratio": required / 10_000.0,
        "ratio_bp": recomputed_ratio,
        "required_ratio_bp": required,
        "holdout_ratio_bp": holdout_ratio,
        "ci95_low_bp": ci_low_bp,
        "rewrite_tree_parity_verified": (
            exact_trees and trees_match and signature_ok and declared_corpus == recomputed_corpus
        ),
    }
    return _verdict("PASS" if all(c["pass"] for c in CHECKS) else "FAIL", "", "", computed=computed)


def _check_frozen_inputs(fixtures: list) -> tuple[bool, str]:
    mismatches: list[str] = []
    for entry in fixtures:
        for item in entry.get("input_files", []):
            path = ROOT / str(item.get("path", ""))
            expected = str(item.get("sha256", ""))
            if not path.is_file():
                mismatches.append(f"missing:{item.get('path')}")
                continue
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != expected:
                mismatches.append(f"drift:{item.get('path')}")
    return (not mismatches, "ok" if not mismatches else "; ".join(mismatches[:5]))


def _verdict(
    verdict: str,
    event_code: str,
    message: str,
    computed: dict | None = None,
) -> dict:
    if event_code:
        _event(event_code, "gate", message)
    total = len(CHECKS)
    passed = sum(1 for check in CHECKS if check["pass"])
    result = {
        "bead_id": "bd-reality-20260820-w0fc6.2",
        "title": "Live migration velocity gate (>= 3x, signed, census-recomputed)",
        "verdict": verdict,
        "total": total,
        "passed": passed,
        "failed": total - passed,
        "checks": CHECKS,
        "events": EVENTS,
    }
    if computed is not None:
        result["computed"] = computed
    return result


def _rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def self_test() -> bool:
    """Build a synthetic signed delta+census in memory and verify both the
    PASS path and two tamper paths using this gate's own primitives."""
    import tempfile

    private, public_hex = _harness_keys()

    def make_pair(ratio_tool: int, ratio_baseline: int) -> tuple[dict, dict]:
        tree = _sha256_prefixed(b"rewrite-tree-sha256/v1", _canonical_bytes({"dir": None}))
        runs = [
            {
                "run_index": index,
                "tool_ms": ratio_tool + index,
                "tool_commands_ms": [1, ratio_tool - 2, index + 1],
                "tool_exit_codes": [0, 0, 0],
                "tool_tree_sha256": tree,
                "baseline_ms": ratio_baseline + index,
                "baseline_commands_ms": [1, ratio_baseline - 2, index + 1],
                "baseline_exit_codes": [0, 0, 0],
                "baseline_tree_sha256": tree,
            }
            for index in range(5)
        ]
        tool_median = _median_int([run["tool_ms"] for run in runs])
        baseline_median = _median_int([run["baseline_ms"] for run in runs])
        entry = {
            "fixture_id": "self-test-fixture",
            "role": "cohort",
            "source_path_rel": "unused",
            "input_files": [],
            "expected_validate": "pass",
            "runs": runs,
            "tool_median_ms": tool_median,
            "baseline_median_ms": baseline_median,
            "ratio_bp": _ratio_bp(baseline_median, tool_median),
        }
        holdout = dict(entry)
        holdout["fixture_id"] = "self-test-holdout"
        holdout["role"] = "holdout"
        fixtures = [entry, holdout]
        pairs = [(run["tool_ms"], run["baseline_ms"]) for fixture in fixtures for run in fixture["runs"]]
        pooled_tool = _median_int([pair[0] for pair in pairs])
        pooled_baseline = _median_int([pair[1] for pair in pairs])
        unsigned = {
            "schema_version": MIGTP_SCHEMA,
            "generated_at": "1970-01-01T00:00:00Z",
            "protocol": "self-test rewrite-tree-sha256/v1",
            "required_velocity_ratio_bp": REQUIRED_VELOCITY_RATIO_BP,
            "velocity_ratio_bp": _ratio_bp(pooled_baseline, pooled_tool),
            "median_baseline_ms": pooled_baseline,
            "median_tool_ms": pooled_tool,
            "bootstrap_ci95": _bootstrap_ci_bp(pairs, 2000, 42),
            "holdout_ratio_bp": holdout["ratio_bp"],
            "fixture_ids_cohort": ["self-test-fixture"],
            "fixture_ids_holdout": ["self-test-holdout"],
            "warmup_runs": 1,
            "measured_runs": 5,
            "corpus_digest": _corpus_digest(
                [
                    (fixture["fixture_id"], _sha256_prefixed(MIGTP_EVIDENCE_DOMAIN, _canonical_bytes(fixture)))
                    for fixture in fixtures
                ]
            ),
        }
        message = _signature_message(_canonical_bytes(unsigned))
        unsigned["signature"] = {
            "algorithm": MIGTP_SIGNATURE_ALGORITHM,
            "signer_key_id": MIGTP_HARNESS_KEY_ID,
            "signer_public_key_hex": public_hex,
            "signature_hex": private.sign(message).hex(),
        }
        evidence = {
            "schema_version": MIGTP_EVIDENCE_SCHEMA,
            "generated_at": "1970-01-01T00:00:00Z",
            "protocol": "self-test rewrite-tree-sha256/v1",
            "fixtures": fixtures,
        }
        return unsigned, evidence

    with tempfile.TemporaryDirectory(prefix="migtp-gate-self-test-") as tmp:
        root = Path(tmp)
        summary_path = root / "delta.json"
        evidence_path = root / "evidence.json"

        # PASS path: 3.5x synthetic measurement.
        summary, evidence = make_pair(ratio_tool=100, ratio_baseline=350)
        summary_path.write_text(json.dumps(summary))
        evidence_path.write_text(json.dumps(evidence))
        if run_checks(summary_path, evidence_path)["verdict"] != "PASS":
            return False

        # Tamper 1: below-threshold measurement must FAIL.
        summary, evidence = make_pair(ratio_tool=100, ratio_baseline=250)
        summary_path.write_text(json.dumps(summary))
        evidence_path.write_text(json.dumps(evidence))
        if run_checks(summary_path, evidence_path)["verdict"] != "FAIL":
            return False

        # Tamper 2: flipped signed value must FAIL the signature check.
        summary, evidence = make_pair(ratio_tool=100, ratio_baseline=350)
        summary["velocity_ratio_bp"] = summary["velocity_ratio_bp"] + 1
        summary_path.write_text(json.dumps(summary))
        evidence_path.write_text(json.dumps(evidence))
        result = run_checks(summary_path, evidence_path)
        if result["verdict"] != "FAIL":
            return False
        signature_check = next(
            (check for check in result["checks"] if "signature" in check["check"]), None
        )
        if signature_check is None or signature_check["pass"]:
            return False

        # Tamper 3: float in the signed payload must FAIL.
        summary, evidence = make_pair(ratio_tool=100, ratio_baseline=350)
        summary["velocity_ratio_bp"] = 3.5
        summary_path.write_text(json.dumps(summary))
        evidence_path.write_text(json.dumps(evidence))
        if run_checks(summary_path, evidence_path)["verdict"] != "FAIL":
            return False

        # Tamper 4: constructed cohort ID must FAIL.
        summary, evidence = make_pair(ratio_tool=100, ratio_baseline=350)
        summary["fixture_ids_cohort"] = ["cohort-express-001"]
        summary["fixture_ids_holdout"] = ["self-test-holdout"]
        summary["corpus_digest"] = summary["corpus_digest"]
        evidence["fixtures"][0]["fixture_id"] = "cohort-express-001"
        summary_path.write_text(json.dumps(summary))
        evidence_path.write_text(json.dumps(evidence))
        if run_checks(summary_path, evidence_path)["verdict"] != "FAIL":
            return False

        # Paired safe-production study self-tests (bd-reality-20260923-26n9r.66)
        paired_path = root / "paired_study.json"
        good_study = _make_synthetic_paired_study(private, public_hex)
        paired_path.write_text(json.dumps(good_study))
        good_res = run_paired_study_checks(paired_path, check_frozen=False)
        if good_res["verdict"] != "PASS":
            return False

        # Missing confidence MUST fail closed.
        missing_conf = _make_synthetic_paired_study(private, public_hex, drop_confidence_idx=0)
        paired_path.write_text(json.dumps(missing_conf))
        if run_paired_study_checks(paired_path, check_frozen=False)["verdict"] != "FAIL":
            return False

        # Incomplete/censored tooled pair MUST fail closed.
        censored = _make_synthetic_paired_study(private, public_hex, censor_tooled_idx=1)
        paired_path.write_text(json.dumps(censored))
        if run_paired_study_checks(paired_path, check_frozen=False)["verdict"] != "FAIL":
            return False

        # Preview or state_promotion CANNOT qualify when actual_deployment required.
        promo_only = _make_synthetic_paired_study(
            private, public_hex, target_end_state="state_promotion", deployment_activated=False
        )
        paired_path.write_text(json.dumps(promo_only))
        if (
            run_paired_study_checks(
                paired_path, require_end_state="actual_deployment", check_frozen=False
            )["verdict"]
            != "FAIL"
        ):
            return False

        # Holdout below 3x MUST fail closed.
        low_holdout = _make_synthetic_paired_study(private, public_hex, holdout_baseline_ms=250)
        paired_path.write_text(json.dumps(low_holdout))
        if run_paired_study_checks(paired_path, check_frozen=False)["verdict"] != "FAIL":
            return False

    return True


# --------------------------------------------------------------------------- #
# Independent Paired Safe-Production Study Verifier (bd-reality-20260923-26n9r.66)
# Reimplemented independently (zero imports from emit_migration_throughput_delta).
# --------------------------------------------------------------------------- #
def _median_signed_int(values: list[int]) -> int:
    ordered = sorted(int(v) for v in values)
    if not ordered:
        raise ValueError("median of empty list")
    mid = len(ordered) // 2
    if len(ordered) % 2 == 1:
        return ordered[mid]
    return (ordered[mid - 1] + ordered[mid]) // 2


def _paired_order_for_project(order_seed: int, index: int) -> str:
    state = int(order_seed) & MASK64
    out = 0
    for _ in range(index + 1):
        state, out = _splitmix64(state)
    return "tooled_first" if (out & 1) == 0 else "baseline_first"


def _compute_arm_confidence_bp(stages: dict[str, Any], rollout_forced: bool = False) -> dict[str, int]:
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
    return {
        "trust_evidence_bp": trust_bp,
        "runtime_test_parity_bp": runtime_bp,
        "lockstep_parity_bp": lockstep_bp,
        "rollout_gate_bp": rollout_bp,
        "health_and_recovery_bp": health_and_recovery_bp,
        "total_bp": trust_bp + runtime_bp + lockstep_bp + rollout_bp + health_and_recovery_bp,
    }


def _determine_end_state_reached(
    stages: dict[str, Any],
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


def _classify_pair_censoring(
    tooled_arm: dict[str, Any],
    baseline_arm: dict[str, Any],
    target_end_state: str,
    pair_timeout_ms: int,
) -> dict[str, Any]:
    target_rank = MIGSP_END_STATE_RANK.get(target_end_state, 3)

    def arm_complete(arm: dict[str, Any], is_baseline: bool) -> bool:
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
        "tooled_effective_ms": t_eff,
        "baseline_effective_ms": b_eff,
        "pair_ratio_bp": _ratio_bp(b_eff, t_eff),
    }


def _paired_project_bootstrap_ci_bp(
    project_tuples: list[tuple[int, int, int]],
    resamples: int,
    seed: int,
) -> dict[str, int]:
    n = len(project_tuples)
    if n == 0 or resamples <= 0:
        raise ValueError("paired bootstrap requires projects and positive resamples")
    state = int(seed) & MASK64
    ratios: list[int] = []
    deltas: list[int] = []
    for _ in range(resamples):
        tool_draw: list[int] = []
        base_draw: list[int] = []
        delta_draw: list[int] = []
        for _ in range(n):
            state, out = _splitmix64(state)
            idx = out % n
            t_ms, b_ms, c_delta = project_tuples[idx]
            tool_draw.append(t_ms)
            base_draw.append(b_ms)
            delta_draw.append(c_delta)
        t_med = _median_int(tool_draw)
        b_med = _median_int(base_draw)
        if t_med > 0:
            ratios.append(_ratio_bp(b_med, t_med))
        deltas.append(_median_signed_int(delta_draw))
    if not ratios:
        raise ValueError("paired bootstrap produced no usable ratio resamples")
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


def _verify_paired_signature(unsigned: dict[str, Any], signature: dict[str, Any], public_hex: str) -> tuple[bool, str]:
    import hmac
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    if signature.get("algorithm") != MIGTP_SIGNATURE_ALGORITHM:
        return False, "algorithm"
    if signature.get("signer_key_id") != MIGTP_HARNESS_KEY_ID:
        return False, "key_id"
    embedded = str(signature.get("signer_public_key_hex", ""))
    if not hmac.compare_digest(embedded, public_hex):
        return False, "signer_key_mismatch"
    canonical = _canonical_bytes(unsigned)
    message = MIGSP_SIGNATURE_DOMAIN + len(canonical).to_bytes(8, "little") + canonical
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(embedded)).verify(
            bytes.fromhex(str(signature.get("signature_hex", ""))), message
        )
    except (InvalidSignature, ValueError):
        return False, "signature_invalid"
    return True, "ok"


def _parse_rfc3339_non_epoch(raw: Any) -> tuple[bool, str]:
    if not isinstance(raw, str) or not raw.strip():
        return False, "missing timestamp"
    text = raw.strip()
    if text.startswith("1970-01-01"):
        return False, "epoch_sentinel_forbidden"
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return False, f"invalid_rfc3339:{text}"
    if parsed.tzinfo is None:
        return False, "missing_timezone"
    return True, text


def classify_v1_vs_paired_decision(v1_pass: bool, paired_pass: bool) -> str:
    if v1_pass and paired_pass:
        return "both"
    if v1_pass and not paired_pass:
        return "old_only"
    if (not v1_pass) and paired_pass:
        return "new_only"
    return "neither"


def run_paired_study_checks(
    study_path: Path = PAIRED_STUDY,
    *,
    require_end_state: str = "actual_deployment",
    check_frozen: bool = True,
    jsonl_out: Path | None = None,
) -> dict[str, Any]:
    """Independent verification of complementary paired safe-production study."""
    local_checks: list[dict[str, Any]] = []
    local_events: list[dict[str, Any]] = []

    def add_check(name: str, passed: bool, detail: str = "") -> bool:
        local_checks.append(
            {
                "check": name,
                "pass": bool(passed),
                "detail": detail or ("ok" if passed else "failed"),
            }
        )
        return bool(passed)

    def finish(
        verdict: str,
        summary_block: dict[str, Any] | None = None,
        blockers: list[str] | None = None,
    ) -> dict[str, Any]:
        passed_n = sum(1 for c in local_checks if c["pass"])
        total_n = len(local_checks)
        return {
            "bead_id": "bd-reality-20260923-26n9r.66",
            "title": "Complementary paired time-to-safe-production & confidence verifier",
            "schema_version": MIGSP_SCHEMA,
            "verdict": verdict,
            "total": total_n,
            "passed": passed_n,
            "failed": total_n - passed_n,
            "checks": local_checks,
            "events": local_events,
            "blockers": blockers or [],
            "computed": summary_block or {},
        }

    add_check("file: paired safe-production study", study_path.is_file(), _rel(study_path))
    if not study_path.is_file():
        return finish("FAIL", blockers=["paired_study_missing"])

    raw_text = study_path.read_text(encoding="utf-8")
    try:
        study = _strict_ints(raw_text)
    except (ValueError, json.JSONDecodeError) as exc:
        add_check("strict integer-only JSON parse", False, str(exc))
        return finish("FAIL", blockers=["parse_or_float_error"])

    if not add_check("study root is object", isinstance(study, dict)):
        return finish("FAIL", blockers=["root_not_object"])

    add_check("paired study schema", study.get("schema_version") == MIGSP_SCHEMA, str(study.get("schema_version")))

    # Signature check
    unsigned = {k: v for k, v in study.items() if k != "signature"}
    _priv, public_hex = _harness_keys()
    sig_ok, sig_detail = _verify_paired_signature(unsigned, study.get("signature") or {}, public_hex)
    add_check("ed25519 signature over paired study", sig_ok, sig_detail)

    # Real RFC-3339 timestamp & binary provenance
    ts_ok, ts_detail = _parse_rfc3339_non_epoch(study.get("recorded_at_utc"))
    add_check("non-epoch RFC-3339 timestamp", ts_ok, ts_detail)

    prov = study.get("binary_provenance") or {}
    commit_str = str(prov.get("measured_at_commit", ""))
    sha_str = str(prov.get("sha256", ""))
    add_check(
        "binary provenance bound and clean commit",
        sha_str.startswith(SHA256_PREFIX) and len(sha_str) == 71 and bool(commit_str) and not commit_str.endswith("-dirty"),
        f"commit={commit_str or 'missing'} sha256={sha_str[:24]}",
    )

    # Privacy-safe redaction check
    op_id = str(study.get("operator_id", ""))
    private_hits = _UNREDACTED_PRIVATE_RE.findall(raw_text)
    add_check(
        "privacy-safe redaction (pseudonymous operator + no host paths/secrets)",
        bool(_ANON_OP_RE.match(op_id)) and len(private_hits) == 0,
        "ok" if (bool(_ANON_OP_RE.match(op_id)) and not private_hits) else f"operator={op_id} leaks={len(private_hits)}",
    )

    # Predeclaration verification
    predecl = study.get("predeclaration") or {}
    predecl_unsigned = {k: v for k, v in predecl.items() if k != "protocol_digest"}
    recomputed_proto = _sha256_prefixed(MIGSP_PROTOCOL_DOMAIN, _canonical_bytes(predecl_unsigned))
    add_check(
        "predeclaration protocol digest matches",
        str(predecl.get("protocol_digest", "")) == recomputed_proto,
        "ok" if str(predecl.get("protocol_digest", "")) == recomputed_proto else "protocol_digest_mismatch",
    )
    req_ratio = int(predecl.get("required_ratio_bp", 0))
    req_holdout = int(predecl.get("required_holdout_ratio_bp", 0))
    req_conf_delta = int(predecl.get("required_confidence_delta_bp", 0))
    req_tooled_conf = int(predecl.get("required_tooled_confidence_bp", 0))
    stop_conds = predecl.get("stop_conditions") or {}
    add_check(
        "predeclared bars unweakened (>=3x overall, >=3x holdout, >=2000bp conf delta, no early stop)",
        req_ratio >= REQUIRED_VELOCITY_RATIO_BP
        and req_holdout >= REQUIRED_HOLDOUT_RATIO_BP
        and req_conf_delta >= REQUIRED_CONFIDENCE_DELTA_BP
        and req_tooled_conf >= REQUIRED_TOOLED_CONFIDENCE_BP
        and stop_conds.get("early_stopping_on_favorable_ratio_forbidden") is True
        and stop_conds.get("retain_all_attempted_pairs") is True,
        f"ratio>={req_ratio}, holdout>={req_holdout}, delta>={req_conf_delta}",
    )

    target_end_state = str(predecl.get("target_end_state", ""))
    add_check(
        f"end-state tier meets required bar ({require_end_state})",
        MIGSP_END_STATE_RANK.get(target_end_state, 0) >= MIGSP_END_STATE_RANK.get(require_end_state, 3),
        f"target={target_end_state} required={require_end_state}",
    )

    pairs = study.get("attempted_pairs")
    if not add_check("attempted_pairs non-empty list", isinstance(pairs, list) and len(pairs) > 0):
        return finish("FAIL", blockers=["attempted_pairs_empty"])

    # Retention, uniqueness, holdout, constructed-ID checks
    predecl_ids = sorted(
        [str(x) for x in predecl.get("cohort_project_ids", [])]
        + [str(x) for x in predecl.get("holdout_project_ids", [])]
    )
    actual_ids = [str(p.get("project_id", "")) for p in pairs]
    add_check(
        "all predeclared pairs retained (no dropped pairs or duplicates)",
        len(actual_ids) == len(set(actual_ids)) and sorted(actual_ids) == predecl_ids,
        f"predeclared={len(predecl_ids)} actual={len(actual_ids)}",
    )
    holdout_pairs = [p for p in pairs if p.get("role") == "holdout"]
    add_check("at least one holdout project present", len(holdout_pairs) >= 1, f"holdouts={len(holdout_pairs)}")
    constructed_hits = sorted(set(actual_ids) & CONSTRUCTED_COHORT_IDS)
    add_check(
        "constructed cohort-*-001 IDs rejected",
        not constructed_hits,
        "ok" if not constructed_hits else ",".join(constructed_hits),
    )

    # Randomized order verification
    order_seed = int(predecl.get("order_seed", 0))
    order_matches = True
    seen_orders: set[str] = set()
    for pair in pairs:
        idx = int(pair.get("pair_index", -1))
        expected_ord = _paired_order_for_project(order_seed, idx)
        actual_ord = str(pair.get("execution_order", ""))
        seen_orders.add(actual_ord)
        if actual_ord != expected_ord:
            order_matches = False
    order_mixed = len(seen_orders) >= 2 if len(pairs) >= 4 else len(seen_orders) >= 1
    add_check(
        "randomized execution order verified (non-fixed)",
        order_matches and order_mixed,
        f"matches={order_matches} orders={sorted(seen_orders)}",
    )

    if check_frozen:
        frozen_ok, frozen_detail = _check_frozen_inputs(pairs)
        add_check("frozen project input digests match committed tree", frozen_ok, frozen_detail)

    # Per-pair independent recomputation of stages, confidence, end state, and censoring
    pair_timeout_ms = int(predecl.get("pair_timeout_ms", 300_000))
    stages_ok = True
    confidence_ok = True
    end_state_ok = True
    censoring_ok = True
    missing_confidence_pairs = 0
    incomplete_pairs = 0
    tooled_censored_pairs = 0
    baseline_censored_pairs = 0
    both_censored_pairs = 0
    project_tuples: list[tuple[int, int, int]] = []
    holdout_tuples: list[tuple[int, int, int]] = []
    tooled_conf_values: list[int] = []
    corpus_pairs: list[tuple[str, str]] = []
    jsonl_records: list[dict[str, Any]] = []

    for pair in pairs:
        pid = str(pair.get("project_id", ""))
        tooled = pair.get("tooled") or {}
        baseline = pair.get("baseline") or {}
        for arm_name, arm in (("tooled", tooled), ("baseline", baseline)):
            st_map = arm.get("stages")
            if not isinstance(st_map, dict):
                stages_ok = False
                continue
            sum_ms = 0
            for st_name in MIGSP_STAGES:
                entry = st_map.get(st_name)
                if not isinstance(entry, dict):
                    stages_ok = False
                    continue
                if entry.get("status") not in MIGSP_STAGE_STATUSES:
                    stages_ok = False
                dur = int(entry.get("duration_ms", -1))
                if dur < 0:
                    stages_ok = False
                sum_ms += max(0, dur)
            if sum_ms != int(arm.get("observed_total_ms", -1)):
                stages_ok = False

            recomp_end = _determine_end_state_reached(
                st_map,
                arm=arm_name,
                rollout_forced=bool(arm.get("rollout_forced", False)),
                deployment_activated=bool(arm.get("deployment_activated", False)),
            )
            if MIGSP_END_STATE_RANK.get(str(arm.get("end_state_reached", "none")), 0) > MIGSP_END_STATE_RANK.get(recomp_end, 0):
                end_state_ok = False

        t_conf_decl = tooled.get("confidence")
        b_conf_decl = baseline.get("confidence")
        if (
            not isinstance(t_conf_decl, dict)
            or not isinstance(b_conf_decl, dict)
            or t_conf_decl.get("total_bp") is None
            or b_conf_decl.get("total_bp") is None
        ):
            missing_confidence_pairs += 1
            confidence_ok = False
            conf_delta = -10_000
        else:
            t_recomp = _compute_arm_confidence_bp(
                tooled.get("stages") or {}, rollout_forced=bool(tooled.get("rollout_forced", False))
            )
            b_recomp = _compute_arm_confidence_bp(
                baseline.get("stages") or {}, rollout_forced=bool(baseline.get("rollout_forced", False))
            )
            if t_recomp != t_conf_decl or b_recomp != b_conf_decl:
                confidence_ok = False
            conf_delta = t_recomp["total_bp"] - b_recomp["total_bp"]
            if pair.get("confidence_delta_bp") != conf_delta:
                confidence_ok = False
            tooled_conf_values.append(t_recomp["total_bp"])

        censor_recomp = _classify_pair_censoring(tooled, baseline, target_end_state, pair_timeout_ms)
        if (
            pair.get("censoring") != censor_recomp["censoring"]
            or int(pair.get("tooled_effective_ms", -1)) != censor_recomp["tooled_effective_ms"]
            or int(pair.get("baseline_effective_ms", -1)) != censor_recomp["baseline_effective_ms"]
            or int(pair.get("pair_ratio_bp", -1)) != censor_recomp["pair_ratio_bp"]
        ):
            censoring_ok = False

        c_state = censor_recomp["censoring"]
        if c_state != "complete_both":
            incomplete_pairs += 1
            if c_state == "tooled_censored":
                tooled_censored_pairs += 1
            elif c_state == "baseline_censored":
                baseline_censored_pairs += 1
            elif c_state == "both_censored":
                both_censored_pairs += 1

        tup = (censor_recomp["tooled_effective_ms"], censor_recomp["baseline_effective_ms"], conf_delta)
        project_tuples.append(tup)
        if pair.get("role") == "holdout":
            holdout_tuples.append(tup)
        corpus_pairs.append((pid, _sha256_prefixed(MIGTP_EVIDENCE_DOMAIN, _canonical_bytes(pair))))
        jsonl_records.append(
            {
                "event_type": "verified_paired_project",
                "recorded_at_utc": study.get("recorded_at_utc"),
                "project_id": pid,
                "role": pair.get("role"),
                "execution_order": pair.get("execution_order"),
                "censoring": c_state,
                "tooled_end_state_reached": tooled.get("end_state_reached"),
                "baseline_end_state_reached": baseline.get("end_state_reached"),
                "tooled_effective_ms": censor_recomp["tooled_effective_ms"],
                "baseline_effective_ms": censor_recomp["baseline_effective_ms"],
                "pair_ratio_bp": censor_recomp["pair_ratio_bp"],
                "confidence_delta_bp": pair.get("confidence_delta_bp"),
                "binary_sha256": prov.get("sha256"),
                "operator_id": op_id,
            }
        )

    add_check("all 7 lifecycle stages valid and sum to observed_total_ms", stages_ok)
    add_check("end_state_reached matches stage/rollout/deployment evidence", end_state_ok)
    add_check(
        "independent confidence scores & deltas present and recompute",
        confidence_ok and missing_confidence_pairs == 0,
        f"missing={missing_confidence_pairs}",
    )
    add_check("right-censoring and effective timings recompute conservatively", censoring_ok)
    add_check(
        "zero incomplete or censored pairs",
        incomplete_pairs == 0,
        f"incomplete={incomplete_pairs} tooled_censored={tooled_censored_pairs} baseline_censored={baseline_censored_pairs} both_censored={both_censored_pairs}",
    )

    recomp_corpus = _corpus_digest(corpus_pairs)
    add_check("paired corpus digest commits to all attempted_pairs", str(study.get("corpus_digest", "")) == recomp_corpus)

    # Pooled & holdout recomputation + paired project cluster bootstrap
    med_tool = _median_int([t[0] for t in project_tuples])
    med_base = _median_int([t[1] for t in project_tuples])
    recomp_ratio = _ratio_bp(med_base, med_tool)
    recomp_holdout_ratio = (
        _ratio_bp(_median_int([t[1] for t in holdout_tuples]), _median_int([t[0] for t in holdout_tuples]))
        if holdout_tuples
        else 0
    )
    recomp_conf_delta = (
        _median_signed_int([t[2] for t in project_tuples]) if missing_confidence_pairs == 0 else None
    )
    recomp_holdout_conf_delta = (
        _median_signed_int([t[2] for t in holdout_tuples])
        if (holdout_tuples and missing_confidence_pairs == 0)
        else None
    )
    recomp_tooled_conf = (
        _median_int(tooled_conf_values) if (tooled_conf_values and missing_confidence_pairs == 0) else None
    )

    aggs = study.get("aggregates") or {}
    add_check(
        "overall and holdout ratios recompute from attempted_pairs",
        recomp_ratio == int(aggs.get("overall_ratio_bp", -1))
        and recomp_holdout_ratio == int(aggs.get("holdout_ratio_bp", -1))
        and med_tool == int(aggs.get("median_tooled_effective_ms", -1))
        and med_base == int(aggs.get("median_baseline_effective_ms", -1)),
        f"overall={recomp_ratio} holdout={recomp_holdout_ratio}",
    )
    add_check(
        "overall ratio >= 3x",
        recomp_ratio >= req_ratio,
        f"ratio_bp={recomp_ratio} required={req_ratio}",
    )
    add_check(
        "holdout ratio >= 3x",
        recomp_holdout_ratio >= req_holdout,
        f"holdout_ratio_bp={recomp_holdout_ratio} required={req_holdout}",
    )
    add_check(
        "confidence delta meets predeclared bar (overall & holdout)",
        recomp_conf_delta is not None
        and recomp_holdout_conf_delta is not None
        and recomp_tooled_conf is not None
        and recomp_conf_delta >= req_conf_delta
        and recomp_holdout_conf_delta >= req_conf_delta
        and recomp_tooled_conf >= req_tooled_conf,
        f"delta={recomp_conf_delta} holdout_delta={recomp_holdout_conf_delta} tooled={recomp_tooled_conf}",
    )

    boot_decl = aggs.get("paired_bootstrap_ci95") or {}
    try:
        recomp_boot = _paired_project_bootstrap_ci_bp(
            project_tuples,
            int(boot_decl.get("resamples", 0)),
            int(boot_decl.get("seed", 0)),
        )
        add_check("paired project cluster bootstrap CI95 recomputes", recomp_boot == boot_decl)
    except ValueError as exc:
        add_check("paired project cluster bootstrap CI95 recomputes", False, str(exc))

    all_passed = all(c["pass"] for c in local_checks)
    declared_verdict = str(study.get("qualification_verdict", ""))
    add_check(
        "declared qualification_verdict does not overclaim over recomputed blockers",
        not (declared_verdict == "PASS" and not all_passed),
        f"declared={declared_verdict} recomputed_pass={all_passed}",
    )

    final_pass = all(c["pass"] for c in local_checks)
    blockers = [c["check"] for c in local_checks if not c["pass"]]
    computed_summary = {
        "overall_ratio_bp": recomp_ratio,
        "overall_velocity_ratio": recomp_ratio / 10_000.0,
        "holdout_ratio_bp": recomp_holdout_ratio,
        "holdout_velocity_ratio": recomp_holdout_ratio / 10_000.0,
        "median_confidence_delta_bp": recomp_conf_delta,
        "holdout_confidence_delta_bp": recomp_holdout_conf_delta,
        "median_tooled_confidence_bp": recomp_tooled_conf,
        "attempted_pairs": len(pairs),
        "incomplete_pairs": incomplete_pairs,
        "missing_confidence_pairs": missing_confidence_pairs,
        "target_end_state": target_end_state,
        "require_end_state": require_end_state,
    }
    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        jsonl_records.append(
            {
                "event_type": "verified_paired_study_summary",
                "recorded_at_utc": study.get("recorded_at_utc"),
                "verdict": "PASS" if final_pass else "FAIL",
                "blockers": blockers,
                "computed": computed_summary,
                "operator_id": op_id,
            }
        )
        jsonl_out.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in jsonl_records) + "\n",
            encoding="utf-8",
        )

    return finish("PASS" if final_pass else "FAIL", summary_block=computed_summary, blockers=blockers)


def _make_synthetic_paired_study(
    private: Any,
    public_hex: str,
    *,
    target_end_state: str = "actual_deployment",
    deployment_activated: bool = True,
    drop_confidence_idx: int | None = None,
    censor_tooled_idx: int | None = None,
    holdout_baseline_ms: int = 360,
    order_seed: int = 2026121301,
) -> dict[str, Any]:
    projects = [
        {"project_id": "proj-alpha", "role": "cohort", "tool_ms": 100, "base_ms": 360},
        {"project_id": "proj-beta", "role": "cohort", "tool_ms": 110, "base_ms": 385},
        {"project_id": "proj-gamma", "role": "cohort", "tool_ms": 95, "base_ms": 340},
        {"project_id": "proj-delta", "role": "cohort", "tool_ms": 105, "base_ms": 370},
        {"project_id": "proj-holdout", "role": "holdout", "tool_ms": 100, "base_ms": holdout_baseline_ms},
    ]
    predecl_unsigned = {
        "target_end_state": target_end_state,
        "end_state_tiers": ["preview", "state_promotion", "actual_deployment"],
        "stages": list(MIGSP_STAGES),
        "cohort_project_ids": sorted(p["project_id"] for p in projects if p["role"] == "cohort"),
        "holdout_project_ids": ["proj-holdout"],
        "order_seed": order_seed,
        "bootstrap_resamples": 1000,
        "bootstrap_seed": 20261213,
        "stage_timeout_ms": 60_000,
        "pair_timeout_ms": 300_000,
        "required_ratio_bp": REQUIRED_VELOCITY_RATIO_BP,
        "required_holdout_ratio_bp": REQUIRED_HOLDOUT_RATIO_BP,
        "required_confidence_delta_bp": REQUIRED_CONFIDENCE_DELTA_BP,
        "required_tooled_confidence_bp": REQUIRED_TOOLED_CONFIDENCE_BP,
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
    predecl["protocol_digest"] = _sha256_prefixed(MIGSP_PROTOCOL_DOMAIN, _canonical_bytes(predecl_unsigned))

    pairs: list[dict[str, Any]] = []
    tuples: list[tuple[int, int, int]] = []
    holdout_tuples: list[tuple[int, int, int]] = []
    tooled_confs: list[int] = []
    for idx, proj in enumerate(projects):
        t_stages = {s: {"status": "passed", "duration_ms": 10, "exit_codes": [0]} for s in MIGSP_STAGES}
        t_stages["audit_rewrite"]["duration_ms"] = proj["tool_ms"] - 60
        b_stages = {s: {"status": "passed", "duration_ms": 50, "exit_codes": [0]} for s in MIGSP_STAGES}
        b_stages["lockstep_admission"] = {"status": "not_applicable", "duration_ms": 0, "exit_codes": []}
        b_stages["rollout"] = {"status": "not_applicable", "duration_ms": 0, "exit_codes": []}
        b_stages["audit_rewrite"]["duration_ms"] = proj["base_ms"] - 200
        b_rollout_forced = False
        t_refusals = 0
        if censor_tooled_idx == idx:
            t_stages["rollout"]["status"] = "refused"
            t_refusals = 1

        t_end = _determine_end_state_reached(
            t_stages, arm="tooled", rollout_forced=False, deployment_activated=deployment_activated
        )
        b_end = _determine_end_state_reached(
            b_stages, arm="baseline", rollout_forced=False, deployment_activated=deployment_activated
        )
        t_conf = None if drop_confidence_idx == idx else _compute_arm_confidence_bp(t_stages, rollout_forced=False)
        b_conf = _compute_arm_confidence_bp(b_stages, rollout_forced=b_rollout_forced)
        tooled_arm = {
            "arm": "tooled",
            "stages": t_stages,
            "observed_total_ms": sum(v["duration_ms"] for v in t_stages.values()),
            "end_state_reached": t_end,
            "rollout_forced": False,
            "deployment_activated": deployment_activated,
            "confidence": t_conf,
            "failed_transitions": [] if t_refusals == 0 else [{"stage": "rollout", "reason": "refused"}],
            "operator_effort": {
                "operator_steps": 7,
                "manual_interventions": 0,
                "refusal_count": t_refusals,
                "timeout_count": 0,
                "failed_transition_count": t_refusals,
            },
        }
        baseline_arm = {
            "arm": "baseline",
            "stages": b_stages,
            "observed_total_ms": sum(v["duration_ms"] for v in b_stages.values()),
            "end_state_reached": b_end,
            "rollout_forced": b_rollout_forced,
            "deployment_activated": deployment_activated,
            "confidence": b_conf,
            "failed_transitions": [],
            "operator_effort": {
                "operator_steps": 10,
                "manual_interventions": 4,
                "refusal_count": 0,
                "timeout_count": 0,
                "failed_transition_count": 0,
            },
        }
        censor = _classify_pair_censoring(tooled_arm, baseline_arm, target_end_state, 300_000)
        delta = None if t_conf is None else (t_conf["total_bp"] - b_conf["total_bp"])
        if t_conf is not None:
            tooled_confs.append(t_conf["total_bp"])
        pair_rec = {
            "project_id": proj["project_id"],
            "role": proj["role"],
            "source_path_rel": "unused",
            "input_files": [],
            "pair_index": idx,
            "execution_order": _paired_order_for_project(order_seed, idx),
            "tooled": tooled_arm,
            "baseline": baseline_arm,
            "censoring": censor["censoring"],
            "tooled_complete": censor["tooled_complete"],
            "baseline_complete": censor["baseline_complete"],
            "tooled_effective_ms": censor["tooled_effective_ms"],
            "baseline_effective_ms": censor["baseline_effective_ms"],
            "pair_ratio_bp": censor["pair_ratio_bp"],
            "confidence_delta_bp": delta,
        }
        pairs.append(pair_rec)
        tup = (censor["tooled_effective_ms"], censor["baseline_effective_ms"], delta if delta is not None else -10_000)
        tuples.append(tup)
        if proj["role"] == "holdout":
            holdout_tuples.append(tup)

    med_t = _median_int([t[0] for t in tuples])
    med_b = _median_int([t[1] for t in tuples])
    unsigned = {
        "schema_version": MIGSP_SCHEMA,
        "recorded_at_utc": "2026-12-13T18:00:00Z",
        "profile": "balanced",
        "operator_id": "anon:0123456789abcdef",
        "binary_provenance": {
            "sha256": "sha256:" + "a" * 64,
            "version": "franken-node 0.2.0",
            "measured_at_commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "baseline_runtime": {"name": "node", "version": "v26.3.0"},
        "predeclaration": predecl,
        "attempted_pairs": pairs,
        "counts": {
            "attempted_pairs": len(pairs),
            "completed_pairs": sum(1 for p in pairs if p["censoring"] == "complete_both"),
            "incomplete_pairs": sum(1 for p in pairs if p["censoring"] != "complete_both"),
            "tooled_censored_pairs": sum(1 for p in pairs if p["censoring"] == "tooled_censored"),
            "baseline_censored_pairs": sum(1 for p in pairs if p["censoring"] == "baseline_censored"),
            "both_censored_pairs": sum(1 for p in pairs if p["censoring"] == "both_censored"),
            "missing_confidence_pairs": 1 if drop_confidence_idx is not None else 0,
            "refused_pairs": 1 if censor_tooled_idx is not None else 0,
            "timeout_pairs": 0,
            "failed_transition_pairs": 1 if censor_tooled_idx is not None else 0,
        },
        "end_state_summary": {
            "target_end_state": target_end_state,
            "tooled_end_state_counts": {
                tier: sum(1 for p in pairs if p["tooled"]["end_state_reached"] == tier)
                for tier in MIGSP_END_STATE_TIERS
            },
            "preview_pairs": sum(1 for p in pairs if p["tooled"]["end_state_reached"] == "preview"),
            "state_promotion_pairs": sum(1 for p in pairs if p["tooled"]["end_state_reached"] == "state_promotion"),
            "actual_deployment_pairs": sum(1 for p in pairs if p["tooled"]["end_state_reached"] == "actual_deployment"),
        },
        "aggregates": {
            "median_tooled_effective_ms": med_t,
            "median_baseline_effective_ms": med_b,
            "overall_ratio_bp": _ratio_bp(med_b, med_t),
            "holdout_ratio_bp": _ratio_bp(_median_int([t[1] for t in holdout_tuples]), _median_int([t[0] for t in holdout_tuples])),
            "median_confidence_delta_bp": None if drop_confidence_idx is not None else _median_signed_int([t[2] for t in tuples]),
            "holdout_confidence_delta_bp": None if drop_confidence_idx is not None else _median_signed_int([t[2] for t in holdout_tuples]),
            "median_tooled_confidence_bp": None if drop_confidence_idx is not None else _median_int(tooled_confs),
            "paired_bootstrap_ci95": _paired_project_bootstrap_ci_bp(tuples, 1000, 20261213),
        },
        "corpus_digest": _corpus_digest(
            [(p["project_id"], _sha256_prefixed(MIGTP_EVIDENCE_DOMAIN, _canonical_bytes(p))) for p in pairs]
        ),
        "qualification_verdict": "PASS"
        if (
            drop_confidence_idx is None
            and censor_tooled_idx is None
            and target_end_state == "actual_deployment"
            and deployment_activated
            and holdout_baseline_ms >= 300
        )
        else "BLOCKED",
        "qualification_blockers": [],
    }
    canonical = _canonical_bytes(unsigned)
    msg = MIGSP_SIGNATURE_DOMAIN + len(canonical).to_bytes(8, "little") + canonical
    unsigned["signature"] = {
        "algorithm": MIGTP_SIGNATURE_ALGORITHM,
        "signer_key_id": MIGTP_HARNESS_KEY_ID,
        "signer_public_key_hex": public_hex,
        "signature_hex": private.sign(msg).hex(),
    }
    return unsigned


def main() -> int:
    configure_test_logging("check_migration_velocity_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test and exit.")
    parser.add_argument(
        "--throughput-summary", type=Path, help="Signed v1 summary from a live measurement."
    )
    parser.add_argument(
        "--throughput-evidence", type=Path, help="Matching v1 census for --throughput-summary."
    )
    parser.add_argument(
        "--paired-study",
        type=Path,
        default=None,
        help="Verify a complementary paired safe-production study JSON artifact.",
    )
    parser.add_argument(
        "--require-paired-study",
        action="store_true",
        help="Require both v1 static throughput gate AND paired safe-production study to pass.",
    )
    parser.add_argument(
        "--require-end-state",
        choices=("preview", "state_promotion", "actual_deployment"),
        default="actual_deployment",
        help="Required end-state tier when verifying paired study.",
    )
    parser.add_argument(
        "--no-frozen-check",
        action="store_true",
        help="Skip committed-tree frozen file checks when verifying synthetic or isolated studies.",
    )
    parser.add_argument(
        "--jsonl-out",
        type=Path,
        default=None,
        help="Optional output path for redacted per-project verification JSONL.",
    )
    args = parser.parse_args()
    if (args.throughput_summary is None) != (args.throughput_evidence is None):
        parser.error("--throughput-summary and --throughput-evidence must be supplied together")
    summary = args.throughput_summary or SUMMARY
    evidence = args.throughput_evidence or EVIDENCE

    if args.self_test:
        ok = self_test()
        payload = {"ok": ok, "self_test": "passed" if ok else "failed"}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(payload["self_test"])
        return 0 if ok else 1

    if args.paired_study is not None and not args.require_paired_study:
        paired_res = run_paired_study_checks(
            args.paired_study,
            require_end_state=args.require_end_state,
            check_frozen=not args.no_frozen_check,
            jsonl_out=args.jsonl_out,
        )
        v1_res = run_checks(summary, evidence)
        paired_res["decision_comparison"] = {
            "v1_verdict": v1_res["verdict"],
            "paired_verdict": paired_res["verdict"],
            "classification": classify_v1_vs_paired_decision(
                v1_res["verdict"] == "PASS", paired_res["verdict"] == "PASS"
            ),
        }
        if args.json:
            print(json.dumps(paired_res, indent=2))
        else:
            print(f"[{paired_res['verdict']}] {paired_res['title']}")
            print(
                f"passed={paired_res['passed']} failed={paired_res['failed']} "
                f"total={paired_res['total']} split={paired_res['decision_comparison']['classification']}"
            )
            for check in paired_res["checks"]:
                status = "PASS" if check["pass"] else "FAIL"
                print(f"- {status}: {check['check']} ({check['detail']})")
        return 0 if paired_res["verdict"] == "PASS" else 1

    result = run_checks(summary, evidence)
    study_target = args.paired_study or PAIRED_STUDY
    if study_target.is_file() or args.require_paired_study:
        paired_res = run_paired_study_checks(
            study_target,
            require_end_state=args.require_end_state,
            check_frozen=not args.no_frozen_check,
            jsonl_out=args.jsonl_out,
        )
        result["paired_safe_production_study"] = {
            "verdict": paired_res["verdict"],
            "passed": paired_res["passed"],
            "total": paired_res["total"],
            "blockers": paired_res["blockers"],
            "computed": paired_res["computed"],
            "decision_comparison": {
                "v1_verdict": result["verdict"],
                "paired_verdict": paired_res["verdict"],
                "classification": classify_v1_vs_paired_decision(
                    result["verdict"] == "PASS", paired_res["verdict"] == "PASS"
                ),
            },
        }
        if args.require_paired_study and paired_res["verdict"] != "PASS":
            result["verdict"] = "FAIL"

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"[{result['verdict']}] {result['title']}")
        print(f"passed={result['passed']} failed={result['failed']} total={result['total']}")
        for check in result["checks"]:
            status = "PASS" if check["pass"] else "FAIL"
            print(f"- {status}: {check['check']} ({check['detail']})")

    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
