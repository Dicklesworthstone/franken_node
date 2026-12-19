#!/usr/bin/env python3
"""
Dual-Oracle Completion Close-Condition Gate.

Enforces that L1 product oracle (10.2), L2 engine-boundary oracle (10.17),
and release-policy linkage are all GREEN before program completion is accepted.

Usage:
    python3 scripts/check_oracle_close_condition.py [--json] [--artifacts-dir DIR]

Exit codes:
    0 = PASS (all dimensions GREEN)
    1 = FAIL (one or more dimensions missing or not GREEN)
    2 = ERROR (malformed artifacts, parse error)
"""

import argparse
import hashlib
import hmac
import json
import re
import subprocess
import sys
import tempfile
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging

DEFAULT_ARTIFACTS_DIR = ROOT / "artifacts" / "oracle"
TEST262_REVISION = "d0c1b4555b03dd404873fd6422a4b5da00136500"
TEST262_MIN_LANGUAGE_CASES = 1000
# Mirrors the canonical Rust constants in
# crates/franken-node/src/schema_versions.rs (L1_PROOF_CARRYING_EFFECTS{,_V2}
# and L1_PROOF_CARRYING_ACCEPTANCE_SUBJECTS, acceptance invariant
# bd-f5b04.2.4). Update both sides together; the Rust conformance tests bind
# the subject list to the compat-gate contract layer.
L1_PROOF_EVIDENCE_SCHEMA = "franken-node/l1-proof-carrying-effects/v1"
L1_PROOF_EVIDENCE_SCHEMA_V2 = "franken-node/l1-proof-carrying-effects/v2"
REQUIRED_L1_PROOF_SUBJECTS = ("fs.read", "fs.write", "http.request")
# bd-ry7d1: the L1 lockstep-oracle verdict evidence block. Mirrors
# schema_versions::L1_LOCKSTEP_VERDICT_V1 and the re-derivation rules in
# ops/close_condition.rs::validate_l1_lockstep_verdict — update both sides
# together.
L1_LOCKSTEP_VERDICT_SCHEMA = "franken-node/l1-lockstep-verdict/v1"
# Mirrors runtime::nversion_oracle::SCHEMA_VERSION.
NVERSION_ORACLE_REPORT_SCHEMA = "nvo-v1.0"
DEFAULT_CLOSE_RECEIPT = DEFAULT_ARTIFACTS_DIR / "close_condition_receipt.json"
DEFAULT_DSR_RECEIPT = DEFAULT_ARTIFACTS_DIR / "dsr_release_receipt.json"
DEFAULT_L2_CASE_LOG_REF = "artifacts/compat/test262_language_slice_cases.jsonl"
MAX_L2_CASE_LOG_BYTES = 128 << 20
DEFAULT_SIBLINGS_TSV = ROOT / "packaging" / "source-siblings.tsv"
SOURCE_REVISION_SCHEMA = "franken-node/source-revision/v1"
DSR_RELEASE_RECEIPT_SCHEMA = "franken-node/dsr-release-receipt/v1"
DSR_RELEASE_LINKAGE_SOURCE = "dsr_authenticated_release_receipt"
HISTORICAL_GH_ACTIONS_SOURCE = "github_actions_release_certification_context"
HISTORICAL_GH_ACTIONS_NONQUALIFYING_SOURCE = "historical_github_actions_nonqualifying"
DEFAULT_DSR_REPOSITORY = "Dicklesworthstone/franken_node"
RELEASE_MIN_L1_CASES = 1000
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_CANONICAL_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_GITHUB_ACTIONS_RUN_URL_RE = re.compile(
    r"^https://github\.com/[^/\s]+/[^/\s]+/actions/runs/[0-9]+/attempts/[0-9]+$"
)
_CLOSE_RECEIPT_PREIMAGE_DOMAIN = b"close_condition_receipt_v1:"
_DSR_RELEASE_RECEIPT_PREIMAGE_DOMAIN = b"dsr_release_receipt_v1:"
_ORACLE_L1_CASE_DIGEST_DOMAIN = b"oracle_l1_case_observations_digest_v2:"
_ORACLE_L2_CASE_DIGEST_DOMAIN = b"oracle_l2_case_observations_digest_v1:"
_ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX = bytes.fromhex("302a300506032b6570032100")
_ARTIFACT_SIGNING_KEY_ID_DOMAIN = b"artifact_signing_keyid_v1:"

# ---------------------------------------------------------------------------
# v2 re-derivation (bd-qr5i2.3): the gate does not trust the declared summary.
# Everything below mirrors crates/franken-node/src/runtime/effect_receipt.rs
# byte for byte — canonical hash preimages (domain-separated, length-prefixed
# SHA-256), enum tags, chain genesis, per-receipt validation — so the Python
# CI gate independently re-derives chain integrity, receipt validity,
# subjects, and counts from the embedded receipt_chain_entries and fails
# closed on any declared↔derived mismatch, exactly like the Rust doctor gate
# (ops/close_condition.rs::validate_l1_proof_carrying_effects_v2). A
# cross-language parity pin lives in tests/test_check_oracle_close_condition.py
# and crates/franken-node/tests/doctor_close_condition_e2e.rs: both assert the
# same deterministic hash constants, so preimage drift breaks exactly one
# suite immediately.
# ---------------------------------------------------------------------------

_RECEIPT_HASH_DOMAIN = b"runtime_effect_receipt_canonical_v1:"
_CHAIN_HASH_DOMAIN = b"runtime_effect_receipt_chain_v1:"
_CHAIN_GENESIS = "sha256:" + "0" * 64
_EFFECT_RECEIPT_SCHEMA = "effect-receipt-v1.1"
_U64_MAX = (1 << 64) - 1

_EFFECT_KIND_TAGS = {
    "fs_read": 1,
    "fs_write": 2,
    "net_connect": 3,
    "http_request": 4,
    "spawn": 5,
    "module_resolve": 6,
}
# EffectKind::l1_acceptance_subject() — kinds outside the acceptance list map
# to no subject and never count as executed-subject evidence.
_EFFECT_KIND_SUBJECTS = {
    "fs_read": "fs.read",
    "fs_write": "fs.write",
    "http_request": "http.request",
}
_POLICY_OUTCOME_TAGS = {"allowed": 1, "denied": 2}
_FLOW_VERDICT_TAGS = {"label_clean": 1, "declassified": 2, "blocked": 3}


def _is_u64(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _U64_MAX


def _parse_str(receipt: dict, field: str) -> str:
    value = receipt.get(field)
    if not isinstance(value, str):
        raise ValueError(f"receipt field {field} must be a string")
    return value


def _parse_opt_str(receipt: dict, field: str):
    value = receipt.get(field)
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"receipt field {field} must be a string or null")
    return value


def _parse_content_hash(receipt: dict, field: str, optional: bool = False):
    """Mirror storage::cas::ContentHash::parse (serde boundary): sha256: +
    64 hex digits, normalized to lowercase."""
    value = receipt.get(field)
    if value is None and optional:
        return None
    if not isinstance(value, str) or not value.startswith("sha256:"):
        raise ValueError(f"receipt field {field} must be a canonical sha256:<hex> hash")
    digest = value[len("sha256:"):]
    if len(digest) != 64 or any(c not in "0123456789abcdefABCDEF" for c in digest):
        raise ValueError(f"receipt field {field} must be a canonical sha256:<hex> hash")
    return "sha256:" + digest.lower()


def _parse_chain_entries(entries_value) -> list[dict]:
    """Mirror serde_json::from_value::<Vec<EffectReceiptChainEntry>>: any
    missing/ill-typed field, unknown enum value, or malformed ContentHash
    makes the whole entry list unparseable (single fail-closed finding)."""
    if not isinstance(entries_value, list):
        raise ValueError("receipt_chain_entries must be an array")
    entries = []
    for position, raw in enumerate(entries_value):
        if not isinstance(raw, dict):
            raise ValueError(f"entry {position} must be an object")
        entry = {}
        for field in ("index",):
            if not _is_u64(raw.get(field)):
                raise ValueError(f"entry {position} field {field} must be a u64")
        entry["index"] = raw["index"]
        for field in ("prev_chain_hash", "receipt_hash", "chain_hash"):
            value = raw.get(field)
            if not isinstance(value, str):
                raise ValueError(f"entry {position} field {field} must be a string")
            entry[field] = value
        raw_receipt = raw.get("receipt")
        if not isinstance(raw_receipt, dict):
            raise ValueError(f"entry {position} receipt must be an object")
        receipt = {
            "schema_version": _parse_str(raw_receipt, "schema_version"),
            "trace_id": _parse_str(raw_receipt, "trace_id"),
            "input_lineage_hash": _parse_str(raw_receipt, "input_lineage_hash"),
            "output_lineage_hash": _parse_opt_str(raw_receipt, "output_lineage_hash"),
            "label_set_commitment": _parse_str(raw_receipt, "label_set_commitment"),
            "declassification_ref": _parse_opt_str(raw_receipt, "declassification_ref"),
            "pre_state_hash": _parse_content_hash(raw_receipt, "pre_state_hash"),
            "args_hash": _parse_content_hash(raw_receipt, "args_hash"),
            "result_hash": _parse_content_hash(raw_receipt, "result_hash", optional=True),
            "post_state_hash": _parse_content_hash(raw_receipt, "post_state_hash", optional=True),
        }
        if not _is_u64(raw_receipt.get("seq")):
            raise ValueError(f"entry {position} receipt seq must be a u64")
        receipt["seq"] = raw_receipt["seq"]
        if not _is_u64(raw_receipt.get("recorded_at_millis")):
            raise ValueError(f"entry {position} receipt recorded_at_millis must be a u64")
        receipt["recorded_at_millis"] = raw_receipt["recorded_at_millis"]
        effect_kind = raw_receipt.get("effect_kind")
        if effect_kind not in _EFFECT_KIND_TAGS:
            raise ValueError(f"entry {position} receipt effect_kind {effect_kind!r} is unknown")
        receipt["effect_kind"] = effect_kind
        flow_verdict = raw_receipt.get("flow_policy_verdict")
        if flow_verdict not in _FLOW_VERDICT_TAGS:
            raise ValueError(
                f"entry {position} receipt flow_policy_verdict {flow_verdict!r} is unknown"
            )
        receipt["flow_policy_verdict"] = flow_verdict
        outcome = raw_receipt.get("policy_outcome")
        if not isinstance(outcome, dict) or outcome.get("outcome") not in _POLICY_OUTCOME_TAGS:
            raise ValueError(f"entry {position} receipt policy_outcome is unknown")
        if outcome["outcome"] == "allowed":
            if not isinstance(outcome.get("capability_ref"), str):
                raise ValueError(f"entry {position} allowed outcome needs capability_ref")
            receipt["policy_outcome"] = {
                "outcome": "allowed",
                "capability_ref": outcome["capability_ref"],
            }
        else:
            if not isinstance(outcome.get("reason"), str):
                raise ValueError(f"entry {position} denied outcome needs reason")
            receipt["policy_outcome"] = {"outcome": "denied", "reason": outcome["reason"]}
        entry["receipt"] = receipt
        entries.append(entry)
    return entries


def _update_str(h, value: str) -> None:
    raw = value.encode("utf-8")
    h.update(len(raw).to_bytes(8, "little"))
    h.update(raw)


def _update_opt_str(h, value) -> None:
    if value is None:
        h.update(b"\x00")
    else:
        h.update(b"\x01")
        _update_str(h, value)


def receipt_hash(receipt: dict) -> str:
    """Canonical, domain-separated, length-prefixed receipt hash —
    byte-identical to EffectReceipt::receipt_hash."""
    h = hashlib.sha256()
    h.update(_RECEIPT_HASH_DOMAIN)
    _update_str(h, receipt["schema_version"])
    h.update(receipt["seq"].to_bytes(8, "little"))
    _update_str(h, receipt["trace_id"])
    h.update(bytes([_EFFECT_KIND_TAGS[receipt["effect_kind"]]]))
    outcome = receipt["policy_outcome"]
    h.update(bytes([_POLICY_OUTCOME_TAGS[outcome["outcome"]]]))
    if outcome["outcome"] == "allowed":
        _update_str(h, outcome["capability_ref"])
    else:
        _update_str(h, outcome["reason"])
    _update_str(h, receipt["pre_state_hash"])
    _update_str(h, receipt["args_hash"])
    _update_opt_str(h, receipt.get("result_hash"))
    _update_opt_str(h, receipt.get("post_state_hash"))
    _update_str(h, receipt["input_lineage_hash"])
    _update_opt_str(h, receipt.get("output_lineage_hash"))
    _update_str(h, receipt["label_set_commitment"])
    _update_opt_str(h, receipt.get("declassification_ref"))
    h.update(bytes([_FLOW_VERDICT_TAGS[receipt["flow_policy_verdict"]]]))
    h.update(receipt["recorded_at_millis"].to_bytes(8, "little"))
    return "sha256:" + h.hexdigest()


def chain_hash(index: int, prev_chain_hash: str, receipt_hash_value: str) -> str:
    """Byte-identical to effect_receipt::compute_chain_hash."""
    h = hashlib.sha256()
    h.update(_CHAIN_HASH_DOMAIN)
    h.update(index.to_bytes(8, "little"))
    _update_str(h, prev_chain_hash)
    _update_str(h, receipt_hash_value)
    return "sha256:" + h.hexdigest()


def _is_lineage_hash(value) -> bool:
    """Mirror effect_receipt::validate_lineage_hash: sha256: + exactly 64
    lowercase hex digits (no case normalization at this layer)."""
    if not isinstance(value, str) or not value.startswith("sha256:"):
        return False
    digest = value[len("sha256:"):]
    return len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)


def _receipt_validation_error(receipt: dict):
    """Mirror EffectReceipt::validate — returns a reason string or None."""
    if receipt["schema_version"] != _EFFECT_RECEIPT_SCHEMA:
        return "schema version mismatch"
    if not receipt["trace_id"].strip():
        return "empty trace_id"
    if not _is_lineage_hash(receipt["input_lineage_hash"]):
        return "malformed input_lineage_hash"
    if not _is_lineage_hash(receipt["label_set_commitment"]):
        return "malformed label_set_commitment"
    output_lineage = receipt.get("output_lineage_hash")
    if output_lineage is not None and not _is_lineage_hash(output_lineage):
        return "malformed output_lineage_hash"
    declass = receipt.get("declassification_ref")
    if declass is not None and not declass.strip():
        return "empty declassification_ref"
    outcome = receipt["policy_outcome"]
    is_allowed = outcome["outcome"] == "allowed"
    if is_allowed:
        if not outcome["capability_ref"].strip():
            return "empty capability_ref"
        if receipt.get("result_hash") is None:
            return "allowed receipt missing result_hash"
        if receipt.get("post_state_hash") is None:
            return "allowed receipt missing post_state_hash"
        if output_lineage is None:
            return "allowed receipt missing output_lineage_hash"
    else:
        if not outcome["reason"].strip():
            return "empty denial reason"
        if receipt.get("result_hash") is not None:
            return "denied receipt carries result_hash"
        if receipt.get("post_state_hash") is not None:
            return "denied receipt carries post_state_hash"
        if output_lineage is not None:
            return "denied receipt carries output_lineage_hash"
    flow_verdict = receipt["flow_policy_verdict"]
    if flow_verdict == "label_clean" and declass is not None:
        return "label-clean effect carries declassification_ref"
    if flow_verdict == "declassified":
        if not is_allowed:
            return "declassified flow verdict requires an allowed effect"
        if declass is None:
            return "declassified flow verdict requires declassification_ref"
    if flow_verdict == "blocked":
        if is_allowed:
            return "blocked flow verdict requires a denied effect"
        if declass is not None:
            return "blocked flow verdict must not carry declassification_ref"
    return None


def _verify_entries_integrity(entries: list[dict]):
    """Mirror EffectReceiptChain::verify_entries_integrity — returns a
    detail string on the first violation or None when the chain re-derives."""
    expected_prev = _CHAIN_GENESIS
    for position, entry in enumerate(entries):
        if entry["index"] != position:
            return f"index field {entry['index']} != position {position}"
        if entry["prev_chain_hash"] != expected_prev:
            return "prev_chain_hash does not match prior entry"
        recomputed_receipt = receipt_hash(entry["receipt"])
        if recomputed_receipt != entry["receipt_hash"]:
            return "receipt_hash does not match receipt contents"
        recomputed_chain = chain_hash(
            entry["index"], entry["prev_chain_hash"], entry["receipt_hash"]
        )
        if recomputed_chain != entry["chain_hash"]:
            return "chain_hash does not match (index, prev, receipt)"
        expected_prev = entry["chain_hash"]
    return None


def _validate_proof_carrying_v2(proof: dict) -> list[str]:
    """Mirror ops/close_condition.rs::validate_l1_proof_carrying_effects_v2:
    re-derive everything from receipt_chain_entries, cross-check the declared
    summary, and evaluate the acceptance requirements over DERIVED values."""
    if "receipt_chain_entries" not in proof:
        return [
            "L1 proof_carrying_effects v2 missing receipt_chain_entries; "
            "v2 requires the embedded receipt chain"
        ]
    try:
        entries = _parse_chain_entries(proof["receipt_chain_entries"])
    except ValueError as err:
        return [f"L1 proof_carrying_effects v2 receipt_chain_entries failed to parse: {err}"]

    errors = []
    chain_error = _verify_entries_integrity(entries)
    derived_chain_verified = chain_error is None
    if chain_error is not None:
        errors.append(f"L1 proof-carrying receipt chain failed re-derivation: {chain_error}")

    derived_invalid = 0
    derived_verified = 0
    derived_subjects = set()
    for entry in entries:
        receipt = entry["receipt"]
        if _receipt_validation_error(receipt) is not None:
            derived_invalid += 1
            continue
        # Denied receipts are legitimate ledger content (fail-closed proof
        # that nothing ran) but never evidence an executed subject.
        if receipt["policy_outcome"]["outcome"] != "allowed":
            continue
        subject = _EFFECT_KIND_SUBJECTS.get(receipt["effect_kind"])
        if subject in REQUIRED_L1_PROOF_SUBJECTS:
            derived_subjects.add(subject)
            derived_verified += 1

    declared_subjects_raw = proof.get("verified_subjects")
    declared_subjects = (
        {subject for subject in declared_subjects_raw if isinstance(subject, str)}
        if isinstance(declared_subjects_raw, list)
        else set()
    )
    if declared_subjects != derived_subjects:
        errors.append(
            f"L1 declared verified_subjects {sorted(declared_subjects)} do not match "
            f"re-derived {sorted(derived_subjects)}"
        )
    declared_verified = proof.get("effect_receipts_verified")
    if not _is_u64(declared_verified) or declared_verified != derived_verified:
        errors.append(
            f"L1 declared effect_receipts_verified {declared_verified!r} does not match "
            f"re-derived {derived_verified}"
        )
    declared_invalid = proof.get("invalid_receipts")
    if not _is_u64(declared_invalid) or declared_invalid != derived_invalid:
        errors.append(
            f"L1 declared invalid_receipts {declared_invalid!r} does not match "
            f"re-derived {derived_invalid}"
        )
    declared_chain = proof.get("receipt_chain_verified")
    if not isinstance(declared_chain, bool) or declared_chain != derived_chain_verified:
        errors.append(
            f"L1 declared receipt_chain_verified {declared_chain!r} does not match "
            f"re-derived {derived_chain_verified}"
        )

    for subject in REQUIRED_L1_PROOF_SUBJECTS:
        if subject not in derived_subjects:
            errors.append(f"L1 proof_carrying_effects missing subject {subject}")
    if derived_verified < len(REQUIRED_L1_PROOF_SUBJECTS):
        errors.append(
            "L1 proof_carrying_effects effect_receipts_verified below required "
            f"{len(REQUIRED_L1_PROOF_SUBJECTS)}"
        )
    if derived_invalid != 0:
        errors.append(
            f"L1 proof_carrying_effects contains {derived_invalid} invalid receipt(s)"
        )

    return errors

# ---------------------------------------------------------------------------
# bd-ry7d1: lockstep verdict re-derivation. Mirrors
# ops/close_condition.rs::validate_l1_lockstep_verdict — the gate re-derives
# the verdict from the embedded nversion-oracle DivergenceReport (runtimes,
# checks, divergences) instead of trusting the declared "pass", and fails
# closed on any declared↔derived mismatch.
# ---------------------------------------------------------------------------


def _parse_lockstep_report(report) -> dict:
    """Structurally parse the embedded DivergenceReport, mirroring the strict
    serde parse on the Rust side: a missing/ill-typed field consumed by the
    acceptance bar makes the whole report unparseable (single finding)."""
    if not isinstance(report, dict):
        raise ValueError("report must be an object")
    parsed = {}
    schema_version = report.get("schema_version")
    if not isinstance(schema_version, str):
        raise ValueError("report schema_version must be a string")
    parsed["schema_version"] = schema_version
    trace_id = report.get("trace_id")
    if not isinstance(trace_id, str):
        raise ValueError("report trace_id must be a string")
    parsed["trace_id"] = trace_id
    runtimes = report.get("runtimes")
    if not isinstance(runtimes, dict):
        raise ValueError("report runtimes must be an object")
    parsed_runtimes = {}
    for runtime_id, entry in runtimes.items():
        if not isinstance(entry, dict):
            raise ValueError(f"runtime {runtime_id!r} entry must be an object")
        runtime_name = entry.get("runtime_name")
        is_reference = entry.get("is_reference")
        if not isinstance(runtime_name, str):
            raise ValueError(f"runtime {runtime_id!r} runtime_name must be a string")
        if not isinstance(is_reference, bool):
            raise ValueError(f"runtime {runtime_id!r} is_reference must be a bool")
        parsed_runtimes[runtime_id] = {
            "runtime_name": runtime_name,
            "is_reference": is_reference,
        }
    parsed["runtimes"] = parsed_runtimes
    checks = report.get("checks")
    if not isinstance(checks, list):
        raise ValueError("report checks must be an array")
    parsed_checks = []
    for position, check in enumerate(checks):
        if not isinstance(check, dict):
            raise ValueError(f"check {position} must be an object")
        check_id = check.get("check_id")
        if not isinstance(check_id, str):
            raise ValueError(f"check {position} check_id must be a string")
        outcome = check.get("outcome")
        if outcome is not None:
            if not isinstance(outcome, dict) or len(outcome) != 1:
                raise ValueError(f"check {check_id!r} outcome is malformed")
            (outcome_kind,) = outcome.keys()
            if outcome_kind not in ("Agree", "Diverge"):
                raise ValueError(f"check {check_id!r} outcome {outcome_kind!r} is unknown")
        parsed_checks.append({"check_id": check_id, "outcome": outcome})
    parsed["checks"] = parsed_checks
    divergences = report.get("divergences")
    if not isinstance(divergences, list):
        raise ValueError("report divergences must be an array")
    parsed["divergences"] = divergences
    verdict = report.get("verdict")
    if verdict == "Pass":
        parsed["verdict_label"] = "pass"
    elif isinstance(verdict, dict) and len(verdict) == 1 and "BlockRelease" in verdict:
        parsed["verdict_label"] = "block_release"
    elif isinstance(verdict, dict) and len(verdict) == 1 and "RequiresReceipt" in verdict:
        parsed["verdict_label"] = "requires_receipt"
    else:
        raise ValueError(f"report verdict {verdict!r} is unknown")
    return parsed


def validate_l1_lockstep_verdict(data: dict) -> list[str]:
    """Mirror ops/close_condition.rs::validate_l1_lockstep_verdict."""
    evidence = data.get("evidence")
    if not isinstance(evidence, dict):
        # The missing-evidence finding is already emitted by the
        # proof-carrying validator; do not double-report here.
        return []
    block = evidence.get("lockstep_verdict")
    if block is None:
        return [
            "L1 evidence.lockstep_verdict missing; the L1 lockstep leg requires a real "
            "lockstep-oracle verdict (regenerate via `franken-node ops "
            "proof-carrying-evidence --merge-l1-verdict`)"
        ]
    if not isinstance(block, dict):
        return ["L1 lockstep_verdict evidence must be an object"]
    schema_version = block.get("schema_version")
    if schema_version != L1_LOCKSTEP_VERDICT_SCHEMA:
        return [
            f"L1 lockstep_verdict schema_version {schema_version!r} is unsupported: only "
            f"{L1_LOCKSTEP_VERDICT_SCHEMA} is accepted"
        ]
    if "report" not in block:
        return [
            "L1 lockstep_verdict missing embedded report; v1 requires the full divergence "
            "report for re-derivation"
        ]
    try:
        report = _parse_lockstep_report(block.get("report"))
    except ValueError as err:
        return [f"L1 lockstep_verdict embedded report failed to parse: {err}"]

    errors = []
    if report["schema_version"] != NVERSION_ORACLE_REPORT_SCHEMA:
        errors.append(
            f"L1 lockstep report schema_version {report['schema_version']} is not the "
            f"supported {NVERSION_ORACLE_REPORT_SCHEMA}"
        )

    runtimes = report["runtimes"]
    if len(runtimes) < 2:
        errors.append(
            f"L1 lockstep report registered only {len(runtimes)} runtime(s); a lockstep "
            "verdict requires at least 2"
        )
    distinct_names = {entry["runtime_name"] for entry in runtimes.values()}
    if len(runtimes) >= 2 and len(distinct_names) < 2:
        errors.append(
            "L1 lockstep report runtimes share one executor name; self-agreement is not a "
            "cross-check"
        )
    if not any(entry["is_reference"] for entry in runtimes.values()):
        errors.append("L1 lockstep report has no reference runtime leg (is_reference=true)")
    if not any(not entry["is_reference"] for entry in runtimes.values()):
        errors.append("L1 lockstep report has no franken runtime leg (is_reference=false)")

    if not report["checks"]:
        errors.append("L1 lockstep report contains no cross-runtime checks")
    for check in report["checks"]:
        if check["outcome"] is None:
            errors.append(f"L1 lockstep check {check['check_id']} has no recorded outcome")
        elif "Diverge" in check["outcome"]:
            errors.append(f"L1 lockstep check {check['check_id']} diverged across runtimes")

    if report["divergences"]:
        errors.append(
            f"L1 lockstep report carries {len(report['divergences'])} divergence(s); the L1 "
            "bar requires zero"
        )
    if report["verdict_label"] != "pass":
        errors.append(f"L1 lockstep report verdict is {report['verdict_label']} (not pass)")

    declared_verdict = block.get("oracle_verdict")
    if declared_verdict != report["verdict_label"]:
        errors.append(
            f"L1 lockstep declared oracle_verdict {declared_verdict!r} does not match "
            f"re-derived {report['verdict_label']}"
        )
    declared_trace = block.get("trace_id")
    if declared_trace != report["trace_id"]:
        errors.append(
            f"L1 lockstep declared trace_id {declared_trace!r} does not match report "
            f"trace_id {report['trace_id']}"
        )
    declared_runtimes_raw = block.get("runtimes")
    declared_runtimes = (
        {runtime for runtime in declared_runtimes_raw if isinstance(runtime, str)}
        if isinstance(declared_runtimes_raw, list)
        else set()
    )
    if declared_runtimes != set(runtimes.keys()):
        errors.append(
            f"L1 lockstep declared runtimes {sorted(declared_runtimes)} do not match "
            f"re-derived {sorted(runtimes.keys())}"
        )
    declared_checks = block.get("checks_total")
    if not _is_u64(declared_checks) or declared_checks != len(report["checks"]):
        errors.append(
            f"L1 lockstep declared checks_total {declared_checks!r} does not match "
            f"re-derived {len(report['checks'])}"
        )
    declared_divergences = block.get("divergence_count")
    if not _is_u64(declared_divergences) or declared_divergences != len(report["divergences"]):
        errors.append(
            f"L1 lockstep declared divergence_count {declared_divergences!r} does not match "
            f"re-derived {len(report['divergences'])}"
        )

    return errors


def validate_l1_corpus_binding(
    data: dict,
    corpus_results_path: Path,
    *,
    require_runtime_triad: bool = False,
) -> list[str]:
    """bd-ry7d1 cross-file binding: the verdict artifact's
    proof_carrying_effects copy must be value-identical to the
    compatibility-corpus results copy the Rust gate's pass-rate leg reads.

    bd-kfseq gate parity: the SAME corpus copy is then held to the SAME L1
    bar the Rust close-condition leg enforces — genuine
    `lockstep-oracle-run` provenance, a `result_digest` that recomputes from
    `per_test_results`, totals that re-derive, zero errored cases, and a
    measured pass rate at or above the threshold. Before this, the Python
    close-condition gate could report GREEN over a corpus the Rust gate
    refused, which is exactly the two-gates-drift bd-ry7d1 exists to prevent.
    """
    from scripts.check_compat_registry import read_json_object
    try:
        corpus = read_json_object(corpus_results_path)
    except (OSError, ValueError, RecursionError) as err:
        return [f"L1 corpus-results binding input unreadable: {err}"]
    errors = []
    corpus_proof = corpus.get("proof_carrying_effects")
    evidence = data.get("evidence")
    artifact_proof = evidence.get("proof_carrying_effects") if isinstance(evidence, dict) else None
    if artifact_proof is None:
        return [
            "L1 verdict artifact evidence.proof_carrying_effects missing (binding to the "
            "corpus-results copy is required)"
        ]
    if corpus_proof is None:
        return [
            "L1 verdict artifact proof_carrying_effects binding unverifiable: corpus results "
            "carry no proof_carrying_effects block"
        ]
    if corpus_proof != artifact_proof:
        return [
            "L1 verdict artifact proof_carrying_effects does not match the corpus-results "
            "copy (the two gate inputs have drifted; regenerate both via `franken-node ops "
            "proof-carrying-evidence --merge-corpus --merge-l1-verdict`)"
        ]
    try:
        errors.extend(_validate_l1_corpus_pass_rate(corpus))
    except (TypeError, ValueError, AttributeError, OverflowError) as error:
        errors.append(f"invalid L1 observations or totals: {error}")
    if require_runtime_triad:
        errors.extend(_release_corpus_findings(corpus))
    return errors


def _release_corpus_findings(corpus: dict) -> list[str]:
    """Require the actual checkout inventory, even when the report omits its floors."""
    from scripts.check_compat_registry import release_corpus_snapshot
    from scripts.check_compatibility_corpus_pass_gate import ONLINE_PROVENANCE, evaluate_gate

    errors = _validate_release_runtime_triad(corpus)
    metadata = corpus.get("corpus")
    if not isinstance(metadata, dict) or metadata.get("provenance") != ONLINE_PROVENANCE:
        errors.append("release corpus requires lockstep-oracle-run provenance")
    if not isinstance(metadata, dict) or metadata.get("policy_mode") not in ("balanced", "strict"):
        errors.append("release corpus requires balanced or strict policy")
    rows = corpus.get("per_test_results")
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        return [*errors, "release corpus requires an array of measured cases"]
    if any(row.get("status") not in ("pass", "fail") for row in rows):
        errors.append("release corpus requires a measured pass or fail for every case")
    try:
        version, fixtures = release_corpus_snapshot()
        if not isinstance(metadata, dict) or metadata.get("corpus_version") != version:
            errors.append(f"release corpus_version does not match checkout inputs {version}")
        seen = set()
        mismatches = []
        for row in rows:
            tid = row.get("test_id")
            expected = fixtures.get(tid)
            if (tid in seen or expected is None
                    or expected[:3] != (row.get("api_family"), row.get("band"), row.get("risk_band"))):
                mismatches.append(tid)
            seen.add(tid)
        missing = sorted(fixtures.keys() - seen)
        if mismatches or missing:
            errors.append(
                f"release corpus inventory mismatch: {len(missing)} missing {missing[:3]}, "
                f"{len(mismatches)} unknown, duplicate or mislabeled {mismatches[:3]}"
            )
        gate = evaluate_gate(corpus)
        if not gate["threshold_met"]:
            errors.append(
                f"release corpus below charter floors: overall={gate['overall_met']} "
                f"families={gate['low_families']} bands={gate['low_bands']} "
                f"undeclared={gate['undeclared_bands']} errors={gate['errored_count']}"
            )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as error:
        errors.append(f"invalid release corpus inputs: {error}")
    return errors


def _validate_release_runtime_triad(corpus: dict) -> list[str]:
    """Release certification requires two genuine references plus product.

    The producer identity-probes Node and rejects same-executable Node/Bun
    aliases. This consumer pins the resulting machine-readable topology so a
    future workflow cannot silently fall back to the developer dyad.
    """
    metadata = corpus.get("corpus")
    if not isinstance(metadata, dict):
        return ["release compatibility corpus metadata must be an object"]

    errors = []
    if metadata.get("lockstep_topology") != "triad":
        errors.append(
            "release compatibility corpus lockstep_topology must be 'triad' "
            "(Node.js, Bun, and franken-engine-native)"
        )

    references = metadata.get("reference_runtimes")
    parsed_references = {}
    if not isinstance(references, list):
        errors.append("release compatibility corpus reference_runtimes must be an array")
    else:
        for position, runtime in enumerate(references):
            if not isinstance(runtime, dict):
                errors.append(
                    f"release reference runtime {position} must be an object"
                )
                continue
            runtime_id = runtime.get("runtime_id")
            if not isinstance(runtime_id, str) or not runtime_id:
                errors.append(
                    f"release reference runtime {position} has no runtime_id"
                )
                continue
            if runtime_id in parsed_references:
                errors.append(f"release reference runtime {runtime_id!r} is duplicated")
            parsed_references[runtime_id] = runtime

        if set(parsed_references) != {"node", "bun"}:
            errors.append(
                "release compatibility corpus reference runtime ids must be exactly "
                f"['bun', 'node']; got {sorted(parsed_references)}"
            )
        for runtime_id, runtime in parsed_references.items():
            if runtime.get("runtime_name") != runtime_id:
                errors.append(
                    f"release reference runtime {runtime_id!r} has mismatched runtime_name"
                )
            version = runtime.get("version")
            if not isinstance(version, str) or not version.strip():
                errors.append(
                    f"release reference runtime {runtime_id!r} has no pinned version"
                )
            if runtime.get("is_reference") is not True:
                errors.append(
                    f"release reference runtime {runtime_id!r} is not marked as a reference"
                )

    product = metadata.get("product_runtime")
    if not isinstance(product, dict):
        errors.append("release compatibility corpus product_runtime must be an object")
    else:
        if product.get("runtime_id") != "franken-engine-native":
            errors.append(
                "release compatibility corpus product runtime id must be "
                "'franken-engine-native'"
            )
        version = product.get("version")
        if not isinstance(version, str) or not version.strip():
            errors.append("release compatibility corpus product runtime has no version")
        if product.get("is_reference") is not False:
            errors.append(
                "release compatibility corpus product runtime must not be marked as a reference"
            )
    return errors


def _validate_l1_corpus_pass_rate(corpus: dict) -> list[str]:
    """Re-derive the L1 corpus pass-rate leg from the bound corpus copy,
    mirroring `ops/close_condition.rs::validate_l1_corpus_provenance` plus the
    threshold/errored checks of `evaluate_l1_product_oracle` — update both
    sides together (bd-ihusm / bd-kfseq)."""
    from scripts.check_compatibility_corpus_pass_gate import (
        effective_thresholds,
        meets_percentage,
        ONLINE_PROVENANCE,
        compute_result_digest,
        compute_runtime_observations_digest,
    )

    errors = []
    corpus_meta = corpus.get("corpus", {})
    provenance = corpus_meta.get("provenance") if isinstance(corpus_meta, dict) else None
    if provenance != ONLINE_PROVENANCE:
        errors.append(
            f"L1 compatibility corpus provenance {provenance!r} is not a genuine oracle run "
            f"(expected {ONLINE_PROVENANCE!r}); the pass rate cannot be consumed as real"
        )

    per_tests = corpus.get("per_test_results")
    if not isinstance(per_tests, list) or not per_tests:
        errors.append(
            "L1 compatibility corpus has no per_test_results; the pass rate cannot be "
            "re-derived or digest-verified"
        )
        return errors

    declared_digest = corpus_meta.get("result_digest") if isinstance(corpus_meta, dict) else None
    recomputed_digest = compute_result_digest(per_tests)
    # Constant-time comparison per the hardening watchlist (content-hash
    # compares mirror the Rust gate's ct_eq even over public operands).
    if not hmac.compare_digest(str(declared_digest or ""), recomputed_digest):
        errors.append(
            f"L1 compatibility corpus result_digest {declared_digest!r} does not match the "
            f"digest recomputed from per_test_results {recomputed_digest!r}"
        )

    declared_observations_digest = (
        corpus_meta.get("runtime_observations_digest")
        if isinstance(corpus_meta, dict)
        else None
    )
    try:
        recomputed_observations_digest = compute_runtime_observations_digest(corpus)
    except (TypeError, ValueError) as error:
        errors.append(f"L1 compatibility corpus runtime observations are invalid: {error}")
    else:
        if not hmac.compare_digest(
            str(declared_observations_digest or ""),
            recomputed_observations_digest,
        ):
            errors.append(
                "L1 compatibility corpus runtime observations digest "
                f"{declared_observations_digest!r} does not match recomputed "
                f"{recomputed_observations_digest!r}"
            )

    totals = corpus.get("totals", {})
    declared_total = int(totals.get("total_test_cases", 0)) if isinstance(totals, dict) else 0
    declared_passed = int(totals.get("passed_test_cases", 0)) if isinstance(totals, dict) else 0
    errored = int(totals.get("errored_test_cases", 0)) if isinstance(totals, dict) else 0
    recomputed_passed = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "pass")
    recomputed_failed = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "fail")
    recomputed_errored = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "error")
    recomputed_skipped = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "skip")
    if len(per_tests) != declared_total:
        errors.append(
            f"L1 compatibility corpus per_test_results count {len(per_tests)} does not match "
            f"declared total_test_cases {declared_total}"
        )
    if recomputed_passed != declared_passed:
        errors.append(
            f"L1 compatibility corpus declared passed_test_cases {declared_passed} does not "
            f"match the {recomputed_passed} passes in per_test_results"
        )
    if isinstance(totals, dict) and totals.get("failed_test_cases") is not None:
        declared_failed = int(totals.get("failed_test_cases", 0))
        if recomputed_failed != declared_failed:
            errors.append(
                f"L1 compatibility corpus declared failed_test_cases {declared_failed} does not "
                f"match the {recomputed_failed} failures in per_test_results"
            )
    if recomputed_errored != errored:
        errors.append(
            f"L1 compatibility corpus declared errored_test_cases {errored} does not "
            f"match the {recomputed_errored} errors in per_test_results"
        )
    if isinstance(totals, dict) and totals.get("skipped_test_cases") is not None:
        declared_skipped = int(totals.get("skipped_test_cases", 0))
        if recomputed_skipped != declared_skipped:
            errors.append(
                f"L1 compatibility corpus declared skipped_test_cases {declared_skipped} does not "
                f"match the {recomputed_skipped} skips in per_test_results"
            )
    effective_errored = max(errored, recomputed_errored)
    if effective_errored > 0:
        errors.append(f"L1 compatibility corpus has {effective_errored} errored test cases")

    try:
        required_pct, family_floor, band_floors = effective_thresholds(corpus)
    except ValueError as error:
        errors.append(f"L1 compatibility corpus has invalid thresholds: {error}")
        return errors
    overall_ok = meets_percentage(recomputed_passed, len(per_tests), required_pct)
    if not overall_ok:
        measured_pct = (100.0 * recomputed_passed / len(per_tests)) if per_tests else 0.0
        errors.append(
            f"L1 compatibility corpus pass rate {measured_pct:.2f}% "
            f"({recomputed_passed}/{len(per_tests)}) is below required {required_pct:.2f}%"
        )

    sub_floor_errors = _validate_l1_corpus_declared_sub_floors(
        corpus, per_tests, family_floor, band_floors
    )
    errors.extend(sub_floor_errors)

    ci_gate = corpus.get("ci_gate")
    ci_gate_blocked = isinstance(ci_gate, dict) and (
        ci_gate.get("threshold_met") is False or ci_gate.get("release_blocked") is True
    )
    if ci_gate_blocked and overall_ok and effective_errored == 0 and not sub_floor_errors:
        errors.append(
            "L1 compatibility corpus ci_gate reports threshold_met=false or release_blocked=true"
        )
    return errors


def _validate_l1_corpus_declared_sub_floors(
    corpus: dict,
    per_tests: list,
    family_floor: float,
    band_floors: dict[str, float],
) -> list[str]:
    """Mirror `ops/close_condition.rs::validate_l1_corpus_declared_sub_floors`."""
    from scripts.check_compatibility_corpus_pass_gate import meets_percentage

    raw_thresholds = corpus.get("thresholds")
    if not isinstance(raw_thresholds, dict):
        return []
    check_families = "per_family_pass_rate_min_pct" in raw_thresholds
    check_bands = "band_pass_rate_min_pct" in raw_thresholds
    if not check_families and not check_bands:
        return []

    errors: list[str] = []
    family_counts: dict[str, list[int]] = {}
    band_counts: dict[str, list[int]] = {}
    missing_family_rows = 0
    missing_band_rows = 0

    for row in per_tests:
        if not isinstance(row, dict):
            if check_families:
                missing_family_rows += 1
            if check_bands:
                missing_band_rows += 1
            continue
        passed = 1 if row.get("status") == "pass" else 0
        if check_families:
            family = row.get("api_family")
            if isinstance(family, str) and family:
                counts = family_counts.setdefault(family, [0, 0])
                counts[0] += 1
                counts[1] += passed
            else:
                missing_family_rows += 1
        if check_bands:
            band = row.get("band")
            if isinstance(band, str) and band:
                counts = band_counts.setdefault(band, [0, 0])
                counts[0] += 1
                counts[1] += passed
            else:
                missing_band_rows += 1

    if missing_family_rows > 0:
        errors.append(
            f"L1 compatibility corpus has {missing_family_rows} row(s) missing non-empty "
            "`api_family` while per_family_pass_rate_min_pct is declared"
        )
    if missing_band_rows > 0:
        errors.append(
            f"L1 compatibility corpus has {missing_band_rows} row(s) missing non-empty "
            "`band` while band_pass_rate_min_pct is declared"
        )

    if check_families:
        for family in sorted(family_counts):
            total, passed = family_counts[family]
            if not meets_percentage(passed, total, family_floor):
                rate = (100.0 * passed / total) if total else 0.0
                errors.append(
                    f"L1 compatibility corpus family `{family}` pass rate {rate:.2f}% "
                    f"is below required {family_floor:.2f}% ({passed}/{total} passed)"
                )

    if check_bands:
        for band in sorted(band_counts):
            if band not in band_floors:
                total, _ = band_counts[band]
                errors.append(
                    f"L1 compatibility corpus has {total} row(s) with undeclared band "
                    f"`{band}` while band_pass_rate_min_pct is declared"
                )
        for band in sorted(band_floors):
            floor = band_floors[band]
            counts = band_counts.get(band)
            if not counts or counts[0] == 0:
                errors.append(
                    f"L1 compatibility corpus band `{band}` has 0 test cases "
                    f"(required >= {floor:.2f}%)"
                )
                continue
            total, passed = counts
            if not meets_percentage(passed, total, floor):
                rate = 100.0 * passed / total
                errors.append(
                    f"L1 compatibility corpus band `{band}` pass rate {rate:.2f}% "
                    f"is below required {floor:.2f}% ({passed}/{total} passed)"
                )

    return errors


def _parse_rfc3339(value: object, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty RFC3339 timestamp")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as err:
        raise ValueError(f"{label} is not a valid RFC3339 timestamp: {value!r}") from err
    if parsed.tzinfo is None:
        raise ValueError(f"{label} must include an explicit UTC offset")
    return parsed.astimezone(timezone.utc)


def validate_evidence_freshness(
    timestamp: object,
    *,
    label: str,
    max_age: timedelta,
    now: datetime | None = None,
) -> list[str]:
    """Fail closed when release evidence is stale or implausibly future-dated."""
    try:
        observed = _parse_rfc3339(timestamp, label)
    except ValueError as err:
        return [str(err)]

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if observed > current + timedelta(minutes=5):
        return [
            f"{label} {observed.isoformat()} is more than five minutes in the future"
        ]
    age = current - observed
    if age > max_age:
        return [
            f"{label} is stale: age {age.total_seconds() / 3600:.2f}h exceeds "
            f"the release maximum {max_age.total_seconds() / 3600:.2f}h"
        ]
    return []


def validate_source_revision(
    data: dict,
    *,
    label: str,
    expected_franken_node: str,
    expected_franken_engine: str,
) -> list[str]:
    """Require evidence to name the exact source pair being released."""
    errors = []
    revision = data.get("source_revision")
    if not isinstance(revision, dict):
        return [f"{label} source_revision object is missing"]
    if revision.get("schema_version") != SOURCE_REVISION_SCHEMA:
        errors.append(
            f"{label} source_revision schema_version {revision.get('schema_version')!r} "
            f"does not match {SOURCE_REVISION_SCHEMA!r}"
        )

    declared_node = revision.get("franken_node_commit")
    declared_engine = revision.get("franken_engine_commit")
    for name, declared, expected in (
        ("franken_node_commit", declared_node, expected_franken_node),
        ("franken_engine_commit", declared_engine, expected_franken_engine),
    ):
        if not isinstance(declared, str) or _GIT_SHA_RE.fullmatch(declared) is None:
            errors.append(f"{label} source_revision.{name} must be a lowercase 40-hex Git SHA")
        elif not hmac.compare_digest(declared, expected):
            errors.append(
                f"{label} source_revision.{name} {declared} does not match release source {expected}"
            )
    return errors


def validate_release_corpus_binding(
    corpus_results_path: Path,
    *,
    expected_franken_node: str,
    expected_franken_engine: str,
    max_age: timedelta,
    now: datetime | None = None,
) -> list[str]:
    try:
        from scripts.check_compat_registry import read_json_object
        corpus = read_json_object(corpus_results_path)
    except (OSError, ValueError, RecursionError) as err:
        return [f"release corpus evidence is unreadable: {err}"]
    corpus_meta = corpus.get("corpus")
    if not isinstance(corpus_meta, dict):
        return ["release corpus evidence corpus object is missing"]
    errors = validate_source_revision(
        corpus_meta,
        label="release corpus",
        expected_franken_node=expected_franken_node,
        expected_franken_engine=expected_franken_engine,
    )
    errors.extend(
        validate_evidence_freshness(
            corpus_meta.get("generated_at_utc"),
            label="release corpus generated_at_utc",
            max_age=max_age,
            now=now,
        )
    )
    per_tests = corpus.get("per_test_results")
    if not isinstance(per_tests, list) or len(per_tests) < RELEASE_MIN_L1_CASES:
        observed = len(per_tests) if isinstance(per_tests, list) else 0
        errors.append(
            f"release-mode requires at least {RELEASE_MIN_L1_CASES} L1 corpus cases, got {observed}"
        )
    return errors


def _verify_close_receipt_ed25519_signature(
    public_key: bytes, signed_preimage: bytes, signature: bytes
) -> str | None:
    """Verify the Rust receipt signature with the OpenSSL already required by dist."""
    with tempfile.TemporaryDirectory(prefix="franken-node-close-receipt-") as directory:
        directory_path = Path(directory)
        public_key_path = directory_path / "public-key.der"
        payload_path = directory_path / "signed-preimage.bin"
        signature_path = directory_path / "signature.bin"
        public_key_path.write_bytes(_ED25519_SUBJECT_PUBLIC_KEY_INFO_PREFIX + public_key)
        payload_path.write_bytes(signed_preimage)
        signature_path.write_bytes(signature)
        try:
            completed = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(public_key_path),
                    "-keyform",
                    "DER",
                    "-rawin",
                    "-in",
                    str(payload_path),
                    "-sigfile",
                    str(signature_path),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as err:
            return f"close-condition receipt signature verifier unavailable: {err}"
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "verification failed"
        return f"close-condition receipt Ed25519 signature verification failed: {detail}"
    return None


def _hash_len_prefixed_str(hasher, value: str) -> None:
    encoded = value.encode("utf-8")
    hasher.update(len(encoded).to_bytes(8, "little"))
    hasher.update(encoded)


def _is_safe_workspace_rel_path(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return False
    p = Path(value)
    return not p.is_absolute() and ".." not in p.parts


def derive_artifact_signing_key_id(public_key_bytes: bytes) -> str:
    if len(public_key_bytes) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 bytes")
    digest = hashlib.sha256(
        _ARTIFACT_SIGNING_KEY_ID_DOMAIN
        + len(public_key_bytes).to_bytes(8, "little")
        + public_key_bytes
    ).digest()
    return digest[:8].hex()


def load_trusted_ed25519_public_key(path: Path) -> bytes:
    """Load an independently trusted 32-byte Ed25519 public key (raw 32 bytes or 64 hex)."""
    raw = path.read_bytes()
    if len(raw) == 32:
        return raw
    try:
        trimmed = raw.decode("utf-8").strip().lower()
    except UnicodeDecodeError as err:
        raise ValueError(
            f"trusted Ed25519 public key {path} must be 32 raw bytes or 64 hex chars"
        ) from err
    if re.fullmatch(r"[0-9a-f]{64}", trimmed) is None:
        raise ValueError(f"trusted Ed25519 public key {path} must be 64 hex chars")
    return bytes.fromhex(trimmed)


def load_sibling_pins_from_tsv(tsv_path: Path) -> dict[str, str]:
    pins: dict[str, str] = {}
    if not tsv_path.is_file():
        return pins
    for raw_line in tsv_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) == 2 and _GIT_SHA_RE.fullmatch(parts[1]) is not None:
            pins[parts[0]] = parts[1]
    return pins


def dsr_release_receipt_signed_preimage(core: dict) -> bytes:
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical_bytes = canonical.encode("utf-8")
    return (
        _DSR_RELEASE_RECEIPT_PREIMAGE_DOMAIN
        + len(canonical_bytes).to_bytes(8, "little")
        + canonical_bytes
    )


def compute_l1_oracle_input_digest(corpus_path: Path, l1_verdict_path: Path) -> dict:
    """Recompute the canonical L1 oracle input digest from raw corpus rows + L1 verdict.

    Mirrors `ops/close_condition.rs::compute_l1_oracle_input_digest` byte-for-byte.
    """
    from scripts.check_compat_registry import read_json_object
    return _l1_digest_from_document(read_json_object(corpus_path), l1_verdict_path)


def _l1_digest_from_document(corpus_doc: dict, l1_verdict_path: Path) -> dict:
    from scripts.check_compatibility_corpus_pass_gate import (
        compute_result_digest,
        compute_runtime_observations_digest,
    )

    from scripts.check_compat_registry import read_json_object
    verdict_doc = read_json_object(l1_verdict_path)
    if not isinstance(corpus_doc, dict) or not isinstance(verdict_doc, dict):
        raise ValueError("L1 corpus results and verdict artifact must be JSON objects")
    per_tests = corpus_doc.get("per_test_results")
    if not isinstance(per_tests, list) or not per_tests:
        raise ValueError("L1 corpus results per_test_results array must be non-empty")

    recomputed_result_digest = compute_result_digest(per_tests)
    declared_result_digest = (corpus_doc.get("corpus") or {}).get("result_digest")
    if not isinstance(declared_result_digest, str) or not hmac.compare_digest(
        recomputed_result_digest, declared_result_digest
    ):
        raise ValueError(
            f"L1 corpus result_digest mismatch: declared {declared_result_digest!r} != recomputed {recomputed_result_digest!r}"
        )

    runtime_obs_digest = compute_runtime_observations_digest(corpus_doc)
    declared_obs_digest = (corpus_doc.get("corpus") or {}).get("runtime_observations_digest")
    if not isinstance(declared_obs_digest, str) or not hmac.compare_digest(
        runtime_obs_digest, declared_obs_digest
    ):
        raise ValueError(
            f"L1 runtime observations digest mismatch: declared {declared_obs_digest!r} != recomputed {runtime_obs_digest!r}"
        )

    verdict = verdict_doc.get("verdict")
    if verdict not in ("GREEN", "RED"):
        raise ValueError(f"unsupported L1 oracle verdict {verdict!r} (expected GREEN or RED)")

    total_cases = len(per_tests)
    passed_cases = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "pass")
    failed_cases = sum(1 for row in per_tests if isinstance(row, dict) and row.get("status") == "fail")

    hasher = hashlib.sha256()
    hasher.update(_ORACLE_L1_CASE_DIGEST_DOMAIN)
    for key in ("corpus_version", "policy_mode", "generated_at_utc"):
        value = corpus_doc["corpus"].get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"L1 corpus results missing corpus.{key}")
        _hash_len_prefixed_str(hasher, value)
    _hash_len_prefixed_str(hasher, recomputed_result_digest)
    _hash_len_prefixed_str(hasher, runtime_obs_digest)
    _hash_len_prefixed_str(hasher, verdict)
    hasher.update(total_cases.to_bytes(8, "little"))
    hasher.update(passed_cases.to_bytes(8, "little"))
    hasher.update(failed_cases.to_bytes(8, "little"))
    return {
        "digest": f"sha256:{hasher.hexdigest()}",
        "case_count": total_cases,
        "passed_cases": passed_cases,
        "failed_cases": failed_cases,
        "verdict": verdict,
    }


def compute_l2_oracle_input_digest(l2_verdict_path: Path, case_log_path: Path) -> dict:
    """Recompute the canonical L2 oracle input digest from raw Test262 JSONL observations.

    Mirrors `ops/close_condition.rs::compute_l2_oracle_input_digest` byte-for-byte.
    """
    verdict_doc = json.loads(l2_verdict_path.read_text(encoding="utf-8"))
    return _recompute_l2_observations(verdict_doc, case_log_path)


def _validate_l2_pass(item: dict, exit_code: int | None, detail: str) -> None:
    """A matching log digest binds the bytes, but a pass still needs a matching outcome."""
    test_id = item["test_id"]
    if item["franken_timed_out"]:
        raise ValueError(f"L2 case `{test_id}` claims a native pass after timeout")
    negative = item.get("negative")
    if negative is None:
        if exit_code != 0 or detail != "ok":
            raise ValueError(f"L2 case `{test_id}` claims a positive pass without exit 0 and ok")
        return

    # Test262 negatives must fail in the declared phase with the expected exception.
    phase = negative.get("phase") if isinstance(negative, dict) else None
    expected = negative.get("type") if isinstance(negative, dict) else None
    if (phase not in ("parse", "early", "resolution", "runtime")
            or expected not in ("Error", "EvalError", "RangeError", "ReferenceError", "SyntaxError",
                                "TypeError", "URIError", "AggregateError", "SuppressedError", "Test262Error")
            or exit_code != 1 or detail != f"negative_matched:{phase}:{expected}"):
        raise ValueError(f"L2 case `{test_id}` claims a negative pass without the declared exception and exit 1")


def _recompute_l2_observations(verdict_doc: dict, case_log_path: Path) -> dict:
    if not isinstance(verdict_doc, dict):
        raise ValueError("L2 verdict artifact must be a JSON object")
    verdict = verdict_doc.get("verdict")
    if verdict not in ("GREEN", "RED"):
        raise ValueError(f"unsupported L2 oracle verdict {verdict!r} (expected GREEN or RED)")

    revision = verdict_doc.get("source_revision")
    if (
        not isinstance(revision, dict)
        or revision.get("schema_version") != SOURCE_REVISION_SCHEMA
        or any(
            not isinstance(revision.get(key), str) or not _GIT_SHA_RE.fullmatch(revision[key])
            for key in ("franken_node_commit", "franken_engine_commit")
        )
    ):
        raise ValueError("L2 source_revision must identify both source commits")
    evidence = verdict_doc.get("evidence")
    if not isinstance(evidence, dict):
        raise ValueError("L2 evidence object missing")
    expected = evidence.get("case_log_sha256")
    if not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected):
        raise ValueError("L2 evidence.case_log_sha256 must be a lowercase 64-hex digest")
    if not case_log_path.is_file():
        raise ValueError(f"L2 case log missing or not a regular file: {case_log_path}")
    with case_log_path.open("rb") as stream:
        raw = stream.read(MAX_L2_CASE_LOG_BYTES + 1)
    if len(raw) > MAX_L2_CASE_LOG_BYTES:
        raise ValueError("L2 case log exceeds 128 MiB")
    if not hmac.compare_digest(expected, hashlib.sha256(raw).hexdigest()):
        raise ValueError("L2 evidence.case_log_sha256 disagrees with raw case log")

    rows = []
    seen_ids: set[str] = set()
    franken_passed = 0
    franken_failed = 0
    franken_timed_out = 0
    by_category = {}
    node_timeouts = 0

    for line_idx, raw_line in enumerate(raw.decode("utf-8").split("\n"), start=1):
        trimmed = raw_line.strip()
        if not trimmed:
            continue
        item = json.loads(trimmed)
        if not isinstance(item, dict):
            raise ValueError(f"L2 case row at line {line_idx} in {case_log_path} must be a JSON object")
        test_id = item.get("test_id")
        if not isinstance(test_id, str) or not test_id:
            raise ValueError(f"L2 case row at line {line_idx} missing non-empty test_id")
        if test_id in seen_ids:
            raise ValueError(f"duplicate L2 case test_id `{test_id}` in {case_log_path}")
        seen_ids.add(test_id)

        subdir = item.get("subdir") if isinstance(item.get("subdir"), str) else ""
        node_pass = item.get("node_pass")
        if not isinstance(node_pass, bool):
            raise ValueError(f"L2 case `{test_id}` missing boolean node_pass")
        node_detail = item.get("node_detail") if isinstance(item.get("node_detail"), str) else ""
        franken_pass = item.get("franken_pass")
        if not isinstance(franken_pass, bool):
            raise ValueError(f"L2 case `{test_id}` missing boolean franken_pass")
        franken_detail = item.get("franken_detail") if isinstance(item.get("franken_detail"), str) else ""
        exit_code = item.get("franken_exit_code")
        if exit_code is not None and (
            type(exit_code) is not int or not -(1 << 63) <= exit_code < (1 << 63)
        ):
            raise ValueError(f"L2 case `{test_id}` franken_exit_code must be integer or null")
        timed_out = item.get("franken_timed_out")
        if not isinstance(timed_out, bool):
            raise ValueError(f"L2 case `{test_id}` missing boolean franken_timed_out")
        node_timeout = item.get("node_timed_out", False)
        if not isinstance(node_timeout, bool):
            raise ValueError(f"L2 case `{test_id}` has non-boolean node_timed_out")
        if node_timeout or node_detail == "timeout":
            if node_pass or verdict == "GREEN":
                raise ValueError(f"L2 case `{test_id}` Node timeout contradicts a pass or GREEN verdict")
            node_timeouts += 1

        if franken_pass:
            _validate_l2_pass(item, exit_code, franken_detail)
            franken_passed += 1
        else:
            franken_failed += 1
        if timed_out:
            franken_timed_out += 1
        category = item.get("category")
        if isinstance(category, str):
            counts = by_category.setdefault(
                category, {"executed": 0, "node_passed": 0, "franken_passed": 0}
            )
            counts["executed"] += 1
            counts["node_passed"] += int(node_pass)
            counts["franken_passed"] += int(franken_pass)
        rows.append(
            (
                test_id,
                subdir,
                node_pass,
                node_detail,
                franken_pass,
                franken_detail,
                exit_code,
                timed_out,
            )
        )

    if not rows:
        raise ValueError(f"L2 case log {case_log_path} contains zero case observations")
    rows.sort(key=lambda r: r[0])

    executed = len(rows)
    declared_passed = evidence.get("tests_passed")
    declared_failed = evidence.get("tests_failed")
    if not _is_u64(declared_passed) or declared_passed != franken_passed:
        raise ValueError(
            f"L2 verdict tests_passed={declared_passed} disagrees with recomputed case log passed={franken_passed}"
        )
    if not _is_u64(declared_failed) or declared_failed != franken_failed:
        raise ValueError(
            f"L2 verdict tests_failed={declared_failed} disagrees with recomputed case log failed={franken_failed}"
        )
    if verdict == "GREEN" and (franken_failed or franken_timed_out):
        raise ValueError("L2 GREEN contradicts failures or timeouts in the case log")
    if "test262_language_slice" in evidence:
        slice_meta = evidence["test262_language_slice"]
        if not isinstance(slice_meta, dict):
            raise ValueError("L2 test262_language_slice must be an object")
        for key, actual in (
            ("executed", executed),
            ("franken_passed", franken_passed),
            ("franken_failed", franken_failed),
            ("franken_timed_out", franken_timed_out),
        ):
            val = slice_meta.get(key)
            if not _is_u64(val) or val != actual:
                raise ValueError(
                    f"L2 test262_language_slice {key}={val} disagrees with recomputed {actual}"
                )
        panics = slice_meta.get("franken_panics")
        if not _is_u64(panics) or (verdict == "GREEN" and panics):
            raise ValueError(f"L2 test262_language_slice invalid franken_panics={panics!r}")
        if "by_category" in slice_meta:
            if (
                sum(group["executed"] for group in by_category.values()) != executed
                or json.dumps(slice_meta["by_category"], sort_keys=True)
                != json.dumps(by_category, sort_keys=True)
            ):
                raise ValueError("L2 test262_language_slice by_category disagrees with case log")
            node_passed = sum(group["node_passed"] for group in by_category.values())
            if not _is_u64(slice_meta.get("node_passed")) or slice_meta["node_passed"] != node_passed:
                raise ValueError("L2 test262_language_slice node_passed disagrees with case log")
            if (
                not _is_u64(slice_meta.get("node_timed_out"))
                or slice_meta["node_timed_out"] != node_timeouts
                or (verdict == "GREEN" and node_timeouts)
            ):
                raise ValueError("L2 test262_language_slice invalid node_timed_out")

    hasher = hashlib.sha256()
    hasher.update(_ORACLE_L2_CASE_DIGEST_DOMAIN)
    _hash_len_prefixed_str(hasher, verdict)
    hasher.update(executed.to_bytes(8, "little"))
    hasher.update(franken_passed.to_bytes(8, "little"))
    hasher.update(franken_failed.to_bytes(8, "little"))
    hasher.update(franken_timed_out.to_bytes(8, "little"))
    for (
        test_id,
        subdir,
        node_pass,
        node_detail,
        franken_pass,
        franken_detail,
        exit_code,
        timed_out,
    ) in rows:
        hasher.update(test_id.encode("utf-8"))
        hasher.update(b"\x1f")
        hasher.update(subdir.encode("utf-8"))
        hasher.update(b"\x1f")
        hasher.update(b"1" if node_pass else b"0")
        hasher.update(b"\x1f")
        hasher.update(node_detail.encode("utf-8"))
        hasher.update(b"\x1f")
        hasher.update(b"1" if franken_pass else b"0")
        hasher.update(b"\x1f")
        hasher.update(franken_detail.encode("utf-8"))
        hasher.update(b"\x1f")
        hasher.update(str(exit_code).encode("utf-8") if exit_code is not None else b"null")
        hasher.update(b"\x1f")
        hasher.update(b"1" if timed_out else b"0")
        hasher.update(b"\x1e")

    return {
        "digest": f"sha256:{hasher.hexdigest()}",
        "case_count": executed,
        "passed_cases": franken_passed,
        "failed_cases": franken_failed,
        "verdict": verdict,
    }


def _close_receipt_tamper_errors(
    receipt: dict,
    *,
    trusted_public_key: bytes | None = None,
) -> list[str]:
    tamper = receipt.get("tamper_evidence")
    if not isinstance(tamper, dict):
        return ["close-condition receipt tamper_evidence object is missing"]
    signature = tamper.get("signature")
    if not isinstance(signature, dict):
        return ["close-condition receipt signature object is missing"]

    core = deepcopy(receipt)
    core.pop("tamper_evidence", None)
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    canonical_bytes = canonical.encode("utf-8")
    signed_preimage = (
        _CLOSE_RECEIPT_PREIMAGE_DOMAIN
        + len(canonical_bytes).to_bytes(8, "little")
        + canonical_bytes
    )
    derived = hashlib.sha256(signed_preimage).hexdigest()
    errors = []
    if not hmac.compare_digest(str(tamper.get("sha256") or ""), f"sha256:{derived}"):
        errors.append("close-condition receipt tamper hash does not match its canonical core")
    if not hmac.compare_digest(
        str(signature.get("signed_payload_sha256") or ""), derived
    ):
        errors.append("close-condition receipt signed payload hash does not match its canonical core")
    if not hmac.compare_digest(str(signature.get("algorithm") or ""), "ed25519"):
        errors.append("close-condition receipt signature algorithm must be ed25519")
    public_key = signature.get("public_key_hex")
    signature_hex = signature.get("signature_hex")
    public_key_valid = (
        isinstance(public_key, str) and re.fullmatch(r"[0-9a-f]{64}", public_key) is not None
    )
    signature_valid = (
        isinstance(signature_hex, str)
        and re.fullmatch(r"[0-9a-f]{128}", signature_hex) is not None
    )
    if not public_key_valid:
        errors.append("close-condition receipt public key must be 32 lowercase-hex bytes")
    if not signature_valid:
        errors.append("close-condition receipt signature must be 64 lowercase-hex bytes")
    if public_key_valid:
        public_key_bytes = bytes.fromhex(public_key)
        derived_key_id = derive_artifact_signing_key_id(public_key_bytes)
        if not hmac.compare_digest(str(signature.get("key_id") or ""), derived_key_id):
            errors.append("close-condition receipt key_id does not match its public key")
        if trusted_public_key is not None:
            if not hmac.compare_digest(public_key, trusted_public_key.hex()):
                errors.append(
                    "close-condition receipt signer public key does not match trusted public key"
                )
    if public_key_valid and signature_valid:
        verify_key = trusted_public_key if trusted_public_key is not None else bytes.fromhex(public_key)
        signature_error = _verify_close_receipt_ed25519_signature(
            verify_key, signed_preimage, bytes.fromhex(signature_hex)
        )
        if signature_error is not None:
            errors.append(signature_error)
    return errors


def verify_dsr_release_receipt(
    receipt_path: Path,
    *,
    trusted_public_key: bytes,
    expected_repository: str,
    expected_dsr_run_id: str,
    expected_dsr_attempt: int,
    expected_source_pins: dict[str, str],
    corpus_results_path: Path,
    l1_verdict_path: Path,
    l2_verdict_path: Path,
    l2_case_log_path: Path,
    max_age: timedelta,
    expected_compiler: str | None = None,
    expected_profile: str | None = None,
    expected_binary_sha256: str | None = None,
    min_l1_cases: int = RELEASE_MIN_L1_CASES,
    now: datetime | None = None,
) -> dict:
    """Authenticate a signed `/dsr` release completion receipt and both recomputed oracle digests."""
    result: dict = {
        "present": False,
        "provider": None,
        "repository": None,
        "run_id": None,
        "attempt": None,
        "dsr_receipt_sha256": None,
        "signer_key_id": None,
        "signer_id": None,
        "l1_recomputed_digest": None,
        "l2_recomputed_digest": None,
        "consumption_authenticated": False,
        "qualifies_for_release": False,
        "receipt_verdict": None,
        "error": None,
        "errors": [],
    }
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        msg = f"/dsr release receipt not found: {receipt_path}"
        result["error"] = msg
        result["errors"] = [msg]
        return result
    except (OSError, json.JSONDecodeError) as err:
        msg = f"/dsr release receipt is malformed: {err}"
        result["error"] = msg
        result["errors"] = [msg]
        return result
    if not isinstance(receipt, dict):
        msg = "/dsr release receipt must be a JSON object"
        result["error"] = msg
        result["errors"] = [msg]
        return result

    result["present"] = True
    errors: list[str] = []

    tamper = receipt.get("tamper_evidence")
    signature = tamper.get("signature") if isinstance(tamper, dict) else None
    core = deepcopy(receipt)
    core.pop("tamper_evidence", None)

    signed_preimage = dsr_release_receipt_signed_preimage(core)
    derived_sha = hashlib.sha256(signed_preimage).hexdigest()
    expected_tamper_sha = f"sha256:{derived_sha}"
    result["dsr_receipt_sha256"] = expected_tamper_sha
    result["provider"] = core.get("provider")
    result["repository"] = core.get("repository")
    result["run_id"] = core.get("run_id")
    result["attempt"] = core.get("attempt")
    result["receipt_verdict"] = core.get("verdict")

    trusted_pub_hex = trusted_public_key.hex()
    trusted_key_id = derive_artifact_signing_key_id(trusted_public_key)

    if not isinstance(tamper, dict) or not isinstance(signature, dict):
        errors.append("/dsr receipt tamper_evidence.signature object is missing")
    else:
        result["signer_key_id"] = signature.get("key_id")
        result["signer_id"] = signature.get("signer_id")
        if not hmac.compare_digest(str(tamper.get("sha256") or ""), expected_tamper_sha):
            errors.append("/dsr receipt tamper_evidence.sha256 does not match canonical core")
        if not hmac.compare_digest(str(signature.get("signed_payload_sha256") or ""), derived_sha):
            errors.append("/dsr receipt signed_payload_sha256 does not match canonical core")
        if not hmac.compare_digest(str(signature.get("algorithm") or ""), "ed25519"):
            errors.append("/dsr receipt signature algorithm must be ed25519")
        if not hmac.compare_digest(
            str(signature.get("trust_scope") or ""), "dsr_release_completion"
        ):
            errors.append("/dsr receipt trust_scope must be dsr_release_completion")
        if not isinstance(signature.get("signer_id"), str) or not signature["signer_id"].strip():
            errors.append("/dsr receipt signer_id must be non-empty")
        pub_hex = signature.get("public_key_hex")
        sig_hex = signature.get("signature_hex")
        if not isinstance(pub_hex, str) or not hmac.compare_digest(pub_hex, trusted_pub_hex):
            errors.append("/dsr receipt signer public key does not match trusted /dsr key")
        if not hmac.compare_digest(str(signature.get("key_id") or ""), trusted_key_id):
            errors.append("/dsr receipt signer key_id does not match trusted /dsr key_id")
        if not isinstance(sig_hex, str) or re.fullmatch(r"[0-9a-f]{128}", sig_hex) is None:
            errors.append("/dsr receipt signature_hex must be 64 lowercase-hex bytes")
        else:
            sig_err = _verify_close_receipt_ed25519_signature(
                trusted_public_key, signed_preimage, bytes.fromhex(sig_hex)
            )
            if sig_err is not None:
                errors.append(sig_err.replace("close-condition receipt", "/dsr receipt"))

    if core.get("schema_version") != DSR_RELEASE_RECEIPT_SCHEMA:
        errors.append(
            f"/dsr receipt schema_version {core.get('schema_version')!r} != {DSR_RELEASE_RECEIPT_SCHEMA!r}"
        )
    if core.get("provider") != "dsr":
        errors.append(
            f"/dsr receipt provider {core.get('provider')!r} must be 'dsr' "
            "(GitHub Actions URLs/providers are nonqualifying)"
        )
    repo = core.get("repository")
    if not isinstance(repo, str) or repo != expected_repository or len(repo.split("/")) != 2:
        errors.append(
            f"/dsr receipt repository {repo!r} does not match expected {expected_repository!r}"
        )
    run_id = core.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip() or any(c.isspace() for c in run_id):
        errors.append("/dsr receipt run_id must be a non-empty token without whitespace")
    elif not hmac.compare_digest(run_id, expected_dsr_run_id):
        errors.append(
            f"/dsr receipt run_id {run_id!r} does not match expected {expected_dsr_run_id!r}"
        )
    attempt = core.get("attempt")
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        errors.append("/dsr receipt attempt must be an integer >= 1")
    elif attempt != expected_dsr_attempt:
        errors.append(
            f"/dsr receipt attempt {attempt} does not match expected {expected_dsr_attempt}"
        )
    if core.get("run_status") != "completed":
        errors.append(
            f"/dsr receipt run_status {core.get('run_status')!r} must be 'completed'"
        )

    try:
        started_dt = _parse_rfc3339(core.get("started_at_utc"), "/dsr receipt started_at_utc")
        completed_dt = _parse_rfc3339(core.get("completed_at_utc"), "/dsr receipt completed_at_utc")
        if completed_dt < started_dt:
            errors.append("/dsr receipt completed_at_utc precedes started_at_utc")
        errors.extend(
            validate_evidence_freshness(
                core.get("completed_at_utc"),
                label="/dsr receipt completed_at_utc",
                max_age=max_age,
                now=now,
            )
        )
    except ValueError as err:
        errors.append(str(err))

    pins = core.get("source_pins")
    if not isinstance(pins, dict):
        errors.append("/dsr receipt source_pins object is missing")
    else:
        for repo_name in (
            "franken_node",
            "franken_engine",
            "frankentui",
            "fastapi_rust",
            "sqlmodel_rust",
        ):
            actual = pins.get(repo_name)
            expected = expected_source_pins.get(repo_name)
            if not isinstance(actual, str) or _GIT_SHA_RE.fullmatch(actual) is None:
                errors.append(
                    f"/dsr receipt source_pins.{repo_name} must be a lowercase 40-hex Git SHA"
                )
            elif expected is None or _GIT_SHA_RE.fullmatch(expected) is None:
                errors.append(f"expected five-repo source pin missing for {repo_name}")
            elif not hmac.compare_digest(actual, expected):
                errors.append(
                    f"/dsr receipt source_pins.{repo_name} {actual} does not match expected {expected}"
                )

    build = core.get("build")
    if not isinstance(build, dict):
        errors.append("/dsr receipt build object is missing")
    else:
        compiler = build.get("compiler")
        profile = build.get("profile")
        binary_path = build.get("binary_path")
        binary_sha = build.get("binary_sha256")
        if not isinstance(compiler, str) or not compiler.strip():
            errors.append("/dsr receipt build.compiler must be non-empty")
        elif expected_compiler is not None and compiler != expected_compiler:
            errors.append(
                f"/dsr receipt build.compiler {compiler!r} != expected {expected_compiler!r}"
            )
        if not isinstance(profile, str) or not profile.strip():
            errors.append("/dsr receipt build.profile must be non-empty")
        elif expected_profile is not None and profile != expected_profile:
            errors.append(
                f"/dsr receipt build.profile {profile!r} != expected {expected_profile!r}"
            )
        if not _is_safe_workspace_rel_path(binary_path):
            errors.append(
                f"/dsr receipt build.binary_path {binary_path!r} must be a safe workspace-relative path"
            )
        if not isinstance(binary_sha, str) or _CANONICAL_SHA256_RE.fullmatch(binary_sha) is None:
            errors.append("/dsr receipt build.binary_sha256 must be canonical sha256:<64-hex>")
        elif expected_binary_sha256 is not None and not hmac.compare_digest(
            binary_sha, expected_binary_sha256
        ):
            errors.append(
                f"/dsr receipt build.binary_sha256 {binary_sha} != expected {expected_binary_sha256}"
            )

    if core.get("consumed_oracles") != [
        "L1_product_oracle",
        "L2_engine_boundary_oracle",
    ]:
        errors.append("/dsr receipt consumed_oracles must include both L1 and L2 oracles")

    oracles = core.get("oracles")
    l1_claim = oracles.get("l1_product") if isinstance(oracles, dict) else None
    l2_claim = oracles.get("l2_engine_boundary") if isinstance(oracles, dict) else None
    if not isinstance(l1_claim, dict) or not isinstance(l2_claim, dict):
        errors.append("/dsr receipt oracles.{l1_product,l2_engine_boundary} objects are required")
    else:
        if l1_claim.get("consumed") is not True:
            errors.append("/dsr receipt did not consume L1_product_oracle")
        if l2_claim.get("consumed") is not True:
            errors.append("/dsr receipt did not consume L2_engine_boundary_oracle")

        recomputed_l1_count: int | None = None
        try:
            from scripts.check_compat_registry import read_json_object
            corpus_doc = read_json_object(corpus_results_path)
            recomputed_l1 = _l1_digest_from_document(corpus_doc, l1_verdict_path)
            if core.get("verdict") == "GREEN":
                errors.extend(_release_corpus_findings(corpus_doc))
                errors.extend(validate_evidence_freshness(
                    corpus_doc["corpus"]["generated_at_utc"],
                    label="release corpus generated_at_utc", max_age=max_age, now=now,
                ))
            result["l1_recomputed_digest"] = recomputed_l1["digest"]
            recomputed_l1_count = recomputed_l1["case_count"]
            if not hmac.compare_digest(
                str(l1_claim.get("recomputed_digest") or ""), recomputed_l1["digest"]
            ):
                errors.append(
                    f"/dsr receipt L1 recomputed_digest {l1_claim.get('recomputed_digest')!r} "
                    f"does not match live recomputed {recomputed_l1['digest']!r}"
                )
            if l1_claim.get("case_count") != recomputed_l1["case_count"]:
                errors.append(
                    f"/dsr receipt L1 case_count {l1_claim.get('case_count')!r} "
                    f"does not match live corpus count {recomputed_l1['case_count']}"
                )
            if l1_claim.get("verdict") != recomputed_l1["verdict"]:
                errors.append(
                    f"/dsr receipt L1 verdict {l1_claim.get('verdict')!r} "
                    f"does not match live L1 artifact verdict {recomputed_l1['verdict']!r}"
                )
            if recomputed_l1["case_count"] < min_l1_cases and (
                l1_claim.get("verdict") == "GREEN" or core.get("verdict") == "GREEN"
            ):
                errors.append(
                    f"release-mode requires at least {min_l1_cases} L1 corpus cases, "
                    f"got {recomputed_l1['case_count']}"
                )
        except Exception as err:
            errors.append(f"failed recomputing L1 oracle input digest: {err}")

        try:
            l2_doc = json.loads(l2_verdict_path.read_text(encoding="utf-8"))
            recomputed_l2 = _recompute_l2_observations(l2_doc, l2_case_log_path)
            errors.extend(validate_source_revision(
                l2_doc,
                label="L2 /dsr",
                expected_franken_node=expected_source_pins["franken_node"],
                expected_franken_engine=expected_source_pins["franken_engine"],
            ))
            result["l2_recomputed_digest"] = recomputed_l2["digest"]
            if not hmac.compare_digest(
                str(l2_claim.get("recomputed_digest") or ""), recomputed_l2["digest"]
            ):
                errors.append(
                    f"/dsr receipt L2 recomputed_digest {l2_claim.get('recomputed_digest')!r} "
                    f"does not match live recomputed {recomputed_l2['digest']!r}"
                )
            if l2_claim.get("case_count") != recomputed_l2["case_count"]:
                errors.append(
                    f"/dsr receipt L2 case_count {l2_claim.get('case_count')!r} "
                    f"does not match live case log count {recomputed_l2['case_count']}"
                )
            if l2_claim.get("verdict") != recomputed_l2["verdict"]:
                errors.append(
                    f"/dsr receipt L2 verdict {l2_claim.get('verdict')!r} "
                    f"does not match live L2 artifact verdict {recomputed_l2['verdict']!r}"
                )
        except Exception as err:
            errors.append(f"failed recomputing L2 oracle input digest: {err}")

        expected_verdict = (
            "GREEN"
            if core.get("run_status") == "completed"
            and l1_claim.get("consumed") is True
            and l2_claim.get("consumed") is True
            and l1_claim.get("verdict") == "GREEN"
            and l2_claim.get("verdict") == "GREEN"
            else "RED"
        )
        if core.get("verdict") != expected_verdict:
            errors.append(
                f"/dsr receipt verdict {core.get('verdict')!r} contradicts oracle verdicts "
                f"(L1={l1_claim.get('verdict')!r}, L2={l2_claim.get('verdict')!r}, status={core.get('run_status')!r})"
            )

    l1_below_min = (
        isinstance(oracles, dict)
        and isinstance(l1_claim, dict)
        and isinstance(l2_claim, dict)
        and recomputed_l1_count is not None
        and recomputed_l1_count < min_l1_cases
    )
    consumption_authenticated = len(errors) == 0
    qualifies_for_release = (
        consumption_authenticated
        and core.get("verdict") == "GREEN"
        and not l1_below_min
    )
    if l1_below_min and not any("requires at least" in e for e in errors):
        errors.append(
            f"release-mode requires at least {min_l1_cases} L1 corpus cases, "
            f"got {recomputed_l1_count}"
        )
    if consumption_authenticated and core.get("verdict") != "GREEN":
        errors.append(
            f"authenticated /dsr run {core.get('run_id')!r} attempt {core.get('attempt')} "
            f"honestly consumed measured RED oracle(s); composite release verdict remains RED"
        )

    result["consumption_authenticated"] = consumption_authenticated
    result["qualifies_for_release"] = qualifies_for_release
    result["errors"] = errors
    if errors:
        result["error"] = "; ".join(errors)
    return result


def check_release_receipt(
    receipt_path: Path,
    *,
    expected_franken_node: str,
    expected_franken_engine: str,
    max_age: timedelta,
    trusted_close_receipt_public_key: bytes | None = None,
    dsr_verification: dict | None = None,
    expected_release_run_url: str | None = None,
    now: datetime | None = None,
) -> dict:
    """Validate the live, signed composite receipt bound to an authenticated /dsr run."""
    result = {
        "present": False,
        "composite_verdict": None,
        "dimensions": {},
        "signer_key_id": None,
        "error": None,
    }
    if expected_release_run_url is not None:
        result["error"] = (
            "GitHub Actions release run URLs are nonqualifying under /dsr-only policy; "
            "use verified /dsr release receipts (or --historical-mode for read-only inspection)"
        )
        return result
    if dsr_verification is None:
        result["error"] = "release-mode requires an authenticated /dsr release receipt"
        return result
    if trusted_close_receipt_public_key is None:
        result["error"] = (
            "release-mode requires an explicitly trusted Ed25519 public key for close-condition receipt verification"
        )
        return result

    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        result["error"] = f"close-condition receipt not found: {receipt_path}"
        return result
    except (OSError, json.JSONDecodeError) as err:
        result["error"] = f"close-condition receipt is malformed: {err}"
        return result
    if not isinstance(receipt, dict):
        result["error"] = "close-condition receipt must be a JSON object"
        return result

    result["present"] = True
    result["composite_verdict"] = receipt.get("composite_verdict")
    sig_meta = (receipt.get("tamper_evidence") or {}).get("signature")
    if isinstance(sig_meta, dict):
        result["signer_key_id"] = sig_meta.get("key_id")

    errors = validate_source_revision(
        receipt,
        label="close-condition receipt",
        expected_franken_node=expected_franken_node,
        expected_franken_engine=expected_franken_engine,
    )
    errors.extend(
        validate_evidence_freshness(
            receipt.get("generated_at_utc"),
            label="close-condition receipt generated_at_utc",
            max_age=max_age,
            now=now,
        )
    )
    errors.extend(
        _close_receipt_tamper_errors(
            receipt,
            trusted_public_key=trusted_close_receipt_public_key,
        )
    )

    release_linkage = receipt.get("release_policy_linkage")
    if not isinstance(release_linkage, dict):
        errors.append("close-condition release_policy_linkage object is missing")
    else:
        if release_linkage.get("source") != DSR_RELEASE_LINKAGE_SOURCE:
            errors.append(
                f"close-condition release_policy_linkage source is {release_linkage.get('source')!r}, "
                f"expected {DSR_RELEASE_LINKAGE_SOURCE!r} (GitHub Actions URL linkage is nonqualifying)"
            )
        if release_linkage.get("consumed_oracles") != [
            "L1_product_oracle",
            "L2_engine_boundary_oracle",
        ]:
            errors.append(
                "close-condition release_policy_linkage must consume both release oracles"
            )
        dsr_link = release_linkage.get("dsr_linkage")
        if not isinstance(dsr_link, dict):
            errors.append("close-condition release_policy_linkage.dsr_linkage object is missing")
        else:
            expected_ref = (
                f"dsr://{dsr_verification.get('repository')}/runs/"
                f"{dsr_verification.get('run_id')}/attempts/{dsr_verification.get('attempt')}"
            )
            if not hmac.compare_digest(str(release_linkage.get("ci_output_ref") or ""), expected_ref):
                errors.append(
                    f"close-condition ci_output_ref {release_linkage.get('ci_output_ref')!r} != {expected_ref!r}"
                )
            if not hmac.compare_digest(
                str(dsr_link.get("dsr_receipt_sha256") or ""),
                str(dsr_verification.get("dsr_receipt_sha256") or ""),
            ):
                errors.append(
                    "close-condition dsr_linkage.dsr_receipt_sha256 does not match verified /dsr receipt"
                )
            if not hmac.compare_digest(
                str(dsr_link.get("run_id") or ""), str(dsr_verification.get("run_id") or "")
            ):
                errors.append("close-condition dsr_linkage.run_id does not match /dsr receipt")
            if dsr_link.get("attempt") != dsr_verification.get("attempt"):
                errors.append("close-condition dsr_linkage.attempt does not match /dsr receipt")
            if dsr_verification.get("l1_recomputed_digest") and not hmac.compare_digest(
                str(dsr_link.get("l1_recomputed_digest") or ""),
                str(dsr_verification.get("l1_recomputed_digest") or ""),
            ):
                errors.append(
                    "close-condition dsr_linkage.l1_recomputed_digest does not match recomputed L1 digest"
                )
            if dsr_verification.get("l2_recomputed_digest") and not hmac.compare_digest(
                str(dsr_link.get("l2_recomputed_digest") or ""),
                str(dsr_verification.get("l2_recomputed_digest") or ""),
            ):
                errors.append(
                    "close-condition dsr_linkage.l2_recomputed_digest does not match recomputed L2 digest"
                )
            if dsr_link.get("consumption_authenticated") is not True:
                errors.append("close-condition dsr_linkage.consumption_authenticated is not true")

    if receipt.get("composite_verdict") != "GREEN":
        errors.append(
            f"close-condition composite_verdict is {receipt.get('composite_verdict')!r}, expected 'GREEN'"
        )
    failing = receipt.get("failing_dimensions")
    if failing != []:
        errors.append(f"close-condition failing_dimensions must be empty, got {failing!r}")

    for field, dimension_id in (
        ("L1_product_oracle", "l1_product"),
        ("L2_engine_boundary_oracle", "l2_engine_boundary"),
        ("release_policy_linkage", "release_policy_linkage"),
    ):
        dimension = receipt.get(field)
        verdict = dimension.get("verdict") if isinstance(dimension, dict) else None
        result["dimensions"][dimension_id] = verdict
        if verdict != "GREEN":
            errors.append(f"close-condition {field} verdict is {verdict!r}, expected 'GREEN'")

    if errors:
        result["error"] = "; ".join(errors)
    return result


def check_historical_release_receipt(receipt_path: Path) -> dict:
    """Read-only inspection of historical GitHub Actions close-condition receipts.

    Never qualifies a release under `/dsr`-only owner policy.
    """
    result: dict = {
        "present": False,
        "historical_only": True,
        "qualifies_for_release": False,
        "source": None,
        "ci_output_ref": None,
        "composite_verdict": None,
        "signature_valid": False,
        "error": None,
    }
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        result["error"] = f"historical close-condition receipt not found: {receipt_path}"
        return result
    except (OSError, json.JSONDecodeError) as err:
        result["error"] = f"historical close-condition receipt is malformed: {err}"
        return result
    if not isinstance(receipt, dict):
        result["error"] = "historical close-condition receipt must be a JSON object"
        return result

    result["present"] = True
    result["composite_verdict"] = receipt.get("composite_verdict")
    linkage = receipt.get("release_policy_linkage")
    if isinstance(linkage, dict):
        result["source"] = linkage.get("source")
        result["ci_output_ref"] = linkage.get("ci_output_ref")
    tamper_errs = _close_receipt_tamper_errors(receipt, trusted_public_key=None)
    result["signature_valid"] = len(tamper_errs) == 0
    if tamper_errs:
        result["error"] = "; ".join(tamper_errs)
    return result


REQUIRED_DIMENSIONS = [
    {
        "id": "l1_product",
        "label": "L1 Product Oracle",
        "owner_track": "10.2",
        "artifact": "l1_product_verdict.json",
    },
    {
        "id": "l2_engine_boundary",
        "label": "L2 Engine-Boundary Oracle",
        "owner_track": "10.17",
        "artifact": "l2_engine_boundary_verdict.json",
    },
    {
        "id": "release_policy_linkage",
        "label": "Release Policy Linkage",
        "owner_track": "10.2",
        "artifact": "release_policy_verdict.json",
    },
]


def validate_l1_proof_carrying_evidence(data: dict) -> list[str]:
    """L1 is GREEN only when parity evidence is also proof-carrying."""
    evidence = data.get("evidence")
    if not isinstance(evidence, dict):
        return ["L1 evidence object missing"]

    proof = evidence.get("proof_carrying_effects")
    if not isinstance(proof, dict):
        return ["L1 proof_carrying_effects evidence missing"]

    # v2 embeds the receipt chain and is re-derived rather than trusted
    # (bd-qr5i2.3, mirroring the Rust doctor gate's v2 path). v1 acceptance
    # is RETIRED (bd-qr5i2.4): a declared-only summary can no longer pass —
    # regenerate the artifact from a real run with
    # `franken-node ops proof-carrying-evidence`. The v1 schema id stays
    # registered in schema_versions.rs (the registry is append-only); only
    # its acceptance here is withdrawn.
    if proof.get("schema_version") == L1_PROOF_EVIDENCE_SCHEMA_V2:
        return _validate_proof_carrying_v2(proof)

    return [
        f"L1 proof_carrying_effects schema_version {proof.get('schema_version')!r} is "
        f"unsupported: only {L1_PROOF_EVIDENCE_SCHEMA_V2} is accepted (v1 declared-summary "
        "acceptance retired; regenerate via `franken-node ops proof-carrying-evidence`)"
    ]


def _l2_evidence_path(artifacts_dir: Path, ref: str) -> Path:
    if not _is_safe_workspace_rel_path(ref):
        raise ValueError(f"unsafe L2 evidence path {ref!r}")
    # A standalone artifact directory must never borrow a missing log from
    # the checkout running the verifier.
    if artifacts_dir.parts[-2:] == ("artifacts", "oracle"):
        return artifacts_dir.parent.parent / ref
    return artifacts_dir / ref


def _validate_test262_snapshot(data: dict, details: dict) -> None:
    """Check the runner's exported metadata against the measured run."""
    evidence = data["evidence"]
    sample = evidence["test262_language_slice"]
    provenance = details["provenance"]
    selection = details.get("selection_policy")
    if not isinstance(selection, dict):
        raise ValueError("L2 details missing selection_policy")
    if (
        details.get("generated_at_utc") != data.get("timestamp")
        or details.get("case_log_path") != evidence.get("case_log_ref")
        or details.get("case_log_sha256") != evidence["case_log_sha256"]
        or details.get("full_suite_claim_allowed") is not False
        or sample.get("full_suite_claim_allowed") is not False
        or details.get("schema_version") != "franken-node/test262-language-slice/v1"
        or sample.get("schema_version") != details["schema_version"]
    ):
        raise ValueError("L2 snapshot and details metadata disagree")
    for field in (
        "test262_repo", "test262_commit", "profile", "runtime", "node_version",
        "node_sha256", "binary_sha256", "health_check_pass", "engine_pin_source",
        "timeout_secs", "frozen_modules",
    ):
        if field not in sample or json.dumps(sample[field]) != json.dumps(provenance.get(field)):
            raise ValueError(f"L2 snapshot disagrees with details {field}")
    for field in ("executed", "node_passed", "node_timed_out", "franken_timed_out", "franken_panics"):
        if not _is_u64(details["totals"].get(field)) or details["totals"][field] != sample[field]:
            raise ValueError(f"L2 details {field} disagrees with case evidence")
    if json.dumps(sample["by_category"], sort_keys=True) != json.dumps(selection.get("by_category"), sort_keys=True):
        raise ValueError("L2 details by_category disagrees with case evidence")
    timeout = sample["timeout_secs"]
    if (
        sample["test262_repo"] != "tc39/test262" or sample["test262_commit"] != TEST262_REVISION
        or sample["profile"] != "balanced" or sample["runtime"] != "franken-engine"
        or sample["node_version"] != "v26.3.0" or sample["frozen_modules"] is not True
        or sample["health_check_pass"] is not True or sample["engine_pin_source"] != "binary"
        or type(timeout) not in (int, float) or not 0 < timeout <= 5
        or any(not re.fullmatch(r"[a-f0-9]{64}", str(sample[k])) for k in ("node_sha256", "binary_sha256"))
        or sample["binary_sha256"] == sample["node_sha256"]
    ):
        raise ValueError("L2 snapshot requires a healthy pinned binary and distinct pinned reference")
    language = sample["by_category"].get("language", {}).get("executed", 0)
    if data["verdict"] == "GREEN" and language < TEST262_MIN_LANGUAGE_CASES:
        raise ValueError("L2 GREEN requires the minimum stratified language sample")


def validate_l2_evidence(artifacts_dir: Path, data: dict, case_log: Path | None = None) -> dict | None:
    """Validate both publications and the raw log, returning the checked details if supplied."""
    if data.get("dimension") != "l2_engine_boundary":
        raise ValueError("unexpected L2 artifact dimension")
    mirror_path = artifacts_dir / "l2_engine_verdict.json"
    mirror = json.loads(mirror_path.read_text(encoding="utf-8"))
    if not isinstance(mirror, dict):
        raise ValueError("L2 verdict mirror must be a JSON object")
    # Compare JSON types as well as values (True == 1 in Python).
    def published_fields(doc):
        return json.dumps({k: v for k, v in doc.items() if k != "notes"}, sort_keys=True)

    if published_fields(mirror) != published_fields(data):
        raise ValueError("L2 verdict mirror disagrees with primary")
    return validate_l2_measurements(artifacts_dir, data, case_log)


def validate_l2_measurements(artifacts_dir: Path, data: dict, case_log: Path | None = None) -> dict | None:
    """Recompute the evidence before publication and again when reading the published pair."""
    evidence = data.get("evidence")
    if not isinstance(evidence, dict):
        raise ValueError("L2 evidence object missing")
    if case_log is None:
        ref = evidence.get("case_log_ref", DEFAULT_L2_CASE_LOG_REF)
        case_log = _l2_evidence_path(artifacts_dir, ref)
    _recompute_l2_observations(data, case_log)
    snapshot = "by_category" in evidence.get("test262_language_slice", {})
    if "details_ref" not in evidence:
        if snapshot:
            raise ValueError("L2 snapshot requires details_ref")
        return None
    path = _l2_evidence_path(artifacts_dir, evidence["details_ref"])
    details = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(details, dict) or not isinstance(details.get("totals"), dict):
        raise ValueError("L2 details missing totals")
    for count, field in (("franken_passed", "tests_passed"), ("franken_failed", "tests_failed")):
        value = details["totals"].get(count)
        if not _is_u64(value) or value != evidence[field]:
            raise ValueError(f"L2 details {count} disagrees with verdict {field}")
    provenance = details.get("provenance")
    for pin, expected in (
        ("franken_node_git_sha", data["source_revision"]["franken_node_commit"]),
        ("franken_engine_commit", data["source_revision"]["franken_engine_commit"]),
        ("test262_commit", evidence.get("test262_language_slice", {}).get("test262_commit")),
    ):
        if (
            not isinstance(expected, str) or not _GIT_SHA_RE.fullmatch(expected)
            or not isinstance(provenance, dict) or provenance.get(pin) != expected
        ):
            raise ValueError(f"L2 details missing or inconsistent {pin}")
    if "case_log_sha256" in details:
        pin = details["case_log_sha256"]
        if not isinstance(pin, str) or not pin.isascii() or not hmac.compare_digest(
            pin, evidence["case_log_sha256"]
        ):
            raise ValueError("L2 details case_log_sha256 disagrees with verdict")
    if snapshot:
        _validate_test262_snapshot(data, details)
    return details


def check_dimension(
    artifacts_dir: Path,
    dim: dict,
    corpus_results_path=None,
    *,
    expected_franken_node: str | None = None,
    expected_franken_engine: str | None = None,
    max_age: timedelta | None = None,
    now: datetime | None = None,
    require_runtime_triad: bool = False,
    require_green: bool = True,
    l2_case_log: Path | None = None,
) -> dict:
    """Check a single oracle dimension."""
    artifact_path = artifacts_dir / dim["artifact"]
    result = {
        "dimension": dim["id"],
        "label": dim["label"],
        "owner_track": dim["owner_track"],
        "present": False,
        "verdict": None,
        "error": None,
    }

    if not artifact_path.exists():
        result["error"] = f"Artifact not found: {artifact_path.name}"
        return result

    result["present"] = True

    try:
        with open(artifact_path) as f:
            data = json.load(f)
    except (ValueError, OSError) as e:
        result["error"] = f"Malformed artifact: {e}"
        return result

    if not isinstance(data, dict):
        result["error"] = "Malformed artifact: expected a JSON object"
        return result
    verdict = data.get("verdict")
    if verdict not in ("GREEN", "YELLOW", "RED"):
        result["error"] = f"Invalid verdict value: {verdict}"
        return result

    result["verdict"] = verdict
    errors = []
    if require_green and verdict != "GREEN":
        errors.append(f"Verdict is {verdict}, expected GREEN")
    if expected_franken_node is not None and expected_franken_engine is not None:
        errors.extend(
            validate_source_revision(
                data,
                label=f"{dim['label']} artifact",
                expected_franken_node=expected_franken_node,
                expected_franken_engine=expected_franken_engine,
            )
        )
    if max_age is not None:
        errors.extend(
            validate_evidence_freshness(
                data.get("timestamp"),
                label=f"{dim['label']} timestamp",
                max_age=max_age,
                now=now,
            )
        )
    if dim["id"] == "l2_engine_boundary":
        try:
            validate_l2_evidence(artifacts_dir, data, l2_case_log)
        except (OSError, ValueError) as err:
            result["verdict"] = "RED"
            errors.append(f"L2 case evidence invalid: {err}")
    if dim["id"] == "l1_product":
        errors.extend(validate_l1_proof_carrying_evidence(data))
        errors.extend(validate_l1_lockstep_verdict(data))
        if corpus_results_path is not None:
            errors.extend(
                validate_l1_corpus_binding(
                    data,
                    corpus_results_path,
                    require_runtime_triad=require_runtime_triad,
                )
            )
            if (
                expected_franken_node is not None
                and expected_franken_engine is not None
                and max_age is not None
            ):
                errors.extend(
                    validate_release_corpus_binding(
                        corpus_results_path,
                        expected_franken_node=expected_franken_node,
                        expected_franken_engine=expected_franken_engine,
                        max_age=max_age,
                        now=now,
                    )
                )
    if errors:
        result["error"] = "; ".join(errors)

    return result


def _git_sha(value: str) -> str:
    normalized = value.strip().lower()
    if _GIT_SHA_RE.fullmatch(normalized) is None:
        raise argparse.ArgumentTypeError("expected a full 40-hex Git commit SHA")
    return normalized


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--consistency-mode",
        action="store_true",
        help=(
            "CI consistency gate (bd-reality-20260820-w0fc6.1): fail on malformed "
            "artifacts and on L1 GREEN declared while the corpus is below 95%%; "
            "do not require all dimensions GREEN. Release/ship still uses default "
            "or --release-mode."
        ),
    )
    parser.add_argument("--artifacts-dir", type=Path, default=DEFAULT_ARTIFACTS_DIR)
    parser.add_argument("--corpus-results", type=Path)
    parser.add_argument(
        "--release-mode",
        action="store_true",
        help=(
            "validate the live L1 and L2 artifacts plus signed /dsr completion receipt "
            "and signed composite close-condition receipt (never accepts GitHub Actions URLs)"
        ),
    )
    parser.add_argument(
        "--historical-mode",
        action="store_true",
        help=(
            "read-only inspection of historical close-condition receipts "
            "(mutually exclusive with --release-mode; always nonqualifying)"
        ),
    )
    parser.add_argument("--close-receipt", type=Path, default=DEFAULT_CLOSE_RECEIPT)
    parser.add_argument("--dsr-receipt", type=Path)
    parser.add_argument("--trusted-dsr-public-key", type=Path)
    parser.add_argument("--trusted-close-receipt-public-key", type=Path)
    parser.add_argument("--expected-dsr-run-id")
    parser.add_argument("--expected-dsr-attempt", type=int)
    parser.add_argument("--expected-repository", default=DEFAULT_DSR_REPOSITORY)
    parser.add_argument("--expected-franken-node-revision", type=_git_sha)
    parser.add_argument("--expected-franken-engine-revision", type=_git_sha)
    parser.add_argument("--expected-frankentui-revision", type=_git_sha)
    parser.add_argument("--expected-fastapi-rust-revision", type=_git_sha)
    parser.add_argument("--expected-sqlmodel-rust-revision", type=_git_sha)
    parser.add_argument("--siblings-tsv", type=Path, default=DEFAULT_SIBLINGS_TSV)
    parser.add_argument("--l2-case-log", type=Path)
    parser.add_argument("--expected-compiler")
    parser.add_argument("--expected-profile")
    parser.add_argument("--expected-binary-sha256")
    parser.add_argument("--expected-release-run-url")
    parser.add_argument("--max-age-hours", type=float)
    parser.add_argument("--section-14-report", type=Path)
    parser.add_argument("--candidate-qualification-report", type=Path)
    parser.add_argument("--compat-dashboard", type=Path)
    parser.add_argument("--compat-scoreboard", type=Path)
    parser.add_argument("--jsonl-out", type=Path)
    args = parser.parse_args(argv)

    if args.release_mode and args.historical_mode:
        parser.error("--release-mode and --historical-mode are mutually exclusive")
    revision_args = (
        args.expected_franken_node_revision,
        args.expected_franken_engine_revision,
    )
    if any(revision_args) and not all(revision_args):
        parser.error("both expected source revisions must be provided together")
    if args.max_age_hours is not None and args.max_age_hours <= 0:
        parser.error("--max-age-hours must be greater than zero")
    if args.release_mode:
        if args.expected_release_run_url is not None:
            parser.error(
                "--expected-release-run-url is forbidden in --release-mode under /dsr-only policy; "
                "use --dsr-receipt, --trusted-dsr-public-key, --expected-dsr-run-id, and --expected-dsr-attempt"
            )
        if not all(revision_args):
            parser.error("--release-mode requires both expected source revisions")
        if args.max_age_hours is None:
            parser.error("--release-mode requires --max-age-hours")
        if args.dsr_receipt is None:
            parser.error("--release-mode requires --dsr-receipt")
        if args.trusted_dsr_public_key is None:
            parser.error("--release-mode requires --trusted-dsr-public-key")
        if not args.expected_dsr_run_id or not args.expected_dsr_run_id.strip():
            parser.error("--release-mode requires --expected-dsr-run-id")
        if args.expected_dsr_attempt is None or args.expected_dsr_attempt < 1:
            parser.error("--release-mode requires --expected-dsr-attempt >= 1")
    return args


def _append_audit_jsonl(jsonl_path: Path | None, record: dict) -> None:
    if jsonl_path is None:
        return
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    with jsonl_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")


def _resolve_l2_case_log(artifacts_dir: Path, explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit
    l2_path = artifacts_dir / "l2_engine_boundary_verdict.json"
    doc = json.loads(l2_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("evidence"), dict):
        raise ValueError("L2 evidence object missing")
    ref = doc["evidence"].get("case_log_ref", DEFAULT_L2_CASE_LOG_REF)
    return _l2_evidence_path(artifacts_dir, ref)


def verify_section_14_benchmark_report(
    report_path: Path,
    *,
    expected_binary_sha256: str | None = None,
    expected_commit: str | None = None,
    expected_version: str | None = None,
    dsr_receipt_path: Path | None = None,
) -> dict:
    """Authenticate a v2 Section 14 benchmark qualification report for /dsr consumers.

    Separates structural/publication integrity from measured qualification so a valid
    published loss, a malformed favorable summary, and a same-version different-digest
    prior release are all explicitly distinguished and never silently qualified.
    """
    from scripts import check_section_14_gate as s14

    if not report_path.is_file():
        return {
            "present": False,
            "schema_version": None,
            "report_digest": None,
            "structural_verdict": "FAIL",
            "publication_verdict": "FAIL",
            "measured_verdict": "FAIL",
            "release_qualification_verdict": "BLOCKED",
            "release_qualified": False,
            "classification": "MISSING_REPORT",
            "errors": [f"section 14 report not found: {report_path}"],
        }

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        return {
            "present": True,
            "schema_version": None,
            "report_digest": None,
            "structural_verdict": "FAIL",
            "publication_verdict": "FAIL",
            "measured_verdict": "FAIL",
            "release_qualification_verdict": "BLOCKED",
            "release_qualified": False,
            "classification": "MALFORMED_PUBLICATION",
            "errors": [f"section 14 report malformed JSON: {err}"],
        }

    if not isinstance(report, dict):
        return {
            "present": True,
            "schema_version": None,
            "report_digest": None,
            "structural_verdict": "FAIL",
            "publication_verdict": "FAIL",
            "measured_verdict": "FAIL",
            "release_qualification_verdict": "BLOCKED",
            "release_qualified": False,
            "classification": "MALFORMED_PUBLICATION",
            "errors": ["section 14 report root must be a JSON object"],
        }

    dsr_view = s14.build_dsr_qualification_view(report, dsr_receipt_path)
    errors = list(dsr_view["integrity_errors"]) + list(dsr_view["dsr_candidate_binding_errors"])
    same_version_different_digest_families = []

    expected_cand = None
    if expected_binary_sha256 or expected_commit or expected_version:
        expected_cand = {
            "version": expected_version,
            "binary_sha256": expected_binary_sha256,
            "commit": expected_commit,
        }

    measured_families = report.get("measured_families")
    if not isinstance(measured_families, dict) or len(measured_families) != 6:
        errors.append("section 14 report missing 6 measured_families entries")
    else:
        for bid, fam in sorted(measured_families.items()):
            if not isinstance(fam, dict):
                errors.append(f"{bid}: measured family entry is not an object")
                continue
            if fam.get("same_version_different_digest"):
                same_version_different_digest_families.append(bid)
            if expected_cand is not None:
                cand_reasons, svdd = s14._check_candidate_compatibility(
                    fam.get("candidate") or {}, expected_cand
                )
                if svdd and bid not in same_version_different_digest_families:
                    same_version_different_digest_families.append(bid)
                for r in cand_reasons:
                    errors.append(f"{bid}:{r}")

    pub_valid = bool(report.get("publication_valid")) and not dsr_view["integrity_errors"]
    measured_pass = bool(report.get("measured_pass"))
    structural_pass = bool(report.get("structural_pass"))
    release_qualified = (
        structural_pass and pub_valid and measured_pass and len(errors) == 0 and bool(dsr_view["release_qualified"])
    )

    if not pub_valid:
        classification = "MALFORMED_PUBLICATION"
    elif same_version_different_digest_families:
        classification = "PRIOR_RELEASE_SAME_VERSION_DIFFERENT_DIGEST"
    elif not measured_pass:
        classification = "VALID_PUBLICATION_WITH_MEASURED_LOSS_OR_UNQUALIFIED"
    elif errors:
        classification = "DSR_CANDIDATE_BINDING_MISMATCH"
    else:
        classification = "QUALIFIED"

    if not release_qualified and not errors:
        errors.append(
            f"section 14 qualification blocked ({classification}): "
            f"structural={report.get('structural_verdict')} "
            f"publication={report.get('publication_verdict')} "
            f"measured={report.get('measured_verdict')}"
        )

    return {
        "present": True,
        "schema_version": report.get("schema_version"),
        "report_digest": report.get("content_hash"),
        "structural_verdict": report.get("structural_verdict"),
        "publication_verdict": "PASS" if pub_valid else "FAIL",
        "measured_verdict": report.get("measured_verdict"),
        "release_qualification_verdict": "QUALIFIED" if release_qualified else "BLOCKED",
        "release_qualified": release_qualified,
        "classification": classification,
        "same_version_different_digest_families": same_version_different_digest_families,
        "dsr_view": dsr_view,
        "errors": errors,
    }


def verify_candidate_qualification_for_dsr(
    report_path: Path,
    *,
    expected_binary_sha256: str | None = None,
    expected_commit: str | None = None,
) -> dict:
    """Authenticate a unified candidate-qualification decision report for /dsr release consumers."""
    from scripts import check_candidate_qualification as cq

    if not report_path.is_file():
        return {
            "present": False,
            "decision_verdict": "BLOCKED",
            "candidate_qualified": False,
            "errors": [f"candidate qualification report not found: {report_path}"],
        }
    try:
        decision = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        return {
            "present": True,
            "decision_verdict": "BLOCKED",
            "candidate_qualified": False,
            "errors": [f"candidate qualification report malformed JSON: {err}"],
        }
    if not isinstance(decision, dict):
        return {
            "present": True,
            "decision_verdict": "BLOCKED",
            "candidate_qualified": False,
            "errors": ["candidate qualification report root must be JSON object"],
        }

    errors = list(cq.verify_decision_integrity(decision))
    cand = ((decision.get("paths") or {}).get("candidate")) or {}
    if expected_binary_sha256:
        actual_sha = cand.get("binary_sha256")
        if not actual_sha or str(actual_sha).lower() != str(expected_binary_sha256).lower():
            errors.append(
                f"candidate binary_sha256 ({actual_sha}) != expected /dsr ({expected_binary_sha256})"
            )
    if expected_commit:
        actual_commit = cand.get("product_commit")
        if not actual_commit or not str(expected_commit).lower().startswith(str(actual_commit).lower()):
            errors.append(
                f"candidate product_commit ({actual_commit}) != expected /dsr ({expected_commit})"
            )
    if decision.get("rollback_detected"):
        errors.append(f"rollback detected: {decision.get('rollback_reasons')}")
    if decision.get("contradictions"):
        errors.append(f"contradictions detected: {decision.get('contradictions')}")
    if not decision.get("candidate_qualified"):
        errors.append(
            f"candidate qualification blocked: required_failures={decision.get('required_failures')}"
        )

    qualified = len(errors) == 0 and bool(decision.get("candidate_qualified"))
    return {
        "present": True,
        "schema_version": decision.get("schema_version"),
        "report_digest": decision.get("report_digest"),
        "decision_verdict": "QUALIFIED" if qualified else "BLOCKED",
        "candidate_qualified": qualified,
        "headline_outcomes_qualified": decision.get("headline_outcomes_qualified"),
        "sections_qualified": decision.get("sections_qualified"),
        "claims_reconciled_total": decision.get("claims_reconciled_total"),
        "errors": errors,
    }


def verify_compat_dashboard_digest_for_dsr(
    dashboard_path: Path,
    scoreboard_path: Path,
    *,
    require_green: bool = False,
) -> dict:
    """Route /dsr release verification and public scoreboard to the exact same dashboard_digest."""
    from scripts import check_compat_dashboard as cd

    routing = cd.verify_dashboard_and_scoreboard_digest(dashboard_path, scoreboard_path)
    errors = list(routing.get("details", {}).get("errors") or [])
    rel_verdict = routing.get("details", {}).get("release_qualification_verdict") or "RED"
    if require_green and rel_verdict != "GREEN":
        errors.append(f"compat dashboard release_qualification_verdict={rel_verdict} (expected GREEN)")
    ok = routing.get("status") == "PASS" and len(errors) == 0
    return {
        "present": dashboard_path.is_file() and scoreboard_path.is_file(),
        "digest_match": routing.get("status") == "PASS",
        "dashboard_digest": routing.get("details", {}).get("dashboard_digest"),
        "scoreboard_digest": routing.get("details", {}).get("scoreboard_digest"),
        "release_qualification_verdict": rel_verdict,
        "qualified": ok,
        "errors": errors,
    }


def main(argv: list[str] | None = None):
    logger = configure_test_logging("check_oracle_close_condition")
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    json_output = args.json
    artifacts_dir = args.artifacts_dir
    corpus_results_path = args.corpus_results

    timestamp = datetime.now(timezone.utc).isoformat()

    if args.historical_mode:
        hist = check_historical_release_receipt(args.close_receipt)
        hist_report = {
            "gate": "dual_oracle_close_condition",
            "mode": "historical_readonly",
            "historical_only": True,
            "qualifies_for_release": False,
            "verdict": "NONQUALIFYING_HISTORICAL",
            "timestamp": timestamp,
            "close_receipt": str(args.close_receipt),
            "historical_receipt": hist,
            "reasons": [
                "historical GitHub Actions release records are read-only and nonqualifying under /dsr-only policy"
            ]
            + ([hist["error"]] if hist.get("error") else []),
        }
        _append_audit_jsonl(
            args.jsonl_out,
            {
                "timestamp_utc": timestamp,
                "mode": "historical_readonly",
                "repository": args.expected_repository,
                "dsr_run_id": None,
                "dsr_attempt": None,
                "dsr_receipt_sha256": None,
                "dsr_signer_key_id": None,
                "dsr_signer_id": None,
                "close_receipt_key_id": None,
                "l1_recomputed_digest": None,
                "l2_recomputed_digest": None,
                "consumption_authenticated": False,
                "qualifies_for_release": False,
                "verdict": "NONQUALIFYING_HISTORICAL",
                "reasons": hist_report["reasons"],
            },
        )
        if json_output:
            print(json.dumps(hist_report, indent=2))
        else:
            print("=== Dual-Oracle Close-Condition Gate (HISTORICAL READ-ONLY) ===")
            print(f"Receipt: {args.close_receipt}")
            print("Verdict: NONQUALIFYING_HISTORICAL (qualifies_for_release=false)")
            if hist.get("error"):
                print(f"Error: {hist['error']}")
        sys.exit(0 if hist["present"] and hist["signature_valid"] else 1)

    # bd-ry7d1: on the live repo (default artifacts dir), the corpus binding
    # is enforced by default so the Rust and Python gate inputs cannot drift;
    # explicit --corpus-results opts in for custom layouts.
    if corpus_results_path is None and artifacts_dir == DEFAULT_ARTIFACTS_DIR:
        corpus_results_path = ROOT / "artifacts" / "13" / "compatibility_corpus_results.json"

    expected_node = args.expected_franken_node_revision
    expected_engine = args.expected_franken_engine_revision
    max_age = (
        timedelta(hours=args.max_age_hours) if args.max_age_hours is not None else None
    )
    dimensions = {}
    failing = []

    dimensions_to_check = (
        REQUIRED_DIMENSIONS[:2] if args.release_mode else REQUIRED_DIMENSIONS
    )
    for dim in dimensions_to_check:
        result = check_dimension(
            artifacts_dir,
            dim,
            corpus_results_path,
            expected_franken_node=expected_node,
            expected_franken_engine=expected_engine,
            max_age=max_age,
            require_runtime_triad=args.release_mode,
            require_green=not args.consistency_mode,
            l2_case_log=args.l2_case_log,
        )
        dimensions[dim["id"]] = result

        if args.consistency_mode:
            error = result.get("error") or ""
            if (
                dim["id"] == "l1_product"
                and result.get("verdict") == "RED"
            ):
                kept = [
                    part.strip()
                    for part in error.split(";")
                    if part.strip()
                    and "pass rate" not in part
                    and "below required" not in part
                ]
                error = "; ".join(kept)
                result["error"] = error or None
            if result.get("error"):
                failing.append({
                    "dimension": dim["id"],
                    "label": dim["label"],
                    "reason": result["error"],
                })
            elif (
                dim["id"] == "l1_product"
                and result.get("verdict") == "GREEN"
                and "pass rate" in (result.get("error") or "")
            ):
                failing.append({
                    "dimension": dim["id"],
                    "label": dim["label"],
                    "reason": result.get("error", "GREEN while corpus below floor"),
                })
        elif result.get("error") or result["verdict"] != "GREEN":
            failing.append({
                "dimension": dim["id"],
                "label": dim["label"],
                "reason": result.get("error", f"Verdict: {result['verdict']}"),
            })

    release_receipt = None
    dsr_verification = None
    expected_five_pins = None
    if args.release_mode:
        tsv_pins = load_sibling_pins_from_tsv(args.siblings_tsv)
        expected_five_pins = {
            "franken_node": expected_node,
            "franken_engine": expected_engine,
            "frankentui": args.expected_frankentui_revision or tsv_pins.get("frankentui"),
            "fastapi_rust": args.expected_fastapi_rust_revision or tsv_pins.get("fastapi_rust"),
            "sqlmodel_rust": args.expected_sqlmodel_rust_revision or tsv_pins.get("sqlmodel_rust"),
        }
        try:
            trusted_dsr_pub = load_trusted_ed25519_public_key(args.trusted_dsr_public_key)
        except Exception as err:
            trusted_dsr_pub = None
            dsr_verification = {
                "present": False,
                "consumption_authenticated": False,
                "qualifies_for_release": False,
                "error": f"trusted /dsr public key unreadable: {err}",
                "errors": [f"trusted /dsr public key unreadable: {err}"],
            }
        close_key_path = args.trusted_close_receipt_public_key or args.trusted_dsr_public_key
        try:
            trusted_close_pub = load_trusted_ed25519_public_key(close_key_path)
        except Exception as err:
            trusted_close_pub = None
            failing.append(
                {
                    "dimension": "composite_release_receipt",
                    "label": "Commit-bound Composite Release Receipt",
                    "reason": f"trusted close-condition public key unreadable: {err}",
                }
            )

        try:
            l2_case_log = _resolve_l2_case_log(artifacts_dir, args.l2_case_log)
        except (OSError, ValueError) as err:
            trusted_dsr_pub = None
            dsr_verification = {
                "consumption_authenticated": False,
                "qualifies_for_release": False,
                "error": f"L2 case log unavailable: {err}",
            }
        if trusted_dsr_pub is not None:
            dsr_verification = verify_dsr_release_receipt(
                args.dsr_receipt,
                trusted_public_key=trusted_dsr_pub,
                expected_repository=args.expected_repository,
                expected_dsr_run_id=args.expected_dsr_run_id,
                expected_dsr_attempt=args.expected_dsr_attempt,
                expected_source_pins=expected_five_pins,
                corpus_results_path=corpus_results_path
                or (ROOT / "artifacts" / "13" / "compatibility_corpus_results.json"),
                l1_verdict_path=artifacts_dir / "l1_product_verdict.json",
                l2_verdict_path=artifacts_dir / "l2_engine_boundary_verdict.json",
                l2_case_log_path=l2_case_log,
                max_age=max_age,
                expected_compiler=args.expected_compiler,
                expected_profile=args.expected_profile,
                expected_binary_sha256=args.expected_binary_sha256,
                min_l1_cases=RELEASE_MIN_L1_CASES,
            )

        dimensions["release_policy_linkage"] = {
            "dimension": "release_policy_linkage",
            "label": "Release Policy Linkage",
            "owner_track": "10.2",
            "present": bool(dsr_verification and dsr_verification.get("present")),
            "verdict": "GREEN"
            if (dsr_verification and dsr_verification.get("qualifies_for_release"))
            else "RED",
            "error": dsr_verification.get("error") if dsr_verification else "missing /dsr receipt",
        }
        if not dsr_verification or not dsr_verification.get("qualifies_for_release"):
            failing.append(
                {
                    "dimension": "dsr_release_receipt",
                    "label": "Authenticated /dsr Release Completion Receipt",
                    "reason": (dsr_verification or {}).get("error")
                    or "/dsr release receipt did not qualify",
                }
            )

        if trusted_close_pub is not None and dsr_verification is not None:
            release_receipt = check_release_receipt(
                args.close_receipt,
                expected_franken_node=expected_node,
                expected_franken_engine=expected_engine,
                max_age=max_age,
                trusted_close_receipt_public_key=trusted_close_pub,
                dsr_verification=dsr_verification,
            )
            if release_receipt.get("error") or release_receipt["composite_verdict"] != "GREEN":
                failing.append(
                    {
                        "dimension": "composite_release_receipt",
                        "label": "Commit-bound Composite Release Receipt",
                        "reason": release_receipt.get("error")
                        or f"Verdict: {release_receipt['composite_verdict']}",
                    }
                )

    section_14_qualification = None
    if args.section_14_report is not None:
        section_14_qualification = verify_section_14_benchmark_report(
            args.section_14_report,
            expected_binary_sha256=args.expected_binary_sha256,
            expected_commit=expected_node,
            dsr_receipt_path=args.dsr_receipt if args.release_mode else None,
        )
        if not section_14_qualification["release_qualified"]:
            failing.append(
                {
                    "dimension": "section_14_benchmarks",
                    "label": "Section 14 Measured Benchmark Qualification",
                    "reason": "; ".join(section_14_qualification["errors"]),
                }
            )

    candidate_qualification = None
    if args.candidate_qualification_report is not None:
        candidate_qualification = verify_candidate_qualification_for_dsr(
            args.candidate_qualification_report,
            expected_binary_sha256=args.expected_binary_sha256,
            expected_commit=expected_node,
        )
        if not candidate_qualification["candidate_qualified"]:
            failing.append(
                {
                    "dimension": "candidate_qualification",
                    "label": "Unified Charter H1-H7 + Sections 13-16 Candidate Qualification",
                    "reason": "; ".join(candidate_qualification["errors"]),
                }
            )

    compat_dashboard_routing = None
    if args.compat_dashboard is not None or args.compat_scoreboard is not None:
        dash_p = args.compat_dashboard or (ROOT / "artifacts" / "dashboard" / "compatibility_dashboard.json")
        board_p = args.compat_scoreboard or (ROOT / "artifacts" / "dashboard" / "compatibility_scoreboard.json")
        compat_dashboard_routing = verify_compat_dashboard_digest_for_dsr(
            dash_p, board_p, require_green=bool(args.release_mode)
        )
        if not compat_dashboard_routing["qualified"]:
            failing.append(
                {
                    "dimension": "compat_dashboard_digest",
                    "label": "Compatibility Dashboard & Public Scoreboard Digest Routing",
                    "reason": "; ".join(compat_dashboard_routing["errors"]),
                }
            )

    verdict = "PASS" if not failing else "FAIL"

    report = {
        "gate": "dual_oracle_close_condition",
        "mode": "release_dsr"
        if args.release_mode
        else ("consistency" if args.consistency_mode else "local"),
        "verdict": verdict,
        "qualifies_for_release": bool(args.release_mode and verdict == "PASS"),
        "timestamp": timestamp,
        "artifacts_dir": str(artifacts_dir),
        "corpus_results": str(corpus_results_path) if corpus_results_path else None,
        "consistency_mode": args.consistency_mode,
        "release_mode": args.release_mode,
        "expected_source_revision": (
            {
                "franken_node_commit": expected_node,
                "franken_engine_commit": expected_engine,
            }
            if expected_node is not None
            else None
        ),
        "expected_source_pins": expected_five_pins,
        "max_age_hours": args.max_age_hours,
        "close_receipt": str(args.close_receipt) if args.release_mode else None,
        "dsr_receipt": str(args.dsr_receipt) if args.release_mode else None,
        "dsr_verification": dsr_verification if args.release_mode else None,
        "section_14_qualification": section_14_qualification,
        "candidate_qualification": candidate_qualification,
        "compat_dashboard_routing": compat_dashboard_routing,
        "dimensions": {
            k: {
                "present": v["present"],
                "verdict": v["verdict"],
                "error": v.get("error"),
            }
            for k, v in dimensions.items()
        },
        "failing_dimensions": failing,
    }

    _append_audit_jsonl(
        args.jsonl_out,
        {
            "timestamp_utc": timestamp,
            "mode": report["mode"],
            "repository": args.expected_repository,
            "dsr_run_id": (dsr_verification or {}).get("run_id"),
            "dsr_attempt": (dsr_verification or {}).get("attempt"),
            "dsr_receipt_sha256": (dsr_verification or {}).get("dsr_receipt_sha256"),
            "dsr_signer_key_id": (dsr_verification or {}).get("signer_key_id"),
            "dsr_signer_id": (dsr_verification or {}).get("signer_id"),
            "close_receipt_key_id": (release_receipt or {}).get("signer_key_id"),
            "source_pins": expected_five_pins,
            "l1_recomputed_digest": (dsr_verification or {}).get("l1_recomputed_digest"),
            "l2_recomputed_digest": (dsr_verification or {}).get("l2_recomputed_digest"),
            "consumption_authenticated": bool(
                (dsr_verification or {}).get("consumption_authenticated", False)
            ),
            "qualifies_for_release": report["qualifies_for_release"],
            "verdict": verdict,
            "reasons": [f["reason"] for f in failing],
        },
    )

    if json_output:
        print(json.dumps(report, indent=2))
    else:
        print("=== Dual-Oracle Close-Condition Gate ===")
        print(f"Artifacts: {artifacts_dir}")
        print(f"Timestamp: {timestamp}")
        print()
        for dim_id, dim_data in dimensions.items():
            status = (
                "OK"
                if dim_data["verdict"] == "GREEN" and not dim_data.get("error")
                else "FAIL"
            )
            label = [d for d in REQUIRED_DIMENSIONS if d["id"] == dim_id][0]["label"]
            if dim_data["present"]:
                print(f"  [{status}] {label}: {dim_data['verdict']}")
            else:
                print(f"  [MISSING] {label}: artifact not found")
            if dim_data.get("error"):
                print(f"         Error: {dim_data['error']}")
        print()
        print(f"Verdict: {verdict}")
        if failing:
            print(f"Failing dimensions: {len(failing)}")
            for f in failing:
                print(f"  - {f['label']}: {f['reason']}")

    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
