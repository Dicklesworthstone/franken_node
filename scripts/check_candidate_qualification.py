#!/usr/bin/env python3
"""bd-reality-20260923-26n9r.90: Unified candidate qualification join across all
seven charter Section 5 outcomes, plan Sections 13 through 16, Dual-Oracle /dsr
release identity, and CLAIM-001 through CLAIM-023.

Left-joins every mandatory row against the target candidate's exact release identity:
  (claim, product_commit, engine_commit, binary_sha256, corpus_digest,
   profile, build_features, mode, reference_versions, window)

Never infers currency from two binaries both reporting the same version string (e.g.
"0.2.0"). Strictly separates measured_pass, failed, pending, inconclusive,
structural_only, missing, incomparable, stale, duplicate, and rollback_detected states,
and labels shipped vs candidate paths distinctly. Never certifies a red or incomplete
conjunction.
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

from scripts import check_oracle_close_condition as oracle
from scripts import check_section_14_gate as s14
from scripts import check_section_15_gate as s15
from scripts.lib.test_logger import configure_test_logging

BEAD_ID = "bd-reality-20260923-26n9r.90"
SCHEMA_VERSION = "franken-node/candidate-qualification-decision/v1"
SDK_SUMMARY_SCHEMA_VERSION = "franken-node/sdk-qualification-summary/v1"
DEFAULT_MAX_AGE_DAYS = 30.0

JOIN_KEYS = (
    "claim",
    "product_commit",
    "engine_commit",
    "binary_sha256",
    "corpus_digest",
    "profile",
    "build_features",
    "mode",
    "reference_versions",
    "window",
)

OUTCOME_STATES = frozenset(
    {
        "measured_pass",
        "failed",
        "pending",
        "inconclusive",
        "structural_only",
        "missing",
        "incomparable",
        "stale",
        "duplicate",
        "rollback_detected",
    }
)

PRIVATE_KEYS = frozenset(
    {
        "email",
        "contact_email",
        "phone",
        "real_name",
        "legal_name",
        "ip_address",
        "secret",
        "token",
        "api_key",
        "private_key",
        "private_notes",
    }
)

HEADLINE_TARGETS: list[dict[str, Any]] = [
    {
        "headline_id": "H1_COMPATIBILITY_95PCT",
        "claim_id": "CLAIM-001",
        "section": "13/14",
        "owner": "bd-28sz / bd-18ie / bd-reality-20260923-26n9r.12",
        "independent_proof": "bd-reality-20260923-26n9r.77 / .81 / .91",
        "requirement": ">=95% overall compatibility with core>=99%, high-value>=95%, edge>=90%, per-family>=80%, and L2 Test262 GREEN",
    },
    {
        "headline_id": "H2_MIGRATION_3X_CONFIDENCE",
        "claim_id": "CLAIM-002",
        "section": "13/14",
        "owner": "bd-2fkq / bd-reality-20260923-26n9r.66",
        "independent_proof": "bd-reality-20260923-26n9r.67 / .81 / .91",
        "requirement": ">=3.0x migration throughput (overall & holdout >=30000bp), 0% equivalence failures, and fresh non-epoch confidence evidence",
    },
    {
        "headline_id": "H3_COMPROMISE_REDUCTION_10X",
        "claim_id": "CLAIM-003",
        "section": "13/14",
        "owner": "bd-2ps7 / bd-reality-20260923-26n9r.20",
        "independent_proof": "bd-reality-20260923-26n9r.21 / .81 / .91",
        "requirement": ">=10x reduction in successful host compromise vs live Node/Bun baselines on target candidate binary",
    },
    {
        "headline_id": "H4_SIGNED_INSTALL_TEN_MIN_FIVE_SETUPS",
        "claim_id": "CLAIM-020",
        "section": "13",
        "owner": "bd-34d5 / bd-tenx3.4",
        "independent_proof": "bd-reality-20260923-26n9r.91",
        "requirement": "Signed install to safe production on 5 setups in <=10 minutes (600s) each",
    },
    {
        "headline_id": "H5_HIGH_SEVERITY_REPLAY_100PCT",
        "claim_id": "CLAIM-004",
        "section": "13/14",
        "owner": "bd-2l1k / bd-jbp1 / bd-reality-20260923-26n9r.64",
        "independent_proof": "bd-reality-20260923-26n9r.65 / .81 / .91",
        "requirement": "100% deterministic authenticated replay for high-severity incidents (legacy fixture stubs rejected)",
    },
    {
        "headline_id": "H6_THREE_PRODUCTION_OPERATORS",
        "claim_id": "CLAIM-021",
        "section": "15",
        "owner": "bd-tenx3.6",
        "independent_proof": "bd-reality-20260923-26n9r.83 / .91",
        "requirement": ">=3 independent production operators using >=3 impossible-by-default capabilities each",
    },
    {
        "headline_id": "H7_TWO_INDEPENDENT_REPLICATIONS",
        "claim_id": "CLAIM-022",
        "section": "13/16",
        "owner": "bd-whxp / bd-reality-20260923-26n9r.84",
        "independent_proof": "bd-reality-20260923-26n9r.85 / .91",
        "requirement": ">=2 independent external replications across core claims",
    },
]

# Authoritative ownership & independent proof map for all 23 registry claims (CLAIM-001..023)
CLAIM_OWNERSHIP_MAP: dict[str, dict[str, Any]] = {
    "CLAIM-001": {"owner": "bd-28sz / .12", "independent_proof": "bd-reality-20260923-26n9r.77/.81/.91", "scope": "compatibility", "headline_id": "H1_COMPATIBILITY_95PCT"},
    "CLAIM-002": {"owner": "bd-2fkq / .66", "independent_proof": "bd-reality-20260923-26n9r.67/.81/.91", "scope": "migration", "headline_id": "H2_MIGRATION_3X_CONFIDENCE"},
    "CLAIM-003": {"owner": "bd-2ps7 / .20", "independent_proof": "bd-reality-20260923-26n9r.21/.81/.91", "scope": "security_compromise", "headline_id": "H3_COMPROMISE_REDUCTION_10X"},
    "CLAIM-004": {"owner": "bd-2l1k / .64", "independent_proof": "bd-reality-20260923-26n9r.65/.81/.91", "scope": "replay", "headline_id": "H5_HIGH_SEVERITY_REPLAY_100PCT"},
    "CLAIM-005": {"owner": "bd-10.13 / trust-card", "independent_proof": "crates/franken-node/tests/trust_cli_e2e.rs", "scope": "trust_card", "headline_id": None},
    "CLAIM-006": {"owner": "bd-2a6g / revocation", "independent_proof": "bd-reality-20260923-26n9r.81", "scope": "revocation_gate", "headline_id": None},
    "CLAIM-007": {"owner": "bd-10.17 / counterfactual", "independent_proof": "crates/franken-node/tests/incident_cli_e2e.rs", "scope": "counterfactual", "headline_id": None},
    "CLAIM-008": {"owner": "bd-2djfa / lockstep", "independent_proof": "bd-reality-20260923-26n9r.12/.77", "scope": "lockstep_oracle", "headline_id": None},
    "CLAIM-009": {"owner": "bd-209w / .82", "independent_proof": "bd-reality-20260923-26n9r.83", "scope": "signed_registry", "headline_id": None},
    "CLAIM-010": {"owner": "bd-10.14 / threshold-sig", "independent_proof": "crates/franken-node/src/security/threshold_signature.rs", "scope": "threshold_ed25519", "headline_id": None},
    "CLAIM-011": {"owner": "bd-10.17 / .54", "independent_proof": "bd-reality-20260923-26n9r.55", "scope": "verifier_sdk", "headline_id": None},
    "CLAIM-012": {"owner": "workspace / forbid-unsafe", "independent_proof": "crates/franken-node/src/lib.rs + main.rs", "scope": "memory_safety", "headline_id": None},
    "CLAIM-013": {"owner": "security / constant_time", "independent_proof": "crates/franken-node/src/security/constant_time.rs", "scope": "constant_time", "headline_id": None},
    "CLAIM-014": {"owner": "security / saturating-arith", "independent_proof": "scripts/check_saturating_arithmetic.py", "scope": "arithmetic_safety", "headline_id": None},
    "CLAIM-015": {"owner": "bd-tenx3.2 / .9", "independent_proof": "bd-reality-20260923-26n9r.9/.91", "scope": "test_execution", "headline_id": None},
    "CLAIM-016": {"owner": "fuzz / cargo-fuzz", "independent_proof": "artifacts/verification/fuzz_regression_corpus_summary.json", "scope": "fuzz_harnesses", "headline_id": None},
    "CLAIM-017": {"owner": "bd-reality-20260923-26n9r.62 (/dsr-only)", "independent_proof": "bd-reality-20260923-26n9r.63", "scope": "dsr_release_ci", "headline_id": None},
    "CLAIM-018": {"owner": "bd-ka0n / .80", "independent_proof": "bd-reality-20260923-26n9r.81", "scope": "criterion_benchmarks", "headline_id": None},
    "CLAIM-019": {"owner": "bd-reality-20260923-26n9r.62", "independent_proof": "bd-reality-20260923-26n9r.63/.91", "scope": "dual_oracle", "headline_id": None},
    "CLAIM-020": {"owner": "bd-34d5 / bd-tenx3.4", "independent_proof": "bd-reality-20260923-26n9r.91", "scope": "onboarding_10min", "headline_id": "H4_SIGNED_INSTALL_TEN_MIN_FIVE_SETUPS"},
    "CLAIM-021": {"owner": "bd-tenx3.6", "independent_proof": "bd-reality-20260923-26n9r.83/.91", "scope": "production_operators", "headline_id": "H6_THREE_PRODUCTION_OPERATORS"},
    "CLAIM-022": {"owner": "bd-whxp / .84", "independent_proof": "bd-reality-20260923-26n9r.85/.91", "scope": "independent_replications", "headline_id": "H7_TWO_INDEPENDENT_REPLICATIONS"},
    "CLAIM-023": {"owner": "bd-ka0n / bd-sq3lm / .44", "independent_proof": "bd-reality-20260923-26n9r.45/.81", "scope": "hc003_latency", "headline_id": None},
}

DEFAULT_PATHS: dict[str, Path] = {
    "claims_registry": ROOT / "docs" / "CLAIMS_REGISTRY.md",
    "dsr_receipt": ROOT / "artifacts" / "oracle" / "dsr_release_receipt.json",
    "l1_verdict": ROOT / "artifacts" / "oracle" / "l1_product_verdict.json",
    "l2_verdict": ROOT / "artifacts" / "oracle" / "l2_engine_boundary_verdict.json",
    "onboarding_timing": ROOT / "artifacts" / "13" / "onboarding_timing_report.json",
    "independent_replication": ROOT / "artifacts" / "13" / "independent_replication_report.json",
    "production_use": ROOT / "artifacts" / "adoption" / "ibd_production_use.json",
    "section_13_report": ROOT / "artifacts" / "section_13" / "bd-z7bt" / "check_report.json",
    "section_14_report": ROOT / "artifacts" / "section_14" / "bd-2l4i" / "check_report.json",
    "section_15_report": ROOT / "artifacts" / "section_15" / "bd-2nre" / "check_report.json",
    "section_16_report": ROOT / "artifacts" / "section_16" / "bd-unkm" / "check_report.json",
}

LEGACY_BEFORE_BASELINE = {
    "commit": "c970b31da",
    "single_unified_decision_existed": False,
    "headline_outcomes_joined": 0,
    "claims_reconciled": 0,
    "section_14_legacy_verdict": "PASS (folded structural)",
    "section_15_legacy_verdict": "PASS (enum/fixture count)",
    "version_string_currency_trap": "two binaries both reporting 0.2.0 could not be distinguished",
}


def _canonical_json(val: Any) -> str:
    return json.dumps(val, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_file(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    return f"sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}"


def redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: redact(v)
            for k, v in obj.items()
            if str(k).lower() not in PRIVATE_KEYS
        }
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def _parse_rfc3339(ts: Any) -> dt.datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.timezone.utc)


def _read_json(path: Path | None) -> tuple[dict[str, Any] | None, str | None, str | None]:
    if path is None or not path.is_file():
        return None, None, f"missing:{path}"
    raw = path.read_bytes()
    digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return None, digest, f"malformed:{exc}"
    if not isinstance(parsed, dict):
        return None, digest, "malformed:root_not_object"
    return parsed, digest, None


def parse_claims_registry(path: Path = DEFAULT_PATHS["claims_registry"]) -> list[dict[str, Any]]:
    """Parse all 23 CLAIM-001..CLAIM-023 headers and status lines from docs/CLAIMS_REGISTRY.md."""
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8")
    blocks = re.split(r"(?=^### CLAIM-\d{3}:)", text, flags=re.M)
    out: list[dict[str, Any]] = []
    for block in blocks[1:]:
        lines = block.splitlines()
        m = re.match(r"^### (CLAIM-\d{3}):\s*(.+)$", lines[0].strip())
        if not m:
            continue
        cid, title = m.group(1), m.group(2).strip()
        status_line = next(
            (ln.strip() for ln in lines[1:] if ln.strip().startswith("- **Status**:")),
            "",
        )
        raw_status = status_line.replace("- **Status**:", "").strip()
        low = raw_status.lower()
        if low.startswith("verified") and "pending" not in low:
            norm_status = "verified"
        elif low.startswith("verified") and "pending" in low:
            norm_status = "partial_verified_pending"
        elif "pending" in low:
            norm_status = "pending"
        elif "fail" in low or "red" in low:
            norm_status = "failed"
        else:
            norm_status = "inconclusive"
        out.append({
            "claim_id": cid,
            "title": title,
            "registry_status_raw": raw_status,
            "registry_status": norm_status,
        })
    return out


def _compare_join_keys(
    row_keys: dict[str, Any],
    target_keys: dict[str, Any],
    *,
    now_utc: dt.datetime,
    max_age_days: float,
) -> tuple[list[str], list[str], bool]:
    """Compare a row's join keys against target candidate keys.

    Returns `(missing_keys, incomparable_keys, same_version_different_digest)`.
    """
    missing: list[str] = []
    incomparable: list[str] = []
    same_ver_diff_dig = False

    # Never infer currency from two binaries both reporting the same version string (e.g. 0.2.0)!
    t_ver = target_keys.get("version")
    r_ver = row_keys.get("version")

    for key in (
        "product_commit",
        "engine_commit",
        "binary_sha256",
        "corpus_digest",
        "profile",
        "build_features",
        "mode",
        "reference_versions",
    ):
        expected = target_keys.get(key)
        actual = row_keys.get(key)
        if expected is None:
            continue
        if actual is None or actual == "" or actual == [] or actual == {}:
            missing.append(key)
            continue
        if key in ("product_commit", "engine_commit"):
            a_str, e_str = str(actual).lower(), str(expected).lower()
            if a_str.endswith("-dirty") or not (a_str == e_str or e_str.startswith(a_str) or a_str.startswith(e_str)):
                incomparable.append(f"{key}:actual={actual}!=expected={expected}")
                if t_ver and r_ver and str(t_ver) == str(r_ver):
                    same_ver_diff_dig = True
        elif key == "binary_sha256":
            if str(actual).lower() != str(expected).lower():
                incomparable.append(f"{key}:actual={actual}!=expected={expected}")
                if t_ver and r_ver and str(t_ver) == str(r_ver):
                    same_ver_diff_dig = True
        elif key == "build_features":
            a_set = sorted(str(x) for x in actual) if isinstance(actual, list) else [str(actual)]
            e_set = sorted(str(x) for x in expected) if isinstance(expected, list) else [str(expected)]
            if a_set != e_set:
                incomparable.append(f"{key}:actual={a_set}!=expected={e_set}")
        elif key == "reference_versions":
            if isinstance(expected, dict) and isinstance(actual, dict):
                for rk, rv in sorted(expected.items()):
                    if rk not in actual or str(actual[rk]) != str(rv):
                        incomparable.append(f"reference_versions.{rk}:actual={actual.get(rk)}!=expected={rv}")
            elif actual != expected:
                incomparable.append(f"{key}:actual={actual}!=expected={expected}")
        else:
            if str(actual) != str(expected):
                incomparable.append(f"{key}:actual={actual}!=expected={expected}")

    # Window freshness check
    win_ts = row_keys.get("window")
    parsed_win = _parse_rfc3339(win_ts)
    if parsed_win is None:
        missing.append("window")
    elif parsed_win.year <= 1970:
        incomparable.append("window:epoch_sentinel_1970")
    else:
        age_days = (now_utc - parsed_win).total_seconds() / 86400.0
        if age_days < -0.05:
            incomparable.append(f"window:future_timestamp:{win_ts}")
        elif age_days > max_age_days:
            incomparable.append(f"window:stale:{age_days:.2f}d>{max_age_days:.2f}d")

    return missing, incomparable, same_ver_diff_dig


def _detect_rollback(
    target_candidate: dict[str, Any],
    prior_certified_release: dict[str, Any] | None,
) -> list[str]:
    """Detect whether candidate regresses or rolls back a previously certified release."""
    if not isinstance(prior_certified_release, dict):
        return []
    reasons: list[str] = []
    if target_candidate.get("is_rollback") is True or target_candidate.get("rollback_of"):
        reasons.append(f"explicit_rollback_marker:{target_candidate.get('rollback_of')}")

    prior_epoch = prior_certified_release.get("release_sequence")
    cand_epoch = target_candidate.get("release_sequence")
    if isinstance(prior_epoch, int) and isinstance(cand_epoch, int) and cand_epoch < prior_epoch:
        reasons.append(f"release_sequence_rollback:{cand_epoch}<{prior_epoch}")

    prior_ts = _parse_rfc3339(prior_certified_release.get("certified_at_utc"))
    cand_ts = _parse_rfc3339(target_candidate.get("built_at_utc"))
    if prior_ts is not None and cand_ts is not None and cand_ts < prior_ts:
        reasons.append(
            f"candidate_timestamp_precedes_prior_certified:{cand_ts.isoformat()}<{prior_ts.isoformat()}"
        )

    prior_rev = prior_certified_release.get("revoked_binary_sha256")
    if prior_rev and target_candidate.get("binary_sha256") == prior_rev:
        reasons.append(f"candidate_reuses_revoked_binary_digest:{prior_rev}")
    return reasons


def _candidate_l2(
    directory: Path, candidate: dict[str, Any], now: dt.datetime, max_age_days: float,
) -> tuple[dict[str, Any] | None, str | None]:
    """H1 must consume the same observations as the close-condition gate."""
    try:
        primary = directory / "l2_engine_boundary_verdict.json"
        doc, _, error = _read_json(primary)
        if doc is None:
            return None, error
        details = oracle.validate_l2_evidence(directory, doc)
        if doc["verdict"] != "GREEN":
            return None, f"verdict={doc['verdict']}"
        if details is None or "by_category" not in doc["evidence"].get("test262_language_slice", {}):
            return None, "missing measured Test262 snapshot"
        if doc.get("blocking_findings"):
            return None, "unresolved L2 blocking findings"
        errors = oracle.validate_source_revision(
            doc, label="L2",
            expected_franken_node=str(candidate.get("product_commit") or ""),
            expected_franken_engine=str(candidate.get("engine_commit") or ""),
        )
        errors.extend(oracle.validate_evidence_freshness(
            doc.get("timestamp"), label="L2 timestamp", now=now,
            max_age=dt.timedelta(days=max_age_days),
        ))
        prov = details["provenance"]
        refs = candidate.get("reference_versions")
        if not isinstance(refs, dict) or refs.get("node") != prov["node_version"]:
            errors.append("L2 Node reference mismatch")
        if candidate.get("profile") != prov["profile"]:
            errors.append("L2 profile mismatch")
        if str(candidate.get("binary_sha256")).removeprefix("sha256:") != prov["binary_sha256"]:
            errors.append("L2 candidate binary mismatch")
        if errors:
            return None, ", ".join(errors)
        return details, None
    except (ValueError, OSError, TypeError, OverflowError) as error:
        return None, f"invalid L2 evidence: {error}"


def build_candidate_decision(
    *,
    target_candidate: dict[str, Any] | None = None,
    shipped_release: dict[str, Any] | None = None,
    prior_certified_release: dict[str, Any] | None = None,
    section_13_report: dict[str, Any] | None = None,
    section_14_report: dict[str, Any] | None = None,
    section_15_report: dict[str, Any] | None = None,
    section_16_report: dict[str, Any] | None = None,
    dsr_receipt: dict[str, Any] | None = None,
    l1_verdict: dict[str, Any] | None = None,
    l2_artifacts_dir: Path | None = None,
    onboarding_report: dict[str, Any] | None = None,
    replication_report: dict[str, Any] | None = None,
    production_use_report: dict[str, Any] | None = None,
    evidence_rows_override: list[dict[str, Any]] | None = None,
    claims_registry_path: Path = DEFAULT_PATHS["claims_registry"],
    now_utc: dt.datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
    execute_sections: bool = False,
) -> dict[str, Any]:
    """Build the unified candidate qualification decision across H1..H7, Sections 13..16, /dsr, and 23 claims."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    now_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Load real repository artifacts when overrides aren't supplied
    dsr_dig = None
    if dsr_receipt is None:
        dsr_receipt, dsr_dig, _ = _read_json(DEFAULT_PATHS["dsr_receipt"])
    if l1_verdict is None:
        l1_verdict, _, _ = _read_json(DEFAULT_PATHS["l1_verdict"])
    if onboarding_report is None:
        onboarding_report, _, _ = _read_json(DEFAULT_PATHS["onboarding_timing"])
    if replication_report is None:
        replication_report, _, _ = _read_json(DEFAULT_PATHS["independent_replication"])
    if production_use_report is None:
        production_use_report, _, _ = _read_json(DEFAULT_PATHS["production_use"])

    if section_14_report is None:
        if execute_sections or not DEFAULT_PATHS["section_14_report"].is_file():
            section_14_report = s14.build_report(execute=execute_sections, now_utc=now, max_age_days=max_age_days)
        else:
            section_14_report, _, _ = _read_json(DEFAULT_PATHS["section_14_report"])
    if section_15_report is None:
        if execute_sections or not DEFAULT_PATHS["section_15_report"].is_file():
            section_15_report = s15.build_report(execute=execute_sections, write_outputs=False, now_utc=now)
        else:
            section_15_report, _, _ = _read_json(DEFAULT_PATHS["section_15_report"])
    if section_13_report is None:
        section_13_report, _, _ = _read_json(DEFAULT_PATHS["section_13_report"])
    if section_16_report is None:
        section_16_report, _, _ = _read_json(DEFAULT_PATHS["section_16_report"])

    # Establish shipped vs candidate path identities (never conflating two "0.2.0" builds!)
    dsr_build = (dsr_receipt or {}).get("build") if isinstance((dsr_receipt or {}).get("build"), dict) else {}
    dsr_pins = (dsr_receipt or {}).get("source_pins") if isinstance((dsr_receipt or {}).get("source_pins"), dict) else {}
    dsr_sig = ((dsr_receipt or {}).get("tamper_evidence") or {}).get("signature") or {}

    candidate_identity = dict(target_candidate) if target_candidate is not None else {
        "path_label": "candidate",
        "version": "0.2.0",
        "product_commit": dsr_pins.get("franken_node"),
        "engine_commit": dsr_pins.get("franken_engine"),
        "binary_sha256": dsr_build.get("binary_sha256"),
        "corpus_digest": None,
        "profile": dsr_build.get("profile") or "balanced",
        "build_features": dsr_build.get("features") or ["default"],
        "mode": "dsr_release_candidate",
        "reference_versions": {"node": "v26.3.0"},
        "built_at_utc": (dsr_receipt or {}).get("completed_at_utc"),
        "dsr_run_id": (dsr_receipt or {}).get("run_id"),
        "dsr_signer_id": dsr_sig.get("signer_id") or dsr_sig.get("key_id"),
    }
    candidate_identity.setdefault("path_label", "candidate")

    shipped_identity = dict(shipped_release) if shipped_release is not None else {
        "path_label": "shipped",
        "tag": "v0.2.0",
        "version": "0.2.0",
        "binary_sha256": None,
        "note": "Published release tag v0.2.0 is labeled separately from local/candidate builds; matching version strings never imply identical binary digests.",
    }
    shipped_identity.setdefault("path_label", "shipped")

    rollback_reasons = _detect_rollback(candidate_identity, prior_certified_release)

    # Authenticate /dsr release linkage row
    dsr_authenticated = (
        isinstance(dsr_receipt, dict)
        and dsr_receipt.get("provider") == "dsr"
        and dsr_receipt.get("run_status") == "completed"
        and bool(dsr_build.get("binary_sha256"))
        and bool(dsr_pins.get("franken_node"))
        and bool(dsr_pins.get("franken_engine"))
    )
    dsr_state = "measured_pass" if dsr_authenticated else ("missing" if dsr_receipt is None else "pending")

    # Build normalized joinable evidence rows from actual reports (or isolated override rows)
    rows_input: list[dict[str, Any]] = []
    if evidence_rows_override is not None:
        rows_input = list(evidence_rows_override)
    else:
        s14_fams = (section_14_report or {}).get("measured_families") or {}
        f_compat = s14_fams.get("bd-18ie") or {}
        f_perf = s14_fams.get("bd-ka0n") or {}
        f_contain = s14_fams.get("bd-2a6g") or {}
        f_replay = s14_fams.get("bd-jbp1") or {}
        f_resil = s14_fams.get("bd-2ps7") or {}
        f_mig = s14_fams.get("bd-2fkq") or {}

        l2_details, l2_error = _candidate_l2(
            l2_artifacts_dir or DEFAULT_PATHS["l2_verdict"].parent, candidate_identity, now, max_age_days,
        )
        l2_green = l2_details is not None
        h1_compat_pass = bool(f_compat.get("measured_pass")) and l2_green
        h1_state = (
            "measured_pass"
            if h1_compat_pass
            else ("failed" if (f_compat.get("raw_losses") or not l2_green) else _map_s14_status(f_compat.get("measured_status")))
        )
        rows_input.append({
            "row_id": "H1_COMPATIBILITY_95PCT",
            "claim_id": "CLAIM-001",
            "section": "13/14",
            "state": h1_state,
            "denominator": f_compat.get("denominator", 0),
            "evidence_digest": (
                "sha256:" + hashlib.sha256(_canonical_json({
                    "compat": f_compat.get("raw_input_digest"),
                    "test262": l2_details["case_log_sha256"],
                }).encode()).hexdigest() if l2_details else f_compat.get("raw_input_digest")
            ),
            "signer_identity": "l1_l2_oracle",
            "reason": (
                "compatibility >=95% + all bands/families + L2 Test262 GREEN"
                if h1_compat_pass
                else f"bd-18ie={f_compat.get('measured_status')} (losses={len(f_compat.get('raw_losses') or [])}), L2={l2_error or 'GREEN'}"
            ),
            "join_keys": {
                "claim": "CLAIM-001",
                "version": (f_compat.get("candidate") or {}).get("version"),
                "product_commit": (f_compat.get("candidate") or {}).get("commit"),
                "engine_commit": l2_details["provenance"]["franken_engine_commit"] if l2_details else None,
                "binary_sha256": (f_compat.get("candidate") or {}).get("binary_sha256"),
                "corpus_digest": (f_compat.get("candidate") or {}).get("corpus_version"),
                "profile": f_compat.get("mode"),
                "build_features": candidate_identity.get("build_features"),
                "mode": f_compat.get("mode"),
                "reference_versions": {r["name"]: r["version"] for r in (f_compat.get("references") or []) if isinstance(r, dict) and r.get("name")},
                "window": (f_compat.get("run_window") or {}).get("recorded_at_utc"),
            },
        })

        paired_study_path = ROOT / "artifacts" / "migration" / "paired_safe_production_study.json"
        paired_study, _, _ = _read_json(paired_study_path) if paired_study_path.is_file() else (None, None, None)
        paired_pass = (
            isinstance(paired_study, dict)
            and paired_study.get("schema_version") == "franken-node/migration-safe-production-study/v1"
            and paired_study.get("qualification_verdict") == "PASS"
            and int((paired_study.get("counts") or {}).get("incomplete_pairs", 1)) == 0
            and int((paired_study.get("counts") or {}).get("missing_confidence_pairs", 1)) == 0
            and (paired_study.get("predeclaration") or {}).get("target_end_state") == "actual_deployment"
        )
        h2_pass = bool(f_mig.get("measured_pass")) and paired_pass
        h2_state = (
            "measured_pass"
            if h2_pass
            else (
                _map_s14_status(f_mig.get("measured_status"))
                if not f_mig.get("measured_pass")
                else ("pending" if paired_study is None else "failed")
            )
        )
        paired_reason = (
            "paired_study=PASS"
            if paired_pass
            else (
                "paired_study=missing"
                if paired_study is None
                else f"paired_study={paired_study.get('qualification_verdict')} blockers={paired_study.get('qualification_blockers')}"
            )
        )
        rows_input.append({
            "row_id": "H2_MIGRATION_3X_CONFIDENCE",
            "claim_id": "CLAIM-002",
            "section": "13/14",
            "state": h2_state,
            "denominator": (
                int((paired_study.get("counts") or {}).get("attempted_pairs", 0))
                if isinstance(paired_study, dict)
                else f_mig.get("denominator", 0)
            ),
            "evidence_digest": (
                paired_study.get("corpus_digest")
                if isinstance(paired_study, dict) and paired_study.get("corpus_digest")
                else f_mig.get("raw_input_digest")
            ),
            "signer_identity": "franken-node-migration-throughput-harness-v1",
            "reason": (
                "migration velocity & holdout >=3x with paired safe-production confidence PASS"
                if h2_pass
                else f"bd-2fkq={f_mig.get('measured_status')}: {f_mig.get('disqualification_reasons')}; {paired_reason}"
            ),
            "join_keys": {
                "claim": "CLAIM-002",
                "version": (f_mig.get("candidate") or {}).get("version"),
                "product_commit": (
                    (paired_study.get("binary_provenance") or {}).get("measured_at_commit")
                    if isinstance(paired_study, dict)
                    else (f_mig.get("candidate") or {}).get("commit")
                ),
                "engine_commit": None,
                "binary_sha256": (
                    (paired_study.get("binary_provenance") or {}).get("sha256")
                    if isinstance(paired_study, dict)
                    else (f_mig.get("candidate") or {}).get("binary_sha256")
                ),
                "corpus_digest": (
                    paired_study.get("corpus_digest") if isinstance(paired_study, dict) else None
                ),
                "profile": (
                    paired_study.get("profile") if isinstance(paired_study, dict) else f_mig.get("mode")
                ),
                "build_features": candidate_identity.get("build_features"),
                "mode": f_mig.get("mode"),
                "reference_versions": {r["name"]: r["version"] for r in (f_mig.get("references") or []) if isinstance(r, dict) and r.get("name")},
                "window": (
                    paired_study.get("recorded_at_utc")
                    if isinstance(paired_study, dict)
                    else (f_mig.get("run_window") or {}).get("recorded_at_utc")
                ),
            },
        })

        rows_input.append({
            "row_id": "H3_COMPROMISE_REDUCTION_10X",
            "claim_id": "CLAIM-003",
            "section": "13/14",
            "state": _map_s14_status(f_resil.get("measured_status")),
            "denominator": f_resil.get("denominator", 0),
            "evidence_digest": f_resil.get("raw_input_digest"),
            "signer_identity": "adversarial-extension-runtime-bench-v2",
            "reason": (
                "compromise reduction >=10x on fresh target candidate"
                if f_resil.get("measured_pass")
                else f"bd-2ps7={f_resil.get('measured_status')}: {f_resil.get('disqualification_reasons')}"
            ),
            "join_keys": {
                "claim": "CLAIM-003",
                "version": (f_resil.get("candidate") or {}).get("version"),
                "product_commit": (f_resil.get("candidate") or {}).get("commit"),
                "engine_commit": None,
                "binary_sha256": (f_resil.get("candidate") or {}).get("binary_sha256"),
                "corpus_digest": None,
                "profile": f_resil.get("mode"),
                "build_features": candidate_identity.get("build_features"),
                "mode": f_resil.get("mode"),
                "reference_versions": {r["name"]: r["version"] for r in (f_resil.get("references") or []) if isinstance(r, dict) and r.get("name")},
                "window": (f_resil.get("run_window") or {}).get("recorded_at_utc"),
            },
        })

        # H4: Signed install on 5 setups in <=10 minutes each
        setups = (onboarding_report or {}).get("setup_results") or []
        measured_setups_pass = [
            s for s in setups
            if isinstance(s, dict)
            and s.get("status") == "pass"
            and isinstance(s.get("target_total_elapsed_seconds"), (int, float))
            and 0 < float(s["target_total_elapsed_seconds"]) <= 600.0
        ]
        h4_pass = (
            bool((onboarding_report or {}).get("target_pathway_shipped"))
            and len(measured_setups_pass) >= 5
        )
        rows_input.append({
            "row_id": "H4_SIGNED_INSTALL_TEN_MIN_FIVE_SETUPS",
            "claim_id": "CLAIM-020",
            "section": "13",
            "state": "measured_pass" if h4_pass else "pending",
            "denominator": len(setups),
            "evidence_digest": _sha256_file(DEFAULT_PATHS["onboarding_timing"]),
            "signer_identity": None,
            "reason": (
                f"{len(measured_setups_pass)}/5 setups completed <=600s"
                if h4_pass
                else f"target_pathway_shipped={bool((onboarding_report or {}).get('target_pathway_shipped'))}, passing_setups={len(measured_setups_pass)}/5"
            ),
            "join_keys": {
                "claim": "CLAIM-020",
                "window": (onboarding_report or {}).get("generated_at_utc"),
            },
        })

        # H5: 100% authenticated high-severity replay
        rows_input.append({
            "row_id": "H5_HIGH_SEVERITY_REPLAY_100PCT",
            "claim_id": "CLAIM-004",
            "section": "13/14",
            "state": _map_s14_status(f_replay.get("measured_status")),
            "denominator": f_replay.get("denominator", 0),
            "evidence_digest": f_replay.get("raw_input_digest"),
            "signer_identity": None,
            "reason": (
                "100% authenticated high-severity incident replay verified"
                if f_replay.get("measured_pass")
                else f"bd-jbp1={f_replay.get('measured_status')}: {f_replay.get('missing_reason') or f_replay.get('disqualification_reasons')}"
            ),
            "join_keys": {
                "claim": "CLAIM-004",
                "version": (f_replay.get("candidate") or {}).get("version"),
                "product_commit": (f_replay.get("candidate") or {}).get("commit"),
                "binary_sha256": (f_replay.get("candidate") or {}).get("binary_sha256"),
                "profile": f_replay.get("mode"),
                "window": (f_replay.get("run_window") or {}).get("recorded_at_utc"),
            },
        })

        # H6: >=3 independent production operators using >=3 IBD capabilities each
        op_count = int((production_use_report or {}).get("production_operator_count", 0))
        req_ops = int((production_use_report or {}).get("required_operator_count", 3))
        h6_pass = (
            str((production_use_report or {}).get("verdict", "")).lower() == "pass"
            and op_count >= req_ops
        )
        rows_input.append({
            "row_id": "H6_THREE_PRODUCTION_OPERATORS",
            "claim_id": "CLAIM-021",
            "section": "15",
            "state": "measured_pass" if h6_pass else "pending",
            "denominator": op_count,
            "evidence_digest": _sha256_file(DEFAULT_PATHS["production_use"]),
            "signer_identity": None,
            "reason": f"production_operators={op_count}/{req_ops} (owner bd-tenx3.6, verdict={(production_use_report or {}).get('verdict')})",
            "join_keys": {
                "claim": "CLAIM-021",
                "window": (production_use_report or {}).get("timestamp"),
            },
        })

        # H7: >=2 independent external replications
        rep_sum = (replication_report or {}).get("summary") or {}
        rep_passing = int(rep_sum.get("independent_replications_passing", 0))
        rep_req = int((replication_report or {}).get("required_minimum_replications", 2))
        h7_pass = str(rep_sum.get("verdict", "")).upper() == "PASS" and rep_passing >= rep_req
        rows_input.append({
            "row_id": "H7_TWO_INDEPENDENT_REPLICATIONS",
            "claim_id": "CLAIM-022",
            "section": "13/16",
            "state": "measured_pass" if h7_pass else "failed",
            "denominator": rep_passing,
            "evidence_digest": _sha256_file(DEFAULT_PATHS["independent_replication"]),
            "signer_identity": None,
            "reason": f"independent_replications_passing={rep_passing}/{rep_req} (verdict={rep_sum.get('verdict')})",
            "join_keys": {
                "claim": "CLAIM-022",
                "window": (replication_report or {}).get("generated_at_utc"),
            },
        })

        # Also add mandatory Section 13..16 summary rows + HC-003 CLAIM-023 + Containment CLAIM-006
        rows_input.append({
            "row_id": "SECTION_13_GATE",
            "claim_id": "SECTION-13",
            "section": "13",
            "state": "measured_pass" if (section_13_report or {}).get("gate_pass") is True else "failed",
            "denominator": (section_13_report or {}).get("beads_expected", 0),
            "evidence_digest": _sha256_file(DEFAULT_PATHS["section_13_report"]),
            "signer_identity": None,
            "reason": f"section_13 verdict={(section_13_report or {}).get('verdict')}",
            "join_keys": {"claim": "SECTION-13", "window": (section_13_report or {}).get("generated_at")},
        })
        rows_input.append({
            "row_id": "SECTION_14_GATE",
            "claim_id": "SECTION-14",
            "section": "14",
            "state": (
                "measured_pass"
                if (section_14_report or {}).get("release_qualified") is True
                else ("structural_only" if (section_14_report or {}).get("structural_pass") and not (section_14_report or {}).get("measured_pass") else "failed")
            ),
            "denominator": (section_14_report or {}).get("metric_families_total", 6),
            "evidence_digest": (section_14_report or {}).get("content_hash"),
            "signer_identity": None,
            "reason": f"section_14 structural={(section_14_report or {}).get('structural_verdict')}, measured={(section_14_report or {}).get('measured_verdict')}, release={(section_14_report or {}).get('release_qualification_verdict')}",
            "join_keys": {"claim": "SECTION-14", "window": (section_14_report or {}).get("evaluated_at_utc")},
        })
        rows_input.append({
            "row_id": "SECTION_15_GATE",
            "claim_id": "SECTION-15",
            "section": "15",
            "state": (
                "measured_pass"
                if (section_15_report or {}).get("gate_pass") is True
                else ("structural_only" if (section_15_report or {}).get("readiness_pass") and not (section_15_report or {}).get("observed_adoption_pass") else "failed")
            ),
            "denominator": (section_15_report or {}).get("adoption_metrics_total", 5),
            "evidence_digest": (section_15_report or {}).get("content_hash"),
            "signer_identity": None,
            "reason": f"section_15 readiness={(section_15_report or {}).get('readiness_verdict')}, observed_adoption={(section_15_report or {}).get('observed_adoption_verdict')}",
            "join_keys": {"claim": "SECTION-15", "window": (section_15_report or {}).get("generated_at")},
        })
        rows_input.append({
            "row_id": "SECTION_16_GATE",
            "claim_id": "SECTION-16",
            "section": "16",
            "state": "measured_pass" if (section_16_report or {}).get("gate_pass") is True else "failed",
            "denominator": (section_16_report or {}).get("publication_checks_total", 4),
            "evidence_digest": (section_16_report or {}).get("content_hash"),
            "signer_identity": None,
            "reason": f"section_16 verdict={(section_16_report or {}).get('verdict')}, pub={(section_16_report or {}).get('publication_checks_passing')}/{(section_16_report or {}).get('publication_checks_total')}",
            "join_keys": {"claim": "SECTION-16", "window": (section_16_report or {}).get("generated_at")},
        })
        rows_input.append({
            "row_id": "HC003_LATENCY_BUDGET",
            "claim_id": "CLAIM-023",
            "section": "14",
            "state": _map_s14_status(f_perf.get("measured_status")),
            "denominator": f_perf.get("denominator", 0),
            "evidence_digest": f_perf.get("raw_input_digest"),
            "signer_identity": None,
            "reason": f"bd-ka0n={f_perf.get('measured_status')}: losses={len(f_perf.get('raw_losses') or [])}",
            "join_keys": {
                "claim": "CLAIM-023",
                "version": (f_perf.get("candidate") or {}).get("version"),
                "product_commit": (f_perf.get("candidate") or {}).get("commit"),
                "engine_commit": (f_perf.get("candidate") or {}).get("engine_commit"),
                "binary_sha256": (f_perf.get("candidate") or {}).get("binary_sha256"),
                "profile": f_perf.get("mode"),
                "mode": f_perf.get("mode"),
                "reference_versions": {r["name"]: r["version"] for r in (f_perf.get("references") or []) if isinstance(r, dict) and r.get("name")},
                "window": (f_perf.get("run_window") or {}).get("recorded_at_utc"),
            },
        })
        rows_input.append({
            "row_id": "CONTAINMENT_REVOCATION_LATENCY",
            "claim_id": "CLAIM-006",
            "section": "14",
            "state": _map_s14_status(f_contain.get("measured_status")),
            "denominator": f_contain.get("denominator", 0),
            "evidence_digest": f_contain.get("raw_input_digest"),
            "signer_identity": None,
            "reason": f"bd-2a6g={f_contain.get('measured_status')}: {f_contain.get('disqualification_reasons')}",
            "join_keys": {
                "claim": "CLAIM-006",
                "version": (f_contain.get("candidate") or {}).get("version"),
                "product_commit": (f_contain.get("candidate") or {}).get("commit"),
                "binary_sha256": (f_contain.get("candidate") or {}).get("binary_sha256"),
                "profile": f_contain.get("mode"),
                "window": (f_contain.get("run_window") or {}).get("recorded_at_utc"),
            },
        })

    # Required row inventory (7 headline outcomes + 4 mandatory sections)
    required_row_ids = [h["headline_id"] for h in HEADLINE_TARGETS] + [
        "SECTION_13_GATE",
        "SECTION_14_GATE",
        "SECTION_15_GATE",
        "SECTION_16_GATE",
    ]

    # Left-join rows with duplicate, absent, mixed-revision, stale, policy, and contradiction detection
    rows_by_id: dict[str, list[dict[str, Any]]] = {}
    for row in rows_input:
        rid = str(row.get("row_id", ""))
        rows_by_id.setdefault(rid, []).append(row)

    joined_rows: list[dict[str, Any]] = []
    contradictions: list[str] = []
    same_version_diff_digest_rows: list[str] = []

    all_ids = list(required_row_ids) + [
        rid for rid in sorted(rows_by_id.keys()) if rid not in required_row_ids
    ]

    for rid in all_ids:
        matches = rows_by_id.get(rid, [])
        is_required = rid in required_row_ids
        if len(matches) == 0:
            joined_rows.append({
                "row_id": rid,
                "required": is_required,
                "state": "missing",
                "join_complete": False,
                "missing_keys": list(JOIN_KEYS),
                "incomparable_keys": [],
                "same_version_different_digest": False,
                "denominator": 0,
                "evidence_digest": None,
                "signer_identity": None,
                "reason": "required row absent from left join",
            })
            continue
        if len(matches) > 1:
            states_seen = sorted({str(m.get("state")) for m in matches})
            if len(states_seen) > 1:
                contradictions.append(f"duplicate_contradictory_rows:{rid}:{states_seen}")
            joined_rows.append({
                "row_id": rid,
                "required": is_required,
                "claim_id": matches[0].get("claim_id"),
                "section": matches[0].get("section"),
                "state": "duplicate",
                "join_complete": False,
                "duplicate_count": len(matches),
                "missing_keys": [],
                "incomparable_keys": [f"duplicate_row_id:{rid}(count={len(matches)})"],
                "same_version_different_digest": False,
                "denominator": matches[0].get("denominator", 0),
                "evidence_digest": matches[0].get("evidence_digest"),
                "signer_identity": matches[0].get("signer_identity"),
                "reason": f"duplicate join row ({len(matches)} occurrences); states={states_seen}",
            })
            continue

        row = matches[0]
        raw_state = str(row.get("state", "inconclusive"))
        if raw_state not in OUTCOME_STATES:
            raw_state = "inconclusive"
        row_keys = row.get("join_keys") if isinstance(row.get("join_keys"), dict) else {}
        missing_k, incomp_k, svdd = _compare_join_keys(
            row_keys,
            candidate_identity,
            now_utc=now,
            max_age_days=max_age_days,
        )
        if svdd:
            same_version_diff_digest_rows.append(rid)

        effective_state = raw_state
        if rollback_reasons:
            effective_state = "rollback_detected"
        elif raw_state == "measured_pass":
            if any(k.startswith("window:stale") or k.startswith("window:epoch") or k.startswith("window:future") for k in incomp_k):
                effective_state = "stale"
            elif incomp_k or missing_k:
                effective_state = "incomparable"

        join_complete = (len(missing_k) == 0 and len(incomp_k) == 0 and not rollback_reasons)
        joined_rows.append(redact({
            "row_id": rid,
            "required": is_required,
            "claim_id": row.get("claim_id"),
            "section": row.get("section"),
            "raw_state": raw_state,
            "state": effective_state,
            "join_complete": join_complete,
            "missing_keys": missing_k,
            "incomparable_keys": incomp_k,
            "same_version_different_digest": svdd,
            "denominator": row.get("denominator", 0),
            "evidence_digest": row.get("evidence_digest"),
            "signer_identity": row.get("signer_identity"),
            "reason": row.get("reason"),
            "join_keys": row_keys,
        }))

    joined_by_id = {r["row_id"]: r for r in joined_rows}
    joined_by_claim = {
        r["claim_id"]: r for r in joined_rows if r.get("claim_id") and str(r["claim_id"]).startswith("CLAIM-")
    }

    # Check cross-section contradictions (e.g. Section 13 PASS while H1/H5/H7 failed)
    s13_row = joined_by_id.get("SECTION_13_GATE")
    if s13_row and s13_row["raw_state"] == "measured_pass":
        for hid in ("H1_COMPATIBILITY_95PCT", "H5_HIGH_SEVERITY_REPLAY_100PCT", "H7_TWO_INDEPENDENT_REPLICATIONS"):
            hrow = joined_by_id.get(hid)
            if hrow and hrow["state"] != "measured_pass":
                contradictions.append(f"section_13_pass_contradicts_{hid}_{hrow['state']}")

    # Reconcile all 23 claims (CLAIM-001..CLAIM-023) with owner, independent proof, and reason
    parsed_claims = parse_claims_registry(claims_registry_path)
    parsed_by_id = {c["claim_id"]: c for c in parsed_claims}
    reconciled_claims: list[dict[str, Any]] = []
    for num in range(1, 24):
        cid = f"CLAIM-{num:03d}"
        meta = CLAIM_OWNERSHIP_MAP[cid]
        reg = parsed_by_id.get(cid)
        joined = joined_by_claim.get(cid)

        if reg is None:
            reg_status = "missing"
            title = "(missing from docs/CLAIMS_REGISTRY.md)"
        else:
            reg_status = reg["registry_status"]
            title = reg["title"]

        if joined is not None:
            obs_state = joined["state"]
            reason = joined["reason"]
            ev_dig = joined["evidence_digest"]
            denom = joined["denominator"]
            signer = joined["signer_identity"]
        elif reg_status == "verified":
            obs_state = "structural_only"
            reason = reg["registry_status_raw"] if reg else "verified in registry"
            ev_dig = _sha256_file(claims_registry_path)
            denom = 1
            signer = None
        elif reg_status == "partial_verified_pending":
            obs_state = "pending"
            reason = reg["registry_status_raw"] if reg else "partially verified; production proof pending"
            ev_dig = _sha256_file(claims_registry_path)
            denom = 0
            signer = None
        else:
            obs_state = "pending" if reg_status == "pending" else ("failed" if reg_status == "failed" else "inconclusive")
            reason = reg["registry_status_raw"] if reg else "missing claim"
            ev_dig = _sha256_file(claims_registry_path)
            denom = 0
            signer = None

        claim_contradiction = False
        if reg_status == "verified" and joined is not None and obs_state in {"failed", "missing", "duplicate", "rollback_detected"}:
            claim_contradiction = True
            contradictions.append(f"registry_verified_contradicts_observed:{cid}:{obs_state}")

        reconciled_claims.append({
            "claim_id": cid,
            "title": title,
            "owner": meta["owner"],
            "independent_proof": meta["independent_proof"],
            "scope": meta["scope"],
            "headline_id": meta["headline_id"],
            "registry_status": reg_status,
            "observed_state": obs_state,
            "denominator": denom,
            "evidence_digest": ev_dig,
            "signer_identity": signer,
            "contradiction": claim_contradiction,
            "reason": reason,
        })

    headline_rows = [joined_by_id[h["headline_id"]] for h in HEADLINE_TARGETS]
    headline_qualified_count = sum(1 for r in headline_rows if r["state"] == "measured_pass" and r["join_complete"])
    section_rows = [joined_by_id[sid] for sid in ("SECTION_13_GATE", "SECTION_14_GATE", "SECTION_15_GATE", "SECTION_16_GATE")]
    sections_qualified_count = sum(1 for r in section_rows if r["state"] == "measured_pass" and r["join_complete"])

    required_failures = [
        r["row_id"]
        for r in (headline_rows + section_rows)
        if not (r["state"] == "measured_pass" and r["join_complete"])
    ]
    candidate_qualified = (
        dsr_state == "measured_pass"
        and len(rollback_reasons) == 0
        and len(contradictions) == 0
        and len(required_failures) == 0
        and len(reconciled_claims) == 23
        and all(c["registry_status"] != "missing" for c in reconciled_claims)
    )
    decision_verdict = "QUALIFIED" if candidate_qualified else "BLOCKED"

    # Separate state counts across all joined rows
    state_buckets: dict[str, list[str]] = {st: [] for st in sorted(OUTCOME_STATES)}
    for r in joined_rows:
        state_buckets[r["state"]].append(r["row_id"])

    scope_union = sorted({c["scope"] for c in reconciled_claims})
    hash_surface = {
        "schema_version": SCHEMA_VERSION,
        "candidate": candidate_identity,
        "shipped": shipped_identity,
        "dsr_state": dsr_state,
        "rollback_reasons": rollback_reasons,
        "contradictions": contradictions,
        "joined_rows": joined_rows,
        "reconciled_claims": reconciled_claims,
        "decision_verdict": decision_verdict,
    }
    report_digest = hashlib.sha256(_canonical_json(hash_surface).encode("utf-8")).hexdigest()

    return redact({
        "schema_version": SCHEMA_VERSION,
        "bead_id": BEAD_ID,
        "evaluated_at_utc": now_iso,
        "decision_verdict": decision_verdict,
        "candidate_qualified": candidate_qualified,
        "verdict": "PASS" if candidate_qualified else "FAIL",
        "paths": {
            "shipped": shipped_identity,
            "candidate": candidate_identity,
        },
        "dsr_release_linkage": {
            "state": dsr_state,
            "authenticated": dsr_authenticated,
            "receipt_digest": dsr_dig,
            "run_id": candidate_identity.get("dsr_run_id"),
            "signer_identity": candidate_identity.get("dsr_signer_id"),
        },
        "rollback_detected": len(rollback_reasons) > 0,
        "rollback_reasons": rollback_reasons,
        "contradictions": contradictions,
        "same_version_different_digest_rows": same_version_diff_digest_rows,
        "headline_outcomes_qualified": headline_qualified_count,
        "headline_outcomes_total": len(HEADLINE_TARGETS),
        "sections_qualified": sections_qualified_count,
        "sections_total": 4,
        "claims_reconciled_total": len(reconciled_claims),
        "required_failures": required_failures,
        "state_buckets": state_buckets,
        "per_claim_scope_union": scope_union,
        "joined_rows": joined_rows,
        "reconciled_claims": reconciled_claims,
        "before_vs_after": {
            "before": LEGACY_BEFORE_BASELINE,
            "after": {
                "schema_version": SCHEMA_VERSION,
                "decision_verdict": decision_verdict,
                "candidate_qualified": candidate_qualified,
                "headline_outcomes_qualified": headline_qualified_count,
                "sections_qualified": sections_qualified_count,
                "claims_reconciled_total": len(reconciled_claims),
                "dsr_state": dsr_state,
                "required_failures": required_failures,
            },
        },
        "report_digest": report_digest,
    })


def _map_s14_status(status: Any) -> str:
    s = str(status or "").upper()
    if s == "PASS":
        return "measured_pass"
    if s == "STALE":
        return "stale"
    if s == "INCOMPATIBLE":
        return "incomparable"
    if s == "MISSING":
        return "missing"
    if s in ("FAIL", "MALFORMED"):
        return "failed"
    return "inconclusive"


def build_sdk_public_summary(decision: dict[str, Any]) -> dict[str, Any]:
    """Build SDK & public consumer summary preserving scope union, signed provenance, and redacted keys."""
    return redact({
        "schema_version": SDK_SUMMARY_SCHEMA_VERSION,
        "source_schema_version": decision["schema_version"],
        "report_digest": decision["report_digest"],
        "evaluated_at_utc": decision["evaluated_at_utc"],
        "decision_verdict": decision["decision_verdict"],
        "candidate_qualified": decision["candidate_qualified"],
        "shipped_path": decision["paths"]["shipped"],
        "candidate_path": decision["paths"]["candidate"],
        "dsr_release_linkage": decision["dsr_release_linkage"],
        "headline_outcomes_qualified": decision["headline_outcomes_qualified"],
        "headline_outcomes_total": decision["headline_outcomes_total"],
        "sections_qualified": decision["sections_qualified"],
        "sections_total": decision["sections_total"],
        "claims_reconciled_total": decision["claims_reconciled_total"],
        "per_claim_scope_union": decision["per_claim_scope_union"],
        "required_failures": decision["required_failures"],
        "state_buckets": decision["state_buckets"],
        "rollback_detected": decision["rollback_detected"],
        "contradictions": decision["contradictions"],
    })


def render_markdown_summary(decision: dict[str, Any]) -> str:
    """Render operator & public Markdown qualification summary."""
    lines = [
        "# Candidate Release Qualification Decision (Charter H1–H7 + Sections 13–16 + 23 Claims)",
        "",
        f"- **Schema Version:** `{decision['schema_version']}`",
        f"- **Evaluated At (UTC):** `{decision['evaluated_at_utc']}`",
        f"- **Decision Verdict:** **{decision['decision_verdict']}** (`candidate_qualified={decision['candidate_qualified']}`)",
        f"- **Shipped Path:** tag `{decision['paths']['shipped'].get('tag')}` (`version={decision['paths']['shipped'].get('version')}`, `binary_sha256={decision['paths']['shipped'].get('binary_sha256')}`)",
        f"- **Candidate Path:** `version={decision['paths']['candidate'].get('version')}`, `binary_sha256={decision['paths']['candidate'].get('binary_sha256')}`, `product_commit={decision['paths']['candidate'].get('product_commit')}`",
        f"- **Authenticated `/dsr` Release Linkage:** `{decision['dsr_release_linkage']['state']}`",
        f"- **Headline Outcomes Qualified:** `{decision['headline_outcomes_qualified']}/{decision['headline_outcomes_total']}`",
        f"- **Mandatory Sections 13–16 Qualified:** `{decision['sections_qualified']}/{decision['sections_total']}`",
        f"- **Claims Reconciled:** `{decision['claims_reconciled_total']}/23`",
        f"- **Report Digest:** `{decision['report_digest']}`",
        "",
        "## Seven Charter Outcomes & Sections 13–16 Left Join",
        "",
        "| Row ID | Claim | State | Join Complete | Missing / Incomparable Keys | Reason |",
        "|--------|-------|-------|---------------|-----------------------------|--------|",
    ]
    for row in decision["joined_rows"]:
        keys_note = ", ".join(
            [f"missing:{k}" for k in row.get("missing_keys", [])]
            + [f"incomp:{k}" for k in row.get("incomparable_keys", [])]
        ) or "none"
        lines.append(
            f"| `{row['row_id']}` | `{row.get('claim_id')}` | **{row['state']}** | "
            f"`{row['join_complete']}` | {keys_note} | {row.get('reason')} |"
        )

    lines.extend([
        "",
        "## Reconciled 23 Registry Claims (`CLAIM-001`..`CLAIM-023`)",
        "",
        "| Claim | Owner | Independent Proof | Registry | Observed State |",
        "|-------|-------|-------------------|----------|----------------|",
    ])
    for c in decision["reconciled_claims"]:
        lines.append(
            f"| `{c['claim_id']}` | `{c['owner']}` | `{c['independent_proof']}` | "
            f"`{c['registry_status']}` | **{c['observed_state']}** |"
        )
    return "\n".join(lines) + "\n"


def write_per_claim_jsonl(
    output_path: Path,
    decision: dict[str, Any],
    *,
    command: str,
) -> int:
    """Emit redacted per-claim JSONL with revision, denominator, evidence, command, signer, reason, and before/after."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    cand = decision["paths"]["candidate"]
    rows: list[dict[str, Any]] = []
    for c in decision["reconciled_claims"]:
        rows.append(redact({
            "record_type": "candidate_claim_qualification",
            "claim_id": c["claim_id"],
            "headline_id": c["headline_id"],
            "owner": c["owner"],
            "independent_proof": c["independent_proof"],
            "revision": {
                "product_commit": cand.get("product_commit"),
                "engine_commit": cand.get("engine_commit"),
                "binary_sha256": cand.get("binary_sha256"),
                "version": cand.get("version"),
            },
            "denominator": c["denominator"],
            "evidence": c["evidence_digest"],
            "command": command,
            "signer_identity": c["signer_identity"] or decision["dsr_release_linkage"].get("signer_identity"),
            "reason": c["reason"],
            "registry_status": c["registry_status"],
            "observed_state": c["observed_state"],
            "report_digest": decision["report_digest"],
            "before_vs_after": decision["before_vs_after"],
        }))
    rows.append(redact({
        "record_type": "candidate_decision_summary",
        "command": command,
        "decision_verdict": decision["decision_verdict"],
        "candidate_qualified": decision["candidate_qualified"],
        "headline_outcomes_qualified": decision["headline_outcomes_qualified"],
        "sections_qualified": decision["sections_qualified"],
        "report_digest": decision["report_digest"],
        "before_vs_after": decision["before_vs_after"],
    }))
    with output_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    return len(rows)


def verify_decision_integrity(decision: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if decision.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"unsupported schema_version: {decision.get('schema_version')!r}")
    hash_surface = {
        "schema_version": decision.get("schema_version"),
        "candidate": (decision.get("paths") or {}).get("candidate"),
        "shipped": (decision.get("paths") or {}).get("shipped"),
        "dsr_state": (decision.get("dsr_release_linkage") or {}).get("state"),
        "rollback_reasons": decision.get("rollback_reasons"),
        "contradictions": decision.get("contradictions"),
        "joined_rows": decision.get("joined_rows"),
        "reconciled_claims": decision.get("reconciled_claims"),
        "decision_verdict": decision.get("decision_verdict"),
    }
    expected = hashlib.sha256(_canonical_json(hash_surface).encode("utf-8")).hexdigest()
    if decision.get("report_digest") != expected:
        errors.append(f"report_digest mismatch: actual={decision.get('report_digest')} expected={expected}")
    return errors


def self_test() -> bool:
    claims = parse_claims_registry()
    assert len(claims) == 23, f"expected 23 claims, got {len(claims)}"
    assert len(HEADLINE_TARGETS) == 7
    decision = build_candidate_decision(execute_sections=False)
    assert decision["schema_version"] == SCHEMA_VERSION
    assert decision["claims_reconciled_total"] == 23
    assert verify_decision_integrity(decision) == []
    print("self_test: 4 checks — PASS", file=sys.stderr)
    return True


def main(argv: list[str] | None = None) -> int:
    configure_test_logging("check_candidate_qualification")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit full candidate decision JSON.")
    parser.add_argument("--markdown", action="store_true", help="Emit Markdown summary on stdout.")
    parser.add_argument("--sdk-summary", action="store_true", help="Emit SDK public summary JSON on stdout.")
    parser.add_argument("--report-out", type=Path, help="Write full decision JSON to PATH.")
    parser.add_argument("--markdown-out", type=Path, help="Write Markdown summary to PATH.")
    parser.add_argument("--sdk-summary-out", type=Path, help="Write SDK public summary JSON to PATH.")
    parser.add_argument("--jsonl-out", type=Path, help="Write redacted per-claim JSONL to PATH.")
    parser.add_argument(
        "--l2-artifacts-dir", type=Path,
        help="Read the two L2 verdicts and their referenced Test262 run from this oracle directory.",
    )
    parser.add_argument("--execute-sections", action="store_true", help="Live-execute Section 14/15 gates instead of reading cached reports.")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument("--now-utc", help="Optional fixed RFC3339 timestamp.")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    if args.self_test:
        self_test()
        return 0

    now_utc = _parse_rfc3339(args.now_utc) if args.now_utc else None
    decision = build_candidate_decision(
        now_utc=now_utc,
        max_age_days=args.max_age_days,
        execute_sections=args.execute_sections,
        l2_artifacts_dir=args.l2_artifacts_dir,
    )
    sdk_summary = build_sdk_public_summary(decision)
    md_text = render_markdown_summary(decision)

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
    if args.sdk_summary_out is not None:
        args.sdk_summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.sdk_summary_out.write_text(json.dumps(sdk_summary, indent=2) + "\n", encoding="utf-8")
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(md_text, encoding="utf-8")
    if args.jsonl_out is not None:
        cmd_str = " ".join([sys.executable, str(Path(__file__).name), *(argv if argv is not None else sys.argv[1:])])
        write_per_claim_jsonl(args.jsonl_out, decision, command=cmd_str)

    if args.sdk_summary:
        print(json.dumps(sdk_summary, indent=2))
    elif args.markdown:
        print(md_text, end="")
    elif args.json:
        print(json.dumps(decision, indent=2))
    else:
        print(
            f"Candidate Qualification ({SCHEMA_VERSION}): {decision['decision_verdict']} "
            f"(headlines={decision['headline_outcomes_qualified']}/{decision['headline_outcomes_total']}, "
            f"sections={decision['sections_qualified']}/{decision['sections_total']}, "
            f"claims={decision['claims_reconciled_total']}/23, "
            f"dsr={decision['dsr_release_linkage']['state']})"
        )
        for row in decision["joined_rows"]:
            if row["required"]:
                print(
                    f"  [{row['state']}] {row['row_id']} (join_complete={row['join_complete']}): {row['reason']}"
                )

    return 0 if decision["candidate_qualified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
