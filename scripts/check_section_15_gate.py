#!/usr/bin/env python3
"""Section 15 comprehensive verification gate (bd-2nre / bd-reality-20260923-26n9r.82).

Separates Section 15 program/API readiness checks (all 8 component beads, enterprise
integrations, reputation graph APIs, onboarding/kit definitions) from observed
adoption counts derived strictly from distinct, consented, non-revoked, non-fixture
participant records:
  - >= 1 signed extension with traced activation & monitoring
  - >= 5 distinct cohort migrations with migration-kit completion evidence
  - >= 5 distinct observed migration archetypes
  - >= 1 active independent partner
  - >= 3 reviewed published case studies (>= 2 with >= 2 measured improvements and
    >= 1 documented external venue submission)

Separates event_type, consent, publication, and venue evidence; reconciles CS-002
between artifacts/15/case_study_registry.json and docs/ecosystem/migration_case_studies.md;
retains bd-tenx3.6 (artifacts/adoption/ibd_production_use.json) as the separate production
operator outcome owner; redacts all private fields and emits pseudonymous IDs in JSONL.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging

BEAD_ID = "bd-2nre"
SECTION = "15"
SCHEMA_VERSION = "franken-node/section-15-gate/v2"
OBSERVED_LEDGER_SCHEMA_VERSION = "franken-node/section-15-observed-adoption/v1"
TITLE = "Section-wide verification gate: readiness vs observed ecosystem adoption"
SUMMARY_PATH = ROOT / "artifacts" / "section_15" / "section_15_verification_summary.md"

REPORT_OUTPUT_PATH = ROOT / "artifacts" / "section_15" / BEAD_ID / "check_report.json"
VERIFICATION_EVIDENCE_PATH = (
    ROOT / "artifacts" / "section_15" / BEAD_ID / "verification_evidence.json"
)
VERIFICATION_SUMMARY_PATH = (
    ROOT / "artifacts" / "section_15" / BEAD_ID / "verification_summary.md"
)

CASE_STUDY_REGISTRY_PATH = ROOT / "artifacts" / "15" / "case_study_registry.json"
CASE_STUDY_DOC_PATH = ROOT / "docs" / "ecosystem" / "migration_case_studies.md"
MIGRATION_COHORT_RESULTS_PATH = ROOT / "artifacts" / "15" / "migration_cohort_results.json"
OBSERVED_ADOPTION_RECORDS_PATH = ROOT / "artifacts" / "15" / "observed_adoption_records.json"
PRODUCTION_USE_PATH = ROOT / "artifacts" / "adoption" / "ibd_production_use.json"

DEFAULT_MAX_AGE_DAYS = 365.0
SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

PRIVATE_FIELD_NAMES = frozenset(
    {
        "email",
        "contact_email",
        "phone",
        "phone_number",
        "real_name",
        "legal_name",
        "full_name",
        "contact_name",
        "ip_address",
        "secret",
        "token",
        "api_key",
        "private_notes",
        "internal_contact",
        "address",
        "ssn",
    }
)

FIXTURE_URL_MARKERS = (
    "example.com",
    "example.org",
    "github.com/example/",
    "localhost",
    "127.0.0.1",
    "test-fixture",
)

DISALLOWED_EVIDENCE_CLASSES = frozenset(
    {
        "template_fixture_summary",
        "fixture",
        "test_fixture",
        "synthetic",
        "stub",
        "legacy_schema_fixture",
    }
)

INACTIVE_OR_REVOKED_STATUSES = frozenset(
    {
        "revoked",
        "suspended",
        "withdrawn",
        "draft",
        "deprecated",
        "archived",
        "inactive",
        "rejected",
    }
)

LEGACY_BEFORE_BASELINE = {
    "commit": "c970b31da",
    "schema_version": "legacy-unversioned-v1",
    "verdict": "PASS",
    "gate_pass": True,
    "extension_count_method": "bd-209w Rust enum variant count (4)",
    "partner_count_method": "bd-31tg Rust enum tier count (5)",
    "migration_usage_method": "fixture cohort_size (10 github.com/example/* rows)",
    "case_study_count_method": "template summary count (3 unconsented summaries; CS-002 mismatch)",
    "observed_participants_verified": False,
}


@dataclass(frozen=True)
class SectionEntry:
    bead: str
    criterion: str
    script: str
    test: str


SECTION_ENTRIES: list[SectionEntry] = [
    SectionEntry(
        bead="bd-209w",
        criterion="Pillar: signed extension registry with provenance and revocation",
        script="scripts/check_signed_extension_registry.py",
        test="tests/test_check_signed_extension_registry.py",
    ),
    SectionEntry(
        bead="bd-wpck",
        criterion="Pillar: migration kit ecosystem",
        script="scripts/check_migration_kit.py",
        test="tests/test_check_migration_kit.py",
    ),
    SectionEntry(
        bead="bd-3mj9",
        criterion="Pillar: enterprise governance integrations",
        script="scripts/check_enterprise_governance.py",
        test="tests/test_check_enterprise_governance.py",
    ),
    SectionEntry(
        bead="bd-1961",
        criterion="Pillar: reputation graph APIs",
        script="scripts/check_reputation_graph_apis.py",
        test="tests/test_check_reputation_graph_apis.py",
    ),
    SectionEntry(
        bead="bd-31tg",
        criterion="Pillar: partner and lighthouse programs",
        script="scripts/check_partner_lighthouse_programs.py",
        test="tests/test_check_partner_lighthouse_programs.py",
    ),
    SectionEntry(
        bead="bd-elog",
        criterion="Adoption target: automation-first safe-extension onboarding",
        script="scripts/check_safe_extension_onboarding.py",
        test="tests/test_check_safe_extension_onboarding.py",
    ),
    SectionEntry(
        bead="bd-sxt5",
        criterion="Adoption target: deterministic migration validation",
        script="scripts/check_migration_validation_cohorts.py",
        test="tests/test_check_migration_validation_cohorts.py",
    ),
    SectionEntry(
        bead="bd-cv49",
        criterion="Adoption target: published security/ops improvement case studies",
        script="scripts/check_case_study_registry.py",
        test="tests/test_check_case_study_registry.py",
    ),
]


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha256_bytes(raw: bytes) -> str:
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def _sha256_file(path: Path | None) -> str | None:
    if path is None or not path.is_file():
        return None
    return _sha256_bytes(path.read_bytes())


def _is_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(SHA256_RE.match(val))


def pseudonymize_id(raw_id: str, namespace: str = "section15") -> str:
    """Derive a deterministic non-reversible pseudonymous identifier (never exposes raw PII)."""
    digest = hashlib.sha256(f"franken-node:{namespace}:{raw_id}".encode("utf-8")).hexdigest()
    return f"anon:{digest[:16]}"


def redact_private_fields(obj: Any) -> Any:
    """Recursively remove any private/PII keys before serialization."""
    if isinstance(obj, dict):
        return {
            k: redact_private_fields(v)
            for k, v in obj.items()
            if str(k).lower() not in PRIVATE_FIELD_NAMES
        }
    if isinstance(obj, list):
        return [redact_private_fields(item) for item in obj]
    return obj


def _parse_rfc3339(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts.strip():
        return None
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _validate_timestamp(
    ts: Any,
    now_utc: datetime,
    max_age_days: float,
    field_name: str,
) -> tuple[str | None, list[str]]:
    parsed = _parse_rfc3339(ts)
    if parsed is None:
        return None, [f"invalid_date:{field_name}"]
    if parsed.year <= 1970:
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), [f"epoch_sentinel_date:{field_name}"]
    age_seconds = (now_utc - parsed).total_seconds()
    if age_seconds < -300.0:
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), [f"future_date:{field_name}"]
    age_days = age_seconds / 86400.0
    if age_days > max_age_days:
        return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), [
            f"stale_date:{field_name}:{age_days:.1f}d>{max_age_days:.1f}d"
        ]
    return parsed.strftime("%Y-%m-%dT%H:%M:%SZ"), []


def _is_fixture_text(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    low = val.lower()
    return any(marker in low for marker in FIXTURE_URL_MARKERS)


def _validate_consent(
    record: dict[str, Any],
    now_utc: datetime,
    max_age_days: float,
) -> list[str]:
    reasons: list[str] = []
    consent = record.get("consent")
    if not isinstance(consent, dict):
        return ["missing_consent_object"]
    if consent.get("revoked") is True or consent.get("revoked_at"):
        reasons.append("consent_revoked")
    if consent.get("granted") is not True:
        reasons.append("consent_not_granted")
    cid = consent.get("consent_record_id")
    if not isinstance(cid, str) or not cid.strip():
        reasons.append("missing_consent_record_id")
    _, ts_errs = _validate_timestamp(
        consent.get("consented_at"),
        now_utc,
        max_age_days=max(max_age_days, 3650.0),
        field_name="consent.consented_at",
    )
    reasons.extend(ts_errs)
    return reasons


def _validate_common_record(
    record: dict[str, Any],
    *,
    expected_event_type: str,
    now_utc: datetime,
    max_age_days: float,
) -> list[str]:
    reasons: list[str] = []
    ev_type = record.get("event_type")
    if ev_type != expected_event_type:
        reasons.append(f"disallowed_event_type:{ev_type}")
    ev_class = str(record.get("evidence_class", "")).strip().lower()
    if ev_class in DISALLOWED_EVIDENCE_CLASSES:
        reasons.append(f"disallowed_evidence_class:{ev_class}")
    if record.get("is_fixture") is True:
        reasons.append("fixture_only_record")
    if record.get("revoked") is True or record.get("revoked_at"):
        reasons.append("record_revoked")
    status = str(record.get("status", "active")).strip().lower()
    if status in INACTIVE_OR_REVOKED_STATUSES:
        reasons.append(f"inactive_or_revoked_status:{status}")
    visibility = str(record.get("visibility", "public")).strip().lower()
    if visibility == "private" or record.get("public") is False:
        reasons.append("private_record_not_public")
    reasons.extend(_validate_consent(record, now_utc, max_age_days))
    return reasons


def _read_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("JSON root must be object")
    return payload


def _safe_rel(path: Path) -> str:
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def parse_unittest_counts(output: str) -> tuple[int, int]:
    ran = 0
    failed = 0
    ran_match = re.search(r"Ran\s+(\d+)\s+tests?", output)
    if ran_match:
        ran = int(ran_match.group(1))
    failed_match = re.search(r"FAILED\s*\(([^)]*)\)", output)
    if failed_match:
        detail = failed_match.group(1)
        for key in ["failures", "errors"]:
            key_match = re.search(rf"{key}=(\d+)", detail)
            if key_match:
                failed += int(key_match.group(1))
    return ran, failed


def has_self_test(script_path: Path) -> bool:
    if not script_path.is_file():
        return False
    text = script_path.read_text(encoding="utf-8")
    return "def self_test(" in text


def evidence_passed(payload: dict[str, Any]) -> bool:
    verdict = str(payload.get("verdict", "")).upper()
    if verdict == "PASS":
        return True
    status = str(payload.get("status", "")).lower()
    if status in {"pass", "completed_with_baseline_workspace_failures"}:
        return True
    overall_status = str(payload.get("overall_status", "")).lower()
    if overall_status.startswith("pass"):
        return True
    if payload.get("overall_pass") is True or payload.get("all_passed") is True:
        return True
    checks = payload.get("checks")
    if isinstance(checks, list) and checks:
        all_true = True
        saw_flag = False
        for check in checks:
            if not isinstance(check, dict):
                all_true = False
                break
            if "pass" in check or "passed" in check:
                check_ok = bool(check.get("pass", check.get("passed", False)))
            else:
                check_status = str(check.get("status", "")).upper()
                check_ok = check_status in {"PASS", "FAIL_BASELINE"}
            saw_flag = saw_flag or check_ok
            if not check_ok:
                all_true = False
                break
        if all_true and saw_flag:
            return True
    checks_passed = payload.get("checks_passed")
    checks_total = payload.get("checks_total")
    if isinstance(checks_passed, int) and isinstance(checks_total, int) and checks_total > 0:
        if checks_passed == checks_total:
            return True
    gate_checks_passed = payload.get("gate_checks_passed")
    gate_checks_total = payload.get("gate_checks_total")
    if isinstance(gate_checks_passed, int) and isinstance(gate_checks_total, int) and gate_checks_total > 0:
        if gate_checks_passed == gate_checks_total:
            return True
    if int(payload.get("failed", 0)) == 0 and int(payload.get("passed", 0)) > 0:
        return True
    return False


def run_script(entry: SectionEntry, execute: bool = True) -> dict[str, Any]:
    script_path = ROOT / entry.script
    result: dict[str, Any] = {
        "bead": entry.bead,
        "script": entry.script,
        "exists": script_path.is_file(),
        "self_test_present": has_self_test(script_path),
        "status": "PASS",
        "exit_code": None,
        "payload": {},
        "verdict": "PASS",
    }
    if not script_path.is_file():
        result["status"] = "FAIL"
        result["verdict"] = "MISSING"
        return result
    if not execute:
        result["status"] = "PASS" if result["self_test_present"] else "FAIL"
        result["verdict"] = "PASS" if result["self_test_present"] else "NO_SELF_TEST"
        return result

    proc = subprocess.run(
        [sys.executable, str(script_path), "--json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=3600,
    )
    result["exit_code"] = proc.returncode
    parse_error = ""
    payload: dict[str, Any] = {}
    try:
        payload = json.loads(proc.stdout) if proc.stdout.strip() else {}
        if payload and not isinstance(payload, dict):
            parse_error = "json-root-not-object"
            payload = {}
    except json.JSONDecodeError:
        parse_error = "invalid-json"

    result["payload"] = payload
    result["verdict"] = str(payload.get("verdict", payload.get("status", "UNKNOWN"))).upper()
    script_ok = proc.returncode == 0 and parse_error == "" and evidence_passed(payload)
    result["status"] = "PASS" if script_ok and result["self_test_present"] else "FAIL"
    if parse_error:
        result["parse_error"] = parse_error
    if proc.stderr:
        result["stderr"] = proc.stderr.strip()[:400]
    return result


def run_unit_test(entry: SectionEntry, execute: bool = True) -> dict[str, Any]:
    test_path = ROOT / entry.test
    result: dict[str, Any] = {
        "bead": entry.bead,
        "test": entry.test,
        "exists": test_path.is_file(),
        "status": "PASS",
        "tests_ran": 0,
        "tests_failed": 0,
        "exit_code": None,
    }
    if not test_path.is_file():
        result["status"] = "FAIL"
        return result
    if not execute:
        return result

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", str(test_path), "-q", "--tb=no"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=3600,
    )
    output = f"{proc.stdout}\n{proc.stderr}"
    passed_match = re.search(r"(\d+)\s+passed", output)
    failed_match = re.search(r"(\d+)\s+failed", output)
    passed_count = int(passed_match.group(1)) if passed_match else 0
    failed_count = int(failed_match.group(1)) if failed_match else 0
    result["tests_ran"] = passed_count + failed_count
    result["tests_failed"] = failed_count
    result["exit_code"] = proc.returncode
    if proc.returncode != 0:
        result["status"] = "FAIL"
        if proc.stderr:
            result["stderr"] = proc.stderr.strip()[:400]
    return result


def load_evidence(entry: SectionEntry) -> dict[str, Any]:
    evidence_path = ROOT / "artifacts" / "section_15" / entry.bead / "verification_evidence.json"
    result: dict[str, Any] = {
        "bead": entry.bead,
        "path": _safe_rel(evidence_path),
        "exists": evidence_path.is_file(),
        "status": "PASS",
        "payload": {},
        "verdict": "PASS",
    }
    if not evidence_path.is_file():
        result["status"] = "FAIL"
        result["verdict"] = "MISSING"
        return result
    try:
        payload = _read_json(evidence_path)
    except Exception:
        result["status"] = "FAIL"
        result["verdict"] = "INVALID_JSON"
        return result
    result["payload"] = payload
    result["verdict"] = str(payload.get("verdict", payload.get("status", "UNKNOWN"))).upper()
    result["status"] = "PASS" if evidence_passed(payload) else "FAIL"
    return result


def _parse_count_from_detail(detail: str) -> int | None:
    match = re.search(r"(\d+)", detail)
    return int(match.group(1)) if match else None


def _find_check(payload: dict[str, Any], check_name: str) -> dict[str, Any] | None:
    checks = payload.get("checks")
    if not isinstance(checks, list):
        return None
    for check in checks:
        if isinstance(check, dict) and str(check.get("check")) == check_name:
            return check
    return None


def _check_pass(payload: dict[str, Any], check_name: str) -> bool:
    check = _find_check(payload, check_name)
    return bool(check.get("pass", check.get("passed", False))) if isinstance(check, dict) else False


def _count_from_check(payload: dict[str, Any], check_name: str) -> int | None:
    check = _find_check(payload, check_name)
    return _parse_count_from_detail(str(check.get("detail", ""))) if isinstance(check, dict) else None


def _load_case_study_count(path: Path = CASE_STUDY_REGISTRY_PATH) -> int | None:
    """Count template summary rows in case_study_registry.json (readiness compatibility helper)."""
    if not path.is_file():
        return None
    try:
        payload = _read_json(path)
    except Exception:
        return None
    studies = payload.get("case_studies")
    return len(studies) if isinstance(studies, list) else None


def _load_migration_usage_count(path: Path = MIGRATION_COHORT_RESULTS_PATH) -> int | None:
    """Count declared cohort project rows in migration_cohort_results.json (readiness helper)."""
    if not path.is_file():
        return None
    try:
        payload = _read_json(path)
    except Exception:
        return None
    projects = payload.get("projects")
    return len(projects) if isinstance(projects, list) else None


def reconcile_case_study_doc_and_registry(
    registry_path: Path = CASE_STUDY_REGISTRY_PATH,
    doc_path: Path = CASE_STUDY_DOC_PATH,
) -> dict[str, Any]:
    """Reconcile CS-002 and venue/consent metadata between doc and JSON registry."""
    errors: list[str] = []
    if not registry_path.is_file():
        return {"pass": False, "errors": [f"registry_missing:{registry_path}"], "registry_digest": None, "doc_digest": None}
    if not doc_path.is_file():
        return {"pass": False, "errors": [f"doc_missing:{doc_path}"], "registry_digest": _sha256_file(registry_path), "doc_digest": None}

    reg_digest = _sha256_file(registry_path)
    doc_digest = _sha256_file(doc_path)
    try:
        registry = _read_json(registry_path)
    except Exception as exc:
        return {"pass": False, "errors": [f"registry_invalid_json:{exc}"], "registry_digest": reg_digest, "doc_digest": doc_digest}

    doc_text = doc_path.read_text(encoding="utf-8")
    studies = registry.get("case_studies")
    if not isinstance(studies, list):
        return {"pass": False, "errors": ["case_studies_not_list"], "registry_digest": reg_digest, "doc_digest": doc_digest}

    by_id = {str(s.get("case_study_id", "")).lower(): s for s in studies if isinstance(s, dict)}
    cs002 = by_id.get("cs-002")
    if cs002 is None:
        errors.append("cs-002_missing_in_registry")
    else:
        pub = cs002.get("publication_status") if isinstance(cs002.get("publication_status"), dict) else {}
        venue = cs002.get("venue_evidence") if isinstance(cs002.get("venue_evidence"), dict) else {}
        if pub.get("submitted_to_industry_publication") is not False:
            errors.append("cs-002_industry_submission_flag_must_be_false")
        if pub.get("submitted_to_conference_cfp") is not True:
            errors.append("cs-002_conference_cfp_flag_must_be_true")
        if venue.get("submission_kind") != "conference_cfp_proposal":
            errors.append(f"cs-002_venue_submission_kind_mismatch:{venue.get('submission_kind')}")
        if not isinstance(venue.get("venue_name"), str) or not venue["venue_name"].strip():
            errors.append("cs-002_venue_name_missing")
        if "conference_cfp_proposal" not in doc_text and "conference CFP" not in doc_text:
            errors.append("doc_missing_cs-002_conference_cfp_proposal")
        if "submitted_to_industry_publication = false" not in doc_text:
            errors.append("doc_missing_cs-002_industry_flag_reconciliation")

    for cid, entry in sorted(by_id.items()):
        for req_key in ("event_type", "consent", "publication_evidence", "venue_evidence"):
            if req_key not in entry:
                errors.append(f"{cid}_missing_separated_field:{req_key}")

    return {
        "pass": len(errors) == 0,
        "errors": errors,
        "registry_digest": reg_digest,
        "doc_digest": doc_digest,
        "template_case_studies_count": len(by_id),
    }


def evaluate_observed_adoption(
    *,
    observed_records_path: Path | None = OBSERVED_ADOPTION_RECORDS_PATH,
    case_study_registry_path: Path | None = CASE_STUDY_REGISTRY_PATH,
    migration_cohort_path: Path | None = MIGRATION_COHORT_RESULTS_PATH,
    now_utc: datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    """Derive all Section 15 adoption counts strictly from distinct consented observed records."""
    now = now_utc or datetime.now(timezone.utc)
    ledger_digest = _sha256_file(observed_records_path)
    case_reg_digest = _sha256_file(case_study_registry_path)
    cohort_digest = _sha256_file(migration_cohort_path)

    ledger: dict[str, Any] = {}
    ledger_errors: list[str] = []
    if observed_records_path is None or not observed_records_path.is_file():
        ledger_errors.append(f"observed_records_missing:{observed_records_path}")
    else:
        try:
            ledger = _read_json(observed_records_path)
        except Exception as exc:
            ledger_errors.append(f"observed_records_malformed:{exc}")

    audit_records: list[dict[str, Any]] = []

    # 1. Signed extensions (>= 1 with traced activation & monitoring)
    seen_ext: set[tuple[str, str]] = set()
    qualifying_extensions: list[dict[str, Any]] = []
    for idx, rec in enumerate(ledger.get("signed_extensions") or []):
        if not isinstance(rec, dict):
            continue
        raw_ext_id = str(rec.get("extension_id") or f"unknown-ext-{idx}")
        raw_pub_id = str(rec.get("publisher_id") or "unknown-pub")
        pseudo_id = pseudonymize_id(f"{raw_pub_id}:{raw_ext_id}", "extension")
        reasons = _validate_common_record(
            rec, expected_event_type="signed_extension_observed", now_utc=now, max_age_days=max_age_days
        )
        if _is_fixture_text(raw_ext_id) or _is_fixture_text(raw_pub_id):
            reasons.append("fixture_identifier")
        if rec.get("signature_verified") is not True:
            reasons.append("signature_not_verified")
        if not _is_sha256(rec.get("artifact_sha256")):
            reasons.append("missing_or_invalid_artifact_sha256")
        if not _is_sha256(rec.get("activation_trace_digest")):
            reasons.append("missing_activation_trace_digest")
        if not _is_sha256(rec.get("monitoring_evidence_digest")):
            reasons.append("missing_monitoring_evidence_digest")
        obs_ts, ts_errs = _validate_timestamp(rec.get("observed_at"), now, max_age_days, "observed_at")
        reasons.extend(ts_errs)

        dedup_key = (raw_ext_id.strip().lower(), raw_pub_id.strip().lower())
        outcome = "accepted"
        if reasons:
            outcome = "rejected"
        elif dedup_key in seen_ext:
            outcome = "duplicate"
            reasons.append("duplicate_extension_participant")
        else:
            seen_ext.add(dedup_key)
            qualifying_extensions.append({
                "pseudonymous_id": pseudo_id,
                "version": str(rec.get("version") or "unknown"),
                "observed_at": obs_ts,
                "artifact_sha256": rec.get("artifact_sha256"),
                "activation_trace_digest": rec.get("activation_trace_digest"),
                "monitoring_evidence_digest": rec.get("monitoring_evidence_digest"),
            })

        audit_records.append({
            "record_kind": "signed_extension",
            "pseudonymous_id": pseudo_id,
            "event_type": rec.get("event_type"),
            "version": str(rec.get("version") or "unknown"),
            "observed_at": obs_ts,
            "source_digest": rec.get("artifact_sha256") or ledger_digest,
            "outcome": outcome,
            "rejection_reasons": reasons,
        })

    # 2. Cohort migrations (>= 5 distinct migrations with kit completion evidence) & >= 5 archetypes
    seen_mig: set[str] = set()
    qualifying_migrations: list[dict[str, Any]] = []
    qualifying_archetypes: set[str] = set()

    mig_candidates: list[tuple[dict[str, Any], str | None]] = [
        (rec, ledger_digest) for rec in (ledger.get("cohort_migrations") or []) if isinstance(rec, dict)
    ]
    # Also inspect migration_cohort_results.json rows strictly (example repos & missing artifacts rejected!)
    if migration_cohort_path is not None and migration_cohort_path.is_file():
        try:
            cohort_doc = _read_json(migration_cohort_path)
            for proj in cohort_doc.get("projects") or []:
                if isinstance(proj, dict):
                    mig_candidates.append((proj, cohort_digest))
        except Exception:
            pass

    for idx, (rec, src_dig) in enumerate(mig_candidates):
        raw_mid = str(rec.get("migration_id") or rec.get("project_id") or f"unknown-mig-{idx}")
        pseudo_id = pseudonymize_id(raw_mid, "migration")
        reasons = _validate_common_record(
            rec, expected_event_type="cohort_migration_completed", now_utc=now, max_age_days=max_age_days
        )
        pinned = rec.get("pinned_ref") if isinstance(rec.get("pinned_ref"), dict) else {}
        if _is_fixture_text(raw_mid) or _is_fixture_text(pinned.get("repo")) or _is_fixture_text(rec.get("repo")):
            reasons.append("fixture_or_example_repo")
        archetype = str(rec.get("archetype") or "").strip().lower()
        if not archetype:
            reasons.append("missing_archetype")
        kit = rec.get("kit_completion_evidence")
        if not isinstance(kit, dict):
            reasons.append("missing_kit_completion_evidence")
        else:
            if not _is_sha256(kit.get("kit_plan_digest")):
                reasons.append("missing_kit_plan_digest")
            if not _is_sha256(kit.get("audit_digest")):
                reasons.append("missing_audit_digest")
            if kit.get("validation_passed") is not True:
                reasons.append("kit_validation_not_passed")
        comp_ts, ts_errs = _validate_timestamp(
            rec.get("completed_at") or (rec.get("migration") or {}).get("executed_at"),
            now,
            max_age_days,
            "completed_at",
        )
        reasons.extend(ts_errs)

        dedup_key = raw_mid.strip().lower()
        outcome = "accepted"
        if reasons:
            outcome = "rejected"
        elif dedup_key in seen_mig:
            outcome = "duplicate"
            reasons.append("duplicate_cohort_migration")
        else:
            seen_mig.add(dedup_key)
            qualifying_archetypes.add(archetype)
            qualifying_migrations.append({
                "pseudonymous_id": pseudo_id,
                "archetype": archetype,
                "completed_at": comp_ts,
                "kit_plan_digest": kit.get("kit_plan_digest"),
                "audit_digest": kit.get("audit_digest"),
            })

        audit_records.append({
            "record_kind": "cohort_migration",
            "pseudonymous_id": pseudo_id,
            "event_type": rec.get("event_type"),
            "version": str(rec.get("version") or "unknown"),
            "observed_at": comp_ts,
            "source_digest": (kit.get("kit_plan_digest") if isinstance(kit, dict) else None) or src_dig,
            "outcome": outcome,
            "rejection_reasons": reasons,
        })

    # 3. Active independent partners (>= 1)
    seen_partners: set[str] = set()
    qualifying_partners: list[dict[str, Any]] = []
    for idx, rec in enumerate(ledger.get("active_partners") or []):
        if not isinstance(rec, dict):
            continue
        raw_pid = str(rec.get("partner_id") or f"unknown-partner-{idx}")
        pseudo_id = pseudonymize_id(raw_pid, "partner")
        reasons = _validate_common_record(
            rec, expected_event_type="independent_partner_active", now_utc=now, max_age_days=max_age_days
        )
        if _is_fixture_text(raw_pid) or _is_fixture_text(rec.get("domain")):
            reasons.append("fixture_partner_identifier")
        if rec.get("independent") is not True:
            reasons.append("partner_not_independent")
        if not _is_sha256(rec.get("signed_attestation_digest")):
            reasons.append("missing_signed_attestation_digest")
        ver_ts, ts_errs = _validate_timestamp(rec.get("verified_at"), now, max_age_days, "verified_at")
        reasons.extend(ts_errs)

        dedup_key = raw_pid.strip().lower()
        outcome = "accepted"
        if reasons:
            outcome = "rejected"
        elif dedup_key in seen_partners:
            outcome = "duplicate"
            reasons.append("duplicate_partner")
        else:
            seen_partners.add(dedup_key)
            qualifying_partners.append({
                "pseudonymous_id": pseudo_id,
                "tier": str(rec.get("tier") or "lighthouse"),
                "verified_at": ver_ts,
                "signed_attestation_digest": rec.get("signed_attestation_digest"),
            })

        audit_records.append({
            "record_kind": "active_partner",
            "pseudonymous_id": pseudo_id,
            "event_type": rec.get("event_type"),
            "version": str(rec.get("version") or "unknown"),
            "observed_at": ver_ts,
            "source_digest": rec.get("signed_attestation_digest") or ledger_digest,
            "outcome": outcome,
            "rejection_reasons": reasons,
        })

    # 4. Reviewed published case studies (>= 3, >= 2 measured improvements, >= 1 documented external submission)
    seen_studies: set[str] = set()
    qualifying_studies: list[dict[str, Any]] = []
    studies_with_two_improvements = 0
    studies_with_documented_external_submission = 0
    industry_submission_count = 0
    conference_proposal_count = 0

    study_candidates: list[tuple[dict[str, Any], str | None]] = [
        (rec, ledger_digest) for rec in (ledger.get("case_studies") or []) if isinstance(rec, dict)
    ]
    if case_study_registry_path is not None and case_study_registry_path.is_file():
        try:
            reg_doc = _read_json(case_study_registry_path)
            for item in reg_doc.get("case_studies") or []:
                if isinstance(item, dict):
                    study_candidates.append((item, case_reg_digest))
        except Exception:
            pass

    for idx, (rec, src_dig) in enumerate(study_candidates):
        raw_sid = str(rec.get("case_study_id") or f"unknown-cs-{idx}")
        pseudo_id = pseudonymize_id(raw_sid, "case_study")
        reasons = _validate_common_record(
            rec, expected_event_type="published_case_study", now_utc=now, max_age_days=max_age_days
        )
        pub_ev = rec.get("publication_evidence")
        if not isinstance(pub_ev, dict):
            reasons.append("missing_publication_evidence")
            pub_ts = None
        else:
            if pub_ev.get("reviewed_by_featured_org") is not True:
                reasons.append("not_reviewed_by_featured_org")
            if pub_ev.get("published_on_project_website") is not True:
                reasons.append("not_published_on_project_website")
            url = str(pub_ev.get("url") or rec.get("url") or "")
            if not url.startswith("https://") or _is_fixture_text(url):
                reasons.append("invalid_or_fixture_publication_url")
            if not _is_sha256(pub_ev.get("publication_digest")):
                reasons.append("missing_publication_digest")
            pub_ts, ts_errs = _validate_timestamp(
                pub_ev.get("published_at") or pub_ev.get("reviewed_at"),
                now,
                max_age_days,
                "publication_evidence.reviewed_at",
            )
            reasons.extend(ts_errs)

        # Count distinct measured improvements from raw fields
        imp_list = rec.get("measured_improvements")
        if isinstance(imp_list, list):
            imp_count = sum(
                1 for m in imp_list if isinstance(m, dict) and isinstance(m.get("delta_bps"), (int, float)) and m["delta_bps"] > 0
            )
        else:
            imp_count = sum(
                1
                for k in (
                    "security_improvement_bps",
                    "incident_response_improvement_bps",
                    "deployment_frequency_improvement_bps",
                )
                if isinstance(rec.get(k), (int, float)) and rec[k] > 0
            )

        venue = rec.get("venue_evidence") if isinstance(rec.get("venue_evidence"), dict) else {}
        sub_kind = str(venue.get("submission_kind") or "none").strip().lower()
        venue_name = venue.get("venue_name")
        sub_digest = venue.get("submission_receipt_digest")
        has_documented_external = (
            venue.get("submitted") is True
            and sub_kind in {"industry_publication", "conference_cfp_proposal"}
            and isinstance(venue_name, str)
            and bool(venue_name.strip())
            and not _is_fixture_text(venue_name)
            and _is_sha256(sub_digest)
        )
        if venue.get("submitted") is True and sub_kind not in {"industry_publication", "conference_cfp_proposal"}:
            reasons.append(f"invalid_venue_submission_kind:{sub_kind}")

        dedup_key = raw_sid.strip().lower()
        outcome = "accepted"
        if reasons:
            outcome = "rejected"
        elif dedup_key in seen_studies:
            outcome = "duplicate"
            reasons.append("duplicate_case_study")
        else:
            seen_studies.add(dedup_key)
            if imp_count >= 2:
                studies_with_two_improvements += 1
            if has_documented_external:
                studies_with_documented_external_submission += 1
                if sub_kind == "industry_publication":
                    industry_submission_count += 1
                elif sub_kind == "conference_cfp_proposal":
                    conference_proposal_count += 1
            qualifying_studies.append({
                "pseudonymous_id": pseudo_id,
                "measured_improvements_count": imp_count,
                "reviewed_at": pub_ts,
                "publication_digest": pub_ev.get("publication_digest") if isinstance(pub_ev, dict) else None,
                "venue_submission_kind": sub_kind if has_documented_external else "none",
                "has_documented_external_submission": has_documented_external,
            })

        audit_records.append({
            "record_kind": "published_case_study",
            "pseudonymous_id": pseudo_id,
            "event_type": rec.get("event_type"),
            "version": str(rec.get("version") or "csc-v1.0"),
            "observed_at": pub_ts,
            "source_digest": (pub_ev.get("publication_digest") if isinstance(pub_ev, dict) else None) or src_dig,
            "outcome": outcome,
            "rejection_reasons": reasons,
        })

    ext_n = len(qualifying_extensions)
    mig_n = len(qualifying_migrations)
    arch_n = len(qualifying_archetypes)
    partner_n = len(qualifying_partners)
    study_n = len(qualifying_studies)

    case_study_floor_pass = (
        study_n >= 3
        and studies_with_two_improvements >= 2
        and studies_with_documented_external_submission >= 1
    )

    metrics = [
        {
            "id": "ADOPT-15-EXTENSION-COUNT",
            "metric": "extension_count",
            "target": ">= 1 distinct consented signed extension with traced activation and monitoring",
            "measured": ext_n,
            "required": 1,
            "pass": ext_n >= 1,
            "source": "observed_adoption_records.json signed_extensions (deduplicated, consented, non-revoked)",
        },
        {
            "id": "ADOPT-15-MIGRATION-KIT-USAGE",
            "metric": "migration_kit_usage",
            "target": ">= 5 distinct consented cohort migrations with migration-kit completion evidence",
            "measured": mig_n,
            "required": 5,
            "pass": mig_n >= 5,
            "source": "observed_adoption_records.json cohort_migrations (non-fixture, kit-verified)",
        },
        {
            "id": "ADOPT-15-OBSERVED-ARCHETYPES",
            "metric": "observed_archetypes",
            "target": ">= 5 distinct archetypes across completed consented cohort migrations",
            "measured": arch_n,
            "required": 5,
            "pass": arch_n >= 5,
            "source": "distinct archetypes across qualifying cohort_migrations",
        },
        {
            "id": "ADOPT-15-PARTNER-COUNT",
            "metric": "partner_count",
            "target": ">= 1 active independent consented partner",
            "measured": partner_n,
            "required": 1,
            "pass": partner_n >= 1,
            "source": "observed_adoption_records.json active_partners (independent, active, non-revoked)",
        },
        {
            "id": "ADOPT-15-CASE-STUDY-COUNT",
            "metric": "case_study_count",
            "target": ">= 3 reviewed published consented case studies (>= 2 measured improvements, >= 1 documented external submission)",
            "measured": study_n,
            "required": 3,
            "measured_improvements_ge2_studies": studies_with_two_improvements,
            "required_improvements_ge2_studies": 2,
            "documented_external_submissions": studies_with_documented_external_submission,
            "required_documented_external_submissions": 1,
            "industry_submissions": industry_submission_count,
            "conference_proposals": conference_proposal_count,
            "pass": case_study_floor_pass,
            "source": "observed_adoption_records.json + case_study_registry.json (consented, reviewed, non-fixture)",
        },
    ]

    return redact_private_fields({
        "ledger_path": str(observed_records_path) if observed_records_path else None,
        "ledger_digest": ledger_digest,
        "ledger_errors": ledger_errors,
        "counts": {
            "signed_extensions": ext_n,
            "cohort_migrations": mig_n,
            "observed_archetypes": arch_n,
            "active_partners": partner_n,
            "published_case_studies": study_n,
            "studies_with_two_plus_improvements": studies_with_two_improvements,
            "documented_external_submissions": studies_with_documented_external_submission,
            "industry_submissions": industry_submission_count,
            "conference_proposals": conference_proposal_count,
        },
        "qualifying_extensions": qualifying_extensions,
        "qualifying_migrations": qualifying_migrations,
        "qualifying_archetypes": sorted(qualifying_archetypes),
        "qualifying_partners": qualifying_partners,
        "qualifying_case_studies": qualifying_studies,
        "metrics": metrics,
        "audit_records": audit_records,
    })


def _load_production_outcome_owner(path: Path = PRODUCTION_USE_PATH) -> dict[str, Any]:
    """Read separate bd-tenx3.6 production-operator outcome record without conflating it."""
    if not path.is_file():
        return {
            "owner_bead": "bd-tenx3.6",
            "artifact_path": _safe_rel(path),
            "present": False,
            "verdict": "missing",
            "production_operator_count": 0,
            "required_operator_count": 3,
            "required_capabilities_per_operator": 3,
        }
    try:
        doc = _read_json(path)
    except Exception as exc:
        return {
            "owner_bead": "bd-tenx3.6",
            "artifact_path": _safe_rel(path),
            "present": True,
            "verdict": "malformed",
            "error": str(exc),
        }
    return {
        "owner_bead": "bd-tenx3.6",
        "artifact_path": _safe_rel(path),
        "artifact_digest": _sha256_file(path),
        "present": True,
        "verdict": doc.get("verdict"),
        "production_operator_count": doc.get("production_operator_count", 0),
        "required_operator_count": doc.get("required_operator_count", 3),
        "required_capabilities_per_operator": doc.get("required_capabilities_per_operator", 3),
    }


def _pillar_checklist(
    per_bead_by_id: dict[str, dict[str, Any]],
    script_payload_by_bead: dict[str, dict[str, Any]],
    observed_adoption: dict[str, Any],
) -> list[dict[str, Any]]:
    counts = observed_adoption["counts"]
    migration_archetypes_defined = _count_from_check(
        script_payload_by_bead.get("bd-wpck", {}),
        "archetypes",
    )
    registry_signing = _check_pass(
        script_payload_by_bead.get("bd-209w", {}),
        "signature_verification",
    )
    reputation_spec = _check_pass(
        script_payload_by_bead.get("bd-1961", {}),
        "spec_alignment",
    )
    network_effect_pass = (
        counts["signed_extensions"] >= 1
        and counts["cohort_migrations"] >= 5
        and counts["observed_archetypes"] >= 5
        and counts["active_partners"] >= 1
        and counts["published_case_studies"] >= 3
        and counts["studies_with_two_plus_improvements"] >= 2
        and counts["documented_external_submissions"] >= 1
    )

    return [
        {
            "id": "PILLAR-15-REGISTRY-SIGNED",
            "scope": "readiness",
            "target": "signed extension registry with signing enforcement",
            "measured": "pass" if registry_signing else "fail",
            "required": "pass",
            "pass": registry_signing and per_bead_by_id["bd-209w"]["overall_pass"],
            "source": "bd-209w signature_verification + bead gate pass",
        },
        {
            "id": "PILLAR-15-MIGRATION-KITS",
            "scope": "readiness",
            "target": "migration kits implemented for >= 5 archetypes",
            "measured": migration_archetypes_defined,
            "required": 5,
            "pass": isinstance(migration_archetypes_defined, int) and migration_archetypes_defined >= 5,
            "source": "bd-wpck check `archetypes` (readiness definition)",
        },
        {
            "id": "PILLAR-15-ENTERPRISE-INTEGRATIONS",
            "scope": "readiness",
            "target": "enterprise integrations tested",
            "measured": "pass" if per_bead_by_id["bd-3mj9"]["overall_pass"] else "fail",
            "required": "pass",
            "pass": per_bead_by_id["bd-3mj9"]["overall_pass"],
            "source": "bd-3mj9 script+unit+evidence",
        },
        {
            "id": "PILLAR-15-REPUTATION-API-SPEC",
            "scope": "readiness",
            "target": "reputation API spec published",
            "measured": "pass" if reputation_spec else "fail",
            "required": "pass",
            "pass": reputation_spec and per_bead_by_id["bd-1961"]["overall_pass"],
            "source": "bd-1961 check `spec_alignment` + bead gate pass",
        },
        {
            "id": "PILLAR-15-PARTNER-PROGRAM-ACTIVE",
            "scope": "observed_adoption",
            "target": ">= 1 active independent observed partner (not tier enum definitions)",
            "measured": counts["active_partners"],
            "required": 1,
            "pass": counts["active_partners"] >= 1,
            "source": "observed_adoption_records.json active_partners",
        },
        {
            "id": "PILLAR-15-ONBOARDING-E2E",
            "scope": "readiness",
            "target": "onboarding pathway tested end-to-end",
            "measured": "pass" if per_bead_by_id["bd-elog"]["overall_pass"] else "fail",
            "required": "pass",
            "pass": per_bead_by_id["bd-elog"]["overall_pass"],
            "source": "bd-elog script+unit+evidence",
        },
        {
            "id": "PILLAR-15-NETWORK-EFFECT-SIGNAL",
            "scope": "observed_adoption",
            "target": "measurable observed ecosystem network-effect signal across extensions, migrations, archetypes, partners, and case studies",
            "measured": {
                "signed_extensions": counts["signed_extensions"],
                "cohort_migrations": counts["cohort_migrations"],
                "observed_archetypes": counts["observed_archetypes"],
                "active_partners": counts["active_partners"],
                "published_case_studies": counts["published_case_studies"],
                "documented_external_submissions": counts["documented_external_submissions"],
            },
            "required": {
                "signed_extensions": ">=1",
                "cohort_migrations": ">=5",
                "observed_archetypes": ">=5",
                "active_partners": ">=1",
                "published_case_studies": ">=3 (>=2 w/ >=2 improvements, >=1 external venue)",
            },
            "pass": network_effect_pass,
            "source": "observed_adoption_records.json distinct consented records",
        },
    ]


def _remediation_timeline() -> str:
    return "requires authentic external participant evidence (never synthetic test fixtures)"


def write_section_summary(report: dict[str, Any], output_path: Path = SUMMARY_PATH) -> None:
    lines: list[str] = [
        "# Section 15 Verification Summary",
        "",
        f"- Schema version: `{report['schema_version']}`",
        f"- Gate bead: `{BEAD_ID}` (remediated by `bd-reality-20260923-26n9r.82`)",
        f"- Readiness verdict (8 structural component beads + enterprise/reputation/CS-002): `{report['readiness_verdict']}` (`{report['beads_passing']}/{report['beads_expected']}` beads)",
        f"- Observed adoption verdict (distinct consented participants): `{report['observed_adoption_verdict']}` (`{report['adoption_metrics_passing']}/{report['adoption_metrics_total']}` floors)",
        f"- Overall Section 15 verdict: `{report['verdict']}`",
        f"- Separate production operator outcome owner (`bd-tenx3.6`): `{report['production_outcome_owner'].get('production_operator_count', 0)}/{report['production_outcome_owner'].get('required_operator_count', 3)}` operators (`verdict={report['production_outcome_owner'].get('verdict')}`)",
        "",
        "## Contribution Matrix (Readiness)",
        "",
        "| Bead | Criterion | Script | Unit Tests | Evidence | Overall |",
        "|------|-----------|--------|------------|----------|---------|",
    ]
    for item in report["per_bead_results"]:
        lines.append(
            f"| {item['bead_id']} | {item['criterion']} | "
            f"{'PASS' if item['script_pass'] else 'FAIL'} | "
            f"{'PASS' if item['unit_pass'] else 'FAIL'} | "
            f"{'PASS' if item['evidence_pass'] else 'FAIL'} | "
            f"{'PASS' if item['overall_pass'] else 'FAIL'} |"
        )

    lines.extend([
        "",
        "## Pillar Checklist",
        "",
        "| Check | Scope | Target | Measured | Required | Pass |",
        "|-------|-------|--------|----------|----------|------|",
    ])
    for check in report["pillar_checklist"]:
        lines.append(
            f"| {check['id']} | {check['scope']} | {check['target']} | "
            f"{check['measured']} | {check['required']} | {'PASS' if check['pass'] else 'FAIL'} |"
        )

    lines.extend([
        "",
        "## Observed Adoption Metrics (Distinct Consented Participants)",
        "",
        "| Metric | Target | Measured | Required | Pass |",
        "|--------|--------|----------|----------|------|",
    ])
    for metric in report["adoption_metrics"]:
        lines.append(
            f"| {metric['id']} | {metric['target']} | {metric['measured']} | "
            f"{metric['required']} | {'PASS' if metric['pass'] else 'FAIL'} |"
        )

    lines.extend([
        "",
        "## Gate Checks",
        "",
        "| Gate | Scope | Status |",
        "|------|-------|--------|",
    ])
    for gate in report["gate_checks"]:
        lines.append(f"| {gate['id']} | {gate['scope']} | {gate['status']} |")

    lines.extend(["", "## Gap Analysis"])
    if report["gaps"]:
        for idx, gap in enumerate(report["gaps"], start=1):
            lines.append(f"{idx}. `{gap['id']}` {gap['detail']} Remediation: {_remediation_timeline()}.")
    else:
        lines.append("No open gaps. All readiness and observed adoption floors are satisfied.")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_bead_summary(
    report: dict[str, Any],
    output_path: Path = VERIFICATION_SUMMARY_PATH,
    section_summary_path: Path = SUMMARY_PATH,
    report_output_path: Path = REPORT_OUTPUT_PATH,
    evidence_output_path: Path = VERIFICATION_EVIDENCE_PATH,
) -> None:
    lines = [
        "# bd-2nre Verification Summary",
        "",
        f"- Schema version: `{report['schema_version']}`",
        f"- Section: `{SECTION}`",
        f"- Readiness verdict: `{report['readiness_verdict']}` (`{report['beads_passing']}/{report['beads_expected']}` beads)",
        f"- Observed adoption verdict: `{report['observed_adoption_verdict']}` (`{report['adoption_metrics_passing']}/{report['adoption_metrics_total']}` floors)",
        f"- Overall verdict: `{report['verdict']}`",
        f"- Pillar checks passing: `{report['pillar_checks_passing']}/{report['pillar_checks_total']}`",
        f"- Separate production operator owner: `bd-tenx3.6` (`artifacts/adoption/ibd_production_use.json`)",
        "",
        "## Artifacts",
        "",
        f"- Section summary: `{_safe_rel(section_summary_path)}`",
        f"- Gate report: `{_safe_rel(report_output_path)}`",
        f"- Verification evidence: `{_safe_rel(evidence_output_path)}`",
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_jsonl_audit(
    output_path: Path,
    report: dict[str, Any],
    *,
    command: str,
) -> int:
    """Emit redacted JSONL audit records with pseudonymous IDs, version, time, source digest, outcome, and before/after."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []
    obs = report["observed_adoption"]
    for rec in obs["audit_records"]:
        rows.append(redact_private_fields({
            "record_type": "section_15_participant_record",
            "command": command,
            "schema_version": report["schema_version"],
            "evaluated_at": report["generated_at"],
            "pseudonymous_id": rec["pseudonymous_id"],
            "record_kind": rec["record_kind"],
            "event_type": rec["event_type"],
            "version": rec["version"],
            "observed_at": rec["observed_at"],
            "source_digest": rec["source_digest"],
            "report_digest": report["content_hash"],
            "outcome": rec["outcome"],
            "rejection_reasons": rec["rejection_reasons"],
            "prior_decision": "PASS (enum/fixture count)",
            "new_decision": report["observed_adoption_verdict"],
        }))
    rows.append(redact_private_fields({
        "record_type": "section_15_before_after_summary",
        "command": command,
        "schema_version": report["schema_version"],
        "evaluated_at": report["generated_at"],
        "report_digest": report["content_hash"],
        "source_digest": obs["ledger_digest"],
        "prior_decision": LEGACY_BEFORE_BASELINE["verdict"],
        "new_readiness_decision": report["readiness_verdict"],
        "new_observed_adoption_decision": report["observed_adoption_verdict"],
        "new_overall_decision": report["verdict"],
        "observed_counts": obs["counts"],
        "before_vs_after": report["before_vs_after"],
    }))
    with output_path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, sort_keys=True) + "\n")
    return len(rows)


def build_report(
    execute: bool = True,
    write_outputs: bool = True,
    *,
    observed_records_path: Path | None = OBSERVED_ADOPTION_RECORDS_PATH,
    case_study_registry_path: Path | None = CASE_STUDY_REGISTRY_PATH,
    case_study_doc_path: Path | None = CASE_STUDY_DOC_PATH,
    migration_cohort_path: Path | None = MIGRATION_COHORT_RESULTS_PATH,
    production_use_path: Path | None = PRODUCTION_USE_PATH,
    output_dir: Path | None = None,
    now_utc: datetime | None = None,
    max_age_days: float = DEFAULT_MAX_AGE_DAYS,
) -> dict[str, Any]:
    now = now_utc or datetime.now(timezone.utc)
    events: list[dict[str, Any]] = [
        {
            "event_code": "GATE_15_EVALUATION_STARTED",
            "schema_version": SCHEMA_VERSION,
            "message": "Section 15 gate evaluation started (readiness vs observed adoption)",
        }
    ]

    per_bead_results: list[dict[str, Any]] = []
    script_payloads: dict[str, dict[str, Any]] = {}

    for entry in SECTION_ENTRIES:
        script_result = run_script(entry, execute=execute)
        unit_result = run_unit_test(entry, execute=execute)
        evidence_result = load_evidence(entry)

        payload = script_result.get("payload", {})
        if isinstance(payload, dict):
            script_payloads[entry.bead] = payload

        overall_pass = (
            script_result["status"] == "PASS"
            and unit_result["status"] == "PASS"
            and evidence_result["status"] == "PASS"
        )
        per_bead_results.append({
            "bead_id": entry.bead,
            "criterion": entry.criterion,
            "script": entry.script,
            "test": entry.test,
            "script_pass": script_result["status"] == "PASS",
            "unit_pass": unit_result["status"] == "PASS",
            "evidence_pass": evidence_result["status"] == "PASS",
            "overall_pass": overall_pass,
            "script_result": script_result,
            "unit_result": unit_result,
            "evidence_result": evidence_result,
        })
        events.append({
            "event_code": "GATE_15_BEAD_CHECKED",
            "bead": entry.bead,
            "overall_pass": overall_pass,
        })

    per_bead_by_id = {item["bead_id"]: item for item in per_bead_results}
    scripts_ok = all(item["script_pass"] for item in per_bead_results)
    tests_ok = all(item["unit_pass"] for item in per_bead_results)
    evidence_ok = all(item["evidence_pass"] for item in per_bead_results)
    all_beads_ok = all(item["overall_pass"] for item in per_bead_results)

    cs002_reconcile = reconcile_case_study_doc_and_registry(
        registry_path=case_study_registry_path or CASE_STUDY_REGISTRY_PATH,
        doc_path=case_study_doc_path or CASE_STUDY_DOC_PATH,
    )
    observed_adoption = evaluate_observed_adoption(
        observed_records_path=observed_records_path,
        case_study_registry_path=case_study_registry_path,
        migration_cohort_path=migration_cohort_path,
        now_utc=now,
        max_age_days=max_age_days,
    )
    production_owner = _load_production_outcome_owner(production_use_path or PRODUCTION_USE_PATH)

    adoption_metrics = observed_adoption["metrics"]
    adoption_metrics_passing = sum(1 for item in adoption_metrics if item["pass"])
    adoption_metrics_total = len(adoption_metrics)
    observed_adoption_ok = adoption_metrics_passing == adoption_metrics_total and not observed_adoption["ledger_errors"]

    pillar_checklist = _pillar_checklist(per_bead_by_id, script_payloads, observed_adoption)
    pillar_checks_passing = sum(1 for item in pillar_checklist if item["pass"])
    pillar_checks_total = len(pillar_checklist)
    readiness_pillars_ok = all(
        item["pass"] for item in pillar_checklist if item["scope"] == "readiness"
    )
    observed_pillars_ok = all(
        item["pass"] for item in pillar_checklist if item["scope"] == "observed_adoption"
    )
    pillars_ok = readiness_pillars_ok and observed_pillars_ok

    readiness_ok = (
        scripts_ok
        and tests_ok
        and evidence_ok
        and all_beads_ok
        and cs002_reconcile["pass"]
        and (readiness_pillars_ok if execute else True)
    )
    gate_pass = readiness_ok and observed_adoption_ok and observed_pillars_ok

    readiness_verdict = "PASS" if readiness_ok else "FAIL"
    observed_adoption_verdict = "PASS" if (observed_adoption_ok and observed_pillars_ok) else "FAIL"
    verdict = "PASS" if gate_pass else "FAIL"

    events.append({
        "event_code": "GATE_15_ADOPTION_MEASURED",
        "readiness_verdict": readiness_verdict,
        "observed_adoption_verdict": observed_adoption_verdict,
        "adoption_metrics_passing": adoption_metrics_passing,
        "adoption_metrics_total": adoption_metrics_total,
        "pillar_checks_passing": pillar_checks_passing,
        "pillar_checks_total": pillar_checks_total,
        "observed_counts": observed_adoption["counts"],
    })

    gate_checks = [
        {"id": "GATE-15-SCRIPTS", "scope": "readiness", "status": "PASS" if scripts_ok else "FAIL"},
        {"id": "GATE-15-TESTS", "scope": "readiness", "status": "PASS" if tests_ok else "FAIL"},
        {"id": "GATE-15-EVIDENCE", "scope": "readiness", "status": "PASS" if evidence_ok else "FAIL"},
        {"id": "GATE-15-PER-BEAD", "scope": "readiness", "status": "PASS" if all_beads_ok else "FAIL"},
        {"id": "GATE-15-CASE-STUDY-RECONCILIATION", "scope": "readiness", "status": "PASS" if cs002_reconcile["pass"] else "FAIL"},
        {"id": "GATE-15-PILLARS", "scope": "combined", "status": "PASS" if pillars_ok else "FAIL"},
        {"id": "GATE-15-ADOPTION-METRICS", "scope": "observed_adoption", "status": "PASS" if observed_adoption_ok else "FAIL"},
        {"id": "GATE-15-ALL-BEADS", "scope": "combined", "status": "PASS" if gate_pass else "FAIL"},
    ]

    gaps: list[dict[str, str]] = []
    for item in per_bead_results:
        if not item["overall_pass"]:
            gaps.append({"id": item["bead_id"], "detail": f"criterion '{item['criterion']}' not fully satisfied."})
    if not cs002_reconcile["pass"]:
        gaps.append({"id": "CS-002-RECONCILIATION", "detail": "; ".join(cs002_reconcile["errors"])})
    for check in pillar_checklist:
        if not check["pass"]:
            gaps.append({
                "id": check["id"],
                "detail": f"{check['target']} measured={check['measured']} required={check['required']}.",
            })
    for metric in adoption_metrics:
        if not metric["pass"]:
            gaps.append({
                "id": metric["id"],
                "detail": f"{metric['metric']} measured={metric['measured']} required={metric['required']}.",
            })

    events.append({
        "event_code": "GATE_15_VERDICT_EMITTED",
        "verdict": verdict,
        "readiness_verdict": readiness_verdict,
        "observed_adoption_verdict": observed_adoption_verdict,
        "beads_passing": sum(1 for item in per_bead_results if item["overall_pass"]),
        "beads_total": len(per_bead_results),
        "pillar_checks_passing": pillar_checks_passing,
        "pillar_checks_total": pillar_checks_total,
        "adoption_metrics_passing": adoption_metrics_passing,
        "adoption_metrics_total": adoption_metrics_total,
    })

    content_hash = hashlib.sha256(
        _canonical_json({
            "schema_version": SCHEMA_VERSION,
            "per_bead_results": per_bead_results,
            "pillar_checklist": pillar_checklist,
            "adoption_metrics": adoption_metrics,
            "observed_counts": observed_adoption["counts"],
            "case_study_reconciliation": cs002_reconcile,
            "gate_checks": gate_checks,
            "events": events,
        }).encode("utf-8")
    ).hexdigest()

    report: dict[str, Any] = redact_private_fields({
        "schema_version": SCHEMA_VERSION,
        "bead_id": BEAD_ID,
        "section": SECTION,
        "title": TITLE,
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdict": verdict,
        "gate_pass": gate_pass,
        "readiness_verdict": readiness_verdict,
        "readiness_pass": readiness_ok,
        "observed_adoption_verdict": observed_adoption_verdict,
        "observed_adoption_pass": observed_adoption_ok and observed_pillars_ok,
        "beads_expected": len(SECTION_ENTRIES),
        "beads_verified": len(per_bead_results),
        "beads_passing": sum(1 for item in per_bead_results if item["overall_pass"]),
        "pillar_checks_passing": pillar_checks_passing,
        "pillar_checks_total": pillar_checks_total,
        "adoption_metrics_passing": adoption_metrics_passing,
        "adoption_metrics_total": adoption_metrics_total,
        "adoption_metrics": adoption_metrics,
        "observed_adoption": observed_adoption,
        "case_study_reconciliation": cs002_reconcile,
        "production_outcome_owner": production_owner,
        "before_vs_after": {
            "before": LEGACY_BEFORE_BASELINE,
            "after": {
                "schema_version": SCHEMA_VERSION,
                "verdict": verdict,
                "readiness_verdict": readiness_verdict,
                "observed_adoption_verdict": observed_adoption_verdict,
                "observed_counts": observed_adoption["counts"],
            },
        },
        "pillar_checklist": pillar_checklist,
        "per_bead_results": per_bead_results,
        "gate_checks": gate_checks,
        "gaps": gaps,
        "events": events,
        "content_hash": content_hash,
    })

    if write_outputs:
        if output_dir is not None:
            rep_path = output_dir / "check_report.json"
            ev_path = output_dir / "verification_evidence.json"
            sec_sum_path = output_dir / "section_15_verification_summary.md"
            bead_sum_path = output_dir / "verification_summary.md"
        else:
            rep_path = REPORT_OUTPUT_PATH
            ev_path = VERIFICATION_EVIDENCE_PATH
            sec_sum_path = SUMMARY_PATH
            bead_sum_path = VERIFICATION_SUMMARY_PATH

        rep_path.parent.mkdir(parents=True, exist_ok=True)
        rep_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        ev_path.parent.mkdir(parents=True, exist_ok=True)
        ev_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        write_section_summary(report, output_path=sec_sum_path)
        write_bead_summary(
            report,
            output_path=bead_sum_path,
            section_summary_path=sec_sum_path,
            report_output_path=rep_path,
            evidence_output_path=ev_path,
        )

    return report


def self_test() -> tuple[bool, list[dict[str, bool]]]:
    checks: list[dict[str, bool]] = [
        {"check": "section_entry_count", "pass": len(SECTION_ENTRIES) == 8},
        {
            "check": "evidence_pass_overall_status_supported",
            "pass": evidence_passed(
                {"overall_status": "pass_for_bd_cv49_contract_with_workspace_level_preexisting_failures_noted"}
            ),
        },
        {"check": "parse_count_from_detail", "pass": _parse_count_from_detail("5/5 archetypes") == 5},
    ]
    digest_a = hashlib.sha256(_canonical_json({"a": 1, "b": 2}).encode("utf-8")).hexdigest()
    digest_b = hashlib.sha256(_canonical_json({"b": 2, "a": 1}).encode("utf-8")).hexdigest()
    checks.append({"check": "canonical_hash_deterministic", "pass": digest_a == digest_b})

    redacted = redact_private_fields({"id": "x", "email": "a@b.com", "nested": {"phone": "123", "ok": 1}})
    checks.append({
        "check": "private_fields_redacted",
        "pass": "email" not in redacted and "phone" not in redacted["nested"] and redacted["nested"]["ok"] == 1,
    })

    checks.append({
        "check": "cs002_reconciled",
        "pass": reconcile_case_study_doc_and_registry()["pass"],
    })
    return all(item["pass"] for item in checks), checks


def main(argv: list[str] | None = None) -> int:
    configure_test_logging("check_section_15_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--self-test", action="store_true", help="Run self-test")
    parser.add_argument("--no-exec", action="store_true", help="Skip child script/test execution")
    parser.add_argument("--no-write", action="store_true", help="Do not write report/summary artifacts to disk")
    parser.add_argument("--output-dir", type=Path, help="Isolated directory for report/summary writes")
    parser.add_argument("--observed-records", type=Path, default=OBSERVED_ADOPTION_RECORDS_PATH)
    parser.add_argument("--case-study-registry", type=Path, default=CASE_STUDY_REGISTRY_PATH)
    parser.add_argument("--case-study-doc", type=Path, default=CASE_STUDY_DOC_PATH)
    parser.add_argument("--migration-cohort", type=Path, default=MIGRATION_COHORT_RESULTS_PATH)
    parser.add_argument("--production-use", type=Path, default=PRODUCTION_USE_PATH)
    parser.add_argument("--jsonl-out", type=Path, help="Write redacted per-record JSONL audit to PATH")
    parser.add_argument("--now-utc", help="Optional fixed RFC3339 timestamp for deterministic evaluation")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument(
        "--allow-unmet-adoption",
        action="store_true",
        help="Readiness mode: exit 0 if all 8 structural/readiness checks pass even while observed external adoption is below target",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        ok, checks = self_test()
        payload = {
            "bead_id": BEAD_ID,
            "section": SECTION,
            "check": "self_test",
            "verdict": "PASS" if ok else "FAIL",
            "checks": checks,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            for item in checks:
                print(f"[{'PASS' if item['pass'] else 'FAIL'}] {item['check']}")
            print(f"self_test verdict: {payload['verdict']}")
        return 0 if ok else 1

    now_utc = _parse_rfc3339(args.now_utc) if args.now_utc else None
    report = build_report(
        execute=not args.no_exec,
        write_outputs=not args.no_write,
        observed_records_path=args.observed_records,
        case_study_registry_path=args.case_study_registry,
        case_study_doc_path=args.case_study_doc,
        migration_cohort_path=args.migration_cohort,
        production_use_path=args.production_use,
        output_dir=args.output_dir,
        now_utc=now_utc,
        max_age_days=args.max_age_days,
    )

    if args.jsonl_out is not None:
        cmd_str = " ".join([sys.executable, str(Path(__file__).name), *(argv if argv is not None else sys.argv[1:])])
        write_jsonl_audit(args.jsonl_out, report, command=cmd_str)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Section {SECTION} gate ({SCHEMA_VERSION}): "
            f"readiness={report['readiness_verdict']} ({report['beads_passing']}/{report['beads_expected']}) "
            f"observed_adoption={report['observed_adoption_verdict']} "
            f"({report['adoption_metrics_passing']}/{report['adoption_metrics_total']}) "
            f"overall={report['verdict']}"
        )
        for gate in report["gate_checks"]:
            print(f"- {gate['id']} ({gate['scope']}): {gate['status']}")
        if report["gaps"]:
            print("Open gaps:")
            for gap in report["gaps"]:
                print(f"  - {gap['id']}: {gap['detail']}")

    if args.allow_unmet_adoption:
        return 0 if report["readiness_pass"] else 1
    return 0 if report["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
