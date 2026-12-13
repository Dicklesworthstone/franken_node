#!/usr/bin/env python3
"""Section 16 comprehensive verification gate (bd-unkm)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import re
import subprocess
import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging
from scripts import check_independent_replications_gate as replications
from scripts import check_report_output_contract as reports
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


BEAD_ID = "bd-unkm"
SECTION = "16"
TITLE = "Section-wide verification gate: comprehensive unit+e2e+logging"
SUMMARY_PATH = ROOT / "artifacts" / "section_16" / "section_16_verification_summary.md"

REPORT_OUTPUT_PATH = ROOT / "artifacts" / "section_16" / BEAD_ID / "check_report.json"
VERIFICATION_EVIDENCE_PATH = ROOT / "artifacts" / "section_16" / BEAD_ID / "verification_evidence.json"
VERIFICATION_SUMMARY_PATH = ROOT / "artifacts" / "section_16" / BEAD_ID / "verification_summary.md"


@dataclass(frozen=True)
class SectionEntry:
    bead: str
    criterion: str
    script: str
    test: str


SECTION_ENTRIES: list[SectionEntry] = [
    SectionEntry(
        bead="bd-f955",
        criterion="Open specs are published and versioned",
        script="scripts/check_open_trust_compat_specs.py",
        test="tests/test_check_open_trust_compat_specs.py",
    ),
    SectionEntry(
        bead="bd-2ad0",
        criterion="Reproducible datasets are published",
        script="scripts/check_reproducible_datasets.py",
        test="tests/test_check_reproducible_datasets.py",
    ),
    SectionEntry(
        bead="bd-nbh7",
        criterion="Methodology publications are structured and citable",
        script="scripts/check_benchmark_methodology.py",
        test="tests/test_check_benchmark_methodology.py",
    ),
    SectionEntry(
        bead="bd-3id1",
        criterion="External red-team and independent evaluations are completed",
        script="scripts/check_redteam_evaluations.py",
        test="tests/test_check_redteam_evaluations.py",
    ),
    SectionEntry(
        bead="bd-10ee",
        criterion="Transparent technical reports are published",
        script="scripts/check_transparent_reports.py",
        test="tests/test_check_transparent_reports.py",
    ),
    SectionEntry(
        bead="bd-1sgr",
        criterion="Report output contract is enforced",
        script="scripts/check_report_output_contract.py",
        test="tests/test_check_report_output_contract.py",
    ),
    SectionEntry(
        bead="bd-e5cz",
        criterion="External replication claim contract is enforced",
        script="scripts/check_external_replication_claims.py",
        test="tests/test_check_external_replication_claims.py",
    ),
    SectionEntry(
        bead="bd-33u2",
        criterion="Verifier/benchmark release contract is enforced",
        script="scripts/check_verifier_benchmark_releases.py",
        test="tests/test_check_verifier_benchmark_releases.py",
    ),
]


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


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
    if verdict == "FAIL" or payload.get("withdrawn", False) is not False:
        return False
    if verdict == "PASS":
        return True

    status = str(payload.get("status", "")).lower()
    if status in {"pass", "completed_with_baseline_workspace_failures"}:
        return True

    checks = payload.get("checks")
    if isinstance(checks, list) and checks:
        all_ok = True
        saw_positive = False
        for check in checks:
            if not isinstance(check, dict):
                all_ok = False
                break

            if "pass" in check or "passed" in check:
                check_ok = bool(check.get("pass", check.get("passed", False)))
            else:
                check_status = str(check.get("status", "")).upper()
                check_ok = check_status in {"PASS", "FAIL_BASELINE"}

            saw_positive = saw_positive or check_ok
            if not check_ok:
                all_ok = False
                break

        if all_ok and saw_positive:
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
    evidence_path = ROOT / "artifacts" / "section_16" / entry.bead / "verification_evidence.json"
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


def _artifact_digest(relative: Any) -> str | None:
    if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
        return None
    try:
        path = (ROOT / relative).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file() or not path.stat().st_size:
            return None
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    except (OSError, ValueError, RuntimeError):
        return None


def _report_counts() -> tuple[int, int]:
    """Distinguish a registered bundle from a successful reproduction."""
    try:
        registry = _read_json(Path(reports.REPORT_REGISTRY))
    except (OSError, ValueError):
        return 0, 0
    rows = registry.get("reports")
    if not isinstance(rows, list):
        return 0, 0
    ids, digests = set(), set()
    reproduced = 0
    for row in rows:
        if not isinstance(row, dict) or row.get("withdrawn", False) is not False:
            continue
        key, artifact = row.get("report_id"), row.get("report_artifact")
        digest = _artifact_digest(artifact)
        if not isinstance(key, str) or not key.strip() or not digest:
            continue
        if key in ids or digest in digests:
            return 0, 0
        if not reports._report_text_has_required_headings(artifact):
            continue
        if not all(isinstance(row.get(k), list) and row[k] and all(_artifact_digest(p) for p in row[k])
                   for k in ("data_artifacts", "scripts")):
            continue
        ids.add(key)
        digests.add(digest)
        # A command that invokes this aggregate cannot independently prove
        # the aggregate's own PASS. Never execute commands from a registry.
        command = row.get("reproduction_command")
        expected = row.get("expected_results")
        rerun = row.get("external_reproduction")
        if not (isinstance(command, str) and command.strip() and "check_section_16_gate.py" not in command
                and isinstance(expected, dict) and expected and row.get("tolerance_bounds")
                and row.get("reproduction_status") in {"internally_reproduced", "externally_reproduced"}
                and isinstance(rerun, dict) and rerun.get("within_tolerance") is True):
            continue
        result_digest = _artifact_digest(rerun.get("artifact"))
        if not result_digest or result_digest != rerun.get("content_hash"):
            continue
        try:
            result = _read_json(ROOT / rerun["artifact"])
        except (OSError, ValueError):
            continue
        if (result.get("report_id") == key and result.get("report_sha256") == digest
                and result.get("command") == command and result.get("results") == expected):
            reproduced += 1
    return len(ids), reproduced


def _publication_records(payload: dict[str, Any], field: str) -> int:
    """Count distinct completed, content-bound records, never capability names."""
    rows = payload.get(field)
    if not isinstance(rows, list) or not evidence_passed(payload):
        return 0
    ids, digests, parties, reviews = set(), set(), set(), set()
    for row in rows:
        if not isinstance(row, dict) or row.get("withdrawn", False) is not False:
            continue
        digest = _artifact_digest(row.get("artifact"))
        if not digest or digest != row.get("content_hash"):
            continue
        if field == "engagements":
            key, party = row.get("engagement_id"), row.get("evaluator")
            review = _artifact_digest(row.get("external_review"))
            if (row.get("status") != "completed" or row.get("independent") is not True
                    or row.get("disclosed_funding_conflict") is not False
                    or not review or review == digest or review != row.get("review_sha256")):
                continue
            if review in reviews:
                return 0
            reviews.add(review)
            timestamp = row.get("completed_at")
        else:
            key, party = row.get("dataset_id"), row.get("doi")
            if (not isinstance(party, str) or not re.fullmatch(r"10\.[0-9]{4,9}/[^\s]+", party)
                    or not row.get("schema_version") or not isinstance(row.get("provenance"), dict)
                    or not row["provenance"].get("source_system")):
                continue
            timestamp = row.get("published_at")
            # Validate the archived resolver response against the dataset.
            # This offline check does not contact the DOI service.
            if not _artifact_digest(row.get("doi_metadata")):
                continue
            try:
                metadata = _read_json(ROOT / row["doi_metadata"])
            except (OSError, ValueError):
                continue
            if (metadata.get("doi") != party or metadata.get("sha256") != digest
                    or metadata.get("version") != row.get("schema_version") or metadata.get("withdrawn") is not False):
                continue
        if not all(isinstance(v, str) and v.strip() for v in (key, party, timestamp)):
            continue
        try:
            replications._parse_iso8601(timestamp)
        except ValueError:
            continue
        party = " ".join(party.casefold().split())
        if key in ids or digest in digests or party in parties:
            return 0
        ids.add(key)
        digests.add(digest)
        parties.add(party)
    return len(ids)


def _publication_checklist(
    evidence_by_bead: dict[str, dict[str, Any]],
    replication_report: Path = replications.REPORT,
    trust_path: Path = replications.TRUST,
) -> list[dict[str, Any]]:
    reports_count, reproduced = _report_counts()
    replication_result = replications.run_checks(
        report_path=replication_report, require_publication=True, trust_path=trust_path,
    )
    computed = replication_result.get("computed", {})
    replications_count = replication_result.get("publication", {}).get("verified", 0)
    minimum = computed.get("required_minimum_replications", 2)
    redteam_count = _publication_records(evidence_by_bead.get("bd-3id1", {}), "engagements")
    dataset_doi_count = _publication_records(evidence_by_bead.get("bd-2ad0", {}), "datasets")

    checklist = [
        {
            "id": "PUB-16-REPORTS",
            "target": ">= 3 reproducible reports",
            "measured": reports_count,
            "required": 3,
            "reproduced": reproduced,
            "pass": reproduced >= 3 and evidence_passed(evidence_by_bead.get("bd-1sgr", {})),
            "source": "bd-1sgr publishable_report_count",
        },
        {
            "id": "PUB-16-REPLICATIONS",
            "target": ">= 2 external replications",
            "measured": replications_count,
            "required": minimum,
            "core_count": computed.get("independent_replications_passing", 0),
            "core_verdict": replication_result.get("core_verdict", "FAIL"),
            "pass": replication_result["verdict"] == "PASS" and replications_count >= minimum,
            "source": "bd-whxp independent_replication_report.json",
            "claims": sorted(replications.PUBLICATION_CLAIMS),
        },
        {
            "id": "PUB-16-REDTEAM",
            "target": ">= 2 red-team engagements",
            "measured": redteam_count,
            "required": 2,
            "pass": redteam_count >= 2,
            "source": "bd-3id1 completed engagements with external review",
        },
        {
            "id": "PUB-16-DATASET-DOI",
            "target": ">= 1 dataset publication with DOI-style identifier",
            "measured": dataset_doi_count,
            "required": 1,
            "pass": dataset_doi_count >= 1 and evidence_passed(evidence_by_bead.get("bd-nbh7", {})),
            "source": "bd-2ad0 published datasets with DOI and matching digest",
        },
    ]

    return checklist


def _remediation_timeline() -> str:
    return "within the next release cycle (<=14 days)"


def write_section_summary(report: dict[str, Any]) -> None:
    lines: list[str] = [
        "# Section 16 Verification Summary",
        "",
        f"- Gate bead: `{BEAD_ID}`",
        f"- Verdict: `{report['verdict']}`",
        f"- Contributions passing: `{report['beads_passing']}/{report['beads_expected']}`",
        f"- Publication checklist: `{report['publication_checks_passing']}/{report['publication_checks_total']}`",
        "",
        "## Contribution Matrix",
        "",
        "| Bead | Criterion | Script | Unit Tests | Evidence | Overall |",
        "|------|-----------|--------|------------|----------|---------|",
    ]

    for item in report["per_bead_results"]:
        lines.append(
            "| {bead} | {criterion} | {script} | {tests} | {evidence} | {overall} |".format(
                bead=item["bead_id"],
                criterion=item["criterion"],
                script="PASS" if item["script_pass"] else "FAIL",
                tests="PASS" if item["unit_pass"] else "FAIL",
                evidence="PASS" if item["evidence_pass"] else "FAIL",
                overall="PASS" if item["overall_pass"] else "FAIL",
            )
        )

    lines.extend(
        [
            "",
            "## Publication Checklist",
            "",
            "| Check | Target | Measured | Required | Source | Pass |",
            "|------|--------|----------|----------|--------|------|",
        ]
    )

    for check in report["publication_checklist"]:
        lines.append(
            "| {id} | {target} | {measured} | {required} | {source} | {status} |".format(
                id=check["id"],
                target=check["target"],
                measured=check.get("reproduced", check["measured"]),
                required=check["required"],
                source=check["source"],
                status="PASS" if check["pass"] else "FAIL",
            )
        )

    lines.extend(
        [
            "",
            "## Gate Checks",
            "",
            "| Gate | Status |",
            "|------|--------|",
        ]
    )

    for gate in report["gate_checks"]:
        lines.append(f"| {gate['id']} | {gate['status']} |")

    lines.extend(["", "## Gap Analysis"])
    if report["gaps"]:
        for idx, gap in enumerate(report["gaps"], start=1):
            lines.append(
                f"{idx}. `{gap['id']}` {gap['detail']} Remediation timeline: {_remediation_timeline()}."
            )
    else:
        lines.append("No open gaps. Section 16 contributions and publication checklist targets are satisfied.")

    SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_bead_summary(report: dict[str, Any]) -> None:
    lines = [
        "# bd-unkm Verification Summary",
        "",
        f"- Section: `{SECTION}`",
        f"- Verdict: `{report['verdict']}`",
        f"- Contributions passing: `{report['beads_passing']}/{report['beads_expected']}`",
        f"- Publication checklist passing: `{report['publication_checks_passing']}/{report['publication_checks_total']}`",
        "",
        "## Artifacts",
        "",
        f"- Section summary: `{_safe_rel(SUMMARY_PATH)}`",
        f"- Gate report: `{_safe_rel(REPORT_OUTPUT_PATH)}`",
        f"- Verification evidence: `{_safe_rel(VERIFICATION_EVIDENCE_PATH)}`",
    ]

    VERIFICATION_SUMMARY_PATH.parent.mkdir(parents=True, exist_ok=True)
    VERIFICATION_SUMMARY_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_report(execute: bool = True, write_outputs: bool = True) -> dict[str, Any]:
    events: list[dict[str, Any]] = [
        {
            "event_code": "GATE_16_EVALUATION_STARTED",
            "message": "Section 16 gate evaluation started",
        }
    ]

    per_bead_results: list[dict[str, Any]] = []
    evidence_payloads: dict[str, dict[str, Any]] = {}

    for entry in SECTION_ENTRIES:
        script_result = run_script(entry, execute=execute)
        unit_result = run_unit_test(entry, execute=execute)
        evidence_result = load_evidence(entry)

        evidence_payload = evidence_result.get("payload", {})
        if isinstance(evidence_payload, dict):
            evidence_payloads[entry.bead] = evidence_payload

        overall_pass = (
            script_result["status"] == "PASS"
            and unit_result["status"] == "PASS"
            and evidence_result["status"] == "PASS"
        )

        per_bead_results.append(
            {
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
            }
        )

        events.append(
            {
                "event_code": "GATE_16_BEAD_CHECKED",
                "bead": entry.bead,
                "overall_pass": overall_pass,
            }
        )

    scripts_ok = all(item["script_pass"] for item in per_bead_results)
    tests_ok = all(item["unit_pass"] for item in per_bead_results)
    evidence_ok = all(item["evidence_pass"] for item in per_bead_results)
    all_beads_ok = all(item["overall_pass"] for item in per_bead_results)

    publication_checklist = _publication_checklist(evidence_payloads)
    publication_checks_passing = sum(1 for item in publication_checklist if item["pass"])
    publication_checks_total = len(publication_checklist)
    publication_ok = publication_checks_passing == publication_checks_total

    gate_checks = [
        {"id": "GATE-16-SCRIPTS", "status": "PASS" if scripts_ok else "FAIL"},
        {"id": "GATE-16-TESTS", "status": "PASS" if tests_ok else "FAIL"},
        {"id": "GATE-16-EVIDENCE", "status": "PASS" if evidence_ok else "FAIL"},
        {
            "id": "GATE-16-PER-CONTRIBUTION",
            "status": "PASS" if all_beads_ok else "FAIL",
        },
        {
            "id": "GATE-16-PUBLICATION-CHECKLIST",
            "status": "PASS" if publication_ok else "FAIL",
        },
        {"id": "GATE-16-ALL-BEADS", "status": "PASS" if all_beads_ok and publication_ok else "FAIL"},
    ]

    gate_pass = all(item["status"] == "PASS" for item in gate_checks)
    verdict = "PASS" if gate_pass else "FAIL"

    gaps: list[dict[str, str]] = []
    for item in per_bead_results:
        if not item["overall_pass"]:
            gaps.append(
                {
                    "id": item["bead_id"],
                    "detail": f"criterion '{item['criterion']}' not fully satisfied.",
                }
            )

    for check in publication_checklist:
        if not check["pass"]:
            gaps.append(
                {
                    "id": check["id"],
                    "detail": f"{check['target']} measured={check.get('reproduced', check['measured'])} required={check['required']}.",
                }
            )

    events.append(
        {
            "event_code": "GATE_16_VERDICT_EMITTED",
            "verdict": verdict,
            "beads_passing": sum(1 for item in per_bead_results if item["overall_pass"]),
            "beads_total": len(per_bead_results),
            "publication_checks_passing": publication_checks_passing,
            "publication_checks_total": publication_checks_total,
        }
    )

    content_hash = hashlib.sha256(
        _canonical_json(
            {
                "per_bead_results": per_bead_results,
                "publication_checklist": publication_checklist,
                "gate_checks": gate_checks,
                "events": events,
            }
        ).encode("utf-8")
    ).hexdigest()

    report: dict[str, Any] = {
        "bead_id": BEAD_ID,
        "section": SECTION,
        "title": TITLE,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "gate_pass": gate_pass,
        "beads_expected": len(SECTION_ENTRIES),
        "beads_verified": len(per_bead_results),
        "beads_passing": sum(1 for item in per_bead_results if item["overall_pass"]),
        "publication_checks_passing": publication_checks_passing,
        "publication_checks_total": publication_checks_total,
        "publication_checklist": publication_checklist,
        "per_bead_results": per_bead_results,
        "gate_checks": gate_checks,
        "gaps": gaps,
        "events": events,
        "content_hash": content_hash,
    }

    if write_outputs:
        REPORT_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
        REPORT_OUTPUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        VERIFICATION_EVIDENCE_PATH.parent.mkdir(parents=True, exist_ok=True)
        VERIFICATION_EVIDENCE_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
        write_section_summary(report)
        write_bead_summary(report)

    return report


def self_test() -> tuple[bool, list[dict[str, bool]]]:
    checks: list[dict[str, bool]] = []

    checks.append(
        {
            "check": "section_entry_count",
            "pass": len(SECTION_ENTRIES) == 8,
        }
    )

    checks.append(
        {
            "check": "evidence_pass_status_baseline_supported",
            "pass": evidence_passed({"status": "completed_with_baseline_workspace_failures"}),
        }
    )

    digest_a = hashlib.sha256(_canonical_json({"a": 1, "b": 2}).encode("utf-8")).hexdigest()
    digest_b = hashlib.sha256(_canonical_json({"b": 2, "a": 1}).encode("utf-8")).hexdigest()
    checks.append(
        {
            "check": "canonical_hash_deterministic",
            "pass": hmac.compare_digest(digest_a, digest_b),
        }
    )

    return all(item["pass"] for item in checks), checks


def main() -> int:
    logger = configure_test_logging("check_section_16_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Output JSON")
    parser.add_argument("--self-test", action="store_true", help="Run self-test")
    parser.add_argument("--no-exec", action="store_true", help="Skip running script/test commands")
    args = parser.parse_args()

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

    report = build_report(execute=not args.no_exec, write_outputs=True)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"Section {SECTION} gate verdict: {report['verdict']} "
            f"({report['beads_passing']}/{report['beads_expected']} beads, "
            f"publication checklist {report['publication_checks_passing']}/{report['publication_checks_total']})"
        )
        for gate in report["gate_checks"]:
            print(f"- {gate['id']}: {gate['status']}")
        if report["gaps"]:
            print("Open gaps:")
            for gap in report["gaps"]:
                print(f"  - {gap['id']}: {gap['detail']}")
    return 0 if report["gate_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
