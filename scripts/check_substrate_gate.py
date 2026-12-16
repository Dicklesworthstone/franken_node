#!/usr/bin/env python3
"""Build and validate the bd-3u2o adjacent substrate conformance gate report."""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts import check_adjacent_substrate_policy as policy
from scripts.lib.rust_checks import production_code, production_string_literals
from scripts.lib.test_logger import configure_test_logging


BEAD_ID = "bd-3u2o"
SECTION = "10.16"
TITLE = "Adjacent substrate conformance gate"

MANIFEST_PATH = ROOT / "artifacts" / "10.16" / "adjacent_substrate_policy_manifest.json"
WAIVER_REGISTRY_PATH = ROOT / "artifacts" / "10.16" / "waiver_registry.json"
REPORT_PATH = ROOT / "artifacts" / "10.16" / "adjacent_substrate_gate_report.json"

EVENT_START = "SUBSTRATE_GATE_START"
EVENT_VIOLATION = "SUBSTRATE_GATE_VIOLATION"
EVENT_WAIVED = "SUBSTRATE_GATE_WAIVED"
EVENT_WAIVER_EXPIRED = "SUBSTRATE_GATE_WAIVER_EXPIRED"
EVENT_PASS = "SUBSTRATE_GATE_PASS"
EVENT_FAIL = "SUBSTRATE_GATE_FAIL"
EXPECTED_EVENTS = [
    EVENT_START,
    EVENT_VIOLATION,
    EVENT_WAIVED,
    EVENT_WAIVER_EXPIRED,
    EVENT_PASS,
    EVENT_FAIL,
]

TIER_KEYS = ("mandatory_modules", "should_use_modules", "optional_modules")
STATUSES = {"pass", "fail", "waived"}
MODULE_ROOT_FALLBACK = "crates/franken-node/src"
RAW_OUTPUT = re.compile(r"\b(?:e?print(?:ln)?|dbg)\s*!")
ANSI_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\(?:x1b|u001b|u\{0*1b\})\[", re.IGNORECASE)
RAW_SQL = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|CREATE\s+TABLE|DROP\s+TABLE)\b", re.IGNORECASE)
DIRECT_FS = re.compile(
    r"\bfs\s*::|File\s*::|OpenOptions|create_dir|remove_file|remove_dir"
)


def _has_ansi_literal(source: str) -> bool:
    for token in production_string_literals(source):
        if "\x1b[" in token or (token.startswith('"') and ANSI_ESCAPE.search(token)):
            return True
    return False


def _now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _check(name: str, passed: bool, detail: str) -> dict[str, Any]:
    return {"check": name, "pass": bool(passed), "detail": detail}


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, dict) else None


def _write_json(path: Path, payload: dict[str, Any]) -> None:
    if path.parent:
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _git_changed_files() -> list[str]:
    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    diff_cmd = ["git", "diff", "--name-only", "-z", "HEAD", "--", MODULE_ROOT_FALLBACK]
    if base_ref:
        candidate = f"origin/{base_ref}"
        probe = subprocess.run(
            ["git", "rev-parse", "--verify", candidate],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if probe.returncode != 0:
            raise ValueError(f"unresolved change base {candidate}")
        diff_cmd = ["git", "diff", "--name-only", "-z", f"{candidate}...HEAD"]

    proc = subprocess.run(
        diff_cmd,
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise ValueError(f"git diff failed: {proc.stderr.strip()}")
    paths = set(filter(None, proc.stdout.split("\0")))
    if not base_ref:
        untracked = subprocess.run(
            ["git", "ls-files", "-z", "--others", "--exclude-standard", "--", MODULE_ROOT_FALLBACK],
            cwd=ROOT, capture_output=True, text=True, check=True, timeout=30,
        )
        paths.update(filter(None, untracked.stdout.split("\0")))
    return sorted(paths)


def _normalize_changed_modules(changed_modules: list[str], module_root: str) -> list[str]:
    root = module_root.rstrip("/") + "/"
    out = []
    for path in changed_modules:
        normalized = path.replace("\\", "/")
        if (
            normalized.startswith(root)
            and normalized.endswith(".rs")
            and not {"", ".", ".."}.intersection(normalized.split("/"))
        ):
            out.append(normalized)
    return sorted(set(out))


def _detect_changed_modules(module_root: str) -> list[str]:
    return _normalize_changed_modules(_git_changed_files(), module_root)


def _classify_module(module_path: str, substrate: dict[str, Any]) -> str | None:
    for tier_key in TIER_KEYS:
        patterns = substrate.get(tier_key, [])
        if not isinstance(patterns, list):
            continue
        for pattern in patterns:
            if isinstance(pattern, str) and fnmatch.fnmatchcase(module_path, pattern):
                return tier_key
    return None


def _waiver_for_rule(
    waivers: list[dict[str, Any]],
    module_path: str,
    substrate: str,
    rule_id: str,
    now_utc: dt.datetime,
) -> tuple[str | None, bool]:
    """
    Returns:
      waiver_id if valid waiver exists
      expired flag for matching but expired waivers
    """
    for waiver in waivers:
        module_pattern = waiver.get("module")
        waiver_substrate = waiver.get("substrate")
        status = str(waiver.get("status", "")).lower()
        rules = waiver.get("rules_waived", [])
        expires_at = waiver.get("expires_at")
        waiver_id = waiver.get("waiver_id")

        if not isinstance(module_pattern, str) or not module_pattern:
            continue
        if not fnmatch.fnmatchcase(module_path, module_pattern):
            continue
        if waiver_substrate != substrate:
            continue
        if not isinstance(rules, list) or rule_id not in rules:
            continue
        if status not in {"active", "approved"}:
            continue

        if not isinstance(waiver_id, str) or not waiver_id.strip():
            return None, False
        if not isinstance(expires_at, str) or not expires_at:
            return None, True
        try:
            expiry = dt.datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
            if expiry.tzinfo is None or expiry <= now_utc:
                return None, True
        except ValueError:
            return None, True
        return waiver_id, False
    return None, False


def _rule_result(
    module: str,
    substrate: str,
    rule_id: str,
    passed: bool,
    remediation_hint: str,
    waivers: list[dict[str, Any]],
    events: list[dict[str, Any]],
    now_utc: dt.datetime,
) -> dict[str, Any]:
    status = "pass"
    waiver_id = ""

    if not passed:
        waiver_id, expired = _waiver_for_rule(waivers, module, substrate, rule_id, now_utc)
        if waiver_id:
            status = "waived"
            events.append(
                {
                    "code": EVENT_WAIVED,
                    "module": module,
                    "substrate": substrate,
                    "rule": rule_id,
                    "detail": f"covered by waiver {waiver_id}",
                }
            )
        else:
            status = "fail"
            code = EVENT_WAIVER_EXPIRED if expired else EVENT_VIOLATION
            events.append(
                {
                    "code": code,
                    "module": module,
                    "substrate": substrate,
                    "rule": rule_id,
                    "detail": remediation_hint,
                }
            )

    return {
        "module": module,
        "substrate": substrate,
        "rule": rule_id,
        "status": status,
        "remediation_hint": remediation_hint,
        "waiver_id": waiver_id,
    }


def _evaluate_mandatory_rules(
    module_path: str,
    substrate: str,
    source_text: str,
    waivers: list[dict[str, Any]],
    events: list[dict[str, Any]],
    now_utc: dt.datetime,
) -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    if substrate == "frankentui":
        has_raw_print = RAW_OUTPUT.search(production_code(source_text)) is not None
        checks.append(
            _rule_result(
                module_path,
                substrate,
                "adjacent-substrate.mandatory.frankentui.raw-output",
                not has_raw_print,
                "Route raw print and debug macros through frankentui rendering primitives.",
                waivers,
                events,
                now_utc,
            )
        )
        has_ansi_literal = _has_ansi_literal(source_text)
        checks.append(
            _rule_result(
                module_path,
                substrate,
                "adjacent-substrate.mandatory.frankentui.ansi-literal",
                not has_ansi_literal,
                "Remove raw ANSI escape literals and route presentation through frankentui theming.",
                waivers,
                events,
                now_utc,
            )
        )

    elif substrate == "frankensqlite":
        has_direct_fs = DIRECT_FS.search(production_code(source_text))
        checks.append(
            _rule_result(
                module_path,
                substrate,
                "adjacent-substrate.mandatory.frankensqlite.direct-fs-state",
                has_direct_fs is None,
                "Persist state through the frankensqlite adapter; avoid direct std::fs state I/O in mandatory modules.",
                waivers,
                events,
                now_utc,
            )
        )

    elif substrate == "sqlmodel_rust":
        # A regex spanning the closing quote of one string and the opening
        # quote of the next also sees unrelated map.insert() calls.
        has_raw_sql = any(RAW_SQL.search(s) for s in production_string_literals(source_text))
        checks.append(
            _rule_result(
                module_path,
                substrate,
                "adjacent-substrate.mandatory.sqlmodel.raw-sql",
                not has_raw_sql,
                "Use sqlmodel_rust typed models/query builders instead of raw SQL string literals.",
                waivers,
                events,
                now_utc,
            )
        )

    elif substrate == "fastapi_rust":
        code = production_code(source_text)
        has_pipeline_marker = any(marker in code for marker in ("middleware", "TraceContext", "session_auth"))
        checks.append(
            _rule_result(
                module_path,
                substrate,
                "adjacent-substrate.mandatory.fastapi.middleware-pipeline",
                has_pipeline_marker,
                "Route endpoint handling through the fastapi_rust middleware pipeline and preserve trace context.",
                waivers,
                events,
                now_utc,
            )
        )

    return checks


def _input_failure(message: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "bead_id": BEAD_ID,
        "gate_verdict": "fail",
        "error": message,
        "changed_modules": [],
        "checks": [{
            "module": "n/a", "substrate": "n/a", "rule": "adjacent-substrate.inputs",
            "status": "fail", "remediation_hint": message, "waiver_id": "",
        }],
        "summary": {"total_checks": 1, "passed": 0, "failed": 1, "waived": 0},
        "events": [{"code": EVENT_FAIL, "detail": message}],
    }


def _gate_inputs(
    changed_modules: list[str] | None,
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    manifest = _load_json(MANIFEST_PATH)
    if manifest is None:
        raise ValueError(f"missing or invalid manifest: {MANIFEST_PATH}")
    errors = policy.validate_manifest_schema(manifest)
    if errors:
        raise ValueError(", ".join(errors))
    substrates = manifest["substrates"]
    if {entry["name"] for entry in substrates} != policy.ALLOWED_SUBSTRATES:
        raise ValueError("policy must declare all four substrates")
    if manifest["metadata"]["policy_hash"] != policy.compute_policy_hash(manifest):
        raise ValueError("policy hash mismatch")
    module_root = manifest["module_root"]
    if module_root != MODULE_ROOT_FALLBACK:
        raise ValueError("unexpected policy module root")
    if changed_modules is None:
        modules = _detect_changed_modules(module_root)
    else:
        modules = _normalize_changed_modules(changed_modules, module_root)
        if {path.replace("\\", "/") for path in changed_modules} != set(modules):
            raise ValueError("explicit module must be a Rust source path under the module root")

    registry = _load_json(WAIVER_REGISTRY_PATH)
    waivers = registry.get("waivers") if registry else None
    if not isinstance(waivers, list) or not all(isinstance(item, dict) for item in waivers):
        raise ValueError("missing or malformed waiver registry")
    return substrates, modules, waivers


def _module_checks(
    module: str,
    substrates: list[dict[str, Any]],
    waivers: list[dict[str, Any]],
    events: list[dict[str, Any]],
    now: dt.datetime,
) -> list[dict[str, Any]]:
    source = ROOT / module
    if not source.is_file() or source.resolve() != source:
        return [_rule_result(
            module, "n/a", "adjacent-substrate.module.exists", False,
            "Ensure changed module path resolves to an existing source file.",
            [], events, now,
        )]
    required = []
    for substrate in substrates:
        tier = _classify_module(module, substrate)
        if tier is None:
            raise ValueError(f"unclassified {substrate['name']} module: {module}")
        if tier == "mandatory_modules":
            required.append(substrate["name"])
    if not required:
        return []
    text = source.read_text(encoding="utf-8")
    return [
        check
        for name in required
        for check in _evaluate_mandatory_rules(module, name, text, waivers, events, now)
    ]


def build_gate_report(changed_modules: list[str] | None = None) -> dict[str, Any]:
    try:
        substrates, modules, waivers = _gate_inputs(changed_modules)
    except (OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        return _input_failure(str(error))

    events: list[dict[str, Any]] = [
        {
            "code": EVENT_START,
            "detail": f"evaluating {len(modules)} changed modules",
        }
    ]

    now_utc = _now_utc()
    try:
        checks = [
            check
            for module in modules
            for check in _module_checks(module, substrates, waivers, events, now_utc)
        ]
    except (OSError, ValueError) as error:
        return _input_failure(str(error))

    checks.sort(key=lambda item: (item["module"], item["substrate"], item["rule"]))
    passed = sum(1 for item in checks if item["status"] == "pass")
    failed = sum(1 for item in checks if item["status"] == "fail")
    waived = sum(1 for item in checks if item["status"] == "waived")
    verdict = "pass" if failed == 0 else "fail"

    events.append(
        {
            "code": EVENT_PASS if verdict == "pass" else EVENT_FAIL,
            "detail": f"gate_verdict={verdict}",
        }
    )

    return {
        "schema_version": "1.0.0",
        "bead_id": BEAD_ID,
        "section": SECTION,
        "title": TITLE,
        "generated_at": now_utc.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "policy_manifest": str(MANIFEST_PATH.relative_to(ROOT)),
        "waiver_registry": str(WAIVER_REGISTRY_PATH.relative_to(ROOT)),
        "changed_modules": modules,
        "checks": checks,
        "summary": {
            "total_checks": len(checks),
            "passed": passed,
            "failed": failed,
            "waived": waived,
        },
        "gate_verdict": verdict,
        "events": events,
    }


def validate_gate_report(
    report: dict[str, Any], *, current: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate the report format. With current evidence, enforce the gate too."""
    checks: list[dict[str, Any]] = []

    required_top = [
        "schema_version",
        "bead_id",
        "checks",
        "summary",
        "gate_verdict",
        "events",
        "changed_modules",
    ]
    missing_top = [key for key in required_top if key not in report]
    checks.append(
        _check(
            "report_required_fields",
            len(missing_top) == 0,
            "missing: " + ", ".join(missing_top) if missing_top else "ok",
        )
    )

    report_checks = report.get("checks")
    checks.append(
        _check(
            "checks_array",
            isinstance(report_checks, list),
            f"type={type(report_checks).__name__}",
        )
    )

    detail_errors: list[str] = []
    fail_without_hint = 0
    waived_without_id = 0
    if isinstance(report_checks, list):
        for idx, entry in enumerate(report_checks):
            if not isinstance(entry, dict):
                detail_errors.append(f"checks[{idx}] is not object")
                continue
            for field in ("module", "substrate", "rule", "status", "remediation_hint", "waiver_id"):
                if field not in entry:
                    detail_errors.append(f"checks[{idx}] missing {field}")
            status = entry.get("status")
            if not isinstance(status, str) or status not in STATUSES:
                detail_errors.append(f"checks[{idx}] invalid status {status}")
            hint, waiver = entry.get("remediation_hint"), entry.get("waiver_id")
            if status == "fail" and not (isinstance(hint, str) and hint.strip()):
                fail_without_hint += 1
            if status == "waived" and not (isinstance(waiver, str) and waiver.strip()):
                waived_without_id += 1

    checks.append(
        _check(
            "check_entry_schema",
            len(detail_errors) == 0,
            "errors=" + str(detail_errors) if detail_errors else "ok",
        )
    )
    checks.append(
        _check(
            "failure_remediation_hints_present",
            fail_without_hint == 0,
            f"failures_without_hint={fail_without_hint}",
        )
    )
    checks.append(
        _check(
            "waived_checks_have_waiver_id",
            waived_without_id == 0,
            f"waived_without_id={waived_without_id}",
        )
    )

    summary = report.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}
    entries = report_checks if isinstance(report_checks, list) else []
    statuses = [entry.get("status") for entry in entries if isinstance(entry, dict)]
    passed, failed, waived = (statuses.count(key) for key in ("pass", "fail", "waived"))
    total = len(entries)
    summary_match = (
        all(type(summary.get(k)) is int for k in ("total_checks", "passed", "failed", "waived"))
        and summary.get("total_checks") == total
        and summary.get("passed") == passed
        and summary.get("failed") == failed
        and summary.get("waived") == waived
    )
    checks.append(
        _check(
            "summary_matches_checks",
            summary_match,
            (
                f"summary={summary} computed={{'total_checks': {total}, 'passed': {passed}, "
                f"'failed': {failed}, 'waived': {waived}}}"
            ),
        )
    )

    expected_verdict = "pass" if failed == 0 else "fail"
    checks.append(
        _check(
            "gate_verdict_consistent",
            report.get("gate_verdict") == expected_verdict,
            f"expected={expected_verdict} actual={report.get('gate_verdict')}",
        )
    )

    changed_modules = report.get("changed_modules")
    changed_ok = (
        isinstance(changed_modules, list)
        and all(isinstance(item, str) for item in changed_modules)
        and changed_modules == _normalize_changed_modules(changed_modules, MODULE_ROOT_FALLBACK)
    )
    checks.append(
        _check(
            "changed_modules_normalized",
            changed_ok,
            f"count={len(changed_modules) if isinstance(changed_modules, list) else 'invalid'}",
        )
    )

    events = report.get("events")
    event_codes = {
        item.get("code")
        for item in (events if isinstance(events, list) else [])
        if isinstance(item, dict) and isinstance(item.get("code"), str)
    }
    checks.append(
        _check(
            "event_codes_from_expected_set",
            isinstance(events, list)
            and all(isinstance(e, dict) and isinstance(e.get("code"), str) for e in events)
            and event_codes.issubset(EXPECTED_EVENTS),
            f"event_codes={sorted(event_codes)}",
        )
    )

    if current is not None:
        # A consistent report of a violation is valid evidence of a failed gate.
        # Replay the declared scope so omitted rules and stale waivers cannot pass.
        fields = (
            "schema_version", "bead_id", "section", "title", "policy_manifest",
            "waiver_registry", "changed_modules", "checks", "summary", "events",
        )
        drift = [field for field in fields if report.get(field) != current.get(field)]
        checks.append(_check("current_policy_coverage", not drift, f"drift={drift}"))
        violations = [
            f"{entry['module']}: {entry['rule']} — {entry['remediation_hint']}"
            for entry in current["checks"] if entry["status"] == "fail"
        ]
        checks.append(_check(
            "mandatory_rules_pass",
            report.get("gate_verdict") == current["gate_verdict"] == "pass",
            ", ".join(violations) or f"reported={report.get('gate_verdict')}",
        ))

    passed_checks = sum(1 for item in checks if item["pass"])
    failed_checks = len(checks) - passed_checks
    return {
        "bead_id": BEAD_ID,
        "section": SECTION,
        "title": TITLE,
        "checks": checks,
        "total": len(checks),
        "passed": passed_checks,
        "failed": failed_checks,
        "overall_pass": failed_checks == 0,
        "verdict": "PASS" if failed_checks == 0 else "FAIL",
        "status": "pass" if failed_checks == 0 else "fail",
        "metrics": {
            "report_check_count": len(report_checks) if isinstance(report_checks, list) else 0,
            "expected_event_codes": EXPECTED_EVENTS,
        },
    }


def run_all(
    build_report: bool, changed_modules: list[str] | None, report_path: Path | None = None,
) -> dict[str, Any]:
    path = report_path or REPORT_PATH
    if build_report or changed_modules is not None:
        report = build_gate_report(changed_modules)
        if build_report and "error" not in report:
            _write_json(path, report)
        current = report
    else:
        report = _load_json(path)
        if report is None:
            return {
                "bead_id": BEAD_ID,
                "section": SECTION,
                "title": TITLE,
                "checks": [
                    _check(
                        "report_exists",
                        False,
                        f"missing or invalid report: {path}",
                    )
                ],
                "total": 1,
                "passed": 0,
                "failed": 1,
                "overall_pass": False,
                "verdict": "FAIL",
                "status": "fail",
                "metrics": {},
            }

        modules = report.get("changed_modules")
        if isinstance(modules, list) and all(isinstance(item, str) for item in modules):
            current = build_gate_report(modules)
        else:
            current = _input_failure("invalid changed module list")
    return validate_gate_report(report, current=current)


def self_test() -> bool:
    live_report = build_gate_report(["crates/franken-node/src/cli.rs"])
    validation = validate_gate_report(live_report, current=live_report)
    if not validation["overall_pass"] or len(live_report["checks"]) != 2:
        return False

    tampered = dict(live_report)
    tampered["summary"] = {"total_checks": 999, "passed": 0, "failed": 0, "waived": 0}
    invalid = validate_gate_report(tampered)
    if not any(
        check["check"] == "summary_matches_checks" and not check["pass"]
        for check in invalid["checks"]
    ):
        return False

    broken = {
        "schema_version": "1.0.0",
        "bead_id": BEAD_ID,
        "checks": [
            {
                "module": "crates/franken-node/src/cli.rs",
                "substrate": "frankentui",
                "rule": "adjacent-substrate.mandatory.frankentui.raw-output",
                "status": "fail",
                "remediation_hint": "",
                "waiver_id": "",
            }
        ],
        "summary": {"total_checks": 1, "passed": 0, "failed": 1, "waived": 0},
        "gate_verdict": "fail",
        "events": [],
        "changed_modules": ["crates/franken-node/src/cli.rs"],
    }
    broken_validation = validate_gate_report(broken)
    return any(
        check["check"] == "failure_remediation_hints_present" and not check["pass"]
        for check in broken_validation["checks"]
    ) and not run_all(False, [MODULE_ROOT_FALLBACK + "/absent-module.rs"])["overall_pass"]


def main() -> None:
    configure_test_logging("check_substrate_gate")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON validation report")
    parser.add_argument("--self-test", action="store_true", help="Run internal self test")
    parser.add_argument("--report-path", type=Path, help="Read or build the report at this path.")
    parser.add_argument(
        "--build-report",
        action="store_true",
        help="Build artifacts/10.16/adjacent_substrate_gate_report.json before validation",
    )
    parser.add_argument(
        "--changed-module",
        action="append",
        default=[],
        help="Evaluate a live source path (repeatable). Only --build-report writes a file.",
    )
    args = parser.parse_args()

    if args.self_test:
        if not self_test():
            raise SystemExit("self_test failed")
        print("self_test passed")
        return

    changed_modules = args.changed_module or None
    result = run_all(args.build_report, changed_modules, args.report_path)

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for check in result["checks"]:
            status = "PASS" if check["pass"] else "FAIL"
            print(f"[{status}] {check['check']}: {check['detail']}")
        print(f"\n{BEAD_ID}: {result['passed']}/{result['total']} checks - {result['verdict']}")

    sys.exit(0 if result["overall_pass"] else 1)


if __name__ == "__main__":
    main()
