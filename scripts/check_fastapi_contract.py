#!/usr/bin/env python3
"""Validate fastapi_rust integration contract completeness and error mapping coverage (bd-3ndj)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.rust_checks import production_code, production_string_literals
from scripts.lib.test_logger import configure_test_logging

CONTRACT_PATH = ROOT / "docs" / "specs" / "fastapi_rust_integration_contract.md"
CHECKLIST_PATH = ROOT / "artifacts" / "10.16" / "fastapi_contract_checklist.json"
ERROR_REGISTRY_PATH = ROOT / "crates" / "franken-node" / "src" / "connector" / "error_code_registry.rs"
CATALOG_PATH = ROOT / "artifacts/section_10_13/bd-novi/error_code_registry.json"
HTTP_ERROR_PATH = ERROR_REGISTRY_PATH.parents[1] / "api/error.rs"
BASE_REPORT_PATH = CHECKLIST_PATH.with_name("fastapi_endpoint_report.json")

REQUIRED_DOC_SECTIONS = [
    "## Endpoint Lifecycle Definition",
    "## Endpoint Groups",
    "## Auth and Policy Hooks",
    "## Error Contract Mapping",
    "## Observability Requirements",
    "## Rate Limiting and Anti-Amplification",
    "## Event Codes",
]

REQUIRED_GROUP_SIZES = {"operator": 9, "verifier": 7, "fleet_control": 10}
REQUIRED_ENDPOINT_GROUPS = set(REQUIRED_GROUP_SIZES)
REQUIRED_EVENT_CODES = {
    "FASTAPI_CONTRACT_LOADED",
    "FASTAPI_ENDPOINT_UNMAPPED",
    "FASTAPI_ERROR_MAPPING_INCOMPLETE",
    "FASTAPI_AUTH_UNDEFINED",
}
ALLOWED_LIFECYCLE_STATES = {"experimental", "stable", "deprecated", "removed"}
REQUIRED_CHECKS = {
    "lifecycle_policy_defined",
    "endpoint_groups_have_auth_and_policy_hooks",
    "error_mapping_complete",
    "observability_requirements_defined",
    "rate_limit_integration_defined",
}
ERROR_CODE_RE = re.compile(r"FRANKEN_[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")


def _norm(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def _rel(path: Path, base: Path = ROOT) -> str:
    try:
        return _norm(path.relative_to(base))
    except ValueError:
        return _norm(path)


def _trace_id(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _codes_in_source(text: str) -> dict[str, str]:
    """Keep whole production tokens, including digits, without test registrations."""
    codes = {}
    for token in production_string_literals(text):
        match = re.fullmatch(r'(?:r(#+)?)?"(FRANKEN_[^"]*)"(?(1)\1)', token)
        if not match or match[2] == "FRANKEN_":  # parse_subsystem's namespace prefix
            continue
        code = match[2]
        if not ERROR_CODE_RE.fullmatch(code):
            raise ValueError(f"invalid production error code: {code}")
        if code in codes:
            raise ValueError(f"duplicate production error code: {code}")
        codes[code] = token
    return codes


def extract_registry_error_codes(registry_path: Path = ERROR_REGISTRY_PATH) -> set[str]:
    if not registry_path.is_file():
        raise FileNotFoundError(f"missing error registry source: {registry_path}")
    return set(_codes_in_source(registry_path.read_text(encoding="utf-8")))


def _published_codes(catalog: dict[str, Any]) -> set[str]:
    codes = set()
    for entry in catalog["error_codes"]:
        code = entry["code"]
        subsystem = entry["subsystem"]
        if (
            subsystem not in catalog["subsystems"]
            or not code.startswith(f"FRANKEN_{subsystem}_")
            or not ERROR_CODE_RE.fullmatch(code)
            or code in codes
            or not _nonempty(entry.get("description"))
            or entry.get("severity") not in ("degraded", "transient", "fatal")
            or type(entry.get("retryable")) is not bool
            or not isinstance(entry.get("recovery_hint"), str)
            or (entry["severity"] != "fatal" and len(entry["recovery_hint"].strip()) < 20)
            or (entry["severity"] == "fatal" and entry["retryable"])
            or (entry["retryable"] and (
                type(entry["retry_after_ms"]) is not int or entry["retry_after_ms"] <= 0
            ))
            or (not entry["retryable"] and entry["retry_after_ms"] is not None)
            or entry["frozen"] is not True
            or type(entry["version"]) is not int
            or entry["version"] < 1
        ):
            raise ValueError(f"invalid or duplicate frozen catalog entry: {code}")
        codes.add(code)
    if not codes:
        raise ValueError("published registry is empty")
    return codes


def _frozen_statuses(source: str) -> dict[str, int]:
    statuses = {}
    for code, token in _codes_in_source(source).items():
        # Mask other string patterns (including alternative arms) and comments.
        body = production_code(source, token).partition("fn frozen_status(")[2].partition("}")[0]
        status = re.search(re.escape(token) + r"(?:\s*\|\s*\?)*\s*=>\s*Some\((\d{3})\)", body)
        if status is None:
            raise ValueError(f"no explicit frozen HTTP status for {code}")
        statuses[code] = int(status[1])
    return statuses


def _strings(value: Any) -> set[str]:
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return set(value)
    return set()


def _nonempty(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _validate_endpoints(
    group: str,
    endpoints: list[Any],
    registered: dict[str, dict[str, Any]],
    errors: list[str],
) -> None:
    if len(endpoints) != REQUIRED_GROUP_SIZES.get(group):
        errors.append(f"{group}: unexpected number of registered endpoints")
    for row in endpoints:
        if not isinstance(row, dict):
            errors.append(f"{group}: endpoint must be an object")
            continue
        route = row.get("endpoint")
        if not isinstance(route, str) or not re.fullmatch(r"(?:GET|POST|DELETE) /(?:api/)?v1/\S+", route):
            errors.append(f"{group}: invalid endpoint {route}")
            continue
        if route in registered:
            errors.append(f"duplicate endpoint: {route}")
        registered[route] = {**row, "group": group}
        lifecycle = "experimental" if route == "POST /v1/fleet/coordinate" else "stable"
        if row.get("lifecycle") != lifecycle:
            errors.append(f"{route}: expected lifecycle {lifecycle}")
        if not _nonempty(row.get("policy_hook")):
            errors.append(f"{route}: policy_hook is required")
        public = group == "operator" and route == "GET /v1/operator/health"
        if public:
            if row.get("auth_method") != "None" or row.get("policy_hook") != "operator.health.read":
                errors.append(f"{route}: wrong public health policy")
        elif row.get("auth_method") not in ("ApiKey", "BearerToken", "MtlsClientCert"):
            errors.append(f"{route}: auth_method is required")


def evaluate_contract(
    checklist: dict[str, Any],
    contract_text: str,
    registry_codes: set[str],
    *,
    http_statuses: dict[str, int] | None = None,
    base_report: dict[str, Any] | None = None,
) -> tuple[bool, dict[str, Any]]:
    errors: list[str] = []
    warnings: list[str] = []
    events: list[dict[str, Any]] = []

    trace = _trace_id(checklist)
    events.append(
        {
            "event_code": "FASTAPI_CONTRACT_LOADED",
            "severity": "info",
            "trace_correlation": trace,
            "message": "Loaded fastapi integration checklist.",
        }
    )

    for section in REQUIRED_DOC_SECTIONS:
        if section not in contract_text:
            errors.append(f"contract missing section: {section}")

    event_codes = _strings(checklist.get("event_codes"))
    missing_event_codes = sorted(REQUIRED_EVENT_CODES - event_codes)
    if missing_event_codes:
        errors.append(f"missing required event codes: {', '.join(missing_event_codes)}")

    lifecycle_policy = checklist.get("lifecycle_policy")
    if not isinstance(lifecycle_policy, dict):
        errors.append("lifecycle_policy must be an object")
    else:
        states = lifecycle_policy.get("states")
        if _strings(states) != ALLOWED_LIFECYCLE_STATES or len(states) != len(ALLOWED_LIFECYCLE_STATES):
            errors.append(
                "lifecycle_policy.states must contain experimental/stable/deprecated/removed"
            )
        min_days = lifecycle_policy.get("min_deprecation_days")
        if type(min_days) is not int or min_days < 90:
            errors.append("lifecycle_policy.min_deprecation_days must be at least 90")
        if "stable->removed" not in _strings(lifecycle_policy.get("forbidden_transitions")):
            errors.append("lifecycle_policy must forbid stable->removed")

    endpoint_groups = checklist.get("endpoint_groups")
    if not isinstance(endpoint_groups, list) or not endpoint_groups:
        errors.append("endpoint_groups must be a non-empty list")
        endpoint_groups = []

    seen_groups: set[str] = set()
    registered: dict[str, dict[str, Any]] = {}
    for idx, group in enumerate(endpoint_groups):
        if not isinstance(group, dict):
            errors.append(f"endpoint_groups[{idx}] must be an object")
            continue

        group_name = group.get("group_name")
        endpoints = group.get("endpoints")
        lifecycle_state = group.get("lifecycle_state")
        auth_method = group.get("auth_method")
        policy_hook = group.get("policy_hook")

        if not _nonempty(group_name):
            errors.append(f"endpoint_groups[{idx}].group_name must be a non-empty string")
            continue
        if group_name in seen_groups or group_name not in REQUIRED_ENDPOINT_GROUPS:
            errors.append(f"duplicate or unknown endpoint group: {group_name}")
        seen_groups.add(group_name)

        if lifecycle_state != "stable":
            errors.append(f"{group_name}: invalid lifecycle_state `{lifecycle_state}`")

        if not isinstance(endpoints, list) or not endpoints:
            errors.append(f"{group_name}: endpoints must be a non-empty list")
        else:
            _validate_endpoints(group_name, endpoints, registered, errors)

        if not _nonempty(auth_method):
            message = f"{group_name}: auth_method is required"
            errors.append(message)
            events.append(
                {
                    "event_code": "FASTAPI_AUTH_UNDEFINED",
                    "severity": "error",
                    "trace_correlation": trace,
                    "group": group_name,
                    "message": message,
                }
            )

        if not _nonempty(policy_hook):
            message = f"{group_name}: policy_hook is required"
            errors.append(message)
            events.append(
                {
                    "event_code": "FASTAPI_AUTH_UNDEFINED",
                    "severity": "error",
                    "trace_correlation": trace,
                    "group": group_name,
                    "message": message,
                }
            )

    if base_report is not None:
        baseline = set()
        for row in base_report["endpoints"]:
            key = f"{row['method']} {row['path']}"
            baseline.add(key)
            route = registered.get(key, {})
            if any(route.get(k) != row[k] for k in ("group", "auth_method", "lifecycle", "policy_hook")):
                errors.append(f"{key}: missing or changed from base endpoint report")
        if len(baseline) != 12 or len(base_report["endpoints"]) != len(baseline):
            errors.append("base endpoint report must contain 12 distinct routes")

    missing_groups = sorted(REQUIRED_ENDPOINT_GROUPS - seen_groups)
    for group_name in missing_groups:
        message = f"required endpoint group missing from checklist: {group_name}"
        errors.append(message)
        events.append(
            {
                "event_code": "FASTAPI_ENDPOINT_UNMAPPED",
                "severity": "error",
                "trace_correlation": trace,
                "group": group_name,
                "message": message,
            }
        )

    error_mapping = checklist.get("error_mapping")
    if not isinstance(error_mapping, list) or not error_mapping:
        errors.append("error_mapping must be a non-empty list")
        error_mapping = []

    mapped_codes: set[str] = set()
    for idx, row in enumerate(error_mapping):
        if not isinstance(row, dict):
            errors.append(f"error_mapping[{idx}] must be an object")
            continue
        code = row.get("franken_node_error_code")
        status = row.get("http_status")
        schema = row.get("response_schema")

        if not isinstance(code, str) or not ERROR_CODE_RE.fullmatch(code):
            errors.append(f"error_mapping[{idx}].franken_node_error_code must be namespaced")
            continue
        if code in mapped_codes:
            errors.append(f"duplicate HTTP mapping: {code}")
        mapped_codes.add(code)

        if type(status) is not int or not 400 <= status <= 599:
            errors.append(f"{code}: http_status must be a 4xx or 5xx integer")
        elif http_statuses is not None and http_statuses.get(code) != status:
            errors.append(f"{code}: http_status differs from production mapping")

        if schema != "rfc7807":
            errors.append(f"{code}: response_schema must be `rfc7807`")

    if not registry_codes:
        errors.append("production error registry is empty")
    if http_statuses is not None and set(http_statuses) != registry_codes:
        errors.append("frozen HTTP status set differs from production registry")
    for code in sorted(mapped_codes - registry_codes):
        errors.append(f"unregistered HTTP mapping: {code}")
    missing_codes = sorted(registry_codes - mapped_codes)
    for code in missing_codes:
        message = f"error code missing HTTP mapping: {code}"
        errors.append(message)
        events.append(
            {
                "event_code": "FASTAPI_ERROR_MAPPING_INCOMPLETE",
                "severity": "error",
                "trace_correlation": trace,
                "error_code": code,
                "message": message,
            }
        )

    checklist_items = checklist.get("checklist")
    if not isinstance(checklist_items, list) or not checklist_items:
        errors.append("checklist must be a non-empty list")
    else:
        pending = []
        requirements = set()
        for idx, item in enumerate(checklist_items):
            if not isinstance(item, dict):
                errors.append(f"checklist[{idx}] must be an object")
                continue
            name = item.get("requirement")
            if not _nonempty(name) or name in requirements:
                errors.append(f"checklist[{idx}] has a missing or duplicate requirement")
                continue
            requirements.add(name)
            status = item.get("status")
            if status not in ("defined", "pending"):
                errors.append(f"checklist[{idx}] has invalid status `{status}`")
                continue
            if status == "pending":
                pending.append(name)
        for name in sorted(REQUIRED_CHECKS - requirements):
            errors.append(f"missing checklist requirement: {name}")
        if pending:
            errors.append(f"pending checklist requirements: {', '.join(pending)}")

    observability = checklist.get("observability_requirements")
    if not isinstance(observability, dict):
        errors.append("observability_requirements must be an object")
    else:
        for key in ("tracing", "metrics", "logging", "opentelemetry"):
            if not isinstance(observability.get(key), dict) or not observability[key]:
                errors.append(f"observability_requirements.{key} must be a non-empty object")
        otel = observability.get("opentelemetry")
        if isinstance(otel, dict) and (otel.get("required") is not True or not _nonempty(otel.get("exporter"))):
            errors.append("opentelemetry must require a named exporter")

    rate_limiting = checklist.get("rate_limiting")
    if not isinstance(rate_limiting, dict):
        errors.append("rate_limiting must be an object")
    else:
        module = rate_limiting.get("anti_amplification_module")
        if module != "crates/franken-node/src/connector/anti_amplification.rs" or not (ROOT / module).is_file():
            errors.append(
                "rate_limiting.anti_amplification_module must reference anti_amplification.rs"
            )
        if rate_limiting.get("fleet_control_fail_closed") is not True:
            errors.append("fleet control rate limiting must fail closed")
        if rate_limiting.get("policy") != "group_specific_burst_and_sustained_limits":
            errors.append("rate limiting must cover group burst and sustained limits")

    success = len(errors) == 0
    report = {
        "ok": success,
        "trace_correlation": trace,
        "required_group_count": len(REQUIRED_ENDPOINT_GROUPS),
        "mapped_group_count": len(seen_groups),
        "mapped_endpoint_count": len(registered),
        "missing_groups": missing_groups,
        "registry_error_code_count": len(registry_codes),
        "mapped_error_code_count": len(mapped_codes),
        "missing_error_codes": missing_codes,
        "errors": errors,
        "warnings": warnings,
        "events": events,
    }
    return success, report


def run_checks(
    checklist_path: Path = CHECKLIST_PATH,
    contract_path: Path = CONTRACT_PATH,
    registry_path: Path = ERROR_REGISTRY_PATH,
    catalog_path: Path = CATALOG_PATH,
    http_error_path: Path = HTTP_ERROR_PATH,
    base_report_path: Path = BASE_REPORT_PATH,
) -> tuple[bool, dict[str, Any]]:
    if not checklist_path.is_file():
        raise FileNotFoundError(f"missing fastapi checklist artifact: {checklist_path}")
    if not contract_path.is_file():
        raise FileNotFoundError(f"missing fastapi contract doc: {contract_path}")

    try:
        checklist = json.loads(checklist_path.read_text(encoding="utf-8"))
        contract_text = contract_path.read_text(encoding="utf-8")
        if not isinstance(checklist, dict):
            raise ValueError("checklist must be an object")
        registry_codes = extract_registry_error_codes(registry_path)
        published = _published_codes(json.loads(catalog_path.read_text(encoding="utf-8")))
        statuses = _frozen_statuses(http_error_path.read_text(encoding="utf-8"))
        base = json.loads(base_report_path.read_text(encoding="utf-8"))
        if not isinstance(base, dict):
            raise ValueError("base report must be an object")
        ok, report = evaluate_contract(
            checklist, contract_text, registry_codes, http_statuses=statuses, base_report=base
        )
        if published != registry_codes:
            report["errors"].append(f"catalog and registry disagree: {sorted(published ^ registry_codes)}")
            ok = report["ok"] = False
    except (ValueError, KeyError, TypeError, OSError) as exc:
        ok, report = False, {"ok": False, "errors": [str(exc)]}
    result = {
        "bead_id": "bd-3ndj",
        "contract": _rel(contract_path),
        "checklist": _rel(checklist_path),
        "error_registry": _rel(registry_path),
        "error_catalog": _rel(catalog_path),
        "http_error_source": _rel(http_error_path),
        **report,
    }
    return ok, result


def self_test() -> tuple[bool, dict[str, Any]]:
    ok, report = run_checks()
    if not ok:
        return False, report
    checklist = json.loads(CHECKLIST_PATH.read_text(encoding="utf-8"))
    contract = CONTRACT_PATH.read_text(encoding="utf-8")
    codes = extract_registry_error_codes()
    missing = "FRANKEN_RUNTIME_UNMAPPED_TEST_2"
    ok, report = evaluate_contract(checklist, contract, codes | {missing})
    if ok or report["missing_error_codes"] != [missing]:
        return False, {"ok": False, "errors": ["failed to detect missing HTTP mapping"]}
    statuses = _frozen_statuses(HTTP_ERROR_PATH.read_text(encoding="utf-8"))
    first = checklist["error_mapping"][0]
    first["http_status"] = 400 if first["http_status"] != 400 else 500
    ok, report = evaluate_contract(checklist, contract, codes, http_statuses=statuses)
    if ok or not any("differs from production mapping" in error for error in report["errors"]):
        return False, {"ok": False, "errors": ["failed to detect incorrect HTTP mapping"]}
    return True, {"ok": True, "self_test": "passed"}


def main() -> int:
    logger = configure_test_logging("check_fastapi_contract")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON output")
    parser.add_argument("--self-test", action="store_true", help="run internal self-test")
    args = parser.parse_args()

    try:
        if args.self_test:
            ok, payload = self_test()
        else:
            ok, payload = run_checks()
    except Exception as exc:  # pragma: no cover - defensive CLI guard
        payload = {"ok": False, "error": str(exc)}
        ok = False

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if ok:
            print("PASS")
        else:
            print("FAIL")
            for err in payload.get("errors", [payload.get("error", "unknown error")]):
                print(f"- {err}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
