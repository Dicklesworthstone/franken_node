#!/usr/bin/env python3
"""Verification script for bd-2g6r: Cx-first signature policy for control-plane async entrypoints.

Restores the authoritative Python gate referenced by docs/specs/section_10_15/bd-2g6r_contract.md
while enforcing parity with tools/lints/cx_first_policy.rs, tools/lints/cx_first_allowlist.toml,
and tests/conformance/cx_first_api_gate.rs.

Invariants enforced:
- INV-CX-FIRST: Every `pub async fn` in target control-plane modules must accept `&Cx` or `&mut Cx`
  as its first non-receiver parameter unless validly allowlisted.
- INV-CX-ALLOWLIST-BOUNDED: Every allowlist entry must carry a non-empty reason and an unexpired
  ISO-8601 `expires_on` date (expired entries fail closed).
- INV-CX-DETERMINISTIC: File traversal, checks, and violation listings are deterministically sorted.

Usage:
    python3 scripts/check_cx_first_policy.py
    python3 scripts/check_cx_first_policy.py --json
    python3 scripts/check_cx_first_policy.py --self-test
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

DEFAULT_TARGET_ROOTS = (
    "crates/franken-node/src/connector",
    "crates/franken-node/src/conformance",
)
LINT_TOOL_REL = "tools/lints/cx_first_policy.rs"
ALLOWLIST_REL = "tools/lints/cx_first_allowlist.toml"
CONFORMANCE_GATE_REL = "tests/conformance/cx_first_api_gate.rs"
CRATE_GATE_REL = "crates/franken-node/tests/cx_first_api_gate.rs"
SPEC_REL = "docs/specs/section_10_15/bd-2g6r_contract.md"

REQUIRED_LINT_EVENTS = ("CXF-001", "CXF-002", "CXF-003", "CXF-004")
REQUIRED_SPEC_INVARIANTS = ("INV-CX-FIRST", "INV-CX-ALLOWLIST-BOUNDED", "INV-CX-DETERMINISTIC")

PUB_ASYNC_FN_RE = re.compile(
    r"(?m)^\s*pub(?:\s*\([^)]*\))?\s+async\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>{;]*>)?\s*\("
)


def _strip_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string literals with spaces while keeping newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            depth = 1
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
        elif ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                elif source[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if source[i] == "\n" else " ")
                    i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_balanced_parens(text: str, open_idx: int) -> str | None:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx]
    return None


def _split_top_level_params(params: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    angle = paren = bracket = brace = 0
    for ch in params:
        if ch == "<":
            angle += 1
        elif ch == ">" and angle > 0:
            angle -= 1
        elif ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}" and brace > 0:
            brace -= 1
        elif ch == "," and angle == paren == bracket == brace == 0:
            part = "".join(buf).strip()
            if part:
                items.append(part)
            buf = []
            continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _is_self_param(param: str) -> bool:
    collapsed = " ".join(param.split())
    return collapsed in {"self", "mut self", "&self", "&mut self"} or collapsed.startswith(
        ("&'", "self:", "mut self:")
    ) and "self" in collapsed.split(":")[0]


def _is_cx_ref_param(param: str) -> bool:
    if ":" not in param:
        return False
    _, ty = param.split(":", 1)
    ty_clean = " ".join(ty.strip().split())
    # Accept `&Cx`, `&mut Cx`, `&'a Cx`, `&'a mut Cx`, or qualified `...::Cx`
    return bool(re.match(r"^&\s*(?:'[A-Za-z_][A-Za-z0-9_]*\s+)?(?:mut\s+)?(?:[A-Za-z0-9_]+::)*Cx\b", ty_clean))


def _exclude_cfg_test_tail(cleaned: str) -> str:
    """Exclude trailing `#[cfg(test)] mod ...` blocks so test helpers aren't scanned as prod APIs."""
    m = re.search(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*mod\s+", cleaned)
    return cleaned[: m.start()] if m else cleaned


def load_allowlist(allowlist_path: Path, today: dt.date) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Load and validate TOML allowlist; returns (active_by_path, expired_entries, parse_errors)."""
    if not allowlist_path.is_file():
        return {}, [], [f"missing allowlist: {allowlist_path}"]
    try:
        data = tomllib.loads(allowlist_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {}, [], [f"invalid TOML in {allowlist_path}: {exc}"]

    raw_exceptions = data.get("exceptions", [])
    if not isinstance(raw_exceptions, list):
        return {}, [], ["`exceptions` must be a TOML array"]

    active: dict[str, dict[str, Any]] = {}
    expired: list[dict[str, Any]] = []
    errors: list[str] = []

    for idx, entry in enumerate(raw_exceptions):
        if not isinstance(entry, dict):
            errors.append(f"exceptions[{idx}] must be a table")
            continue
        fn_path = str(entry.get("function_path", "")).strip()
        reason = str(entry.get("reason", "")).strip()
        expires_raw = str(entry.get("expires_on", "")).strip()
        if not fn_path:
            errors.append(f"exceptions[{idx}] missing `function_path`")
            continue
        if not reason:
            errors.append(f"exceptions[{idx}] ({fn_path}) missing non-empty `reason`")
            continue
        if not expires_raw:
            errors.append(f"exceptions[{idx}] ({fn_path}) missing `expires_on`")
            continue
        try:
            expires_date = dt.date.fromisoformat(expires_raw)
        except ValueError:
            errors.append(f"exceptions[{idx}] ({fn_path}) invalid ISO date `expires_on={expires_raw}`")
            continue
        record = {"function_path": fn_path, "reason": reason, "expires_on": expires_raw}
        if expires_date < today:
            expired.append(record)
        else:
            active[fn_path] = record

    expired.sort(key=lambda r: r["function_path"])
    return active, expired, errors


def scan_repo_cx_first(
    repo_root: Path,
    *,
    target_roots: tuple[str, ...] = DEFAULT_TARGET_ROOTS,
    allowlist_rel: str = ALLOWLIST_REL,
    today: dt.date | None = None,
) -> dict[str, Any]:
    today = today or dt.date.today()
    allowlist_path = repo_root / allowlist_rel
    active_exceptions, expired_exceptions, allowlist_errors = load_allowlist(allowlist_path, today)

    checked_records: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    exceptions_applied = 0

    for rel_root in sorted(target_roots):
        root_dir = repo_root / rel_root
        if not root_dir.is_dir():
            continue
        for rs_file in sorted(root_dir.rglob("*.rs")):
            rel_file = rs_file.relative_to(repo_root).as_posix()
            raw = rs_file.read_text(encoding="utf-8", errors="replace")
            cleaned = _exclude_cfg_test_tail(_strip_comments_and_strings(raw))
            for match in PUB_ASYNC_FN_RE.finditer(cleaned):
                fn_name = match.group(1)
                open_paren = match.end() - 1
                params_str = _extract_balanced_parens(cleaned, open_paren)
                if params_str is None:
                    continue
                params = _split_top_level_params(params_str)
                non_self = [p for p in params if not _is_self_param(p)]
                first_arg = non_self[0] if non_self else None
                has_cx = bool(first_arg and _is_cx_ref_param(first_arg))
                fn_path = f"{rel_file}::{fn_name}"

                if has_cx:
                    checked_records.append(
                        {
                            "function_path": fn_path,
                            "first_argument": first_arg,
                            "status": "compliant",
                            "event_code": "CX-002",
                        }
                    )
                elif fn_path in active_exceptions:
                    exceptions_applied += 1
                    checked_records.append(
                        {
                            "function_path": fn_path,
                            "first_argument": first_arg,
                            "status": "allowlisted",
                            "expires_on": active_exceptions[fn_path]["expires_on"],
                            "event_code": "CX-004",
                        }
                    )
                else:
                    rec = {
                        "function_path": fn_path,
                        "first_argument": first_arg,
                        "status": "violation",
                        "reason": "first non-receiver parameter of pub async fn is not &Cx or &mut Cx",
                        "event_code": "CX-003",
                    }
                    checked_records.append(rec)
                    violations.append(rec)

    checked_records.sort(key=lambda r: r["function_path"])
    violations.sort(key=lambda r: r["function_path"])

    return {
        "total_functions_checked": len(checked_records),
        "compliant_functions": sum(1 for r in checked_records if r["status"] == "compliant"),
        "exceptions_applied": exceptions_applied,
        "expired_exceptions": len(expired_exceptions),
        "expired_exception_details": expired_exceptions,
        "allowlist_errors": allowlist_errors,
        "violations": len(violations),
        "violation_details": violations,
        "checked_records": checked_records,
    }


def run_checks(repo_root: Path = ROOT, *, today: dt.date | None = None) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    def add(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "pass": passed, "detail": detail})

    lint_tool = repo_root / LINT_TOOL_REL
    allowlist = repo_root / ALLOWLIST_REL
    conformance_gate = repo_root / CONFORMANCE_GATE_REL
    crate_gate = repo_root / CRATE_GATE_REL
    spec = repo_root / SPEC_REL

    add("lint_tool_exists", lint_tool.is_file(), LINT_TOOL_REL)
    add("allowlist_exists", allowlist.is_file(), ALLOWLIST_REL)
    add("conformance_gate_exists", conformance_gate.is_file(), CONFORMANCE_GATE_REL)
    add("crate_gate_exists", crate_gate.is_file(), CRATE_GATE_REL)
    add("spec_contract_exists", spec.is_file(), SPEC_REL)

    if lint_tool.is_file():
        lint_src = lint_tool.read_text(encoding="utf-8", errors="replace")
        missing_events = [ev for ev in REQUIRED_LINT_EVENTS if ev not in lint_src]
        add(
            "lint_tool_event_codes",
            not missing_events,
            "CXF-001..CXF-004 present" if not missing_events else f"missing {missing_events}",
        )
        add(
            "lint_tool_targets_allowlist",
            ALLOWLIST_REL in lint_src,
            ALLOWLIST_REL,
        )
    else:
        add("lint_tool_event_codes", False, "lint tool missing")
        add("lint_tool_targets_allowlist", False, "lint tool missing")

    if spec.is_file():
        spec_src = spec.read_text(encoding="utf-8", errors="replace")
        missing_invs = [inv for inv in REQUIRED_SPEC_INVARIANTS if inv not in spec_src]
        add(
            "spec_invariants_documented",
            not missing_invs,
            "all invariants present" if not missing_invs else f"missing {missing_invs}",
        )
    else:
        add("spec_invariants_documented", False, "spec missing")

    scan = scan_repo_cx_first(repo_root, today=today)
    add(
        "allowlist_schema_valid",
        not scan["allowlist_errors"],
        "valid TOML allowlist" if not scan["allowlist_errors"] else "; ".join(scan["allowlist_errors"]),
    )
    add(
        "inv_cx_allowlist_bounded_no_expired_exceptions",
        scan["expired_exceptions"] == 0,
        f"expired_exceptions={scan['expired_exceptions']}",
    )
    add(
        "inv_cx_first_zero_violations",
        scan["violations"] == 0,
        f"checked={scan['total_functions_checked']} compliant={scan['compliant_functions']} violations={scan['violations']}",
    )

    passed = sum(1 for c in checks if c["pass"])
    total = len(checks)
    return {
        "schema_version": "franken-node/check-cx-first-policy/v1",
        "bead_id": "bd-2g6r",
        "verdict": "PASS" if passed == total else "FAIL",
        "checks_passed": passed,
        "checks_total": total,
        "total_functions_checked": scan["total_functions_checked"],
        "compliant_functions": scan["compliant_functions"],
        "violations": scan["violations"],
        "exceptions_applied": scan["exceptions_applied"],
        "expired_exceptions": scan["expired_exceptions"],
        "violation_details": scan["violation_details"],
        "expired_exception_details": scan["expired_exception_details"],
        "checks": checks,
    }


def self_test() -> dict[str, Any]:
    """Run deterministic self-tests verifying positive, negative, allowlist, and expiry cases."""
    today = dt.date(2026, 6, 15)
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="cx-first-self-test-") as td:
        root = Path(td)
        (root / "crates/franken-node/src/connector").mkdir(parents=True)
        (root / "tools/lints").mkdir(parents=True)
        (root / "crates/franken-node/src/connector/sample.rs").write_text(
            "\n".join(
                [
                    "pub async fn ok_free(cx: &Cx, id: u64) -> u64 { id }",
                    "pub async fn ok_method(&self, cx: &mut Cx) {}",
                    "pub async fn bad_missing_cx(id: u64) -> u64 { id }",
                    "pub async fn allowlisted_fn(id: u64) -> u64 { id }",
                    "#[cfg(test)] mod tests { pub async fn test_helper(x: u32) {} }",
                ]
            ),
            encoding="utf-8",
        )
        (root / "tools/lints/cx_first_allowlist.toml").write_text(
            "\n".join(
                [
                    "[[exceptions]]",
                    'function_path = "crates/franken-node/src/connector/sample.rs::allowlisted_fn"',
                    'reason = "temporary migration"',
                    'expires_on = "2026-12-31"',
                    "",
                    "[[exceptions]]",
                    'function_path = "crates/franken-node/src/connector/sample.rs::expired_fn"',
                    'reason = "old waiver"',
                    'expires_on = "2026-01-01"',
                ]
            ),
            encoding="utf-8",
        )
        scan = scan_repo_cx_first(root, today=today)
        results.append(
            {
                "case": "compliant_violation_allowlist_and_expiry_detection",
                "pass": (
                    scan["total_functions_checked"] == 4
                    and scan["compliant_functions"] == 2
                    and scan["exceptions_applied"] == 1
                    and scan["violations"] == 1
                    and scan["expired_exceptions"] == 1
                    and scan["violation_details"][0]["function_path"].endswith("::bad_missing_cx")
                ),
                "detail": scan,
            }
        )

    passed = sum(1 for r in results if r["pass"])
    return {
        "verdict": "PASS" if passed == len(results) else "FAIL",
        "passed": passed,
        "total": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    parser.add_argument("--self-test", action="store_true", help="Run internal self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        res = self_test()
        print(json.dumps(res, indent=2) if args.json else f"self_test: {res['verdict']} ({res['passed']}/{res['total']})")
        return 0 if res["verdict"] == "PASS" else 1

    report = run_checks(ROOT)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"bd-2g6r Cx-first policy gate: {report['verdict']} "
            f"({report['checks_passed']}/{report['checks_total']} checks passed; "
            f"functions={report['total_functions_checked']}, violations={report['violations']}, "
            f"expired_exceptions={report['expired_exceptions']})"
        )
        for c in report["checks"]:
            mark = "PASS" if c["pass"] else "FAIL"
            print(f"  [{mark}] {c['check']}: {c['detail']}")
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
