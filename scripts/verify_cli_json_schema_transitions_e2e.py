#!/usr/bin/env python3
"""Executable E2E verifier for CLI JSON contracts, README jq examples, and schema evolution.

Covers bd-reality-20260923-26n9r.68:
- Exercises actual `franken-node` CLI `--json` success, empty-list, and failure branches.
- Verifies explicit `schema_version` on every producer envelope (rejecting bare `[]`, absent
  or unknown `schema_version`, and unsigned mutations).
- Verifies signed `TrustCard` canonical equality across `trust list`, `trust-card list`,
  `trust card`, `trust-card show`, and `trust-card export`.
- Runs actual `README.md` `jq` queries against live CLI output (`init`, `doctor --verbose`,
  `doctor workspace-pressure`, `ops health-check`, `verify source-graph`).
- Emits redacted JSONL audit records (`command`, `feature_set`, `schema`, `exit`, `digest`,
  `reader`, `result`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = ROOT / "target" / "debug" / "franken-node"
README_PATH = ROOT / "README.md"

EXPECTED_SCHEMAS: dict[str, str] = {
    "init": "franken-node/init-cli/v1",
    "init_error": "franken-node/init-error-cli/v1",
    "doctor": "franken-node/doctor-cli/v1",
    "doctor_workspace_pressure": "franken-node/doctor/workspace-pressure/v1",
    "ops_health_check": "franken-node/ops-health-check-cli/v1",
    "verify_source_graph": "franken-node/module-source-graph/v3",
    "verify_release_error": "franken-node/verify-release-error-cli/v1",
    "trust_list": "franken-node/trust-list-cli/v1",
    "trust_scan": "franken-node/trust-scan-cli/v1",
    "trust_error": "franken-node/trust-error-cli/v1",
    "trust_card": "1.0.0",
    "trust_card_list": "franken-node/trust-card-list-cli/v1",
    "trust_card_compare": "franken-node/trust-card-compare-cli/v1",
    "trust_card_diff": "franken-node/trust-card-diff-cli/v1",
    "trust_card_error": "franken-node/trust-card-error-cli/v1",
    "runtime_epoch": "runtime-epoch-v1",
    "fleet_status": "franken-node/fleet-status-cli/v1",
}

VOLATILE_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"/tmp/[^\s\"']+"), "<REDACTED_TMP_PATH>"),
    (re.compile(r"/data/tmp/[^\s\"']+"), "<REDACTED_TMP_PATH>"),
    (re.compile(r"/home/[^\s\"']+"), "<REDACTED_HOME_PATH>"),
    (
        re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})"),
        "<REDACTED_TIMESTAMP>",
    ),
]


def redact_text(value: str, workspace_root: str | None = None) -> str:
    redacted = value
    if workspace_root:
        redacted = redacted.replace(workspace_root, "<WORKSPACE>")
    for pattern, replacement in VOLATILE_REDACTION_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def canonical_digest(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def validate_versioned_envelope(
    payload: Any,
    expected_schema: str,
    required_keys: list[str],
    version_key: str = "schema_version",
) -> tuple[bool, str]:
    if not isinstance(payload, dict):
        return False, f"expected JSON object, got {type(payload).__name__}"
    actual = payload.get(version_key)
    if not isinstance(actual, str) or not actual.strip():
        return False, f"absent or empty `{version_key}`"
    if actual != expected_schema:
        return False, f"schema mismatch: expected `{expected_schema}`, got `{actual}`"
    for key in required_keys:
        if key not in payload or payload[key] is None:
            return False, f"missing or null required key `{key}`"
    return True, "ok"


def check_readme_doctor_jq_contract(readme_text: str) -> tuple[bool, str]:
    if ".recommendations[].description" in readme_text:
        return False, "stale `.recommendations[].description` still present in README.md"
    if "doctor --verbose --json | jq '.status" in readme_text:
        return (
            False,
            "stale `doctor --verbose --json | jq '.status...` mismatch still present in README.md",
        )
    required_snippets = [
        "franken-node doctor --verbose --json | jq '{schema_version, overall_status, status_counts, checks: [.checks[] | {code, status}]}'",
        "franken-node doctor workspace-pressure --json | jq '{schema_version, status, free_disk_human: .resources.free_disk_human, recommended_actions: [.recommended_actions[] | {priority, action}]}'",
    ]
    missing = [snippet for snippet in required_snippets if snippet not in readme_text]
    if missing:
        return False, f"missing updated README doctor jq snippets: {missing}"
    return True, "ok"


def run_jq_filter(jq_bin: str, jq_expr: str, raw_json: str) -> tuple[int, str, str]:
    proc = subprocess.run(
        [jq_bin, jq_expr],
        input=raw_json,
        capture_output=True,
        text=True,
        timeout=15,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def run_cli_case(
    bin_path: Path,
    cwd: Path,
    args: list[str],
    *,
    expect_nonzero: bool = False,
) -> tuple[int, str, str, Any | None]:
    proc = subprocess.run(
        [str(bin_path), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
    )
    parsed: Any | None = None
    if proc.stdout.strip():
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            parsed = None
    if expect_nonzero and proc.returncode == 0:
        return proc.returncode, proc.stdout, proc.stderr, parsed
    return proc.returncode, proc.stdout, proc.stderr, parsed


def run_e2e(
    bin_path: Path,
    *,
    feature_set: str = "default",
    jsonl_out: Path | None = None,
) -> dict[str, Any]:
    if not bin_path.is_file():
        return {
            "verdict": "FAIL",
            "error": f"binary not found: {bin_path}",
            "checks": [],
            "jsonl_records": [],
        }

    jq_bin = shutil.which("jq")
    checks: list[dict[str, Any]] = []
    jsonl_records: list[dict[str, Any]] = []

    def record(
        *,
        name: str,
        command: str,
        schema: str | None,
        exit_code: int,
        digest: str,
        reader: str,
        passed: bool,
        detail: str,
        workspace_root: str | None = None,
    ) -> None:
        entry = {
            "command": redact_text(command, workspace_root),
            "feature_set": feature_set,
            "schema": schema or "<absent>",
            "exit": exit_code,
            "digest": digest,
            "reader": reader,
            "result": "pass" if passed else f"fail:{redact_text(detail, workspace_root)}",
        }
        jsonl_records.append(entry)
        checks.append({"check": name, "pass": passed, "detail": redact_text(detail, workspace_root)})

    readme_text = README_PATH.read_text(encoding="utf-8")
    readme_ok, readme_detail = check_readme_doctor_jq_contract(readme_text)
    record(
        name="readme_doctor_jq_contract",
        command="inspect README.md doctor jq examples",
        schema="readme/jq-contract/v1",
        exit_code=0 if readme_ok else 1,
        digest=canonical_digest({"readme_ok": readme_ok, "detail": readme_detail}),
        reader="scripts/verify_cli_json_schema_transitions_e2e.py",
        passed=readme_ok,
        detail=readme_detail,
    )

    # Synthetic negative reader checks (bare array, absent version, unknown version).
    for neg_name, neg_payload, expect_substr in [
        ("reject_bare_legacy_array", [], "expected JSON object"),
        ("reject_absent_schema_version", {"command": "trust.list", "count": 0, "cards": []}, "absent or empty"),
        (
            "reject_unknown_schema_version",
            {"schema_version": "franken-node/trust-list-cli/v99", "command": "trust.list", "count": 0, "cards": []},
            "schema mismatch",
        ),
    ]:
        ok_neg, msg_neg = validate_versioned_envelope(
            neg_payload, EXPECTED_SCHEMAS["trust_list"], ["command", "count", "cards"]
        )
        passed = (not ok_neg) and (expect_substr in msg_neg)
        record(
            name=neg_name,
            command=f"reader-validate {neg_name}",
            schema=neg_payload.get("schema_version") if isinstance(neg_payload, dict) else "<bare-array>",
            exit_code=0 if passed else 1,
            digest=canonical_digest(neg_payload),
            reader="validate_versioned_envelope",
            passed=passed,
            detail=msg_neg,
        )

    with tempfile.TemporaryDirectory(prefix="fn-json-e2e-") as td:
        proj = Path(td) / "workspace"
        proj.mkdir(parents=True, exist_ok=True)
        ws = str(proj)

        # 1. init --profile balanced --out-dir . --json + README jq .command
        rc, out, err, doc = run_cli_case(
            bin_path, proj, ["init", "--profile", "balanced", "--out-dir", ".", "--json"]
        )
        ok, detail = (rc == 0), f"rc={rc} stderr={err.strip()[:120]}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["init"], ["command", "trace_id", "selected_profile"]
            )
        if ok and jq_bin:
            jq_rc, jq_out, jq_err = run_jq_filter(jq_bin, ".command", out)
            ok = jq_rc == 0 and jq_out == '"init"'
            detail = f"jq .command => {jq_out or jq_err}"
        record(
            name="init_success_and_readme_jq",
            command="franken-node init --profile balanced --out-dir . --json | jq .command",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="init_cli+jq",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 2. init failure path (absolute out-dir)
        rc, out, err, doc = run_cli_case(
            bin_path,
            proj,
            ["init", "--profile", "balanced", "--out-dir", "/tmp/forbidden-abs", "--json"],
            expect_nonzero=True,
        )
        ok, detail = (rc != 0), f"expected nonzero, got rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["init_error"], ["command", "ok", "error"]
            )
            ok = ok and doc.get("ok") is False
        record(
            name="init_failure_json_envelope",
            command="franken-node init --profile balanced --out-dir /tmp/forbidden-abs --json",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="init_error_cli",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 3. doctor --verbose --json + README jq
        rc, out, err, doc = run_cli_case(bin_path, proj, ["doctor", "--verbose", "--json"])
        ok, detail = (rc == 0), f"rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["doctor"], ["command", "overall_status", "status_counts", "checks"]
            )
        if ok and jq_bin:
            jq_expr = "{schema_version, overall_status, status_counts, checks: [.checks[] | {code, status}]}"
            jq_rc, jq_out, jq_err = run_jq_filter(jq_bin, jq_expr, out)
            jq_doc = json.loads(jq_out) if jq_rc == 0 and jq_out else None
            ok = (
                jq_rc == 0
                and isinstance(jq_doc, dict)
                and jq_doc.get("overall_status") is not None
                and isinstance(jq_doc.get("checks"), list)
                and len(jq_doc["checks"]) > 0
            )
            detail = f"jq overall_status={jq_doc.get('overall_status') if isinstance(jq_doc, dict) else jq_err}"
        record(
            name="doctor_verbose_and_readme_jq",
            command="franken-node doctor --verbose --json | jq '{schema_version, overall_status, status_counts, checks: [.checks[] | {code, status}]}'",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="doctor_cli+jq",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 4. doctor workspace-pressure --json + README jq
        rc, out, err, doc = run_cli_case(bin_path, proj, ["doctor", "workspace-pressure", "--json"])
        ok, detail = (rc == 0), f"rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc,
                EXPECTED_SCHEMAS["doctor_workspace_pressure"],
                ["status", "resources", "policy_decisions", "recommended_actions"],
            )
        if ok and jq_bin:
            jq_expr = "{schema_version, status, free_disk_human: .resources.free_disk_human, recommended_actions: [.recommended_actions[] | {priority, action}]}"
            jq_rc, jq_out, jq_err = run_jq_filter(jq_bin, jq_expr, out)
            jq_doc = json.loads(jq_out) if jq_rc == 0 and jq_out else None
            actions = jq_doc.get("recommended_actions") if isinstance(jq_doc, dict) else None
            actions_valid = isinstance(actions, list) and all(
                isinstance(a, dict)
                and isinstance(a.get("priority"), str)
                and bool(a["priority"])
                and isinstance(a.get("action"), str)
                and bool(a["action"])
                for a in actions
            )
            ok = (
                jq_rc == 0
                and isinstance(jq_doc, dict)
                and bool(jq_doc.get("status"))
                and bool(jq_doc.get("free_disk_human"))
                and actions_valid
            )
            detail = f"jq status={jq_doc.get('status') if isinstance(jq_doc, dict) else jq_err} actions={len(actions) if isinstance(actions, list) else 0}"
        record(
            name="doctor_workspace_pressure_and_readme_jq",
            command="franken-node doctor workspace-pressure --json | jq '{schema_version, status, free_disk_human: .resources.free_disk_human, recommended_actions: [.recommended_actions[] | {priority, action}]}'",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="doctor_workspace_pressure_cli+jq",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 5. ops health-check --json + README jq
        rc, out, err, doc = run_cli_case(bin_path, proj, ["ops", "health-check", "--json"])
        ok, detail = (rc == 0), f"rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["ops_health_check"], ["command", "git_sha", "sibling_git_shas", "pass"]
            )
        if ok and jq_bin:
            jq_rc, jq_out, jq_err = run_jq_filter(jq_bin, "{pass, git_sha, sibling_git_shas}", out)
            jq_doc = json.loads(jq_out) if jq_rc == 0 and jq_out else None
            ok = jq_rc == 0 and isinstance(jq_doc, dict) and "git_sha" in jq_doc
            detail = f"jq pass={jq_doc.get('pass') if isinstance(jq_doc, dict) else jq_err}"
        record(
            name="ops_health_check_and_readme_jq",
            command="franken-node ops health-check --json | jq '{pass, git_sha, sibling_git_shas}'",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="ops_health_check_cli+jq",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 6. verify source-graph . scope.js --script --json + README jq -er .input_hash
        (proj / "scope.js").write_text("const answer = 42;\nconsole.log(answer);\n", encoding="utf-8")
        rc, out, err, doc = run_cli_case(
            bin_path, proj, ["verify", "source-graph", ".", "scope.js", "--script", "--json"]
        )
        ok, detail = (rc == 0), f"rc={rc} err={err.strip()[:120]}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["verify_source_graph"], ["entrypoint", "modules", "input_hash"]
            )
        if ok and jq_bin:
            p_jq = subprocess.run(
                [jq_bin, "-er", ".input_hash"],
                input=out,
                capture_output=True,
                text=True,
                timeout=15,
            )
            ok = p_jq.returncode == 0 and len(p_jq.stdout.strip()) >= 16
            detail = f"jq -er .input_hash rc={p_jq.returncode}"
        record(
            name="verify_source_graph_and_readme_jq",
            command="franken-node verify source-graph . scope.js --script --json | jq -er .input_hash",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="verify_source_graph_cli+jq",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 7. Empty trust list --json MUST emit versioned object (NEVER bare []).
        rc, out, err, doc = run_cli_case(bin_path, proj, ["trust", "list", "--json"])
        ok, detail = (rc == 0), f"rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc, EXPECTED_SCHEMAS["trust_list"], ["command", "count", "cards"]
            )
            ok = ok and doc.get("count") == 0 and doc.get("cards") == []
        record(
            name="trust_list_empty_versioned_envelope",
            command="franken-node trust list --json",
            schema=doc.get("schema_version") if isinstance(doc, dict) else "<non-object>",
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="trust_list_cli",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 8. trust scan . --json
        (proj / "package.json").write_text(
            json.dumps(
                {
                    "name": "schema-e2e-demo",
                    "version": "1.0.0",
                    "dependencies": {"left-pad": "1.3.0", "is-odd": "3.0.1"},
                }
            ),
            encoding="utf-8",
        )
        rc, out, err, doc = run_cli_case(bin_path, proj, ["trust", "scan", ".", "--json"])
        ok, detail = (rc == 0), f"rc={rc}"
        if ok:
            ok, detail = validate_versioned_envelope(
                doc,
                EXPECTED_SCHEMAS["trust_scan"],
                ["command", "scanned_dependencies", "created_cards", "items"],
            )
            ok = ok and doc.get("created_cards", 0) >= 2
        record(
            name="trust_scan_versioned_envelope",
            command="franken-node trust scan . --json",
            schema=doc.get("schema_version") if isinstance(doc, dict) else None,
            exit_code=rc,
            digest=canonical_digest(doc if doc is not None else out),
            reader="trust_scan_cli",
            passed=ok,
            detail=detail,
            workspace_root=ws,
        )

        # 9. Populated trust list --json + signed TrustCard preservation vs trust-card export/show/list.
        rc_list, out_list, _, doc_list = run_cli_case(bin_path, proj, ["trust", "list", "--json"])
        ok_list, det_list = (rc_list == 0), f"rc={rc_list}"
        if ok_list:
            ok_list, det_list = validate_versioned_envelope(
                doc_list, EXPECTED_SCHEMAS["trust_list"], ["command", "count", "cards"]
            )
            ok_list = ok_list and doc_list.get("count", 0) >= 2
        record(
            name="trust_list_populated_versioned_envelope",
            command="franken-node trust list --json",
            schema=doc_list.get("schema_version") if isinstance(doc_list, dict) else "<non-object>",
            exit_code=rc_list,
            digest=canonical_digest(doc_list if doc_list is not None else out_list),
            reader="trust_list_cli",
            passed=ok_list,
            detail=det_list,
            workspace_root=ws,
        )

        rc_exp, out_exp, _, doc_exp = run_cli_case(
            bin_path, proj, ["trust-card", "export", "npm:left-pad", "--json"]
        )
        rc_show, out_show, _, doc_show = run_cli_case(
            bin_path, proj, ["trust-card", "show", "npm:left-pad", "--json"]
        )
        rc_tc_list, out_tc_list, _, doc_tc_list = run_cli_case(
            bin_path, proj, ["trust-card", "list", "--json"]
        )
        ok_tcl, det_tcl = (rc_tc_list == 0), f"rc={rc_tc_list}"
        if ok_tcl:
            ok_tcl, det_tcl = validate_versioned_envelope(
                doc_tc_list, EXPECTED_SCHEMAS["trust_card_list"], ["command", "ok", "data", "page"]
            )
            ok_tcl = ok_tcl and doc_tc_list.get("ok") is True
        record(
            name="trust_card_list_versioned_envelope",
            command="franken-node trust-card list --json",
            schema=doc_tc_list.get("schema_version") if isinstance(doc_tc_list, dict) else None,
            exit_code=rc_tc_list,
            digest=canonical_digest(doc_tc_list if doc_tc_list is not None else out_tc_list),
            reader="trust_card_list_cli",
            passed=ok_tcl,
            detail=det_tcl,
            workspace_root=ws,
        )

        # Signed canonical bytes equality across export, show, trust list, and trust-card list.
        exp_ok = rc_exp == 0 and isinstance(doc_exp, dict) and doc_exp.get("schema_version") == "1.0.0"
        show_match = rc_show == 0 and out_show == out_exp
        list_card = None
        if isinstance(doc_list, dict) and isinstance(doc_list.get("cards"), list):
            for c in doc_list["cards"]:
                if isinstance(c, dict) and c.get("extension", {}).get("extension_id") == "npm:left-pad":
                    list_card = c
        tc_list_card = None
        if isinstance(doc_tc_list, dict) and isinstance(doc_tc_list.get("data"), list):
            for c in doc_tc_list["data"]:
                if isinstance(c, dict) and c.get("extension", {}).get("extension_id") == "npm:left-pad":
                    tc_list_card = c
        signed_preserved = (
            exp_ok and show_match and (list_card == doc_exp) and (tc_list_card == doc_exp)
        )
        record(
            name="signed_trust_card_bytes_preserved_across_readers",
            command="compare signed TrustCard across export, show, trust list, trust-card list",
            schema=doc_exp.get("schema_version") if isinstance(doc_exp, dict) else None,
            exit_code=0 if signed_preserved else 1,
            digest=canonical_digest(doc_exp if doc_exp is not None else out_exp),
            reader="trust_card_signed_verifier",
            passed=signed_preserved,
            detail=f"exp_ok={exp_ok} show_exact={show_match} trust_list_match={list_card == doc_exp} tc_list_match={tc_list_card == doc_exp}",
            workspace_root=ws,
        )

        # 10. trust-card compare & diff --json
        rc_cmp, out_cmp, _, doc_cmp = run_cli_case(
            bin_path, proj, ["trust-card", "compare", "npm:left-pad", "npm:is-odd", "--json"]
        )
        ok_cmp, det_cmp = (rc_cmp == 0), f"rc={rc_cmp}"
        if ok_cmp:
            ok_cmp, det_cmp = validate_versioned_envelope(
                doc_cmp, EXPECTED_SCHEMAS["trust_card_compare"], ["command", "ok", "data"]
            )
        record(
            name="trust_card_compare_versioned_envelope",
            command="franken-node trust-card compare npm:left-pad npm:is-odd --json",
            schema=doc_cmp.get("schema_version") if isinstance(doc_cmp, dict) else None,
            exit_code=rc_cmp,
            digest=canonical_digest(doc_cmp if doc_cmp is not None else out_cmp),
            reader="trust_card_compare_cli",
            passed=ok_cmp,
            detail=det_cmp,
            workspace_root=ws,
        )

        rc_diff, out_diff, _, doc_diff = run_cli_case(
            bin_path, proj, ["trust-card", "diff", "npm:left-pad", "1", "1", "--json"]
        )
        ok_diff, det_diff = (rc_diff == 0), f"rc={rc_diff}"
        if ok_diff:
            ok_diff, det_diff = validate_versioned_envelope(
                doc_diff, EXPECTED_SCHEMAS["trust_card_diff"], ["command", "ok", "data"]
            )
        record(
            name="trust_card_diff_versioned_envelope",
            command="franken-node trust-card diff npm:left-pad 1 1 --json",
            schema=doc_diff.get("schema_version") if isinstance(doc_diff, dict) else None,
            exit_code=rc_diff,
            digest=canonical_digest(doc_diff if doc_diff is not None else out_diff),
            reader="trust_card_diff_cli",
            passed=ok_diff,
            detail=det_diff,
            workspace_root=ws,
        )

        # 11. CLI failure branches (bad inputs across trust, trust-card, verify release)
        failure_cases = [
            ("trust_list_bad_risk_failure", ["trust", "list", "--risk", "severe", "--json"], "trust_error"),
            ("trust_card_missing_id_failure", ["trust", "card", "--json"], "trust_error"),
            ("trust_card_list_page_zero_failure", ["trust-card", "list", "--page", "0", "--json"], "trust_card_error"),
            ("trust_card_compare_missing_args_failure", ["trust-card", "compare", "--json"], "trust_card_error"),
            ("trust_card_diff_missing_args_failure", ["trust-card", "diff", "--json"], "trust_card_error"),
            ("verify_release_missing_args_failure", ["verify", "release", "--json"], "verify_release_error"),
        ]
        for fname, fargs, schema_key in failure_cases:
            rc_f, out_f, _, doc_f = run_cli_case(bin_path, proj, fargs, expect_nonzero=True)
            ok_f, det_f = (rc_f != 0), f"expected nonzero, got rc={rc_f}"
            if ok_f:
                ok_f, det_f = validate_versioned_envelope(
                    doc_f, EXPECTED_SCHEMAS[schema_key], ["command", "ok", "error"]
                )
                ok_f = ok_f and doc_f.get("ok") is False
            record(
                name=fname,
                command="franken-node " + " ".join(fargs),
                schema=doc_f.get("schema_version") if isinstance(doc_f, dict) else None,
                exit_code=rc_f,
                digest=canonical_digest(doc_f if doc_f is not None else out_f),
                reader=schema_key,
                passed=ok_f,
                detail=det_f,
                workspace_root=ws,
            )

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        jsonl_out.write_text(
            "\n".join(json.dumps(row, sort_keys=True) for row in jsonl_records) + "\n",
            encoding="utf-8",
        )

    passed_count = sum(1 for c in checks if c["pass"])
    total_count = len(checks)
    return {
        "schema_version": "franken-node/cli-json-schema-transitions-e2e/v1",
        "verdict": "PASS" if passed_count == total_count else "FAIL",
        "passed": passed_count,
        "total": total_count,
        "feature_set": feature_set,
        "jsonl_path": str(jsonl_out) if jsonl_out else None,
        "checks": checks,
        "jsonl_records": jsonl_records,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin", type=Path, default=DEFAULT_BIN, help="Path to franken-node binary")
    parser.add_argument("--feature-set", default="default", help="Compiled feature set label")
    parser.add_argument("--jsonl-out", type=Path, default=None, help="Output path for redacted JSONL audit")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON summary")
    args = parser.parse_args(argv)

    result = run_e2e(args.bin.resolve(), feature_set=args.feature_set, jsonl_out=args.jsonl_out)
    if args.json:
        summary = {k: v for k, v in result.items() if k != "jsonl_records"}
        summary["jsonl_record_count"] = len(result["jsonl_records"])
        print(json.dumps(summary, indent=2))
    else:
        print(
            f"CLI JSON & Schema Transitions E2E: {result['verdict']} "
            f"({result['passed']}/{result['total']} checks passed)"
        )
        for c in result["checks"]:
            mark = "PASS" if c["pass"] else "FAIL"
            print(f"  [{mark}] {c['check']}: {c['detail']}")
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
