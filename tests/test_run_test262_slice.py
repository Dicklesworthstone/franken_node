"""Unit tests for scripts/run_test262_slice.py (bd-reality-20260923-26n9r.6)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run_test262_slice.py"
SPEC = importlib.util.spec_from_file_location("run_test262_slice", str(SCRIPT))
assert SPEC and SPEC.loader
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_parse_frontmatter_extracts_flags_includes_and_negative() -> None:
    src = """// header
/*---
description: parse negative syntax test
flags: [onlyStrict, async]
includes: [compareArray.js]
negative:
  phase: parse
  type: SyntaxError
---*/
$DONOTEVALUATE();
{ 1 2 } 3
"""
    meta = MOD.parse_frontmatter(src)
    assert meta is not None
    assert meta["flags"] == ["onlyStrict", "async"]
    assert meta["includes"] == ["compareArray.js"]
    assert meta["negative"] == {"phase": "parse", "type": "SyntaxError"}


def test_negative_test_rejects_cli_panic_capability_and_frozen_module_refusals() -> None:
    case = {
        "flags": [],
        "negative": {"phase": "parse", "type": "SyntaxError"},
    }
    # CLI exit-2 usage error MUST NOT count as a passing negative SyntaxError.
    passed, detail = MOD.evaluate_outcome(
        case, 2, "", "error: invalid value '/abs/path.js' for '[APP_PATH]'", False
    )
    assert not passed
    assert detail == "invalid_negative_failure:cli_or_harness_error"

    # Panic MUST NOT count as a passing negative test.
    passed, detail = MOD.evaluate_outcome(
        case, 101, "", "thread 'main' panicked at 'boom'", False
    )
    assert not passed
    assert detail == "invalid_negative_failure:panic"

    # Capability/policy denial MUST NOT count as a passing negative test.
    passed, detail = MOD.evaluate_outcome(
        case, 1, "", "Capability denied: fs.read refused by preflight", False
    )
    assert not passed
    assert detail == "invalid_negative_failure:capability_or_policy_denied"

    # Frozen module static graph refusal stays distinct from SyntaxError.
    passed, detail = MOD.evaluate_outcome(
        case,
        1,
        "",
        "Frozen module source admission failed: ERR_MODULE_REGISTRY_INCOMPLETE",
        False,
    )
    assert not passed
    assert detail == "negative_mismatch:expected_SyntaxError_got_frozen_module_registry_incomplete"

    # Genuine engine parse error matches SyntaxError cleanly.
    passed, detail = MOD.evaluate_outcome(
        case,
        1,
        "",
        "Native execution failed: parse: unexpected token `2`",
        False,
    )
    assert passed
    assert detail == "negative_matched:parse:SyntaxError"


def test_native_parse_negatives_require_parser_evidence_and_no_guest_activity() -> None:
    case = {"flags": [], "negative": {"phase": "parse", "type": "SyntaxError"}}
    error = "Frozen module source admission failed: ERR_MODULE_ENGINE_PARSE: invalid source"
    empty = {"stdout": "", "stderr": ""}
    body = {
        "schema_version": "franken-node/run-failure-effect-evidence/v2",
        "success": False,
        "error": error,
        "refusal_stage": "frozen_module_parse",
        "captured_output": empty,
        "receipt": {
            "runtime_used": "franken_engine",
            "exit_code": 1,
            "execution_failure": error,
            "parser_budget": {"max_token_count": 1024},
        },
        "dispatch": {
            "runtime": "franken_engine",
            "exit_code": 1,
            "used_fallback_runtime": False,
            "terminated_by_signal": False,
            "captured_output": empty,
            "invocation_settings": {
                "parser_budget": {"max_token_count": 1024},
                "parser_refusal": "frozen_module_parse",
            },
        },
    }
    evaluate = MOD.evaluate_native_parse_negative
    assert evaluate(case, 1, json.dumps(body), "", False) == (
        True, "negative_matched:parse:SyntaxError"
    )
    for path, replacement in [
        (("refusal_stage",), None),
        (("refusal_stage",), "frozen_module_parse_limit"),
        (("dispatch", "invocation_settings", "parser_refusal"), "entry_parse"),
        (("dispatch", "used_fallback_runtime"), True),
        (("dispatch", "engine_decision"), {}),
        (("dispatch", "native_replay"), {}),
        (("dispatch", "captured_output", "stdout"), "SyntaxError"),
        (("receipt", "parser_budget", "max_token_count"), 1),
        (("receipt", "execution_failure"), "interpreter: uncaught exception: SyntaxError"),
        (("host_effect_ledger",), {}),
    ]:
        edited = json.loads(json.dumps(body))
        target = edited
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = replacement
        assert not evaluate(case, 1, json.dumps(edited), "", False)[0], path
    assert not evaluate(case, 1, "SyntaxError", "", False)[0]
    assert not evaluate(case, 1, json.dumps(body), "panicked at guest", False)[0]
    assert not evaluate(case, 1, json.dumps(body), "", True)[0]

    body["refusal_stage"] = "traced_entry_parse"
    body["dispatch"]["invocation_settings"]["parser_refusal"] = "traced_entry_parse"
    assert not evaluate(case, 1, json.dumps(body), "", False)[0]
    ledger = {
        "schema_version": "host-effect-ledger-v3.0",
        "trace_id": "test:0",
        "chain_head_hash": "sha256:" + "0" * 64,
        "entries": [],
        "effect_count": 0,
        "allowed_count": 0,
        "denied_count": 0,
        "failed_count": 0,
        "signature": {"signature": {"lower": [1] * 32, "upper": [2] * 32}},
    }
    body["host_effect_ledger"] = ledger
    assert not evaluate(case, 1, json.dumps(body), "", False)[0]
    body["dispatch"]["host_effect_ledger"] = ledger
    assert not evaluate(case, 1, json.dumps(body), "", False)[0]
    body["receipt"]["execution_failure"] = body["error"] = (
        "Native execution failed: parse: InvalidSyntax: continue statement must be inside a loop"
    )
    assert evaluate(case, 1, json.dumps(body), "", False)[0]
    for key, value in [
        ("entries", [{}]), ("failed_count", 1), ("effect_count", False),
        ("chain_head_hash", "wrong"), ("signature", {}), ("trace_id", ""),
    ]:
        changed = {**ledger, key: value}
        body["host_effect_ledger"] = changed
        body["dispatch"]["host_effect_ledger"] = changed
        assert not evaluate(case, 1, json.dumps(body), "", False)[0], key


def test_engine_parser_exhaustion_cannot_satisfy_syntax_negative() -> None:
    case = {"flags": [], "negative": {"phase": "parse", "type": "SyntaxError"}}
    for diagnostic in [
        "Frozen module source admission failed: ERR_MODULE_ENGINE_PARSE_LIMIT: BudgetExceeded",
        "Native execution failed: parse: SourceTooLarge; effective parser limits: 1",
    ]:
        assert MOD.evaluate_outcome(case, 1, "", diagnostic, False) == (
            False, "invalid_negative_failure:parser_limit"
        )


def test_engine_revision_requires_an_actual_pin_and_rejects_mismatches() -> None:
    pin = "f" * 40
    assert MOD.engine_revision("unknown", "") == (None, "unknown")
    assert MOD.engine_revision("unknown", pin) == (pin, "operator_declaration")
    assert MOD.engine_revision(pin, pin) == (pin, "binary")
    for embedded, declared in [(pin, "b" * 40), ("broken", pin), (None, "short")]:
        with pytest.raises(ValueError):
            MOD.engine_revision(embedded, declared)


def test_supplemental_quotas_preserve_the_exact_script_population(tmp_path: Path) -> None:
    for folder, flag in [
        ("language/comments", ""),
        ("language/expressions", "module"),
        ("built-ins/Map", ""),
        ("built-ins/Date", ""),
    ]:
        directory = tmp_path / "test" / folder
        directory.mkdir(parents=True)
        for index in range(10):
            (directory / f"{index}.js").write_text(
                f"/*---\nflags: [{flag}]\n---*/\n" + ("export {};" if flag else "1;"),
                encoding="utf-8",
            )
    initial, skips, _ = MOD.discover_and_select_cases(tmp_path, 6)
    assert len(initial) == 6 and skips["flag:module"] == 10
    expanded, _, pools = MOD.discover_and_select_cases(
        tmp_path, 6, module_cases=2, builtin_cases=4
    )
    assert expanded[:6] == initial
    assert len({row["test_id"] for row in expanded}) == 12
    assert [row["test_id"] for row in expanded[6:]] == [
        "language/expressions/0.js",
        "language/expressions/5.js",
        "built-ins/Date/0.js",
        "built-ins/Date/5.js",
        "built-ins/Map/0.js",
        "built-ins/Map/5.js",
    ]
    assert pools == {
        "comments": 10,
        "module/expressions": 10,
        "built-ins/Map": 10,
        "built-ins/Date": 10,
    }


def test_positive_async_requires_done_sentinel() -> None:
    case = {"flags": ["async"], "negative": None}
    passed, detail = MOD.evaluate_outcome(case, 0, "hello\n", "", False)
    assert not passed
    assert detail == "async_missing_done_sentinel"

    passed, detail = MOD.evaluate_outcome(
        case, 0, f"ok\n{MOD.ASYNC_DONE_SENTINEL}\n", "", False
    )
    assert passed
    assert detail == "ok"


def test_committed_test262_slice_artifact_schema_and_provenance() -> None:
    summary_path = ROOT / "artifacts" / "compat" / "test262_language_slice.json"
    jsonl_path = ROOT / "artifacts" / "compat" / "test262_language_slice_cases.jsonl"
    assert summary_path.is_file()
    assert jsonl_path.is_file()

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["schema_version"] == "franken-node/test262-language-slice/v1"
    assert summary["full_suite_claim_allowed"] is False
    assert summary["totals"]["executed"] >= 1000
    assert summary["provenance"]["test262_commit"] == MOD.DEFAULT_PINNED_COMMIT
    assert len(summary["provenance"]["franken_node_git_sha"]) == 40
    assert len(summary["provenance"]["franken_engine_commit"]) == 40

    rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines() if line]
    assert len(rows) == summary["totals"]["executed"]
    assert len({r["test_id"] for r in rows}) == len(rows)
    assert sum(1 for r in rows if r["franken_pass"]) == summary["totals"]["franken_passed"]
    assert sum(1 for r in rows if r["node_pass"]) == summary["totals"]["node_passed"]
