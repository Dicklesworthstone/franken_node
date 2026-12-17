"""Unit tests for scripts/run_test262_slice.py (bd-reality-20260923-26n9r.6)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "run_test262_slice.py"
sys.path.insert(0, str(ROOT))
from scripts import run_test262_slice as MOD


@pytest.mark.parametrize("ending", ["\n", "\r", "\r\n", "\u2028", "\u2029"])
def test_assembly_preserves_line_terminators_in_tests_and_harness(
    tmp_path: Path, ending: str
) -> None:
    directory = tmp_path / "harness"
    directory.mkdir()
    prelude = f"// helper{ending}var helper = 42;".encode()
    (directory / "sta.js").write_bytes(prelude)
    (directory / "assert.js").write_bytes(b"")
    script = tmp_path / "test.js"
    raw = f"#! interpreter{ending}{{\n}}\n".encode()
    script.write_bytes(raw)
    cache = MOD.load_harness_cache(tmp_path)
    assert cache["sta.js"].encode() == prelude
    assert MOD.assemble_script({"path": script, "flags": ["raw"]}, cache).encode() == raw

    ordinary = f"var value = helper; // comment{ending}value++;".encode()
    script.write_bytes(ordinary)
    assembled = MOD.assemble_script(
        {"path": script, "flags": ["onlyStrict"], "includes": []}, cache
    ).encode()
    assert assembled.startswith(b'"use strict";\n')
    assert prelude in assembled
    assert assembled.endswith(ordinary)


@pytest.mark.skipif(shutil.which("node") is None, reason="live Node reference required")
def test_detach_host_invalidates_all_views_and_survives_intrinsic_replacement(
    tmp_path: Path,
) -> None:
    script = tmp_path / "detach.js"
    source = b"""
const buffer = new ArrayBuffer(16, { maxByteLength: 32 });
const bytes = new Uint8Array(buffer);
const view = new DataView(buffer);
ArrayBuffer.prototype.transfer = null;
Reflect.apply = null;
console.log(buffer.byteLength, bytes.length, buffer.detached);
$262.detachArrayBuffer(buffer);
$262.detachArrayBuffer(buffer);
console.log(buffer.byteLength, bytes.length, buffer.detached);
try { console.log(view.byteLength); } catch (e) { console.log(e.name); }
const empty = new ArrayBuffer(0);
$262.detachArrayBuffer(empty);
console.log(empty.detached);
try { $262.detachArrayBuffer(bytes); } catch (e) { console.log(e.name); }
"""
    script.write_bytes(source)
    name = "detachArrayBuffer.js"
    case = {"path": script, "flags": ["onlyStrict"], "includes": [name, name]}
    harness = {"sta.js": "", "assert.js": "", name: "// preserve the include\r\n"}
    assembled = MOD.assemble_script(case, harness)
    assert assembled.count(harness[name]) == 1
    assert assembled.endswith(source.decode())
    proc = subprocess.run(
        ["node", "-e", assembled], text=True, capture_output=True, timeout=5, check=True
    )
    assert proc.stdout.splitlines() == ["16 16 false", "0 0 true", "TypeError", "true", "TypeError"]
    assert MOD.assemble_script({**case, "flags": ["raw"]}, harness).encode() == source
    assert MOD.DETACH_HOST not in MOD.assemble_script({**case, "includes": []}, harness)
    with pytest.raises(FileNotFoundError, match=name):
        MOD.assemble_script(case, {"sta.js": "", "assert.js": ""})


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 128, 129, 38_386])
@pytest.mark.parametrize("workers", [1, 3, 8])
def test_case_batches_keep_the_entire_selection_in_order(size: int, workers: int) -> None:
    groups = MOD.case_batches(size, workers)
    assert [index for group in groups for index in group] == list(range(size))
    assert all(1 <= len(group) <= 64 for group in groups)
    assert len(groups) >= min(size, workers)


def test_module_staging_preserves_bytes_and_isolates_equal_basenames(tmp_path: Path) -> None:
    entries = []
    for number, parent in enumerate(("a", "b"), 1):
        case = {"flags": ["module"], "path": Path(parent) / "same.js"}
        source = f"// {parent}\rexport {{}};\r\n".encode()
        entry = MOD.stage_case(tmp_path, number, case, source)
        path = tmp_path / entry
        assert not Path(entry).is_absolute()
        assert path.name == "same.js"
        assert json.loads((path.parent / "package.json").read_bytes()) == {"type": "module"}
        entries.append((path, source))
    assert entries[0][0].parent != entries[1][0].parent
    for path, source in entries:
        assert path.read_bytes() == source
    script = MOD.stage_case(tmp_path, 3, {"flags": []}, b"const x = 1;")
    assert script == "case_3.js"
    assert (tmp_path / script).read_bytes() == b"const x = 1;"
    assert not (tmp_path / "package.json").exists()


@pytest.mark.skipif(shutil.which("node") is None, reason="live Node reference required")
def test_module_entry_can_import_its_own_live_binding(tmp_path: Path) -> None:
    case = {"flags": ["module"], "path": Path("test/language/module-code/self.js")}
    source = (
        b"import { value as imported } from './self.js';\n"
        b"export let value = 40; value += 2; console.log(imported);\n"
    )
    entry = MOD.stage_case(tmp_path, 1, case, source)
    result = subprocess.run(
        ["node", entry], cwd=tmp_path, timeout=10, capture_output=True, check=True
    )
    assert result.stdout == b"42\n"
    broken = MOD.stage_case(tmp_path, 2, case, b"export const = 1;")
    refusal = subprocess.run(
        ["node", "--check", broken], cwd=tmp_path, timeout=10, capture_output=True
    )
    assert refusal.returncode != 0 and b"SyntaxError" in refusal.stderr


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
    budget = {"max_source_bytes": 2048, "max_token_count": 1024, "max_recursion_depth": 128}
    lane = {
        "max_instructions": 200000000,
        "max_registers": 256,
        "max_call_depth": 10000,
        "max_heap_objects": 100000,
        "max_total_memory_bytes": 67108864,
        "max_console_entries": 100000,
        "max_console_bytes": 8388608,
    }
    limits = {"deterministic": lane, "throughput": {**lane, "max_registers": 4096}}
    body = {
        "schema_version": "franken-node/run-failure-effect-evidence/v2",
        "success": False,
        "error": error,
        "refusal_stage": "frozen_module_parse",
        "captured_output": empty,
        "receipt": {
            "schema_version": "franken-node/run-execution-receipt/v1",
            "runtime_used": "franken_engine",
            "exit_code": 1,
            "execution_failure": error,
            "parser_budget": budget,
            "execution_limits": limits,
            "process_shape_read_allowed": False,
        },
        "dispatch": {
            "runtime": "franken_engine",
            "exit_code": 1,
            "used_fallback_runtime": False,
            "terminated_by_signal": False,
            "captured_output": empty,
            "invocation_settings": {
                "parser_budget": budget,
                "execution_limits": limits,
                "process_shape_read_allowed": False,
                "parser_refusal": "frozen_module_parse",
            },
        },
    }
    evaluate = MOD.evaluate_native_negative
    assert evaluate(case, 1, json.dumps(body), "", False) == (
        True, "negative_matched:parse:SyntaxError"
    )
    for path, replacement in [
        (("refusal_stage",), None),
        (("refusal_stage",), "frozen_module_parse_limit"),
        (("persistence_error",), "write failed"),
        (("receipt", "exit_code"), True),
        (("dispatch", "exit_code"), 1.0),
        (("receipt", "schema_version"), None),
        (("receipt", "process_shape_read_allowed"), 0),
        (("receipt", "incident_capture"), {}),
        (("receipt", "execution_limits", "throughput", "max_registers"), 4096.0),
        (("dispatch", "invocation_settings", "execution_limits", "deterministic", "max_registers"), 256.0),
        (("dispatch", "invocation_settings", "parser_budget", "max_token_count"), 1024.0),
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
    for field, value in [
        ("parser_budget", {}),
        ("parser_budget", {**budget, "max_recursion_depth": 0}),
        ("parser_budget", {**budget, "max_source_bytes": 2**64}),
        ("execution_limits", {}),
        ("execution_limits", {"deterministic": lane}),
        ("execution_limits", {**limits, "throughput": {**lane, "max_heap_objects": 2**32}}),
        ("execution_limits", {**limits, "deterministic": {**lane, "max_instructions": True}}),
        ("execution_limits", {**limits, "selected_lane": "throughput"}),
    ]:
        edited = json.loads(json.dumps(body))
        edited["receipt"][field] = edited["dispatch"]["invocation_settings"][field] = value
        assert not evaluate(case, 1, json.dumps(edited), "", False)[0], field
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
    edited = json.loads(json.dumps(body))
    edited["dispatch"]["invocation_settings"]["guest_exception"] = {
        "origin": "intrinsic", "name": "SyntaxError"
    }
    assert not evaluate(case, 1, json.dumps(edited), "", False)[0]
    edited = json.loads(json.dumps(body))
    edited["dispatch"]["host_effect_ledger"]["effect_count"] = False
    assert not evaluate(case, 1, json.dumps(edited), "", False)[0]
    for key, value in [
        ("entries", [{}]), ("failed_count", 1), ("effect_count", False),
        ("chain_head_hash", "wrong"), ("signature", {}), ("trace_id", ""),
        ("signature", {"signature": True}),
        ("signature", {"signature": {"lower": [0] * 32, "upper": [256] * 32}}),
    ]:
        changed = {**ledger, key: value}
        body["host_effect_ledger"] = changed
        body["dispatch"]["host_effect_ledger"] = changed
        assert not evaluate(case, 1, json.dumps(body), "", False)[0], key

    # Exercise the transition to a runtime negative on the same invocation.
    # Neither a parser marker nor a matching diagnostic suffices.
    runtime = {"flags": [], "negative": {"phase": "runtime", "type": "TypeError"}}
    settings = body["dispatch"]["invocation_settings"]
    body["receipt"]["execution_failure"] = body["error"] = (
        "Native execution failed: interpreter: uncaught exception: ReferenceError: TypeError"
    )
    body["captured_output"] = body["dispatch"]["captured_output"] = {
        "stdout": "TypeError\n", "stderr": "ReferenceError\n"
    }
    identity = {
        "producer_id": "session-4",
        "verification_key": {"inner": [7] * 32},
        "key_provenance": {"key_id": "session-4"},
    }
    body["dispatch"]["runtime_evidence_identity_capture"] = {
        "evidence_verification_identity": identity,
    }
    ledger["signature"].update(identity)
    body["host_effect_ledger"] = body["dispatch"]["host_effect_ledger"] = ledger
    settings["guest_exception"] = {"origin": "intrinsic", "name": "TypeError"}
    assert not evaluate(runtime, 1, json.dumps(body), "", False)[0]
    del body["refusal_stage"], settings["parser_refusal"]
    assert evaluate(runtime, 1, json.dumps(body), "", False) == (
        True, "negative_matched:runtime:TypeError"
    )
    for kind in (None, {}, {"origin": "public_constructor", "name": "TypeError"},
                 {"origin": "intrinsic", "name": "ReferenceError"}):
        edited = json.loads(json.dumps(body))
        edited["dispatch"]["invocation_settings"]["guest_exception"] = kind
        assert not evaluate(runtime, 1, json.dumps(edited), "", False)[0]
    for key, value in [
        ("runtime_evidence_identity_capture", {}),
        ("captured_output", empty), ("host_effect_ledger", None),
        ("used_fallback_runtime", True), ("terminated_by_signal", True),
    ]:
        edited = json.loads(json.dumps(body))
        edited["dispatch"][key] = value
        assert not evaluate(runtime, 1, json.dumps(edited), "", False)[0], key
    for key, value in [
        ("effect_count", False), ("entries", [{}]), ("failed_count", 1), ("denied_count", 1),
        ("signature", {**ledger["signature"], "producer_id": "other"}),
    ]:
        changed = {**ledger, key: value}
        body["host_effect_ledger"] = body["dispatch"]["host_effect_ledger"] = changed
        assert not evaluate(runtime, 1, json.dumps(body), "", False)[0], key


def test_registry_diagnostics_distinguish_admission_refusals_without_scoring_them() -> None:
    intro = (
        "Error: Engine execution failed during execution: Frozen module source admission failed: "
        "ERR_MODULE_REGISTRY_INCOMPLETE: source delivery requires a closed, analyzed graph "
        "with engine-approved terminal requirements (diagnostics: "
    )
    message = intro + "DYNAMIC_CODE_OR_LOADER at nested/app.js:14)."
    assert "DYNAMIC_CODE_OR_LOADER" not in message[:240]
    assert MOD.first_registry_diagnostic(message) == "DYNAMIC_CODE_OR_LOADER"
    assert MOD.first_registry_diagnostic(
        "preliminary report\n" + intro + "INDIRECT_REQUIRE in a, DYNAMIC_CODE_OR_LOADER at b:1)"
    ) == "INDIRECT_REQUIRE"
    assert MOD.first_registry_diagnostic("uncaught exception: " + message) is None
    assert MOD.first_registry_diagnostic(message[:240]) is None
    assert MOD.first_registry_diagnostic("ERR_MODULE_REGISTRY_INCOMPLETE") is None
    assert MOD.first_registry_diagnostic(intro + "UNSUPPORTED_MODULE_FORMATTER at-file") is None
    positive = {"flags": [], "negative": None}
    negative = {"flags": [], "negative": {"phase": "runtime", "type": "SyntaxError"}}
    for detail in (message, intro + "INDIRECT_REQUIRE in SyntaxError.js)"):
        assert MOD.evaluate_outcome(positive, 1, "", detail, False) == (
            False, "unexpected_error:frozen_module_registry_incomplete"
        )
        assert MOD.evaluate_outcome(negative, 1, "", detail, False) == (
            False, "negative_mismatch:expected_SyntaxError_got_frozen_module_registry_incomplete"
        )


def test_guest_stdout_and_signals_cannot_satisfy_runtime_negatives() -> None:
    case = {"flags": [], "negative": {"phase": "runtime", "type": "TypeError"}}
    assert not MOD.evaluate_outcome(case, 1, "TypeError", "unrelated failure", False)[0]
    assert not MOD.evaluate_outcome(case, -9, "", "TypeError", False)[0]
    assert not MOD.evaluate_outcome(case, 1, "", "TypeError: invalid operand", False)[0]
    assert MOD.evaluate_outcome(
        case, 1, "", "TypeError: invalid operand", False, runtime_exception="TypeError"
    )[0]


@pytest.mark.skipif(shutil.which("node") is None, reason="live Node reference required")
@pytest.mark.parametrize("module", [False, True])
def test_reference_exception_identity_ignores_messages_and_guest_output(
    tmp_path: Path, module: bool
) -> None:
    project = tmp_path / "cases"
    project.mkdir()
    case = {
        "flags": ["module"] if module else [],
        "path": Path("invoice.js"),
        "negative": {"phase": "runtime", "type": "ReferenceError"},
    }
    for index, (source, passed) in enumerate([
        ("throw new ReferenceError('TypeError');", True),
        ("throw new TypeError('ReferenceError');", False),
        ("console.error('ReferenceError'); throw new TypeError('stopped');", False),
        ("const e = new TypeError(); e.name = 'ReferenceError'; throw e;", False),
        ("throw Object.create(ReferenceError.prototype);", False),
        ("throw 'ReferenceError: forged';", False),
        ("throw new Proxy({}, {getPrototypeOf() { throw new ReferenceError(); }});", False),
        ("let amount = amount;", True),
        ("42;", False),
    ]):
        entry = MOD.stage_case(project, index, case, source.encode())
        assert MOD.run_node_case("node", project, entry, case, 5)[0] is passed, source
    case["negative"]["type"] = "SyntaxError"
    entry = MOD.stage_case(project, 40, case, b"const broken = ;")
    assert MOD.run_node_case("node", project, entry, case, 5) == (
        False, "invalid_negative_failure:reference_parse_failed"
    )
    entry = MOD.stage_case(project, 41, case, b"throw new SyntaxError('at runtime');")
    assert MOD.run_node_case("node", project, entry, case, 5)[0]


@pytest.mark.parametrize("alias", ["same", "symlink", "hardlink"])
def test_summary_cannot_overwrite_case_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture, alias: str
) -> None:
    cases = tmp_path / "cases.jsonl"
    cases.write_bytes(b"retained\n")
    summary = tmp_path / "summary.json"
    if alias == "symlink":
        summary.symlink_to(cases)
    elif alias == "hardlink":
        summary.hardlink_to(cases)
    else:
        summary = cases
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--test262-root", str(tmp_path), "--output-json", str(summary),
        "--output-jsonl", str(cases),
    ])
    with pytest.raises(SystemExit) as exc:
        MOD.main()
    assert exc.value.code == 2
    assert "must be distinct files" in capsys.readouterr().err
    assert cases.read_bytes() == b"retained\n"


@pytest.mark.parametrize(("flag", "value"), [
    ("--workers", "0"), ("--timeout-secs", "-1"), ("--timeout-secs", "nan"),
    ("--timeout-secs", "inf"),
])
def test_invalid_execution_bounds_stop_before_measurement(
    flag: str, value: str, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    monkeypatch.setattr(sys, "argv", [str(SCRIPT), "--test262-root", ".", flag, value])
    with pytest.raises(SystemExit) as exc:
        MOD.main()
    assert exc.value.code == 2
    assert "finite and positive" in capsys.readouterr().err


def test_language_quota_holds_below_and_across_the_directory_floor() -> None:
    pools = {name: [f"{name}/{i}" for i in range(size)]
             for name, size in (("a", 1), ("b", 9), ("c", 30))}
    for quota in range(1, 41):
        selected = MOD.select_stratified(pools, quota, "language")
        assert len(selected) == len(set(selected)) == quota
    # Enough room for the original floor even though 11 < 3 * 5.
    assert MOD.select_stratified(pools, 11, "language") == [
        "a/0", "b/0", "b/1", "b/3", "b/5", "b/7", "c/0", "c/6", "c/12", "c/18", "c/24"
    ]


def test_engine_parser_exhaustion_cannot_satisfy_syntax_negative() -> None:
    case = {"flags": [], "negative": {"phase": "parse", "type": "SyntaxError"}}
    for diagnostic in [
        "Frozen module source admission failed: ERR_MODULE_ENGINE_PARSE_LIMIT: BudgetExceeded",
        "Native execution failed: parse: SourceTooLarge; effective parser limits: 1",
    ]:
        assert MOD.evaluate_outcome(case, 1, "", diagnostic, False) == (
            False, "invalid_negative_failure:parser_limit"
        )


def test_equal_remainders_use_directory_order_even_with_different_whole_shares() -> None:
    pools = {d: [f"{d}/{i}" for i in range(size)] for d, size in (("b", 23), ("a", 15))}
    # After the floor, 21 places split 7.5 and 13.5. Directory a wins the tie.
    selected = MOD.select_stratified(pools, 31, "language")
    assert len(set(selected)) == len(selected) == 31
    assert sum(case.startswith("a/") for case in selected) == 13
    assert sum(case.startswith("b/") for case in selected) == 18


def test_engine_revision_requires_an_actual_pin_and_rejects_mismatches() -> None:
    pin = "f" * 40
    assert MOD.engine_revision("unknown", "") == (None, "unknown")
    assert MOD.engine_revision("unknown", pin) == (pin, "operator_declaration")
    assert MOD.engine_revision(pin, pin) == (pin, "binary")
    for embedded, declared in [(pin, "b" * 40), ("broken", pin), (None, "short"), (False, pin), (1, pin)]:
        with pytest.raises(ValueError):
            MOD.engine_revision(embedded, declared)


def test_pinned_input_check_includes_untracked_ignored_and_staged_scripts(tmp_path: Path) -> None:
    # A small independent input corpus with a real Git index.
    def git(*args: str) -> str:
        return subprocess.check_output(
            ["git", "-C", str(tmp_path), "-c", "user.name=Corpus Test",
             "-c", "user.email=corpus@example.invalid", *args], text=True, timeout=10,
        ).strip()

    git("init", "--quiet")
    (tmp_path / ".gitignore").write_text("extra.js\n", encoding="utf-8")
    case = tmp_path / "test/language/expressions/a.js"
    case.parent.mkdir(parents=True)
    case.write_text("1;\n", encoding="utf-8")
    git("add", ".gitignore", "test")
    git("commit", "--quiet", "--no-gpg-sign", "-m", "Pinned input")
    pin = git("rev-parse", "HEAD")
    read = MOD.clean_test262_revision
    with pytest.raises(ValueError, match="root of its own checkout"):
        read(case.parent, built_ins=False)
    extra = tmp_path / "test/built-ins/Map/extra.js"
    extra.parent.mkdir(parents=True)
    extra.write_text("2;\n", encoding="utf-8")
    assert read(tmp_path, built_ins=False) == pin
    with pytest.raises(ValueError, match="differ"):
        read(tmp_path, built_ins=True)
    harness = tmp_path / "harness"
    harness.mkdir()
    (harness / "assert.js").write_text("3;\n", encoding="utf-8")
    with pytest.raises(ValueError, match="differ"):
        read(tmp_path, built_ins=False)
    git("add", "harness")
    git("commit", "--quiet", "--no-gpg-sign", "-m", "Add prelude")
    assert read(tmp_path, built_ins=False) == git("rev-parse", "HEAD")
    case.write_text("4;\n", encoding="utf-8")
    with pytest.raises(ValueError, match="differ"):
        read(tmp_path, built_ins=False)
    git("add", "test/language")
    with pytest.raises(ValueError, match="differ"):
        read(tmp_path, built_ins=False)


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
    assert not MOD.evaluate_outcome(
        case, 0, f"missing {MOD.ASYNC_DONE_SENTINEL}\n", "", False
    )[0]

    passed, detail = MOD.evaluate_outcome(
        case, 0, f"ok\n{MOD.ASYNC_DONE_SENTINEL}\n", "", False
    )
    assert passed
    assert detail == "ok"


@pytest.mark.parametrize("extra,reason", [
    (["--output-json", "summary.json"], "individual output paths"),
    (["--output-jsonl", "cases.jsonl"], "individual output paths"),
    (["--expected-commit", ""], "pinned Test262"),
    (["--profile", "legacy-risky"], "balanced profile"),
    (["--timeout-secs", "6"], "timeout"),
])
def test_snapshot_rejects_mixed_outputs_and_unqualified_settings(
    tmp_path, monkeypatch, capsys, extra, reason
):
    dest = tmp_path / "new"
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--test262-root", ".", "--l2-output-root", str(dest), *extra,
    ])
    with pytest.raises(SystemExit) as exc:
        MOD.main()
    assert exc.value.code == 2 and reason in capsys.readouterr().err
    assert not dest.exists()


def test_snapshot_refuses_existing_destination(tmp_path, monkeypatch, capsys):
    existing = tmp_path / MOD.CASE_LOG_REF
    existing.parent.mkdir(parents=True)
    existing.write_bytes(b"previous run")
    monkeypatch.setattr(sys, "argv", [
        str(SCRIPT), "--test262-root", ".", "--l2-output-root", str(tmp_path),
    ])
    with pytest.raises(SystemExit) as exc:
        MOD.main()
    assert exc.value.code == 2 and "new directory" in capsys.readouterr().err
    assert existing.read_bytes() == b"previous run"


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
