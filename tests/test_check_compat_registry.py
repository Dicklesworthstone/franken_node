"""Tests for scripts/check_compat_registry.py."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from check_compat_registry import (
    build_report,
    release_corpus_snapshot,
    check_registry_exists,
    check_schema_exists,
    check_registry_structure,
    check_entry_fields,
    check_unique_ids,
    check_band_coverage,
    check_first_tranche_contracts,
    check_error_parity_table,
    VALID_BANDS,
    VALID_SHIM_TYPES,
    VALID_ORACLE_STATUSES,
    VALID_SIDE_EFFECT_CATEGORIES,
    VALID_POLICY_HOOKS,
    FIRST_TRANCHE_REQUIRED_IDS,
    EVIDENCE_PATHS,
    ID_PATTERN,
    SCHEMA_ID_PATTERN,
    ERROR_CODE_PATTERN,
)


def test_release_snapshot_binds_sources_supports_and_private_project_members(tmp_path):
    family = tmp_path / "path"
    family.mkdir()
    manifest = family / "manifest.json"
    case = dict(id="one", file="entry.js", band="core", risk_band="low")
    data = dict(schema_version="compat-corpus-fixture-v1", api_family="path", cases=[case])
    manifest.write_text(json.dumps(data))
    entry = family / "entry.js"
    entry.write_text("console.log(1)")
    version, cases = release_corpus_snapshot(tmp_path)
    assert version.startswith("compat-corpus-v2-") and set(cases) == {"one"}
    entry.write_text("console.log(2)")
    changed = release_corpus_snapshot(tmp_path)[0]
    assert changed != version
    (family / "_helper.js").write_text("module.exports = 1")
    assert release_corpus_snapshot(tmp_path)[0] != changed
    project = family / "p"
    project.mkdir()
    (project / "index.js").write_text("require('./lib')")
    lib = project / "lib.js"
    lib.write_text("module.exports = 1")
    data["schema_version"] = "compat-corpus-fixture-v2"
    data["cases"].append(dict(case, id="two", file="p/index.js", project_files=["p/lib.js"]))
    manifest.write_text(json.dumps(data))
    version, cases = release_corpus_snapshot(tmp_path)
    assert version.startswith("compat-corpus-v3-") and set(cases) == {"one", "two"}
    lib.write_text("module.exports = 2")
    assert release_corpus_snapshot(tmp_path)[0] != version
    (project / "alias.js").symlink_to(lib)
    for path in ("entry.js", "p/index.js", "p/../entry.js", "p/alias.js", "/abs", "p/.git/config"):
        data["cases"][1]["project_files"] = [path]
        manifest.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            release_corpus_snapshot(tmp_path)


def test_registry_exists():
    result = check_registry_exists()
    assert result["status"] == "PASS"


def test_schema_exists():
    result = check_schema_exists()
    assert result["status"] == "PASS"


def test_registry_structure():
    result = check_registry_structure()
    assert result["status"] == "PASS"
    assert result["details"]["behavior_count"] >= 1


def test_entry_fields_valid():
    result = check_entry_fields()
    assert result["status"] == "PASS"
    assert len(result["details"]["errors"]) == 0
    for entry in result["details"]["entries"]:
        assert entry["valid"]


def test_unique_ids():
    result = check_unique_ids()
    assert result["status"] == "PASS"
    assert result["details"]["total_ids"] == result["details"]["unique_ids"]


def test_band_coverage():
    result = check_band_coverage()
    assert result["status"] == "PASS"
    assert result["details"]["bands_represented"]["core"]


def test_first_tranche_contracts():
    result = check_first_tranche_contracts()
    assert result["status"] == "PASS"
    assert set(result["details"]["present_ids"]) == FIRST_TRANCHE_REQUIRED_IDS


def test_error_parity_table():
    result = check_error_parity_table()
    assert result["status"] == "PASS"
    assert result["details"]["errors"] == []


def test_valid_bands_set():
    assert VALID_BANDS == {"core", "high-value", "edge", "unsafe"}


def test_valid_shim_types_set():
    assert VALID_SHIM_TYPES == {"native", "polyfill", "bridge", "stub"}


def test_valid_oracle_statuses_set():
    expected = {"validated", "pending", "not-applicable"}
    if VALID_ORACLE_STATUSES != expected:
        raise AssertionError(f"unexpected oracle statuses: {VALID_ORACLE_STATUSES}")


def test_valid_side_effect_categories_set():
    expected = {
        "pure",
        "filesystem_read",
        "filesystem_write",
        "network_egress",
        "network_listener",
        "environment_read",
        "module_graph_read",
    }
    assert VALID_SIDE_EFFECT_CATEGORIES == expected


def test_valid_policy_hooks_set():
    assert VALID_POLICY_HOOKS == {"capability", "ssrf", "profile"}


def test_id_pattern_valid():
    assert ID_PATTERN.match("compat:fs:readFile")
    assert ID_PATTERN.match("compat:http:createServer")
    assert not ID_PATTERN.match("invalid-id")
    assert not ID_PATTERN.match("compat:fs")


def test_schema_and_error_code_patterns_valid():
    assert SCHEMA_ID_PATTERN.match("compat-fs-read-file-args-v1")
    assert SCHEMA_ID_PATTERN.match("ccm-v1.0")
    assert not SCHEMA_ID_PATTERN.match("CompatFsReadFileArgsV1")
    assert ERROR_CODE_PATTERN.match("ERR_INVALID_ARG_TYPE")
    assert ERROR_CODE_PATTERN.match("MODULE_NOT_FOUND")
    assert ERROR_CODE_PATTERN.match("ENOENT")
    assert not ERROR_CODE_PATTERN.match("err_invalid_arg_type")


def test_registry_json_parses():
    data = json.loads((ROOT / "docs" / "COMPATIBILITY_REGISTRY.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == "1.0"
    assert isinstance(data["behaviors"], list)
    assert len(data["behaviors"]) >= 5
    by_id = {entry["id"]: entry for entry in data["behaviors"]}
    assert FIRST_TRANCHE_REQUIRED_IDS.issubset(by_id)
    assert by_id["compat:http:request"]["policy_hooks"] == ["capability", "ssrf", "profile"]
    assert by_id["compat:http:request"]["side_effect_category"] == "network_egress"


def test_report_cites_primary_registry_implementation():
    report = build_report("2026-05-12T00:00:00+00:00")
    assert report["evidence_paths"] == EVIDENCE_PATHS
    assert report["evidence_paths"]["primary_registry"] == "docs/COMPATIBILITY_REGISTRY.json"
    assert report["evidence_paths"]["verifier"] == "scripts/check_compat_registry.py"
    assert report["evidence_paths"]["regression_tests"] == "tests/test_check_compat_registry.py"
    commands = {entry["command"] for entry in report["verification_commands"]}
    assert "python3 scripts/check_compat_registry.py --json" in commands
    assert "python3 -m pytest tests/test_check_compat_registry.py" in commands


def test_checked_in_evidence_cites_primary_registry_implementation():
    evidence_path = ROOT / "artifacts" / "section_10_2" / "bd-2qf" / "verification_evidence.json"
    evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence["evidence_paths"]["primary_registry"] == "docs/COMPATIBILITY_REGISTRY.json"
    assert evidence["evidence_paths"]["verifier"] == "scripts/check_compat_registry.py"
    assert evidence["evidence_paths"]["regression_tests"] == "tests/test_check_compat_registry.py"


def test_registry_bindings_flag_stubs_and_reject_whole_api_claim():
    from check_compat_registry import check_corpus_and_divergence_bindings

    res = check_corpus_and_divergence_bindings()
    assert res["status"] == "PASS"
    assert len(res["details"]["unresolved_stubs"]) == 2
    assert any(x["id"] == "compat:http:createServer" for x in res["details"]["below_three_fixture_floor"])

    # Negative: whole_api_certified=True must fail closed
    bad = json.loads((ROOT / "docs" / "COMPATIBILITY_REGISTRY.json").read_text(encoding="utf-8"))
    bad["behaviors"][0]["whole_api_certified"] = True
    bad_res = check_corpus_and_divergence_bindings(registry_data=bad)
    assert bad_res["status"] == "FAIL"


def test_fixture_ownership_includes_the_declared_manifest_and_family():
    from check_compat_registry import check_corpus_and_divergence_bindings

    raw = (ROOT / "docs" / "COMPATIBILITY_REGISTRY.json").read_bytes()
    for update in (
        {"fixture_ids": ["tc::stream::0046", "tc::stream::0067", "tc::stream::0068"]},
        {"fixture_ref": "README.md"},
        {"fixture_ids": ["tc::os::0001", "tc::os::0002", "tc::os::0003"]},
        {"fixture_ids": [["tc::stream::0066"]]},
        {"fixture_ids": ["tc::stream::0066"], "oracle_status": "validated"},
    ):
        registry = json.loads(raw)
        row = next(r for r in registry["behaviors"] if r["id"] == "compat:stream:Readable")
        row.update(update)
        check = check_corpus_and_divergence_bindings(registry)
        assert check["status"] == "FAIL"
        assert any(row["id"] in error for error in check["details"]["errors"])
    assert check_corpus_and_divergence_bindings(corpus_ids=set())["status"] == "FAIL"


def test_lookup_preserves_pending_platform_and_fork_coverage():
    from check_compat_registry import check_corpus_and_divergence_bindings
    from scripts.project_scanner import load_registry

    registry = load_registry()
    assert registry["os", "platform"]["oracle_status"] == "pending"
    assert registry["cluster", "fork"]["oracle_status"] == "pending"
    check = check_corpus_and_divergence_bindings()
    counts = {r["id"]: r["fixture_count"] for r in check["details"]["below_three_fixture_floor"]}
    assert counts["compat:os:platform"] == 1
    assert counts["compat:http:createServer"] == 1

