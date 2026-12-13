from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path


def _load_checker_module():
    script_path = Path("scripts/check_substrate_dependency_map.py")
    spec = importlib.util.spec_from_file_location("check_substrate_dependency_map", script_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_discover_modules_includes_directories_and_rs_files(tmp_path: Path):
    checker = _load_checker_module()

    root = tmp_path / "src"
    (root / "alpha").mkdir(parents=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (root / "alpha" / "mod.rs").write_text("pub fn x() {}\n", encoding="utf-8")

    discovered = checker.discover_modules(str(root))
    all_paths = discovered["all_paths"]

    assert str(root).replace("\\", "/") in all_paths
    assert str(root / "alpha").replace("\\", "/") in all_paths
    assert str(root / "main.rs").replace("\\", "/") in all_paths
    assert str(root / "alpha" / "mod.rs").replace("\\", "/") in all_paths


def test_evaluate_map_detects_unmapped_module(tmp_path: Path):
    checker = _load_checker_module()

    root = tmp_path / "src"
    (root / "main.rs").parent.mkdir(parents=True, exist_ok=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    discovered = checker.discover_modules(str(root))
    matrix = {
        "modules": [
            {
                "path": str(root).replace("\\", "/"),
                "substrates": [
                    {
                        "name": "frankentui",
                        "plane": "presentation",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "frankensqlite",
                        "plane": "persistence",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "sqlmodel_rust",
                        "plane": "model",
                        "integration_type": "should_use",
                    },
                    {
                        "name": "fastapi_rust",
                        "plane": "service",
                        "integration_type": "optional",
                    },
                ],
            }
        ],
        "unmapped_modules": [],
    }

    ok, report = checker.evaluate_map(matrix, discovered)
    assert not ok
    assert report["unmapped_modules"]


def test_evaluate_map_passes_with_full_plane_coverage(tmp_path: Path):
    checker = _load_checker_module()

    root = tmp_path / "src"
    (root / "main.rs").parent.mkdir(parents=True, exist_ok=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    root_norm = str(root).replace("\\", "/")
    main_norm = str(root / "main.rs").replace("\\", "/")
    discovered = checker.discover_modules(str(root))
    matrix = {
        "modules": [
            {
                "path": root_norm,
                "substrates": [
                    {
                        "name": "frankentui",
                        "plane": "presentation",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "frankensqlite",
                        "plane": "persistence",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "sqlmodel_rust",
                        "plane": "model",
                        "integration_type": "should_use",
                    },
                    {
                        "name": "fastapi_rust",
                        "plane": "service",
                        "integration_type": "optional",
                    },
                ],
            },
            {"path": main_norm, "substrates": []},
        ],
        "unmapped_modules": [],
    }

    ok, report = checker.evaluate_map(matrix, discovered)
    assert ok
    assert not report["errors"]


def test_self_test_passes():
    checker = _load_checker_module()
    checker.self_test()


def _valid_minimal_matrix(root: Path) -> dict[str, object]:
    root_norm = str(root).replace("\\", "/")
    main_norm = str(root / "main.rs").replace("\\", "/")
    return {
        "modules": [
            {
                "path": root_norm,
                "kind": "directory",
                "consumer": "crate root",
                "cfg_gate": "default",
                "cx_lifecycle": "active_cx_lifecycle",
                "disposition": "plane_adapter_consumer",
                "substrates": [
                    {
                        "name": "frankentui",
                        "plane": "presentation",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "frankensqlite",
                        "plane": "persistence",
                        "integration_type": "mandatory",
                    },
                    {
                        "name": "sqlmodel_rust",
                        "plane": "model",
                        "integration_type": "should_use",
                    },
                    {
                        "name": "fastapi_rust",
                        "plane": "service",
                        "integration_type": "should_use",
                    },
                ],
                "evidence": ["asupersync_cx_symbol_present"],
                "justification": "Crate root boundary spanning all four adjacent planes.",
            },
            {
                "path": main_norm,
                "kind": "file",
                "consumer": "main binary",
                "cfg_gate": "default",
                "cx_lifecycle": "active_cx_lifecycle",
                "disposition": "direct_substrate_binding",
                "substrates": [],
                "evidence": [],
                "justification": "Primary entrypoint fixture.",
            },
        ],
        "unmapped_modules": [],
    }


def test_evaluate_map_detects_duplicate_paths(tmp_path: Path):
    checker = _load_checker_module()
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    discovered = checker.discover_modules(str(root))
    matrix = _valid_minimal_matrix(root)
    matrix["modules"].append(copy.deepcopy(matrix["modules"][1]))

    ok, report = checker.evaluate_map(matrix, discovered)
    assert not ok
    assert any("duplicate path:" in err for err in report["errors"])
    assert any(
        ev["event_code"] == "DEPENDENCY_MAP_DUPLICATE_PATH" and ev["severity"] == "error"
        for ev in report["events"]
    )


def test_evaluate_map_rejects_stale_entry_as_hard_error(tmp_path: Path):
    checker = _load_checker_module()
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")

    discovered = checker.discover_modules(str(root))
    matrix = _valid_minimal_matrix(root)
    stale_path = str(root / "removed_module.rs").replace("\\", "/")
    matrix["modules"].append(
        {
            "path": stale_path,
            "substrates": [],
            "justification": "Removed module left behind in matrix.",
        }
    )

    ok, report = checker.evaluate_map(matrix, discovered)
    assert not ok
    assert stale_path in report["stale_entries"]
    assert any(f"stale matrix path: {stale_path}" in err for err in report["errors"])
    assert any(
        ev["event_code"] == "DEPENDENCY_MAP_STALE_ENTRY" and ev["severity"] == "error"
        for ev in report["events"]
    )


def test_evaluate_map_detects_new_cfg_and_bin_paths(tmp_path: Path):
    checker = _load_checker_module()
    root = tmp_path / "src"
    (root / "bin").mkdir(parents=True)
    (root / "feature_gated").mkdir(parents=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (root / "bin" / "helper.rs").write_text("fn main() {}\n", encoding="utf-8")
    (root / "feature_gated" / "mod.rs").write_text(
        '#[cfg(feature = "advanced-features")] pub fn probe() {}\n',
        encoding="utf-8",
    )

    discovered = checker.discover_modules(str(root))
    matrix = _valid_minimal_matrix(root)
    ok, report = checker.evaluate_map(matrix, discovered)
    assert not ok
    expected_new = {
        str(root / "bin").replace("\\", "/"),
        str(root / "bin" / "helper.rs").replace("\\", "/"),
        str(root / "feature_gated").replace("\\", "/"),
        str(root / "feature_gated" / "mod.rs").replace("\\", "/"),
    }
    assert expected_new.issubset(set(report["unmapped_modules"]))


def test_evaluate_map_rejects_summary_digest_autofill_blanket_and_bad_exception(tmp_path: Path):
    checker = _load_checker_module()
    root = tmp_path / "src"
    root.mkdir(parents=True)
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    discovered = checker.discover_modules(str(root))

    # 1. Summary mismatch is a hard error
    bad_summary = _valid_minimal_matrix(root)
    bad_summary["coverage_summary"] = {
        "module_count": 999,
        "directory_count": 1,
        "file_count": 1,
        "planes": {"presentation": 1, "persistence": 1, "model": 1, "service": 1},
        "substrates": {
            "frankentui": 1,
            "frankensqlite": 1,
            "sqlmodel_rust": 1,
            "fastapi_rust": 1,
        },
    }
    ok_sum, rep_sum = checker.evaluate_map(bad_summary, discovered)
    assert not ok_sum
    assert any("coverage_summary" in err for err in rep_sum["errors"])

    # 2. Tampered map_digest is a hard error
    bad_digest = _valid_minimal_matrix(root)
    bad_digest["map_digest"] = "sha256:" + ("0" * 64)
    ok_dig, rep_dig = checker.evaluate_map(bad_digest, discovered)
    assert not ok_dig
    assert any("map_digest mismatch" in err for err in rep_dig["errors"])

    # 3. Placeholder "auto-filled" justification is rejected
    bad_auto = _valid_minimal_matrix(root)
    bad_auto["modules"][1]["justification"] = "auto-filled"
    ok_auto, rep_auto = checker.evaluate_map(bad_auto, discovered)
    assert not ok_auto
    assert any("auto-filled" in err for err in rep_auto["errors"])

    # 4. Blanket all-4-optional row is rejected
    bad_blanket = _valid_minimal_matrix(root)
    bad_blanket["modules"][0]["substrates"] = [
        {"name": "frankentui", "plane": "presentation", "integration_type": "optional"},
        {"name": "frankensqlite", "plane": "persistence", "integration_type": "optional"},
        {"name": "sqlmodel_rust", "plane": "model", "integration_type": "optional"},
        {"name": "fastapi_rust", "plane": "service", "integration_type": "optional"},
    ]
    ok_blk, rep_blk = checker.evaluate_map(bad_blanket, discovered)
    assert not ok_blk
    assert any("blanket optional" in err for err in rep_blk["errors"])

    # 5. Approved exception without owner/basis/expiry is rejected
    bad_exc = _valid_minimal_matrix(root)
    bad_exc["approved_exceptions"] = [
        {
            "module": "crates/franken-node/src/encoding/**",
            "substrate": "frankentui",
            "owner": "",
            "basis": "",
            "waiver_required": False,
            "expiry": "not-a-timestamp",
        }
    ]
    ok_exc, rep_exc = checker.evaluate_map(bad_exc, discovered)
    assert not ok_exc
    assert any("approved_exceptions[0].owner" in err for err in rep_exc["errors"])
    assert any("approved_exceptions[0].basis" in err for err in rep_exc["errors"])
    assert any("approved_exceptions[0].expiry" in err for err in rep_exc["errors"])


def test_real_repo_matrix_complete_and_jsonl_audit(tmp_path: Path):
    checker = _load_checker_module()
    matrix_path = Path("artifacts/10.16/substrate_dependency_matrix.json")
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    discovered = checker.discover_modules("crates/franken-node/src")

    ok, report = checker.evaluate_map(matrix, discovered)
    assert ok, f"real matrix failed: {report['errors']}"
    assert report["unmapped_modules"] == []
    assert report["stale_entries"] == []
    assert report["warnings"] == []
    assert report["declared_map_digest"] == report["computed_map_digest"]
    assert report["discovered_module_count"] == report["mapped_module_count"]
    assert matrix["coverage_summary"] == report["coverage_summary"]

    by_path = {entry["path"]: entry for entry in matrix["modules"]}
    # Verify bin, snapshots, cfg-gated, and active Cx surfaces are preserved
    assert "crates/franken-node/src/bin" in by_path
    assert "crates/franken-node/src/bin/collect_production_metrics.rs" in by_path
    assert "crates/franken-node/src/registry/snapshots" in by_path
    assert "crates/franken-node/src/supply_chain/snapshots" in by_path
    assert "crates/franken-node/src/testing" in by_path
    assert "crates/franken-node/src/schema_versions_byte_layout_golden.rs" in by_path
    assert by_path["crates/franken-node/src/api"]["cfg_gate"] == '#[cfg(feature = "control-plane")]'
    assert (
        by_path["crates/franken-node/src/control_plane/fleet_http_server.rs"]["cx_lifecycle"]
        == "active_cx_lifecycle"
    )
    assert all(
        str(entry.get("justification", "")).strip().lower() != "auto-filled"
        for entry in matrix["modules"]
    )

    # Verify CLI --jsonl-out writes one record per discovered path
    jsonl_path = tmp_path / "substrate_audit.jsonl"
    proc = subprocess.run(
        [
            sys.executable,
            "scripts/check_substrate_dependency_map.py",
            "--json",
            "--jsonl-out",
            str(jsonl_path),
        ],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    cli_report = json.loads(proc.stdout)
    assert cli_report["ok"] is True
    assert cli_report["jsonl_audit_records"] == report["discovered_module_count"]
    rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == report["discovered_module_count"]
    assert all(row["verdict"] == "mapped" for row in rows)
    assert all(row["map_digest"] == report["computed_map_digest"] for row in rows)
