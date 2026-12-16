"""Tests for scripts/check_adjacent_substrate_policy.py."""

from __future__ import annotations

import copy
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_adjacent_substrate_policy.py"


class ScriptNamespace:
    def __init__(self, script_globals: dict[str, object]) -> None:
        object.__setattr__(self, "_script_globals", script_globals)

    def __getattr__(self, name: str) -> object:
        return self._script_globals[name]


script_globals = runpy.run_path(str(SCRIPT))
mod = ScriptNamespace(script_globals["run_all"].__globals__)


def run_script(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )


def load_json(text: str) -> dict[str, object]:
    return json.JSONDecoder().decode(text)


class TestSelfTest(unittest.TestCase):
    def test_self_test_passes(self):
        self.assertTrue(mod.self_test())


class TestCLI(unittest.TestCase):
    def test_json_output(self):
        proc = run_script("--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = load_json(proc.stdout)
        self.assertEqual(payload["bead_id"], "bd-2owx")
        self.assertEqual(payload["section"], "10.16")
        self.assertEqual(payload["verdict"], "PASS")
        self.assertIn(
            "matrix_tiers_reconciled",
            {check["check"] for check in payload["checks"] if check["pass"]},
        )

    def test_self_test_cli(self):
        proc = run_script("--self-test")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("self_test passed", proc.stdout)


class TestSchemaAndCoverage(unittest.TestCase):
    def test_unknown_substrate_name_rejected(self):
        manifest = {
            "schema_version": "1.0.0",
            "policy_id": "x",
            "module_root": "crates/franken-node/src",
            "classification_mode": "first_match",
            "substrates": [
                {
                    "name": "unknown_substrate",
                    "version": "^0.1.0",
                    "plane": "model",
                    "mandatory_modules": ["crates/franken-node/src/config.rs"],
                    "should_use_modules": ["crates/franken-node/src/main.rs"],
                    "optional_modules": ["crates/franken-node/src/**"],
                }
            ],
            "exceptions": [],
            "metadata": {
                "schema_version": "1.0.0",
                "created_at": "2026-02-22T00:00:00Z",
                "policy_hash": "sha256:test",
            },
        }
        errors = mod.validate_manifest_schema(manifest)
        self.assertTrue(any("unknown substrate name" in err for err in errors))

    def test_empty_module_inventory_is_detected(self):
        manifest = mod._load_json(mod.MANIFEST_PATH)
        self.assertIsNotNone(manifest)
        assignments, unmapped = mod.classify_modules([], manifest["substrates"])
        self.assertTrue(all(len(v) == 0 for v in assignments.values()))
        self.assertEqual(unmapped, [])

    def test_module_coverage_complete_on_real_manifest(self):
        manifest = mod._load_json(mod.MANIFEST_PATH)
        self.assertIsNotNone(manifest)
        modules = mod.list_source_modules(manifest["module_root"])
        assignments, unmapped = mod.classify_modules(modules, manifest["substrates"])
        self.assertGreater(len(modules), 0)
        self.assertEqual(unmapped, [])
        self.assertEqual(set(assignments.keys()), {
            "frankentui",
            "frankensqlite",
            "sqlmodel_rust",
            "fastapi_rust",
        })


class TestContractConsistency(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        payload = mod._load_json(mod.MANIFEST_PATH)
        if payload is None:
            raise AssertionError(f"failed to load manifest: {mod.MANIFEST_PATH}")

        policy_src = mod.POLICY_PATH.read_text(encoding="utf-8")
        contract = mod.parse_policy_contract_block(policy_src)
        if contract is None:
            raise AssertionError(f"failed to parse contract: {mod.POLICY_PATH}")

        cls.manifest = payload
        cls.contract = contract

    def test_contract_matches_manifest(self):
        errors = mod.compare_contract_to_manifest(self.contract, self.manifest)
        self.assertEqual(errors, [])

    def test_contract_mismatch_detected(self):
        tampered = copy.deepcopy(self.contract)
        tampered["manifest_path"] = "artifacts/10.16/WRONG.json"
        errors = mod.compare_contract_to_manifest(tampered, self.manifest)
        self.assertTrue(errors)
        self.assertTrue(any("manifest_path mismatch" in err for err in errors))

    def test_policy_hash_is_stable(self):
        digest_one = mod.compute_policy_hash(self.manifest)
        digest_two = mod.compute_policy_hash(self.manifest)
        self.assertEqual(digest_one, digest_two)

    def test_policy_hash_self_reference_marker_is_not_placeholder_noise(self):
        script_src = SCRIPT.read_text(encoding="utf-8")
        legacy_marker = "__POLICY_HASH_" + "PLACEHOLDER__"
        self.assertNotIn(legacy_marker, script_src)
        self.assertIn("SELF_REFERENCE", mod.POLICY_HASH_SELF_REFERENCE_MARKER)
        self.assertNotIn("PLACEHOLDER", mod.POLICY_HASH_SELF_REFERENCE_MARKER)

    def test_policy_hash_ignores_input_policy_hash_value(self):
        left = copy.deepcopy(self.manifest)
        right = copy.deepcopy(self.manifest)
        left["metadata"]["policy_hash"] = "sha256:" + ("0" * 64)
        right["metadata"]["policy_hash"] = "sha256:" + ("f" * 64)

        self.assertEqual(mod.compute_policy_hash(left), mod.compute_policy_hash(right))
        self.assertEqual(
            mod.compute_policy_hash(self.manifest),
            self.manifest["metadata"]["policy_hash"],
        )

    def test_no_blanket_optional_wildcards_on_real_manifest(self):
        self.assertEqual(mod.find_blanket_optional_wildcards(self.manifest), [])
        tampered = copy.deepcopy(self.manifest)
        tampered["substrates"][0]["optional_modules"].append("crates/franken-node/src/**")
        self.assertTrue(mod.find_blanket_optional_wildcards(tampered))

    def test_new_unreviewed_module_family_is_unmapped(self):
        synthetic_new = [
            "crates/franken-node/src/brand_new_unreviewed_family/mod.rs",
            "crates/franken-node/src/new_top_level_module.rs",
        ]
        _, unmapped = mod.classify_modules(synthetic_new, self.manifest["substrates"])
        self.assertEqual(len(unmapped), len(synthetic_new) * len(self.manifest["substrates"]))

    def test_exception_governance_metadata_complete(self):
        self.assertEqual(mod.validate_exception_governance(self.manifest), [])
        tampered = copy.deepcopy(self.manifest)
        tampered["exceptions"][0]["owner"] = ""
        tampered["exceptions"][0]["expiry"] = "invalid"
        errors = mod.validate_exception_governance(tampered)
        self.assertTrue(any("owner" in err for err in errors))
        self.assertTrue(any("expiry" in err for err in errors))

    def test_extracted_cli_keeps_dispatch_policy_and_mandatory_renderer(self):
        root = "crates/franken-node/src"
        handlers = [
            path for path in mod.list_source_modules(root)
            if path.startswith(f"{root}/cli_handlers/")
        ]
        self.assertIn(f"{root}/cli_handlers/shared.rs", handlers)
        self.assertIn(f"{root}/cli_handlers/run.rs", handlers)
        for substrate in self.manifest["substrates"]:
            main, _ = mod.classify_module(f"{root}/main.rs", substrate)
            self.assertEqual(main, "should_use_modules")
            for path in handlers:
                renderer = substrate["name"] == "frankentui" and path.endswith("/shared.rs")
                tier, _ = mod.classify_module(path, substrate)
                self.assertEqual(tier, "mandatory_modules" if renderer else main, path)

    def test_matrix_rejects_rehashed_binding_and_inventory_drift(self):
        from scripts.check_substrate_dependency_map import compute_map_digest

        matrix = json.loads(mod.MATRIX_PATH.read_text(encoding="utf-8"))
        modules = mod.list_source_modules(self.manifest["module_root"])
        assignments, unmapped = mod.classify_modules(modules, self.manifest["substrates"])
        self.assertEqual(unmapped, [])
        target = "crates/franken-node/src/cli_handlers/shared.rs"
        index = next(i for i, row in enumerate(matrix["modules"]) if row["path"] == target)
        stale = dict(matrix, map_digest="sha256:" + "0" * 64)
        self.assertIn("digest mismatch", str(mod.matrix_tier_errors(stale, modules, assignments)))
        for fault in ("missing file", "duplicate file", "missing binding", "duplicate binding", "demotion"):
            with self.subTest(fault=fault):
                damaged = copy.deepcopy(matrix)
                rows = damaged["modules"]
                bindings = rows[index]["substrates"]
                presentation = next(b for b in bindings if b["name"] == "frankentui")
                if fault == "missing file":
                    rows.pop(index)
                elif fault == "duplicate file":
                    rows.append(rows[index])
                elif fault == "missing binding":
                    bindings.remove(presentation)
                elif fault == "duplicate binding":
                    bindings.append(presentation)
                else:
                    presentation["integration_type"] = "should_use"
                damaged["map_digest"] = compute_map_digest(damaged)
                errors = mod.matrix_tier_errors(damaged, modules, assignments)
                self.assertTrue(any(target in error for error in errors), errors)
                if "binding" in fault or fault == "demotion":
                    self.assertTrue(any("frankentui" in error for error in errors), errors)

    def test_matrix_tiers_reconciled_with_policy_manifest(self):
        matrix_path = ROOT / "artifacts" / "10.16" / "substrate_dependency_matrix.json"
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        tier_short = {
            "mandatory_modules": "mandatory",
            "should_use_modules": "should_use",
            "optional_modules": "optional",
        }
        mismatches = []
        for entry in matrix["modules"]:
            if entry.get("kind") != "file":
                continue
            path = entry["path"]
            mat_tiers = {spec["name"]: spec["integration_type"] for spec in entry["substrates"]}
            for sub in self.manifest["substrates"]:
                sname = sub["name"]
                ptier, _ = mod.classify_module(path, sub)
                self.assertIsNotNone(ptier, f"policy failed to classify {path} for {sname}")
                pshort = tier_short[ptier]
                mtier = mat_tiers.get(sname)
                if mtier is not None and mtier != pshort:
                    mismatches.append((path, sname, mtier, pshort))
                if pshort == "mandatory" and mtier != "mandatory":
                    mismatches.append((path, sname, mtier, "mandatory"))
        self.assertEqual(mismatches, [])


if __name__ == "__main__":
    unittest.main()
