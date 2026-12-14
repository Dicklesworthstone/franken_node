#!/usr/bin/env python3
"""Unit tests for project_scanner.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import project_scanner as scanner


class TestClassifyRisk(unittest.TestCase):
    def test_core_native_is_low(self):
        self.assertEqual(scanner.classify_risk("core", "native"), "low")

    def test_core_stub_is_medium(self):
        self.assertEqual(scanner.classify_risk("core", "stub"), "medium")

    def test_high_value_stub_is_high(self):
        self.assertEqual(scanner.classify_risk("high-value", "stub"), "high")

    def test_high_value_native_is_low(self):
        self.assertEqual(scanner.classify_risk("high-value", "native"), "low")

    def test_unsafe_is_critical(self):
        self.assertEqual(scanner.classify_risk("core", "native", is_unsafe=True), "critical")

    def test_unknown_band_is_medium(self):
        self.assertEqual(scanner.classify_risk(None, None), "medium")

    def test_edge_is_medium(self):
        self.assertEqual(scanner.classify_risk("edge", "stub"), "medium")


class TestNativeInventory(unittest.TestCase):
    def test_incompatible_binary_and_relative_paths_never_fall_back_to_regex(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "app.cjs").write_text("require('fs').writeFileSync('x', 'y')")
            self.assertEqual(scanner.scan_project(path)["scanner"], "regex_estimate")
            for binary in [Path("franken-node"), Path(sys.executable), path / "missing"]:
                with self.subTest(binary=binary), self.assertRaises(scanner.InventoryError):
                    scanner.scan_project(path, franken_node=binary)
            self.assertFalse((path / "x").exists())

    def test_exact_capture_preserves_byte_offsets_and_rejects_lossy_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "app.ts"
            source = "// é\r\nprocess.env.TEST;\r"
            path.write_bytes(source.encode())
            captured = scanner._read_source(path, scanner._SourceBudget(), exact=True)
            self.assertEqual(captured.encode(), path.read_bytes())
            invalid = Path(tmp) / "invalid.ts"
            invalid.write_bytes(b"\xffprocess.env.TEST")
            with self.assertRaises(scanner.InventoryError):
                scanner._read_source(invalid, scanner._SourceBudget(), exact=True)


class TestScanFile(unittest.TestCase):
    def test_detects_fs_readFileSync(self):
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as f:
            f.write("const data = fs.readFileSync('file.txt', 'utf8');\n")
            f.flush()
            results = scanner.scan_file(Path(f.name), {})
        apis = [r["api_name"] for r in results]
        self.assertIn("readFileSync", apis)

    def test_detects_process_env(self):
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as f:
            f.write("const env = process.env.NODE_ENV;\n")
            f.flush()
            results = scanner.scan_file(Path(f.name), {})
        apis = [r["api_name"] for r in results]
        self.assertIn("env", apis)

    def test_detects_unsafe_e_val(self):
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as f:
            f.write("eva" + "l('alert(1)');\n")
            f.flush()
            results = scanner.scan_file(Path(f.name), {})
        unsafe = [r for r in results if r["api_family"] == "unsafe"]
        self.assertTrue(len(unsafe) > 0)
        self.assertEqual(unsafe[0]["risk_level"], "critical")

    def test_empty_file_returns_empty(self):
        with tempfile.NamedTemporaryFile(suffix=".js", mode="w", delete=False) as f:
            f.write("")
            f.flush()
            results = scanner.scan_file(Path(f.name), {})
        self.assertEqual(len(results), 0)


class TestScanDependencies(unittest.TestCase):
    def test_detects_native_addon(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pkg = Path(tmpdir) / "package.json"
            pkg.write_text(json.dumps({"dependencies": {"sharp": "^0.32.0", "express": "^4.18.0"}}))
            deps = scanner.scan_dependencies(Path(tmpdir))
        native = [d for d in deps if d["has_native_addon"]]
        self.assertEqual(len(native), 1)
        self.assertEqual(native[0]["name"], "sharp")
        self.assertEqual(native[0]["risk_level"], "critical")

    def test_no_package_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            deps = scanner.scan_dependencies(Path(tmpdir))
        self.assertEqual(len(deps), 0)


class TestComputeReadiness(unittest.TestCase):
    def test_critical_is_not_ready(self):
        self.assertEqual(scanner.compute_readiness({"low": 5, "medium": 0, "high": 0, "critical": 1}), "not-ready")

    def test_high_is_partial(self):
        self.assertEqual(scanner.compute_readiness({"low": 5, "medium": 0, "high": 1, "critical": 0}), "partial")

    def test_all_low_is_ready(self):
        self.assertEqual(scanner.compute_readiness({"low": 5, "medium": 0, "high": 0, "critical": 0}), "ready")


class TestScanProject(unittest.TestCase):
    def test_full_scan(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            project = Path(tmpdir)
            (project / "index.js").write_text("const p = path.join('a', 'b');\n")
            report = scanner.scan_project(project)
        self.assertIn("project", report)
        self.assertIn("summary", report)
        self.assertIn("api_usage", report)
        self.assertIn("dependencies", report)

    def test_empty_project(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            report = scanner.scan_project(Path(tmpdir))
        self.assertEqual(report["summary"]["total_apis_detected"], 0)
        self.assertEqual(report["summary"]["migration_readiness"], "ready")


class TestLoadRegistry(unittest.TestCase):
    def test_loads_entries(self):
        registry = scanner.load_registry()
        self.assertGreater(len(registry), 0)

    def test_pending_high_value_entry_is_not_certified_low(self):
        registry = scanner.load_registry()
        rows = scanner._scan_text(
            Path("server.js"),
            "const fs = require('fs'); fs.readFile('a', ()=>{}); const http = require('http'); http.createServer(()=>{});",
            registry,
        )
        by_api = {(r["api_family"], r["api_name"]): r for r in rows}
        self.assertEqual(by_api[("fs", "readFile")]["risk_level"], "low")
        self.assertEqual(by_api[("http", "createServer")]["risk_level"], "high")


class TestSelfTest(unittest.TestCase):
    def test_self_test_passes(self):
        result = scanner.self_test()
        self.assertEqual(result["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
