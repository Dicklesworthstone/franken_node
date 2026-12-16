#!/usr/bin/env python3
"""Unit tests for check_control_surface_burndown.py (bd-2h2s)."""

import csv
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import check_control_surface_burndown as csb


@contextmanager
def inventory(rows):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "inventory.csv"
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=csb.REQUIRED_COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
        with patch.object(csb, "BURNDOWN_CSV", path):
            yield


class TestConstants(unittest.TestCase):
    """Verify module-level constants are properly defined."""

    def test_required_columns_count(self):
        self.assertEqual(len(csb.REQUIRED_COLUMNS), 8)

    def test_required_columns_include_module_path(self):
        self.assertIn("module_path", csb.REQUIRED_COLUMNS)

    def test_required_columns_include_exception_expiry(self):
        self.assertIn("exception_expiry", csb.REQUIRED_COLUMNS)

    def test_allowed_statuses(self):
        self.assertEqual(
            csb.ALLOWED_STATUSES,
            {"not_started", "in_progress", "completed", "excepted"},
        )

    def test_min_surface_count(self):
        self.assertGreaterEqual(csb.MIN_SURFACE_COUNT, 12)


class TestCheckCsvExists(unittest.TestCase):
    def test_passes(self):
        result = csb.check_csv_exists()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CSV-EXISTS")

    def test_event_code_on_pass(self):
        result = csb.check_csv_exists()
        self.assertEqual(result["event"], "MIG-001")


class TestCheckMigrationDocExists(unittest.TestCase):
    def test_passes(self):
        result = csb.check_migration_doc_exists()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-DOC-EXISTS")


class TestCheckSpecContractExists(unittest.TestCase):
    def test_passes(self):
        result = csb.check_spec_contract_exists()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-SPEC-EXISTS")


class TestCheckTestFileExists(unittest.TestCase):
    def test_passes(self):
        result = csb.check_test_file_exists()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-TESTS-EXISTS")


class TestCheckCsvRequiredColumns(unittest.TestCase):
    def test_passes(self):
        result = csb.check_csv_required_columns()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CSV-COLUMNS")

    def test_no_missing_columns(self):
        result = csb.check_csv_required_columns()
        self.assertEqual(result["details"]["missing_columns"], [])


class TestCheckCsvMinSurfaces(unittest.TestCase):
    def test_passes(self):
        result = csb.check_csv_min_surfaces()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CSV-MIN")

    def test_at_least_12_surfaces(self):
        result = csb.check_csv_min_surfaces()
        self.assertGreaterEqual(result["details"]["total_surfaces"], 12)


class TestCheckCsvStatusValues(unittest.TestCase):
    def test_passes(self):
        result = csb.check_csv_status_values()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CSV-STATUS")

    def test_no_invalid_statuses(self):
        result = csb.check_csv_status_values()
        self.assertEqual(result["details"]["invalid_statuses"], [])


class TestCheckCsvStatusDistribution(unittest.TestCase):
    def test_passes(self):
        result = csb.check_csv_status_distribution()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CSV-DIST")

    def test_has_completed_count(self):
        result = csb.check_csv_status_distribution()
        self.assertGreater(result["details"]["completed"], 0)

    def test_has_in_progress_count(self):
        result = csb.check_csv_status_distribution()
        self.assertGreater(result["details"]["in_progress"], 0)

    def test_has_not_started_count(self):
        result = csb.check_csv_status_distribution()
        self.assertGreater(result["details"]["not_started"], 0)

    def test_has_excepted_count(self):
        rows = csb._parse_csv(csb.BURNDOWN_CSV)
        rows[0].update(migration_status="excepted", exception_reason="scheduled review",
                       exception_expiry=(csb._today() + timedelta(days=1)).isoformat())
        with inventory(rows):
            self.assertEqual(csb.self_test()["verdict"], "PASS")
            self.assertEqual(csb.check_csv_status_distribution()["details"]["excepted"], 1)

    def test_withdrawal_preserves_inventory_and_outstanding_work(self):
        self.assertEqual(csb.check_csv_status_distribution()["details"], {
            "total_surfaces": 16, "completed": 4, "in_progress": 5, "not_started": 7,
            "excepted": 0,
        })

    def test_event_code(self):
        result = csb.check_csv_status_distribution()
        self.assertEqual(result["event"], "MIG-002")


class TestCheckNoExpiredExceptions(unittest.TestCase):
    def test_passes(self):
        result = csb.check_no_expired_exceptions()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-NO-EXPIRED")

    def test_no_expired(self):
        result = csb.check_no_expired_exceptions()
        self.assertEqual(result["details"]["expired_exceptions"], [])

    def test_inclusive_utc_expiry_requires_a_real_calendar_date(self):
        today = csb._today()
        dates = [today - timedelta(days=1), today, today + timedelta(days=1)]
        invalid = ["", "never", "9999-99-99", "99991231", "9999-02-29", "9999-W01-1"]
        rows = [
            {"migration_status": "excepted", "exception_expiry": expiry}
            for expiry in [d.isoformat() for d in dates] + invalid
        ]
        with inventory(rows), patch.object(csb, "_today", return_value=today):
            result = csb.check_no_expired_exceptions()
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["event"], "MIG-004")
            self.assertEqual([r["row"] for r in result["details"]["expired_exceptions"]], [2])
            self.assertEqual([r["exception_expiry"] for r in result["details"]["invalid_expiries"]],
                             invalid)


class TestWithdrawnExceptions(unittest.TestCase):
    def test_dropping_duplicating_or_renewing_a_row_fails(self):
        rows = csb._parse_csv(csb.BURNDOWN_CSV)
        for name in ("emergency_repair", "run_cycle", "validate_legacy_v0", "validate_contract"):
            row = next(r for r in rows if r["function_name"] == name)
            other = [r for r in rows if r is not row]
            renewed = dict(row, migration_status="excepted", exception_reason="renewed",
                           exception_expiry="9999-12-31")
            for change, changed in (("drop", other), ("duplicate", rows + [row]),
                                    ("renew", other + [renewed])):
                with self.subTest(name=name, change=change), inventory(changed):
                    self.assertEqual(csb.check_no_expired_exceptions()["status"], "PASS")
                    result = csb.check_withdrawn_exceptions()
                    self.assertEqual(result["status"], "FAIL")
                    self.assertIn(name, str(result["details"]))

    def test_production_symbols_and_reexports_cannot_reintroduce_the_bypasses(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for module in csb.WITHDRAWN_EXCEPTIONS:
                path = root / module
                path.parent.mkdir(parents=True, exist_ok=True)
                for file in (path, path.parent / "mod.rs"):
                    file.write_text((csb.RUST_SRC / file.relative_to(root)).read_text())
            with patch.object(csb, "RUST_SRC", root):
                for module, (withdrawn, active) in csb.WITHDRAWN_EXCEPTIONS.items():
                    path = root / module
                    parent = path.parent / "mod.rs"
                    source = path.read_text()
                    exports = parent.read_text()
                    with self.subTest(module=module):
                        path.write_text(source + f"\n// {withdrawn}\n#[cfg(test)] mod probes {{ fn {withdrawn}() {{}} }}")
                        self.assertEqual(csb.check_withdrawn_exceptions()["status"], "PASS")
                        path.write_text(source + f'\n#[cfg(feature = "recovery")] pub fn r#{withdrawn}() {{}}')
                        self.assertEqual(csb.check_withdrawn_exceptions()["status"], "FAIL")
                        path.write_text(f"// pub fn {active}() {{}}")
                        self.assertEqual(csb.check_withdrawn_exceptions()["status"], "FAIL")
                        path.write_text(source)
                        parent.write_text(exports + f"\npub use {path.stem}::{active} as {withdrawn};")
                        self.assertEqual(csb.check_withdrawn_exceptions()["status"], "FAIL")
                        parent.write_text(exports)
                self.assertEqual(csb.check_withdrawn_exceptions()["status"], "PASS")


class TestCheckExceptionHasReason(unittest.TestCase):
    def test_passes(self):
        result = csb.check_exception_has_reason()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-EXC-REASON")


class TestCheckExceptionHasExpiry(unittest.TestCase):
    def test_passes(self):
        result = csb.check_exception_has_expiry()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-EXC-EXPIRY")


class TestCheckMigrationDocSections(unittest.TestCase):
    def test_passes(self):
        result = csb.check_migration_doc_sections()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-DOC-SECTIONS")

    def test_no_missing_sections(self):
        result = csb.check_migration_doc_sections()
        self.assertEqual(result["details"]["missing_sections"], [])


class TestCheckClosureCriteria(unittest.TestCase):
    def test_passes(self):
        result = csb.check_closure_criteria_nonempty()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["id"], "MIG-CLOSURE")


class TestSelfTest(unittest.TestCase):
    def test_verdict_pass(self):
        result = csb.self_test()
        self.assertEqual(result["verdict"], "PASS")

    def test_all_checks_present(self):
        result = csb.self_test()
        self.assertGreaterEqual(result["summary"]["total_checks"], 14)
        self.assertIn("MIG-WITHDRAWN", [check["id"] for check in result["checks"]])

    def test_no_failures(self):
        result = csb.self_test()
        self.assertEqual(result["summary"]["failing_checks"], 0)

    def test_bead_field(self):
        result = csb.self_test()
        self.assertEqual(result["bead"], "bd-2h2s")

    def test_section_field(self):
        result = csb.self_test()
        self.assertEqual(result["section"], "10.15")

    def test_gate_name(self):
        result = csb.self_test()
        self.assertEqual(result["gate"], "control_surface_burndown_verification")

    def test_events_list(self):
        result = csb.self_test()
        self.assertIn("MIG-005", result["events"])
        self.assertIn("MIG-001", result["events"])
        self.assertIn("MIG-002", result["events"])

    def test_checks_are_list(self):
        result = csb.self_test()
        self.assertIsInstance(result["checks"], list)

    def test_verdict_field_present(self):
        result = csb.self_test()
        self.assertIn("verdict", result)


# --- Mutation tests ---

class TestMutationExpiredExceptionDetected(unittest.TestCase):
    """Mutation: inject an expired exception and verify detection."""

    def test_expired_exception_causes_fail(self):
        expired_csv = (
            "module_path,function_name,invariant_violated,target_bead,"
            "migration_status,closure_criteria,exception_reason,exception_expiry\n"
            "connector/lifecycle.rs,transition,INV-MIG-EPOCH-SCOPED,bd-1cs7,"
            "excepted,test closure,Legacy reason,2020-01-01\n"
        )
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", delete=False
        ) as f:
            f.write(expired_csv)
            tmp_path = Path(f.name)

        original = csb.BURNDOWN_CSV
        try:
            csb.BURNDOWN_CSV = tmp_path
            result = csb.check_no_expired_exceptions()
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(len(result["details"]["expired_exceptions"]), 1)
            self.assertEqual(result["event"], "MIG-004")
        finally:
            csb.BURNDOWN_CSV = original
            tmp_path.unlink()


class TestMutationMissingColumnDetected(unittest.TestCase):
    """Mutation: CSV with missing column should be detected."""

    def test_missing_column_causes_fail(self):
        bad_csv = (
            "module_path,function_name,invariant_violated,target_bead,"
            "migration_status,closure_criteria,exception_reason\n"
            "connector/lifecycle.rs,transition,INV-MIG-EPOCH-SCOPED,bd-1cs7,"
            "completed,test closure,\n"
        )
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", delete=False
        ) as f:
            f.write(bad_csv)
            tmp_path = Path(f.name)

        original = csb.BURNDOWN_CSV
        try:
            csb.BURNDOWN_CSV = tmp_path
            result = csb.check_csv_required_columns()
            self.assertEqual(result["status"], "FAIL")
            self.assertIn("exception_expiry", result["details"]["missing_columns"])
        finally:
            csb.BURNDOWN_CSV = original
            tmp_path.unlink()


class TestMutationInvalidStatusDetected(unittest.TestCase):
    """Mutation: invalid status value should be detected."""

    def test_invalid_status_causes_fail(self):
        bad_csv = (
            "module_path,function_name,invariant_violated,target_bead,"
            "migration_status,closure_criteria,exception_reason,exception_expiry\n"
            "connector/lifecycle.rs,transition,INV-MIG-EPOCH-SCOPED,bd-1cs7,"
            "bogus_status,test closure,,\n"
        )
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".csv", delete=False
        ) as f:
            f.write(bad_csv)
            tmp_path = Path(f.name)

        original = csb.BURNDOWN_CSV
        try:
            csb.BURNDOWN_CSV = tmp_path
            result = csb.check_csv_status_values()
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(len(result["details"]["invalid_statuses"]), 1)
        finally:
            csb.BURNDOWN_CSV = original
            tmp_path.unlink()


# --- CLI integration tests ---

class TestCliJsonOutput(unittest.TestCase):
    """Verify CLI --json produces valid PASS verdict."""

    def test_json_output_pass_verdict(self):
        result = subprocess.run(
            [sys.executable, str(csb.ROOT / "scripts" / "check_control_surface_burndown.py"), "--json"],
            capture_output=True,
            text=True,
            cwd=str(csb.ROOT),
        )
        self.assertEqual(result.returncode, 0)
        data = json.loads(result.stdout)
        self.assertEqual(data["verdict"], "PASS")
        self.assertIn("checks", data)
        self.assertIn("events", data)


class TestCliSelfTest(unittest.TestCase):
    """Verify CLI --self-test exits 0."""

    def test_self_test_succeeds(self):
        result = subprocess.run(
            [sys.executable, str(csb.ROOT / "scripts" / "check_control_surface_burndown.py"), "--self-test"],
            capture_output=True,
            text=True,
            cwd=str(csb.ROOT),
        )
        self.assertEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
