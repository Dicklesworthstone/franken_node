"""Unit tests for scripts/check_operator_runbooks.py."""

import copy
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import check_operator_runbooks as mod


class TestConstants(unittest.TestCase):
    def test_bead_and_section(self):
        self.assertEqual(mod.BEAD_ID, "bd-nr4")
        self.assertEqual(mod.SECTION, "10.8")

    def test_runbook_count(self):
        self.assertEqual(len(mod.RUNBOOKS), 6)

    def test_required_coverage_tags(self):
        self.assertEqual(len(mod.REQUIRED_COVERAGE_TAGS), 5)


class TestHelpers(unittest.TestCase):
    def test_parse_date_valid(self):
        self.assertIsNotNone(mod.parse_date("2026-02-21"))

    def test_parse_date_invalid(self):
        self.assertIsNone(mod.parse_date("2026/02/21"))

    def test_self_test_passes(self):
        ok, checks = mod.self_test()
        self.assertTrue(ok)
        self.assertGreaterEqual(len(checks), 3)

    def test_manual_operator_reference_is_valid(self):
        self.assertTrue(mod.is_operator_reference("Manual: restart workers through supervisor"))

    def test_runtime_model_operator_reference_is_valid(self):
        self.assertTrue(
            mod.is_operator_reference(
                "Runtime safe-mode model: crates/franken-node/src/runtime/safe_mode.rs"
            )
        )

    def test_rb006_truth_rejects_future_work_markers(self):
        checks = mod.check_command_reference_truth(
            "RB-006",
            [
                "franken-node ops validation-readiness --input <broker-snapshot.json> --receipt <receipt.json> --json",
                "franken-node ops resource-governor --requested-proof-class <proof-class> --source-only-allowed --json",
                "Future dedicated proof queue/status and worker restart CLI/API surface: bd-rm6ex",
                "Manual: restart or scale proof workers through the deployment supervisor for the active environment",
            ],
        )
        self.assertTrue(any(not check["pass"] for check in checks))

    def test_rb006_truth_accepts_shipped_proof_surface(self):
        checks = mod.check_command_reference_truth(
            "RB-006",
            [
                "franken-node ops validation-readiness --input <broker-snapshot.json> --receipt <receipt.json> --json",
                "franken-node ops resource-governor --requested-proof-class <proof-class> --source-only-allowed --json",
                "franken-node proofs queue status --input <broker-snapshot.json> --receipt <receipt.json> --json",
                "franken-node proofs workers restart --worker-id <worker-id> --operator-id <operator-id> --operator-role pipeline_admin --reason <reason> --confirm --input <broker-snapshot.json> --json",
                "GET /api/v1/proofs/queue/status",
                "POST /api/v1/proofs/workers/restart",
            ],
        )
        self.assertTrue(all(check["pass"] for check in checks))


class TestRepositoryChecks(unittest.TestCase):
    def test_schema_exists(self):
        result = mod.check_file(mod.SCHEMA_PATH, "schema")
        self.assertTrue(result["pass"])

    def test_index_exists(self):
        result = mod.check_file(mod.INDEX_PATH, "index")
        self.assertTrue(result["pass"])

    def test_drill_results_exist(self):
        result = mod.check_file(mod.DRILL_RESULTS, "drill")
        self.assertTrue(result["pass"])


class TestDrillEvidence(unittest.TestCase):
    def setUp(self):
        self.payload, check = mod.load_json(mod.DRILL_RESULTS)
        self.assertTrue(check["pass"], check["detail"])
        self.rows = self.payload["drills"]
        self.now = max(datetime.fromisoformat(r["completed_at"]) for r in self.rows)

    def accepted(self, payload):
        return all(check["pass"] for check in mod.audit_drills(payload, self.now))

    def test_exact_freshness_boundary_and_one_microsecond_older(self):
        first = self.rows[0]
        self.now = datetime.fromisoformat(first["completed_at"]) + timedelta(days=30)
        self.assertTrue(self.accepted(self.payload))
        self.now += timedelta(microseconds=1)
        self.assertFalse(self.accepted(self.payload))

    def test_recent_failure_cannot_refresh_an_old_success(self):
        self.rows[0]["started_at"] = (self.now - timedelta(days=32)).isoformat()
        self.rows[0]["completed_at"] = (self.now - timedelta(days=31)).isoformat()
        self.rows[1]["status"] = "FAIL"
        self.assertFalse(self.accepted(self.payload))

    def test_malformed_records_are_failures(self):
        for payload in [None, [], {"status": "PASS"}, {"drills": [None]}, {"drills": "PASS"}]:
            with self.subTest(payload=payload):
                self.assertFalse(self.accepted(payload))
        for field, value in [
            ("started_at", "invalid"), ("completed_at", None),
            ("started_at", (self.now + timedelta(seconds=2)).isoformat()),
            ("completed_at", (self.now + timedelta(seconds=1)).isoformat()),
            ("completed_at", self.now.replace(tzinfo=None).isoformat()),
            ("status", "FAIL"), ("runbook_sha256", "0" * 64), ("scope", "unverified"),
            ("binary_sha256", "0" * 64), ("trace_id", self.rows[1]["trace_id"]),
            ("runbook_id", self.rows[1]["runbook_id"]), ("error", "interrupted"),
        ]:
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.payload)
                changed["drills"][0][field] = value
                self.assertFalse(self.accepted(changed))

    def test_rejects_each_missing_or_reordered_phase_and_disputed_observation(self):
        for index, row in enumerate(self.rows):
            with self.subTest(runbook=row["runbook_id"]):
                self.assertFalse(self.accepted({"drills": self.rows[:index] + self.rows[index + 1:]}))
                for phase in range(5):
                    changed = copy.deepcopy(self.payload)
                    events = changed["drills"][index]["events"]
                    events[phase]["observed"] = {}
                    self.assertFalse(self.accepted(changed))
                changed = copy.deepcopy(self.payload)
                events = changed["drills"][index]["events"]
                events.reverse()
                self.assertFalse(self.accepted(changed))
                events.pop()
                self.assertFalse(self.accepted(changed))
        # A JSON false is not evidence that a worker count reached zero.
        proofs = next(row for row in self.rows if row["runbook_id"] == "RB-006")
        proofs["events"][3]["observed"]["depth"] = False
        self.assertFalse(self.accepted(self.payload))

    @unittest.skipUnless(os.environ.get("FRANKEN_NODE_BIN"), "requires the installed CLI")
    def test_staged_incidents_from_installed_binary(self):
        binary = Path(os.environ["FRANKEN_NODE_BIN"]).resolve(strict=True)
        command = [sys.executable, mod.DRILL_HARNESS, "--all", "--json", "--bin", binary]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout[-1500:] + result.stderr[-500:])
        try:
            batch = json.loads(result.stdout)
        except json.JSONDecodeError as error:
            self.fail(f"invalid drill report at {error.pos}")
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        self.assertEqual({row["binary_sha256"] for row in batch["drills"]}, {digest})
        self.assertEqual(len(batch["drills"]), 6)
        self.assertTrue(all(c["pass"] for c in mod.audit_drills(batch, datetime.now(timezone.utc))))

    def test_operator_references_reject_nonexistent_actions(self):
        for rid, invalid in [
            ("RB-002", "POST /api/v1/trust/revocations/pause"),
            ("RB-003", "POST /api/v1/fleet/quarantine/activate"),
            ("RB-004", "franken-node runtime epoch --local-epoch 4"),
            ("RB-005", "franken-node verify transparency-log --receipt missing.json"),
        ]:
            with self.subTest(runbook=rid):
                refs = mod.run_drill.load_runbook(rid)["command_references"]
                self.assertTrue(all(c["pass"] for c in mod.check_command_reference_truth(rid, refs)))
                self.assertFalse(all(c["pass"] for c in mod.check_command_reference_truth(rid, refs + [invalid])))


class TestGateExecution(unittest.TestCase):
    def test_run_checks_passes(self):
        result = mod.run_checks()
        self.assertTrue(result["overall_pass"])
        self.assertEqual(result["verdict"], "PASS")

    def test_summary_counts(self):
        result = mod.run_checks()
        self.assertEqual(result["summary"]["failing"], 0)
        self.assertGreater(result["summary"]["passing"], 0)

    def test_json_serializable(self):
        result = mod.run_checks()
        blob = json.dumps(result, indent=2)
        try:
            parsed = json.loads(blob)
        except json.JSONDecodeError as error:
            self.fail(f"invalid operator verdict at {error.pos}")
        self.assertEqual(parsed["bead_id"], "bd-nr4")


if __name__ == "__main__":
    unittest.main()
