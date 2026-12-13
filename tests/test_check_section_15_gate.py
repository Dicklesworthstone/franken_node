"""Unit tests for scripts/check_section_15_gate.py (bd-2nre / bd-reality-20260923-26n9r.82)."""

from __future__ import annotations

import copy
import datetime as dt
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_section_15_gate.py"

spec = importlib.util.spec_from_file_location("check_section_15_gate", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

FIXED_NOW = dt.datetime(2026, 12, 13, 18, 0, 0, tzinfo=dt.timezone.utc)
FRESH_TS = "2026-12-10T12:00:00Z"
DIG_A = "sha256:" + ("a" * 64)
DIG_B = "sha256:" + ("b" * 64)
DIG_C = "sha256:" + ("c" * 64)


def _consent(cid: str = "cons-001", *, granted: bool = True, revoked: bool = False, ts: str = FRESH_TS) -> dict:
    return {
        "granted": granted,
        "revoked": revoked,
        "scope": "public_section_15_reporting",
        "consent_record_id": cid,
        "consented_at": ts,
    }


def _make_full_passing_ledger(ts: str = FRESH_TS) -> dict:
    archetypes = ["express", "fastify", "koa", "nextjs", "bun_native"]
    return {
        "schema_version": mod.OBSERVED_LEDGER_SCHEMA_VERSION,
        "generated_at": ts,
        "signed_extensions": [
            {
                "extension_id": "org-alpha/telemetry-guard",
                "publisher_id": "pub-alpha-01",
                "version": "1.2.0",
                "event_type": "signed_extension_observed",
                "status": "active",
                "revoked": False,
                "signature_verified": True,
                "artifact_sha256": DIG_A,
                "activation_trace_digest": DIG_B,
                "monitoring_evidence_digest": DIG_C,
                "observed_at": ts,
                "consent": _consent("cons-ext-1", ts=ts),
                # Private fields injected to prove redaction never leaks them
                "email": "secret-maintainer@alpha-corp.internal",
                "phone": "+1-555-0199",
                "private_notes": "CONFIDENTIAL-INTERNAL-NOTE",
            }
        ],
        "cohort_migrations": [
            {
                "migration_id": f"mig-org-{idx}",
                "version": "0.2.0",
                "event_type": "cohort_migration_completed",
                "status": "active",
                "revoked": False,
                "archetype": arch,
                "repo": f"https://git.corp-{idx}.internal/service-{idx}",
                "completed_at": ts,
                "kit_completion_evidence": {
                    "kit_plan_digest": DIG_A,
                    "audit_digest": DIG_B,
                    "validation_passed": True,
                },
                "consent": _consent(f"cons-mig-{idx}", ts=ts),
                "contact_email": f"lead-{idx}@corp-{idx}.internal",
            }
            for idx, arch in enumerate(archetypes, start=1)
        ],
        "active_partners": [
            {
                "partner_id": "partner-lighthouse-01",
                "version": "1.0.0",
                "tier": "lighthouse",
                "event_type": "independent_partner_active",
                "independent": True,
                "status": "active",
                "revoked": False,
                "signed_attestation_digest": DIG_A,
                "verified_at": ts,
                "consent": _consent("cons-partner-1", ts=ts),
                "real_name": "SENSITIVE-PARTNER-EXEC",
            }
        ],
        "case_studies": [
            {
                "case_study_id": f"obs-cs-00{idx}",
                "version": "csc-v1.0",
                "event_type": "published_case_study",
                "status": "active",
                "revoked": False,
                "consent": _consent(f"cons-cs-{idx}", ts=ts),
                "publication_evidence": {
                    "reviewed_by_featured_org": True,
                    "reviewed_at": ts,
                    "published_on_project_website": True,
                    "url": f"https://franken-node.dev/published/obs-cs-00{idx}",
                    "publication_digest": DIG_A,
                },
                "measured_improvements": (
                    [
                        {"metric": "vulnerability_reduction", "delta_bps": 4500},
                        {"metric": "containment_latency_reduction", "delta_bps": 3200},
                    ]
                    if idx <= 2
                    else [{"metric": "deployment_frequency", "delta_bps": 2000}]
                ),
                "venue_evidence": (
                    {
                        "submission_kind": "industry_publication",
                        "submitted": True,
                        "venue_name": "USENIX ;login:",
                        "submission_receipt_digest": DIG_B,
                    }
                    if idx == 1
                    else {
                        "submission_kind": "none",
                        "submitted": False,
                        "venue_name": None,
                        "submission_receipt_digest": None,
                    }
                ),
                "ip_address": "198.51.100.77",
            }
            for idx in (1, 2, 3)
        ],
    }


def _write_ledger(tmp_dir: Path, payload: dict, name: str = "observed.json") -> Path:
    path = tmp_dir / name
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


class TestGateConstants(TestCase):
    def test_ids(self) -> None:
        self.assertEqual(mod.BEAD_ID, "bd-2nre")
        self.assertEqual(mod.SECTION, "15")
        self.assertEqual(mod.SCHEMA_VERSION, "franken-node/section-15-gate/v2")

    def test_entry_count(self) -> None:
        self.assertEqual(len(mod.SECTION_ENTRIES), 8)
        bead_ids = [entry.bead for entry in mod.SECTION_ENTRIES]
        self.assertIn("bd-209w", bead_ids)
        self.assertIn("bd-3mj9", bead_ids)
        self.assertIn("bd-1961", bead_ids)
        self.assertIn("bd-cv49", bead_ids)


class TestHelpers(TestCase):
    def test_parse_unittest_counts_ok(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 9 tests in 0.01s\n\nOK")
        self.assertEqual((ran, failed), (9, 0))

    def test_parse_unittest_counts_failed(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 5 tests\nFAILED (failures=2, errors=1)")
        self.assertEqual((ran, failed), (5, 3))

    def test_evidence_passed_variants(self) -> None:
        self.assertTrue(mod.evidence_passed({"verdict": "PASS"}))
        self.assertTrue(mod.evidence_passed({"overall_pass": True}))
        self.assertTrue(mod.evidence_passed({"status": "completed_with_baseline_workspace_failures"}))
        self.assertFalse(mod.evidence_passed({"verdict": "FAIL"}))

    def test_parse_count_from_detail(self) -> None:
        self.assertEqual(mod._parse_count_from_detail("5/5 archetypes"), 5)
        self.assertIsNone(mod._parse_count_from_detail("no count"))

    def test_cs002_reconciliation_real_repo_and_tamper(self) -> None:
        self.assertTrue(mod.reconcile_case_study_doc_and_registry()["pass"])
        with tempfile.TemporaryDirectory() as td:
            reg = json.loads(mod.CASE_STUDY_REGISTRY_PATH.read_text(encoding="utf-8"))
            reg["case_studies"][1]["publication_status"]["submitted_to_industry_publication"] = True
            tampered_reg = Path(td) / "reg.json"
            tampered_reg.write_text(json.dumps(reg), encoding="utf-8")
            res = mod.reconcile_case_study_doc_and_registry(registry_path=tampered_reg)
            self.assertFalse(res["pass"])
            self.assertTrue(any("cs-002" in err for err in res["errors"]))


class TestRealRepoEmptyAdoption(TestCase):
    def test_real_repo_reports_zero_observed_participants_even_when_definitions_pass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jsonl_path = Path(td) / "s15_audit.jsonl"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--json",
                    "--no-exec",
                    "--no-write",
                    "--jsonl-out",
                    str(jsonl_path),
                ],
                capture_output=True,
                text=True,
                cwd=ROOT,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertEqual(report["schema_version"], mod.SCHEMA_VERSION)
            self.assertEqual(report["readiness_verdict"], "PASS")
            self.assertEqual(report["beads_passing"], 8)
            self.assertEqual(report["observed_adoption_verdict"], "FAIL")
            self.assertEqual(report["verdict"], "FAIL")
            counts = report["observed_adoption"]["counts"]
            self.assertEqual(counts["signed_extensions"], 0)
            self.assertEqual(counts["cohort_migrations"], 0)
            self.assertEqual(counts["observed_archetypes"], 0)
            self.assertEqual(counts["active_partners"], 0)
            self.assertEqual(counts["published_case_studies"], 0)
            self.assertEqual(report["production_outcome_owner"]["owner_bead"], "bd-tenx3.6")
            self.assertEqual(report["production_outcome_owner"]["production_operator_count"], 0)

            rows = [json.loads(line) for line in jsonl_path.read_text(encoding="utf-8").splitlines()]
            self.assertGreaterEqual(len(rows), 1)
            self.assertEqual(rows[-1]["record_type"], "section_15_before_after_summary")

    def test_allow_unmet_adoption_exits_zero_with_isolated_writes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "isolated_out"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--no-exec",
                    "--allow-unmet-adoption",
                    "--output-dir",
                    str(out_dir),
                ],
                capture_output=True,
                text=True,
                cwd=ROOT,
                timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue((out_dir / "check_report.json").is_file())
            self.assertTrue((out_dir / "section_15_verification_summary.md").is_file())


class TestObservedDerivationEdgeCases(TestCase):
    def test_exact_floors_pass_and_redact_all_private_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ledger_path = _write_ledger(td_path, _make_full_passing_ledger())
            jsonl_path = td_path / "redacted.jsonl"

            report = mod.build_report(
                execute=False,
                write_outputs=False,
                observed_records_path=ledger_path,
                now_utc=FIXED_NOW,
            )
            self.assertEqual(report["readiness_verdict"], "PASS")
            self.assertEqual(report["observed_adoption_verdict"], "PASS")
            self.assertEqual(report["verdict"], "PASS")
            counts = report["observed_adoption"]["counts"]
            self.assertEqual(counts["signed_extensions"], 1)
            self.assertEqual(counts["cohort_migrations"], 5)
            self.assertEqual(counts["observed_archetypes"], 5)
            self.assertEqual(counts["active_partners"], 1)
            self.assertEqual(counts["published_case_studies"], 3)
            self.assertEqual(counts["studies_with_two_plus_improvements"], 2)
            self.assertEqual(counts["documented_external_submissions"], 1)

            mod.write_jsonl_audit(jsonl_path, report, command="test")
            combined_text = json.dumps(report) + "\n" + jsonl_path.read_text(encoding="utf-8")
            for leaked in (
                "secret-maintainer@alpha-corp.internal",
                "+1-555-0199",
                "CONFIDENTIAL-INTERNAL-NOTE",
                "lead-1@corp-1.internal",
                "SENSITIVE-PARTNER-EXEC",
                "198.51.100.77",
            ):
                self.assertNotIn(leaked, combined_text)
            self.assertIn("anon:", combined_text)

    def test_deduplication_rejects_repeated_participants(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ledger = _make_full_passing_ledger()
            # Replace 5 distinct migrations with 5 duplicates of the same migration_id
            ledger["cohort_migrations"] = [copy.deepcopy(ledger["cohort_migrations"][0]) for _ in range(5)]
            # Duplicate extension and partner too
            ledger["signed_extensions"].append(copy.deepcopy(ledger["signed_extensions"][0]))
            ledger["active_partners"].append(copy.deepcopy(ledger["active_partners"][0]))
            res = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, ledger),
                now_utc=FIXED_NOW,
            )
            self.assertEqual(res["counts"]["signed_extensions"], 1)
            self.assertEqual(res["counts"]["cohort_migrations"], 1)
            self.assertEqual(res["counts"]["observed_archetypes"], 1)
            self.assertEqual(res["counts"]["active_partners"], 1)
            dup_rows = [r for r in res["audit_records"] if r["outcome"] == "duplicate"]
            self.assertGreaterEqual(len(dup_rows), 6)

    def test_revoked_consent_and_revoked_records_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ledger = _make_full_passing_ledger()
            ledger["signed_extensions"][0]["revoked"] = True
            ledger["cohort_migrations"][0]["consent"]["revoked"] = True
            ledger["active_partners"][0]["consent"]["granted"] = False
            ledger["case_studies"][0]["status"] = "revoked"
            res = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, ledger),
                now_utc=FIXED_NOW,
            )
            self.assertEqual(res["counts"]["signed_extensions"], 0)
            self.assertEqual(res["counts"]["cohort_migrations"], 4)
            self.assertEqual(res["counts"]["active_partners"], 0)
            self.assertEqual(res["counts"]["published_case_studies"], 2)

    def test_invalid_epoch_future_and_stale_dates_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            ledger = _make_full_passing_ledger()
            ledger["signed_extensions"][0]["observed_at"] = "not-a-timestamp"
            ledger["cohort_migrations"][0]["completed_at"] = "1970-01-01T00:00:00Z"
            ledger["cohort_migrations"][1]["completed_at"] = "2030-01-01T00:00:00Z"
            ledger["active_partners"][0]["verified_at"] = "2024-01-01T00:00:00Z"
            res = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, ledger),
                now_utc=FIXED_NOW,
                max_age_days=365.0,
            )
            self.assertEqual(res["counts"]["signed_extensions"], 0)
            self.assertEqual(res["counts"]["cohort_migrations"], 3)
            self.assertEqual(res["counts"]["active_partners"], 0)

    def test_unknown_event_fixture_private_and_one_below_all_floors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # Unknown event type, fixture-only, private visibility, non-independent partner
            bad = _make_full_passing_ledger()
            bad["signed_extensions"][0]["event_type"] = "unknown_event_type"
            bad["cohort_migrations"][0]["is_fixture"] = True
            bad["cohort_migrations"][1]["visibility"] = "private"
            bad["active_partners"][0]["independent"] = False
            bad["case_studies"][0]["venue_evidence"]["submitted"] = False
            res_bad = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, bad, "bad.json"),
                now_utc=FIXED_NOW,
            )
            self.assertEqual(res_bad["counts"]["signed_extensions"], 0)
            self.assertEqual(res_bad["counts"]["cohort_migrations"], 3)
            self.assertEqual(res_bad["counts"]["active_partners"], 0)
            self.assertEqual(res_bad["counts"]["documented_external_submissions"], 0)
            self.assertFalse(all(m["pass"] for m in res_bad["metrics"]))

            # One-below archetype floor: 5 distinct migrations but only 4 distinct archetypes
            arch4 = _make_full_passing_ledger()
            arch4["cohort_migrations"][4]["archetype"] = "express"
            res_arch4 = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, arch4, "arch4.json"),
                now_utc=FIXED_NOW,
            )
            self.assertEqual(res_arch4["counts"]["cohort_migrations"], 5)
            self.assertEqual(res_arch4["counts"]["observed_archetypes"], 4)
            by_metric = {m["metric"]: m["pass"] for m in res_arch4["metrics"]}
            self.assertTrue(by_metric["migration_kit_usage"])
            self.assertFalse(by_metric["observed_archetypes"])

            # One-below case-study improvements floor: 3 studies, 1 external submission, only 1 study w/ >=2 improvements
            cs_low = _make_full_passing_ledger()
            cs_low["case_studies"][1]["measured_improvements"] = [{"metric": "only_one", "delta_bps": 1000}]
            res_cs = mod.evaluate_observed_adoption(
                observed_records_path=_write_ledger(td_path, cs_low, "cs_low.json"),
                now_utc=FIXED_NOW,
            )
            self.assertEqual(res_cs["counts"]["published_case_studies"], 3)
            self.assertEqual(res_cs["counts"]["studies_with_two_plus_improvements"], 1)
            by_metric_cs = {m["metric"]: m["pass"] for m in res_cs["metrics"]}
            self.assertFalse(by_metric_cs["case_study_count"])

    def test_old_vs_new_win_loss_split_has_zero_weakening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            r_pass = mod.build_report(
                execute=False,
                write_outputs=False,
                observed_records_path=_write_ledger(td_path, _make_full_passing_ledger(), "ok.json"),
                now_utc=FIXED_NOW,
            )
            r_empty = mod.build_report(
                execute=False,
                write_outputs=False,
                observed_records_path=mod.OBSERVED_ADOPTION_RECORDS_PATH,
                now_utc=FIXED_NOW,
            )
            rev = _make_full_passing_ledger()
            rev["signed_extensions"][0]["revoked"] = True
            r_rev = mod.build_report(
                execute=False,
                write_outputs=False,
                observed_records_path=_write_ledger(td_path, rev, "rev.json"),
                now_utc=FIXED_NOW,
            )
            cases = [
                ("all_floors_observed", True, r_pass["gate_pass"]),
                ("empty_real_registry_with_enums", True, r_empty["gate_pass"]),
                ("revoked_extension_below_floor", True, r_rev["gate_pass"]),
            ]
            old_only = [n for n, old, new in cases if old and not new]
            new_only = [n for n, old, new in cases if (not old) and new]
            both = [n for n, old, new in cases if old and new]
            self.assertEqual(new_only, [])
            self.assertEqual(both, ["all_floors_observed"])
            self.assertEqual(old_only, ["empty_real_registry_with_enums", "revoked_extension_below_floor"])

    def test_self_test(self) -> None:
        ok, checks = mod.self_test()
        self.assertTrue(ok)
        self.assertGreaterEqual(len(checks), 6)


if __name__ == "__main__":
    main()
