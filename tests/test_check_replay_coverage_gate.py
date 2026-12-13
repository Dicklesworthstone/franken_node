"""Unit tests for scripts/check_replay_coverage_gate.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_replay_coverage_gate",
    ROOT / "scripts" / "check_replay_coverage_gate.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def _base_spec_text() -> str:
    return "\n".join(
        [
            "# test spec",
            "100%",
            *sorted(mod.REQUIRED_INCIDENT_TYPES),
            *sorted(mod.REQUIRED_EVENT_CODES),
        ]
    )


def _matrix_fixture(root: Path, *, superseded: bool = False) -> tuple[Path, Path]:
    spec_path = root / "spec.md"
    matrix_path = root / "matrix.json"
    artifacts_dir = root / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    records = []
    required = sorted(mod.REQUIRED_INCIDENT_TYPES)
    for idx, incident in enumerate(required):
        artifact_rel = f"artifacts/{incident}.json"
        artifact_abs = root / artifact_rel
        artifact_abs.write_text(
            json.dumps(
                {
                    "incident_type": incident,
                    "initial_state_snapshot": f"snap-{incident}",
                    "input_sequence": ["seed", "execute", "trace"],
                    "expected_behavior_trace": ["a", "b", "c"],
                    "actual_behavior_trace": ["a", "b", "c"],
                    "divergence_point": "none",
                    "last_verified_utc": "2026-02-21T00:00:00Z",
                    "deterministic_runs": 10,
                    "deterministic_match": True,
                    "reproduction_command": f"python3 scripts/check_replay_coverage_gate.py --replay-incident {incident}",
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        records.append(
            {
                "incident_type": incident,
                "artifact_path": artifact_rel,
                "last_verified_utc": "2026-02-21T00:00:00Z",
                "deterministic_runs": 10,
                "deterministic_match": True,
                "initial_state_snapshot": f"snap-{incident}",
                "input_sequence": ["seed", "execute", "trace"],
                "expected_behavior_trace": ["a", "b", "c"],
                "actual_behavior_trace": ["a", "b", "c"],
                "divergence_point": "none",
                "reproduction_command": f"python3 scripts/check_replay_coverage_gate.py --replay-incident {incident}",
                "discovered_at_utc": f"2026-02-{10 + idx:02d}T00:00:00Z",
            }
        )

    matrix: dict[str, object] = {
        "bead_id": "bd-2l1k",
        "generated_at_utc": "2026-02-21T00:00:00Z",
        "trace_id": "test-trace",
        "minimum_required_coverage_ratio": 1.0,
        "new_incident_type_sla_days": 14,
        "required_incident_types": required,
        "replay_artifacts": records,
        "coverage_summary": {
            "required_count": len(required),
            "covered_count": len(required),
            "coverage_ratio": 1.0,
        },
    }
    if superseded:
        matrix["status"] = "superseded_legacy_fixture_matrix"
        matrix["evidence_class"] = "legacy_schema_fixture_matrix"

    spec_path.write_text(_base_spec_text(), encoding="utf-8")
    matrix_path.write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    return spec_path, matrix_path


def _write_coverage(root: Path, payload: dict[str, object], name: str = "coverage.json") -> Path:
    path = root / name
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


class TestReplayCoverageGate(TestCase):
    def test_repo_artifacts_fail_closed_without_authenticated_replay_but_pass_legacy_structural(
        self,
    ) -> None:
        # Superseded legacy repo fixture alone MUST NOT qualify Section 13.
        result = mod.run_checks()
        self.assertEqual(result["bead_id"], "bd-2l1k")
        self.assertEqual(result["mode"], "authenticated_section_13")
        self.assertTrue(result["legacy_fixture_superseded"])
        self.assertEqual(result["legacy_structural_verdict"], "PASS")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertFalse(result["qualifies_for_section_13"])
        self.assertIsNone(result["computed"]["coverage_ratio"])

        # Explicit legacy structural mode remains preserved, never qualifying Section 13.
        legacy = mod.run_checks(legacy_structural_only=True)
        self.assertEqual(legacy["mode"], "legacy_structural_only")
        self.assertEqual(legacy["legacy_structural_verdict"], "PASS")
        self.assertEqual(legacy["verdict"], "PASS")
        self.assertFalse(legacy["qualifies_for_section_13"])
        self.assertIsNone(legacy["computed"]["coverage_ratio"])

    def test_identity_digest_matches_rust_cross_language_parity_pin(self) -> None:
        digest = mod.compute_incident_identity_digest(
            "INC-RUN-r64-pin",
            "rcpt-001",
            "sha256:aaaa",
            "sha256:0000",
        )
        self.assertEqual(
            digest,
            "sha256:d3ee3e2f790ad2c6210f864ee13cf112f14c3cc7b2d493e1b321132da41a4739",
        )

    def test_missing_incident_type_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-2l1k-test-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root)
            data = json.loads(matrix_path.read_text(encoding="utf-8"))
            data["replay_artifacts"] = data["replay_artifacts"][:-1]
            data["coverage_summary"]["covered_count"] = len(data["replay_artifacts"])
            data["coverage_summary"]["coverage_ratio"] = round(
                len(data["replay_artifacts"]) / len(data["required_incident_types"]),
                4,
            )
            matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            result = mod.run_checks(
                spec_path=spec_path,
                matrix_path=matrix_path,
                legacy_structural_only=True,
            )

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "100% required incident coverage" and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_deterministic_runs_below_ten_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-2l1k-test-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root)
            data = json.loads(matrix_path.read_text(encoding="utf-8"))
            data["replay_artifacts"][0]["deterministic_runs"] = 9
            matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            result = mod.run_checks(
                spec_path=spec_path,
                matrix_path=matrix_path,
                legacy_structural_only=True,
            )

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "deterministic replay requirements" and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_missing_artifact_file_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-2l1k-test-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root)
            data = json.loads(matrix_path.read_text(encoding="utf-8"))
            data["replay_artifacts"][0]["artifact_path"] = "artifacts/missing.json"
            matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            result = mod.run_checks(
                spec_path=spec_path,
                matrix_path=matrix_path,
                legacy_structural_only=True,
            )

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "artifact files exist" and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_missing_content_field_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-2l1k-test-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root)
            data = json.loads(matrix_path.read_text(encoding="utf-8"))
            data["replay_artifacts"][0]["expected_behavior_trace"] = []
            matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

            result = mod.run_checks(
                spec_path=spec_path,
                matrix_path=matrix_path,
                legacy_structural_only=True,
            )

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "replay artifact content completeness" and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_authenticated_completed_and_early_denial_prefix_both_pass_section_13(self) -> None:
        now_dt = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        now_iso = now_dt.isoformat()
        with TemporaryDirectory(prefix="bd-2l1k-auth-pass-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root, superseded=True)
            for scope in ("completed", "engine_failure_prefix"):
                cov_path = _write_coverage(
                    root,
                    mod._sample_authenticated_coverage_report(now_iso, replay_scope=scope),
                    name=f"cov-{scope}.json",
                )
                result = mod.run_checks(
                    spec_path=spec_path,
                    matrix_path=matrix_path,
                    coverage_report_path=cov_path,
                    now=now_dt,
                )
                self.assertEqual(result["verdict"], "PASS", scope)
                self.assertTrue(result["qualifies_for_section_13"], scope)
                self.assertEqual(result["computed"]["distinct_eligible_count"], 1)
                self.assertEqual(result["computed"]["verified_replays"], 1)
                self.assertEqual(result["computed"]["coverage_ratio"], 1.0)

    def test_authenticated_negative_controls_fail_closed(self) -> None:
        now_dt = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        now_iso = now_dt.isoformat()
        stale_iso = (now_dt - timedelta(hours=200)).isoformat()
        future_iso = (now_dt + timedelta(minutes=10)).isoformat()

        def base() -> dict[str, object]:
            return mod._sample_authenticated_coverage_report(now_iso)

        cases: list[tuple[str, dict[str, object], str]] = []

        # Empty population
        empty = base()
        empty["high_severity_events"] = 0
        empty["distinct_eligible_count"] = 0
        empty["verified_replays"] = 0
        empty["eligible_incidents"] = []
        cases.append(("empty_population", empty, "empty"))

        # Stale generated_at_utc
        stale_gen = base()
        stale_gen["generated_at_utc"] = stale_iso
        cases.append(("stale_report", stale_gen, "stale"))

        # Stale event_timestamp_utc
        stale_ev = base()
        stale_ev["eligible_incidents"][0]["event_timestamp_utc"] = stale_iso  # type: ignore[index]
        cases.append(("stale_event", stale_ev, "stale"))

        # Future-skewed event_timestamp_utc
        future_ev = base()
        future_ev["eligible_incidents"][0]["event_timestamp_utc"] = future_iso  # type: ignore[index]
        cases.append(("future_event", future_ev, "future"))

        # Unauthenticated / invalid origin
        invalid_origin = base()
        invalid_origin["population_authenticated"] = False
        invalid_origin["source_errors"] = ["manual incident origin hash mismatch"]
        cases.append(("invalid_origin", invalid_origin, "not authenticated"))

        # Inputs-only (no native re-execution)
        inputs_only = base()
        inputs_only["native_reexecution_performed"] = False
        inputs_only["replay_scope"] = "authenticated_native_guest_execution_inputs"
        cases.append(("inputs_only_no_reexec", inputs_only, "not performed"))

        # Duplicate incident_id (double counting)
        dup_id = base()
        first = dict(dup_id["eligible_incidents"][0])  # type: ignore[index]
        dup_id["eligible_incidents"] = [first, dict(first)]
        dup_id["high_severity_events"] = 2
        dup_id["distinct_eligible_count"] = 2
        dup_id["verified_replays"] = 2
        cases.append(("duplicate_incident_id", dup_id, "duplicate incident_id"))

        # Duplicate run_receipt_id across distinct incident_ids (double counting)
        dup_rcpt = base()
        ev1 = dict(dup_rcpt["eligible_incidents"][0])  # type: ignore[index]
        ev2 = dict(ev1)
        ev2["incident_id"] = "INC-RUN-dup-alias"
        ev2["identity_digest"] = mod.compute_incident_identity_digest(
            ev2["incident_id"],
            ev2["run_receipt_id"],
            ev2["receipt_hash"],
            ev2["chain_head_hash"],
        )
        dup_rcpt["eligible_incidents"] = [ev1, ev2]
        dup_rcpt["high_severity_events"] = 2
        dup_rcpt["distinct_eligible_count"] = 2
        dup_rcpt["verified_replays"] = 2
        cases.append(("duplicate_run_receipt_id", dup_rcpt, "duplicate run_receipt_id"))

        # Tampered identity_digest
        bad_digest = base()
        bad_digest["eligible_incidents"][0]["identity_digest"] = "sha256:" + "f" * 64  # type: ignore[index]
        cases.append(("tampered_identity_digest", bad_digest, "recomputed"))

        # Missing bundle
        missing_bundle = base()
        missing_bundle["eligible_incidents"][0]["bundled"] = False  # type: ignore[index]
        missing_bundle["eligible_incidents"][0]["failed_stage"] = "bundle"  # type: ignore[index]
        missing_bundle["verified_replays"] = 0
        missing_bundle["verdict"] = "FAIL"
        cases.append(("missing_bundle", missing_bundle, "bundle"))

        # Changed input / unbound native inputs
        changed_input = base()
        changed_input["eligible_incidents"][0]["native_inputs_bound"] = False  # type: ignore[index]
        changed_input["eligible_incidents"][0]["failed_stage"] = "native_inputs"  # type: ignore[index]
        changed_input["verified_replays"] = 0
        changed_input["verdict"] = "FAIL"
        cases.append(("changed_input", changed_input, "native_inputs"))

        # Replay divergence
        divergent = mod._sample_authenticated_coverage_report(now_iso, replay_matched=False)
        cases.append(("replay_divergence", divergent, "replay_divergence"))

        with TemporaryDirectory(prefix="bd-2l1k-neg-") as tmp:
            root = Path(tmp)
            spec_path, matrix_path = _matrix_fixture(root, superseded=True)
            for name, payload, expected_substr in cases:
                cov_path = _write_coverage(root, payload, name=f"{name}.json")
                result = mod.run_checks(
                    spec_path=spec_path,
                    matrix_path=matrix_path,
                    coverage_report_path=cov_path,
                    now=now_dt,
                )
                self.assertEqual(result["verdict"], "FAIL", name)
                self.assertFalse(result["qualifies_for_section_13"], name)
                joined = " | ".join(result["authenticated_coverage"]["errors"]).lower()
                self.assertIn(expected_substr.lower(), joined, f"{name}: {joined}")

            # Invalid max_age_hours also fails closed.
            valid_cov = _write_coverage(root, base(), name="valid.json")
            bad_age = mod.run_checks(
                spec_path=spec_path,
                matrix_path=matrix_path,
                coverage_report_path=valid_cov,
                max_age_hours=0.0,
                now=now_dt,
            )
            self.assertEqual(bad_age["verdict"], "FAIL")
            self.assertFalse(bad_age["qualifies_for_section_13"])

    def test_old_vs_new_section_13_gate_acceptance_split(self) -> None:
        """Publish exact old/new gate acceptance split (Rule 0.5)."""
        now_dt = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
        now_iso = now_dt.isoformat()
        stale_iso = (now_dt - timedelta(hours=200)).isoformat()

        def _break_matrix(matrix_path: Path) -> None:
            data = json.loads(matrix_path.read_text(encoding="utf-8"))
            data["replay_artifacts"] = data["replay_artifacts"][:-1]
            data["coverage_summary"]["covered_count"] = len(data["replay_artifacts"])
            data["coverage_summary"]["coverage_ratio"] = round(
                len(data["replay_artifacts"]) / len(data["required_incident_types"]),
                4,
            )
            matrix_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        buckets: dict[str, list[str]] = {
            "old_only": [],
            "new_only": [],
            "both": [],
            "neither": [],
        }

        with TemporaryDirectory(prefix="bd-2l1k-split-") as tmp:
            root = Path(tmp)
            valid_spec, valid_matrix = _matrix_fixture(root / "valid", superseded=True)
            broken_spec, broken_matrix = _matrix_fixture(root / "broken", superseded=True)
            _break_matrix(broken_matrix)

            inputs_only = mod._sample_authenticated_coverage_report(now_iso)
            inputs_only["native_reexecution_performed"] = False
            inputs_only["replay_scope"] = "authenticated_native_guest_execution_inputs"

            stale_cov = mod._sample_authenticated_coverage_report(now_iso)
            stale_cov["generated_at_utc"] = stale_iso

            div_cov = mod._sample_authenticated_coverage_report(now_iso, replay_matched=False)

            named_cases = [
                # Legacy passes that cease to qualify Section 13 (old_only)
                ("R64-GATE-OLD-01-superseded-fixture-alone", valid_spec, valid_matrix, root / "missing.json"),
                (
                    "R64-GATE-OLD-02-inputs-only-no-reexec",
                    valid_spec,
                    valid_matrix,
                    _write_coverage(root, inputs_only, "old2.json"),
                ),
                (
                    "R64-GATE-OLD-03-stale-coverage",
                    valid_spec,
                    valid_matrix,
                    _write_coverage(root, stale_cov, "old3.json"),
                ),
                # Genuine authenticated replay coverage passes both old structural & new Section 13
                (
                    "R64-GATE-BOTH-01-authenticated-completed",
                    valid_spec,
                    valid_matrix,
                    _write_coverage(
                        root,
                        mod._sample_authenticated_coverage_report(now_iso, replay_scope="completed"),
                        "both1.json",
                    ),
                ),
                (
                    "R64-GATE-BOTH-02-authenticated-early-denial-prefix",
                    valid_spec,
                    valid_matrix,
                    _write_coverage(
                        root,
                        mod._sample_authenticated_coverage_report(
                            now_iso, replay_scope="engine_failure_prefix"
                        ),
                        "both2.json",
                    ),
                ),
                # Broken structural or broken replay fails both
                (
                    "R64-GATE-NEITHER-01-broken-matrix-valid-cov",
                    broken_spec,
                    broken_matrix,
                    _write_coverage(
                        root, mod._sample_authenticated_coverage_report(now_iso), "neither1.json"
                    ),
                ),
                (
                    "R64-GATE-NEITHER-02-broken-matrix-missing-cov",
                    broken_spec,
                    broken_matrix,
                    root / "missing2.json",
                ),
                (
                    "R64-GATE-NEITHER-03-broken-matrix-divergent-cov",
                    broken_spec,
                    broken_matrix,
                    _write_coverage(root, div_cov, "neither3.json"),
                ),
            ]

            for case_id, s_path, m_path, cov_path in named_cases:
                old_pass = (
                    mod.run_checks(spec_path=s_path, matrix_path=m_path, legacy_structural_only=True)[
                        "legacy_structural_verdict"
                    ]
                    == "PASS"
                )
                new_res = mod.run_checks(
                    spec_path=s_path,
                    matrix_path=m_path,
                    coverage_report_path=cov_path,
                    now=now_dt,
                )
                new_pass = new_res["verdict"] == "PASS" and new_res["qualifies_for_section_13"] is True
                if old_pass and not new_pass:
                    buckets["old_only"].append(case_id)
                elif new_pass and not old_pass:
                    buckets["new_only"].append(case_id)
                elif old_pass and new_pass:
                    buckets["both"].append(case_id)
                else:
                    buckets["neither"].append(case_id)

        self.assertEqual(len(buckets["old_only"]), 3, buckets)
        self.assertEqual(len(buckets["new_only"]), 0, buckets)
        self.assertEqual(len(buckets["both"]), 2, buckets)
        self.assertEqual(len(buckets["neither"]), 3, buckets)

    def test_cli_jsonl_out_records_redacted_audit_row(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        with TemporaryDirectory(prefix="bd-2l1k-cli-") as tmp:
            root = Path(tmp)
            cov_path = _write_coverage(
                root,
                mod._sample_authenticated_coverage_report(now_iso, replay_scope="engine_failure_prefix"),
            )
            jsonl_path = root / "audit.jsonl"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_replay_coverage_gate.py"),
                    "--coverage-report",
                    str(cov_path),
                    "--jsonl-out",
                    str(jsonl_path),
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["verdict"], "PASS")
            self.assertTrue(payload["qualifies_for_section_13"])
            lines = jsonl_path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            row = json.loads(lines[0])
            self.assertEqual(row["verdict"], "PASS")
            self.assertTrue(row["qualifies_for_section_13"])
            self.assertEqual(row["distinct_eligible_count"], 1)
            self.assertEqual(row["verified_replays"], 1)
            self.assertEqual(len(row["identity_digests"]), 1)
            self.assertIn("early_security_or_capability_denial", row["inclusion_reasons"])
            self.assertEqual(row["failed_stages"], {})

    def test_replay_incident_success(self) -> None:
        payload = mod.replay_incident("rce")
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["trace_match"])

    def test_self_test_passes(self) -> None:
        self.assertTrue(mod.self_test())


if __name__ == "__main__":
    main()
