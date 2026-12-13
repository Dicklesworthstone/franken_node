"""Unit tests for scripts/check_independent_replications_gate.py."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_independent_replications_gate",
    ROOT / "scripts" / "check_independent_replications_gate.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def _spec_text() -> str:
    return "\n".join(
        [
            "# test contract",
            "INV-IRG-MIN-REPLICATIONS",
            "INV-IRG-REQUIRED-CLAIMS",
            "INV-IRG-INDEPENDENCE",
            "INV-IRG-CONFLICT-DISCLOSURE",
            "INV-IRG-EVIDENCE-LINKS",
            "INV-IRG-DETERMINISM",
            "INV-IRG-ADVERSARIAL",
            *sorted(mod.REQUIRED_EVENT_CODES),
        ]
    )


class TestIndependentReplicationsGate(TestCase):
    def test_deviation_is_exact_and_zero_does_not_disable_comparison(self) -> None:
        for observed, baseline, accepted in [
            ("0x", "0x", True),
            ("0.00000000001x", "0x", False),
            ("3.30x", "3x", True),
            ("3.300000000000000000000000000001x", "3x", False),
            ("9x", "10x", True),
            ("8.99999999999999999999999999999x", "10x", False),
        ]:
            with self.subTest(observed=observed):
                self.assertIs(mod._within_tolerance(observed, baseline), accepted)
        self.assertIs(mod._meets_target("hardened_latency_ratio", "0x"), False)
        self.assertIsNone(mod._meets_target("compatibility_corpus_95pct", "1.0x"))

    def test_numeric_claims_and_units_decide_the_result(self) -> None:
        cases = [
            ("migration_velocity_3x", "3x", True),
            ("migration_velocity_3x", "2.99999999999999999999999999x", False),
            ("migration_velocity_3x", "1.00x", False),
            ("migration_velocity_3x", "unknown", False),
            ("migration_velocity_3x", "300%", False),
            ("compromise_reduction_10x", "10.000x", True),
            ("compromise_reduction_10x", "2x", False),
            ("compromise_reduction_10x", "NaNx", False),
            ("compromise_reduction_10x", "1e2x", False),
            ("replay_coverage_100pct", "100.0%", True),
            ("replay_coverage_100pct", "80%", False),
            ("replay_coverage_100pct", "100.01%", False),
            ("replay_coverage_100pct", 100, False),
        ]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod.write_sample_evidence(root)
            for idx, (claim, value, passes) in enumerate(cases):
                with self.subTest(claim=claim, value=value):
                    payload = mod.sample_report()
                    payload["replications"][0]["claim_results"][claim]["measured_value"] = value
                    report = root / f"case-{idx}.json"
                    report.write_text(json.dumps(payload), encoding="utf-8")
                    result = mod.run_checks(report_path=report)
                    self.assertEqual(result["verdict"], "PASS" if passes else "FAIL")
                    self.assertEqual(result["computed"]["independent_replications_passing"], 2 if passes else 1)

    def test_unavailable_or_withdrawn_evidence_cannot_be_counted(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod.write_sample_evidence(root)
            for case in ("unknown_url", "withdrawn", "withdrawn_claim", "invalid_time", "missing_source"):
                with self.subTest(case=case):
                    payload = mod.sample_report()
                    row = payload["replications"][0]
                    claim = row["claim_results"]["migration_velocity_3x"]
                    if case == "unknown_url":
                        claim["evidence_uri"] = "https://unverified.invalidity/measurement.json"
                    elif case == "withdrawn":
                        row["withdrawn"] = True
                    elif case == "withdrawn_claim":
                        claim["withdrawn"] = True
                    elif case == "invalid_time":
                        row["executed_at_utc"] = "2026-01-02"
                    else:
                        row["source_url"] = ""
                    path = root / f"{case}.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    result = mod.run_checks(report_path=path)
                    self.assertEqual(result["verdict"], "FAIL")
                    self.assertEqual(result["computed"]["independent_replications_passing"], 1)

    def test_copied_evidence_fails_in_either_order(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod.write_sample_evidence(root)
            payload = mod.sample_report()
            first, second, _ = payload["replications"]
            original = root / first["claim_results"]["migration_velocity_3x"]["evidence_uri"]
            (root / "renamed.json").write_bytes(original.read_bytes())
            second["claim_results"]["migration_velocity_3x"]["evidence_uri"] = "renamed.json"
            for idx in range(2):
                payload["replications"].reverse()
                path = root / f"order-{idx}.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                result = mod.run_checks(report_path=path)
                self.assertEqual(result["verdict"], "FAIL")
                self.assertEqual(result["computed"]["independent_replications_passing"], 1)
                self.assertTrue(any("reuses independent" in c["detail"] for c in result["checks"]))

    def test_perturbation_demotes_real_passes_to_one_below_minimum(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod.write_sample_evidence(root)
            payload = mod.sample_report()
            rows = payload["replications"]
            for idx in range(3):
                row = copy.deepcopy(rows[0])
                row.update(organization=f"Group {idx}", replication_id=f"new-{idx}",
                           evaluator_hash=hashlib.sha256(str(idx).encode()).hexdigest())
                for claim, result in row["claim_results"].items():
                    ref = f"{idx}-{claim}.json"
                    result["evidence_uri"] = ref
                    (root / ref).write_text(json.dumps({"party": idx, "claim": claim}), encoding="utf-8")
                rows.append(row)
            # The first party recorded an honest loss. It must not be used
            # to simulate removing a passing party.
            rows[0]["claim_results"]["migration_velocity_3x"].update({"pass": False, "measured_value": "2x"})
            payload["summary"].update(replication_count=6, independent_replication_count=5,
                                      independent_replications_passing=4)
            for minimum in (2, 3, 4):
                payload["required_minimum_replications"] = minimum
                report = root / f"minimum-{minimum}.json"
                report.write_text(json.dumps(payload), encoding="utf-8")
                result = mod.run_checks(report_path=report)
                self.assertEqual(result["verdict"], "PASS", result["checks"])
                check = next(c for c in result["checks"] if c["check"].startswith("adversarial"))
                self.assertIn(f"perturbed={minimum - 1}", check["detail"])

    def test_repo_report_fails_honestly_with_zero_replications(self) -> None:
        # The committed report honestly records 0 submitted independent
        # replications (after purging fabricated example.org placeholders under
        # bd-reality-20260923-26n9r.50) and fails closed on the >=2 threshold.
        result = mod.run_checks()
        self.assertEqual(result["bead_id"], "bd-whxp")
        self.assertEqual(result["verdict"], "FAIL")
        self.assertEqual(result["computed"]["independent_replications_passing"], 0)
        threshold = next(
            check
            for check in result["checks"]
            if check["check"] == ">=2 independent passing replications"
        )
        self.assertFalse(threshold["pass"])
        self.assertIn("independent_passing=0 required=2", threshold["detail"])

    def test_placeholder_evidence_host_fails(self) -> None:
        for host in ("example.org", "replicator.example"):
            with TemporaryDirectory(prefix="bd-whxp-test-") as tmp:
                root = Path(tmp)
                spec_path = root / "spec.md"
                report_path = root / "report.json"
                spec_path.write_text(_spec_text(), encoding="utf-8")
                mod.write_sample_evidence(root)
                payload = mod.sample_report()
                for replication in payload["replications"]:
                    replication["source_url"] = f"https://{host}/report"
                report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

                result = mod.run_checks(spec_path=spec_path, report_path=report_path)

            self.assertEqual(result["verdict"], "FAIL")
            schema = next(
                check
                for check in result["checks"]
                if check["check"] == "replication schema and claim result completeness"
            )
            self.assertFalse(schema["pass"])
            self.assertIn(f"placeholder host {host}", schema["detail"])

    def test_missing_relative_evidence_file_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-whxp-test-") as tmp:
            root = Path(tmp)
            spec_path = root / "spec.md"
            report_path = root / "report.json"
            spec_path.write_text(_spec_text(), encoding="utf-8")
            # No evidence files written beside the report.
            report_path.write_text(json.dumps(mod.sample_report(), indent=2), encoding="utf-8")

            result = mod.run_checks(spec_path=spec_path, report_path=report_path)

        self.assertEqual(result["verdict"], "FAIL")

    def test_insufficient_independent_replications_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-whxp-test-") as tmp:
            root = Path(tmp)
            spec_path = root / "spec.md"
            report_path = root / "report.json"

            spec_path.write_text(_spec_text(), encoding="utf-8")
            mod.write_sample_evidence(root)
            payload = mod.sample_report()
            payload["replications"][1]["independent"] = False
            payload["summary"]["independent_replication_count"] = 1
            payload["summary"]["independent_replications_passing"] = 1
            payload["summary"]["verdict"] = "FAIL"
            report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            result = mod.run_checks(spec_path=spec_path, report_path=report_path)

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == ">=2 independent passing replications"
                and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_duplicate_independent_org_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-whxp-test-") as tmp:
            root = Path(tmp)
            spec_path = root / "spec.md"
            report_path = root / "report.json"

            spec_path.write_text(_spec_text(), encoding="utf-8")
            mod.write_sample_evidence(root)
            payload = mod.sample_report()
            payload["replications"][1]["organization"] = payload["replications"][0]["organization"]
            report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            result = mod.run_checks(spec_path=spec_path, report_path=report_path)

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == "independent organizations unique"
                and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_claim_failure_in_independent_replication_fails(self) -> None:
        with TemporaryDirectory(prefix="bd-whxp-test-") as tmp:
            root = Path(tmp)
            spec_path = root / "spec.md"
            report_path = root / "report.json"

            spec_path.write_text(_spec_text(), encoding="utf-8")
            mod.write_sample_evidence(root)
            payload = mod.sample_report()
            payload["replications"][0]["claim_results"]["compromise_reduction_10x"]["pass"] = False
            payload["summary"]["independent_replications_passing"] = 1
            payload["summary"]["verdict"] = "FAIL"
            report_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            result = mod.run_checks(spec_path=spec_path, report_path=report_path)

        self.assertEqual(result["verdict"], "FAIL")
        self.assertTrue(
            any(
                check["check"] == ">=2 independent passing replications"
                and not check["pass"]
                for check in result["checks"]
            )
        )

    def test_self_test_passes(self) -> None:
        self.assertTrue(mod.self_test())


if __name__ == "__main__":
    main()
