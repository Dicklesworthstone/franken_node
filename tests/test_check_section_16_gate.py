"""Unit tests for scripts/check_section_16_gate.py (bd-unkm)."""

from __future__ import annotations

import importlib.util
import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_section_16_gate",
    ROOT / "scripts" / "check_section_16_gate.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestConstants(TestCase):
    def test_ids(self) -> None:
        self.assertEqual(mod.BEAD_ID, "bd-unkm")
        self.assertEqual(mod.SECTION, "16")

    def test_entry_count(self) -> None:
        self.assertEqual(len(mod.SECTION_ENTRIES), 8)
        bead_ids = [entry.bead for entry in mod.SECTION_ENTRIES]
        self.assertIn("bd-f955", bead_ids)
        self.assertIn("bd-33u2", bead_ids)


class TestHelpers(TestCase):
    def test_parse_unittest_counts_ok(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 9 tests in 0.01s\n\nOK")
        self.assertEqual(ran, 9)
        self.assertEqual(failed, 0)

    def test_parse_unittest_counts_failed(self) -> None:
        ran, failed = mod.parse_unittest_counts("Ran 5 tests\nFAILED (failures=2, errors=1)")
        self.assertEqual(ran, 5)
        self.assertEqual(failed, 3)

    def test_evidence_passed_variants(self) -> None:
        self.assertTrue(mod.evidence_passed({"verdict": "PASS"}))
        self.assertTrue(mod.evidence_passed({"status": "completed_with_baseline_workspace_failures"}))
        self.assertTrue(
            mod.evidence_passed(
                {
                    "checks": [
                        {"status": "PASS"},
                        {"status": "FAIL_BASELINE"},
                    ]
                }
            )
        )
        self.assertFalse(mod.evidence_passed({"verdict": "FAIL"}))

    def test_publication_checklist_shape(self) -> None:
        evidence = {
            "bd-1sgr": mod._read_json(ROOT / "artifacts" / "section_16" / "bd-1sgr" / "verification_evidence.json"),
            "bd-e5cz": mod._read_json(ROOT / "artifacts" / "section_16" / "bd-e5cz" / "verification_evidence.json"),
            "bd-3id1": mod._read_json(ROOT / "artifacts" / "section_16" / "bd-3id1" / "verification_evidence.json"),
            "bd-2ad0": mod._read_json(ROOT / "artifacts" / "section_16" / "bd-2ad0" / "verification_evidence.json"),
            "bd-nbh7": mod._read_json(ROOT / "artifacts" / "section_16" / "bd-nbh7" / "verification_evidence.json"),
        }
        checklist = mod._publication_checklist(evidence)
        self.assertEqual(len(checklist), 4)
        ids = {item["id"] for item in checklist}
        reports = next(item for item in checklist if item["id"] == "PUB-16-REPORTS")
        self.assertEqual(reports["source"], "bd-1sgr publishable_report_count")
        self.assertGreaterEqual(reports["measured"], 3)
        self.assertEqual(reports["reproduced"], 0)
        self.assertFalse(any(row["pass"] for row in checklist))
        for item in checklist:
            if item["id"] != "PUB-16-REPORTS":
                self.assertEqual(item["measured"], 0, item)
        self.assertEqual(
            ids,
            {
                "PUB-16-REPORTS",
                "PUB-16-REPLICATIONS",
                "PUB-16-REDTEAM",
                "PUB-16-DATASET-DOI",
            },
        )


class TestPublicationRecords(TestCase):
    def test_replication_count_comes_from_recomputed_measurements(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod.replications.write_sample_evidence(root)
            payload = mod.replications.sample_report()
            for idx, count in enumerate([2, 1, 1]):
                path = root / f"report-{idx}.json"
                if idx == 1:
                    claims = payload["replications"][0]["claim_results"]
                    claims["migration_velocity_3x"]["measured_value"] = "1.00x"
                if idx == 2:
                    payload["replications"].reverse()
                path.write_text(json.dumps(payload), encoding="utf-8")
                rows = mod._publication_checklist({}, path)
                item = next(row for row in rows if row["id"] == "PUB-16-REPLICATIONS")
                self.assertEqual(item["core_count"], count)
                self.assertEqual(item["core_verdict"] == "PASS", count == 2)
                self.assertEqual(item["measured"], 0)
                self.assertFalse(item["pass"])

    def test_signed_campaigns_are_bound_to_the_same_inputs_in_both_sections(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from scripts import check_section_13_gate as section13

        gate = mod.replications
        entry = next(item for item in section13.SECTION_ENTRIES if item.bead == "bd-whxp")
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            gate.write_sample_evidence(root)
            payload = gate.sample_report()
            payload["publication_version"] = gate.PUBLICATION_VERSION
            payload["baseline_uri"] = "baseline.json"
            baseline = {"source_commit": payload["replications"][0]["source_commit"],
                        "published_at_utc": "2026-02-01T00:00:00Z", "claims": {}}
            values = {"compatibility_corpus_95pct": "96%", "hardened_latency_ratio": "1x",
                      "replay_coverage_100pct": "100%", "migration_velocity_3x": "3.30x",
                      "compromise_reduction_10x": "11.5x"}

            def put(path, data):
                raw = json.dumps(data, sort_keys=True).encode()
                (root / path).write_bytes(raw)
                return hashlib.sha256(raw).hexdigest()

            for name, value in values.items():
                filename = name + ".input"
                baseline["claims"][name] = {
                    "measured_value": value, "input_uri": filename, "input_sha256": put(filename, [name]),
                }
            trust = {"baseline_sha256": put("baseline.json", baseline), "evaluators": {}}
            keys = {}

            def sign(row):
                unsigned = {k: v for k, v in row.items() if k != "signature_hex"}
                message = b"franken-node/independent-replication/v2\0" + json.dumps(
                    unsigned, sort_keys=True, separators=(",", ":")
                ).encode()
                row["signature_hex"] = keys[row["organization"]].sign(message).hex()

            parties = payload["replications"][:2]
            for row in parties:
                key = Ed25519PrivateKey.generate()
                keys[row["organization"]] = key
                public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
                trust["evaluators"][row["evaluator_hash"]] = {
                    "organization": row["organization"], "public_key_hex": public.hex(),
                }
                row["baseline_sha256"] = trust["baseline_sha256"]
                row["methodology"] = "Repeat published workloads under hardening"
                row["source_sha256"] = hashlib.sha256((root / row["source_url"]).read_bytes()).hexdigest()
                for claim, target in baseline["claims"].items():
                    filename = row["replication_id"] + "-" + claim
                    result = row["claim_results"].setdefault(claim, {
                        "evidence_uri": filename, "measured_value": target["measured_value"], "pass": True,
                    })
                    result["input_sha256"] = target["input_sha256"]
                    result["evidence_sha256"] = put(result["evidence_uri"], [
                        row["replication_id"], claim, result["measured_value"],
                    ])
                sign(row)

            def check(expected):
                put("trust.json", trust)
                put("report.json", payload)
                path, anchor = root / "report.json", root / "trust.json"
                result = gate.run_checks(report_path=path, trust_path=anchor, require_publication=True)
                self.assertEqual(result["publication"]["verified"], expected, result)
                self.assertEqual(result["verdict"] == "PASS", expected == 2)
                target = section13.extract_quantitative_target(entry, result, {})
                self.assertEqual(target["measured"], expected)
                self.assertEqual(target["pass"], expected == 2)
                rows = mod._publication_checklist({}, path, anchor)
                item = next(row for row in rows if row["id"] == "PUB-16-REPLICATIONS")
                self.assertEqual(item["measured"], expected)
                self.assertEqual(item["pass"], expected == 2)

            check(2)
            payload["replications"].reverse()
            check(2)
            row = parties[0]
            row["methodology"] += " changed"
            check(1)  # changed after signing
            sign(row)
            check(2)
            latency = row["claim_results"]["hardened_latency_ratio"]
            for value, expected in [("1.10x", 2), ("1.10001x", 1), ("0.89999x", 1), ("1x", 2)]:
                with self.subTest(latency=value):
                    latency["measured_value"] = value
                    latency["evidence_sha256"] = put(latency["evidence_uri"], [row["replication_id"], value])
                    sign(row)
                    check(expected)
            compatibility = row["claim_results"]["compatibility_corpus_95pct"]
            compatibility["measured_value"] = "94.99%"
            sign(row)
            check(1)
            compatibility["measured_value"] = "96%"
            sign(row)
            check(2)
            first = trust["evaluators"][row["evaluator_hash"]]
            first["revoked"] = True
            check(1)
            first["revoked"] = False
            put(latency["evidence_uri"], ["altered"])
            check(1)
            put("migration_velocity_3x.input", ["altered"])
            check(0)

    def test_reviews_and_datasets_require_distinct_linked_records(self) -> None:
        with TemporaryDirectory() as tmp:
            self.addCleanup(setattr, mod, "ROOT", mod.ROOT)
            mod.ROOT = Path(tmp).resolve()

            def write(name, body):
                path = mod.ROOT / name
                data = json.dumps(body).encode()
                path.write_bytes(data)
                return str(path.relative_to(mod.ROOT)), hashlib.sha256(data).hexdigest()

            reviews = []
            timestamp = "2026-02-20T08:05:00Z"
            for idx in range(2):
                artifact, digest = write(f"evaluation-{idx}", {"id": idx})
                review, review_hash = write(f"review-{idx}", {"reviewed": digest})
                reviews.append(dict(engagement_id=str(idx), evaluator=f"Party {idx}", independent=True,
                                    status="completed", completed_at=timestamp, artifact=artifact,
                                    content_hash=digest, disclosed_funding_conflict=False,
                                    external_review=review, review_sha256=review_hash))
            payload = {"verdict": "PASS", "engagements": reviews}
            self.assertEqual(mod._publication_records(payload, "engagements"), 2)
            reviews[1]["withdrawn"] = True
            self.assertEqual(mod._publication_records(payload, "engagements"), 1)
            reviews[1] = dict(reviews[0], engagement_id="copy", evaluator="renamed")
            self.assertLess(mod._publication_records(payload, "engagements"), 2)

            dataset, sha = write("data", {"records": [1, 2]})
            doi = "10.0000/fixture"
            metadata, _ = write("metadata", dict(doi=doi, version="v1", sha256=sha, withdrawn=False))
            row = dict(dataset_id="fixture", published_at=timestamp, artifact=dataset, content_hash=sha,
                       schema_version="v1", doi=doi, doi_metadata=metadata, provenance={"source_system": "test"})
            payload = {"verdict": "PASS", "datasets": [row]}
            self.assertEqual(mod._publication_records(payload, "datasets"), 1)
            for field, value in [("doi", "10.0000/different"), ("schema_version", "v2"),
                                 ("content_hash", "0" * 64), ("withdrawn", True), ("provenance", {})]:
                with self.subTest(field=field):
                    payload["datasets"] = [dict(row, **{field: value})]
                    self.assertEqual(mod._publication_records(payload, "datasets"), 0)


class TestReportAssembly(TestCase):
    def test_build_report_no_execution(self) -> None:
        report = mod.build_report(execute=False, write_outputs=False)
        self.assertEqual(report["bead_id"], "bd-unkm")
        self.assertEqual(report["section"], "16")
        self.assertEqual(report["beads_expected"], 8)
        self.assertEqual(len(report["per_bead_results"]), 8)
        self.assertEqual(len(report["publication_checklist"]), 4)
        self.assertIn(report["verdict"], ("PASS", "FAIL"))

    def test_report_json_serializable(self) -> None:
        report = mod.build_report(execute=False, write_outputs=False)
        blob = json.dumps(report, indent=2)
        parsed = json.loads(blob)
        self.assertEqual(parsed["bead_id"], "bd-unkm")

    def test_self_test(self) -> None:
        ok, checks = mod.self_test()
        self.assertTrue(ok)
        self.assertGreaterEqual(len(checks), 3)


if __name__ == "__main__":
    main()
