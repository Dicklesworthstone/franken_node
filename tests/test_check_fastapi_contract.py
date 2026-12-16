"""Unit tests for scripts/check_fastapi_contract.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main

ROOT = Path(__file__).resolve().parent.parent

spec = importlib.util.spec_from_file_location(
    "check_fastapi_contract",
    ROOT / "scripts" / "check_fastapi_contract.py",
)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


class TestFixturePaths(TestCase):
    def test_contract_and_checklist_exist(self) -> None:
        self.assertTrue(mod.CONTRACT_PATH.is_file())
        self.assertTrue(mod.CHECKLIST_PATH.is_file())
        self.assertTrue(mod.ERROR_REGISTRY_PATH.is_file())

    def test_required_event_codes_declared(self) -> None:
        self.assertIn("FASTAPI_CONTRACT_LOADED", mod.REQUIRED_EVENT_CODES)
        self.assertIn("FASTAPI_ENDPOINT_UNMAPPED", mod.REQUIRED_EVENT_CODES)
        self.assertIn("FASTAPI_ERROR_MAPPING_INCOMPLETE", mod.REQUIRED_EVENT_CODES)
        self.assertIn("FASTAPI_AUTH_UNDEFINED", mod.REQUIRED_EVENT_CODES)


class TestDiscovery(TestCase):
    def test_extract_registry_error_codes(self) -> None:
        codes = mod.extract_registry_error_codes(mod.ERROR_REGISTRY_PATH)
        self.assertIn("FRANKEN_PROTOCOL_AUTH_TIMEOUT", codes)
        self.assertGreaterEqual(len(codes), 5)

    def test_only_complete_production_tokens_with_digits_are_codes(self) -> None:
        source = '''
        /// "FRANKEN_PROTOCOL_DOC"
        /* "FRANKEN_EGRESS_COMMENT" /* nested */ */
        fn parser() { let prefix = "FRANKEN_"; }
        #[cfg(test)] mod tests { const BAD: &str = "FRANKEN_CONNECTOR__BROKEN"; }
        #[test] fn negative() { let s = "FRANKEN_PROTOCOL_EXAMPLE"; }
        fn product() {
            let _ = "FRANKEN_PROTOCOL_TIMEOUT_2";
            let _ = r#"FRANKEN_SUPPLY_CHAIN_V3"#;
        }
        '''
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "registry.rs"
            path.write_text(source, encoding="utf-8")
            self.assertEqual(
                mod.extract_registry_error_codes(path),
                {"FRANKEN_PROTOCOL_TIMEOUT_2", "FRANKEN_SUPPLY_CHAIN_V3"},
            )

    def test_duplicate_and_malformed_production_codes_fail(self) -> None:
        for token in ("FRANKEN_PROTOCOL_FOO", "FRANKEN_CONNECTOR__BROKEN", "FRANKEN_PROTOCOL_A-2"):
            with self.subTest(token=token), self.assertRaises(ValueError):
                mod._codes_in_source(f'let rows = ["FRANKEN_PROTOCOL_FOO", "{token}"];')

    def test_only_explicit_http_status_arms_count(self) -> None:
        source = mod.HTTP_ERROR_PATH.read_text(encoding="utf-8")
        for code, expected in {
            "FRANKEN_CAPABILITY_NOT_AVAILABLE": 503,
            "FRANKEN_CAPABILITY_NOT_FOUND": 404,
            "FRANKEN_CONNECTOR_LEASE_EXPIRED": 409,
            "FRANKEN_EGRESS_TIMEOUT": 504,
            "FRANKEN_PROTOCOL_AUTH_FAILED": 401,
            "FRANKEN_PROTOCOL_AUTH_TIMEOUT": 504,
            "FRANKEN_PROTOCOL_SEQUENCE_REGRESS": 409,
            "FRANKEN_RUNTIME_INIT": 500,
            "FRANKEN_SECURITY_KEY_COMPROMISED": 503,
        }.items():
            with self.subTest(code=code):
                self.assertEqual(mod._frozen_statuses(source)[code], expected)
        with self.assertRaises(ValueError):
            mod._frozen_statuses('fn fallback() { "FRANKEN_PROTOCOL_AUTH_FAILED" => Some(401) }')


class TestVerification(TestCase):
    def test_run_checks_passes(self) -> None:
        ok, report = mod.run_checks()
        self.assertTrue(ok)
        self.assertEqual(report["bead_id"], "bd-3ndj")
        self.assertFalse(report["errors"])
        self.assertEqual(report["mapped_endpoint_count"], 26)
        self.assertEqual(report["registry_error_code_count"], 9)
        self.assertEqual(report["mapped_error_code_count"], 9)

    def test_rejects_contract_drift_and_invalid_json_types(self) -> None:
        cases = [
            (("error_mapping", 0, "http_status"), 502, "differs from production"),
            (("error_mapping", 0, "http_status"), 200, "4xx or 5xx"),
            (("error_mapping", 0, "http_status"), True, "4xx or 5xx"),
            (("error_mapping", 0, "response_schema"), None, "response_schema"),
            (("error_mapping", 0, "franken_node_error_code"), "FRANKEN_PROTOCOL_A", "unregistered"),
            (("error_mapping", 0, "franken_node_error_code"), "FRANKEN_RUNTIME_INIT", "duplicate"),
            (("lifecycle_policy", "min_deprecation_days"), 89, "at least 90"),
            (("lifecycle_policy", "min_deprecation_days"), True, "at least 90"),
            (("lifecycle_policy", "states"), [{}], "states"),
            (("lifecycle_policy", "forbidden_transitions"), [], "stable->removed"),
            (("endpoint_groups", 0, "auth_method"), " ", "auth_method is required"),
            (("endpoint_groups", 1, "group_name"), "operator", "duplicate"),
            (("endpoint_groups", 0, "endpoints", 0, "endpoint"), "GET /v1/made-up", "base endpoint"),
            (("endpoint_groups", 0, "endpoints", 0, "auth_method"), "None", "auth_method"),
            (("endpoint_groups", 0, "endpoints", 1, "policy_hook"), "other", "health policy"),
            (("endpoint_groups", 2, "endpoints", 4, "lifecycle"), "stable", "experimental"),
            (("endpoint_groups", 1, "endpoints"), [None], "endpoint must be an object"),
            (("checklist", 0, "status"), "waived", "invalid status"),
            (("checklist", 0, "requirement"), "other", "missing checklist requirement"),
            (("observability_requirements", "opentelemetry", "required"), 1, "named exporter"),
            (("rate_limiting", "fleet_control_fail_closed"), False, "fail closed"),
            (("event_codes",), None, "missing required event codes"),
        ]
        with TemporaryDirectory() as tmp:
            for idx, (path, value, reason) in enumerate(cases):
                with self.subTest(path=path, value=value):
                    checklist = json.loads(mod.CHECKLIST_PATH.read_text(encoding="utf-8"))
                    cursor = checklist
                    for field in path[:-1]:
                        cursor = cursor[field]
                    cursor[path[-1]] = value
                    artifact = Path(tmp) / f"case-{idx}.json"
                    artifact.write_text(json.dumps(checklist), encoding="utf-8")
                    ok, report = mod.run_checks(checklist_path=artifact)
                    self.assertFalse(ok)
                    self.assertTrue(any(reason in e for e in report["errors"]), report)

    def test_catalog_must_be_frozen_complete_and_unambiguous(self) -> None:
        with TemporaryDirectory() as tmp:
            for change in ("duplicate", "missing", "thawed", "no-title", "missing-delay"):
                with self.subTest(change=change):
                    catalog = json.loads(mod.CATALOG_PATH.read_text(encoding="utf-8"))
                    rows = catalog["error_codes"]
                    if change == "duplicate":
                        rows.append(rows[0])
                    elif change == "missing":
                        rows.pop()
                    elif change == "thawed":
                        rows[0]["frozen"] = False
                    elif change == "no-title":
                        rows[0]["description"] = "  "
                    else:
                        rows[0]["retry_after_ms"] = None
                    artifact = Path(tmp) / f"{change}.json"
                    artifact.write_text(json.dumps(catalog), encoding="utf-8")
                    ok, report = mod.run_checks(catalog_path=artifact)
                    self.assertFalse(ok)
                    self.assertTrue(report["errors"])

    def test_self_test_passes(self) -> None:
        ok, payload = mod.self_test()
        self.assertTrue(ok)
        self.assertEqual(payload["self_test"], "passed")

    def test_pending_checklist_item_is_rejected(self) -> None:
        checklist = json.loads(mod.CHECKLIST_PATH.read_text(encoding="utf-8"))
        checklist["checklist"][0]["status"] = "pending"

        with TemporaryDirectory(prefix="fastapi-contract-test-") as tmp:
            tmp_path = Path(tmp)
            checklist_path = tmp_path / "checklist.json"
            checklist_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")

            ok, report = mod.run_checks(
                checklist_path=checklist_path,
                contract_path=mod.CONTRACT_PATH,
                registry_path=mod.ERROR_REGISTRY_PATH,
            )

        self.assertFalse(ok)
        self.assertTrue(any("pending checklist requirements" in err for err in report["errors"]))

    def test_missing_error_mapping_is_rejected(self) -> None:
        checklist = json.loads(mod.CHECKLIST_PATH.read_text(encoding="utf-8"))
        checklist["error_mapping"] = checklist["error_mapping"][1:]

        with TemporaryDirectory(prefix="fastapi-contract-test-") as tmp:
            tmp_path = Path(tmp)
            checklist_path = tmp_path / "checklist.json"
            checklist_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")

            ok, report = mod.run_checks(
                checklist_path=checklist_path,
                contract_path=mod.CONTRACT_PATH,
                registry_path=mod.ERROR_REGISTRY_PATH,
            )

        self.assertFalse(ok)
        self.assertTrue(any("missing HTTP mapping" in err for err in report["errors"]))

    def test_missing_auth_method_is_rejected(self) -> None:
        checklist = json.loads(mod.CHECKLIST_PATH.read_text(encoding="utf-8"))
        checklist["endpoint_groups"][0]["auth_method"] = ""

        with TemporaryDirectory(prefix="fastapi-contract-test-") as tmp:
            tmp_path = Path(tmp)
            checklist_path = tmp_path / "checklist.json"
            checklist_path.write_text(json.dumps(checklist, indent=2), encoding="utf-8")

            ok, report = mod.run_checks(
                checklist_path=checklist_path,
                contract_path=mod.CONTRACT_PATH,
                registry_path=mod.ERROR_REGISTRY_PATH,
            )

        self.assertFalse(ok)
        self.assertTrue(any("auth_method is required" in err for err in report["errors"]))


if __name__ == "__main__":
    main()
