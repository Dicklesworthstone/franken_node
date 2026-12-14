"""Unit tests for scripts/verify_cli_json_schema_transitions_e2e.py (bd-reality-20260923-26n9r.68)."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import verify_cli_json_schema_transitions_e2e as mod  # noqa: E402


class TestCliJsonSchemaTransitionsVerifier(unittest.TestCase):
    def test_validate_versioned_envelope_accepts_empty_versioned_trust_list(self) -> None:
        ok, detail = mod.validate_versioned_envelope(
            {
                "schema_version": "franken-node/trust-list-cli/v1",
                "command": "trust.list",
                "count": 0,
                "cards": [],
            },
            "franken-node/trust-list-cli/v1",
            ["command", "count", "cards"],
        )
        self.assertTrue(ok, detail)

    def test_validate_versioned_envelope_rejects_bare_array_absent_and_unknown_version(self) -> None:
        ok_arr, msg_arr = mod.validate_versioned_envelope(
            [], "franken-node/trust-list-cli/v1", ["command", "count", "cards"]
        )
        self.assertFalse(ok_arr)
        self.assertIn("expected JSON object", msg_arr)

        ok_abs, msg_abs = mod.validate_versioned_envelope(
            {"command": "trust.list", "count": 0, "cards": []},
            "franken-node/trust-list-cli/v1",
            ["command", "count", "cards"],
        )
        self.assertFalse(ok_abs)
        self.assertIn("absent or empty", msg_abs)

        ok_unk, msg_unk = mod.validate_versioned_envelope(
            {
                "schema_version": "franken-node/trust-list-cli/v99",
                "command": "trust.list",
                "count": 0,
                "cards": [],
            },
            "franken-node/trust-list-cli/v1",
            ["command", "count", "cards"],
        )
        self.assertFalse(ok_unk)
        self.assertIn("schema mismatch", msg_unk)

    def test_redaction_scrubs_temp_paths_and_timestamps(self) -> None:
        raw = "ran in /tmp/fn-json-e2e-xyz/workspace at 2026-12-14T01:02:03.123456Z"
        redacted = mod.redact_text(raw, workspace_root="/tmp/fn-json-e2e-xyz/workspace")
        self.assertIn("<WORKSPACE>", redacted)
        self.assertIn("<REDACTED_TIMESTAMP>", redacted)
        self.assertNotIn("/tmp/fn-json-e2e-xyz", redacted)
        self.assertNotIn("2026-12-14T01:02:03", redacted)

    def test_readme_doctor_jq_contract_passes_on_repo_readme(self) -> None:
        readme_text = (ROOT / "README.md").read_text(encoding="utf-8")
        ok, detail = mod.check_readme_doctor_jq_contract(readme_text)
        self.assertTrue(ok, detail)

    def test_readme_doctor_jq_contract_rejects_stale_recommendations_key(self) -> None:
        bad = "franken-node doctor --verbose --json | jq '.status, .resources.free_disk_human, .recommendations[].description'\n"
        ok, detail = mod.check_readme_doctor_jq_contract(bad)
        self.assertFalse(ok)
        self.assertIn(".recommendations[].description", detail)

    def test_canonical_digest_is_order_independent(self) -> None:
        d1 = mod.canonical_digest({"b": 2, "a": 1})
        d2 = mod.canonical_digest({"a": 1, "b": 2})
        self.assertEqual(d1, d2)
        self.assertTrue(d1.startswith("sha256:"))
        self.assertEqual(len(d1), 7 + 64)

    def test_missing_binary_fails_closed(self) -> None:
        res = mod.run_e2e(ROOT / "target" / "debug" / "definitely-does-not-exist")
        self.assertEqual(res["verdict"], "FAIL")
        self.assertIn("binary not found", json.dumps(res))


if __name__ == "__main__":
    unittest.main()
