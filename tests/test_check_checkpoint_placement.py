"""Unit tests for scripts/check_checkpoint_placement.py."""

from __future__ import annotations

import json
import unittest

from scripts.check_checkpoint_placement import (
    _check_evidence_fields,
    _contains_all,
    _has_checkpoint_write_mask,
    run_checks,
    self_test,
)


class CheckCheckpointPlacementTests(unittest.TestCase):
    def test_contains_all_passes_when_tokens_present(self) -> None:
        ok, missing = _contains_all("alpha beta gamma", ["alpha", "gamma"])
        self.assertTrue(ok)
        self.assertEqual(missing, [])

    def test_contains_all_reports_missing(self) -> None:
        ok, missing = _contains_all("alpha beta", ["alpha", "delta"])
        self.assertFalse(ok)
        self.assertEqual(missing, ["delta"])

    def test_checkpoint_write_mask_accepts_policy_and_rejects_unmasked(self) -> None:
        self.assertTrue(
            _has_checkpoint_write_mask(
                'let policy = MaskPolicy::new(Duration::from_millis(250), "checkpoint-write");\n'
                'bounded_mask_with_policy(Some(cx), cancellation, "checkpoint_write", &policy, f)'
            )
        )
        self.assertTrue(
            _has_checkpoint_write_mask('bounded_mask(cx, cancellation, "checkpoint_write", f)')
        )
        self.assertFalse(_has_checkpoint_write_mask("self.backend.save(record.clone())"))
        self.assertFalse(_has_checkpoint_write_mask('bounded_mask_with_policy(Some(cx), cancellation, "other_op", &p, f)'))

    def test_repo_run_checks_passes(self) -> None:
        ok, payload = run_checks()
        self.assertTrue(ok, payload)
        self.assertEqual(payload["summary"]["passed"], payload["summary"]["total"])

    def test_check_evidence_fields_validates_metrics(self) -> None:
        ok, missing = _check_evidence_fields(
            {
                "verification_metrics": {
                    "checkpoints_written": 1,
                    "checkpoints_resumed_from": 1,
                    "checkpoint_contract_violations": 0,
                    "hash_chain_verifications_passed": 1,
                    "avg_iterations_between_checkpoints": 100,
                }
            }
        )
        self.assertTrue(ok)
        self.assertEqual(missing, [])

    def test_self_test_returns_passing_payload(self) -> None:
        ok, payload = self_test()
        self.assertTrue(ok)
        self.assertEqual(payload["self_test"], "passed")
        json.dumps(payload)


if __name__ == "__main__":
    unittest.main()
