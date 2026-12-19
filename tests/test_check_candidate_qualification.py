"""Tests for scripts/check_candidate_qualification.py (bd-reality-20260923-26n9r.90)."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_candidate_qualification.py"
S13_SCRIPT = ROOT / "scripts" / "check_section_13_gate.py"
ORACLE_SCRIPT = ROOT / "scripts" / "check_oracle_close_condition.py"

spec = importlib.util.spec_from_file_location("check_cq", SCRIPT)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

oracle_spec = importlib.util.spec_from_file_location("check_oracle_cc_90", ORACLE_SCRIPT)
assert oracle_spec is not None and oracle_spec.loader is not None
oracle_mod = importlib.util.module_from_spec(oracle_spec)
oracle_spec.loader.exec_module(oracle_mod)
from scripts import run_test262_slice as runner

FIXED_NOW = dt.datetime(2026, 12, 13, 18, 0, 0, tzinfo=dt.timezone.utc)
FRESH_TS = "2026-12-13T12:00:00Z"
STALE_TS = "2026-10-01T00:00:00Z"
TARGET_BIN_SHA = "sha256:" + ("a" * 64)
PRIOR_BIN_SHA = "sha256:" + ("b" * 64)
CORPUS_DIGEST = "sha256:" + ("c" * 64)
PROD_COMMIT = "1" * 40
ENG_COMMIT = "2" * 40
OTHER_COMMIT = "3" * 40

TARGET_CANDIDATE = {
    "path_label": "candidate",
    "version": "0.2.0",
    "product_commit": PROD_COMMIT,
    "engine_commit": ENG_COMMIT,
    "binary_sha256": TARGET_BIN_SHA,
    "corpus_digest": CORPUS_DIGEST,
    "profile": "strict",
    "build_features": ["default", "engine"],
    "mode": "dsr_release_candidate",
    "reference_versions": {"node": "v26.3.0", "bun": "1.4.5"},
    "built_at_utc": FRESH_TS,
    "release_sequence": 10,
    "dsr_run_id": "dsr-run-20261213-01",
    "dsr_signer_id": "dsr-signer-ed25519-v1",
}

AUTH_DSR_RECEIPT = {
    "schema_version": "franken-node/dsr-release-receipt/v1",
    "provider": "dsr",
    "run_id": "dsr-run-20261213-01",
    "run_status": "completed",
    "completed_at_utc": FRESH_TS,
    "source_pins": {"franken_node": PROD_COMMIT, "franken_engine": ENG_COMMIT},
    "build": {"binary_sha256": TARGET_BIN_SHA, "profile": "strict", "features": ["default", "engine"]},
    "tamper_evidence": {"signature": {"signer_id": "dsr-signer-ed25519-v1"}},
}


def _matching_join_keys(claim_id: str) -> dict:
    return {
        "claim": claim_id,
        "version": "0.2.0",
        "product_commit": PROD_COMMIT,
        "engine_commit": ENG_COMMIT,
        "binary_sha256": TARGET_BIN_SHA,
        "corpus_digest": CORPUS_DIGEST,
        "profile": "strict",
        "build_features": ["engine", "default"],  # order-insensitive
        "mode": "dsr_release_candidate",
        "reference_versions": {"node": "v26.3.0", "bun": "1.4.5"},
        "window": FRESH_TS,
    }


def _make_complete_passing_rows() -> list[dict]:
    rows = []
    for h in mod.HEADLINE_TARGETS:
        rows.append({
            "row_id": h["headline_id"],
            "claim_id": h["claim_id"],
            "section": h["section"],
            "state": "measured_pass",
            "denominator": 100,
            "evidence_digest": CORPUS_DIGEST,
            "signer_identity": "dsr-signer-ed25519-v1",
            "reason": "verified against target candidate",
            "join_keys": _matching_join_keys(h["claim_id"]),
            "email": "private-should-be-redacted@internal.invalid",
        })
    for sid, cid in [
        ("SECTION_13_GATE", "SECTION-13"),
        ("SECTION_14_GATE", "SECTION-14"),
        ("SECTION_15_GATE", "SECTION-15"),
        ("SECTION_16_GATE", "SECTION-16"),
    ]:
        rows.append({
            "row_id": sid,
            "claim_id": cid,
            "section": cid.split("-")[1],
            "state": "measured_pass",
            "denominator": 10,
            "evidence_digest": CORPUS_DIGEST,
            "signer_identity": "dsr-signer-ed25519-v1",
            "reason": f"{sid} passed",
            "join_keys": _matching_join_keys(cid),
        })
    return rows


def _snapshot(root: Path, *, language=1000, modules=1, failures=0, node_timeouts=0, first_case=None):
    """Supply raw observations to the production publisher, never an H1 row override."""
    log = root / runner.CASE_LOG_REF
    log.parent.mkdir(parents=True)
    with log.open("x", encoding="utf-8") as stream:
        for i in range(language + modules):
            stream.write(json.dumps({
                "test_id": f"language/case-{i}.js",
                "category": "language" if i < language else "module",
                "node_pass": i >= node_timeouts,
                "node_timed_out": i < node_timeouts,
                "franken_pass": i >= failures,
                "franken_detail": "ok" if i >= failures else "unexpected_error:TypeError",
                "franken_exit_code": 0 if i >= failures else 1,
                "franken_timed_out": False,
                **(first_case if i == 0 and first_case else {}),
            }) + "\n")
    total = language + modules
    summary = {
        "schema_version": "franken-node/test262-language-slice/v1",
        "generated_at_utc": FRESH_TS,
        "full_suite_claim_allowed": False,
        "case_log_path": runner.CASE_LOG_REF,
        "case_log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
        "provenance": {
            "franken_node_git_sha": PROD_COMMIT, "franken_engine_commit": ENG_COMMIT,
            "test262_repo": "tc39/test262", "test262_commit": runner.DEFAULT_PINNED_COMMIT,
            "node_version": "v26.3.0", "runtime": "franken-engine", "profile": "balanced",
            "binary_sha256": "a" * 64, "node_sha256": "b" * 64, "engine_pin_source": "binary",
            "health_check_pass": True, "timeout_secs": 5, "frozen_modules": True,
        },
        "selection_policy": {"by_category": {
            "language": {"executed": language, "node_passed": language - node_timeouts,
                         "franken_passed": language - failures},
            "module": {"executed": modules, "node_passed": modules, "franken_passed": modules},
        }},
        "totals": {
            "executed": total, "franken_passed": total - failures, "franken_failed": failures,
            "node_passed": total - node_timeouts, "node_timed_out": node_timeouts,
            "franken_pass_rate_pct": round(100 * (total - failures) / total, 2),
            "franken_timed_out": 0, "franken_panics": 0,
        },
    }
    (root / runner.SUMMARY_REF).write_text(json.dumps(summary))
    return runner.publish_l2_snapshot(root, summary)


def _h1(root: Path, **changes) -> dict:
    target = {**TARGET_CANDIDATE, "mode": "balanced", "profile": "balanced", **changes}
    family = {
        "measured_pass": True, "measured_status": "PASS", "denominator": 1200,
        "raw_input_digest": CORPUS_DIGEST, "mode": "balanced",
        "references": [{"name": "node", "version": "v26.3.0"}, {"name": "bun", "version": "1.4.5"}],
        "candidate": {"version": "0.2.0", "commit": target["product_commit"],
                      "binary_sha256": target["binary_sha256"], "corpus_version": CORPUS_DIGEST},
        "run_window": {"recorded_at_utc": FRESH_TS},
    }
    decision = mod.build_candidate_decision(
        target_candidate=target, dsr_receipt=AUTH_DSR_RECEIPT, now_utc=FIXED_NOW,
        l2_artifacts_dir=root / "artifacts/oracle",
        section_14_report={"measured_families": {"bd-18ie": family}},
        section_13_report={}, section_15_report={}, section_16_report={},
    )
    return next(row for row in decision["joined_rows"] if row["row_id"] == "H1_COMPATIBILITY_95PCT")


def test_h1_checks_both_oracles_and_binds_the_case_log(tmp_path):
    assert _snapshot(tmp_path) == "GREEN"
    row = _h1(tmp_path)
    assert row["state"] == "measured_pass" and row["join_complete"]
    assert row["join_keys"]["engine_commit"] == ENG_COMMIT
    assert _snapshot(tmp_path / "larger", language=1001) == "GREEN"
    assert row["evidence_digest"] != _h1(tmp_path / "larger")["evidence_digest"]
    with (tmp_path / runner.CASE_LOG_REF).open("a") as log:
        log.write("\n")
    rejected = _h1(tmp_path)
    assert rejected["state"] == "failed" and "case_log_sha256" in rejected["reason"]


def test_h1_publisher_and_reader_reject_rehashed_pass_on_process_failure(tmp_path):
    with pytest.raises(ValueError, match="positive pass"):
        _snapshot(tmp_path, first_case={"franken_exit_code": -9})
    directory = tmp_path / "artifacts/oracle"
    names = ("l2_engine_boundary_verdict.json", "l2_engine_verdict.json")
    assert all(not (directory / name).exists() for name in names)

    # Independently recreate matching publications with the bad log's real digest.
    control = tmp_path / "control"
    assert _snapshot(control) == "GREEN"
    directory.mkdir(exist_ok=True)
    digest = hashlib.sha256((tmp_path / runner.CASE_LOG_REF).read_bytes()).hexdigest()
    for name in names:
        doc = json.loads((control / "artifacts/oracle" / name).read_bytes())
        doc["evidence"]["case_log_sha256"] = digest
        (directory / name).write_text(json.dumps(doc))
    row = _h1(tmp_path)
    assert row["state"] == "failed" and "positive pass" in row["reason"]


def test_h1_rejects_standalone_green_mirror(tmp_path):
    directory = tmp_path / "artifacts/oracle"
    directory.mkdir(parents=True)
    (directory / "l2_engine_verdict.json").write_text('{"verdict":"GREEN"}')
    row = _h1(tmp_path)
    assert row["state"] == "failed" and "missing" in row["reason"]
    assert row["join_keys"]["engine_commit"] is None


def test_candidate_cli_reads_selected_l2_directory_without_checkout_fallback(tmp_path):
    directory = tmp_path / "artifacts/oracle"
    _snapshot(tmp_path)
    with (tmp_path / runner.CASE_LOG_REF).open("a") as log:
        log.write("\n")
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--json", "--l2-artifacts-dir", str(directory)],
        cwd=tmp_path, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 1
    decision = json.loads(result.stdout)
    h1 = next(r for r in decision["joined_rows"] if r["row_id"] == "H1_COMPATIBILITY_95PCT")
    assert h1["state"] == "failed" and "case_log_sha256" in h1["reason"]


@pytest.mark.parametrize("changes,reason", [
    ({"engine_commit": OTHER_COMMIT}, "franken_engine_commit"),
    ({"product_commit": OTHER_COMMIT}, "franken_node_commit"),
    ({"binary_sha256": PRIOR_BIN_SHA}, "binary mismatch"),
    ({"profile": "strict"}, "profile mismatch"),
    ({"reference_versions": {"node": "v26.15.0"}}, "reference mismatch"),
])
def test_h1_rejects_results_from_other_candidates(tmp_path, changes, reason):
    _snapshot(tmp_path)
    row = _h1(tmp_path, **changes)
    assert row["state"] == "failed" and reason in row["reason"]


@pytest.mark.parametrize("options", [{"language": 999}, {"failures": 1}, {"node_timeouts": 1}])
def test_snapshot_keeps_undersized_or_losing_runs_red(tmp_path, options):
    assert _snapshot(tmp_path, **options) == "RED"
    assert _h1(tmp_path)["state"] == "failed"
    dimension = oracle_mod.check_dimension(
        tmp_path / "artifacts/oracle", oracle_mod.REQUIRED_DIMENSIONS[1], require_green=False
    )
    assert dimension["error"] is None and dimension["verdict"] == "RED"


@pytest.mark.parametrize("field,value,reason", [
    ("by_category", {"language": {"executed": 1001}}, "by_category"),
    ("node_passed", 0, "node_passed"),
    ("health_check_pass", False, "health_check_pass"),
    ("engine_pin_source", "operator_declaration", "engine_pin_source"),
])
def test_h1_checks_matching_pair_against_log_and_details(tmp_path, field, value, reason):
    _snapshot(tmp_path)
    for path in (tmp_path / "artifacts/oracle").glob("*.json"):
        doc = json.loads(path.read_text())
        doc["evidence"]["test262_language_slice"][field] = value
        path.write_text(json.dumps(doc))
    row = _h1(tmp_path)
    assert row["state"] == "failed" and reason in row["reason"]


def test_self_test_passes():
    assert mod.self_test() is True


def test_real_repo_reports_zero_of_seven_qualified_and_reconciles_all_23_claims(tmp_path: Path):
    rep_out = tmp_path / "decision.json"
    sdk_out = tmp_path / "sdk.json"
    md_out = tmp_path / "summary.md"
    jsonl_out = tmp_path / "claims.jsonl"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--json",
            "--report-out", str(rep_out),
            "--sdk-summary-out", str(sdk_out),
            "--markdown-out", str(md_out),
            "--jsonl-out", str(jsonl_out),
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=60,
    )
    assert proc.returncode == 1
    dec = json.loads(proc.stdout)
    assert dec["schema_version"] == mod.SCHEMA_VERSION
    assert dec["decision_verdict"] == "BLOCKED"
    assert dec["candidate_qualified"] is False
    assert dec["headline_outcomes_qualified"] == 0
    assert dec["headline_outcomes_total"] == 7
    assert dec["sections_qualified"] == 0
    assert dec["claims_reconciled_total"] == 23
    assert mod.verify_decision_integrity(dec) == []

    # Distinct shipped vs candidate labeling
    assert dec["paths"]["shipped"]["path_label"] == "shipped"
    assert dec["paths"]["candidate"]["path_label"] == "candidate"

    # SDK summary, Markdown summary, JSONL, and /dsr reader all agree on digest and verdict
    sdk = json.loads(sdk_out.read_text(encoding="utf-8"))
    assert sdk["report_digest"] == dec["report_digest"]
    assert sdk["decision_verdict"] == "BLOCKED"
    assert dec["report_digest"] in md_out.read_text(encoding="utf-8")

    rows = [json.loads(line) for line in jsonl_out.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 24  # 23 claims + 1 decision summary
    assert rows[-1]["record_type"] == "candidate_decision_summary"

    dsr_check = oracle_mod.verify_candidate_qualification_for_dsr(rep_out)
    assert dsr_check["candidate_qualified"] is False
    assert dsr_check["decision_verdict"] == "BLOCKED"


def test_complete_positive_conjunction_qualifies_and_redacts_private_fields(tmp_path: Path):
    dec = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=_make_complete_passing_rows(),
        now_utc=FIXED_NOW,
    )
    assert dec["decision_verdict"] == "QUALIFIED"
    assert dec["candidate_qualified"] is True
    assert dec["headline_outcomes_qualified"] == 7
    assert dec["sections_qualified"] == 4
    assert dec["claims_reconciled_total"] == 23
    assert dec["required_failures"] == []
    assert dec["contradictions"] == []
    assert dec["rollback_detected"] is False
    assert mod.verify_decision_integrity(dec) == []
    assert "private-should-be-redacted@internal.invalid" not in json.dumps(dec)

    rep_path = tmp_path / "qualified.json"
    rep_path.write_text(json.dumps(dec, indent=2), encoding="utf-8")
    dsr_check = oracle_mod.verify_candidate_qualification_for_dsr(
        rep_path,
        expected_binary_sha256=TARGET_BIN_SHA,
        expected_commit=PROD_COMMIT,
    )
    assert dsr_check["candidate_qualified"] is True
    assert dsr_check["decision_verdict"] == "QUALIFIED"


def test_absent_and_duplicate_joins_fail_closed():
    # Absent join row (remove H5)
    rows_absent = [r for r in _make_complete_passing_rows() if r["row_id"] != "H5_HIGH_SEVERITY_REPLAY_100PCT"]
    dec_absent = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows_absent,
        now_utc=FIXED_NOW,
    )
    assert dec_absent["candidate_qualified"] is False
    assert "H5_HIGH_SEVERITY_REPLAY_100PCT" in dec_absent["state_buckets"]["missing"]

    # Duplicate join row (duplicate H1 with conflicting state)
    rows_dup = _make_complete_passing_rows()
    dup = copy.deepcopy(rows_dup[0])
    dup["state"] = "failed"
    rows_dup.append(dup)
    dec_dup = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows_dup,
        now_utc=FIXED_NOW,
    )
    assert dec_dup["candidate_qualified"] is False
    assert "H1_COMPATIBILITY_95PCT" in dec_dup["state_buckets"]["duplicate"]
    assert any("duplicate_contradictory_rows" in c for c in dec_dup["contradictions"])


def test_mixed_revisions_and_same_version_020_different_digest_rejected():
    rows = _make_complete_passing_rows()
    # Same version "0.2.0" but different binary_sha256 and product_commit!
    rows[0]["join_keys"]["binary_sha256"] = PRIOR_BIN_SHA
    rows[0]["join_keys"]["product_commit"] = OTHER_COMMIT
    dec = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows,
        now_utc=FIXED_NOW,
    )
    assert dec["candidate_qualified"] is False
    assert "H1_COMPATIBILITY_95PCT" in dec["same_version_different_digest_rows"]
    assert "H1_COMPATIBILITY_95PCT" in dec["state_buckets"]["incomparable"]


def test_stale_window_and_changed_policy_rejected():
    # Stale window
    rows_stale = _make_complete_passing_rows()
    rows_stale[1]["join_keys"]["window"] = STALE_TS
    dec_stale = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows_stale,
        now_utc=FIXED_NOW,
        max_age_days=30.0,
    )
    assert dec_stale["candidate_qualified"] is False
    assert "H2_MIGRATION_3X_CONFIDENCE" in dec_stale["state_buckets"]["stale"]

    # Changed policy / profile / build_features
    rows_pol = _make_complete_passing_rows()
    rows_pol[2]["join_keys"]["profile"] = "legacy-risky"
    rows_pol[2]["join_keys"]["build_features"] = ["minimal"]
    dec_pol = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows_pol,
        now_utc=FIXED_NOW,
    )
    assert dec_pol["candidate_qualified"] is False
    assert "H3_COMPROMISE_REDUCTION_10X" in dec_pol["state_buckets"]["incomparable"]


def test_contradictory_outcomes_and_rollbacks_rejected():
    # Section 13 claims measured_pass while H1 is failed -> contradiction!
    rows_contra = _make_complete_passing_rows()
    rows_contra[0]["state"] = "failed"
    dec_contra = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=rows_contra,
        now_utc=FIXED_NOW,
    )
    assert dec_contra["candidate_qualified"] is False
    assert any("section_13_pass_contradicts_H1" in c for c in dec_contra["contradictions"])

    # Rollback: candidate release_sequence < prior certified release_sequence
    dec_rb = mod.build_candidate_decision(
        target_candidate=TARGET_CANDIDATE,
        prior_certified_release={
            "release_sequence": 11,
            "certified_at_utc": "2026-12-13T15:00:00Z",
        },
        dsr_receipt=AUTH_DSR_RECEIPT,
        evidence_rows_override=_make_complete_passing_rows(),
        now_utc=FIXED_NOW,
    )
    assert dec_rb["candidate_qualified"] is False
    assert dec_rb["rollback_detected"] is True
    assert any("release_sequence_rollback" in r for r in dec_rb["rollback_reasons"])


def test_section_13_reader_candidate_qualification_integration():
    proc = subprocess.run(
        [sys.executable, str(S13_SCRIPT), "--no-exec", "--no-write", "--candidate-qualification", "--json"],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=60,
    )
    assert proc.returncode == 1
    out = json.loads(proc.stdout)
    assert "candidate_qualification" in out
    assert out["candidate_qualification"]["decision_verdict"] == "BLOCKED"
    assert out["candidate_qualification"]["claims_reconciled_total"] == 23
