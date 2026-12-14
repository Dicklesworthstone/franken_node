"""Unit tests for scripts/check_section_10_plan_traceability.py (bd-reality-20260923-26n9r.88).

Covers ambiguity, renamed targets, role-mismatch rejection, missing generated
output, duplicate historical IDs, moved source lines, non-clean historical
verdicts, first-110 retention, JSONL schema, and fail-closed enforcement.
"""

from __future__ import annotations

import json
import runpy
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_section_10_plan_traceability.py"
MOD = runpy.run_path(str(SCRIPT))


def _seed_workspace(tmp_path: Path, plan_body: str, beads_rows: list[dict]) -> tuple[Path, Path]:
    (tmp_path / "docs" / "plans").mkdir(parents=True, exist_ok=True)
    (tmp_path / ".beads").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    plan = tmp_path / "docs" / "plans" / "PLAN.md"
    plan.write_text(plan_body, encoding="utf-8")
    beads = tmp_path / ".beads" / "issues.jsonl"
    beads.write_text("\n".join(json.dumps(r) for r in beads_rows) + "\n", encoding="utf-8")
    return plan, beads


def _write_clean_evidence(tmp_path: Path, sec: str, bid: str, verdict: str = "PASS") -> None:
    d = tmp_path / "artifacts" / ("section_" + sec.replace(".", "_")) / bid
    d.mkdir(parents=True, exist_ok=True)
    (d / "verification_evidence.json").write_text(json.dumps({"verdict": verdict}), encoding="utf-8")


def test_self_test_passes() -> None:
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--self-test", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout)["ok"] is True


def test_ambiguous_basename_candidates_fail_closed(tmp_path: Path) -> None:
    (tmp_path / "crates" / "franken-node" / "src" / "a").mkdir(parents=True)
    (tmp_path / "crates" / "franken-node" / "src" / "b").mkdir(parents=True)
    (tmp_path / "crates" / "franken-node" / "src" / "a" / "shared_widget.rs").write_text("// one\n", encoding="utf-8")
    (tmp_path / "crates" / "franken-node" / "src" / "b" / "shared_widget.rs").write_text("// two\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_widget.py").write_text("# bd-amb1\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.13", "bd-amb1")

    plan, beads = _seed_workspace(
        tmp_path,
        "## 10. TODO\n### 10.13 Track\n"
        "- [ ] Ambiguous widget.\n"
        "  `Acceptance Criteria:` Must resolve unambiguously.\n"
        "  `Artifacts:` `src/legacy/shared_widget.rs`.\n",
        [{"id": "bd-amb1", "title": "[10.13] Ambiguous widget.", "close_reason": "done"}],
    )
    rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    assert rep["verdict"] == "BLOCKED"
    assert rep["summary"]["obligation_status_counts"].get("blocked_ambiguous") == 1
    assert rep["tasks"][0]["artifact_resolutions"][0]["ambiguous"] is True
    assert "bd-amb1" in rep["rejected_set"]


def test_renamed_target_verifies_scope_and_rejects_src_to_test_role_mismatch(tmp_path: Path) -> None:
    # 1. Valid renamed target (src -> crates/franken-node/src)
    (tmp_path / "crates" / "franken-node" / "src" / "connector").mkdir(parents=True)
    (tmp_path / "crates" / "franken-node" / "src" / "connector" / "lease_service.rs").write_text("// bd-ren1\n", encoding="utf-8")
    # 2. Role mismatch: plan asks for src/trust/vef_proof_service.rs, only tests/vef_proof_service.rs exists!
    (tmp_path / "crates" / "franken-node" / "tests").mkdir(parents=True)
    (tmp_path / "crates" / "franken-node" / "tests" / "vef_proof_service.rs").write_text("// test only\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_ren.py").write_text("# bd-ren1 bd-mis1\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.13", "bd-ren1")
    _write_clean_evidence(tmp_path, "10.18", "bd-mis1")

    plan, beads = _seed_workspace(
        tmp_path,
        "## 10. TODO\n### 10.13 Track\n"
        "- [ ] Lease service.\n"
        "  `Acceptance Criteria:` Lease service works.\n"
        "  `Artifacts:` `src/control_plane/lease_service.rs`.\n"
        "### 10.18 Track\n"
        "- [ ] Proof service.\n"
        "  `Acceptance Criteria:` Proof service impl exists.\n"
        "  `Artifacts:` `src/trust/vef_proof_service.rs`.\n",
        [
            {"id": "bd-ren1", "title": "[10.13] Lease service.", "close_reason": "done"},
            {"id": "bd-mis1", "title": "[10.18] Proof service.", "close_reason": "done"},
        ],
    )
    rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    t_ren = rep["tasks"][0]
    t_mis = rep["tasks"][1]
    assert t_ren["status"] == "pass_equivalent"
    assert t_ren["artifact_resolutions"][0]["evidence_class"] == "equivalent"
    assert t_ren["artifact_resolutions"][0]["new_paths"] == ["crates/franken-node/src/connector/lease_service.rs"]
    # Test file MUST NOT satisfy a `src/` obligation!
    assert t_mis["status"] == "blocked_absent"
    assert t_mis["artifact_resolutions"][0]["evidence_class"] == "absent"
    assert t_mis["artifact_resolutions"][0]["basename_audit"]["role_mismatches"]
    assert "bd-ren1" in rep["accepted_set"]
    assert "bd-mis1" in rep["rejected_set"]


def test_missing_generated_output_blocks_pass(tmp_path: Path) -> None:
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_bench.py").write_text("# bd-gen1\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.18", "bd-gen1")
    plan, beads = _seed_workspace(
        tmp_path,
        "## 10. TODO\n### 10.18 Track\n"
        "- [ ] Perf gate.\n"
        "  `Acceptance Criteria:` Overhead under budget.\n"
        "  `Artifacts:` `artifacts/10.18/vef_overhead_report.csv`.\n",
        [{"id": "bd-gen1", "title": "[10.18] Perf gate.", "close_reason": "done"}],
    )
    rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    assert rep["verdict"] == "BLOCKED"
    assert rep["tasks"][0]["status"] == "blocked_generated_missing"
    assert rep["tasks"][0]["artifact_resolutions"][0]["evidence_class"] == "generated"
    assert rep["tasks"][0]["artifact_resolutions"][0]["generated_present"] is False
    assert any("missing_generated_outputs" in b for b in rep["blockers"])


def test_duplicate_historical_ids_detected_and_blocked(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "a.rs").write_text("// a\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_dup.py").write_text("# bd-dup1\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.13", "bd-dup1")

    plan, beads = _seed_workspace(
        tmp_path,
        "## 10. TODO\n### 10.13 Track\n"
        "- [ ] Same task.\n"
        "  `Acceptance Criteria:` C1.\n"
        "  `Artifacts:` `src/a.rs`.\n"
        "- [ ] Same task.\n"
        "  `Acceptance Criteria:` C2.\n"
        "  `Artifacts:` `src/a.rs`.\n",
        [{"id": "bd-dup1", "title": "[10.13] Same task.", "close_reason": "done"}],
    )
    rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    assert rep["verdict"] == "BLOCKED"
    assert rep["summary"]["duplicate_ids"] == ["bd-dup1"]
    assert any("duplicate_historical_ids" in b for b in rep["blockers"])


def test_moved_lines_detected_against_baseline_inventory(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "ok.rs").write_text("// ok\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_mv.py").write_text("# bd-mv1\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.13", "bd-mv1")

    body = (
        "## 10. TODO\n### 10.13 Track\n"
        "- [ ] Stable task.\n"
        "  `Acceptance Criteria:` Invariant.\n"
        "  `Artifacts:` `src/ok.rs`.\n"
    )
    plan, beads = _seed_workspace(
        tmp_path,
        body,
        [{"id": "bd-mv1", "title": "[10.13] Stable task.", "close_reason": "done"}],
    )
    base_rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    assert base_rep["verdict"] == "PASS"
    base_file = tmp_path / "baseline.json"
    base_file.write_text(json.dumps(base_rep), encoding="utf-8")

    # Shift plan lines down by 3 lines
    plan.write_text("\n\n\n" + body, encoding="utf-8")
    moved_rep = MOD["build_traceability_report"](
        root=tmp_path, plan_path=plan, beads_path=beads, baseline_inventory_path=base_file
    )
    assert moved_rep["verdict"] == "BLOCKED"
    assert len(moved_rep["summary"]["moved_lines"]) == 1
    ml = moved_rep["summary"]["moved_lines"][0]
    assert ml["historical_id"] == "bd-mv1"
    assert ml["actual_line"] == ml["expected_line"] + 3


def test_non_clean_historical_verdict_never_waived_and_jsonl_emits_sets(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir(parents=True)
    (tmp_path / "src" / "part.rs").write_text("// partial\n", encoding="utf-8")
    (tmp_path / "scripts").mkdir(parents=True, exist_ok=True)
    (tmp_path / "scripts" / "check_part.py").write_text("# bd-part1 bd-f110\n", encoding="utf-8")
    _write_clean_evidence(tmp_path, "10.0", "bd-f110", verdict="PASS")
    _write_clean_evidence(tmp_path, "10.13", "bd-part1", verdict="PARTIAL")

    plan, beads = _seed_workspace(
        tmp_path,
        "## 10. TODO\n### 10.0 Track\n"
        "- [ ] First-110 obligation without artifact list.\n"
        "### 10.13 Track\n"
        "- [ ] Partial obligation.\n"
        "  `Acceptance Criteria:` Must be clean PASS.\n"
        "  `Artifacts:` `src/part.rs`.\n",
        [
            {"id": "bd-f110", "title": "[10.0] First-110 obligation without artifact list.", "close_reason": "done"},
            {"id": "bd-part1", "title": "[10.13] Partial obligation.", "close_reason": "done"},
        ],
    )
    rep = MOD["build_traceability_report"](root=tmp_path, plan_path=plan, beads_path=beads)
    assert rep["summary"]["first_110_without_uniform_artifacts"] == 1
    assert rep["summary"]["last_212_with_uniform_artifacts"] == 1
    assert rep["verdict"] == "BLOCKED"
    assert rep["accepted_set"] == ["bd-f110"]
    assert rep["rejected_set"] == ["bd-part1"]

    jl = tmp_path / "trace.jsonl"
    n = MOD["emit_jsonl"](rep, jl)
    assert n == 3  # 2 obligations + 1 summary
    recs = [json.loads(line) for line in jl.read_text(encoding="utf-8").splitlines()]
    assert recs[0]["old_paths"] == []
    assert recs[1]["old_paths"] == ["src/part.rs"]
    assert recs[1]["new_paths"] == ["src/part.rs"]
    assert recs[1]["digest"].startswith("sha256:")
    assert recs[-1]["accepted_set"] == ["bd-f110"]
    assert recs[-1]["rejected_set"] == ["bd-part1"]


def test_real_repo_covers_all_322_tasks_and_59_basename_candidates() -> None:
    rep = MOD["build_traceability_report"]()
    s = rep["summary"]
    assert s["total_tasks"] == 322
    assert s["first_110_without_uniform_artifacts"] == 110
    assert s["last_212_with_uniform_artifacts"] == 212
    assert s["historical_done_only_close_reasons"] == 240
    assert s["duplicate_ids"] == []
    assert s["basename_candidates_audited"] == 59
    # All 322 Section 10 obligations are now cleanly resolved with zero blockers
    assert rep["verdict"] == "PASS"
    assert rep["qualification_pass"] is True
    assert s["accepted_count"] == 322
    assert s["rejected_count"] == 0
    assert rep["blockers"] == []
