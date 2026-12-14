#!/usr/bin/env python3
"""Live end-to-end verifier for Section 10 plan traceability (bd-reality-20260923-26n9r.88).

Exercises `scripts/check_section_10_plan_traceability.py` against the real repository
tree, committed inventory, all 9 Section 10.13..10.21 behavioral domain probes
and consumer failing-control test suites, and audits per-row JSONL output.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CHECKER = ROOT / "scripts" / "check_section_10_plan_traceability.py"
INVENTORY = ROOT / "artifacts" / "section_10" / "section_10_plan_traceability_inventory.json"


def _run(cmd: list[str], timeout: int = 240) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--jsonl-out", type=Path, default=None)
    args = parser.parse_args()

    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "pass": bool(passed), "detail": detail})

    # 1. Checker self-test
    st = _run([sys.executable, str(CHECKER), "--self-test", "--json"], timeout=60)
    st_ok = st.returncode == 0 and json.loads(st.stdout).get("ok") is True
    record("checker_self_test", st_ok, f"rc={st.returncode}")

    # 2. Live execution on real tree with --execute-probes and --check-baseline-lines (no mutation)
    with tempfile.TemporaryDirectory(prefix="s10-trace-e2e-") as tmp:
        jl_path = Path(tmp) / "trace.jsonl"
        live = _run(
            [
                sys.executable,
                str(CHECKER),
                "--no-write",
                "--execute-probes",
                "--check-baseline-lines",
                "--json",
                "--jsonl-out",
                str(jl_path),
            ],
            timeout=300,
        )
        live_payload = json.loads(live.stdout) if live.stdout.strip() else {}
        s = live_payload.get("summary") or {}

        # Live repo qualification check: all 322 obligations resolved with 0 blockers
        record(
            "live_repo_all_322_obligations_pass",
            live.returncode == 0
            and live_payload.get("verdict") == "PASS"
            and live_payload.get("qualification_pass") is True
            and s.get("accepted_count") == 322
            and s.get("rejected_count") == 0
            and live_payload.get("blockers") == [],
            f"rc={live.returncode} verdict={live_payload.get('verdict')} accepted={s.get('accepted_count')} rejected={s.get('rejected_count')} blockers={live_payload.get('blockers')}",
        )

        # Fail-closed negative control: unresolved/non-clean obligation MUST produce BLOCKED
        import runpy

        mod = runpy.run_path(str(CHECKER))
        neg_root = Path(tmp) / "neg_ws"
        (neg_root / "docs" / "plans").mkdir(parents=True, exist_ok=True)
        (neg_root / ".beads").mkdir(parents=True, exist_ok=True)
        (neg_root / "scripts").mkdir(parents=True, exist_ok=True)
        (neg_root / "src").mkdir(parents=True, exist_ok=True)
        (neg_root / "src" / "partial.rs").write_text("// partial\n", encoding="utf-8")
        (neg_root / "scripts" / "check_neg.py").write_text("# bd-neg1\n", encoding="utf-8")
        neg_ev = neg_root / "artifacts" / "section_10_14" / "bd-neg1"
        neg_ev.mkdir(parents=True, exist_ok=True)
        (neg_ev / "verification_evidence.json").write_text(
            json.dumps({"verdict": "PARTIAL"}), encoding="utf-8"
        )
        neg_plan = neg_root / "docs" / "plans" / "PLAN.md"
        neg_plan.write_text(
            "## 10. TODO\n### 10.14 Track\n"
            "- [ ] Non-clean negative control.\n"
            "  `Acceptance Criteria:` Must fail closed.\n"
            "  `Artifacts:` `src/partial.rs`.\n",
            encoding="utf-8",
        )
        neg_beads = neg_root / ".beads" / "issues.jsonl"
        neg_beads.write_text(
            json.dumps({"id": "bd-neg1", "title": "[10.14] Non-clean negative control.", "close_reason": "done"}) + "\n",
            encoding="utf-8",
        )
        neg_rep = mod["build_traceability_report"](root=neg_root, plan_path=neg_plan, beads_path=neg_beads)
        record(
            "fail_closed_on_unresolved_obligations",
            neg_rep.get("verdict") == "BLOCKED"
            and neg_rep.get("qualification_pass") is False
            and neg_rep.get("rejected_set") == ["bd-neg1"],
            f"verdict={neg_rep.get('verdict')} rejected={neg_rep.get('rejected_set')} blockers={neg_rep.get('blockers')}",
        )

        # Complete 322-task coverage + first 110 + last 212 + 240 done-only + 59 basenames + 0 dupes/moved
        record(
            "complete_322_inventory_and_59_basenames",
            s.get("total_tasks") == 322
            and s.get("first_110_without_uniform_artifacts") == 110
            and s.get("last_212_with_uniform_artifacts") == 212
            and s.get("historical_done_only_close_reasons") == 240
            and s.get("basename_candidates_audited") == 59
            and s.get("duplicate_ids") == []
            and s.get("moved_lines") == []
            and s.get("accepted_count", 0) + s.get("rejected_count", 0) == 322,
            f"tasks={s.get('total_tasks')} accepted={s.get('accepted_count')} rejected={s.get('rejected_count')} basenames={s.get('basename_candidates_audited')}",
        )

        # All 9 behavioral domain probes + failing controls executed and passing (9/9)
        probes = live_payload.get("behavioral_domain_probes") or []
        probe_sections = [p.get("section") for p in probes]
        expected_secs = [f"10.{n}" for n in range(13, 22)]
        passing_probes = [p["section"] for p in probes if p.get("overall_pass")]
        failing_probes = [p["section"] for p in probes if not p.get("overall_pass")]
        record(
            "all_9_behavioral_domain_probes_and_failing_controls_executed",
            probe_sections == expected_secs
            and len(passing_probes) == 9
            and failing_probes == [],
            f"passing={passing_probes} failing={failing_probes}",
        )

        # Committed inventory matches live recomputation
        inv_ok = False
        inv_detail = "missing inventory"
        if INVENTORY.is_file():
            committed = json.loads(INVENTORY.read_text(encoding="utf-8"))
            inv_ok = (
                committed.get("inventory_digest") == live_payload.get("inventory_digest")
                and committed.get("accepted_set") == live_payload.get("accepted_set")
                and committed.get("rejected_set") == live_payload.get("rejected_set")
                and len(committed.get("tasks") or []) == 322
            )
            inv_detail = (
                f"digest_match={committed.get('inventory_digest') == live_payload.get('inventory_digest')} "
                f"tasks={len(committed.get('tasks') or [])}"
            )
        record("committed_inventory_matches_live_tree", inv_ok, inv_detail)

        # JSONL per-row schema & sets check
        jsonl_lines = [line for line in jl_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        recs = [json.loads(line) for line in jsonl_lines]
        ob_rows = [r for r in recs if r.get("record_type") == "section_10_obligation"]
        pr_rows = [r for r in recs if r.get("record_type") == "behavioral_domain_probe"]
        sum_rows = [r for r in recs if r.get("record_type") == "section_10_traceability_summary"]
        req_keys = {"old_paths", "new_paths", "digest", "evidence_class", "assertion", "command", "status"}
        schema_ok = (
            len(ob_rows) == 322
            and len(pr_rows) == 9
            and len(sum_rows) == 1
            and all(req_keys.issubset(r.keys()) for r in ob_rows)
            and len(sum_rows[0].get("accepted_set") or []) + len(sum_rows[0].get("rejected_set") or []) == 322
        )
        record(
            "jsonl_per_row_schema_and_sets_complete",
            schema_ok,
            f"total_lines={len(jsonl_lines)} obligations={len(ob_rows)} probes={len(pr_rows)} summary={len(sum_rows)}",
        )

        if args.jsonl_out is not None:
            args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
            args.jsonl_out.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")

    # 3. Companion unit test suite execution
    ut = _run([sys.executable, "-m", "pytest", "-q", "tests/test_check_section_10_plan_traceability.py"], timeout=120)
    record("companion_unit_suite_passes", ut.returncode == 0, f"rc={ut.returncode}")

    overall_pass = all(c["pass"] for c in checks)
    report = {
        "bead_id": "bd-reality-20260923-26n9r.88",
        "overall_pass": overall_pass,
        "passed": sum(1 for c in checks if c["pass"]),
        "total": len(checks),
        "checks": checks,
    }
    if args.json_output:
        print(json.dumps(report, indent=2))
    else:
        print(f"[{'PASS' if overall_pass else 'FAIL'}] Section 10 Plan Traceability E2E ({report['passed']}/{report['total']})")
        for c in checks:
            print(f"- {'PASS' if c['pass'] else 'FAIL'}: {c['check']} ({c['detail']})")
    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
