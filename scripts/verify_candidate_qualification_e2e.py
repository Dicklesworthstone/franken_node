#!/usr/bin/env python3
"""Real-report E2E verifier for unified candidate qualification (bd-reality-20260923-26n9r.90).

Exercises real current repository reports through:
  1. Console CLI output (`scripts/check_candidate_qualification.py`)
  2. Full machine JSON (`--json`, `--report-out`)
  3. SDK public summary (`--sdk-summary-out`)
  4. Operator Markdown public claims summary (`--markdown-out`)
  5. Extended Section 13 reader (`scripts/check_section_13_gate.py --candidate-qualification`)
  6. Extended `/dsr` close-condition reader (`scripts/check_oracle_close_condition.py --candidate-qualification-report`)
  7. Redacted per-claim JSONL audit (`--jsonl-out`, 23 claims + summary + before/after)
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import check_candidate_qualification as cq
from scripts import check_oracle_close_condition as oracle_cc


def _run(cmd: list[str], timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def run_e2e(jsonl_out: Path | None = None) -> dict[str, Any]:
    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with tempfile.TemporaryDirectory(prefix="franken-cq-e2e-") as tmp:
        td = Path(tmp)
        rep_path = td / "candidate_decision.json"
        sdk_path = td / "sdk_public_summary.json"
        md_path = td / "public_claims_summary.md"
        claims_jsonl = jsonl_out if jsonl_out is not None else (td / "candidate_claims.jsonl")

        # 1. Console run + JSON/SDK/Markdown/JSONL outputs
        cli_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_candidate_qualification.py"),
            "--report-out", str(rep_path),
            "--sdk-summary-out", str(sdk_path),
            "--markdown-out", str(md_path),
            "--jsonl-out", str(claims_jsonl),
        ]
        cli_proc = _run(cli_cmd)
        decision = json.loads(rep_path.read_text(encoding="utf-8"))
        sdk_summary = json.loads(sdk_path.read_text(encoding="utf-8"))
        md_text = md_path.read_text(encoding="utf-8")
        jsonl_rows = [json.loads(line) for line in claims_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]

        # 2. Section 13 reader integration
        s13_proc = _run([
            sys.executable,
            str(ROOT / "scripts" / "check_section_13_gate.py"),
            "--no-exec",
            "--no-write",
            "--candidate-qualification",
            "--json",
        ])
        s13_out = json.loads(s13_proc.stdout)

        # 3. /dsr close-condition reader integration
        dsr_check = oracle_cc.verify_candidate_qualification_for_dsr(rep_path)

        console_ok = (
            cli_proc.returncode == 1
            and "BLOCKED" in cli_proc.stdout
            and "headlines=0/7" in cli_proc.stdout
            and "claims=23/23" in cli_proc.stdout
        )
        json_ok = (
            decision["schema_version"] == cq.SCHEMA_VERSION
            and decision["decision_verdict"] == "BLOCKED"
            and decision["candidate_qualified"] is False
            and decision["headline_outcomes_qualified"] == 0
            and decision["claims_reconciled_total"] == 23
            and cq.verify_decision_integrity(decision) == []
        )
        sdk_ok = (
            sdk_summary["schema_version"] == cq.SDK_SUMMARY_SCHEMA_VERSION
            and sdk_summary["report_digest"] == decision["report_digest"]
            and sdk_summary["decision_verdict"] == "BLOCKED"
            and len(sdk_summary["per_claim_scope_union"]) >= 15
        )
        md_ok = (
            decision["report_digest"] in md_text
            and "CLAIM-001" in md_text
            and "CLAIM-023" in md_text
            and "Shipped Path" in md_text
            and "Candidate Path" in md_text
        )
        s13_ok = (
            s13_proc.returncode == 1
            and s13_out.get("candidate_qualification", {}).get("decision_verdict") == "BLOCKED"
        )
        dsr_ok = (
            dsr_check["present"] is True
            and dsr_check["candidate_qualified"] is False
            and dsr_check["report_digest"] == decision["report_digest"]
        )
        jsonl_ok = (
            len(jsonl_rows) == 24
            and sum(1 for r in jsonl_rows if r["record_type"] == "candidate_claim_qualification") == 23
            and jsonl_rows[-1]["record_type"] == "candidate_decision_summary"
        )

        overall_pass = console_ok and json_ok and sdk_ok and md_ok and s13_ok and dsr_ok and jsonl_ok
        return {
            "bead_id": cq.BEAD_ID,
            "started_at": started_at,
            "overall_pass": overall_pass,
            "checks": {
                "console": console_ok,
                "json": json_ok,
                "sdk_public_summary": sdk_ok,
                "markdown_public_claims": md_ok,
                "section_13_reader": s13_ok,
                "dsr_close_condition_reader": dsr_ok,
                "redacted_per_claim_jsonl": jsonl_ok,
            },
            "decision_verdict": decision["decision_verdict"],
            "headline_outcomes_qualified": decision["headline_outcomes_qualified"],
            "sections_qualified": decision["sections_qualified"],
            "claims_reconciled_total": decision["claims_reconciled_total"],
            "report_digest": decision["report_digest"],
            "jsonl_audit_path": str(claims_jsonl) if jsonl_out is not None else None,
            "jsonl_records": len(jsonl_rows),
            "before_vs_after": decision["before_vs_after"],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jsonl-out", type=Path)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    result = run_e2e(args.jsonl_out)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{'PASS' if result['overall_pass'] else 'FAIL'}: "
            f"verdict={result['decision_verdict']} "
            f"headlines={result['headline_outcomes_qualified']}/7 "
            f"sections={result['sections_qualified']}/4 "
            f"claims={result['claims_reconciled_total']}/23"
        )
    return 0 if result["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
