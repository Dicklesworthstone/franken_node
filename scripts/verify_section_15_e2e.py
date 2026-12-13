#!/usr/bin/env python3
"""Live Section 15 E2E verifier: onboarding, signed registration, use, revocation,
migration kit completion, and Section 15 report refresh (bd-reality-20260923-26n9r.82).

All mutations execute strictly inside an ephemeral temporary directory. Never modifies
checked-in adoption registries and never solicits or fabricates external production records.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scripts import check_section_15_gate as s15


def _sha256_text(text: str) -> str:
    return f"sha256:{hashlib.sha256(text.encode('utf-8')).hexdigest()}"


def _run(cmd: list[str], cwd: Path, timeout: int = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def run_e2e(binary: Path, jsonl_out: Path | None = None) -> dict[str, Any]:
    binary = binary.resolve()
    if not binary.is_file():
        raise FileNotFoundError(f"franken-node binary not found: {binary}")

    started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    audit_rows: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="franken-s15-e2e-") as tmp:
        tmp_dir = Path(tmp)

        # Stage 1: Real repo Section 15 gate with write isolation (--no-write)
        repo_jsonl = tmp_dir / "repo_s15.jsonl"
        repo_cmd = [
            sys.executable,
            str(ROOT / "scripts" / "check_section_15_gate.py"),
            "--json",
            "--no-write",
            "--jsonl-out",
            str(repo_jsonl),
        ]
        repo_proc = _run(repo_cmd, cwd=ROOT, timeout=180)
        repo_report = json.loads(repo_proc.stdout)
        repo_counts = repo_report["observed_adoption"]["counts"]
        stage1_pass = (
            repo_proc.returncode == 1
            and repo_report["schema_version"] == s15.SCHEMA_VERSION
            and repo_report["readiness_verdict"] == "PASS"
            and repo_report["beads_passing"] == 8
            and repo_report["case_study_reconciliation"]["pass"] is True
            and repo_report["observed_adoption_verdict"] == "FAIL"
            and all(repo_counts[k] == 0 for k in ("signed_extensions", "cohort_migrations", "observed_archetypes", "active_partners", "published_case_studies"))
            and repo_report["production_outcome_owner"]["owner_bead"] == "bd-tenx3.6"
        )
        for line in repo_jsonl.read_text(encoding="utf-8").splitlines():
            if line.strip():
                audit_rows.append(json.loads(line))

        # Stage 2: Live onboarding -> signed registration -> verify -> search -> revoke -> refresh
        ws = tmp_dir / "onboard_ws"
        ws.mkdir(parents=True, exist_ok=True)
        for git_cmd in (
            ["git", "init", "-q", "-b", "main"],
            ["git", "config", "user.email", "drill-operator@local.invalid"],
            ["git", "config", "user.name", "Drill Operator"],
            ["git", "remote", "add", "origin", "https://git.local-drill.internal/telemetry-guard.git"],
        ):
            _run(git_cmd, cwd=ws)

        p_init = _run([str(binary), "init", "--profile", "balanced", "--out-dir", ".", "--json"], cwd=ws)
        init_json = json.loads(p_init.stdout) if p_init.returncode == 0 else {}

        # Provision operator signing key in workspace
        keys_dir = ws / ".franken-node" / "keys"
        keys_dir.mkdir(parents=True, exist_ok=True)
        key_rel = ".franken-node/keys/receipt-signing.key"
        key_path = ws / key_rel
        key_path.write_text(("5a" * 32) + "\n", encoding="utf-8")
        os.chmod(key_path, 0o600)

        cfg_path = ws / "franken_node.toml"
        cfg_text = cfg_path.read_text(encoding="utf-8")
        signing_line = f'decision_receipt_signing_key_path = "{key_rel}"\n'
        if "[security]\n" in cfg_text:
            cfg_text = cfg_text.replace("[security]\n", "[security]\n" + signing_line, 1)
        else:
            cfg_text += "\n[security]\n" + signing_line
        cfg_path.write_text(cfg_text, encoding="utf-8")

        (ws / "package.json").write_text(
            json.dumps({"name": "telemetry-guard", "version": "1.0.0", "main": "index.js"}) + "\n",
            encoding="utf-8",
        )
        (ws / "index.js").write_text('console.log("telemetry-guard-ready");\n', encoding="utf-8")
        _run(["git", "add", "package.json", "index.js"], cwd=ws)
        _run(["git", "commit", "-q", "-m", "seed local extension drill"], cwd=ws)

        dist_dir = ws / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        pkg_path = dist_dir / "telemetry-guard.tgz"
        pkg_path.write_bytes(b"franken-node-section15-live-extension-archive-v1\n")

        p_pub = _run(
            [
                str(binary),
                "registry",
                "publish",
                "./dist/telemetry-guard.tgz",
                "--version",
                "1.0.0",
                "--signing-key",
                key_rel,
                "--json",
            ],
            cwd=ws,
        )
        pub_json = json.loads(p_pub.stdout) if p_pub.stdout.strip().startswith("{") else {}
        ext_id = pub_json.get("extension_id", "")
        raw_sha = pub_json.get("artifact_sha256") or pub_json.get("sha256") or hashlib.sha256(pkg_path.read_bytes()).hexdigest()
        artifact_sha256 = raw_sha if str(raw_sha).startswith("sha256:") else f"sha256:{raw_sha}"

        p_ver = _run([str(binary), "registry", "verify", ext_id, "--json"], cwd=ws) if ext_id else subprocess.CompletedProcess([], 1, "", "")
        ver_json = json.loads(p_ver.stdout) if p_ver.stdout.strip().startswith("{") else {}

        p_search = _run([str(binary), "registry", "search", "telemetry", "--json"], cwd=ws)
        search_digest = _sha256_text(p_search.stdout)
        verify_digest = _sha256_text(p_ver.stdout)

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ext_record_active = {
            "extension_id": ext_id or "local-ext-missing",
            "publisher_id": "operator-local-drill-01",
            "version": "1.0.0",
            "event_type": "signed_extension_observed",
            "status": "active",
            "revoked": False,
            "signature_verified": ver_json.get("integrity") == "verified",
            "artifact_sha256": artifact_sha256,
            "activation_trace_digest": verify_digest,
            "monitoring_evidence_digest": search_digest,
            "observed_at": now_iso,
            "consent": {
                "granted": True,
                "revoked": False,
                "scope": "isolated_e2e_drill",
                "consent_record_id": "drill-consent-01",
                "consented_at": now_iso,
            },
            # Injected private fields to confirm redaction in report + JSONL
            "email": "private-drill-operator@internal.invalid",
            "private_notes": "MUST-NOT-LEAK-IN-OUTPUT",
        }
        pre_ledger_path = tmp_dir / "pre_revoke_ledger.json"
        pre_ledger_path.write_text(
            json.dumps({
                "schema_version": s15.OBSERVED_LEDGER_SCHEMA_VERSION,
                "generated_at": now_iso,
                "signed_extensions": [ext_record_active],
                "cohort_migrations": [],
                "active_partners": [],
                "case_studies": [],
            }, indent=2),
            encoding="utf-8",
        )
        pre_rep = s15.build_report(
            execute=False,
            write_outputs=False,
            observed_records_path=pre_ledger_path,
        )

        # Live revocation via `franken-node trust revoke --artifact-sha256`
        p_rev = _run(
            [str(binary), "trust", "revoke", "--artifact-sha256", artifact_sha256, "--json"],
            cwd=ws,
        )
        rev_json = json.loads(p_rev.stdout) if p_rev.stdout.strip().startswith("{") else {}

        ext_record_revoked = dict(ext_record_active)
        ext_record_revoked["status"] = "revoked"
        ext_record_revoked["revoked"] = True
        ext_record_revoked["revoked_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        post_ledger_path = tmp_dir / "post_revoke_ledger.json"
        post_ledger_path.write_text(
            json.dumps({
                "schema_version": s15.OBSERVED_LEDGER_SCHEMA_VERSION,
                "generated_at": now_iso,
                "signed_extensions": [ext_record_revoked],
                "cohort_migrations": [],
                "active_partners": [],
                "case_studies": [],
            }, indent=2),
            encoding="utf-8",
        )
        post_jsonl = tmp_dir / "post_revoke.jsonl"
        post_rep = s15.build_report(
            execute=False,
            write_outputs=False,
            observed_records_path=post_ledger_path,
        )
        s15.write_jsonl_audit(post_jsonl, post_rep, command="section15_e2e_post_revoke_refresh")
        post_jsonl_text = post_jsonl.read_text(encoding="utf-8")
        for line in post_jsonl_text.splitlines():
            if line.strip():
                audit_rows.append(json.loads(line))

        no_private_leak = (
            "private-drill-operator@internal.invalid" not in (json.dumps(pre_rep) + json.dumps(post_rep) + post_jsonl_text)
            and "MUST-NOT-LEAK-IN-OUTPUT" not in (json.dumps(pre_rep) + json.dumps(post_rep) + post_jsonl_text)
        )
        stage2_pass = (
            p_init.returncode == 0
            and p_pub.returncode == 0
            and bool(ext_id)
            and p_ver.returncode == 0
            and ver_json.get("integrity") == "verified"
            and p_search.returncode == 0
            and pre_rep["observed_adoption"]["counts"]["signed_extensions"] == 1
            and p_rev.returncode == 0
            and post_rep["observed_adoption"]["counts"]["signed_extensions"] == 0
            and no_private_leak
        )

        # Stage 3: Live migration kit completion across all 5 archetypes
        mig_ws = tmp_dir / "mig_proj"
        mig_ws.mkdir(parents=True, exist_ok=True)
        (mig_ws / "package.json").write_text(
            json.dumps({"name": "mig-drill-app", "version": "1.0.0", "main": "index.js"}) + "\n",
            encoding="utf-8",
        )
        (mig_ws / "index.js").write_text('const fs = require("fs"); console.log(typeof fs.readFileSync);\n', encoding="utf-8")

        p_audit = _run([str(binary), "migrate", "audit", str(mig_ws), "--json"], cwd=mig_ws)
        audit_digest = _sha256_text(p_audit.stdout)

        archetypes = ["express", "fastify", "koa", "nextjs", "bun_native"]
        kit_records = []
        kit_results: dict[str, dict[str, Any]] = {}
        for idx, arch in enumerate(archetypes, start=1):
            p_kp = _run(
                [str(binary), "migrate", "kit-plan", "--archetype", arch, "--project-path", str(mig_ws), "--json"],
                cwd=mig_ws,
            )
            kp_json = json.loads(p_kp.stdout) if p_kp.stdout.strip().startswith("{") else {}
            kp_digest = _sha256_text(p_kp.stdout)
            kit_results[arch] = {
                "rc": p_kp.returncode,
                "ok": kp_json.get("ok"),
                "kit_plan_digest": kp_digest,
            }
            kit_records.append({
                "migration_id": f"drill-mig-{arch}-{idx}",
                "version": "0.2.0",
                "event_type": "cohort_migration_completed",
                "status": "active",
                "revoked": False,
                "archetype": arch,
                "repo": f"https://git.drill-{idx}.internal/app-{arch}",
                "completed_at": now_iso,
                "kit_completion_evidence": {
                    "kit_plan_digest": kp_digest,
                    "audit_digest": audit_digest,
                    "validation_passed": p_kp.returncode == 0 and kp_json.get("ok") is True,
                },
                "consent": {
                    "granted": True,
                    "revoked": False,
                    "scope": "isolated_e2e_drill",
                    "consent_record_id": f"drill-mig-consent-{idx}",
                    "consented_at": now_iso,
                },
            })

        kit_ledger_path = tmp_dir / "kit_ledger.json"
        kit_ledger_path.write_text(
            json.dumps({
                "schema_version": s15.OBSERVED_LEDGER_SCHEMA_VERSION,
                "generated_at": now_iso,
                "signed_extensions": [],
                "cohort_migrations": kit_records,
                "active_partners": [],
                "case_studies": [],
            }, indent=2),
            encoding="utf-8",
        )
        kit_rep = s15.build_report(
            execute=False,
            write_outputs=False,
            observed_records_path=kit_ledger_path,
        )
        stage3_pass = (
            p_audit.returncode == 0
            and all(v["rc"] == 0 and v["ok"] is True for v in kit_results.values())
            and kit_rep["observed_adoption"]["counts"]["cohort_migrations"] == 5
            and kit_rep["observed_adoption"]["counts"]["observed_archetypes"] == 5
        )

        audit_rows.append(s15.redact_private_fields({
            "record_type": "section_15_live_e2e_summary",
            "schema_version": s15.SCHEMA_VERSION,
            "evaluated_at": started_at,
            "pseudonymous_id": s15.pseudonymize_id(ext_id or "none", "extension"),
            "version": "1.0.0",
            "source_digest": artifact_sha256,
            "outcome": "pass" if (stage1_pass and stage2_pass and stage3_pass) else "fail",
            "prior_decision": "PASS (enum/fixture count)",
            "new_decision": {
                "real_repo_readiness": repo_report["readiness_verdict"],
                "real_repo_observed_adoption": repo_report["observed_adoption_verdict"],
                "lifecycle_pre_revoke_extensions": pre_rep["observed_adoption"]["counts"]["signed_extensions"],
                "lifecycle_post_revoke_extensions": post_rep["observed_adoption"]["counts"]["signed_extensions"],
                "live_kit_migrations": kit_rep["observed_adoption"]["counts"]["cohort_migrations"],
                "live_kit_archetypes": kit_rep["observed_adoption"]["counts"]["observed_archetypes"],
            },
        }))

    if jsonl_out is not None:
        jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        with jsonl_out.open("w", encoding="utf-8") as handle:
            for row in audit_rows:
                handle.write(json.dumps(s15.redact_private_fields(row), sort_keys=True) + "\n")

    overall_pass = stage1_pass and stage2_pass and stage3_pass
    return {
        "bead_id": "bd-reality-20260923-26n9r.82",
        "started_at": started_at,
        "binary": str(binary),
        "overall_pass": overall_pass,
        "stage_1_real_repo_empty_adoption": {
            "pass": stage1_pass,
            "gate_exit_code": repo_proc.returncode,
            "readiness_verdict": repo_report["readiness_verdict"],
            "observed_adoption_verdict": repo_report["observed_adoption_verdict"],
            "observed_counts": repo_counts,
            "cs002_reconciled": repo_report["case_study_reconciliation"]["pass"],
            "production_outcome_owner": repo_report["production_outcome_owner"],
        },
        "stage_2_live_extension_onboarding_and_revocation": {
            "pass": stage2_pass,
            "init_rc": p_init.returncode,
            "publish_rc": p_pub.returncode,
            "verify_rc": p_ver.returncode,
            "verify_integrity": ver_json.get("integrity"),
            "search_rc": p_search.returncode,
            "revoke_rc": p_rev.returncode,
            "pseudonymous_extension_id": s15.pseudonymize_id(ext_id or "none", "extension"),
            "artifact_sha256": artifact_sha256,
            "pre_revoke_observed_extensions": pre_rep["observed_adoption"]["counts"]["signed_extensions"],
            "post_revoke_observed_extensions": post_rep["observed_adoption"]["counts"]["signed_extensions"],
            "zero_private_field_leakage": no_private_leak,
        },
        "stage_3_live_migration_kit_completion": {
            "pass": stage3_pass,
            "audit_rc": p_audit.returncode,
            "audit_digest": audit_digest,
            "archetypes": kit_results,
            "observed_migrations": kit_rep["observed_adoption"]["counts"]["cohort_migrations"],
            "observed_archetypes": kit_rep["observed_adoption"]["counts"]["observed_archetypes"],
        },
        "jsonl_audit_path": str(jsonl_out) if jsonl_out is not None else None,
        "jsonl_records": len(audit_rows),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--bin",
        default=str(ROOT / "target" / "debug" / "franken-node"),
        help="Path to compiled franken-node binary.",
    )
    parser.add_argument("--jsonl-out", type=Path, help="Path to write redacted JSONL audit.")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary.")
    args = parser.parse_args()

    result = run_e2e(Path(args.bin), args.jsonl_out)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(
            f"{'PASS' if result['overall_pass'] else 'FAIL'}: "
            f"repo={result['stage_1_real_repo_empty_adoption']['readiness_verdict']}/"
            f"{result['stage_1_real_repo_empty_adoption']['observed_adoption_verdict']} "
            f"ext={result['stage_2_live_extension_onboarding_and_revocation']['pre_revoke_observed_extensions']}"
            f"->{result['stage_2_live_extension_onboarding_and_revocation']['post_revoke_observed_extensions']} "
            f"kits={result['stage_3_live_migration_kit_completion']['observed_migrations']}/5"
        )
    return 0 if result["overall_pass"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
