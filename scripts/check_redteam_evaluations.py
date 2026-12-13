#!/usr/bin/env python3
"""bd-3id1: Red-team and independent evaluations — verification gate."""

import json
import os
import re
import sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging
from scripts.check_placeholder_surface_inventory import _advance_rust_non_code
IMPL = os.path.join(ROOT, "crates", "franken-node", "src", "tools",
                     "redteam_evaluations.rs")
MOD_RS = os.path.join(ROOT, "crates", "franken-node", "src", "tools", "mod.rs")
SPEC = os.path.join(ROOT, "docs", "specs", "section_16", "bd-3id1_contract.md")

BEAD = "bd-3id1"
SECTION = "16"

REQUIRED_SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational"]
REQUIRED_TYPES = ["RedTeam", "PenetrationTest", "SecurityAudit", "IndependentReview", "FormalVerification"]
REQUIRED_STATUSES = ["Open", "InProgress", "Resolved", "Verified"]
REQUIRED_CODES = [f"RTE-{str(i).zfill(3)}" for i in range(1, 11)] + ["RTE-ERR-001", "RTE-ERR-002"]
REQUIRED_INVARIANTS = [
    "INV-RTE-SCOPED", "INV-RTE-DETERMINISTIC", "INV-RTE-CLASSIFIED",
    "INV-RTE-TRACKED", "INV-RTE-VERSIONED", "INV-RTE-AUDITABLE",
]


def _read(p):
    with open(p) as f:
        return f.read()


def _catalog_hash_wiring(src: str) -> bool:
    """Static protocol check. Runtime byte vectors exercise the actual producer."""
    code = []
    pos = 0
    while pos < len(src):
        end = _advance_rust_non_code(src, pos)
        if end is None:
            code.append(src[pos])
            pos += 1
        else:
            # Retain exactly the domain separator. Comments and arbitrary
            # string literals cannot supply missing operations or fields.
            literal = src[pos:end]
            if literal == '"redteam_evaluations_hash_v1:"':
                code.append(literal)
            else:
                code.append(" " if literal.startswith("/") else "<?>")
            pos = end
    production = "".join(code)
    production = re.split(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]", production, maxsplit=1)[0]
    compact = "".join(production.split())
    signature = "fncompute_catalog_content_hash("
    if compact.count(signature) != 1 or compact.count("fngenerate_catalog(") != 1:
        return False
    caller = compact.split("fngenerate_catalog(", 1)[1].split("fn", 1)[0]
    if ("letcontent_hash=compute_catalog_content_hash(self.engagements.len(),"
            "total_findings,&self.schema_version,&by_type,&by_severity,);" not in caller
            or "by_type,by_severity,content_hash," not in caller):
        return False
    helper = compact.split(signature, 1)[1]
    params, _, tail = helper.partition("{")
    if not all(f"{name}:&BTreeMap<String,usize>" in params for name in ("by_type", "by_severity")):
        return False
    body = tail.partition("}")[0]
    updates = [
        'b"redteam_evaluations_hash_v1:"',
        "(total_engagementsasu64).to_le_bytes()",
        "(total_findingsasu64).to_le_bytes()",
    ]
    for field in ("schema_version", "by_type_json", "by_severity_json"):
        updates.extend([
            f"(u64::try_from({field}.len()).unwrap_or(u64::MAX)).to_le_bytes()",
            f"{field}.as_bytes()",
        ])
    return (
        body.startswith("letmuthasher=Sha256::new();")
        and body.endswith("hex::encode(hasher.finalize())")
        and all(f"let{field}_json=serde_json::to_string({field}).unwrap_or_default();" in body
                for field in ("by_type", "by_severity"))
        and re.findall(r"hasher\.update\(([^;]*)\);", body) == updates
    )


def _checks():
    results = []
    def ok(name, passed, detail=""):
        results.append({"check": name, "passed": passed, "detail": detail})

    src = _read(IMPL)

    ok("source_exists", os.path.isfile(IMPL), IMPL)
    ok("module_wiring", "pub mod redteam_evaluations;" in _read(MOD_RS), "tools/mod.rs")

    found_sev = [s for s in REQUIRED_SEVERITIES if s in src]
    ok("severity_levels", len(found_sev) >= 5, f"{len(found_sev)}/5")

    found_types = [t for t in REQUIRED_TYPES if t in src]
    ok("evaluation_types", len(found_types) >= 5, f"{len(found_types)}/5")

    found_sts = [s for s in REQUIRED_STATUSES if s in src]
    ok("remediation_statuses", len(found_sts) >= 4, f"{len(found_sts)}/4")

    ok("status_transitions", "valid_transitions" in src, "State machine enforcement")

    for st in ["Engagement", "Finding", "EvaluationCatalog", "RedTeamEvaluations"]:
        ok(f"struct_{st}", f"struct {st}" in src, st)

    ok("scope_validation", "scope" in src and "rules_of_engagement" in src, "Scope and rules")
    ok("confidence_scoring", "confidence_score" in src, "Confidence score 0.0-1.0")
    ok("remediation_tracking", "update_remediation" in src, "Status transitions for findings")
    ok("catalog_generation", "generate_catalog" in src and "EvaluationCatalog" in src, "Catalog with by_type/by_severity")
    ok(
        "catalog_hashing",
        _catalog_hash_wiring(src),
        "Static v1 catalog wiring for both totals, schema and ordered type/severity distributions",
    )

    found_codes = [c for c in REQUIRED_CODES if c in src]
    ok("event_codes", len(found_codes) >= 12, f"{len(found_codes)}/12")

    found_invs = [i for i in REQUIRED_INVARIANTS if i in src]
    ok("invariants", len(found_invs) >= 6, f"{len(found_invs)}/6")

    ok("audit_log", "RteAuditRecord" in src and "export_audit_log_jsonl" in src, "JSONL export")
    ok("schema_version", "SCHEMA_VERSION" in src and "rte-v1.0" in src, "rte-v1.0")
    ok("spec_alignment", os.path.isfile(SPEC), SPEC)

    test_count = len(re.findall(r"#\[test\]", src))
    ok("test_coverage", test_count >= 22, f"{test_count} tests (>=22)")

    return results


def self_test():
    results = _checks()
    assert len(results) >= 15
    for r in results:
        assert "check" in r and "passed" in r
    print(f"self_test: {len(results)} checks OK", file=sys.stderr)
    return True


def main():
    logger = configure_test_logging("check_redteam_evaluations")
    as_json = "--json" in sys.argv
    if "--self-test" in sys.argv:
        self_test(); return

    results = _checks()
    passed = sum(1 for r in results if r["passed"])
    total = len(results)
    verdict = "PASS" if passed == total else "FAIL"

    if as_json:
        print(json.dumps({
            "bead_id": BEAD, "section": SECTION,
            "gate_script": os.path.basename(__file__),
            "checks_passed": passed, "checks_total": total,
            "verdict": verdict, "checks": results,
        }, indent=2))
    else:
        for r in results:
            mark = "PASS" if r["passed"] else "FAIL"
            print(f"  [{mark}] {r['check']}: {r['detail']}")
        print(f"\n{BEAD}: {passed}/{total} checks — {verdict}")

    sys.exit(0 if verdict == "PASS" else 1)


if __name__ == "__main__":
    main()
