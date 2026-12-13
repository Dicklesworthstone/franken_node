#!/usr/bin/env python3
"""Section 10 plan acceptance-evidence recovery and traceability gate (bd-reality-20260923-26n9r.88).

Recovers acceptance evidence, canonical enforcement, owner, Cargo feature,
recovered commands, and behavioral probes + failing controls across ALL 322
Section 10 checkboxes in `docs/plans/PLAN_TO_CREATE_FRANKEN_NODE.md`:

- Retains the first 110 obligations (10.0..10.12) without uniform artifact lists
  and the last 212 obligations (10.13..10.21) with artifact lists.
- Classifies every cited path strictly into:
    current | equivalent | generated | historical | absent
  with explicit scope & role verification on all 59 basename candidates (rejecting
  ambiguous matches and role mismatches such as `src/` -> `tests/`).
- Detects ambiguity, renamed targets, missing generated output, duplicate
  historical IDs, and moved plan source lines.
- Executes behavioral domain probes + failing controls across Sections 10.13..10.21
  (connector lifecycle, durable ledger, Cx operations, substrate calls, engine
  boundary, proof enforcement, peer participation, graph quarantine,
  trajectory-driven rollback) even when all literal paths resolve (e.g. 10.16).
- Emits per-row JSONL with old/new paths, digest, evidence class, assertion,
  command, status, and exact accepted/rejected sets.
- Enforces: no unresolved current obligation may pass (exit 1 when blocked).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
try:
    from scripts.lib.test_logger import configure_test_logging
except Exception:  # pragma: no cover
    def configure_test_logging(_name: str) -> Any:
        import logging

        return logging.getLogger(_name)

SCHEMA_VERSION = "franken-node/section-10-plan-traceability/v1"
DEFAULT_PLAN_PATH = ROOT / "docs" / "plans" / "PLAN_TO_CREATE_FRANKEN_NODE.md"
DEFAULT_BEADS_PATH = ROOT / ".beads" / "issues.jsonl"
DEFAULT_INVENTORY_PATH = (
    ROOT / "artifacts" / "section_10" / "section_10_plan_traceability_inventory.json"
)

EVIDENCE_CLASSES = ("current", "equivalent", "generated", "historical", "absent")
CLEAN_VERDICTS = {"PASS", "PASSED", "COMPLETED", "OK", "TRUE"}

SECTION_METADATA: dict[str, dict[str, str]] = {
    "10.0": {"owner": "program_initiatives", "feature": "default", "domain": "top_10_initiatives"},
    "10.1": {"owner": "charter_governance", "feature": "docs-policy", "domain": "charter_split_governance"},
    "10.2": {"owner": "compatibility_core", "feature": "default", "domain": "compatibility_core"},
    "10.3": {"owner": "migration_system", "feature": "admin-tools", "domain": "migration_system"},
    "10.4": {"owner": "extension_ecosystem", "feature": "default", "domain": "extension_registry_trust"},
    "10.5": {"owner": "security_policy", "feature": "policy-engine", "domain": "security_policy_surfaces"},
    "10.6": {"owner": "performance_packaging", "feature": "default", "domain": "performance_packaging"},
    "10.7": {"owner": "conformance_verification", "feature": "verifier-tools", "domain": "conformance_verification"},
    "10.8": {"owner": "operational_readiness", "feature": "control-plane", "domain": "operational_readiness"},
    "10.9": {"owner": "moonshot_disruption", "feature": "advanced-features", "domain": "moonshot_disruption"},
    "10.10": {"owner": "fcp_hardening_interop", "feature": "control-plane", "domain": "fcp_hardening_interop"},
    "10.11": {"owner": "fsqlite_runtime_systems", "feature": "control-plane", "domain": "fsqlite_runtime_systems"},
    "10.12": {"owner": "frontier_programs", "feature": "advanced-features", "domain": "frontier_programs"},
    "10.13": {"owner": "connector_lifecycle", "feature": "control-plane", "domain": "connector_lifecycle"},
    "10.14": {"owner": "durable_ledger_control", "feature": "remote-ops", "domain": "durable_ledger"},
    "10.15": {"owner": "asupersync_cx", "feature": "asupersync-transport", "domain": "cx_operations"},
    "10.16": {"owner": "adjacent_substrates", "feature": "default", "domain": "substrate_calls"},
    "10.17": {"owner": "engine_boundary_radical", "feature": "advanced-features", "domain": "engine_boundary"},
    "10.18": {"owner": "vef_proof_enforcement", "feature": "verifier-tools", "domain": "proof_enforcement"},
    "10.19": {"owner": "atc_federation", "feature": "advanced-features", "domain": "peer_participation"},
    "10.20": {"owner": "dgis_graph_quarantine", "feature": "advanced-features", "domain": "graph_quarantine"},
    "10.21": {"owner": "bpet_trajectory_rollback", "feature": "advanced-features", "domain": "trajectory_driven_rollback"},
}

OWNER_FOLLOWUP_BEADS: dict[str, dict[str, str]] = {
    "10.19": {
        "impl_bead": "bd-reality-20260923-26n9r.96",
        "verifier_bead": "bd-reality-20260923-26n9r.97",
    },
    "10.20": {
        "impl_bead": "bd-reality-20260923-26n9r.98",
        "verifier_bead": "bd-reality-20260923-26n9r.99",
    },
    "10.21": {
        "impl_bead": "bd-reality-20260923-26n9r.98",
        "verifier_bead": "bd-reality-20260923-26n9r.99",
    },
    "10.13": {
        "impl_bead": "bd-reality-20260923-26n9r.100",
        "verifier_bead": "bd-reality-20260923-26n9r.101",
    },
    "10.14": {
        "impl_bead": "bd-reality-20260923-26n9r.100",
        "verifier_bead": "bd-reality-20260923-26n9r.101",
    },
    "10.15": {
        "impl_bead": "bd-reality-20260923-26n9r.100",
        "verifier_bead": "bd-reality-20260923-26n9r.101",
    },
    "10.4": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
    "10.5": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
    "10.10": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
    "10.11": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
    "10.12": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
    "10.16": {
        "impl_bead": "bd-reality-20260923-26n9r.102",
        "verifier_bead": "bd-reality-20260923-26n9r.103",
    },
}

# Behavioral probes + failing-control consumer tests across Sections 10.13..10.21
DOMAIN_BEHAVIORAL_PROBES: list[dict[str, Any]] = [
    {
        "section": "10.13",
        "domain": "connector_lifecycle",
        "assertion": "Connector lifecycle FSM enforces legal transitions and rejects illegal transitions",
        "action_cmd": [sys.executable, "scripts/check_connector_lifecycle.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_connector_lifecycle.py"],
    },
    {
        "section": "10.14",
        "domain": "durable_ledger",
        "assertion": "Durable evidence ledger enforces schema/chain invariants and rejects malformed entries",
        "action_cmd": [sys.executable, "scripts/check_evidence_ledger.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_evidence_ledger.py"],
    },
    {
        "section": "10.15",
        "domain": "cx_operations",
        "assertion": "Control-plane Cx operations enforce ambient-authority ban and reject unguarded ambient calls",
        "action_cmd": [sys.executable, "scripts/check_ambient_authority.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_ambient_authority.py"],
    },
    {
        "section": "10.16",
        "domain": "substrate_calls",
        "assertion": "Adjacent substrate dependency map & policy cover 100% of live modules and reject unmapped/blanket wildcards",
        "action_cmd": [sys.executable, "scripts/check_substrate_dependency_map.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_substrate_dependency_map.py", "tests/test_check_adjacent_substrate_policy.py"],
    },
    {
        "section": "10.17",
        "domain": "engine_boundary",
        "assertion": "L2 engine-boundary N-version semantic oracle checks runtime divergence and rejects semantic mismatch",
        "action_cmd": [sys.executable, "scripts/check_nversion_oracle.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_nversion_oracle.py"],
    },
    {
        "section": "10.18",
        "domain": "proof_enforcement",
        "assertion": "VEF proof verifier enforces proof validity and rejects tampered/stale proofs",
        "action_cmd": [sys.executable, "scripts/check_vef_proof_verifier.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_vef_proof_verifier.py"],
    },
    {
        "section": "10.19",
        "domain": "peer_participation",
        "assertion": "ATC federation enforces Sybil-resistant peer participation controls and main registration",
        "action_cmd": [sys.executable, "scripts/check_atc_participation.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_atc_participation.py"],
    },
    {
        "section": "10.20",
        "domain": "graph_quarantine",
        "assertion": "DGIS barrier planner enforces graph quarantine barriers and rejects unblocked contagion paths",
        "action_cmd": [sys.executable, "scripts/check_dgis_barrier.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_dgis_barrier.py"],
    },
    {
        "section": "10.21",
        "domain": "trajectory_driven_rollback",
        "assertion": "BPET migration gate enforces phenotype trajectory hazard bounds and rejects unstable regimes",
        "action_cmd": [sys.executable, "scripts/check_bpet_migration_gate.py", "--json"],
        "failing_control_cmd": [sys.executable, "-m", "pytest", "-q", "tests/test_check_bpet_migration_gate.py"],
    },
]

_SEC_RE = re.compile(r"^###\s+(10\.\d+)\s+(.*)$")
_CB_RE = re.compile(r"^-\s+\[( |x|X)\]\s+(.*)$")
_BT = chr(96)
_BT_RE = re.compile(_BT + r"([^" + _BT + r"]+)" + _BT)
_BEAD_ID_RE = re.compile(r"\bbd-[a-z0-9]{2,8}\b")
_SCRIPT_PATH_RE = re.compile(r"scripts/[A-Za-z0-9_.\-/]+\.py")
_PYTEST_PATH_RE = re.compile(r"tests/[A-Za-z0-9_.\-/]+\.py")
_RUST_PATH_RE = re.compile(r"(?:crates/franken-node/)?(?:src|tests)/[A-Za-z0-9_.\-/]+\.rs")
_SPEC_PATH_RE = re.compile(r"docs/specs/[A-Za-z0-9_.\-/]+\.md")
_STOP_TOKENS = {
    "md", "rs", "json", "csv", "log", "jsonl", "yml", "yaml", "py", "txt",
    "docs", "specs", "tests", "src", "crates", "franken", "node", "artifacts",
    "section", "integration", "conformance", "security", "perf", "contract",
    "report", "evidence", "verification", "check", "test", "mod", "lib",
}


def normalize_title(text: str) -> str:
    cleaned = re.sub(r"^\[[\d.]+\]\s*", "", text.strip())
    cleaned = re.sub(r"\.$", "", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def sha256_file(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def infer_path_role(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith(".github/workflows/"):
        return "workflow"
    if norm.startswith(("docs/", "spec/")) or norm.endswith(".md"):
        return "doc"
    if norm.startswith(("tests/", "crates/franken-node/tests/", "fuzz/")) or "/tests/" in norm:
        return "test"
    if norm.startswith(("fixtures/",)):
        return "fixture"
    if norm.startswith(("benchmarks/",)):
        return "benchmark"
    if norm.startswith(("artifacts/",)):
        return "artifact"
    if norm.startswith(("tools/", "scripts/", "services/")):
        return "tool"
    if norm.startswith(("src/", "crates/", "sdk/")):
        return "src"
    return "other"


def is_generated_output_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.startswith(("benchmarks/",)):
        return True
    if norm.startswith("artifacts/") and any(
        norm.endswith(ext) for ext in (".log", ".csv", ".jsonl", ".json", ".svg", ".html")
    ):
        return True
    return False


def _stem_tokens(rel_path: str) -> set[str]:
    stem = Path(rel_path).stem.lower()
    return {tok for tok in re.split(r"[^a-z0-9]+", stem) if len(tok) >= 3 and tok not in _STOP_TOKENS}


def _roles_compatible(expected_role: str, actual_role: str, candidate_path: str) -> bool:
    if expected_role == actual_role:
        return True
    # Rust inline #[cfg(test)] inside a src/ module can legitimately carry unit/conformance tests
    # ONLY when expected is `test` and actual is `src` (never the reverse: a test file cannot satisfy a `src` module!).
    if expected_role == "test" and actual_role == "src":
        return True
    if expected_role == "tool" and actual_role == "src" and "/tools/" in candidate_path:
        return True
    if expected_role == "artifact" and actual_role in ("artifact", "doc") and "artifacts/" in candidate_path:
        return True
    return False


def parse_section_10_plan(plan_path: Path = DEFAULT_PLAN_PATH) -> list[dict[str, Any]]:
    lines = plan_path.read_text(encoding="utf-8").splitlines()
    in_section_10 = False
    cur_sec: str | None = None
    tasks: list[dict[str, Any]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("## 10."):
            in_section_10 = True
            i += 1
            continue
        if in_section_10 and line.startswith("## ") and not line.startswith("## 10."):
            break
        if in_section_10:
            ms = _SEC_RE.match(line)
            if ms:
                cur_sec = ms.group(1)
                i += 1
                continue
            if cur_sec is not None:
                mc = _CB_RE.match(line)
                if mc:
                    criterion = ""
                    artifacts: list[str] = []
                    j = i + 1
                    while j < len(lines) and lines[j].startswith("  "):
                        sub = lines[j].strip()
                        if sub.startswith(f"{_BT}Acceptance Criteria:{_BT}"):
                            criterion = sub.split(f"{_BT}Acceptance Criteria:{_BT}", 1)[1].strip()
                        elif sub.startswith(f"{_BT}Artifacts:{_BT}"):
                            rest = sub.split(f"{_BT}Artifacts:{_BT}", 1)[1]
                            artifacts.extend(_BT_RE.findall(rest))
                        j += 1
                    tasks.append(
                        {
                            "section": cur_sec,
                            "source_line": i + 1,
                            "checked_in_plan": mc.group(1).lower() == "x",
                            "title": mc.group(2).strip(),
                            "criterion": criterion,
                            "listed_artifacts": artifacts,
                            "has_uniform_artifact_list": len(artifacts) > 0,
                        }
                    )
                    i = j
                    continue
        i += 1
    return tasks


def load_beads_index(beads_path: Path = DEFAULT_BEADS_PATH) -> tuple[dict[str, list[dict[str, Any]]], dict[str, dict[str, Any]]]:
    by_norm: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_id: dict[str, dict[str, Any]] = {}
    if not beads_path.is_file():
        return by_norm, by_id
    with beads_path.open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            row = json.loads(line)
            bid = str(row.get("id", ""))
            if bid:
                by_id[bid] = row
            title = str(row.get("title", ""))
            if title:
                by_norm[normalize_title(title)].append(row)
    return by_norm, by_id


def build_repo_indexes(root: Path = ROOT) -> tuple[dict[str, list[str]], dict[str, dict[str, list[str]]]]:
    basename_map: dict[str, list[str]] = defaultdict(list)
    bead_mentions: dict[str, dict[str, list[str]]] = defaultdict(
        lambda: {"scripts": [], "tests": [], "rust": [], "specs": []}
    )
    skip_dirs = {".git", "target", "node_modules", "__pycache__", ".venv", "venv"}
    for path in root.rglob("*"):
        if any(part in skip_dirs for part in path.parts):
            continue
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        basename_map[path.name].append(rel)
        bucket = None
        if rel.startswith("scripts/") and path.suffix in (".py", ".sh"):
            bucket = "scripts"
        elif (rel.startswith("tests/") or rel.startswith("crates/franken-node/tests/")) and path.suffix in (".py", ".rs"):
            bucket = "tests"
        elif rel.startswith("crates/franken-node/src/") and path.suffix == ".rs":
            bucket = "rust"
        elif rel.startswith("docs/specs/") and path.suffix == ".md":
            bucket = "specs"
        if bucket is not None:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for bid in set(_BEAD_ID_RE.findall(text)):
                bead_mentions[bid][bucket].append(rel)
    for k in basename_map:
        basename_map[k].sort()
    for bid in bead_mentions:
        for bucket in bead_mentions[bid]:
            bead_mentions[bid][bucket].sort()
    return basename_map, bead_mentions


def _inspect_evidence_dir(root: Path, section: str, bead_id: str) -> dict[str, Any]:
    sec_dir = "section_" + section.replace(".", "_")
    ev_dir = root / "artifacts" / sec_dir / bead_id
    result: dict[str, Any] = {
        "evidence_dir": ev_dir.relative_to(root).as_posix() if ev_dir.is_dir() else None,
        "evidence_files": [],
        "historical_verdict": "MISSING_EVIDENCE_DIR",
        "historical_clean": False,
        "cited_scripts": [],
        "cited_pytests": [],
        "cited_rust": [],
        "cited_specs": [],
        "evidence_artifacts": [],
    }
    if not ev_dir.is_dir():
        return result

    blob_parts: list[str] = []
    ev_files: list[str] = []
    for p in sorted(ev_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        ev_files.append(rel)
        if p.suffix in (".json", ".md", ".txt"):
            try:
                blob_parts.append(p.read_text(encoding="utf-8", errors="ignore"))
            except OSError:
                pass
    result["evidence_files"] = ev_files
    result["evidence_artifacts"] = [
        f for f in ev_files if Path(f).name not in ("verification_evidence.json", "verification_summary.md", "check_report.json")
    ]

    # Prefer verification_evidence.json over check_report.json (alphabetical rglob puts check_report first!),
    # and never let a clean check_report.json mask a non-clean verification_evidence.json.
    primary_json: Path | None = None
    for preferred in ("verification_evidence.json", "check_report.json"):
        cand = ev_dir / preferred
        if cand.is_file():
            primary_json = cand
            break

    if primary_json is not None:
        try:
            data = json.loads(primary_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        verdict = (
            data.get("verdict")
            or data.get("status")
            or data.get("overall_status")
            or (
                "PASS"
                if (
                    data.get("all_pass") is True
                    or data.get("overall_pass") is True
                    or data.get("all_passed") is True
                )
                else "UNKNOWN"
            )
        )
        verdict_str = str(verdict)
        result["historical_verdict"] = verdict_str
        result["historical_clean"] = verdict_str.upper() in CLEAN_VERDICTS
    else:
        result["historical_verdict"] = "MISSING_JSON"
        result["historical_clean"] = False

    blob = "\n".join(blob_parts)
    result["cited_scripts"] = sorted({s for s in _SCRIPT_PATH_RE.findall(blob) if (root / s).is_file()})
    result["cited_pytests"] = sorted({s for s in _PYTEST_PATH_RE.findall(blob) if (root / s).is_file()})
    result["cited_rust"] = sorted(
        {
            (s if (root / s).is_file() else f"crates/franken-node/{s}")
            for s in _RUST_PATH_RE.findall(blob)
            if (root / s).is_file() or (root / "crates/franken-node" / s).is_file()
        }
    )
    result["cited_specs"] = sorted({s for s in _SPEC_PATH_RE.findall(blob) if (root / s).is_file()})
    return result


def resolve_artifact_path(
    raw_path: str,
    *,
    root: Path,
    section: str,
    bead_id: str,
    title: str,
    basename_map: dict[str, list[str]],
    ev_info: dict[str, Any],
    bead_mentions_for_id: dict[str, list[str]],
    has_recovered_command: bool,
) -> dict[str, Any]:
    """Resolve one plan-listed artifact path with strict scope/role classification."""
    has_glob = any(ch in raw_path for ch in "*?[]")
    expected_role = infer_path_role(raw_path)

    # 1. Direct or crates/franken-node prefixed match -> `current`
    if has_glob:
        direct_hits = sorted(p.relative_to(root).as_posix() for p in root.glob(raw_path) if p.is_file())
        if direct_hits:
            return {
                "old_path": raw_path,
                "new_paths": direct_hits,
                "resolution_mode": "direct_glob",
                "evidence_class": "current",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_canonical([(h, sha256_file(root / h)) for h in direct_hits]),
                "reason": f"glob matched {len(direct_hits)} committed files",
            }
        crate_hits = sorted(
            p.relative_to(root).as_posix()
            for p in (root / "crates/franken-node").glob(raw_path)
            if p.is_file()
        )
        if crate_hits:
            return {
                "old_path": raw_path,
                "new_paths": crate_hits,
                "resolution_mode": "crate_prefixed_glob",
                "evidence_class": "current",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_canonical([(h, sha256_file(root / h)) for h in crate_hits]),
                "reason": f"crate-prefixed glob matched {len(crate_hits)} files",
            }
    else:
        direct_path = root / raw_path
        if direct_path.is_file():
            return {
                "old_path": raw_path,
                "new_paths": [raw_path],
                "resolution_mode": "direct",
                "evidence_class": "current",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(direct_path),
                "reason": "exact repo path exists",
            }
        crate_path = root / "crates/franken-node" / raw_path
        if crate_path.is_file():
            rel_crate = crate_path.relative_to(root).as_posix()
            return {
                "old_path": raw_path,
                "new_paths": [rel_crate],
                "resolution_mode": "crate_prefixed",
                "evidence_class": "current",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(crate_path),
                "reason": "resolved under crates/franken-node workspace member",
            }

    # 2. Historical GitHub Actions workflow paths superseded by /dsr (RULE 0)
    if expected_role == "workflow":
        if has_recovered_command:
            return {
                "old_path": raw_path,
                "new_paths": ev_info["cited_scripts"] or bead_mentions_for_id["scripts"],
                "resolution_mode": "historical_workflow_superseded_by_dsr",
                "evidence_class": "historical",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": None,
                "reason": "GitHub Actions workflow superseded by /dsr + local checker script",
            }
        return {
            "old_path": raw_path,
            "new_paths": [],
            "resolution_mode": "absent",
            "evidence_class": "absent",
            "scope_verified": False,
            "ambiguous": False,
            "generated_present": False,
            "digest": None,
            "reason": "workflow path missing with no local checker replacement",
        }

    # 3. Basename candidate scope & behavior verification (explicitly checks ambiguity + role mismatch!)
    basename_audit_info: dict[str, Any] | None = None
    if not has_glob:
        bname = Path(raw_path).name
        candidates = basename_map.get(bname, [])
        if candidates:
            sec_tag = "section_" + section.replace(".", "_")
            expected_tokens = _stem_tokens(raw_path) | _stem_tokens(title)
            scoped_hits: list[str] = []
            role_mismatches: list[str] = []
            for cand in candidates:
                actual_role = infer_path_role(cand)
                if not _roles_compatible(expected_role, actual_role, cand):
                    role_mismatches.append(f"{cand} (expected={expected_role}, actual={actual_role})")
                    continue
                bead_match = bead_id in cand
                sec_match = sec_tag in cand or section in cand
                tok_overlap = bool(expected_tokens & _stem_tokens(cand))
                content_bead_hit = False
                if not (bead_match or sec_match):
                    try:
                        content_bead_hit = bead_id in (root / cand).read_text(
                            encoding="utf-8", errors="ignore"
                        )
                    except OSError:
                        content_bead_hit = False
                if bead_match or sec_match or content_bead_hit or (tok_overlap and len(candidates) == 1):
                    scoped_hits.append(cand)

            basename_audit_info = {
                "is_basename_candidate": True,
                "candidate_count": len(candidates),
                "candidates": candidates,
                "role_expected": expected_role,
                "role_mismatches": role_mismatches,
            }
            if len(candidates) > 1 and len(scoped_hits) != 1:
                return {
                    "old_path": raw_path,
                    "new_paths": candidates,
                    "resolution_mode": "basename_ambiguous",
                    "evidence_class": "absent",
                    "scope_verified": False,
                    "ambiguous": True,
                    "generated_present": False,
                    "digest": None,
                    "basename_audit": basename_audit_info,
                    "reason": f"ambiguous basename ({len(candidates)} matches, {len(scoped_hits)} scope-matched)",
                }
            if len(scoped_hits) == 1:
                chosen = scoped_hits[0]
                return {
                    "old_path": raw_path,
                    "new_paths": [chosen],
                    "resolution_mode": "basename_verified_equivalent",
                    "evidence_class": "equivalent",
                    "scope_verified": True,
                    "ambiguous": False,
                    "generated_present": True,
                    "digest": sha256_file(root / chosen),
                    "basename_audit": basename_audit_info,
                    "reason": "single basename candidate verified for role and domain/bead scope",
                }
            # Otherwise role mismatch fell through: record it and attempt canonical bead-linked equivalent below!

    # 4. Canonical bead-linked equivalents (spec contract, Rust impl, test file, evidence artifact)
    sec_dir = "section_" + section.replace(".", "_")
    if expected_role == "doc":
        canon_spec = f"docs/specs/{sec_dir}/{bead_id}_contract.md"
        spec_cands = []
        if (root / canon_spec).is_file():
            spec_cands = [canon_spec]
        elif ev_info["cited_specs"]:
            spec_cands = ev_info["cited_specs"]
        elif bead_mentions_for_id["specs"]:
            spec_cands = bead_mentions_for_id["specs"]
        if spec_cands:
            chosen = spec_cands[0]
            out = {
                "old_path": raw_path,
                "new_paths": [chosen],
                "resolution_mode": "canonical_spec_equivalent",
                "evidence_class": "equivalent",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(root / chosen),
                "reason": f"resolved to canonical bead spec contract ({bead_id})",
            }
            if basename_audit_info:
                out["basename_audit"] = basename_audit_info
            return out

    if expected_role in ("src", "tool"):
        rust_cands = ev_info["cited_rust"] or bead_mentions_for_id["rust"]
        if rust_cands:
            out = {
                "old_path": raw_path,
                "new_paths": rust_cands[:3],
                "resolution_mode": "canonical_rust_equivalent",
                "evidence_class": "equivalent",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(root / rust_cands[0]),
                "reason": f"resolved to canonical Rust module citing {bead_id}",
            }
            if basename_audit_info:
                out["basename_audit"] = basename_audit_info
            return out

    if expected_role == "test":
        test_cands = (
            [t for t in bead_mentions_for_id["tests"] if t.endswith(".rs")]
            or ev_info["cited_pytests"]
            or bead_mentions_for_id["tests"]
            or ev_info["cited_rust"]
        )
        if test_cands:
            out = {
                "old_path": raw_path,
                "new_paths": test_cands[:3],
                "resolution_mode": "canonical_test_equivalent",
                "evidence_class": "equivalent",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(root / test_cands[0]),
                "reason": f"resolved to canonical test/verification suite citing {bead_id}",
            }
            if basename_audit_info:
                out["basename_audit"] = basename_audit_info
            return out

    # 5. Generated outputs (artifacts/10.XX/*, benchmarks/*): check if equivalent artifact exists in section evidence dir;
    # otherwise classify honestly as `generated` with `generated_present=False` (missing generated output!).
    if is_generated_output_path(raw_path):
        if ev_info["evidence_artifacts"]:
            chosen = ev_info["evidence_artifacts"][0]
            out = {
                "old_path": raw_path,
                "new_paths": ev_info["evidence_artifacts"][:3],
                "resolution_mode": "section_evidence_artifact_equivalent",
                "evidence_class": "equivalent",
                "scope_verified": True,
                "ambiguous": False,
                "generated_present": True,
                "digest": sha256_file(root / chosen),
                "reason": f"resolved to committed artifact in {ev_info['evidence_dir']}",
            }
            if basename_audit_info:
                out["basename_audit"] = basename_audit_info
            return out
        if has_recovered_command:
            return {
                "old_path": raw_path,
                "new_paths": [],
                "resolution_mode": "generated_missing",
                "evidence_class": "generated",
                "scope_verified": False,
                "ambiguous": False,
                "generated_present": False,
                "digest": None,
                "reason": "generated output missing on disk (producer command recovered, output absent)",
            }

    out = {
        "old_path": raw_path,
        "new_paths": [],
        "resolution_mode": "absent",
        "evidence_class": "absent",
        "scope_verified": False,
        "ambiguous": False,
        "generated_present": False,
        "digest": None,
        "reason": "no direct, crate-prefixed, scope-verified basename, or canonical equivalent found",
    }
    if basename_audit_info:
        out["basename_audit"] = basename_audit_info
    return out


def execute_domain_probes(root: Path = ROOT) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for spec in DOMAIN_BEHAVIORAL_PROBES:
        a_proc = subprocess.run(
            spec["action_cmd"], cwd=root, capture_output=True, text=True, timeout=120
        )
        fc_proc = subprocess.run(
            spec["failing_control_cmd"], cwd=root, capture_output=True, text=True, timeout=180
        )
        action_pass = a_proc.returncode == 0
        fc_pass = fc_proc.returncode == 0
        results.append(
            {
                "section": spec["section"],
                "domain": spec["domain"],
                "assertion": spec["assertion"],
                "action_command": " ".join(spec["action_cmd"][1:]),
                "action_rc": a_proc.returncode,
                "action_pass": action_pass,
                "failing_control_command": " ".join(spec["failing_control_cmd"][1:]),
                "failing_control_rc": fc_proc.returncode,
                "failing_control_pass": fc_pass,
                "overall_pass": action_pass and fc_pass,
            }
        )
    return results


def build_traceability_report(
    *,
    root: Path = ROOT,
    plan_path: Path = DEFAULT_PLAN_PATH,
    beads_path: Path = DEFAULT_BEADS_PATH,
    baseline_inventory_path: Path | None = None,
    execute_probes: bool = False,
) -> dict[str, Any]:
    tasks = parse_section_10_plan(plan_path)
    by_norm, _by_id = load_beads_index(beads_path)
    basename_map, bead_mentions = build_repo_indexes(root)

    # Optional moved-line check against baseline inventory
    baseline_lines: dict[str, int] = {}
    if baseline_inventory_path is not None and baseline_inventory_path.is_file():
        try:
            prev = json.loads(baseline_inventory_path.read_text(encoding="utf-8"))
            for row in prev.get("tasks") or []:
                hid = str(row.get("historical_id", ""))
                if hid and isinstance(row.get("source_line"), int):
                    baseline_lines[hid] = row["source_line"]
        except (OSError, json.JSONDecodeError):
            baseline_lines = {}

    rows: list[dict[str, Any]] = []
    seen_ids: Counter[str] = Counter()
    duplicate_ids: list[str] = []
    moved_lines: list[dict[str, Any]] = []
    evidence_class_counts: Counter[str] = Counter()
    resolution_mode_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    section_summary: dict[str, dict[str, int]] = {}
    basename_audit_rows: list[dict[str, Any]] = []

    done_only_count = 0
    total_artifact_occurrences = 0
    accepted_set: list[str] = []
    rejected_set: list[str] = []

    for task in tasks:
        sec = task["section"]
        title = task["title"]
        norm = normalize_title(title)
        matched_beads = by_norm.get(norm, [])
        bead = matched_beads[0] if matched_beads else None
        historical_id = str(bead["id"]) if bead else f"UNMATCHED:{sec}:L{task['source_line']}"
        seen_ids[historical_id] += 1
        if seen_ids[historical_id] == 2:
            duplicate_ids.append(historical_id)

        if historical_id in baseline_lines and baseline_lines[historical_id] != task["source_line"]:
            moved_lines.append(
                {
                    "historical_id": historical_id,
                    "section": sec,
                    "expected_line": baseline_lines[historical_id],
                    "actual_line": task["source_line"],
                }
            )

        close_reason = str((bead or {}).get("close_reason", "")).strip()
        if close_reason.lower() == "done":
            done_only_count += 1
        criterion = task["criterion"] or str((bead or {}).get("acceptance_criteria", "")).strip()

        ev_info = _inspect_evidence_dir(root, sec, historical_id)
        mentions = bead_mentions.get(
            historical_id, {"scripts": [], "tests": [], "rust": [], "specs": []}
        )

        # Recover canonical command
        sec_gate = f"scripts/check_section_{sec.replace('.', '_')}_gate.py"
        sec_gate_exists = (root / sec_gate).is_file()
        checker_scripts = ev_info["cited_scripts"] or [
            s for s in mentions["scripts"] if not Path(s).name.startswith("check_section_")
        ]
        pytest_suites = ev_info["cited_pytests"] or [
            t for t in mentions["tests"] if t.endswith(".py")
        ]
        rust_sources = ev_info["cited_rust"] or mentions["rust"]

        if checker_scripts:
            recovered_command = f"python3 {checker_scripts[0]} --json"
        elif pytest_suites:
            recovered_command = f"pytest -q {pytest_suites[0]}"
        elif sec_gate_exists:
            recovered_command = f"python3 {sec_gate} --json"
        else:
            recovered_command = ""

        has_cmd = bool(recovered_command)
        artifact_resolutions: list[dict[str, Any]] = []
        old_paths: list[str] = []
        new_paths: list[str] = []

        for raw_p in task["listed_artifacts"]:
            total_artifact_occurrences += 1
            old_paths.append(raw_p)
            res = resolve_artifact_path(
                raw_p,
                root=root,
                section=sec,
                bead_id=historical_id,
                title=title,
                basename_map=basename_map,
                ev_info=ev_info,
                bead_mentions_for_id=mentions,
                has_recovered_command=has_cmd,
            )
            artifact_resolutions.append(res)
            evidence_class_counts[res["evidence_class"]] += 1
            resolution_mode_counts[res["resolution_mode"]] += 1
            for np in res["new_paths"]:
                if np not in new_paths:
                    new_paths.append(np)
            if "basename_audit" in res:
                basename_audit_rows.append(
                    {
                        "section": sec,
                        "historical_id": historical_id,
                        "old_path": raw_p,
                        "resolution_mode": res["resolution_mode"],
                        "evidence_class": res["evidence_class"],
                        "scope_verified": res["scope_verified"],
                        "ambiguous": res["ambiguous"],
                        "new_paths": res["new_paths"],
                        "basename_audit": res["basename_audit"],
                    }
                )

        # For the first 110 obligations without uniform Artifacts lists, link canonical evidence/enforcement
        if not task["listed_artifacts"]:
            canon_paths = (
                checker_scripts[:1]
                + pytest_suites[:1]
                + rust_sources[:1]
                + ([ev_info["evidence_dir"] + "/verification_evidence.json"] if ev_info["evidence_dir"] and (root / ev_info["evidence_dir"] / "verification_evidence.json").is_file() else [])
            )
            for cp in canon_paths:
                if cp not in new_paths:
                    new_paths.append(cp)

        # Determine overall task evidence class and obligation status
        has_ambiguous = any(r["ambiguous"] for r in artifact_resolutions)
        has_absent = any(r["evidence_class"] == "absent" for r in artifact_resolutions)
        has_gen_missing = any(
            r["evidence_class"] == "generated" and not r["generated_present"]
            for r in artifact_resolutions
        )

        if has_ambiguous:
            task_ev_class = "absent"
            task_status = "blocked_ambiguous"
        elif has_absent or (not has_cmd and not new_paths):
            task_ev_class = "absent"
            task_status = "blocked_absent"
        elif has_gen_missing:
            task_ev_class = "generated"
            task_status = "blocked_generated_missing"
        elif not ev_info["historical_clean"]:
            task_ev_class = (
                "equivalent"
                if any(r["evidence_class"] == "equivalent" for r in artifact_resolutions)
                else "current"
            )
            task_status = "blocked_historical_non_clean"
        elif artifact_resolutions and all(r["evidence_class"] == "current" for r in artifact_resolutions):
            task_ev_class = "current"
            task_status = "pass_current"
        elif artifact_resolutions:
            task_ev_class = "equivalent"
            task_status = "pass_equivalent"
        else:
            # First 110 obligations with recovered command + clean evidence
            task_ev_class = "current" if checker_scripts else "equivalent"
            task_status = "pass_current" if checker_scripts else "pass_equivalent"

        status_counts[task_status] += 1
        if task_status in ("pass_current", "pass_equivalent"):
            accepted_set.append(historical_id)
        else:
            rejected_set.append(historical_id)

        sec_meta = SECTION_METADATA.get(sec, {"owner": f"section_{sec}", "feature": "default", "domain": sec})
        row_digest = sha256_canonical(
            {
                "section": sec,
                "source_line": task["source_line"],
                "historical_id": historical_id,
                "old_paths": old_paths,
                "new_paths": new_paths,
                "evidence_class": task_ev_class,
                "status": task_status,
            }
        )
        followup = (
            OWNER_FOLLOWUP_BEADS.get(sec)
            if task_status not in ("pass_current", "pass_equivalent")
            else None
        )
        rows.append(
            {
                "section": sec,
                "source_line": task["source_line"],
                "historical_id": historical_id,
                "title": title,
                "criterion": criterion,
                "has_uniform_artifact_list": task["has_uniform_artifact_list"],
                "owner": sec_meta["owner"],
                "feature": sec_meta["feature"],
                "domain": sec_meta["domain"],
                "section_gate": sec_gate if sec_gate_exists else None,
                "historical_close_reason_done_only": close_reason.lower() == "done",
                "historical_evidence_verdict": ev_info["historical_verdict"],
                "historical_clean": ev_info["historical_clean"],
                "old_paths": old_paths,
                "new_paths": new_paths,
                "artifact_resolutions": artifact_resolutions,
                "evidence_class": task_ev_class,
                "recovered_command": recovered_command,
                "canonical_enforcement": {
                    "checker_scripts": checker_scripts[:3],
                    "pytest_suites": pytest_suites[:3],
                    "rust_sources": rust_sources[:3],
                    "evidence_dir": ev_info["evidence_dir"],
                },
                "followup_beads": followup,
                "status": task_status,
                "digest": row_digest,
            }
        )

        sec_bucket = section_summary.setdefault(
            sec,
            {
                "tasks": 0,
                "pass_current": 0,
                "pass_equivalent": 0,
                "blocked_absent": 0,
                "blocked_generated_missing": 0,
                "blocked_historical_non_clean": 0,
                "blocked_ambiguous": 0,
                "artifact_occurrences": 0,
                "direct_or_crate": 0,
                "resolved_equivalent_or_historical": 0,
                "unresolved_or_generated_missing": 0,
            },
        )
        sec_bucket["tasks"] += 1
        sec_bucket[task_status] += 1
        sec_bucket["artifact_occurrences"] += len(artifact_resolutions)
        for r in artifact_resolutions:
            if r["evidence_class"] == "current":
                sec_bucket["direct_or_crate"] += 1
            elif r["evidence_class"] in ("equivalent", "historical"):
                sec_bucket["resolved_equivalent_or_historical"] += 1
            else:
                sec_bucket["unresolved_or_generated_missing"] += 1

    probes = execute_domain_probes(root) if execute_probes else []
    failed_probes = [p["section"] for p in probes if not p["overall_pass"]]

    blockers: list[str] = []
    if duplicate_ids:
        blockers.append(f"duplicate_historical_ids:{len(duplicate_ids)}")
    if moved_lines:
        blockers.append(f"moved_plan_source_lines:{len(moved_lines)}")
    if status_counts["blocked_ambiguous"] > 0:
        blockers.append(f"ambiguous_basename_targets:{status_counts['blocked_ambiguous']}")
    if status_counts["blocked_absent"] > 0:
        blockers.append(f"absent_obligations:{status_counts['blocked_absent']}")
    if status_counts["blocked_generated_missing"] > 0:
        blockers.append(f"missing_generated_outputs:{status_counts['blocked_generated_missing']}")
    if status_counts["blocked_historical_non_clean"] > 0:
        blockers.append(f"non_clean_historical_verdicts:{status_counts['blocked_historical_non_clean']}")
    if failed_probes:
        blockers.append(f"failed_behavioral_probes:{','.join(failed_probes)}")

    verdict = "PASS" if not blockers else "BLOCKED"
    report = {
        "schema_version": SCHEMA_VERSION,
        "bead_id": "bd-reality-20260923-26n9r.88",
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "plan_source": plan_path.relative_to(root).as_posix() if plan_path.is_relative_to(root) else str(plan_path),
        "verdict": verdict,
        "qualification_pass": verdict == "PASS",
        "blockers": blockers,
        "summary": {
            "total_tasks": len(rows),
            "first_110_without_uniform_artifacts": sum(1 for r in rows if not r["has_uniform_artifact_list"]),
            "last_212_with_uniform_artifacts": sum(1 for r in rows if r["has_uniform_artifact_list"]),
            "historical_done_only_close_reasons": done_only_count,
            "total_artifact_occurrences": total_artifact_occurrences,
            "evidence_class_counts": dict(evidence_class_counts),
            "resolution_mode_counts": dict(resolution_mode_counts),
            "obligation_status_counts": dict(status_counts),
            "basename_candidates_audited": len(basename_audit_rows),
            "basename_candidates_scope_verified": sum(1 for b in basename_audit_rows if b["scope_verified"]),
            "basename_candidates_rejected_or_ambiguous": sum(1 for b in basename_audit_rows if not b["scope_verified"]),
            "duplicate_ids": duplicate_ids,
            "moved_lines": moved_lines,
            "accepted_count": len(accepted_set),
            "rejected_count": len(rejected_set),
        },
        "section_summary": dict(
            sorted(section_summary.items(), key=lambda kv: [int(x) for x in kv[0].split(".")])
        ),
        "accepted_set": accepted_set,
        "rejected_set": rejected_set,
        "owner_followup_beads": OWNER_FOLLOWUP_BEADS,
        "basename_candidate_audit": basename_audit_rows,
        "behavioral_domain_probes": probes,
        "tasks": rows,
    }
    report["inventory_digest"] = sha256_canonical(
        {
            "summary": report["summary"],
            "accepted_set": accepted_set,
            "rejected_set": rejected_set,
            "task_digests": [(r["historical_id"], r["digest"]) for r in rows],
        }
    )
    return report


def emit_jsonl(report: dict[str, Any], jsonl_out: Path) -> int:
    jsonl_out.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    accepted = report["accepted_set"]
    rejected = report["rejected_set"]
    for row in report["tasks"]:
        lines.append(
            json.dumps(
                {
                    "record_type": "section_10_obligation",
                    "section": row["section"],
                    "source_line": row["source_line"],
                    "historical_id": row["historical_id"],
                    "title": row["title"],
                    "owner": row["owner"],
                    "feature": row["feature"],
                    "old_paths": row["old_paths"],
                    "new_paths": row["new_paths"],
                    "digest": row["digest"],
                    "evidence_class": row["evidence_class"],
                    "assertion": row["criterion"] or row["title"],
                    "command": row["recovered_command"],
                    "status": row["status"],
                    "accepted_count": len(accepted),
                    "rejected_count": len(rejected),
                },
                sort_keys=True,
            )
        )
    for probe in report.get("behavioral_domain_probes") or []:
        lines.append(
            json.dumps(
                {
                    "record_type": "behavioral_domain_probe",
                    "section": probe["section"],
                    "domain": probe["domain"],
                    "old_paths": [],
                    "new_paths": [],
                    "digest": sha256_canonical(probe),
                    "evidence_class": "current" if probe["overall_pass"] else "absent",
                    "assertion": probe["assertion"],
                    "command": f"{probe['action_command']} && {probe['failing_control_command']}",
                    "status": "PASS" if probe["overall_pass"] else "FAIL",
                    "action_rc": probe["action_rc"],
                    "failing_control_rc": probe["failing_control_rc"],
                },
                sort_keys=True,
            )
        )
    lines.append(
        json.dumps(
            {
                "record_type": "section_10_traceability_summary",
                "verdict": report["verdict"],
                "inventory_digest": report["inventory_digest"],
                "blockers": report["blockers"],
                "accepted_set": accepted,
                "rejected_set": rejected,
                "summary": report["summary"],
            },
            sort_keys=True,
        )
    )
    jsonl_out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def self_test() -> bool:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="s10-trace-selftest-") as tmp:
        root = Path(tmp)
        (root / "docs" / "plans").mkdir(parents=True)
        (root / ".beads").mkdir(parents=True)
        (root / "src").mkdir(parents=True)
        (root / "crates" / "franken-node" / "src").mkdir(parents=True)
        (root / "artifacts" / "section_10_13" / "bd-ok1").mkdir(parents=True)
        (root / "artifacts" / "section_10_13" / "bd-ok2").mkdir(parents=True)
        (root / "scripts").mkdir(parents=True)

        (root / "src" / "good.rs").write_text("// bd-ok1\n", encoding="utf-8")
        (root / "crates" / "franken-node" / "src" / "moved.rs").write_text("// bd-ok2\n", encoding="utf-8")
        (root / "scripts" / "check_ok.py").write_text("# bd-ok1 bd-ok2\n", encoding="utf-8")
        for bid in ("bd-ok1", "bd-ok2"):
            (root / "artifacts" / "section_10_13" / bid / "verification_evidence.json").write_text(
                json.dumps({"verdict": "PASS"}), encoding="utf-8"
            )

        plan = root / "docs" / "plans" / "PLAN.md"
        plan.write_text(
            "## 10. TODO\n"
            "### 10.13 Test Track\n"
            "- [ ] Task one.\n"
            "  `Acceptance Criteria:` First invariant.\n"
            "  `Artifacts:` `src/good.rs`.\n"
            "- [ ] Task two.\n"
            "  `Acceptance Criteria:` Second invariant.\n"
            "  `Artifacts:` `src/renamed/moved.rs`.\n",
            encoding="utf-8",
        )
        beads = root / ".beads" / "issues.jsonl"
        beads.write_text(
            json.dumps({"id": "bd-ok1", "title": "[10.13] Task one.", "close_reason": "done"}) + "\n"
            + json.dumps({"id": "bd-ok2", "title": "[10.13] Task two.", "close_reason": "done"}) + "\n",
            encoding="utf-8",
        )
        rep = build_traceability_report(root=root, plan_path=plan, beads_path=beads)
        if rep["verdict"] != "PASS" or rep["summary"]["accepted_count"] != 2:
            return False

        # Negative: missing generated output must block PASS
        plan_gen = root / "docs" / "plans" / "PLAN_GEN.md"
        plan_gen.write_text(
            "## 10. TODO\n"
            "### 10.13 Test Track\n"
            "- [ ] Task one.\n"
            "  `Acceptance Criteria:` First invariant.\n"
            "  `Artifacts:` `artifacts/10.13/missing_output.csv`.\n",
            encoding="utf-8",
        )
        rep_gen = build_traceability_report(root=root, plan_path=plan_gen, beads_path=beads)
        if rep_gen["verdict"] != "BLOCKED" or rep_gen["summary"]["obligation_status_counts"].get("blocked_generated_missing") != 1:
            return False

        # Negative: moved line against baseline inventory must block PASS
        baseline = root / "baseline.json"
        baseline.write_text(json.dumps(rep), encoding="utf-8")
        plan_moved = root / "docs" / "plans" / "PLAN_MOVED.md"
        plan_moved.write_text("\n\n" + plan.read_text(encoding="utf-8"), encoding="utf-8")
        rep_moved = build_traceability_report(
            root=root, plan_path=plan_moved, beads_path=beads, baseline_inventory_path=baseline
        )
        if rep_moved["verdict"] != "BLOCKED" or not rep_moved["summary"]["moved_lines"]:
            return False

    return True


def main() -> int:
    configure_test_logging("check_section_10_plan_traceability")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", dest="json_output")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--execute-probes", action="store_true")
    parser.add_argument("--write-inventory", action="store_true")
    parser.add_argument("--no-write", action="store_true")
    parser.add_argument("--inventory-path", type=Path, default=DEFAULT_INVENTORY_PATH)
    parser.add_argument("--check-baseline-lines", action="store_true")
    parser.add_argument("--jsonl-out", type=Path, default=None)
    parser.add_argument("--allow-open-gaps", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        ok = self_test()
        if args.json_output:
            print(json.dumps({"ok": ok, "self_test": "passed" if ok else "failed"}, indent=2))
        else:
            print("passed" if ok else "failed")
        return 0 if ok else 1

    baseline = args.inventory_path if args.check_baseline_lines else None
    report = build_traceability_report(
        root=ROOT,
        plan_path=DEFAULT_PLAN_PATH,
        beads_path=DEFAULT_BEADS_PATH,
        baseline_inventory_path=baseline,
        execute_probes=args.execute_probes,
    )

    if args.write_inventory and not args.no_write:
        args.inventory_path.parent.mkdir(parents=True, exist_ok=True)
        args.inventory_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.jsonl_out is not None:
        emit_jsonl(report, args.jsonl_out)

    if args.json_output:
        compact = {k: v for k, v in report.items() if k != "tasks"}
        compact["task_count"] = len(report["tasks"])
        print(json.dumps(compact, indent=2))
    else:
        s = report["summary"]
        print(f"[{report['verdict']}] Section 10 Plan Traceability (322 obligations)")
        print(
            f"tasks={s['total_tasks']} (first_110={s['first_110_without_uniform_artifacts']}, "
            f"last_212={s['last_212_with_uniform_artifacts']}) "
            f"accepted={s['accepted_count']} rejected={s['rejected_count']} "
            f"blockers={report['blockers']}"
        )

    if report["verdict"] == "PASS":
        return 0
    return 0 if args.allow_open_gaps else 1


if __name__ == "__main__":
    raise SystemExit(main())
