#!/usr/bin/env python3
"""Verify tracked docs/specs literal repository references and dispositions (bd-reality-20260923-26n9r.70).

Audits all tracked Markdown files under docs/specs/ for exact single-backtick
repository paths under scripts/, crates/, tests/, sdk/, docs/, artifacts/, and
fixtures/ ending in .py, .rs, .md, .json, .jsonl, .toml, or .sh (plus any
extended paths registered in docs/specs/spec_evidence_dispositions.json).

Fail-closed guarantees:
- Missing current targets FAIL.
- Untracked references without an explicit disposition FAIL.
- Dispositions marked 'unresolved' FAIL.
- Historical references whose successor_paths or equivalent_tests are missing,
  empty/vacuous, or not cited in the referencing spec FAIL.
- Generated references whose producers are missing, or whose output is missing
  when requires_present_on_disk is true (or no allow_absent_reason is declared),
  FAIL.
- Optional --run-gates executes each declared verification gate command and
  fails closed if any gate returns non-zero.

Usage:
    python3 scripts/check_spec_evidence_references.py --json
    python3 scripts/check_spec_evidence_references.py --run-gates --jsonl-out audit.jsonl --json
    python3 scripts/check_spec_evidence_references.py --self-test --json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging  # noqa: E402

SCHEMA_VERSION = "franken-node/spec-evidence-references-check/v1"
BEAD_ID = "bd-reality-20260923-26n9r.70"
DEFAULT_DISPOSITIONS_REL = "docs/specs/spec_evidence_dispositions.json"

BOUNDED_PREFIXES = (
    "scripts",
    "crates",
    "tests",
    "sdk",
    "docs",
    "artifacts",
    "fixtures",
)
BOUNDED_EXTENSIONS = ("py", "rs", "md", "json", "jsonl", "toml", "sh")
TEMPLATE_CHARS = ("*", "<", ">", "{", "}")
VALID_DISPOSITIONS = {"current", "historical", "generated", "unresolved"}

_BT = chr(96)
BOUNDED_PATH_RE = re.compile(
    _BT
    + r"((?:"
    + "|".join(BOUNDED_PREFIXES)
    + r")/[^"
    + _BT
    + r"\s]+\.(?:"
    + "|".join(BOUNDED_EXTENSIONS)
    + r"))"
    + _BT
)

EXTENDED_PATH_RE = re.compile(
    _BT
    + r"((?:config|tools|scripts|crates|tests|sdk|docs|artifacts|fixtures)/[^"
    + _BT
    + r"\s]+\.(?:log|py|rs|md|json|jsonl|toml|sh))"
    + _BT
)


def is_template_path(path_str: str) -> bool:
    return any(ch in path_str for ch in TEMPLATE_CHARS)


def extract_bounded_literal_paths(markdown_text: str) -> tuple[list[str], list[str]]:
    """Return (sorted unique literal paths, sorted unique template placeholders)."""
    literals: set[str] = set()
    templates: set[str] = set()
    for match in BOUNDED_PATH_RE.finditer(markdown_text):
        candidate = match.group(1)
        if is_template_path(candidate):
            templates.add(candidate)
        else:
            literals.add(candidate)
    return sorted(literals), sorted(templates)


def extract_all_backtick_paths(markdown_text: str) -> set[str]:
    """Extract literal backticked paths including extended prefixes/extensions."""
    found: set[str] = set()
    for match in EXTENDED_PATH_RE.finditer(markdown_text):
        candidate = match.group(1)
        if not is_template_path(candidate):
            found.add(candidate)
    return found


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_paths(repo_root: Path, rel_paths: list[str]) -> str:
    """Deterministic SHA-256 over sorted relative path names and file bytes."""
    h = hashlib.sha256()
    for rel in sorted(set(rel_paths)):
        target = repo_root / rel
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        if target.is_file():
            h.update(target.read_bytes())
        else:
            h.update(b"<MISSING>")
        h.update(b"\n")
    return h.hexdigest()


def _is_git_repo(repo_root: Path) -> bool:
    return (repo_root / ".git").exists()


def list_tracked_files(repo_root: Path, use_git: bool = True) -> set[str]:
    """List repository-relative paths. Uses git ls-files when in a git checkout."""
    if use_git and _is_git_repo(repo_root):
        proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        tracked = {line.strip() for line in proc.stdout.splitlines() if line.strip()}
        return tracked
    tracked: set[str] = set()
    for p in repo_root.rglob("*"):
        if p.is_file() and ".git" not in p.parts:
            tracked.add(p.relative_to(repo_root).as_posix())
    return tracked


def list_spec_files(repo_root: Path, tracked_files: set[str]) -> list[str]:
    return sorted(
        f for f in tracked_files if f.startswith("docs/specs/") and f.endswith(".md")
    )


def _is_non_empty_file(repo_root: Path, rel_path: str) -> bool:
    target = repo_root / rel_path
    if not target.is_file():
        return False
    try:
        return bool(target.read_text(encoding="utf-8", errors="replace").strip())
    except OSError:
        return False


def _validate_disposition_entry(
    repo_root: Path,
    tracked_files: set[str],
    entry: dict[str, Any],
    spec_text_by_path: dict[str, str],
    allow_untracked_on_disk: bool,
) -> tuple[bool, list[str], str]:
    """Validate one disposition entry. Returns (passed, errors, digest)."""
    errors: list[str] = []
    spec = entry.get("spec", "")
    path = entry.get("path", "")
    disposition = entry.get("disposition", "")
    owner = entry.get("owner", "")
    expected_proof = entry.get("expected_proof", "")
    verification_command = entry.get("verification_command", "")
    successor_paths = entry.get("successor_paths", [])
    spec_cited_successors = entry.get("spec_cited_successors", [])
    equivalent_tests = entry.get("equivalent_tests", [])

    if disposition not in VALID_DISPOSITIONS:
        errors.append(f"invalid disposition {disposition!r}")
    if not isinstance(owner, str) or not owner.strip():
        errors.append("missing owner")
    if not isinstance(expected_proof, str) or not expected_proof.strip():
        errors.append("missing expected_proof")
    if not isinstance(verification_command, str) or not verification_command.strip():
        errors.append("missing verification_command")
    if not isinstance(spec, str) or spec not in spec_text_by_path:
        errors.append(f"spec file not found in tracked docs/specs: {spec!r}")
    if not isinstance(path, str) or not path.strip():
        errors.append("missing path")

    spec_text = spec_text_by_path.get(spec, "")
    if path and path not in spec_text:
        errors.append(f"path {path!r} is not cited in spec {spec!r}")

    def file_exists_and_tracked(rel: str) -> bool:
        if rel in tracked_files and (repo_root / rel).is_file():
            return True
        if allow_untracked_on_disk and (repo_root / rel).is_file():
            return True
        return False

    if disposition == "unresolved":
        errors.append(f"disposition is unresolved for {path}")

    elif disposition == "current":
        if not file_exists_and_tracked(path):
            errors.append(f"missing current target on disk/tracked: {path}")
        elif not _is_non_empty_file(repo_root, path):
            errors.append(f"current target is empty/vacuous: {path}")
        if not isinstance(equivalent_tests, list) or not equivalent_tests:
            errors.append(f"current entry missing equivalent_tests for {path}")
        else:
            for t in equivalent_tests:
                if not file_exists_and_tracked(t):
                    errors.append(f"missing equivalent test {t}")
                elif not _is_non_empty_file(repo_root, t):
                    errors.append(f"empty/vacuous equivalent test {t}")

    elif disposition == "historical":
        if not isinstance(successor_paths, list) or not successor_paths:
            errors.append(f"historical entry missing successor_paths for {path}")
        else:
            for succ in successor_paths:
                if succ == path:
                    errors.append(f"historical successor cannot point to itself: {succ}")
                elif not file_exists_and_tracked(succ):
                    errors.append(f"missing historical successor file: {succ}")
                elif not _is_non_empty_file(repo_root, succ):
                    errors.append(f"vacuous/empty historical successor file: {succ}")
        if not isinstance(spec_cited_successors, list) or not spec_cited_successors:
            errors.append(f"historical entry missing spec_cited_successors for {path}")
        else:
            for cited in spec_cited_successors:
                if cited not in successor_paths:
                    errors.append(
                        f"spec_cited_successor {cited!r} not in successor_paths"
                    )
                if spec_text and cited not in spec_text:
                    errors.append(
                        f"mismatched successor: {cited!r} is not cited in {spec!r}"
                    )
        if not isinstance(equivalent_tests, list) or not equivalent_tests:
            errors.append(f"historical entry missing equivalent_tests for {path}")
        else:
            for t in equivalent_tests:
                if not file_exists_and_tracked(t):
                    errors.append(f"missing equivalent test: {t}")
                elif not _is_non_empty_file(repo_root, t):
                    errors.append(f"vacuous/empty equivalent test: {t}")

    elif disposition == "generated":
        requires_present = entry.get("requires_present_on_disk", True)
        allow_absent_reason = entry.get("allow_absent_reason", "")
        if not isinstance(successor_paths, list) or not successor_paths:
            errors.append(f"generated entry missing producer/verifier successor_paths for {path}")
        else:
            for succ in successor_paths:
                if not file_exists_and_tracked(succ):
                    errors.append(f"missing generated producer/verifier file: {succ}")
                elif not _is_non_empty_file(repo_root, succ):
                    errors.append(f"vacuous/empty producer/verifier file: {succ}")
        target_on_disk = (repo_root / path).is_file()
        if requires_present:
            if not target_on_disk:
                errors.append(f"missing required generated output on disk: {path}")
            elif not _is_non_empty_file(repo_root, path):
                errors.append(f"empty generated output on disk: {path}")
        else:
            if not target_on_disk and (
                not isinstance(allow_absent_reason, str)
                or not allow_absent_reason.strip()
            ):
                errors.append(
                    f"missing generated output {path} without allow_absent_reason"
                )
            if spec_cited_successors:
                for cited in spec_cited_successors:
                    if spec_text and cited not in spec_text:
                        errors.append(
                            f"mismatched generated producer citation: {cited!r} not in {spec!r}"
                        )

    digest_inputs: list[str] = []
    if path and (repo_root / path).is_file():
        digest_inputs.append(path)
    if isinstance(successor_paths, list):
        digest_inputs.extend(s for s in successor_paths if isinstance(s, str))
    if spec:
        digest_inputs.append(spec)
    digest = sha256_paths(repo_root, digest_inputs)
    return len(errors) == 0, errors, digest


def run_gate_commands(
    repo_root: Path, entries: list[dict[str, Any]]
) -> tuple[bool, list[dict[str, Any]]]:
    """Execute unique gate commands declared across dispositions."""
    seen: set[tuple[str, ...]] = set()
    results: list[dict[str, Any]] = []
    all_ok = True
    for entry in entries:
        cmds = entry.get("gate_commands") or []
        for cmd in cmds:
            key = tuple(str(x) for x in cmd)
            if key in seen:
                continue
            seen.add(key)
            t0 = time.monotonic()
            proc = subprocess.run(
                list(key),
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                timeout=120,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            ok = proc.returncode == 0
            if not ok:
                all_ok = False
            results.append(
                {
                    "command": " ".join(key),
                    "returncode": proc.returncode,
                    "pass": ok,
                    "elapsed_ms": elapsed_ms,
                    "stderr_tail": proc.stderr.strip().splitlines()[-3:] if proc.stderr.strip() else [],
                }
            )
    return all_ok, results


def audit_repository(
    repo_root: Path,
    dispositions_path: Path | None = None,
    use_git: bool = True,
    allow_untracked_on_disk: bool = False,
    run_gates: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run full repository audit. Returns (report_dict, jsonl_records)."""
    if dispositions_path is None:
        dispositions_path = repo_root / DEFAULT_DISPOSITIONS_REL

    tracked_files = list_tracked_files(repo_root, use_git=use_git)
    spec_files = list_spec_files(repo_root, tracked_files)
    spec_text_by_path: dict[str, str] = {}
    for sf in spec_files:
        full = repo_root / sf
        if full.is_file():
            spec_text_by_path[sf] = full.read_text(encoding="utf-8", errors="replace")

    checks: list[dict[str, Any]] = []
    jsonl_records: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    if not dispositions_path.is_file():
        checks.append(
            {
                "check": "dispositions_manifest_exists",
                "pass": False,
                "detail": f"missing {dispositions_path}",
            }
        )
        return (
            {
                "schema_version": SCHEMA_VERSION,
                "bead_id": BEAD_ID,
                "verdict": "FAIL",
                "checks_passed": 0,
                "checks_total": 1,
                "checks": checks,
                "failures": [{"reason": "missing_dispositions_manifest"}],
            },
            jsonl_records,
        )

    try:
        manifest = json.loads(dispositions_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        checks.append(
            {
                "check": "dispositions_manifest_valid_json",
                "pass": False,
                "detail": f"invalid JSON: {exc}",
            }
        )
        return (
            {
                "schema_version": SCHEMA_VERSION,
                "bead_id": BEAD_ID,
                "verdict": "FAIL",
                "checks_passed": 0,
                "checks_total": 1,
                "checks": checks,
                "failures": [{"reason": "invalid_dispositions_json", "detail": str(exc)}],
            },
            jsonl_records,
        )

    checks.append(
        {
            "check": "dispositions_manifest_valid_json",
            "pass": True,
            "detail": dispositions_path.relative_to(repo_root).as_posix()
            if dispositions_path.is_relative_to(repo_root)
            else str(dispositions_path),
        }
    )

    entries: list[dict[str, Any]] = manifest.get("entries", [])
    disposition_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    duplicate_keys: list[str] = []
    for entry in entries:
        key = (str(entry.get("spec", "")), str(entry.get("path", "")))
        if key in disposition_by_key:
            duplicate_keys.append(f"{key[0]}::{key[1]}")
        disposition_by_key[key] = entry

    checks.append(
        {
            "check": "dispositions_no_duplicate_keys",
            "pass": len(duplicate_keys) == 0,
            "detail": "ok" if not duplicate_keys else f"duplicates={duplicate_keys}",
        }
    )

    # Scan all docs/specs/**/*.md for bounded literal references
    total_bounded_refs = 0
    distinct_bounded_paths: set[str] = set()
    template_paths: set[str] = set()
    untracked_without_disposition: list[dict[str, str]] = []
    tracked_present_refs: set[str] = set()
    dispositioned_missing_refs: set[str] = set()

    for sf in spec_files:
        text = spec_text_by_path.get(sf, "")
        literals, templates = extract_bounded_literal_paths(text)
        template_paths.update(templates)
        for ref in literals:
            total_bounded_refs += 1
            distinct_bounded_paths.add(ref)
            on_disk_and_tracked = (
                ref in tracked_files and (repo_root / ref).is_file()
            ) or (allow_untracked_on_disk and (repo_root / ref).is_file())
            if on_disk_and_tracked:
                tracked_present_refs.add(ref)
            else:
                if (sf, ref) in disposition_by_key:
                    dispositioned_missing_refs.add(ref)
                else:
                    untracked_without_disposition.append({"spec": sf, "path": ref})
                    failures.append(
                        {
                            "spec": sf,
                            "path": ref,
                            "reason": "untracked_reference_without_disposition",
                        }
                    )
                    jsonl_records.append(
                        {
                            "spec": sf,
                            "path": ref,
                            "disposition": "unresolved",
                            "owner": "UNASSIGNED",
                            "successor_paths": [],
                            "equivalent_tests": [],
                            "expected_proof": "MISSING_DISPOSITION",
                            "command": "python3 scripts/check_spec_evidence_references.py --json",
                            "digest": sha256_paths(repo_root, [sf]),
                            "verdict": "FAIL",
                            "errors": ["untracked_reference_without_disposition"],
                        }
                    )

    checks.append(
        {
            "check": "bounded_spec_scan_zero_untracked_undispositioned_refs",
            "pass": len(untracked_without_disposition) == 0,
            "detail": (
                f"specs={len(spec_files)} literal_refs={total_bounded_refs} "
                f"distinct={len(distinct_bounded_paths)} "
                f"undispositioned_missing={len(untracked_without_disposition)}"
            ),
        }
    )

    # Validate every disposition entry
    entry_pass_count = 0
    entry_fail_count = 0
    for entry in sorted(entries, key=lambda e: (str(e.get("spec", "")), str(e.get("path", "")))):
        ok, errs, digest = _validate_disposition_entry(
            repo_root=repo_root,
            tracked_files=tracked_files,
            entry=entry,
            spec_text_by_path=spec_text_by_path,
            allow_untracked_on_disk=allow_untracked_on_disk,
        )
        if ok:
            entry_pass_count += 1
        else:
            entry_fail_count += 1
            failures.append(
                {
                    "spec": entry.get("spec", ""),
                    "path": entry.get("path", ""),
                    "disposition": entry.get("disposition", ""),
                    "reason": "disposition_validation_failed",
                    "errors": errs,
                }
            )
        jsonl_records.append(
            {
                "spec": entry.get("spec", ""),
                "path": entry.get("path", ""),
                "disposition": entry.get("disposition", ""),
                "owner": entry.get("owner", ""),
                "successor_paths": entry.get("successor_paths", []),
                "equivalent_tests": entry.get("equivalent_tests", []),
                "expected_proof": entry.get("expected_proof", ""),
                "command": entry.get("verification_command", ""),
                "digest": digest,
                "verdict": "PASS" if ok else "FAIL",
                "errors": errs,
            }
        )

    checks.append(
        {
            "check": "all_dispositions_valid_and_enforceable",
            "pass": entry_fail_count == 0 and len(entries) > 0,
            "detail": f"passed={entry_pass_count} failed={entry_fail_count} total={len(entries)}",
        }
    )

    gate_results: list[dict[str, Any]] = []
    if run_gates:
        gates_ok, gate_results = run_gate_commands(repo_root, entries)
        checks.append(
            {
                "check": "companion_verification_gates_pass",
                "pass": gates_ok,
                "detail": f"executed={len(gate_results)} passed={sum(1 for g in gate_results if g['pass'])}",
            }
        )
        if not gates_ok:
            for g in gate_results:
                if not g["pass"]:
                    failures.append(
                        {
                            "reason": "companion_gate_failed",
                            "command": g["command"],
                            "returncode": g["returncode"],
                        }
                    )

    # Publish explicit before/after accepted and rejected sets
    before_after_cfg = manifest.get("before_after", {})
    before_missing = sorted(before_after_cfg.get("before_missing_paths", []))
    after_accepted_current = sorted(
        e["path"]
        for e in entries
        if e.get("scope") == "bounded_c970b31da"
        and e.get("disposition") == "current"
        and any(
            r["path"] == e["path"] and r["verdict"] == "PASS" for r in jsonl_records
        )
    )
    after_accepted_historical = sorted(
        e["path"]
        for e in entries
        if e.get("scope") == "bounded_c970b31da"
        and e.get("disposition") == "historical"
        and any(
            r["path"] == e["path"] and r["verdict"] == "PASS" for r in jsonl_records
        )
    )
    after_rejected = sorted(
        {r["path"] for r in jsonl_records if r["verdict"] != "PASS"}
    )

    checks_passed = sum(1 for c in checks if c["pass"])
    checks_total = len(checks)
    verdict = "PASS" if checks_passed == checks_total and not failures else "FAIL"

    report = {
        "schema_version": SCHEMA_VERSION,
        "bead_id": BEAD_ID,
        "verdict": verdict,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "spec_files_scanned": len(spec_files),
        "bounded_literal_refs": total_bounded_refs,
        "distinct_bounded_paths": len(distinct_bounded_paths),
        "template_placeholders_ignored": len(template_paths),
        "dispositions_evaluated": len(entries),
        "before_after": {
            "baseline_commit": before_after_cfg.get("baseline_commit", ""),
            "before_accepted_set": [],
            "before_rejected_set": before_missing,
            "after_accepted_set": sorted(after_accepted_current + after_accepted_historical),
            "after_accepted_current": after_accepted_current,
            "after_accepted_historical": after_accepted_historical,
            "after_rejected_set": after_rejected,
        },
        "checks": checks,
        "gate_executions": gate_results,
        "failures": failures,
    }
    return report, jsonl_records


def _write_fixture(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def self_test() -> dict[str, Any]:
    """Run isolated fixture self-tests covering happy and fail-closed paths."""
    results: list[dict[str, Any]] = []

    # Case 1: Valid current + historical + generated fixture passes
    with tempfile.TemporaryDirectory(prefix="spec_ev_ok_") as td:
        root = Path(td)
        _write_fixture(
            root,
            "docs/specs/demo.md",
            "\n".join(
                [
                    "Current check: `scripts/check_demo.py` and `tests/test_check_demo.py`.",
                    "Shipped successor `scripts/check_new.py` supersedes `scripts/check_old.py`.",
                    "Generated output `artifacts/demo_out.json` from `scripts/gen_demo.py`.",
                    "Template ignored: `fixtures/demo/*.json`.",
                ]
            ),
        )
        _write_fixture(root, "scripts/check_demo.py", "print('ok')\n")
        _write_fixture(root, "tests/test_check_demo.py", "def test_ok(): pass\n")
        _write_fixture(root, "scripts/check_new.py", "print('new')\n")
        _write_fixture(root, "scripts/gen_demo.py", "print('gen')\n")
        _write_fixture(root, "artifacts/demo_out.json", '{"ok": true}\n')
        manifest = {
            "schema_version": "franken-node/spec-evidence-dispositions/v1",
            "before_after": {"baseline_commit": "test", "before_missing_paths": ["scripts/check_old.py"]},
            "entries": [
                {
                    "spec": "docs/specs/demo.md",
                    "path": "scripts/check_demo.py",
                    "scope": "bounded_c970b31da",
                    "disposition": "current",
                    "owner": "demo",
                    "successor_paths": ["scripts/check_demo.py"],
                    "spec_cited_successors": ["scripts/check_demo.py"],
                    "expected_proof": "demo gate passes",
                    "equivalent_tests": ["tests/test_check_demo.py"],
                    "verification_command": "python3 scripts/check_demo.py",
                },
                {
                    "spec": "docs/specs/demo.md",
                    "path": "scripts/check_old.py",
                    "scope": "bounded_c970b31da",
                    "disposition": "historical",
                    "owner": "demo",
                    "successor_paths": ["scripts/check_new.py"],
                    "spec_cited_successors": ["scripts/check_new.py"],
                    "expected_proof": "check_new enforces check_old requirements",
                    "equivalent_tests": ["tests/test_check_demo.py"],
                    "verification_command": "python3 scripts/check_new.py",
                },
                {
                    "spec": "docs/specs/demo.md",
                    "path": "artifacts/demo_out.json",
                    "scope": "extended_runtime_generated",
                    "disposition": "generated",
                    "owner": "demo",
                    "successor_paths": ["scripts/gen_demo.py"],
                    "spec_cited_successors": ["scripts/gen_demo.py"],
                    "requires_present_on_disk": True,
                    "expected_proof": "demo_out generated by gen_demo.py",
                    "equivalent_tests": ["tests/test_check_demo.py"],
                    "verification_command": "python3 scripts/gen_demo.py",
                },
            ],
        }
        _write_fixture(
            root, DEFAULT_DISPOSITIONS_REL, json.dumps(manifest, indent=2)
        )
        rep, recs = audit_repository(root, use_git=False)
        ok = rep["verdict"] == "PASS" and len(recs) == 3 and all(r["verdict"] == "PASS" for r in recs)
        results.append({"case": "valid_current_historical_generated", "pass": ok})

        # Case 2: Missing current target fails
        (root / "scripts/check_demo.py").unlink()
        rep2, _ = audit_repository(root, use_git=False)
        results.append({"case": "missing_current_target_fails", "pass": rep2["verdict"] == "FAIL"})
        _write_fixture(root, "scripts/check_demo.py", "print('ok')\n")

        # Case 3: Missing required generated output fails
        (root / "artifacts/demo_out.json").unlink()
        rep3, _ = audit_repository(root, use_git=False)
        results.append({"case": "missing_generated_output_fails", "pass": rep3["verdict"] == "FAIL"})
        _write_fixture(root, "artifacts/demo_out.json", '{"ok": true}\n')

        # Case 4: Vacuous/empty successor file fails
        _write_fixture(root, "scripts/check_new.py", "   \n")
        rep4, _ = audit_repository(root, use_git=False)
        results.append({"case": "vacuous_successor_fails", "pass": rep4["verdict"] == "FAIL"})
        _write_fixture(root, "scripts/check_new.py", "print('new')\n")

        # Case 5: Mismatched/uncited successor fails
        _write_fixture(root, "scripts/check_other.py", "print('other')\n")
        manifest_bad = json.loads(json.dumps(manifest))
        manifest_bad["entries"][1]["successor_paths"] = ["scripts/check_other.py"]
        manifest_bad["entries"][1]["spec_cited_successors"] = ["scripts/check_other.py"]
        _write_fixture(root, DEFAULT_DISPOSITIONS_REL, json.dumps(manifest_bad, indent=2))
        rep5, _ = audit_repository(root, use_git=False)
        results.append({"case": "mismatched_uncited_successor_fails", "pass": rep5["verdict"] == "FAIL"})

    passed = sum(1 for r in results if r["pass"])
    return {
        "verdict": "PASS" if passed == len(results) else "FAIL",
        "passed": passed,
        "total": len(results),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify docs/specs literal repository references and dispositions."
    )
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument("--dispositions", type=Path, default=None)
    parser.add_argument("--jsonl-out", type=Path, default=None)
    parser.add_argument("--run-gates", action="store_true")
    parser.add_argument(
        "--allow-untracked-on-disk",
        action="store_true",
        help="Accept newly created files present on disk before git add.",
    )
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args(argv)

    configure_test_logging("check_spec_evidence_references")

    if args.self_test:
        st = self_test()
        if args.json:
            print(json.dumps(st, indent=2))
        else:
            print(f"self-test: {st['verdict']} ({st['passed']}/{st['total']})")
        return 0 if st["verdict"] == "PASS" else 1

    report, records = audit_repository(
        repo_root=args.repo_root.resolve(),
        dispositions_path=args.dispositions,
        use_git=True,
        allow_untracked_on_disk=args.allow_untracked_on_disk,
        run_gates=args.run_gates,
    )

    if args.jsonl_out is not None:
        args.jsonl_out.parent.mkdir(parents=True, exist_ok=True)
        with args.jsonl_out.open("w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"spec_evidence_references: {report['verdict']} "
            f"({report['checks_passed']}/{report['checks_total']} checks, "
            f"{report['spec_files_scanned']} specs, "
            f"{report['bounded_literal_refs']} literal refs)"
        )
        for fail in report["failures"]:
            print(f"  FAIL: {fail}")

    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
