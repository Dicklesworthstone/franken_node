#!/usr/bin/env python3
"""Verify every `target_os = "linux"` cfg gate in crates/franken-node/src/ is
documented and classified in docs/specs/cross_platform_parity.md.

Exit codes:
  0  PASS (all files match documented parity matrix; no undocumented gates)
  1  FAIL (undocumented Linux-only gate file, missing spec, or count drift in --strict)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.check_placeholder_surface_inventory import _advance_rust_non_code

SRC_ROOT = ROOT / "crates" / "franken-node" / "src"
SPEC_PATH = ROOT / "docs" / "specs" / "cross_platform_parity.md"

VALID_CATEGORIES = {
    "kernel_and_containment",
    "migration_linux_only",
    "module_graph_linux_only",
    "linux_only_test",
}
VALID_CONTRACTS = {
    "fail_closed_non_linux",
    "cross_platform_fallback",
    "linux_only_test",
}

LINUX_RE = re.compile(r'target_os\s*=\s*"linux"')
CFG_START = re.compile(r'\bcfg(?:_attr)?\s*!?\s*\(')
PREDICATE = re.compile(r'\w+')


def _negated_linux_count(text: str) -> int:
    """Track negation through compound cfg predicates, including nested not."""
    count = 0
    pos = 0
    for cfg in CFG_START.finditer(text):
        if cfg.start() < pos:
            continue
        pos = cfg.end()
        negated = [False]
        pending_not = False
        while negated and pos < len(text):
            end = _advance_rust_non_code(text, pos)
            if end is not None:
                pos = end
                continue
            if word := PREDICATE.match(text, pos):
                if negated[-1] and LINUX_RE.match(text, pos):
                    count += 1
                pending_not = word[0] == "not"
                pos = word.end()
                continue
            if text[pos] == "(":
                negated.append(negated[-1] ^ pending_not)
            elif text[pos] == ")":
                negated.pop()
            if not text[pos].isspace():
                pending_not = False
            pos += 1
    return count


def scan_source_gates(src_root: Path = SRC_ROOT, repo_root: Path = ROOT) -> dict[str, dict[str, int]]:
    results: dict[str, dict[str, int]] = {}
    for rs_file in sorted(src_root.rglob("*.rs")):
        text = rs_file.read_text(encoding="utf-8", errors="replace")
        total = len(LINUX_RE.findall(text))
        if total == 0:
            continue
        not_linux = _negated_linux_count(text)
        rel = str(rs_file.relative_to(repo_root))
        results[rel] = {
            "total": total,
            "linux": total - not_linux,
            "not_linux": not_linux,
        }
    return results


def parse_parity_spec(spec_path: Path = SPEC_PATH) -> dict[str, dict[str, Any]]:
    text = spec_path.read_text(encoding="utf-8")
    start_marker = "<!-- PARITY_MATRIX_START -->"
    end_marker = "<!-- PARITY_MATRIX_END -->"
    if start_marker not in text or end_marker not in text:
        raise ValueError(f"{spec_path}: missing PARITY_MATRIX_START/END markers")
    block = text.split(start_marker, 1)[1].split(end_marker, 1)[0]
    entries: dict[str, dict[str, Any]] = {}
    for raw_line in block.splitlines():
        line = raw_line.strip()
        if not line.startswith("|") or line.startswith("| File ") or line.startswith("|---"):
            continue
        cols = [c.strip() for c in line.strip("|").split("|")]
        if len(cols) < 7:
            raise ValueError(f"{spec_path}: malformed matrix row: {line}")
        rel = cols[0].strip("`")
        total = int(cols[1])
        linux = int(cols[2])
        not_linux = int(cols[3])
        category = cols[4].strip("`")
        contract = cols[5].strip("`")
        rationale = cols[6]
        if category not in VALID_CATEGORIES:
            raise ValueError(f"{spec_path}: invalid category `{category}` for {rel}")
        if contract not in VALID_CONTRACTS:
            raise ValueError(f"{spec_path}: invalid non-Linux contract `{contract}` for {rel}")
        if total != linux + not_linux:
            raise ValueError(f"{spec_path}: total != linux + not_linux for {rel}")
        entries[rel] = {
            "total": total,
            "linux": linux,
            "not_linux": not_linux,
            "category": category,
            "contract": contract,
            "rationale": rationale,
        }
    return entries


def evaluate_parity(
    src_root: Path = SRC_ROOT,
    spec_path: Path = SPEC_PATH,
    repo_root: Path = ROOT,
    strict: bool = False,
) -> dict[str, Any]:
    observed = scan_source_gates(src_root=src_root, repo_root=repo_root)
    documented = parse_parity_spec(spec_path=spec_path)

    undocumented_files = sorted(set(observed.keys()) - set(documented.keys()))
    stale_spec_files = sorted(set(documented.keys()) - set(observed.keys()))
    count_drifts: list[dict[str, Any]] = []
    for rel in sorted(set(observed.keys()) & set(documented.keys())):
        obs = observed[rel]
        doc = documented[rel]
        if obs["total"] != doc["total"] or obs["linux"] != doc["linux"] or obs["not_linux"] != doc["not_linux"]:
            count_drifts.append({"file": rel, "observed": obs, "documented": {k: doc[k] for k in ("total", "linux", "not_linux")}})

    violations: list[str] = []
    if undocumented_files:
        violations.append(f"undocumented target_os=linux files: {', '.join(undocumented_files)}")
    if stale_spec_files:
        violations.append(f"stale spec entries (0 gates in source): {', '.join(stale_spec_files)}")
    if strict and count_drifts:
        violations.append(f"{len(count_drifts)} file(s) drifted from documented gate counts")

    return {
        "schema_version": "franken-node/cross-platform-parity-gate/v1",
        "verdict": "PASS" if not violations else "FAIL",
        "strict": strict,
        "observed_file_count": len(observed),
        "observed_total_gates": sum(v["total"] for v in observed.values()),
        "documented_file_count": len(documented),
        "documented_total_gates": sum(v["total"] for v in documented.values()),
        "undocumented_files": undocumented_files,
        "stale_spec_files": stale_spec_files,
        "count_drifts": count_drifts,
        "violations": violations,
    }


def run_self_test() -> int:
    report = evaluate_parity(strict=True)
    if report["verdict"] != "PASS" or report["observed_file_count"] != report["documented_file_count"]:
        raise AssertionError(report)

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        src = td_path / "src"
        src.mkdir()
        (src / "sample.rs").write_text('#[cfg(target_os = "linux")]\nfn a() {}\n', encoding="utf-8")
        spec = td_path / "parity.md"
        spec.write_text(
            "<!-- PARITY_MATRIX_START -->\n"
            "| File | Total | Linux | Not-Linux | Category | Non-Linux Contract | Rationale |\n"
            "|---|---:|---:|---:|---|---|---|\n"
            "<!-- PARITY_MATRIX_END -->\n",
            encoding="utf-8",
        )
        bad = evaluate_parity(src_root=src, spec_path=spec, repo_root=td_path, strict=True)
        if bad["verdict"] != "FAIL" or "src/sample.rs" not in bad["undocumented_files"]:
            raise AssertionError(bad)

    print("check_cross_platform_parity self-test PASSED")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify cross-platform Linux cfg gate parity contract")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="Fail closed on per-file gate count drift as well as undocumented files")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    report = evaluate_parity(strict=args.strict)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"[{report['verdict']}] cross-platform parity: "
            f"{report['observed_total_gates']} gates across {report['observed_file_count']} files "
            f"(drifts={len(report['count_drifts'])}, undocumented={len(report['undocumented_files'])})"
        )
        for v in report["violations"]:
            print(f"  - {v}")
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
