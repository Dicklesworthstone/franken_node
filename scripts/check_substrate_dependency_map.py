#!/usr/bin/env python3
"""Validate adjacent-substrate dependency coverage for franken_node source modules."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scripts.lib.test_logger import configure_test_logging


ALLOWED_SUBSTRATES = {"frankentui", "frankensqlite", "sqlmodel_rust", "fastapi_rust"}
ALLOWED_PLANES = {"presentation", "persistence", "model", "service"}
ALLOWED_INTEGRATION_TYPES = {"mandatory", "should_use", "optional"}


def _norm(path: Path | str) -> str:
    return str(path).replace("\\", "/")


def discover_modules(module_root: str = "crates/franken-node/src") -> dict[str, list[str]]:
    root = Path(module_root)
    if not root.exists():
        raise FileNotFoundError(f"module root not found: {module_root}")

    directories = [_norm(root)]
    directories.extend(_norm(path) for path in sorted(p for p in root.rglob("*") if p.is_dir()))
    files = [_norm(path) for path in sorted(root.rglob("*.rs"))]
    all_paths = sorted(set(directories + files))

    return {
        "module_root": _norm(root),
        "directories": directories,
        "files": files,
        "all_paths": all_paths,
    }


def _map_hash(matrix: dict[str, Any]) -> str:
    canonical = json.dumps(matrix, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_map_digest(matrix: dict[str, Any]) -> str:
    clone = {key: value for key, value in matrix.items() if key != "map_digest"}
    canonical = json.dumps(
        clone,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return f"sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"


def _is_valid_rfc3339(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None


def evaluate_map(
    matrix: dict[str, Any], discovered: dict[str, list[str]]
) -> tuple[bool, dict[str, Any]]:
    events: list[dict[str, Any]] = []
    errors: list[str] = []
    warnings: list[str] = []

    module_entries = matrix.get("modules", [])
    if not isinstance(module_entries, list):
        raise ValueError("matrix.modules must be a list")

    trace = _map_hash(matrix)
    events.append(
        {
            "event_code": "DEPENDENCY_MAP_LOADED",
            "severity": "info",
            "trace_correlation": trace,
            "message": "Loaded substrate dependency matrix.",
        }
    )

    by_path: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    for entry in module_entries:
        path = entry.get("path")
        if not isinstance(path, str):
            errors.append("module entry missing string path")
            continue
        if path in by_path:
            duplicates.append(path)
        by_path[path] = entry
    if duplicates:
        for path in duplicates:
            events.append(
                {
                    "event_code": "DEPENDENCY_MAP_DUPLICATE_PATH",
                    "severity": "error",
                    "trace_correlation": trace,
                    "path": path,
                    "message": f"Duplicate module path in matrix: {path}",
                }
            )
        errors.extend(f"duplicate path: {path}" for path in duplicates)

    discovered_paths = set(discovered["all_paths"])
    mapped_paths = set(by_path.keys())

    unmapped = sorted(discovered_paths - mapped_paths)
    stale_entries = sorted(mapped_paths - discovered_paths)

    for path in unmapped:
        events.append(
            {
                "event_code": "DEPENDENCY_MAP_MODULE_UNMAPPED",
                "severity": "error",
                "trace_correlation": trace,
                "path": path,
                "message": f"Discovered module missing from matrix: {path}",
            }
        )
    if unmapped:
        errors.extend(f"unmapped module: {path}" for path in unmapped)

    for path in stale_entries:
        events.append(
            {
                "event_code": "DEPENDENCY_MAP_STALE_ENTRY",
                "severity": "error",
                "trace_correlation": trace,
                "path": path,
                "message": f"Matrix contains path not present in source tree: {path}",
            }
        )
    if stale_entries:
        errors.extend(f"stale matrix path: {path}" for path in stale_entries)

    plane_counts = {plane: 0 for plane in ALLOWED_PLANES}
    substrate_counts = {name: 0 for name in ALLOWED_SUBSTRATES}

    for path, entry in by_path.items():
        if "justification" in entry:
            justification = entry.get("justification")
            if (
                not isinstance(justification, str)
                or not justification.strip()
                or justification.strip().lower() == "auto-filled"
            ):
                events.append(
                    {
                        "event_code": "DEPENDENCY_MAP_INVALID_JUSTIFICATION",
                        "severity": "error",
                        "trace_correlation": trace,
                        "path": path,
                        "message": f"Entry has invalid or placeholder justification: {path}",
                    }
                )
                errors.append(f"{path}: invalid or auto-filled justification")

        substrates = entry.get("substrates", [])
        if not isinstance(substrates, list):
            errors.append(f"{path}: substrates must be a list")
            continue
        valid_specs: list[dict[str, Any]] = []
        for spec in substrates:
            if not isinstance(spec, dict):
                errors.append(f"{path}: substrate spec must be an object")
                continue
            valid_specs.append(spec)
            name = spec.get("name")
            plane = spec.get("plane")
            integration_type = spec.get("integration_type")
            if name not in ALLOWED_SUBSTRATES:
                errors.append(f"{path}: invalid substrate name `{name}`")
            if plane not in ALLOWED_PLANES:
                errors.append(f"{path}: invalid plane `{plane}`")
            if integration_type not in ALLOWED_INTEGRATION_TYPES:
                errors.append(f"{path}: invalid integration_type `{integration_type}`")
            if name in substrate_counts:
                substrate_counts[name] += 1
            if plane in plane_counts:
                plane_counts[plane] += 1

        if (
            len(valid_specs) == len(ALLOWED_SUBSTRATES)
            and {spec.get("name") for spec in valid_specs} == ALLOWED_SUBSTRATES
            and all(spec.get("integration_type") == "optional" for spec in valid_specs)
        ):
            events.append(
                {
                    "event_code": "DEPENDENCY_MAP_BLANKET_OPTIONAL",
                    "severity": "error",
                    "trace_correlation": trace,
                    "path": path,
                    "message": f"Blanket optional row across all four substrates is forbidden: {path}",
                }
            )
            errors.append(f"{path}: blanket optional row across all four substrates")

    if "approved_exceptions" in matrix:
        approved_exceptions = matrix.get("approved_exceptions")
        if not isinstance(approved_exceptions, list):
            errors.append("approved_exceptions must be a list")
        else:
            for idx, exc in enumerate(approved_exceptions):
                if not isinstance(exc, dict):
                    errors.append(f"approved_exceptions[{idx}] must be an object")
                    continue
                if not isinstance(exc.get("module"), str) or not exc["module"].strip():
                    errors.append(f"approved_exceptions[{idx}].module must be a non-empty string")
                if exc.get("substrate") not in ALLOWED_SUBSTRATES:
                    errors.append(
                        f"approved_exceptions[{idx}].substrate invalid: {exc.get('substrate')}"
                    )
                if not isinstance(exc.get("owner"), str) or not exc["owner"].strip():
                    errors.append(f"approved_exceptions[{idx}].owner must be a non-empty string")
                if not isinstance(exc.get("basis"), str) or not exc["basis"].strip():
                    errors.append(f"approved_exceptions[{idx}].basis must be a non-empty string")
                if not isinstance(exc.get("waiver_required"), bool):
                    errors.append(f"approved_exceptions[{idx}].waiver_required must be boolean")
                if not _is_valid_rfc3339(exc.get("expiry")):
                    errors.append(
                        f"approved_exceptions[{idx}].expiry must be a valid RFC3339 timestamp"
                    )

    for plane, count in plane_counts.items():
        if count == 0:
            events.append(
                {
                    "event_code": "DEPENDENCY_MAP_PLANE_EMPTY",
                    "severity": "error",
                    "trace_correlation": trace,
                    "plane": plane,
                    "message": f"No mappings found for plane `{plane}`.",
                }
            )
            errors.append(f"plane has zero mappings: {plane}")

    declared_unmapped = matrix.get("unmapped_modules", [])
    if declared_unmapped != unmapped:
        errors.append("matrix.unmapped_modules does not match computed unmapped module list")

    computed_summary = {
        "module_count": len(module_entries),
        "directory_count": len(discovered["directories"]),
        "file_count": len(discovered["files"]),
        "planes": plane_counts,
        "substrates": substrate_counts,
    }

    matrix_summary = matrix.get("coverage_summary")
    if matrix_summary is not None and matrix_summary != computed_summary:
        events.append(
            {
                "event_code": "DEPENDENCY_MAP_SUMMARY_MISMATCH",
                "severity": "error",
                "trace_correlation": trace,
                "message": "coverage_summary does not match computed summary",
            }
        )
        errors.append("coverage_summary does not match computed summary")

    computed_digest = compute_map_digest(matrix)
    declared_digest = matrix.get("map_digest")
    if declared_digest is not None and declared_digest != computed_digest:
        events.append(
            {
                "event_code": "DEPENDENCY_MAP_DIGEST_MISMATCH",
                "severity": "error",
                "trace_correlation": trace,
                "message": (
                    f"map_digest mismatch: declared={declared_digest} computed={computed_digest}"
                ),
            }
        )
        errors.append(
            f"map_digest mismatch: declared={declared_digest} computed={computed_digest}"
        )

    success = len(errors) == 0
    report = {
        "ok": success,
        "module_root": discovered["module_root"],
        "trace_correlation": trace,
        "computed_map_digest": computed_digest,
        "declared_map_digest": declared_digest,
        "discovered_module_count": len(discovered["all_paths"]),
        "mapped_module_count": len(module_entries),
        "unmapped_modules": unmapped,
        "stale_entries": stale_entries,
        "errors": errors,
        "warnings": warnings,
        "events": events,
        "coverage_summary": computed_summary,
    }
    return success, report


def write_jsonl_audit(
    output_path: Path,
    matrix: dict[str, Any],
    discovered: dict[str, list[str]],
    report: dict[str, Any],
) -> int:
    by_path = {
        entry["path"]: entry
        for entry in matrix.get("modules", [])
        if isinstance(entry, dict) and isinstance(entry.get("path"), str)
    }
    unmapped_set = set(report.get("unmapped_modules", []))
    stale_set = set(report.get("stale_entries", []))
    all_audit_paths = sorted(set(discovered["all_paths"]) | set(by_path.keys()))
    dir_set = set(discovered["directories"])

    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with output_path.open("w", encoding="utf-8") as handle:
        for path in all_audit_paths:
            entry = by_path.get(path)
            if path in unmapped_set:
                verdict = "unmapped"
            elif path in stale_set:
                verdict = "stale"
            else:
                verdict = "mapped"
            substrates = entry.get("substrates", []) if isinstance(entry, dict) else []
            tiers = {
                spec["name"]: spec["integration_type"]
                for spec in substrates
                if isinstance(spec, dict)
                and isinstance(spec.get("name"), str)
                and isinstance(spec.get("integration_type"), str)
            }
            record = {
                "path": path,
                "kind": (
                    entry.get("kind")
                    if isinstance(entry, dict) and entry.get("kind")
                    else ("directory" if path in dir_set else "file")
                ),
                "consumer": entry.get("consumer") if isinstance(entry, dict) else None,
                "cfg_gate": entry.get("cfg_gate") if isinstance(entry, dict) else None,
                "cx_lifecycle": entry.get("cx_lifecycle") if isinstance(entry, dict) else None,
                "disposition": entry.get("disposition") if isinstance(entry, dict) else None,
                "tiers": tiers,
                "substrates": substrates,
                "evidence": entry.get("evidence", []) if isinstance(entry, dict) else [],
                "justification": entry.get("justification") if isinstance(entry, dict) else None,
                "exception": entry.get("exception") if isinstance(entry, dict) else None,
                "verdict": verdict,
                "map_digest": report.get("computed_map_digest"),
                "trace_correlation": report.get("trace_correlation"),
            }
            handle.write(json.dumps(record, sort_keys=True) + "\n")
            written += 1
    return written


def self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="dep-map-selftest-") as tmp_dir:
        root = Path(tmp_dir) / "src"
        (root / "mod_a").mkdir(parents=True)
        (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
        (root / "mod_a" / "mod.rs").write_text("pub fn x() {}\n", encoding="utf-8")

        discovered = discover_modules(str(root))

        matrix_pass = {
            "modules": [
                {
                    "path": _norm(root),
                    "substrates": [
                        {
                            "name": "frankentui",
                            "plane": "presentation",
                            "integration_type": "mandatory",
                        },
                        {
                            "name": "frankensqlite",
                            "plane": "persistence",
                            "integration_type": "mandatory",
                        },
                        {
                            "name": "sqlmodel_rust",
                            "plane": "model",
                            "integration_type": "should_use",
                        },
                        {
                            "name": "fastapi_rust",
                            "plane": "service",
                            "integration_type": "optional",
                        },
                    ],
                },
                {"path": _norm(root / "mod_a"), "substrates": []},
                {"path": _norm(root / "main.rs"), "substrates": []},
                {"path": _norm(root / "mod_a" / "mod.rs"), "substrates": []},
            ],
            "unmapped_modules": [],
        }
        ok, _ = evaluate_map(matrix_pass, discovered)
        assert ok, "self_test pass case failed"

        matrix_fail = {
            "modules": [
                {
                    "path": _norm(root),
                    "substrates": [
                        {
                            "name": "frankentui",
                            "plane": "presentation",
                            "integration_type": "mandatory",
                        }
                    ],
                }
            ],
            "unmapped_modules": [],
        }
        ok_fail, report_fail = evaluate_map(matrix_fail, discovered)
        assert not ok_fail, "self_test fail case unexpectedly passed"
        assert report_fail["unmapped_modules"], "self_test fail case missing unmapped modules"

        # Verify stale entry is a hard error
        matrix_stale = {
            "modules": matrix_pass["modules"]
            + [{"path": _norm(root / "ghost.rs"), "substrates": []}],
            "unmapped_modules": [],
        }
        ok_stale, report_stale = evaluate_map(matrix_stale, discovered)
        assert not ok_stale, "self_test stale case unexpectedly passed"
        assert report_stale["stale_entries"], "self_test stale case missing stale_entries"

        # Verify blanket all-4-optional row is rejected
        matrix_blanket = {
            "modules": [
                {
                    "path": _norm(root),
                    "substrates": [
                        {"name": "frankentui", "plane": "presentation", "integration_type": "optional"},
                        {"name": "frankensqlite", "plane": "persistence", "integration_type": "optional"},
                        {"name": "sqlmodel_rust", "plane": "model", "integration_type": "optional"},
                        {"name": "fastapi_rust", "plane": "service", "integration_type": "optional"},
                    ],
                },
                {"path": _norm(root / "mod_a"), "substrates": []},
                {"path": _norm(root / "main.rs"), "substrates": []},
                {"path": _norm(root / "mod_a" / "mod.rs"), "substrates": []},
            ],
            "unmapped_modules": [],
        }
        ok_blanket, _ = evaluate_map(matrix_blanket, discovered)
        assert not ok_blanket, "self_test blanket-optional case unexpectedly passed"

        # Verify auto-filled placeholder justification is rejected
        matrix_autofill = {
            "modules": matrix_pass["modules"][:-1]
            + [
                {
                    "path": _norm(root / "mod_a" / "mod.rs"),
                    "substrates": [],
                    "justification": "auto-filled",
                }
            ],
            "unmapped_modules": [],
        }
        ok_autofill, _ = evaluate_map(matrix_autofill, discovered)
        assert not ok_autofill, "self_test auto-filled case unexpectedly passed"

        # Verify map_digest mismatch is rejected
        matrix_digest = dict(matrix_pass)
        matrix_digest["map_digest"] = compute_map_digest(matrix_digest)
        ok_digest, _ = evaluate_map(matrix_digest, discovered)
        assert ok_digest, "self_test valid map_digest failed"
        matrix_digest["map_digest"] = "sha256:" + ("0" * 64)
        ok_bad_digest, _ = evaluate_map(matrix_digest, discovered)
        assert not ok_bad_digest, "self_test bad map_digest unexpectedly passed"

        # Verify JSONL audit output
        audit_path = Path(tmp_dir) / "audit.jsonl"
        ok_pass, rep_pass = evaluate_map(matrix_pass, discovered)
        assert ok_pass
        count = write_jsonl_audit(audit_path, matrix_pass, discovered, rep_pass)
        assert count == len(discovered["all_paths"])
        assert len(audit_path.read_text(encoding="utf-8").splitlines()) == count


def main() -> int:
    logger = configure_test_logging("check_substrate_dependency_map")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--matrix",
        default="artifacts/10.16/substrate_dependency_matrix.json",
        help="Path to substrate dependency matrix JSON.",
    )
    parser.add_argument(
        "--module-root",
        default="crates/franken-node/src",
        help="Source module root to scan.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    parser.add_argument(
        "--jsonl-out",
        default="",
        help="Optional path to write per-path JSONL audit records.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run internal checker self-test and exit.",
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        payload = {"ok": True, "self_test": "passed"}
        if args.json:
            print(json.dumps(payload, indent=2, sort_keys=True))
        else:
            print("self_test: passed")
        return 0

    with Path(args.matrix).open("r", encoding="utf-8") as handle:
        matrix = json.load(handle)
    discovered = discover_modules(args.module_root)
    ok, report = evaluate_map(matrix, discovered)
    if args.jsonl_out:
        written = write_jsonl_audit(Path(args.jsonl_out), matrix, discovered, report)
        report["jsonl_audit_path"] = args.jsonl_out
        report["jsonl_audit_records"] = written

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        status = "PASS" if ok else "FAIL"
        print(f"{status}: {len(report['errors'])} errors, {len(report['warnings'])} warnings")
        if report["errors"]:
            for err in report["errors"]:
                print(f"error: {err}")
        if report["warnings"]:
            for warn in report["warnings"]:
                print(f"warning: {warn}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
