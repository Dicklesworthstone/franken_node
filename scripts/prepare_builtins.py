"""Prepare engine-owned CommonJS factories for a Linux installation."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys


# Keep related factories in one realm. Start the most expensive groups first.
# Only names from these tables ever enter a program or an output path.
GROUPS = (
    {"stream": "Readable", "stream/promises": "pipeline", "stream/consumers": "text",
     "events": "EventEmitter", "string_decoder": "StringDecoder"},
    {"fs": "readFileSync", "fs/promises": "readFile"},
    {"stream/web": "ReadableStream"},
    {"util": "format", "util/types": "isDate", "path": "join", "path/posix": "join",
     "path/win32": "join", "buffer": "Buffer"},
    {"assert": "ok", "assert/strict": "ok"},
)


def command(binary, cwd, *args, statuses=(0,)):
    result = subprocess.run(
        [binary, *args, "--json"], cwd=cwd, stdin=subprocess.DEVNULL,
        capture_output=True, timeout=360,
    )
    if result.returncode not in statuses:
        raise ValueError(f"{args[0]} exited {result.returncode} in {cwd}")
    return result.returncode, json.loads(result.stdout)


def plan(binary, project, entry):
    # Plain source-graph returns 1 for any runtime-required edge, including
    # builtins. Accept only the known builtin case, never a partial file graph.
    status, graph = command(binary, project.parent, "verify", "source-graph",
                            project, entry, statuses=(0, 1))
    if (graph.get("schema_version") != "franken-node/module-source-graph/v3"
            or graph.get("execution_performed") is not False
            or graph.get("diagnostics") != []
            or graph.get("fully_resolved") is not (status == 0)):
        raise ValueError("expected a static source graph without diagnostics")
    requested = set()
    for edge in graph["edges"]:
        if edge["state"] == "resolved":
            continue
        name = edge.get("specifier")
        if (edge["state"] != "runtime_required" or not isinstance(name, str)
                or (edge.get("error") or {}).get("code") != "ERR_RUNTIME_MODULE_REQUIRED"):
            raise ValueError("unresolved or dynamic module request")
        requested.add(name.removeprefix("node:"))
    if bool(requested) != bool(status):
        raise ValueError("inconsistent source graph status")
    groups = []
    for group in GROUPS:
        selected = {k: v for k, v in group.items() if k in requested}
        if selected:
            groups.append(selected)
            requested.difference_update(selected)
    if requested:
        raise ValueError(f"unsupported builtin requests {sorted(requested)!r}")
    return graph["input_hash"], groups


def prepare(binary, root, group):
    work = root / next(iter(group)).replace("/", "-")
    work.mkdir(mode=0o700)
    command(binary, work, "init", "--profile", "balanced", "--out-dir", ".")
    with (work / "load.cjs").open("x", encoding="utf-8") as source:
        for module, member in group.items():
            source.write(f"console.log(typeof require('node:{module}').{member});\n")
    _, report = command(binary, work, "run", "load.cjs", "--config", "franken_node.toml",
                        "--runtime", "franken-engine", "--frozen-modules")
    dispatch = report["dispatch"]
    ledger = dispatch["host_effect_ledger"]
    receipt = Path(report["receipt_path"])
    if (report["success"] is not True or dispatch["runtime"] != "franken_engine"
            or dispatch["used_fallback_runtime"] is not False
            or dispatch["exit_code"] != 0
            or dispatch["captured_output"]["stdout"] != "function\n" * len(group)
            or ledger["effect_count"] != 0 or ledger["entries"] != []
            or not receipt.resolve(strict=True).is_relative_to(work)
            or json.loads(receipt.read_bytes()) != report["receipt"]):
        raise ValueError(f"could not validate native builtin run in {work}")
    return {"modules": list(group), "receipt": str(receipt)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("entry", help="project-relative entry point")
    parser.add_argument("--out-dir", required=True, type=Path,
                        help="new private directory for preparation projects and receipts")
    parser.add_argument("--binary", default="franken-node")
    parser.add_argument("--jobs", type=int, choices=range(1, 5), default=3)
    args = parser.parse_args()
    try:
        if sys.platform != "linux" or os.getenv("FRANKEN_NATIVE_CACHE", "").lower() in (
                "0", "false", "off", "disable", "no"):
            raise ValueError("requires Linux with the native compiler cache enabled")
        if os.getenv("FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY", "").strip().lower() in (
                "1", "true", "yes", "on"):
            raise ValueError("replay capture bypasses the compiler cache")
        if (args.entry.startswith("-") or Path(args.entry).is_absolute()
                or ".." in Path(args.entry).parts):
            raise ValueError("expected a project-relative entry point")
        project = args.project.resolve(strict=True)
        root = args.out_dir.parent.resolve(strict=True) / args.out_dir.name
        executable = shutil.which(args.binary)
        if not executable:
            raise ValueError("runtime executable not found")
        binary = Path(executable).resolve(strict=True)
        state = Path(os.getenv("XDG_STATE_HOME", Path.home() / ".local/state"))
        if not state.is_absolute() or any(
                path.is_relative_to(project) for path in (root, binary, state.resolve())):
            raise ValueError("keep executable, state and output directory outside the project")
        pin, groups = plan(binary, project, args.entry)
        if groups:
            root.mkdir(mode=0o700)
            with ThreadPoolExecutor(max_workers=args.jobs) as pool:
                runs = list(pool.map(lambda group: prepare(binary, root, group), groups))
            cache = state / "franken-node/runtime-evidence/native-ir3-v3"
            meta = cache.lstat()
            if (not stat.S_ISDIR(meta.st_mode) or stat.S_IMODE(meta.st_mode) != 0o700
                    or meta.st_uid != os.geteuid() or not any(cache.glob("*.frkncir3"))):
                raise ValueError("runtime did not provide a populated private compiler cache")
        else:
            runs = []
        print(json.dumps({"input_hash": pin, "runs": runs}))
    except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        parser.exit(1, f"preparation failed: {exc}\n")


if __name__ == "__main__":
    main()
