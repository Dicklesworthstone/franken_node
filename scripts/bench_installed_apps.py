#!/usr/bin/env python3
r"""Compare complete, offline JS applications on Linux with bubblewrap.

    python3 scripts/bench_installed_apps.py --bin /path/to/franken-node \
      --packages ~/.bun/install/cache --modules ~/.bun/install/global/node_modules \
      --out-dir /path/to/new-private-directory

Supply unpacked packages in NAME@VERSION directories (or the corresponding
installed Bun cache layout). Each application keeps its published entry point,
manifest and dependency tree. No downloads, transpilation or JS adapters.
Run once by default for compatibility. Use --runs 30 --warmup 5 for exploratory
process timings. Each trial includes startup, execution, output and shutdown.
Run a separate --large-inputs comparison for the larger explicit parser and
memory limits. Keep the default results for comparison. Python cryptography
verifies native execution records after the timed rounds.
This report never qualifies a release. Keep the output directory private.
It contains the signed project's keys, inventories and receipts.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import stat
import statistics
import subprocess
import sys
import tomllib
import uuid
from datetime import date
from pathlib import Path
from typing import NamedTuple

if __package__:
    from . import bench_runtime_vs_node as bench
else:
    import bench_runtime_vs_node as bench


ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = ("node", "bun", "franken-node")
LARGE_INPUTS = {
    "FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS": "131072",
    "FRANKEN_NODE_RUNTIME_MAX_TOTAL_MEMORY_BYTES": "268435456",
}
PINS = {
    "@babel/parser@7.29.8": "5531d4226b7c1fd0043e0062f767f92138b3331ea1603ee4ec593454df97db1f",
    "acorn@8.17.0": "987cba6e2e19dd36b3d4d249a51185f9b4ba3d690ec571318a6e4af857f83ce8",
    "esprima@4.0.1": "bfe73b8bf3f52d95dd63fc4666bf756b5d801c49f136f09c7df0d2f4c7119841",
    "argparse@2.0.1": "bcb85af2f61a4a6ed66abf8f49b92e1e07fed2457a845fa8c6d6d225f070dba9",
    "js-yaml@4.1.1": "c188dc384155c888b0097d4b456c331d90cac0c1893949363fb90e1954d53829",
    "argparse@3.0.4": "628b4aaa8bbdd3e5425ea9a4a6d814737c377d400b6930fb47b21683839476c0",
    "entities@8.1.0": "c48f0985da821dca17c90c641a5bf492d9059d95e372c8efed240f203d62a5a3",
    "linkify-it@6.1.0": "670cc5db95147653a7679aa02e9b970c6e29b5ff4ea3ca25d07c7307b40e584d",
    "markdown-it@15.0.3": "a0fb76b335df7b1a6f884384fb75ee16975d0023efb34f03890f70095a456869",
    "mdurl@2.1.0": "729121e20094b0058ba8b0b7515f23e8dc99e81619c024bad3c990d6741fb08b",
    "punycode.js@2.3.1": "e7ef553c886c3580093e3034f9063081a5c28fa091c50152d5dd2d4b525d4404",
    "uc.micro@3.0.0": "15c7579f08a70fecc00dd7efe923ddbbd273fcc1047faf5def4097e6952dceb7",
    "semver@7.5.4": "4632f7397b9e74ecb6a2957abd37457a22344d990a9e85408f73797b0b04df40",
    "typescript@6.0.3": "13fe5c7bc503b26ba4a8c8b2ea97e9ffabd39c4e4fe08f1141c0bb5843527c5c",
    "uuid@14.0.1": "f47af49cfee88d9a1d44af003d793244ce63b552c448467cc0bb5f2385af874a",
}


class Application(NamedTuple):
    packages: tuple[str, ...]
    entry: str
    arguments: list[str]
    inputs: dict[str, Path]
    minimum_output: int
    expected_stdout: bytes | None = None


def applications(modules: Path) -> dict[str, Application]:
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    versions = [package["version"] for package in lock["package"]]
    project_url = "https://github.com/Dicklesworthstone/franken_node"
    project_id = f"{uuid.uuid5(uuid.NAMESPACE_URL, project_url)}\n".encode("ascii")
    return {
        "acorn": Application(
            ("acorn@8.17.0",), "./bin/acorn", ["--ecma2022", "--compact", "command.js"],
            {"command.js": ROOT / "tests/fixtures/migrate_corpora/commander_command_v12_1_0.js"},
            500_000,
        ),
        "babel-parser": Application(
            ("@babel/parser@7.29.8",), "./bin/babel-parser.js", ["loader.js"],
            {"loader.js": modules / "js-yaml/lib/loader.js"}, 3_000_000,
        ),
        "esparse": Application(
            ("esprima@4.0.1",), "./bin/esparse.js", ["--range", "loader.js"],
            {"loader.js": modules / "js-yaml/lib/loader.js"}, 3_000_000,
        ),
        "js-yaml": Application(
            ("js-yaml@4.1.1", "argparse@2.0.1"), "./bin/js-yaml.js", ["workflow.yml"],
            {"workflow.yml": ROOT / ".github/workflows/corpus-success-admission.yml"}, 30_000,
        ),
        "semver": Application(
            ("semver@7.5.4",), "./bin/semver.js",
            ["-r", ">=0.5.0 <2 || >=3.0.0 <7", *versions], {}, 1_000,
        ),
        "markdown-it": Application(
            ("markdown-it@15.0.3", "argparse@3.0.4", "entities@8.1.0", "linkify-it@6.1.0",
             "mdurl@2.1.0", "punycode.js@2.3.1", "uc.micro@3.0.0"),
            "./bin/markdown-it.mjs", ["project-docs.md"], {"project-docs.md": ROOT / "README.md"},
            600_000,
        ),
        "tsc": Application(
            ("typescript@6.0.3",), "./bin/tsc",
            ["--noEmit", "--listFiles", "--target", "ES2022", "--strict", "--pretty",
             "false", "sdk-types.ts"],
            {"sdk-types.ts": modules / "@oh-my-pi/pi-ai/src/providers/openai-responses-wire.ts"},
            2_000,
        ),
        # A multi-module ESM CLI with a small deterministic result isolates
        # fresh process startup from large-output serialization costs.
        "uuid": Application(
            ("uuid@14.0.1",), "./dist-node/bin/uuid", ["v5", project_url, "URL"],
            {}, len(project_id), project_id,
        ),
    }


def package_digest(root: Path) -> str:
    files = {}
    for path in root.rglob("*"):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError(f"non-regular package entry in {root.name}")
        if path.is_file():
            files[str(path.relative_to(root))] = bench.sha256_file(path).removeprefix("sha256:")
    return hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()


def find_package(pin: str, packages: Path, modules: Path) -> Path:
    name, version = pin.rsplit("@", 1)
    for path in (packages / pin, packages / (pin + "@@@1"), modules / name):
        if not path.is_dir() or path.is_symlink():
            continue
        if package_digest(path) == PINS[pin]:
            package = json.loads((path / "package.json").read_bytes())
            if (package["name"], package["version"]) == (name, version):
                return path.resolve()
    raise ValueError(f"missing or modified package {pin}")


def identify(app: Application, roots: dict[str, Path]) -> dict:
    packages = {pin: package_digest(root) for pin, root in roots.items()}
    if packages != {pin: PINS[pin] for pin in app.packages}:
        raise ValueError("package tree changed")
    inputs = {key: bench.sha256_file(path) for key, path in app.inputs.items()}
    if "sdk-types.ts" in inputs and inputs["sdk-types.ts"] != (
        "sha256:ac583bce7e57cf35ed59f0958fb8b948635e8c0e0e39a0cbb312f298136a57a8"
    ):
        raise ValueError("unexpected SDK source")
    if "loader.js" in inputs and inputs["loader.js"] != (
        "sha256:5056164fe1cb8acfc42172cfebaf4805ffe6f6c9eb7ebd53b4ffcdbf6be289c0"
    ):
        raise ValueError("unexpected YAML loader source")
    return {"entry": app.entry, "arguments": app.arguments, "packages": packages, "inputs": inputs}


def command(runtime: str, app: Application) -> list[str]:
    args = ["/runtime/" + runtime]
    if runtime == "franken-node":
        args += ["run", app.entry, "--runtime", "franken-engine", "--policy", "balanced",
                 "--console-only", "--"]
    elif runtime == "bun":
        args += ["--no-install", "--bun", app.entry]
    else:
        args += [app.entry]
    return args + app.arguments


def sandbox(lane: Path, binary: Path, app: Application, roots: dict[str, Path],
            *, large_inputs: bool = False) -> list[str]:
    # Separate PID/network namespaces and on-disk state per runtime. Keep the
    # two reference executables out of the native process's filesystem.
    for subdir in ("project/node_modules", "state", "home", "cache"):
        (lane / subdir).mkdir(mode=0o700, parents=True)
    args = [
        "--unshare-pid", "--unshare-net", "--unshare-ipc", "--new-session",
        "--die-with-parent", "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--ro-bind", "/usr/lib", "/usr/lib", "--symlink", "usr/lib", "/lib",
        "--ro-bind-try", "/usr/lib64", "/usr/lib64", "--symlink", "usr/lib64", "/lib64",
        "--ro-bind", "/usr/bin/python3", "/usr/bin/python3",
        "--ro-bind", str(Path(__file__).resolve()), "/driver/bench_installed_apps.py",
        "--ro-bind", str(Path(bench.__file__).resolve()), "/driver/bench_runtime_vs_node.py",
        "--ro-bind", str(binary), "/runtime/" + lane.name,
    ]
    for subdir in ("project", "state", "home", "cache"):
        args += ["--bind", str(lane / subdir), "/" + subdir]
    for key, value in {
        "PATH": "/runtime:/usr/bin", "HOME": "/home", "XDG_STATE_HOME": "/state",
        "XDG_CACHE_HOME": "/cache", "XDG_CONFIG_HOME": "/home/config", "TMPDIR": "/tmp",
        "LANG": "C.UTF-8", "NO_COLOR": "1", "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true",
        **(LARGE_INPUTS if large_inputs else {}),
    }.items():
        args += ["--setenv", key, value]

    # Bind children individually so init and normal receipt publication
    # can write alongside the unmodified read-only application.
    for item in sorted(roots[app.packages[0]].iterdir()):
        # Semver ships here with a pinned nested lru-cache and yallist.
        # Mount that whole tree without overlaying other dependencies.
        if item.name == "node_modules" and len(app.packages) > 1:
            raise ValueError("ambiguous dependency roots")
        if item.name in {*app.inputs, ".franken-node", "franken_node.toml"}:
            raise ValueError(f"project mount collision at {item.name}")
        args += ["--ro-bind", str(item), "/project/" + item.name]
    for pin in app.packages[1:]:
        args += ["--ro-bind", str(roots[pin]), "/project/node_modules/" + pin.rsplit("@", 1)[0]]
    for name, path in app.inputs.items():
        args += ["--ro-bind", str(path.resolve(strict=True)), "/project/" + name]
    return args + ["--chdir", "/project", "--", "/usr/bin/python3", "-BS",
                   "/driver/bench_installed_apps.py", "--trial"]


def trial(argv: list[str]) -> dict:
    """Run inside the namespace. Only charge the application process clock."""
    import resource

    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (48 << 20, 48 << 20))
    sample = bench._run_once_with_rusage(argv, Path("/project"))
    result = sample.completed
    return {
        "exit": result.returncode, "ms": sample.elapsed_ms, "peak_rss_kib": sample.maxrss_kb,
        "launcher_rss_kib": sample.launcher_rss_kb,
        "bytes": len(result.stdout), "sha256": hashlib.sha256(result.stdout).hexdigest(),
        "stderr_bytes": len(result.stderr),
        "diagnostic": result.stderr[:768].decode(errors="replace"),
    }


def observe(prefix: list[str], argv: list[str]) -> dict:
    try:
        result = subprocess.run(
            ["/usr/bin/bwrap", *prefix, *argv],
            stdin=subprocess.DEVNULL, capture_output=True, check=False,
            timeout=bench.RUN_TIMEOUT_SECONDS + 5, env={"PATH": "/usr/bin:/bin"},
        )
        if result.returncode == 0 and not result.stderr:
            return json.loads(result.stdout)
        return {"error": "sandbox failure", "diagnostic": result.stderr[-768:].decode(errors="replace")}
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"error": type(exc).__name__}


def matches(observed: dict, expected: dict, minimum: int, oracle: bytes | None = None) -> bool:
    return (
        observed.get("exit") == 0 and observed.get("stderr_bytes") == 0
        and observed["bytes"] >= minimum and observed["bytes"] == expected.get("bytes")
        and observed["sha256"] == expected.get("sha256")
        and (oracle is None or (
            observed["bytes"] == len(oracle) and observed["sha256"] == hashlib.sha256(oracle).hexdigest()
        ))
    )


def _record_paths(root: Path, *, include_archive: bool) -> dict[Path, Path]:
    """Map the original day/id to its one physical file, including receipt rotation."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("incomplete native receipt or ledger history")
    paths = {}
    for day in root.iterdir():
        if day.is_symlink() or not day.is_dir():
            raise ValueError("unexpected native history directory")
        if include_archive and day.name == "archive":
            entries = _record_paths(day, include_archive=False).items()
        else:
            if date.fromisoformat(day.name).isoformat() != day.name:
                raise ValueError("invalid native history day")
            entries = ((path.relative_to(root), path) for path in day.iterdir())
        for relative, path in entries:
            if relative in paths:
                raise ValueError("duplicate native receipt in active and archived history")
            info = path.lstat()
            if path.suffix != ".json" or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("unexpected native history file")
            paths[relative] = path
    return paths


def verify_records(state: Path, public_key: bytes, entry: str, launches: int) -> dict:
    """Verify every ledger with the init key and bind it to its execution receipt."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key = Ed25519PublicKey.from_public_bytes(public_key)
    receipts = _record_paths(state / "execution-receipts", include_archive=True)
    records = _record_paths(state / "run-ledgers", include_archive=False)
    if not receipts or len(receipts) != launches or receipts.keys() != records.keys():
        raise ValueError("incomplete native receipt or ledger history")
    hashes = {}
    graph_pins = set()
    for path in sorted(receipts):
        receipt = json.loads(receipts[path].read_bytes())
        record = json.loads(records[path].read_bytes())
        signature = bytes.fromhex(record.pop("record_signature"))
        signed = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
                            allow_nan=False).encode()
        try:
            key.verify(signature, b"franken-node/run-host-effect-ledger-record-signature/v1\0" + signed)
        except InvalidSignature as exc:
            raise ValueError("invalid native ledger signature") from exc
        if (
            receipt["receipt_id"] != path.stem or path.stem in hashes
            or record["receipt_id"] != path.stem or record["app_path"] != entry
            or record["receipt_path"] != f".franken-node/state/execution-receipts/{path.as_posix()}"
            or receipt["end_time_utc"][:10] != path.parent.name
            or record["policy_mode"] != "balanced"
            or receipt != record["receipt_snapshot"] or receipt["receipt_hash"] != record["receipt_hash"]
            or receipt["runtime_used"] != "franken_engine" or receipt["exit_code"] != 0
            or receipt["app_path"] != entry or receipt["policy_mode"] != "balanced"
            or receipt["profile"] != "balanced" or receipt["process_shape_read_allowed"] is not True
        ):
            raise ValueError("unexpected execution or inconsistent signed receipt")
        hashes[path.stem] = receipt["receipt_hash"]
        graph = receipt["native_module_graph"]
        graph_pins.add((graph["graph_input_hash"], graph["modules"], graph["routes"]))
    if len(graph_pins) != 1:
        raise ValueError("native source graph changed between rounds")
    pin, modules, routes = graph_pins.pop()
    return {"graph_input_hash": pin, "modules": modules, "routes": routes, "receipt_hashes": hashes}


def compare(app: Application, roots: dict[str, Path], binaries: dict[str, Path],
            dest: Path, warmup: int, runs: int, *, large_inputs: bool = False) -> dict:
    report = {"verdict": "INVALID", "manifest": identify(app, roots), "rounds": []}
    commands = {lane: command(lane, app) for lane in RUNTIMES}
    prefixes = {
        lane: sandbox(dest / lane, binaries[lane], app, roots, large_inputs=large_inputs)
        for lane in RUNTIMES
    }
    report["init"] = observe(
        prefixes["franken-node"], ["/runtime/franken-node", "init", "--profile", "balanced",
                                   "--out-dir", "."],
    )
    initialized = report["init"].get("exit") == 0
    native = dest / "franken-node/project/.franken-node"
    key = bytes.fromhex((native / "keys/receipt-signing.pub").read_text()) if initialized else None
    rng = random.Random(bench.INTERLEAVE_SEED)
    timings = {lane: [] for lane in RUNTIMES}
    for index in range(-1 - warmup, runs):
        phase = "cold" if index == -1 - warmup else "warmup" if index < 0 else "measured"
        order = rng.sample(RUNTIMES, len(RUNTIMES))
        observed = {
            lane: observe(prefixes[lane], commands[lane])
            if lane != "franken-node" or initialized else {"error": "initialization failed"}
            for lane in order
        }
        report["rounds"].append({"phase": phase, "order": order, "observed": observed})
        reference = report["rounds"][0]["observed"]["node"]
        if not all(matches(row, reference, app.minimum_output, app.expected_stdout)
                   for row in observed.values()):
            report["failed_phase"] = phase
            return report
        if index >= 0:
            for lane, row in observed.items():
                timings[lane].append(row["ms"])
    try:
        if key is None or identify(app, roots) != report["manifest"]:
            raise ValueError("application changed during measurement")
        report["verified"] = verify_records(native / "state", key, app.entry, len(report["rounds"]))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report["error"] = str(exc)
        return report
    report["verdict"] = "EQUIVALENT"
    if runs:
        report["median_ms"] = {lane: statistics.median(values) for lane, values in timings.items()}
        report["franken_vs_bun_median_ratio"] = bench.median_ratio(timings["franken-node"], timings["bun"])
        report["franken_vs_bun_ratio_ci95"] = bench.bootstrap_ratio_ci(timings["franken-node"], timings["bun"])
    return report


def describe_binaries(binaries: dict[str, Path], dest: Path) -> dict:
    hashes = {name: bench.sha256_file(path) for name, path in binaries.items()}
    if len(set(hashes.values())) != len(RUNTIMES):
        raise ValueError("the three executables must be distinct")
    env = {"HOME": str(dest), "PATH": "/usr/bin:/bin", "NO_COLOR": "1"}

    def output(args: list[str]) -> str:
        return subprocess.check_output(
            args, cwd=dest, env=env, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
            timeout=bench.RUN_TIMEOUT_SECONDS, text=True,
        ).strip()

    versions = {name: output([str(path), "--version"]) for name, path in binaries.items()}
    try:
        health = json.loads(output([str(binaries["franken-node"]), "ops", "health-check", "--json"]))
        source = health["source_revision"]
    except (ValueError, KeyError) as exc:
        raise ValueError("invalid native health-check response") from exc
    if health.get("git_sha") != source.get("franken_node_commit") or not source.get("franken_engine_commit"):
        raise ValueError("missing or inconsistent native source revision")
    return {"versions": versions, "hashes": hashes, "source_revision": source}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bin", required=True, type=Path)
    parser.add_argument("--node", default="node")
    parser.add_argument("--bun", default="bun")
    parser.add_argument("--packages", type=Path, default=Path.home() / ".bun/install/cache")
    parser.add_argument("--modules", type=Path, default=Path.home() / ".bun/install/global/node_modules")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--runs", type=int, default=0)
    parser.add_argument("--warmup", type=int, default=0)
    parser.add_argument("--large-inputs", action="store_true",
                        help="report a separate run with 131072 parse tokens and 256 MiB engine memory")
    args = parser.parse_args()
    if args.runs < 0 or args.warmup < 0 or (args.runs == 0 and args.warmup):
        parser.error("use nonnegative counts and include measured runs after warmup")
    os.umask(0o077)
    dest = args.out_dir.resolve()
    dest.mkdir(mode=0o700, parents=True, exist_ok=False)
    binaries = {"franken-node": args.bin.resolve(strict=True)}
    for lane in ("node", "bun"):
        binary = shutil.which(getattr(args, lane))
        if not binary:
            parser.error(f"missing executable for {lane}")
        binaries[lane] = Path(binary).resolve(strict=True)
    info = describe_binaries(binaries, dest)
    results = {}
    for name, app in applications(args.modules).items():
        try:
            roots = {pin: find_package(pin, args.packages, args.modules) for pin in app.packages}
            result = compare(app, roots, binaries, dest / name, args.warmup, args.runs,
                             large_inputs=args.large_inputs)
        except (OSError, ValueError, KeyError) as exc:
            result = {"verdict": "INVALID", "error": str(exc)}
        results[name] = result
        print(name, result["verdict"], result.get("error", result.get("failed_phase", "")), flush=True)

    changed = info != describe_binaries(binaries, dest)
    if changed:
        for result in results.values():
            result.update(verdict="INVALID", error="runtime changed during comparison")
            for key in ("median_ms", "franken_vs_bun_median_ratio", "franken_vs_bun_ratio_ci95"):
                result.pop(key, None)
    equivalent = all(row["verdict"] == "EQUIVALENT" for row in results.values())
    report = {
        "schema_version": "franken-node/installed-apps/v1", "release_qualified": False,
        "policy": "balanced", "allow_process_shape": True, "runtimes": info,
        "budget_overrides": LARGE_INPUTS if args.large_inputs else {},
        "runs": args.runs, "warmup": args.warmup, "interleave_seed": bench.INTERLEAVE_SEED,
        "applications": results, "verdict": "EQUIVALENT" if equivalent else "INVALID",
    }
    with (dest / "report.json").open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return 0 if equivalent else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--trial"] and Path(__file__).parent == Path("/driver"):
        print(json.dumps(trial(sys.argv[2:])))
    else:
        sys.exit(main())
