#!/usr/bin/env bash
# Compare the same eight pinned npm workloads and directory entry on Node,
# Bun and the balanced native runtime. Keep each guest's files and state private.
#
# Usage:
#   bash scripts/probe_npm_ecosystem.sh [--bin PATH] [--out-jsonl PATH] [--node-modules-dir DIR]
# For offline runs, supply a trusted, unpacked node_modules tree containing the
# exact versions below. The probe checks the direct pins and records a digest
# over all regular files, including transitive dependencies.
# Add --expect-modules-sha256 HASH --builtin-usage FILE for an unscored,
# signed Node call profile after comparison. Run trusted inputs in isolation.
#
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 - "${ROOT}" "$@" <<'PY'
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

sys.path.insert(0, sys.argv[1])
from scripts import project_compat_runner as runner
from scripts.runtime_invoke_watchdog import DEFAULT_MAX_OUTPUT_BYTES, cancellation_signals, supervise

parser = argparse.ArgumentParser(prog="probe_npm_ecosystem.sh", allow_abbrev=False)
parser.add_argument("--bin", action=runner.StoreOnce, default=str(Path(sys.argv[1]) / "target/release/franken-node"))
parser.add_argument("--node", action=runner.StoreOnce, default="node")
parser.add_argument("--bun", action=runner.StoreOnce, default="bun")
parser.add_argument("--expect-source", action=runner.StoreOnce, nargs=2, metavar=("PRODUCT_SHA", "ENGINE_SHA"))
parser.add_argument("--node-modules-dir", type=Path, action=runner.StoreOnce,
                    help="use a trusted installed tree without fetching packages")
parser.add_argument("--expect-modules-sha256", action=runner.StoreOnce,
                    help="require the reviewed offline modules_sha256 before launching any runtime")
parser.add_argument("--jobs", type=int, action=runner.StoreOnce, default=1, choices=range(1, runner.MAX_CASE_JOBS + 1),
                    help="overlap independent cases, keeping runtime order within each case (default 1)")
parser.add_argument("--out-jsonl", type=Path, action=runner.StoreOnce, help="new file for the nine observations")
parser.add_argument("--builtin-usage", type=Path, action=runner.StoreOnce,
                    help="new signed JSON file for direct calls in the pinned offline packages")
args = parser.parse_args(sys.argv[2:])
if hasattr(args, "duplicate_option"):
    parser.error(f"supply {args.duplicate_option} only once")
os.umask(0o077)
try:
    runner.reject_runtime_overrides()
except ValueError as error:
    parser.error(str(error))
out_jsonl = args.out_jsonl.absolute() if args.out_jsonl else None
usage_path = args.builtin_usage.absolute() if args.builtin_usage else None
offline = args.node_modules_dir.absolute() if args.node_modules_dir else None
if args.expect_modules_sha256 is not None and not offline:
    parser.error("--expect-modules-sha256 requires --node-modules-dir")
if usage_path:
    if not args.expect_modules_sha256:
        parser.error("--builtin-usage requires --node-modules-dir and --expect-modules-sha256")
    if out_jsonl and out_jsonl.resolve() == usage_path.resolve():
        parser.error("choose distinct evidence outputs")
    from scripts import npm_builtin_usage as usage
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        parser.error("--builtin-usage requires Python cryptography")
for output in (out_jsonl, usage_path):
    if output and os.path.lexists(output):
        parser.error("output already exists")
    if offline and output and output.resolve().is_relative_to(offline.resolve()):
        sys.exit("evidence output must be outside the package tree")
revision = None
if args.expect_source:
    if not all(re.fullmatch(r"[a-f0-9]{40}", sha) for sha in args.expect_source):
        parser.error("--expect-source requires two full lowercase commit hashes")
    revision = {"schema_version": "franken-node/source-revision/v1",
                "franken_node_commit": args.expect_source[0], "franken_engine_commit": args.expect_source[1]}

PROBES = [
    ("ms", "2.1.3", 'const ms = require("ms"); console.log(ms("2 days"), ms(60000));'),
    (
        "minimist",
        "1.2.8",
        'const minimist = require("minimist"); console.log(JSON.stringify(minimist(["-a", "1", "--foo=bar", "pos"])));',
    ),
    (
        "semver",
        "7.6.3",
        'const semver = require("semver"); console.log(semver.valid("1.2.3"), semver.satisfies("1.2.3", "^1.0.0"), semver.gt("2.0.0", "1.9.9"));',
    ),
    (
        "dayjs",
        "1.11.13",
        'const dayjs = require("dayjs"); console.log(dayjs("2026-01-15T12:30:00Z").add(5, "day").format("YYYY-MM-DD"));',
    ),
    (
        "lodash",
        "4.17.21",
        'const _ = require("lodash"); console.log(JSON.stringify(_.chunk([1,2,3,4,5], 2)), _.camelCase("hello-world_test"));',
    ),
    (
        "uuid",
        "9.0.1",
        'const { v4, validate, version } = require("uuid"); const id = v4(); console.log(validate(id), version(id), id.length);',
    ),
    (
        "commander",
        "12.1.0",
        'const { Command } = require("commander"); const p = new Command(); p.option("-p, --port <n>", "port", "8080").parse(["node", "app", "--port", "9090"]); console.log(p.opts().port);',
    ),
    (
        "express",
        "4.21.2",
        'const express = require("express");\n'
        'const http = require("http");\n'
        'const app = express();\n'
        'app.get("/ping", (req, res) => res.json({ ok: true, msg: "pong" }));\n'
        'const srv = app.listen(0, "127.0.0.1", () => {\n'
        '  const port = srv.address().port;\n'
        '  http.get("http://127.0.0.1:" + port + "/ping", (res) => {\n'
        '    let body = "";\n'
        '    res.on("data", (c) => body += c);\n'
        '    res.on("end", () => { console.log(res.statusCode, body); srv.close(); });\n'
        '  });\n'
        '});',
    ),
]

def hash_file(source, sink=None):
    """Hash the same blocks we stage without sharing files between runtimes."""
    digest = hashlib.sha256()
    for block in iter(lambda: source.read(65536), b""):
        digest.update(block)
        if sink is not None:
            sink.write(block)
    return b"sha256:" + digest.hexdigest().encode("ascii")


def tree_digest(directory, *, copy_to=None):
    if directory.is_symlink() or not directory.is_dir():
        sys.exit("expected a regular node_modules directory")
    # Installers create relative executable links in .bin. Only admit links
    # to regular files that travel with this copy of the package tree.
    h = hashlib.sha256()
    def visit(path, prefix):
        if copy_to is not None:
            os.mkdir(os.path.join(copy_to, prefix))
        with os.scandir(path) as scan:
            entries = sorted(scan, key=lambda item: item.name)
        for ent in entries:
            relative = prefix + ent.name
            if ent.is_symlink():
                item = Path(ent.path)
                target = item.readlink()
                if (item.parent.name != ".bin" or target.is_absolute()
                        or not item.resolve().is_relative_to(directory.resolve()) or not item.is_file()):
                    sys.exit("package tree contains an unsafe symbolic link")
                h.update(os.fsencode(relative) + b"\0link:")
                h.update(os.fsencode(target) + b"\0")
                if copy_to is not None:
                    os.symlink(target, os.path.join(copy_to, relative))
            elif ent.is_dir(follow_symlinks=False):
                visit(ent.path, relative + "/")
            elif ent.is_file(follow_symlinks=False):
                h.update(os.fsencode(relative) + b"\0")
                with open(ent.path, "rb") as source:
                    if copy_to is None:
                        h.update(hash_file(source))
                    else:
                        output = os.path.join(copy_to, relative)
                        with open(output, "xb") as sink:
                            h.update(hash_file(source, sink))
                        if ent.stat(follow_symlinks=False).st_mode & 0o100:
                            os.chmod(output, 0o700)
            else:
                sys.exit("package tree contains a non-regular file")
    visit(directory, "")
    return "sha256:" + h.hexdigest()


def modules_digest(directory, *, copy_to=None):
    digest = tree_digest(directory, copy_to=copy_to)
    for name, version, _ in PROBES:
        manifest = directory / name / "package.json"
        try:
            pkg = json.loads(manifest.read_bytes(), object_pairs_hook=runner.unique_pairs)
        except (OSError, ValueError) as error:
            sys.exit(f"cannot read {name}@{version} manifest: {error}")
        if not isinstance(pkg, dict) or (pkg.get("name"), pkg.get("version")) != (name, version):
            sys.exit(f"expected {name}@{version} in the package tree")
    return digest


def observe(command, directory, limits, env):
    receipt = supervise(command, directory / "execution", cwd=directory / "project", env=env, **limits)
    leg = runner.observation(receipt)
    stdout = Path(receipt["stdout_path"]).read_bytes()
    stderr = Path(receipt["stderr_path"]).read_bytes()
    return leg, stdout, stderr


def complete(leg):
    return (leg["outcome"] == "completed" and leg["exit_code"] == 0
            and leg["output_complete"] and leg["stdin_delivery_complete"])


def stage_files(project, files, label):
    for path, data in files.items():
        with (project / path).open("xb") as target:
            target.write(data)
    with tree_io:
        if modules_digest(modules, copy_to=project / "node_modules") != modules_hash:
            sys.exit(f"package tree changed staging {label}")


def check_files(project, files, label):
    with tree_io:
        if (modules_digest(project / "node_modules") != modules_hash
                or any((project / path).is_symlink() or (project / path).read_bytes() != data
                       for path, data in files.items())):
            sys.exit(f"inputs changed during {label}")


def compare(name, version, files, directory, limits):
    entry = "." if name == "dir_entry" else f"probe_{name}.js"
    case = {"entry": entry, "node_modules_sha256": modules_hash}
    rec = {
        "probe": name, "version": version, "modules_sha256": modules_hash,
        "source_sha256": runner.digest(files["dir_entry.js" if entry == "." else entry]),
        "manifest_sha256": runner.digest(files["package.json"]),
        "verified_source": revision, "case_jobs": args.jobs,
    }
    results = {}
    for role, label in (("reference", "node"), ("bun", "bun"), ("candidate", "franken")):
        if limits["cancellation"].signum is not None:
            sys.exit("npm comparison cancelled")
        lane = directory / role
        project = lane / "project"
        project.mkdir(parents=True)
        runner.check_staging_ancestors(project)
        (lane / "state").mkdir()
        (lane / "home").mkdir()
        env = {**runner.candidate_environment(lane), "HOME": str(lane / "home")}
        native = role == "candidate"
        if native:
            setup = supervise([str(franken_bin), "init", "--profile", "balanced", "--out-dir", "."],
                              lane / "setup", cwd=project, env=env, **limits)
            if setup["outcome"] != "completed":
                sys.exit(f"native setup failed for {name}: {setup['outcome']}")
            key = runner.project_public_key(project)
        stage_files(project, files, f"{name} for {label}")
        if native:
            command = [str(franken_bin), "run", "--policy", "balanced", "--runtime", "franken-engine",
                       "--console-only", entry]
        else:
            command = runner.reference_command(references[role], case, bun=role == "bun")
        started = time.time_ns()
        leg, stdout, stderr = observe(command, lane, {**limits, "wall_time_ms": 20000 if native else 15000}, env)
        window = (started, time.time_ns())
        check_files(project, files, f"{name} for {label}")
        if native:
            receipt = leg["native_receipt"] = runner.observe_native_receipt(
                project, entry, "balanced", leg["exit_code"], (), (), window)
            ledger = runner.verify_project_ledger(franken_bin, lane, limits, leg, PurePosixPath("."),
                                                  entry, "balanced", window, key)
            rec.update(native_receipt=receipt, native_ledger=ledger, elapsed_ms=leg["elapsed_ms"],
                       timed_out=leg["outcome"] == "wrapper_timeout")
        results[label] = leg, stdout
        rec[label + "_version"] = versions[role]["stdout"].strip()
        rec[label + "_sha256"] = identities[role]["sha256"]
        rec[label + "_stdout"] = stdout.decode(errors="replace").strip()
        rec[label + "_stderr"] = stderr.decode(errors="replace").strip()[:512]
        rec[label + "_exit"] = leg["exit_code"]
        for stream in ("stdout", "stderr"):
            field = stream + "_sha256"
            rec[label + "_" + field] = leg[field].removeprefix("sha256:")
        for field in ("outcome", "elapsed_ms", "output_complete", "stdin_delivery_complete",
                      "stdout_bytes", "stderr_bytes"):
            rec[label + "_" + field] = leg[field]

    # Keep the original stdout-only comparison against each incumbent.
    # The joint verdict also accounts for stderr, reference drift and the
    # actual product decision, even if a failed launch printed valid output.
    candidate, actual = results["franken"]
    valid = {}
    for label in ("node", "bun"):
        ref, expected = results[label]
        valid[label] = (complete(ref) and bool(expected.strip())
                        and (name != "express" or expected == b'200 {"ok":true,"msg":"pong"}\n'))
        rec[label + "_match"] = valid[label] and complete(candidate) and actual == expected
    node, bun = results["node"][0], results["bun"][0]
    rec["reference_disagreements"] = runner.reference_disagreements(node, bun)
    rec["match"] = (rec["node_match"] and rec["bun_match"] and not rec["reference_disagreements"]
                    and node["stderr_sha256"] == candidate["stderr_sha256"]
                    and receipt["status"] == ledger["status"] == "matched" and not receipt.get("execution_failed"))
    rec["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"record": rec, "node": node, "valid_references": all(valid.values())}


def profile(index):
    name, _, files = cases[index]
    with tempfile.TemporaryDirectory(dir=root, prefix="profile-") as folder:
        lane = Path(folder)
        project = lane / "project"
        project.mkdir()
        runner.check_staging_ancestors(project)
        (lane / "state").mkdir()
        (lane / "home").mkdir()
        stage_files(project, files, name)
        env = {**runner.candidate_environment(lane), "HOME": str(lane / "home"),
               "FRANKEN_NPM_APIS": ",".join(usage.APIS)}
        case = {"entry": f"probe_{name}.js", "node_modules_sha256": modules_hash}
        command = runner.reference_command(references["reference"], case)
        command[1:1] = ["--require", str(usage.PRELOAD)]
        leg, _, _ = observe(command, lane, {**limits, "wall_time_ms": 15000}, env)
        check_files(project, files, name)
        return usage.profile_result(completed[index]["node"], leg, lane / "calls.json")


try:
    franken_bin = runner.executable(args.bin)
    references = {"reference": runner.executable(args.node), "bun": runner.executable(args.bun)}
    identities = runner.runtime_identities(franken_bin, references)
except (OSError, ValueError) as error:
    parser.error(str(error))
modules_hash = modules_digest(offline) if offline else None
if args.expect_modules_sha256 is not None and not runner.matches_sha256(modules_hash, args.expect_modules_sha256):
    parser.error("offline package tree differs from --expect-modules-sha256")
# Thousands of tiny file copies compete heavily if performed concurrently.
# Overlap guest execution with staging, but let one case walk the tree at a time.
tree_io = threading.Lock()
with cancellation_signals() as cancellation, tempfile.TemporaryDirectory(prefix="franken_npm_probe_") as td:
    root = Path(td)
    limits = {"cancellation": cancellation, "wall_time_ms": 20000, "max_output_bytes": DEFAULT_MAX_OUTPUT_BYTES}
    report = {"runtime_versions": {}, "provenance_errors": []}
    runner.probe_runtimes(report, root / "probe.json", identities, limits, revision, None, None)
    if cancellation.signum is not None or report["provenance_errors"]:
        sys.exit(f"runtime admission failed: {report['provenance_errors']}")
    versions = report["runtime_versions"]
    # Distinct executables can still be two different Node releases.
    # Check each runtime's own version object before loading packages.
    for role, flag, field in (("reference", "--no-global-search-paths", "node"), ("bun", "--no-install", "bun")):
        check = supervise([str(references[role]), flag, "-p", "process.versions." + field],
                          root / ("check-" + field), cwd=root, wall_time_ms=5000, max_output_bytes=8192,
                          cancellation=cancellation)
        expected = versions[role]["stdout"].strip().removeprefix("v")
        if (check["outcome"] != "completed" or not check["output_complete"] or not expected
                or Path(check["stdout_path"]).read_bytes().strip() != expected.encode()):
            sys.exit(f"runtime did not identify as {field}")
    proj = root / "proj"
    proj.mkdir()
    (proj / "package.json").write_text(
        json.dumps(
            {
                "name": "franken-npm-ecosystem-probe",
                "version": "1.0.0",
                "main": "dir_entry.js",
                "dependencies": {name: ver for name, ver, _ in PROBES},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    base = {"package.json": (proj / "package.json").read_bytes(),
            "dir_entry.js": b'const ms = require("ms"); console.log("dir-entry:" + ms("1m"));\n'}
    modules = proj / "node_modules"
    if offline:
        if root.resolve().is_relative_to(offline.resolve()):
            sys.exit("temporary workspace must be outside the package tree")
        if modules_digest(offline, copy_to=modules) != modules_hash or modules_digest(modules) != modules_hash:
            sys.exit("the offline package tree changed during capture")
    else:
        install = supervise([str(references["bun"]), "install"], root / "install", cwd=proj,
                            wall_time_ms=120000, cancellation=cancellation)
        if install["outcome"] != "completed":
            sys.exit(f"package installation failed: {install['outcome']}")
        modules_hash = modules_digest(modules)

    cases = [("dir_entry", "local", base)]
    for name, ver, code in PROBES:
        cases.append((name, ver, {**base, f"probe_{name}.js": (code + "\n").encode()}))

    if usage_path:
        signing_key = Ed25519PrivateKey.generate()
        preload_hash = runner.digest(usage.PRELOAD.read_bytes())
        selection = usage.sign({
            "schema_version": "franken-node/npm-selection/v1",
            "selected_at": datetime.now(timezone.utc).isoformat(),
            "cohort": "offline-npm-probe", "ranking": None, "excluded": ["dir_entry"],
            "packages": {name: {"version": ver, "tree_sha256": tree_digest(modules / name),
                                "source_sha256": runner.digest(files[f"probe_{name}.js"])}
                         for name, ver, files in cases[1:]},
            "directory_sha256": runner.digest(base["dir_entry.js"]),
            "manifest_sha256": runner.digest(base["package.json"]), "modules_sha256": modules_hash,
            "policy": "balanced", "source": revision, "jobs": args.jobs,
            "runtimes": {role: {"sha256": ident["sha256"], "version": versions[role]["stdout"].strip()}
                         for role, ident in identities.items()},
            "apis": usage.APIS, "preload_sha256": preload_hash,
        }, signing_key)
        print(f"Usage signing key {selection['public_key']}", flush=True)
        print(f"Selection {runner.digest(runner.encoded(selection))}", flush=True)

    def run(index):
        name, ver, files = cases[index]
        with tempfile.TemporaryDirectory(dir=root, prefix=name + "-") as folder:
            return compare(name, ver, files, Path(folder), limits)

    completed = dict(runner.case_completions(len(cases), args.jobs, cancellation, run))
    if cancellation.signum is not None or len(completed) != len(cases):
        sys.exit("npm comparison cancelled")
    records = [completed[i]["record"] for i in range(len(cases))]
    if usage_path:
        # No instrumentation in the three scored legs, even under --jobs.
        profiles = dict(runner.case_completions(len(PROBES), args.jobs, cancellation, lambda i: profile(i + 1)))
        if cancellation.signum is not None or len(profiles) != len(PROBES):
            sys.exit("npm usage collection cancelled")
        if not runner.matches_sha256(runner.digest(usage.PRELOAD.read_bytes()), preload_hash):
            sys.exit("npm observer changed during comparison")
        packages = [usage.package_result(completed[i + 1], profiles[i]) for i in range(len(PROBES))]
        summary = usage.aggregate(packages, sorted(selection["payload"]["packages"]))
        signed = usage.sign({"schema_version": "franken-node/npm-usage/v1", "selection": selection,
                             "directory": usage.package_result(completed[0], None),
                             "packages": packages, "summary": summary}, signing_key)
        usage.verify(signed, selection["public_key"])
    if modules_digest(modules) != modules_hash or (offline and modules_digest(offline) != modules_hash):
        sys.exit("package tree changed during comparison")
    if runner.runtime_identities(franken_bin, references) != identities:
        sys.exit("runtime changed during comparison")
    if cancellation.signum is not None:
        sys.exit("npm comparison cancelled")
    for rec in records:
        status = "PASS" if rec["match"] else "FAIL"
        if usage_path:
            print(f"[{status}] {rec['probe']}@{rec['version']} ledger={rec['native_ledger']['status']}")
            continue
        print(
            f"[{status}] {rec['probe']:9s}@{rec['version']:7s} | node={rec['node_stdout']!r} | "
            f"bun={rec['bun_stdout']!r} | franken({rec['franken_exit']})={rec['franken_stdout']!r} | "
            f"ledger={rec['native_ledger']['status']} | err={rec['franken_stderr'][:140]!r}"
        )

    dir_match = records[0]["match"]
    pkg_passed = sum(record["match"] for record in records[1:])
    print(
        f"\nSUMMARY (balanced, multi-dep package.json): dir_entry={'PASS' if dir_match else 'FAIL'}, "
        f"npm_packages={pkg_passed}/{len(PROBES)} matched Node {records[0]['node_version']} "
        f"and Bun {records[0]['bun_version']}"
    )

if usage_path:
    usage_path.parent.mkdir(parents=True, exist_ok=True)
    with usage_path.open("xb") as fh:
        fh.write(runner.encoded(signed))
    print(f"Observed {summary['api_weights']['total']} calls at {summary['distinct_sites']} sites. "
          f"Missing profiles {len(summary['missing_profiles'])}. Frequency coverage unproven.")
if out_jsonl is not None:
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("x", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"Wrote {len(records)} records to {out_jsonl}")

sys.exit(0 if (dir_match and pkg_passed == len(PROBES) and (not usage_path or not summary["missing_profiles"])) else 1)
PY
