#!/usr/bin/env bash
# bd-reality-20260923-26n9r.4: Representative 8-package npm ecosystem + directory
# entry probe comparing live Node.js against `franken-node run --policy balanced
# --runtime franken-engine --console-only`, emitting structured JSONL logs.
#
# Usage:
#   bash scripts/probe_npm_ecosystem.sh [--bin PATH] [--out-jsonl PATH] [--node-modules-dir DIR]
# For offline runs, supply a trusted, unpacked node_modules tree containing the
# exact versions below. The probe checks the direct pins and records a digest
# over all regular files, including transitive dependencies.
#
# Never weakens policy or skips packages; reports exact Node-identical matches
# and failure reasons honestly.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FRANKEN_BIN="${ROOT}/target/release/franken-node"
OUT_JSONL=""
MODULES=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin)
      FRANKEN_BIN="$2"
      shift 2
      ;;
    --out-jsonl)
      OUT_JSONL="$2"
      shift 2
      ;;
    --node-modules-dir)
      MODULES="${2:?expected offline node_modules directory}"
      shift 2
      ;;
    *)
      echo "usage: $0 [--bin PATH] [--out-jsonl PATH] [--node-modules-dir DIR]" >&2
      exit 2
      ;;
  esac
done

if [[ ! -x "${FRANKEN_BIN}" ]]; then
  echo "ERROR: franken-node binary not executable: ${FRANKEN_BIN}" >&2
  exit 2
fi

python3 - "${FRANKEN_BIN}" "${OUT_JSONL}" "${MODULES}" "${ROOT}" <<'PY'
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, sys.argv[4])
from scripts.project_compat_runner import fingerprint, reject_runtime_overrides
from scripts.runtime_invoke_watchdog import supervise

reject_runtime_overrides()
franken_bin = Path(sys.argv[1]).resolve()
out_jsonl = Path(sys.argv[2]).resolve() if sys.argv[2] else None
offline = Path(sys.argv[3]).absolute() if sys.argv[3] else None
if offline and out_jsonl and out_jsonl.is_relative_to(offline.resolve()):
    sys.exit("evidence output must be outside the package tree")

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

def modules_digest(directory):
    if directory.is_symlink() or not directory.is_dir():
        sys.exit("expected a regular node_modules directory")
    # Installers create relative executable links in .bin. Only admit links
    # to regular files that travel with this copy of the package tree.
    h = hashlib.sha256()
    def visit(path):
        for item in sorted(path.iterdir()):
            if item.is_symlink():
                target = item.readlink()
                if (item.parent.name != ".bin" or target.is_absolute()
                        or not item.resolve().is_relative_to(directory.resolve()) or not item.is_file()):
                    sys.exit("package tree contains an unsafe symbolic link")
                h.update(os.fsencode(item.relative_to(directory)) + b"\0link:")
                h.update(os.fsencode(target) + b"\0")
            elif item.is_dir():
                visit(item)
            elif item.is_file():
                h.update(os.fsencode(item.relative_to(directory)) + b"\0")
                h.update(fingerprint(item)["sha256"].encode("ascii"))
            else:
                sys.exit("package tree contains a non-regular file")
    visit(directory)
    for name, version, _ in PROBES:
        manifest = directory / name / "package.json"
        try:
            pkg = json.loads(manifest.read_bytes())
        except (OSError, ValueError) as error:
            sys.exit(f"cannot read {name}@{version} manifest: {error}")
        if not isinstance(pkg, dict) or (pkg.get("name"), pkg.get("version")) != (name, version):
            sys.exit(f"expected {name}@{version} in the package tree")
    return "sha256:" + h.hexdigest()


modules_hash = modules_digest(offline) if offline else None
node = shutil.which("node")
if not node:
    sys.exit("live Node is required")
node = str(Path(node).resolve())
node_ver = subprocess.check_output([node, "--version"], text=True).strip()
bun_ver = None
binary_hash = fingerprint(franken_bin)["sha256"]
node_hash = fingerprint(Path(node))["sha256"]
if node_hash == binary_hash:
    sys.exit("candidate and reference must be distinct binaries")
records = []
with tempfile.TemporaryDirectory(prefix="franken_npm_probe_") as td:
    root = Path(td)
    proj = root / "proj"
    state = root / "state"
    proj.mkdir()
    state.mkdir()
    env = {**os.environ, "XDG_STATE_HOME": str(state)}

    subprocess.run(
        [str(franken_bin), "init", "--profile", "balanced", "--out-dir", "."],
        cwd=proj,
        env=env,
        check=True,
        capture_output=True,
    )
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
    (proj / "dir_entry.js").write_text(
        'const ms = require("ms"); console.log("dir-entry:" + ms("1m"));\n',
        encoding="utf-8",
    )
    modules = proj / "node_modules"
    if offline:
        if root.resolve().is_relative_to(offline.resolve()):
            sys.exit("temporary workspace must be outside the package tree")
        shutil.copytree(offline, modules, symlinks=True)
        if modules_digest(modules) != modules_hash:
            sys.exit("the offline package tree changed during capture")
    else:
        bun_ver = subprocess.check_output(["bun", "--version"], text=True).strip()
        subprocess.run(["bun", "install"], cwd=proj, capture_output=True, check=True)
        modules_hash = modules_digest(modules)

    for name, ver, code in [("dir_entry", "local", None), *PROBES]:
        pfile = proj / ("dir_entry.js" if code is None else f"probe_{name}.js")
        if code is not None:
            pfile.write_text(code + "\n", encoding="utf-8")
        entry = "." if code is None else pfile.name
        source_hash = fingerprint(pfile)["sha256"]
        # A reference must not modify the candidate's copy or observe the
        # local trust keys created by init.
        reference = root / name / "reference"
        reference.mkdir(parents=True)
        shutil.copytree(modules, reference / "node_modules", symlinks=True)
        for path in {proj / "package.json", proj / "dir_entry.js", pfile}:
            shutil.copyfile(path, reference / path.name)
        nr = supervise([node, entry], root / name / "node", cwd=reference, wall_time_ms=15000)
        t0 = time.monotonic()
        fr = supervise(
            [str(franken_bin), "run", "--policy", "balanced", "--runtime", "franken-engine",
             "--console-only", entry],
            root / name / "native", cwd=proj, env=env, wall_time_ms=20000,
        )
        elapsed = round((time.monotonic() - t0) * 1000.0, 2)
        nout = Path(nr["stdout_path"]).read_bytes()
        fout = Path(fr["stdout_path"]).read_bytes()
        ferr = Path(fr["stderr_path"]).read_bytes().decode(errors="replace").strip()
        completed = all(
            r["outcome"] == "completed" and r["runtime_exit_code"] == 0 and r["output_complete"]
            for r in (nr, fr)
        )
        match = completed and bool(nout.strip()) and nout == fout
        if name == "express":
            match = match and nout == b'200 {"ok":true,"msg":"pong"}\n'
        if modules_digest(modules) != modules_hash:
            sys.exit(f"package tree changed during {name}")
        rec = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "probe": name,
            "version": ver,
            "node_version": node_ver,
            "bun_version": bun_ver,
            "match": match,
            "modules_sha256": modules_hash,
            "source_sha256": source_hash,
            "node_sha256": node_hash,
            "franken_sha256": binary_hash,
            "timed_out": fr["outcome"] == "wrapper_timeout",
            "node_outcome": nr["outcome"],
            "franken_outcome": fr["outcome"],
            "node_exit": nr["runtime_exit_code"],
            "node_stdout": nout.decode(errors="replace").strip(),
            "node_stdout_sha256": hashlib.sha256(nout).hexdigest(),
            "franken_exit": fr["runtime_exit_code"],
            "franken_stdout": fout.decode(errors="replace").strip(),
            "franken_stdout_sha256": hashlib.sha256(fout).hexdigest(),
            "franken_stderr": ferr[:240],
            "elapsed_ms": elapsed,
        }
        records.append(rec)
        status = "PASS" if match else "FAIL"
        print(
            f"[{status}] {name:9s}@{ver:7s} | node={rec['node_stdout']!r} | "
            f"franken({rec['franken_exit']})={rec['franken_stdout']!r} | err={ferr[:140]!r}"
        )

    dir_match = records[0]["match"]
    pkg_passed = sum(record["match"] for record in records[1:])
    print(
        f"\nSUMMARY (balanced, multi-dep package.json): dir_entry={'PASS' if dir_match else 'FAIL'}, "
        f"npm_packages={pkg_passed}/{len(PROBES)} byte-identical to Node {node_ver}"
    )

if out_jsonl is not None:
    out_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with out_jsonl.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
    print(f"Wrote {len(records)} records to {out_jsonl}")

sys.exit(0 if (dir_match and pkg_passed == len(PROBES)) else 1)
PY
