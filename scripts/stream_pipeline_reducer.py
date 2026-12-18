#!/usr/bin/env python3
"""Reduce a synchronous stream overflow without changing guest limits or grants."""

from __future__ import annotations

import argparse
import itertools
import json
from pathlib import Path
import re
import sys
import tempfile
import uuid

if __package__:
    from . import compat_diagnostics as diag
else:
    import compat_diagnostics as diag

CLAIM = "bd-reality-20260923-26n9r.148"
BUDGET = 64
ENTRY = "case.cjs"
OVERFLOW = re.compile(r"interpreter: call stack overflow: depth (\d+) exceeds max (\d+)(?:;|$)")
RECURSION = b"function dive(n){return n===0?0:1+dive(n-1);}\nconsole.log(dive(80));\n"


def pipeline(chunks: int, transforms: int, *, trace=False) -> bytes:
    """Discrete deletions only. The canonical one-chunk, two-stage case is byte stable."""
    if not 0 <= chunks <= 32 or not 0 <= transforms <= 12:
        raise ValueError("outside the structural search bounds")
    bindings = "Readable,Transform,Writable,pipeline" if transforms else "Readable,Writable,pipeline"
    inputs = ",".join(['"x"'] * chunks)
    lines = ['const {' + bindings + '}=require("stream");', f'const src=Readable.from([{inputs}]);']
    names = "abcdefghijkl"[:transforms]
    for name in names:
        callback = "cb(null,c);"
        if trace:
            callback = f'console.log("{name}.enter");{callback}console.log("{name}.return");'
        lines.append("const " + name + "=new Transform({transform(c,e,cb){" + callback + "}});")
    write = "console.log(c.toString());cb();"
    if trace:
        # Stack sampling consumes frames. Never use this variant for minimization.
        write = ('console.log("sink.enter");console.log(c.toString());'
                 'console.log("frames.begin");console.log(new Error().stack);'
                 'console.log("frames.end");cb();console.log("sink.return");')
    lines.append("const sink=new Writable({write(c,e,cb){" + write + "}});")
    lines.append("pipeline(" + ",".join(["src", *names, "sink"]) + ",(err)=>console.log(err==null));")
    return ("\n".join(lines) + "\n").encode()


def variants(seed: tuple[int, int]) -> dict:
    """Share reference runs and cap the number of unique guests across all policies."""
    chunks, transforms = seed
    pipeline(*seed)
    cases = {
        "original": (diag.GUEST["stream.cjs"], diag.OUTPUT["stream"].encode()),
        "trace": (pipeline(1, 2, trace=True), b"a.enter\nb.enter\nsink.enter\nx\nsink.return\nb.return\na.return\ntrue\n"),
        "recursion": (RECURSION, b"80\n"),
        "write": (diag.GUEST["write.cjs"], b"saved\n"),
    }
    # Keep controls even if the seed succeeds or search exhausts its budget.
    for shape in itertools.chain([seed, (1, 2), (0, 2), (1, 0), (1, 1)],
                                 itertools.product(range(chunks + 1), range(transforms + 1))):
        if len(cases) == BUDGET:
            break
        if shape not in cases:
            cases[shape] = (pipeline(*shape), b"x\n" * shape[0] + b"true\n")
    return cases


def events(stdout: bytes, tracing: bool) -> tuple[list[str], list[str]]:
    """Retain known callback markers and frame origin only, never raw stack paths."""
    result, frames, sampling = [], [], False
    for line in stdout.decode(errors="replace").splitlines():
        if tracing and line == "frames.begin":
            sampling = True
        elif tracing and line == "frames.end":
            sampling = False
        elif sampling:
            if "case.cjs.js:" in line:
                # The engine attributes lowered code to a generated module.
                # Its locations cannot establish the original frame's owner.
                frames.append("lowered_unknown")
            elif "case.cjs:" in line:
                frames.append("guest")
            elif "node:" in line or "stream_module.js:" in line:
                frames.append("implementation")
            elif line.strip().startswith("at "):
                frames.append("unknown")
        elif line in ("x", "true", "false", "err:true", "[HELLO][WORLD]", "80", "saved") or re.fullmatch(
                r"(?:[a-l]|sink)\.(?:enter|return)", line):
            result.append(line)
        else:
            result.append("unexpected")
    if sampling:
        result.append("incomplete_sample")
    return result, frames


def _capture(row, stdout, stderr, work, expected):
    if row["policy"] != "reference":
        doc = diag._read_json(stdout)
        stdout, stderr = diag.native_output(row, ENTRY, row["policy"], doc)
        if row.get("blocker"):
            return
        settings = (doc.get("dispatch") or {}).get("invocation_settings") or {}
        limits = settings.get("execution_limits") or {}
        receipt = (doc.get("receipt") or {}).get("execution_limits") or {}
        row["ceilings"] = {}
        for lane in ("deterministic", "throughput"):
            depth = limits.get(lane, {}).get("max_call_depth")
            recorded = receipt.get(lane, {}).get("max_call_depth")
            if receipt and (recorded != depth or (recorded is not None and type(recorded) is not int)):
                row["blocker"] = "inconsistent_ceiling"
                return
            if depth is not None and (type(depth) is not int or depth <= 0):
                raise ValueError("invalid depth ceiling")
            row["ceilings"][lane] = depth
        match = OVERFLOW.search(doc.get("error") or "")
        if match:
            row["overflow"] = [int(value) for value in match.groups()]
    file = diag.projects.inspect_output_file(work, "result.txt", "probe")
    row["file"] = {k: file[k] for k in ("status", "sha256", "matches") if k in file}
    tracing = row["case"] == "trace"
    sequence, frames = events(stdout, tracing)
    row.update(callbacks=sequence, sampled_frames=frames, stdout_bytes=len(stdout), stderr_bytes=len(stderr),
               stdout_sha256=diag.sha(stdout), stderr_sha256=diag.sha(stderr))
    correct = sequence == expected.decode().splitlines() if tracing else stdout == expected
    row["matches"] = (row["exit"] == 0 and correct and not stderr
                      and (file["matches"] if row["case"] == "write" else file["status"] == "absent"))


def _attempt(row, binary, source, expected, cancellation):
    policy = row["policy"]
    command = [str(binary), *(["run", ENTRY, "--policy", policy, "--json"] if policy != "reference" else [ENTRY])]
    row.update(command=command, elapsed_ms=None, exit=None, inputs_sha256=diag.sha(source),
               expected_file_sha256=diag.sha(b"probe") if row["case"] == "write" else None)
    if row["case"] == "trace":
        row["expected_callbacks"] = expected.decode().splitlines()
    else:
        row["expected_stdout_sha256"] = diag.sha(expected)
    if row.get("blocker"):
        return
    if cancellation.signum:
        row["blocker"] = "cancelled"
        return
    with tempfile.TemporaryDirectory(prefix="franken-pipeline-") as directory:
        root = Path(directory)
        work = root / "app"
        work.mkdir()
        (root / "private").mkdir()
        (work / ENTRY).write_bytes(source)
        if policy != "reference":
            row["init"] = diag.initialize(binary, policy, root, cancellation)
            if row["init"].get("blocker"):
                row["blocker"] = row["init"]["blocker"]
                return
        if (not diag.projects.inspect_output_file(work, ENTRY, source.decode())["matches"]
                or not diag.projects.inspect_output_file(work, "result.txt", None)["matches"]):
            row["blocker"] = "stale_project"
            return
        invocation, stdout, stderr = diag._invoke(command, work, root / "private", root / "run", cancellation)
        row.update(invocation)
        if not row.get("blocker"):
            try:
                _capture(row, stdout, stderr, work, expected)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                row["blocker"] = "invalid_cli_output"


def classify(row, refs) -> str:
    if row.get("blocker"):
        return row["blocker"]
    if row["policy"] == "reference":
        return "reference_match" if row["matches"] else "failed_reference"
    if len(refs) != 2 or not all(r.get("matches") and not r.get("blocker") for r in refs):
        return "missing_or_failed_reference"
    if row.get("runtime") != "franken_engine" or row.get("fallback") is not False:
        return "unverified_runtime"
    if row["matches"] and row.get("success") is True:
        if row["policy"] == "strict" and row["case"] == "write":
            return "unexpected_write"
        return "completed"
    if row["exit"] != 1 or row.get("success") is not False:
        return "unexpected_result"
    if row["file"]["status"] != "absent" or row["stderr_bytes"]:
        return "unexpected_effect"
    if row.get("reason") == "write_denied" and row["case"] == "write" and row["stdout_bytes"] == 0:
        return "write_denied"
    if (row.get("reason") == "stack_overflow" and row.get("overflow") == [32, 32]
            and row["policy"] == "strict" and all(type(v) is int and v == 32 for v in row["ceilings"].values())
            and set(row["ceilings"]) == {"deterministic", "throughput"}):
        if row["case"] == "recursion" and row["stdout_bytes"] == 0:
            return "recursion_refused"
        if row["case"] == "original" and row["stdout_bytes"] == 0:
            return "overflow_before_output"
        if isinstance(row["case"], tuple) and row["case"][0] > 0 and row["stdout_sha256"] == diag.sha(b"x\n"):
            return "overflow_after_first_sink"
    return "different_failure"


def reduce_shapes(seed, outcomes):
    """Only keep reproducible, same-stage failures under the strict ceiling."""
    if outcomes.get(seed) != "overflow_after_first_sink":
        return {"status": "seed_completed" if outcomes.get(seed) == "completed" else "inconclusive",
                "reproducer": None}
    best = seed
    incomplete = False
    for shape in itertools.product(range(seed[0] + 1), range(seed[1] + 1)):
        status = outcomes.get(shape)
        if status == "overflow_after_first_sink":
            if (sum(shape), shape) < (sum(best), best):
                best = shape
        elif status != "completed":
            incomplete = True
    return {"status": "partial" if incomplete else "reproduced", "reproducer": best}


def stable_status(rows):
    if len(rows) != len(diag.TRIALS):
        return "incomplete"
    statuses = {row["classification"] for row in rows}
    return statuses.pop() if len(statuses) == 1 else "unstable"


def run(selections, seed, cancellation):
    pins = {name: pin for name, (_, pin) in selections.items()}
    builds = diag._builds(pins)
    cases = variants(seed)
    trace = uuid.uuid4().hex
    rows = {}
    cells = [(ref, "reference") for ref in diag.REFERENCES] + list(itertools.product(builds, diag.PROFILES))
    for trial in diag.TRIALS:
        for name, policy in cells:
            binary = Path(selections[name][0]).absolute()
            issue, observed = diag._binary_status(binary, pins[name])
            for case, (source, expected) in cases.items():
                row = dict(claim=CLAIM, trace_id=trace, build=name, policy=policy, trial=trial,
                           binary_sha256=pins[name], observed_sha256=observed, case=case)
                if issue:
                    row["blocker"] = issue
                _attempt(row, binary, source, expected, cancellation)
                rows[trial, name, policy, case] = row
    for name, (path, pin) in selections.items():
        issue, final = diag._binary_status(Path(path).absolute(), pin)
        if issue:
            for row in rows.values():
                if row["build"] == name:
                    row.update(blocker=issue, final_sha256=final)
    for (trial, name, policy, case), row in rows.items():
        refs = [rows[trial, ref, "reference", case] for ref in diag.REFERENCES]
        row["classification"] = classify(row, refs)
        row["evidence_id"] = diag.sha(diag.canonical(row))
    ledger = b"".join(diag.canonical(row) + b"\n" for row in rows.values())
    results = {}
    for name, policy in cells:
        outcomes = {}
        for case in cases:
            outcomes[case] = stable_status([rows[n, name, policy, case] for n in diag.TRIALS])
        result = {"observations": [{"case": case, "status": s} for case, s in outcomes.items()]}
        if policy == "strict":
            result["reduction"] = reduce_shapes(seed, outcomes)
            result["safety_controls_observed"] = (outcomes["recursion"] == "recursion_refused"
                                                  and outcomes["write"] == "write_denied")
        results[name + "/" + policy] = result
    return {"claim": CLAIM, "trace_id": trace, "pins": pins, "seed": seed, "variants": len(cases),
            "attempts": len(rows), "attempts_sha256": diag.sha(ledger), "results": results,
            "release_credit": False}, ledger


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", nargs=2, required=True, metavar=("PATH", "SHA256"))
    parser.add_argument("--bun", nargs=2, required=True, metavar=("PATH", "SHA256"))
    parser.add_argument("--candidate", action="append", required=True, nargs=3, metavar=("NAME", "PATH", "SHA256"))
    parser.add_argument("--seed", type=int, nargs=2, default=(1, 2), metavar=("CHUNKS", "TRANSFORMS"))
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args(argv)
    selections = {"node": args.node, "bun": args.bun}
    for name, path, digest in args.candidate:
        if name in selections:
            parser.error("duplicate or reserved build name")
        selections[name] = path, digest
    try:
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
        with diag.cancellation_signals() as token:
            report, raw = run(selections, tuple(args.seed), token)
        with (args.output_dir / "attempts.jsonl").open("xb") as file:
            file.write(raw)
        with (args.output_dir / "reduction.json").open("xb") as file:
            file.write(diag.projects.encoded(report))
        strict = {label: cell["reduction"] for label, cell in report["results"].items() if "reduction" in cell}
        print(json.dumps({"attempts": report["attempts"], "strict": strict,
                          "attempts_sha256": report["attempts_sha256"]}))
        return 0 if all(cell["reduction"]["status"] == "reproduced" and cell["safety_controls_observed"]
                        for cell in report["results"].values() if "reduction" in cell) else 1
    except (OSError, ValueError, RuntimeError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
