"""Train an ELF lld symbol order on supervised runs, or inspect a held-out run."""

import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import subprocess


SYMBOL = re.compile(r"(?:_R|_ZN)[a-zA-Z0-9_.$]*")


def command(*args):
    return subprocess.check_output(args, text=True, timeout=60, env={**os.environ, "LC_ALL": "C"})


def identity(binary):
    try:
        health = json.loads(command(binary, "ops", "health-check", "--json"))
        node, engine = health["git_sha"], health["sibling_git_shas"]["franken_engine"]
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("could not read source revisions from ops health-check") from error
    if not all(isinstance(s, str) and re.fullmatch("[0-9a-f]{40}", s) for s in (node, engine)):
        raise ValueError("the binary must have both source revisions")
    match = re.search(r"Build ID: ([a-f0-9]+)", command("readelf", "-n", binary))
    if not match:
        raise ValueError("the binary needs an ELF build ID")
    return f"# franken-node-startup-v1 {node} {engine}", match[1]


def samples(lines, binary):
    # perf inherits across exec. Thread names change and the worker can be
    # called 'exe', so use the mapped image and group threads by process.
    processes = defaultdict(dict)
    for line in lines:
        fields = line.split(None, 3)
        if len(fields) != 4 or fields[3].rstrip() != f"({binary})":
            continue
        pid, ip, symbol, _ = fields
        if SYMBOL.fullmatch(symbol):
            processes[int(pid)].setdefault(symbol, int(ip, 16))
    if len(processes) < 2:
        raise ValueError("expected Rust samples from both supervisor and worker")
    return list(processes.values())


def read_recording(recording, binary, build_id):
    ids = command("perf", "buildid-list", "-i", recording).splitlines()
    recorded = [parts[0] for row in ids if (parts := row.split(None, 1))[1:] == [str(binary)]]
    if recorded != [build_id]:
        raise ValueError(f"{recording} does not match the binary path and ELF build ID")
    # Stream long recordings. Keep only the first sampled PC per symbol and
    # process. The raw addresses are local to the run and never enter the order.
    args = ["perf", "script", "--no-demangle", "-F", "pid,ip,sym,dso", "-i", recording]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as reader:
        result = samples(reader.stdout, binary)
        if reader.wait():
            raise ValueError(f"perf could not decode {recording}")
    return result


def rank(processes):
    # One vote per image. Repeated samples in a hot guest loop should never
    # outweigh a short path visited in both images on every launch.
    positions = defaultdict(list)
    for process in processes:
        for index, name in enumerate(process):
            positions[name].append(index)
    return sorted(positions, key=lambda s: (-len(positions[s]), sum(positions[s]), s))


def inspect(process, order):
    # The first sampled PC can be in the middle of a function. Report observed
    # pages only. This is neither a page fault count nor a latency estimate.
    page_size = os.sysconf("SC_PAGE_SIZE")
    covered = [process[name] for name in order if name in process]
    if not covered:
        raise ValueError("no ordered symbols sampled in a process")
    return {
        "sampled_symbols": len(process),
        "ordered_symbols_seen": len(covered),
        "sampled_pages": len({ip // page_size for ip in process.values()}),
        "ordered_sampled_pages": len({ip // page_size for ip in covered}),
    }


def placement(binary, order):
    # Page-fault sampling observes fewer symbols when code is packed more
    # tightly. Check the same list against the linked image independently.
    wanted = set(order)
    entries = {}
    ambiguous = set()
    args = ["nm", "--defined-only", "--format=posix", "--no-sort", binary]
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as reader:
        for line in reader.stdout:
            parts = line.split()
            if len(parts) < 3 or parts[1] not in ("t", "T") or parts[0] not in wanted:
                continue
            name, address = parts[0], int(parts[2], 16)
            if entries.setdefault(name, address) != address:
                ambiguous.add(name)
        if reader.wait():
            raise ValueError(f"nm could not read {binary}")
    addresses = [entries[s] for s in order if s in entries and s not in ambiguous]
    if not addresses:
        raise ValueError("no unambiguous ordered code symbols in the linked image")
    page_size = os.sysconf("SC_PAGE_SIZE")
    return {
        "matched": len(addresses),
        "missing": len(wanted - entries.keys()),
        "ambiguous": len(ambiguous),
        "entry_pages": len({ip // page_size for ip in addresses}),
        "adjacent_address_descents": sum(a > b for a, b in zip(addresses, addresses[1:])),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--out", type=Path, help="create a new workspace-root .order file")
    mode.add_argument("--inspect", type=Path, help="measure observed coverage and layout")
    parser.add_argument("recordings", type=Path, nargs="+", help="one perf.data per launch")
    args = parser.parse_args()
    try:
        binary = args.binary.resolve(strict=True)
        header, build_id = identity(binary)
        processes = []
        for recording in args.recordings:
            processes.extend(read_recording(recording.resolve(strict=True), binary, build_id))
        if args.out:
            if not re.fullmatch(r"[a-zA-Z0-9_.-]*\.order", args.out.name):
                raise ValueError("choose a simple .order filename")
            order = rank(processes)
        else:
            first, *order = args.inspect.read_text(encoding="ascii").splitlines()
            if (first != header or not order or len(order) != len(set(order))
                    or not all(map(SYMBOL.fullmatch, order))):
                raise ValueError("wrong source revisions or invalid order")
        report = {
            "elf_build_id": build_id,
            "symbols": len(order),
            "page_bytes": os.sysconf("SC_PAGE_SIZE"),
            "placement": placement(binary, order),
            "processes": [inspect(process, order) for process in processes],
        }
        if args.out:
            with args.out.open("x", encoding="ascii") as output:
                print(header, *order, sep="\n", file=output)
        print(json.dumps(report, indent=2))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
