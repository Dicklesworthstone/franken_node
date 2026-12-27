"""Replay perf output and, when requested, exercise a real two-process launch."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from scripts import profile_startup_layout as layout


def test_frequency_is_per_image_and_ties_use_first_touch():
    lines = [
        " 41 7000 _Rother (/other/franken-node)",
        " 41 7010 malloc (/usr/lib/libc.so)",
        " 41 7020 [unknown] (/bin/franken-node)",
        " 41 7030 _Rbad,flag (/bin/franken-node)",
        " 41 1100 _Rstart (/bin/franken-node)",
        " 41 1200 _Rhot (/bin/franken-node)",
        *([" 41 2200 _Rhot (/bin/franken-node)"] * 100),
        " 41 3200 _ZN6sharedE (/bin/franken-node)",
        " 55 8100 _Rstart (/bin/franken-node)",
        " 55 9900 _ZN6sharedE (/bin/franken-node)",
    ]
    processes = layout.samples(lines, Path("/bin/franken-node"))
    assert processes == [
        {"_Rstart": 0x1100, "_Rhot": 0x1200, "_ZN6sharedE": 0x3200},
        {"_Rstart": 0x8100, "_ZN6sharedE": 0x9900},
    ]
    assert layout.rank(processes) == ["_Rstart", "_ZN6sharedE", "_Rhot"]
    assert layout.rank(processes[::-1]) == ["_Rstart", "_ZN6sharedE", "_Rhot"]


def test_layout_inspection_compares_sampled_addresses():
    size = os.sysconf("SC_PAGE_SIZE")
    entries = {"_Rfoo": size + 8, "_Rbar": 4, "_Rbaz": 8}
    assert layout.inspect(entries, ["_Rbaz", "_Runseen", "_Rbar"]) == {
        "sampled_symbols": 3,
        "ordered_symbols_seen": 2,
        "sampled_pages": 2,
        "ordered_sampled_pages": 1,
    }
    with pytest.raises(ValueError, match="no ordered symbols"):
        layout.inspect(entries, ["_Runseen"])
    with pytest.raises(ValueError, match="both supervisor and worker"):
        layout.samples([" 41 1000 _Rsome (/bin/app)"], Path("/bin/app"))


@pytest.mark.skipif(os.environ.get("FRANKEN_NODE_TEST_PERF") != "1",
                    reason="requires a symbolized binary and Linux perf access")
def test_record_train_and_inspect_supervised_runs(tmp_path):
    binary = Path(shutil.which("franken-node")).resolve(strict=True)
    tool = [sys.executable, layout.__file__, "--binary", binary]

    def run(*argv, success=True):
        result = subprocess.run(argv, cwd=tmp_path, text=True, capture_output=True, timeout=90)
        assert result.returncode == (0 if success else 2), result.stderr
        return result.stdout if success else result.stderr

    def record(name, *argv):
        return run("perf", "record", "-q", "-e", "page-faults:u", "-c", "1",
                   "-o", name, "--", binary, *argv)

    def report(*argv):
        try:
            return json.loads(run(*argv))
        except json.JSONDecodeError as error:
            pytest.fail(f"{argv[0]} returned an invalid report at line {error.lineno}")

    run(binary, "init", "--profile", "balanced", "--out-dir", ".")
    (tmp_path / "train.cjs").write_text("console.log(['one','two'].join('-'));")
    (tmp_path / "hold.cjs").write_text("console.log(JSON.parse('[2,5]')[1]);")
    for name, expected in (("train", "one-two\n"), ("hold", "5\n")):
        assert record(name, "run", name + ".cjs", "--policy", "balanced", "--console-only") == expected

    order = tmp_path / "local.order"
    trained = report(*tool, "--out", order, "train")
    header, *symbols = order.read_text().splitlines()
    health = report(binary, "ops", "health-check", "--json")
    assert header.split()[2:] == [health["git_sha"], health["sibling_git_shas"]["franken_engine"]]
    assert trained["symbols"] == len(set(symbols)) == len(symbols) > 0
    placement = trained["placement"]
    assert 0 < placement["entry_pages"] <= placement["matched"]
    assert placement["matched"] + placement["missing"] + placement["ambiguous"] == len(symbols)
    held = report(*tool, "--inspect", order, "hold")
    assert held["placement"] == placement
    assert len(held["processes"]) == 2
    for process in held["processes"]:
        assert 0 < process["ordered_sampled_pages"] <= process["sampled_pages"]
    assert "File exists" in run(*tool, "--out", order, "train", success=False)
    stale = tmp_path / "stale.order"
    stale.write_text(order.read_text().replace(health["git_sha"], "unknown"))
    assert "wrong source revisions" in run(*tool, "--inspect", stale, "hold", success=False)
    with pytest.raises(ValueError, match="ELF build ID"):
        layout.read_recording(tmp_path / "train", binary, "00")
    record("version", "--version")
    assert "both supervisor and worker" in run(*tool, "--out", "bad.order", "version", success=False)
    assert not (tmp_path / "bad.order").exists()
