"""Exercise the five static coverage checks through their CLI entry points.

Run with pytest -s for one JSONL record per gate and input. Only the text
input to the gate varies. The Rust modules and test runner are untouched.
"""

import hashlib
import importlib.util
import json
from pathlib import Path
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("name", "floor"), [
    ("safe_extension_onboarding", 20),
    ("partner_lighthouse_programs", 22),
    ("adversarial_resilience_metrics", 22),
    ("external_replication_claims", 22),
    ("reputation_graph_apis", 22),
])
def test_static_coverage_cli_boundaries(name, floor, tmp_path, monkeypatch, capsys):
    script = ROOT / "scripts" / f"check_{name}.py"
    spec = importlib.util.spec_from_file_location(name, script)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    original = Path(gate.IMPL).read_bytes()
    declared = original.count(b"#[test]")
    assert declared >= floor + 1
    monkeypatch.setattr(sys, "argv", [str(script), "--json"])
    for label, count in (("current", declared), ("below", floor - 1),
                         ("at", floor), ("above", floor + 1)):
        text = original
        if label != "current":
            # Only perturb attributes in a private text fixture. All other
            # gates must still pass, especially for the negative control.
            text = original.replace(b"#[test]", b"       ", declared - count)
            fixture = tmp_path / f"{label}.txt"
            fixture.write_bytes(text)
            monkeypatch.setattr(gate, "IMPL", str(fixture))
        with pytest.raises(SystemExit) as exit_status:
            gate.main()
        report = json.loads(capsys.readouterr().out)
        coverage, = (c for c in report["checks"] if c["check"] == "test_coverage")
        passed = label != "below"
        assert coverage["detail"] == f"{count} declared #[test] attributes (static)"
        assert coverage["passed"] is passed
        assert all(c["passed"] for c in report["checks"] if c is not coverage)
        assert report["verdict"] == ("PASS" if passed else "FAIL")
        assert exit_status.value.code == (0 if passed else 1)
        with capsys.disabled():
            print(json.dumps({
                "module": name, "case": label, "scope": "static",
                "sha256": hashlib.sha256(text).hexdigest(),
                "declared": count, "threshold": floor,
                "verdict": report["verdict"], "exit": exit_status.value.code,
            }), flush=True)
