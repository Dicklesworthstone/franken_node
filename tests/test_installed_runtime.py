"""Exercise install, execution, replay and comparison with real release executables."""

import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tomllib

import pytest


ROOT = Path(__file__).resolve().parents[1]


def release_binary(profile):
    explicit = os.environ.get("FRANKEN_NODE_BIN")
    if explicit:
        binary = shutil.which(explicit)
        assert binary, f"FRANKEN_NODE_BIN is not executable: {explicit}"
        executable = Path(binary).resolve(strict=True)
        assert executable.is_file() and os.access(executable, os.X_OK), (
            f"FRANKEN_NODE_BIN must select a regular executable file: {explicit}"
        )
        return executable
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    for build in (profile, "release"):
        binary = target / build / "franken-node"
        if binary.is_file() and os.access(binary, os.X_OK):
            return binary.resolve(strict=True)
    pytest.skip(f"build {profile} or set FRANKEN_NODE_BIN to a release executable")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@pytest.fixture(scope="module")
def packaged_runtime(tmp_path_factory):
    binary = release_binary("release-local")
    archive = tmp_path_factory.mktemp("package") / "franken-node.tar.xz"
    with tarfile.open(archive, "x:xz", preset=0) as bundle:
        bundle.add(binary, arcname="bin/franken-node")
    return binary, archive


def test_offline_release_first_run_and_receipt(tmp_path, packaged_runtime):
    binary, archive = packaged_runtime
    home = tmp_path / "home"
    project = tmp_path / "order report"
    home.mkdir()
    project.mkdir()
    env = {
        "HOME": str(home),
        "XDG_STATE_HOME": str(home / "state"),
        "TMPDIR": str(tmp_path),
        "PATH": os.pathsep.join([str(home / ".local/bin"), os.environ["PATH"]]),
    }

    def invoke(*args):
        return subprocess.run(
            args, cwd=project, env=env, capture_output=True, text=True, timeout=60
        )

    digest = sha256(archive)
    sidecar = archive.with_suffix(".xz.sha256")
    installer = ["bash", ROOT / "install.sh", "--offline", archive, "--verify", "--no-gum"]
    installed = home / ".local/bin/franken-node"

    # A rejected archive must leave a clean first-install destination.
    sidecar.write_text(f"{sha256(binary)}  {archive.name}\n")
    rejected = invoke(*installer)
    assert rejected.returncode != 0, "accepted a digest for the wrong file"
    assert "SHA-256 mismatch" in rejected.stderr
    assert not installed.exists()

    sidecar.write_text(f"{digest}  {archive.name}\n")
    result = invoke(*installer)
    assert result.returncode == 0, result.stderr
    assert shutil.which("franken-node", path=env["PATH"]) == str(installed)
    assert sha256(installed) == sha256(binary)

    (project / "package.json").write_text(json.dumps({
        "name": "daily-order-report", "version": "1.0.0", "main": "index.js",
    }))
    (project / "orders.js").write_text("module.exports = [125, 350, 750];\n")
    (project / "index.js").write_text(
        'const totals = require("./orders");\n'
        'console.log(JSON.stringify({orders: totals.length, '
        'cents: totals.reduce((sum, n) => sum + n, 0)}));\n'
    )
    initialized = invoke("franken-node", "init", "--profile", "balanced", "--out-dir", ".")
    assert initialized.returncode == 0, initialized.stderr
    config = tomllib.loads((project / "franken_node.toml").read_text())
    assert config["profile"] == "balanced"
    run = invoke("franken-node", "run", "index.js", "--json")
    assert run.returncode == 0, run.stderr
    report = json.loads(run.stdout)
    dispatch = report["dispatch"]
    assert dispatch["runtime_path"] == str(installed)
    assert dispatch["used_fallback_runtime"] is False
    assert json.loads(dispatch["captured_output"]["stdout"]) == {"orders": 3, "cents": 1225}
    receipts = list((project / ".franken-node/state/execution-receipts").glob("*/*.json"))
    assert receipts == [Path(report["receipt_path"])]
    saved = json.loads(receipts[0].read_bytes())
    assert saved == report["receipt"]
    assert saved["runtime_used"] == "franken_engine"
    assert saved["exit_code"] == 0


@pytest.fixture
def native_project(tmp_path):
    binary = release_binary("release-perf")
    project = tmp_path / "daily report"
    home = tmp_path / "operator"
    for folder in (project, home):
        folder.mkdir(mode=0o700)

    def invoke(*args, expected=True, cwd=project, owner=home):
        result = subprocess.run(
            [binary, *args, "--json"], cwd=cwd, text=True, capture_output=True, timeout=60,
            env={
                "HOME": str(owner), "XDG_STATE_HOME": str(owner / "state"),
                "XDG_CONFIG_HOME": str(owner / "config"), "XDG_CACHE_HOME": str(owner / "cache"),
                "TMPDIR": str(tmp_path), "PATH": os.environ["PATH"],
            },
        )
        assert (result.returncode == 0) is expected, result.stdout[:800] + result.stderr[:800]
        return json.loads(result.stdout)

    invoke("init", "--profile", "balanced", "--out-dir", ".")
    return project, home, invoke


def test_frozen_package_graph_binds_entry_dependency_and_selection(native_project):
    project, _, invoke = native_project
    package = project / "node_modules/price-book"
    package.mkdir(parents=True)
    entry = project / "report.js"
    manifest = package / "package.json"
    prices = package / "prices.js"

    def review():
        graph = invoke("verify", "source-graph", ".", entry.name)
        assert graph["fully_resolved"] is True
        assert graph["execution_performed"] is False
        return graph["input_hash"]

    def run(pin, expected=True):
        report = invoke(
            "run", entry.name, "--policy", "balanced", "--runtime", "franken-engine",
            "--frozen-modules", "--frozen-module-graph-hash", pin, expected=expected,
        )
        if not expected:
            assert "ERR_MODULE_REGISTRY_PIN_MISMATCH" in json.dumps(report)
            assert "Invoice total" not in json.dumps(report)
            return
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"]["stdout"] == "Invoice total 495\n"
        admitted = dispatch["engine_decision"]["frozen_modules"]
        assert admitted["graph_input_hash"] == pin
        saved = json.loads(Path(report["receipt_path"]).read_bytes())
        assert saved == report["receipt"]
        assert saved["runtime_used"] == "franken_engine"
        assert saved["native_module_graph"] == admitted

    for kind, load, export in [
        ("commonjs", "const price = require('price-book');", "module.exports = 165;"),
        ("module", "import price from 'price-book';", "export default 165;"),
    ]:
        (project / "package.json").write_text(json.dumps({"name": "sales", "type": kind}))
        entry.write_text(load + "\nconsole.log('Invoice total', price * 3);\n")
        manifest.write_text(json.dumps({"name": "price-book", "type": kind, "main": "./prices.js"}))
        prices.write_text(export + "\n")
        (package / "other.js").write_bytes(prices.read_bytes())
        reviewed = review()
        run(reviewed)
        # All three edits preserve console output. Even a route to an
        # identical file must require the operator to approve the new graph.
        for path, changed in [
            (entry, entry.read_text() + "// reviewed entry revision\n"),
            (prices, prices.read_text() + "// revised price list\n"),
            (manifest, manifest.read_text().replace("./prices.js", "./other.js")),
        ]:
            original = path.read_bytes()
            path.write_text(changed)
            run(reviewed, expected=False)
            revised = review()
            assert revised != reviewed
            run(revised)
            path.write_bytes(original)
            assert review() == reviewed


def test_authenticated_replay_uses_recorded_source_io_and_policy(native_project, tmp_path):
    project, home, invoke = native_project
    entry = project / "report.js"
    data = project / "prices.txt"
    entry.write_text(
        "const fs = require('fs');\n"
        "const price = fs.readFileSync('prices.txt', 'utf8');\n"
        "console.log('Invoice total', Number(price) * 3);\n"
    )
    data.write_text("165")
    report = invoke(
        "run", entry.name, "--capture-replay", "--frozen-modules",
        "--policy", "balanced", "--runtime", "franken-engine",
    )
    assert report["dispatch"]["captured_output"]["stdout"] == "Invoice total 495\n"
    assert report["receipt"]["runtime_used"] == "franken_engine"
    run_id = report["receipt"]["receipt_id"]
    # Pin the operator's public keys before exporting the incident. The
    # recipient has an empty state directory and no original signing keys.
    recipient = tmp_path / "recipient"
    recipient.mkdir(mode=0o700)
    run_key = recipient / "run.pub"
    run_key.write_bytes((project / ".franken-node/keys/receipt-signing.pub").read_bytes())
    captures = home / "state/franken-node/runtime-evidence/identity-captures"
    (identity,) = captures.glob("*.json")
    runtime_key = recipient / "runtime.pub"
    runtime_key.write_text(json.loads(identity.read_bytes())["product_root_verification_key_hex"])
    assert runtime_key.read_text().strip() != run_key.read_text().strip()
    captured = invoke("incident", "capture", "--from-run", run_id)
    assert captured["receipt_id"] == run_id
    assert captured["native_replay_available"] is True
    assert captured["effect_count"] == 1
    assert captured["verification"]["receipt_binding"] == "authenticated"
    exported = invoke("incident", "bundle", "--id", captured["incident_id"], "--verify")
    assert exported["source_authenticated"] is True
    assert exported["run_origin_authenticated"] is True
    bundle = recipient / "invoice.fnbundle"
    bundle.write_bytes((project / exported["bundle_path"]).read_bytes())
    entry.write_text("throw new Error('live source was consulted');\n")
    data.write_text("999")

    def replay(path, root, expected):
        return invoke(
            "incident", "replay", "--bundle", path, "--execute", "--require-policy-equivalence",
            "--trusted-public-key", run_key, "--trusted-run-public-key", run_key,
            "--trusted-runtime-public-key", root, expected=expected, cwd=recipient, owner=recipient,
        )

    replayed = replay(bundle, runtime_key, True)
    assert replayed["incident_id"] == captured["incident_id"]
    assert replayed["authentication_scope"] == "authenticated_runtime_incident"
    assert replayed["run_origin_verified"] is True
    assert replayed["runtime_origin_verified"] is True
    assert replayed["replay_kind"] == "native_reexecution"
    execution = replayed["execution_result"]
    assert execution["verification_scope"] == "guest_execution_and_policy"
    assert execution["divergences"] == []
    for check in (
        "matched", "console_match", "host_effects_match", "decisions_match",
        "execution_value_match", "instruction_count_match", "terminal_state_match",
    ):
        assert execution[check] is True, check
    assert data.read_text() == "999"
    assert not (recipient / data.name).exists()
    wrong = replay(bundle, run_key, False)
    assert "runtime product root is not the verifier-supplied trust anchor" in wrong["error"]
    damaged = recipient / "damaged.fnbundle"
    payload = bundle.read_bytes()
    digest = json.loads(payload)["integrity_hash"].encode("ascii")
    assert payload.count(digest) == 1
    modified = (b"0" if digest[:1] != b"0" else b"1") + digest[1:]
    damaged.write_bytes(payload.replace(digest, modified))
    refused = replay(damaged, runtime_key, False)
    assert "integrity" in refused["error"]
    assert "execution_result" not in wrong and "execution_result" not in refused


def test_verify_signed_release_archive_and_reject_changed_bytes(tmp_path, packaged_runtime):
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    binary, archive = packaged_runtime
    release = tmp_path / "release"
    keys = tmp_path / "trusted"
    rotated = tmp_path / "rotated"
    for folder in (release, keys, rotated):
        folder.mkdir()

    def public_key(folder, key):
        public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        (folder / "release.pub").write_text(public.hex())
        return public

    def frame(domain, content):
        return domain + len(content).to_bytes(8, "little") + content

    signer = ed25519.Ed25519PrivateKey.generate()
    public = public_key(keys, signer)
    public_key(rotated, ed25519.Ed25519PrivateKey.generate())
    key_id = hashlib.sha256(frame(b"artifact_signing_keyid_v1:", public)).hexdigest()[:16]
    target = release / archive.name
    shutil.copyfile(archive, target)
    payload = target.read_bytes()
    digest = hashlib.sha256(b"artifact_signing_hash_v1:" + len(payload).to_bytes(8, "little"))
    digest.update(payload)
    manifest = f"{digest.hexdigest()}  {target.name}  {len(payload)}\n".encode()
    (release / "SHA256SUMS").write_bytes(manifest)
    manifest_signature = signer.sign(frame(b"release_manifest_v1:", manifest))
    (release / "SHA256SUMS.sig").write_text(manifest_signature.hex())
    detached = release / f"{target.name}.sig"
    detached.write_text(signer.sign(payload).hex())
    del payload

    def verify(key_dir, expected):
        result = subprocess.run(
            [binary, "verify", "release", release, "--key-dir", key_dir, "--json"],
            cwd=tmp_path, text=True, capture_output=True, timeout=60,
        )
        assert (result.returncode == 0) is expected, result.stdout + result.stderr
        report = json.loads(result.stdout)
        assert report["schema_version"] == "franken-node/verify-release-cli/v1", report
        assert report["overall_pass"] is expected
        assert report["unlisted_artifact_count"] == 0
        (row,) = report["results"]
        assert row["artifact_name"] == target.name
        assert row["passed"] is expected
        assert (row["failure_reason"] is None) is expected
        return report["manifest_signature_ok"], row["key_id"]

    assert verify(keys, True) == (True, key_id)
    assert verify(rotated, False)[0] is False
    # Keep the canonical manifest valid and isolate each failure. The first
    # signs the wrong content. The second keeps the size and both signatures.
    signature = detached.read_text()
    detached.write_text(signer.sign(manifest).hex())
    assert verify(keys, False) == (True, key_id)
    detached.write_text(signature)
    with target.open("r+b") as output:
        offset = target.stat().st_size // 2
        output.seek(offset)
        byte = output.read(1)[0]
        output.seek(offset)
        output.write(bytes([byte ^ 1]))
    assert verify(keys, False) == (True, key_id)


def test_live_triad_signed_report_and_independent_replay(tmp_path):
    binary = release_binary("release-perf")
    node, bun = shutil.which("node"), shutil.which("bun")
    if not node or not bun:
        pytest.skip("install both Node and Bun to measure a live triad")
    pytest.importorskip("cryptography")
    output = tmp_path / "measurements.json"
    measured = subprocess.run(
        [sys.executable, ROOT / "scripts/bench_runtime_vs_node.py", "--bin", binary,
         "--node", node, "--bun", bun, "--require-bun", "--runs", "3", "--warmup", "1",
         "--json", "--out", output],
        cwd=tmp_path, text=True, capture_output=True, timeout=120,
    )
    assert measured.returncode in (0, 1), measured.stderr + measured.stdout
    report = json.loads(output.read_bytes())
    assert report == json.loads(measured.stdout)
    assert report["signature"]["scheme"] == "ed25519"
    assert report["active_runtimes"] == ["node", "franken-node", "bun"]
    identities = {
        label: "sha256:" + sha256(path)
        for label, path in [("franken_node", binary), ("node", Path(node)), ("bun", Path(bun))]
    }
    assert len(set(identities.values())) == 3
    for label, digest in identities.items():
        assert report["host"][label + "_sha256"] == digest
    workloads = report["workloads"]
    assert set(workloads) == {
        "hello", "json_roundtrip", "compute_loop", "fs_read", "require_pkg", "loopback_http",
    }
    for name, row in workloads.items():
        assert row["interleave_mode"] == "randomized_triad", name
        assert row["node_stdout"] == row["bun_stdout"] == row["franken_stdout"], name
        for runtime in ("node", "bun", "franken"):
            assert row[runtime + "_exit_code"] == 0, (name, runtime)
            samples = row[runtime + "_samples_ms"]
            assert len(samples) == 3, (name, runtime)
            assert all(math.isfinite(ms) and ms > 0 for ms in samples), (name, runtime)
    assert workloads["loopback_http"]["franken_stdout"] == "loopback-bench-ok:42"
    # Three observations exercise the reporting contract, never a p99 speed claim.
    node_pass = all(row["ratio_ci95"][1] <= 1.10 for row in workloads.values())
    bun_pass = all(row["franken_vs_bun_ratio_ci95"][1] < 1 for row in workloads.values())
    assert measured.returncode == (0 if node_pass else 1)

    def replay(path, *flags):
        result = subprocess.run(
            [sys.executable, ROOT / "scripts/check_performance_hardening_metrics.py",
             "--json", "--measured-input", path, *flags],
            cwd=tmp_path, text=True, capture_output=True, timeout=30,
        )
        assert result.returncode in (0, 1), result.stderr
        return result.returncode, json.loads(result.stdout)

    code, publication = replay(output, "--allow-published-loss")
    reader = publication["measured"]
    assert code == 0, {
        "publication": publication["publication_verdict"],
        "malformed": reader["malformed_reasons"],
        "contradictions": reader["summary_contradictions"],
        "structural": publication["structural_verdict"],
    }
    assert reader["raw_input_digest"] == "sha256:" + sha256(output)
    assert reader["candidate"]["binary_sha256"] == identities["franken_node"]
    assert reader["raw_recomputed"]["bun_verdict"] == ("PASS" if bun_pass else "FAIL")
    assert reader["uncertainty"]["franken_vs_bun_ratio_ci95_by_workload"] == {
        name: row["franken_vs_bun_ratio_ci95"] for name, row in workloads.items()
    }
    code, strict = replay(output)
    assert strict["publication_verdict"] == "PASS"
    assert strict["release_qualified"] == publication["release_qualified"]
    assert code == (0 if strict["release_qualified"] else 1)
    if not node_pass:
        assert strict["release_qualification_verdict"] == "BLOCKED"
        assert code == 1

    # Change only a signed observation, preserving the original on disk.
    tampered = tmp_path / "changed.json"
    workloads["require_pkg"]["bun_samples_ms"][0] += 1
    tampered.write_text(json.dumps(report))
    code, rejected = replay(tampered, "--allow-published-loss")
    assert code == 1
    assert rejected["publication_verdict"] == "FAIL"
    assert "invalid_benchmark_signature" in rejected["measured"]["malformed_reasons"]
