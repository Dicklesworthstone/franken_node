"""Exercise install, execution, replay and comparison with real release executables."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import chdir, contextmanager
import asyncio
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib

import pytest


ROOT = Path(__file__).resolve().parents[1]


def release_binary(profile, name="franken-node"):
    override = {"franken-node": "FRANKEN_NODE_BIN", "franken-verifier": "FRANKEN_VERIFIER_BIN"}[name]
    explicit = os.environ.get(override)
    if explicit:
        binary = shutil.which(explicit)
        assert binary, f"{override} is not executable: {explicit}"
        executable = Path(binary).resolve(strict=True)
        assert executable.is_file() and os.access(executable, os.X_OK), (
            f"{override} must select a regular executable file: {explicit}"
        )
        return executable
    target = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    for build in dict.fromkeys((profile, "release")):
        binary = target / build / name
        if binary.is_file() and os.access(binary, os.X_OK):
            return binary.resolve(strict=True)
    pytest.skip(f"build {name} with {profile} or set {override} to a release executable")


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


def cli_environment(owner, tmp_path):
    return {
        "HOME": str(owner), "XDG_STATE_HOME": str(owner / "state"),
        "XDG_CONFIG_HOME": str(owner / "config"), "XDG_CACHE_HOME": str(owner / "cache"),
        "TMPDIR": str(tmp_path), "PATH": os.environ["PATH"],
    }


@pytest.fixture
def runtime_binary():
    """Resolve the executable once for all participants in this test."""
    return release_binary("release-perf")


@pytest.fixture
def project_cli(tmp_path, runtime_binary):
    binary = runtime_binary
    project = tmp_path / "daily report"
    home = tmp_path / "operator"
    for folder in (project, home):
        folder.mkdir(mode=0o700)

    def invoke(
        *args, expected=True, cwd=project, owner=home, config=None,
        output="json", event_code=None, stdin=None,
    ):
        argv = list(args)
        assert output in ("json", "stdout", "stderr")
        if output == "json":
            argv.insert(argv.index("--") if "--" in argv else len(argv), "--json")
        result = subprocess.run(
            [binary, *argv], cwd=cwd, text=True, input=stdin,
            capture_output=True, timeout=60, env=cli_environment(owner, tmp_path) | (config or {}),
        )
        assert (result.returncode == 0) is expected, result.stdout[:800] + result.stderr[:800]
        if output == "json":
            report = json.loads(result.stdout)
        else:
            report = result.stderr if output == "stderr" else result.stdout
        if event_code is not None:
            event = json.loads(result.stderr)
            assert event["event_code"] == event_code and event["report"] == report
        return report

    return project, home, invoke


@pytest.fixture
def native_project(project_cli):
    _, _, invoke = project_cli
    invoke("init", "--profile", "balanced", "--out-dir", ".")
    return project_cli


@pytest.mark.skipif(os.name != "posix", reason="the native watchdog requires POSIX process groups")
def test_watchdog_preserves_guest_arguments_and_signed_policy(native_project, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from scripts.bench_installed_apps import verify_records

    project, owner, invoke = native_project
    binary = release_binary("release-perf")
    entry = project / "daily report.cjs"
    entry.write_text("console.log(JSON.stringify(process.argv.slice(2)));\n")
    guest = [
        "--output-dir", "north floor", "--execution-budget-ms=317",
        "--execution-budget-ticks", "0", "--", "--trace-id=guest", "a;b", "",
    ]
    arguments = [
        entry.name, "--config", "franken_node.toml", "--policy", "balanced",
        "--runtime", "franken-engine", "--console-only", "--trace-id", "watched", "--", *guest,
    ]
    state = project / ".franken-node/state"
    key = (project / ".franken-node/keys/receipt-signing.pub").read_text().strip()
    artifacts = tmp_path / "watchdog"
    process = subprocess.run(
        [sys.executable, ROOT / "scripts/runtime_invoke_watchdog.py",
         "--franken-node-bin", binary, "--artifacts-dir", artifacts, "--cwd", project,
         "--", *arguments],
        cwd=tmp_path, env=cli_environment(owner, tmp_path) | {
            "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true",
        }, capture_output=True, timeout=60,
    )
    assert process.returncode == 0, process.stderr
    observed = json.loads(process.stdout)
    assert observed == json.loads((artifacts / "watchdog.json").read_bytes())
    assert observed["outcome"] == "completed"
    assert observed["command"] == [str(binary), "run", *arguments]
    assert json.loads((artifacts / "stdout.log").read_bytes()) == guest

    receipt_path, = (state / "execution-receipts").glob("*/*.json")
    record_path, = (state / "run-ledgers").glob("*/*.json")
    receipt = json.loads(receipt_path.read_bytes())
    record = json.loads(record_path.read_bytes())
    signature = bytes.fromhex(record.pop("record_signature"))
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(key)).verify(
        signature, b"franken-node/run-host-effect-ledger-record-signature/v1\0" + canonical_json(record),
    )
    assert record["trace_id"] == "watched"
    assert record["receipt_snapshot"] == receipt
    assert record["receipt_hash"] == receipt["receipt_hash"]
    assert receipt["runtime_used"] == "franken_engine"
    assert receipt["policy_mode"] == "balanced"
    assert receipt["process_shape_read_allowed"] is True
    assert receipt["exit_code"] == 0

    # The application runner must bind each observation to a distinct live
    # native receipt, the requested entry and the key pinned before launch.
    public = bytes.fromhex(key)
    verified = verify_records(state, public, entry.name, 1)
    assert verified["receipt_hashes"] == {receipt_path.stem: record["receipt_hash"]}
    assert verified["graph_input_hash"] == receipt["native_module_graph"]["graph_input_hash"]
    with pytest.raises(ValueError, match="incomplete native receipt"):
        verify_records(state, public, entry.name, 2)
    with pytest.raises(ValueError, match="unexpected execution"):
        verify_records(state, public, "another report.cjs", 1)
    with pytest.raises(ValueError, match="invalid native ledger signature"):
        verify_records(state, bytes([public[0] ^ 1]) + public[1:], entry.name, 1)

    # Force real rotation while preserving both signed ledger records. The
    # content-derived ID can cause either receipt to be archived first.
    output = invoke(
        "run", *arguments, output="stdout",
        config={
            "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true",
            "FRANKEN_NODE_OBSERVABILITY_MAX_RECEIPTS": "1",
        },
    )
    assert json.loads(output) == guest
    receipts = state / "execution-receipts"
    active, = receipts.glob("*/*.json")
    archived, = receipts.glob("archive/*/*.json")
    assert active.stem != archived.stem
    verified = verify_records(state, public, entry.name, 2)
    assert verified["receipt_hashes"] == {
        path.stem: json.loads(path.read_bytes())["receipt_hash"] for path in (active, archived)
    }

    duplicate = receipts / archived.relative_to(receipts / "archive")
    duplicate.parent.mkdir(exist_ok=True)
    shutil.copyfile(archived, duplicate)
    with pytest.raises(ValueError, match="duplicate native receipt"):
        verify_records(state, public, entry.name, 2)


def verify_remote_capability(token, material):
    """Reconstruct the v1 signature independently from the issued wire object."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    def field(text):
        data = text.encode("utf-8")
        return str(len(data)).encode() + b":" + data

    def entries(items):
        return b"".join(field(text) + b"|" for text in items)

    claim = b"|".join((
        b"v1", field(token["token_id"]), field(token["issuer_identity"]),
        b"issued=" + str(token["issued_at_epoch_secs"]).encode(),
        b"expires=" + str(token["expires_at_epoch_secs"]).encode(),
        b"ops=" + entries(token["scope"]["operations"]),
        b"endpoints=" + entries(token["scope"]["endpoint_prefixes"]),
        b"single_use=" + json.dumps(token["single_use"]).encode(),
    ))
    seed = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=b"franken-node.remotecap.v1",
        info=b"ed25519-signing-key",
    ).derive(material)
    public = Ed25519PrivateKey.from_private_bytes(seed).public_key()
    signature = bytes.fromhex(token["signature"])
    assert len(signature) == 64
    assert hmac.compare_digest(signature.hex(), token["signature"])
    public.verify(signature, b"remote_cap_ed25519_v1:" + claim)
    return claim


def test_ed25519_grants_survive_rechecks_and_reject_wrong_authority(native_project):
    project, _, invoke = native_project
    token_file = project / ".franken-node/remotecap/trust-scan-token.json"
    key = (project / ".franken-node/keys/remotecap-signing.key").read_bytes().strip()
    bootstrap = json.loads(token_file.read_bytes())["token"]
    assert bootstrap["issuer_identity"] == "franken-node-init"
    assert bootstrap["single_use"] is False
    assert bootstrap["scope"] == {
        "operations": ["network_egress"],
        "endpoint_prefixes": [
            "https://api.deps.dev/v3alpha", "https://api.osv.dev/v1/query",
            "https://registry.npmjs.org",
        ],
    }
    verify_remote_capability(bootstrap, key)
    invoke("trust", "sync", "--force")
    endpoint = "https://api.example.com/data"
    issue = invoke(
        "remotecap", "issue", "--scope", "network_egress", "--issuer", "operator|λ",
        "--endpoint", endpoint, "--single-use", "--operator-approved", "--ttl", "15m",
    )
    token = issue["token"]
    assert token["token_id"] == issue["audit_event"]["token_id"]
    assert token["issuer_identity"] == "operator|λ"
    assert token["expires_at_epoch_secs"] == token["issued_at_epoch_secs"] + 900
    assert token["single_use"] is True
    claim = verify_remote_capability(token, key)
    path = project / "issued.json"
    path.write_text(json.dumps(issue))
    wrong = {"FRANKEN_NODE_REMOTECAP_KEY": "independent-test-project-override"}

    def request(command, source=path, **kwargs):
        scope = () if command == "revoke" else ("--operation", "network_egress", "--endpoint", endpoint)
        return invoke("remotecap", command, "--token-file", source, *scope, **kwargs)

    # Even a correct shared-secret MAC from the separate library mode must
    # fail on the CLI. A rejected revoke must leave the real token usable.
    incompatible = project / "shared.json"
    mac = hmac.digest(key, b"remote_cap_keyed_digest_v1:" + claim, "sha256")
    incompatible.write_text(json.dumps(token | {"signature": mac.hex()}))
    for command in ("verify", "use", "revoke"):
        assert "REMOTECAP_INVALID" in request(command, incompatible, expected=False)["error"]
        assert "REMOTECAP_INVALID" in request(command, config=wrong, expected=False)["error"]
    for _ in range(2):
        verified = request("verify")
        assert verified["valid"] and verified["token_id"] == token["token_id"]
        assert verified["audit_event"]["event_code"] == "REMOTECAP_RECHECK_PASSED"
    used = request("use")
    assert used["allowed"] and used["dry_run"] and not used["request_executed"]
    assert "REMOTECAP_REPLAY" in request("use", expected=False)["error"]
    assert request("revoke")["revoked"]
    assert "REMOTECAP_REVOKED" in request("verify", expected=False)["error"]


def test_init_refreshes_changed_signer_and_preserves_a_revoked_default(native_project):
    project, _, invoke = native_project
    path = project / ".franken-node/remotecap/trust-scan-token.json"
    previous = path.read_bytes()
    config = {"FRANKEN_NODE_REMOTECAP_KEY": "new-trust-scan-operator-authority"}
    init = ("init", "--profile", "balanced", "--out-dir", ".", "--overwrite")
    invoke(*init, config=config)
    current = path.read_bytes()
    assert previous != current
    token = json.loads(current)["token"]
    verify_remote_capability(token, config["FRANKEN_NODE_REMOTECAP_KEY"].encode())
    verify = (
        "remotecap", "verify", "--operation", "network_egress", "--token-file", path,
        "--endpoint", "https://registry.npmjs.org/lodash",
    )
    assert "REMOTECAP_INVALID" in invoke(*verify, expected=False)["error"]
    assert invoke(*verify, config=config)["valid"]
    assert invoke("remotecap", "revoke", "--token-file", path, config=config)["revoked"]
    invoke(*init)
    assert path.read_bytes() == current
    assert "REMOTECAP_REVOKED" in invoke(*verify, config=config, expected=False)["error"]


@pytest.mark.skipif(os.name != "posix", reason="descriptor-relative migration journals require Unix")
def test_rollback_inspects_interrupted_store_creation_without_creating_a_lock(project_cli):
    project, _, invoke = project_cli
    store = project / ".migrate-backup/.franken-rewrite"
    store.mkdir(parents=True)
    history = ("migrate", "rollback", project)
    result = invoke(*history, cwd=project.parent)
    assert result["status"] == "HISTORY" and result["history"] == []
    assert result["pending_transaction_id"] is None
    missing = invoke(*history, "--transaction", "txn-1", "--apply", expected=False)
    assert missing["status"] == "ERROR" and missing["transaction"] is None
    assert list(store.iterdir()) == []

    pending = store / "pending.json"
    pending.write_bytes(b"interrupted journal")
    blocked = invoke(*history, expected=False)
    assert blocked["status"] == "ERROR" and "lock" in blocked["errors"][0]
    assert list(store.iterdir()) == [pending] and pending.read_bytes() == b"interrupted journal"


def test_checked_migration_preserves_operator_edits_and_restores_exact_files(project_cli):
    project, _, invoke = project_cli
    binary = release_binary("release-perf")
    node, bun = shutil.which("node"), shutil.which("bun")
    if not node or not bun:
        pytest.skip("checked migration requires both live reference runtimes")
    identities = {"node": sha256(Path(node)), "bun": sha256(Path(bun)), "native": sha256(binary)}
    assert len(set(identities.values())) == 3
    invoke("init", "--profile", "balanced", "--out-dir", ".", "--no-state")
    (project / "package.json").write_text(json.dumps({
        "name": "invoice-tools", "version": "1.0.0", "engines": {"node": ">=20"}, "main": "index.js",
    }))
    (project / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{}}\n')
    (project / "index.js").write_bytes(
        b"const path=require('path');\r\nmodule.exports=s=>path.basename(s);\r\n"
    )
    (project / "index.js").chmod(0o750)
    (project / "billing.test.js").write_text("console.log(require('./index')('/invoices/42'));\n")
    (project / "input.txt").write_bytes("Montréal\n".encode())
    location = project / "location.test.js"
    location.write_bytes(
        b"const fs=require('fs'); console.log(fs.readFileSync('input.txt','utf8').trim());\n"
    )
    location.chmod(0o640)
    outputs = {"billing.test.js": b"42\n", location.name: "Montréal\n".encode()}
    rewritten = {
        "index.js": b"const path=require('node:path');\r\nmodule.exports=s=>path.basename(s);\r\n",
        location.name: b"const fs=require('node:fs'); console.log(fs.readFileSync('input.txt','utf8').trim());\n",
    }

    def snapshot():
        return {
            str(p.relative_to(project)): (p.read_bytes(), p.stat().st_mode & 0o777)
            for p in project.rglob("*")
            if p.is_file() and p.relative_to(project).parts[0] != ".migrate-backup"
        }

    def migrate(*args, expected=True):
        return invoke("migrate", *args, cwd=project.parent, expected=expected)

    original = snapshot()
    applied = {**original, **{name: (data, original[name][1]) for name, data in rewritten.items()}}
    for apply in (False, True):
        result = migrate(
            "autopilot", project, "--execute", "--bun-bin", bun, *(["--apply"] if apply else []),
        )
        assert result["ok"] and result["release_certification"] is False
        assert result["mode"] == ("apply" if apply else "preview")
        check = result["checked_rewrite"]
        assert check["status"] == ("APPLIED" if apply else "VALIDATED")
        assert check["rewrite"]["rewrites_planned"] == 2
        assert check["rewrite"]["rewrites_applied"] == (2 if apply else 0)
        assert ("transaction" in check) is apply
        validation = check["product_validation"]
        assert validation["verdict"] == "PASS"
        assert validation["distinct_reference_binaries"] is True
        assert validation["passed"] == validation["total_tests"] == len(outputs)
        assert validation["native_divergences"] == validation["reference_divergences"] == 0
        assert sorted(case["test"] for case in validation["cases"]) == sorted(outputs)
        for runtime, identity in identities.items():
            assert validation[runtime + "_runtime"]["sha256"] == identity
            for case in validation["cases"]:
                assert case["outcome"] == "MATCH"
                output = outputs[case["test"]]
                obs = case[runtime]
                assert obs["exit_code"] == 0 and obs["signal"] is None
                assert obs["stdout"] == {"bytes": len(output), "sha256": hashlib.sha256(output).hexdigest()}
                assert obs["stderr"]["bytes"] == obs["workspace_delta"]["changed_paths"] == 0
        assert snapshot() == (applied if apply else original)

    transaction = check["transaction"]
    transaction_id = transaction["transaction_id"]
    assert transaction_id.startswith("txn-") and Path(transaction_id).name == transaction_id
    journal = project / ".migrate-backup/.franken-rewrite" / transaction_id
    assert sha256(journal / "applied.json") == transaction["journal_sha256"]
    saved = json.loads((journal / "applied.json").read_bytes())
    assert saved["session"] == transaction_id
    assert sorted(row["path"] for row in saved["records"]) == sorted(rewritten)
    for row in saved["records"]:
        name = row["path"]
        assert row["mode"] == original[name][1]
        for prefix, data in (("before", original[name][0]), ("after", rewritten[name])):
            assert row[prefix + "_sha256"] == hashlib.sha256(data).hexdigest()
            assert row[prefix + "_bytes"] == len(data)

    history = migrate("rollback", project)
    assert history["status"] == "HISTORY"
    assert history["history"] == [{**transaction, "state": "APPLIED"}]
    rollback = ("rollback", project, "--transaction", transaction_id)
    ready = migrate(*rollback)
    assert ready["status"] == "READY" and ready["transaction"] == history["history"][0]
    assert snapshot() == applied

    # A conflict in the second file must leave even the first untouched.
    location.write_bytes(rewritten[location.name] + b"// unreleased edit\n")
    operator_edit = snapshot()
    refused = migrate(*rollback, "--apply", expected=False)
    assert refused["status"] == "CONFLICT"
    assert {row["path"]: row["preflight_state"] for row in refused["files"]} == {
        "index.js": "rewritten", location.name: "conflict",
    }
    assert snapshot() == operator_edit
    assert not (journal / "rolled-back.json").exists()
    location.write_bytes(rewritten[location.name])
    restored = migrate(*rollback, "--apply")
    assert restored["status"] == "ROLLED_BACK"
    assert restored["transaction"] == {**transaction, "state": "ROLLED_BACK"}
    assert sha256(journal / "rolled-back.json") == transaction["journal_sha256"]
    assert snapshot() == original


@pytest.mark.skipif(sys.platform != "linux", reason="native rewrite transactions require Linux")
def test_signed_rewrite_verification_and_pinned_rollback(project_cli):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    project, owner, invoke = project_cli
    node, bun = shutil.which("node"), shutil.which("bun")
    if not node or not bun:
        pytest.skip("signed validation requires both live reference runtimes")
    binary = release_binary("release-perf")
    invoke("init", "--profile", "balanced", "--out-dir", ".", "--no-state")
    (project / "package.json").write_text(json.dumps({
        "name": "invoice-report", "version": "1.0.0", "main": "billing.js",
        "engines": {"node": ">=20"},
    }))
    (project / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{}}\n')
    source = project / "billing.js"
    original = b"const path=require('path');\r\nmodule.exports=id=>path.basename(id);\r\n"
    source.write_bytes(original)
    source.chmod(0o750)
    case = project / "billing.test.js"
    test_source = b"console.log(require('./billing')('/paid/invoice-204'));\n"
    case.write_bytes(test_source)

    key = Ed25519PrivateKey.generate()
    seed = owner / "validation.seed"
    with os.fdopen(os.open(seed, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(key.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption(),
        ))
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    ).hex()
    anchor = project / ".franken-node/keys/migration-validation.pub"
    anchor.parent.mkdir(parents=True, exist_ok=True)
    anchor.write_text(public + "\n")

    def migrate(*args, expected=True):
        return invoke("migrate", *args, cwd=project.parent, expected=expected)

    def snapshot():
        return {
            path.relative_to(project): (path.stat().st_mode, path.read_bytes() if path.is_file() else None)
            for path in project.rglob("*")
        }

    result = migrate("autopilot", project, "--execute", "--bun-bin", bun, "--apply")
    transaction = result["checked_rewrite"]["transaction"]
    identity, pin = transaction["transaction_id"], transaction["journal_sha256"]
    journal = project / ".migrate-backup/.franken-rewrite" / identity
    assert transaction["files"] == 1 and pin == sha256(journal / "applied.json")
    assert source.read_bytes() == original.replace(b"'path'", b"'node:path'")
    installed = snapshot()

    report = owner / "installed.signed.json"
    attested = migrate(
        "validate", project, "--execute", "--attest", "--bun-bin", bun,
        "--signing-key", seed, "--out", report,
    )
    assert attested["signer_public_key"] == public
    envelope = json.loads(report.read_bytes())
    raw = envelope["report_json"].encode()
    message = (
        b"franken-node/migration-validation-attestation/v1\0"
        + len(raw).to_bytes(8, "little") + raw
    )
    key.public_key().verify(bytes.fromhex(envelope["signature"]), message)
    signed = json.loads(raw)
    # Rebuild the input commitment from disk, including the installed
    # journal, key and permissions. This project has no symlinks or .git.
    captured = hashlib.sha256(b"franken-node/native-validation-input/v1\0")
    for path, (mode, content) in sorted(installed.items()):
        parts = (
            os.fsencode(path), (mode & 0o777).to_bytes(4, "little"),
            b"d" if content is None else b"f", content or b"",
        )
        for part in parts:
            captured.update(len(part).to_bytes(8, "little"))
            captured.update(part)
    assert captured.hexdigest() == signed["candidate_input_sha256"] == signed["input_sha256"]
    assert signed["total_tests"] == signed["passed"] == 1
    assert signed["cases"][0]["test"] == case.name
    for role, executable in (("node", Path(node)), ("bun", Path(bun)), ("native", binary)):
        assert signed[role + "_runtime"]["sha256"] == sha256(executable)
        observation = signed["cases"][0][role]
        assert observation["exit_code"] == 0
        assert observation["stdout"]["sha256"] == hashlib.sha256(b"invoice-204\n").hexdigest()

    def verify(path=report, digest=pin, expected=True):
        before = snapshot()
        verdict = invoke(
            "verify", "migration", identity, "--attestation", path, "--journal-sha256", digest,
            expected=expected,
        )
        assert snapshot() == before
        assert verdict["schema_version"] == "verifier-cli-contract-v1"
        assert verdict["verdict"] == ("PASS" if expected else "FAIL")
        details = verdict["details"]
        assert details["migration_id"] == identity
        assert details["post_conditions_met"] is expected
        assert details["live_rewrite"] is details["rollout_authorized"] is False
        return verdict

    passed = verify()["details"]
    assert passed["transaction"] == {**transaction, "state": "APPLIED"}
    confidence = passed["validation"]
    assert confidence["evidence_sha256"] == sha256(report)
    assert confidence["candidate_input_sha256"] == signed["candidate_input_sha256"]
    assert confidence["matched_tests"] == confidence["total_tests"] == 1
    assert 0.20 < confidence["wilson_lower_95"] < 0.21
    assert confidence["independent_sampling_verified"] is False
    human = invoke(
        "verify", "migration", identity, "--attestation", report, "--journal-sha256", pin,
        output="stderr",
    )
    assert all(value in human for value in (identity, pin, sha256(report), "1/1", "live_rewrite=false"))

    foreign = Ed25519PrivateKey.generate()
    other = owner / "different-issuer.json"
    other.write_text(json.dumps({
        **envelope,
        "public_key": foreign.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw,
        ).hex(),
        "signature": foreign.sign(message).hex(),
    }))
    assert "authentication refused" in verify(other, expected=False)["reason"]
    other.write_text(json.dumps({**envelope, "report_json": envelope["report_json"] + " "}))
    assert "signature verification failed" in verify(other, expected=False)["reason"]
    # The rewritten file is intact, but a different test inventory invalidates the signed tree.
    case.write_bytes(test_source + b"// edited after signing\n")
    assert "cohort admission refused" in verify(expected=False)["reason"]
    case.write_bytes(test_source)
    source.chmod(0o700)
    assert "not intact" in verify(expected=False)["reason"]
    source.chmod(0o750)

    wrong = ("0" if pin[0] != "0" else "1") + pin[1:]
    assert "journal differs" in verify(digest=wrong, expected=False)["reason"]
    rollback = ("rollback", project, "--transaction", identity, "--journal-sha256")
    for actions in ((), ("--apply",)):
        refused = migrate(*rollback, wrong, *actions, expected=False)
        assert refused["status"] == "ERROR" and "journal differs" in refused["errors"][0]
        assert snapshot() == installed
    assert migrate(*rollback, pin)["status"] == "READY"
    assert verify()["details"] == passed and snapshot() == installed
    assert migrate(*rollback, pin, "--apply")["status"] == "ROLLED_BACK"
    assert source.read_bytes() == original and source.stat().st_mode & 0o777 == 0o750
    assert sha256(journal / "rolled-back.json") == pin
    assert "applied rewrite" in verify(expected=False)["reason"]


@pytest.fixture
def prepare_builtins(tmp_path, runtime_binary, native_project):
    if sys.platform != "linux":
        pytest.skip("native factory persistence requires Linux")
    project, owner, _ = native_project

    def prepare(out, entry="report.cjs", *, expected=True, config=None):
        result = subprocess.run(
            [sys.executable, "-I", ROOT / "scripts/prepare_builtins.py", project, entry,
             "--binary", runtime_binary, "--out-dir", out],
            cwd=tmp_path, env=cli_environment(owner, tmp_path) | (config or {}),
            text=True, capture_output=True, timeout=90,
        )
        assert result.returncode == (0 if expected else 1), result.stderr
        if expected:
            return json.loads(result.stdout)
        assert result.stdout == ""
        return result.stderr

    return prepare


def test_prepare_builtins_reuses_factories_across_projects(native_project, tmp_path, prepare_builtins):
    project, owner, invoke = native_project
    (project / "reader.cjs").write_text(
        "module.exports = require('node:fs').readFileSync;\n"
    )
    (project / "report.cjs").write_text(
        "const read = require('./reader.cjs');\n"
        "const fs = require('fs'); const path = require('node:path');\n"
        "console.log(fs.readFileSync === read, read(path.join('.', 'input'), 'utf8'));\n"
    )
    # The file doesn't exist yet. Executing the target would fail and leave
    # a receipt in the application's state directory.
    out = tmp_path / "load factories"
    graph = invoke("verify", "source-graph", ".", "report.cjs", expected=False)
    report = prepare_builtins(out)
    assert report["input_hash"] == graph["input_hash"]
    assert [r["modules"] for r in report["runs"]] == [["fs"], ["path"]]
    assert not list((project / ".franken-node/state/execution-receipts").glob("*/*.json"))
    assert out.stat().st_mode & 0o777 == 0o700
    receipts = set()
    for run in report["runs"]:
        receipt = Path(run["receipt"])
        assert receipt.resolve().is_relative_to(out)
        saved = json.loads(receipt.read_bytes())
        assert saved["runtime_used"] == "franken_engine"
        assert saved["exit_code"] == 0
        receipts.add(saved["receipt_id"])
    assert len(receipts) == 2
    store = owner / "state/franken-node/runtime-evidence/native-ir3-v3"

    def records():
        return {p.name: (p.stat().st_ino, sha256(p)) for p in store.glob("*.frkncir3")}

    prepared = records()
    assert len(prepared) >= 2
    for value in ("first", "different"):
        (project / "input").write_text(value)
        result = invoke("run", "report.cjs", "--runtime", "franken-engine", "--policy", "balanced")
        dispatch = result["dispatch"]
        assert dispatch["captured_output"]["stdout"] == f"true {value}\n"
        effect, = dispatch["host_effect_ledger"]["entries"]
        assert effect["receipt"]["effect_kind"] == "fs_read"
        assert effect["receipt"]["policy_outcome"]["outcome"] == "allowed"
        assert records() == prepared
        receipts.add(result["receipt"]["receipt_id"])
    assert len(receipts) == 4
    assert "File exists" in prepare_builtins(out, expected=False)
    assert records() == prepared


def test_prepare_builtins_refuses_unknown_graphs_and_disabled_cache(
        native_project, tmp_path, prepare_builtins):
    project, owner, _ = native_project
    entry = project / "report.cjs"
    out = tmp_path / "receipts"
    entry.write_text("throw Error('must never execute');\n")
    assert prepare_builtins(out)["runs"] == []
    entry.write_text("require('fs');\n")
    assert "cache enabled" in prepare_builtins(
        out, expected=False, config={"FRANKEN_NATIVE_CACHE": "off"},
    )
    assert "replay capture" in prepare_builtins(
        out, expected=False, config={"FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY": "yes"},
    )
    assert "outside" in prepare_builtins(
        out, expected=False, config={"XDG_STATE_HOME": str(project / "state")},
    )
    assert "outside" in prepare_builtins(project / "overlap", expected=False)
    assert not (project / "overlap").exists()
    for source in ("require('./missing.cjs')", "require(process.argv[2])",
                   "require('node:child_process')", "require('node:fs/../../wrong')"):
        entry.write_text(f"require('fs'); {source};\n")
        assert "preparation failed" in prepare_builtins(out, expected=False)
    assert not out.exists()
    assert not (owner / "state/franken-node/runtime-evidence/native-ir3-v3").exists()


def test_prepare_builtins_checks_all_export_groups(native_project, tmp_path, prepare_builtins):
    project, _, _ = native_project
    modules = (
        "assert assert/strict buffer events fs fs/promises path path/posix path/win32 "
        "stream stream/consumers stream/promises stream/web string_decoder util util/types"
    ).split()
    (project / "report.cjs").write_text(
        "".join(f"require('node:{module}');\n" for module in modules)
        + "throw Error('application ran');\n"
    )
    report = prepare_builtins(tmp_path / "library")
    assert sorted(m for run in report["runs"] for m in run["modules"]) == modules
    assert len({run["receipt"] for run in report["runs"]}) == len(report["runs"])


@pytest.mark.parametrize("bundled", [False, True], ids=["module-graph", "single-entry"])
def test_frozen_verifier_dependency_preserves_live_effects_limits_and_replay(native_project, bundled):
    project, owner, invoke = native_project
    binding = ROOT / "sdk/verifier/bindings/javascript/franken_verifier.mjs"
    entry = project / "admit.mjs"
    # Execute the same SDK and admission logic both ways. A single-file
    # distribution has no dependency program to trigger compilation reuse.
    read_submission = """import { readFileSync } from 'node:fs';
export const envelope = readFileSync('submission.json');
export const request = JSON.parse(envelope.toString('utf8'));
"""
    if bundled:
        reader = entry
        prefix = binding.read_text(encoding="utf-8") + "\n" + read_submission
    else:
        shutil.copyfile(binding, project / binding.name)
        reader = project / "submission.mjs"
        reader.write_text(read_submission)
        prefix = """import { verifyArtifact, VerifierError, PROTOCOL } from './franken_verifier.mjs';
import { envelope, request } from './submission.mjs';
"""
    entry.write_text(prefix + """
try {
    await verifyArtifact(envelope, request.anchor, request.options);
    throw new Error('unsigned submission accepted');
} catch (error) {
    if (!(error instanceof VerifierError)) throw error;
    console.log(PROTOCOL, error.code);
}
""")
    submission = project / "submission.json"
    store = owner / "state/franken-node/runtime-evidence/prepared-modules-v1"
    command = ("run", entry.name, "--frozen-modules", "--runtime", "franken-engine",
               "--policy", "balanced")
    seen = set()

    def run(reason, **config):
        report = invoke(*command, config=config)
        dispatch = report["dispatch"]
        receipt = json.loads(Path(report["receipt_path"]).read_bytes())
        assert receipt == report["receipt"]
        assert receipt["receipt_id"] not in seen
        seen.add(receipt["receipt_id"])
        assert receipt["runtime_used"] == "franken_engine"
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"]["stdout"] == f"franken-verifier-cli/v1 {reason}\n"
        effect, = dispatch["host_effect_ledger"]["entries"]
        assert effect["receipt"]["effect_kind"] == "fs_read"
        assert effect["receipt"]["policy_outcome"]["outcome"] == "allowed"
        decision = dispatch["engine_decision"]
        assert decision["frozen_modules"] == receipt["native_module_graph"]
        return (decision["frozen_modules"]["graph_input_hash"], decision["instructions_executed"],
                effect["receipt"]["result_hash"])

    submission.write_text(json.dumps({"anchor": "invalid", "options": {"format": "signed-session"}}))
    cold = run("ANCHOR_INVALID", FRANKEN_NATIVE_CACHE="0")
    assert not store.exists()
    assert not list(store.parent.glob("native-source-graph-v1-*.hint"))
    assert run("ANCHOR_INVALID") == cold
    if sys.platform == "linux":
        hint, = store.parent.glob("native-source-graph-v1-*.hint")
        signed = hint.read_bytes()
        hint_inode = hint.stat().st_ino
        assert 64 < len(signed) <= 512 * 1024
        assert hint.stat().st_mode & 0o7777 == 0o600
        graph = json.loads(signed[64:])
        assert "capsule_base64" not in graph
        assert "unsigned submission accepted" not in signed[64:].decode()
        assert binding.stat().st_size < graph["reprobe_capsule_bytes"] <= 256 * 1024
        assert graph["input_hash"] == cold[0]
        slots = {path: (path.read_bytes(), path.stat().st_ino)
                 for path in store.glob("dependency-v1-*.ir3")}
        # A separate large dependency has its own slot. The entry and
        # smaller modules share a single authenticated group.
        assert len(slots) == (1 if bundled else 2)
        for path, (original, _) in slots.items():
            assert 64 < len(original) <= 8 * 1024 * 1024
            assert path.stat().st_mode & 0o7777 == 0o600
    assert run("ANCHOR_INVALID") == cold
    submission.write_text(json.dumps({
        "anchor": "ab" * 32,
        "options": {"format": "vef-service-proof", "expectedInputCommitment": "truncated"},
    }))
    code = "VEF_EXPECTED_COMMITMENT_INVALID"
    changed = run(code)
    assert changed[0] == cold[0] and changed[2] != cold[2]
    if sys.platform == "linux":
        # A miss publishes by replacement. A valid hit must reuse the
        # original program across these independently signed workers.
        assert hint.stat().st_ino == hint_inode and hint.read_bytes() == signed
        bad_hint = bytes([signed[0] ^ 1]) + signed[1:]
        hint.write_bytes(bad_hint)
        damaged = {}
        for path, (original, inode) in slots.items():
            assert path.stat().st_ino == inode
            damaged[path] = original[:32] + bytes([original[32] ^ 1]) + original[33:]
            path.write_bytes(damaged[path])
    assert run(code, FRANKEN_NATIVE_CACHE="0") == changed
    assert run(code, FRANKEN_NODE_RUNTIME_CAPTURE_REPLAY="true") == changed
    if sys.platform == "linux":
        assert hint.read_bytes() == bad_hint
        assert run(code) == changed
        assert hint.read_bytes() == signed and hint.stat().st_ino != hint_inode
        for path, (original, _) in slots.items():
            assert path.read_bytes() == original
            path.write_bytes(damaged[path])
    refused = invoke(*command, expected=False, config={"FRANKEN_NODE_RUNTIME_MAX_PARSE_TOKENS": "512"})
    assert "token budget exceeded" in refused["error"]
    assert refused["dispatch"]["captured_output"]["stdout"] == ""
    if sys.platform == "linux":
        for path, invalid in damaged.items():
            assert path.read_bytes() == invalid
        assert run(code) == changed
        for path, (original, _) in slots.items():
            assert path.read_bytes() == original
        reader.write_text(reader.read_text().replace("submission.json", "replacement.json"))
        refused = invoke(*command, expected=False)
        assert not refused["success"]
        assert refused["dispatch"]["captured_output"]["stdout"] == ""
        (project / "replacement.json").write_text(submission.read_text())
        replacement = run(code)
        assert replacement[0] != changed[0]
        assert json.loads(hint.read_bytes()[64:])["input_hash"] == replacement[0]
    else:
        assert not store.exists()


@pytest.mark.skipif(os.name != "posix", reason="descriptor-relative sandbox opens require Unix")
def test_verifier_signed_session_reads_policy_without_write_permission(project_cli, tmp_path):
    project, _, invoke = project_cli
    initial = invoke("init", "--profile", "balanced", "--out-dir", ".")
    binding = ROOT / "sdk/verifier/bindings/javascript/franken_verifier.mjs"
    shutil.copyfile(binding, project / binding.name)
    entry = project / "admit.mjs"
    entry.write_text("""import { verifyArtifact, VerifierError, PROTOCOL } from './franken_verifier.mjs';
import { readFileSync } from 'node:fs';
const input = readFileSync('incident.json');
try {
    await verifyArtifact(input, 'invalid', {
        format: 'signed-session', trustedSessionPolicyPath: 'policy.json',
    });
    throw new Error('unsigned incident accepted');
} catch (error) {
    if (!(error instanceof VerifierError)) throw error;
    console.log(PROTOCOL, error.code);
}
""")
    policy = project / "policy.json"
    incident = project / "incident.json"
    incident.write_text(json.dumps(initial))
    step = {"operation": "workflow", "artifact_binding_hash": sha256(incident), "verdict": "pass"}
    contract = {
        "schema_version": "franken-verifier/signed-session-policy/v1",
        "session_id": "signed-recovery",
        "verifier_identity": "verifier://dispatch",
        "steps": [step],
    }

    def metadata_hash(*fields):
        body = b"".join(len(f).to_bytes(8, "big") + f for f in map(str.encode, fields))
        framed = b"storage_cas_content_hash_v1:" + len(body).to_bytes(8, "little") + body
        return "sha256:" + hashlib.sha256(framed).hexdigest()

    def check(data, code, *, capture=False, too_large=False):
        policy.write_bytes(data)
        original = policy.stat()
        command = ("run", entry.name, "--frozen-modules", "--runtime", "franken-engine",
                   "--policy", "balanced")
        report = invoke(*command, *(("--capture-replay",) if capture else ()))
        dispatch = report["dispatch"]
        assert dispatch["captured_output"]["stdout"] == f"franken-verifier-cli/v1 {code}\n"
        assert dispatch["used_fallback_runtime"] is False
        assert report["receipt"]["runtime_used"] == "franken_engine"
        assert report["receipt"] == json.loads(Path(report["receipt_path"]).read_bytes())
        assert policy.read_bytes() == data and policy.stat().st_mtime_ns == original.st_mtime_ns
        effects = [row["receipt"] for row in dispatch["host_effect_ledger"]["entries"]]
        assert all(r["effect_kind"] == "fs_read" for r in effects)
        assert all(r["policy_outcome"]["outcome"] == "allowed" for r in effects)
        expected = [metadata_hash("open_read", "policy.json", "flags=2304"),
                    metadata_hash("fstat", "3", "fd=3")]
        if not too_large:
            expected.extend(metadata_hash("read_fd", "3", "fd=3", f"length={262145 - offset}")
                            for offset in (0, len(data)))
        expected.append(metadata_hash("close_read_fd", "3", "fd=3"))
        assert [row["args_hash"] for row in effects[1:]] == expected
        return report, effects

    encoded = json.dumps(contract).encode()
    original, effects = check(encoded, "ANCHOR_INVALID", capture=True)
    invalid = json.dumps(dict(contract, steps=[dict(step, operation="unrecognized")])).encode()
    changed, later = check(invalid, "SESSION_POLICY_INVALID")
    assert changed["receipt"]["receipt_id"] != original["receipt"]["receipt_id"]
    assert effects[3]["result_hash"] != later[3]["result_hash"]
    check(b'{"steps":[],' + encoded[1:], "SESSION_POLICY_INVALID")
    check(b" " * 262145, "SESSION_POLICY_TOO_LARGE", too_large=True)

    recipient = tmp_path / "recipient"
    recipient.mkdir(mode=0o700)
    run_key = project / ".franken-node/keys/receipt-signing.pub"
    identity = original["dispatch"]["runtime_evidence_identity_capture"]
    root = recipient / "runtime.pub"
    root.write_text(identity["product_root_verification_key_hex"])
    incident_id = invoke("incident", "capture", "--from-run", original["receipt"]["receipt_id"])[
        "incident_id"
    ]
    exported = invoke("incident", "bundle", "--id", incident_id, "--verify")
    bundle = recipient / "session.fnbundle"
    shutil.copyfile(project / exported["bundle_path"], bundle)
    replay = invoke(
        "incident", "replay", "--bundle", bundle, "--execute", "--require-policy-equivalence",
        "--trusted-public-key", run_key, "--trusted-run-public-key", run_key,
        "--trusted-runtime-public-key", root, cwd=recipient, owner=recipient,
    )
    assert replay["replay_kind"] == "native_reexecution"
    assert replay["execution_result"]["matched"] and replay["execution_result"]["host_effects_match"]
    assert replay["execution_result"]["divergences"] == []
    assert not (recipient / policy.name).exists()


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


@pytest.mark.parametrize("ext,external,internal", [
    ("cjs", "node-addons", "module-sync"),
    ("mjs", "module-sync", "node-addons"),
])
def test_conditional_package_capture_execution_and_replay(
    native_project, tmp_path, ext, external, internal,
):
    operator, _, invoke = native_project
    # An initialized root always requires captured sources. Use a separate
    # guest package for the disk loader before its first receipt is written.
    project = operator / "shop"
    package = project / "node_modules/price-book"
    package.mkdir(parents=True)
    entry = project / f"invoice.{ext}"
    if ext == "cjs":
        load = "const base = require('price-book'); const tax = require('#tax');"
        export = "module.exports = "
    else:
        load = "import base from 'price-book'; import tax from '#tax';"
        export = "export default "
    entry.write_text(load + "\nconsole.log(base + tax);\n")
    (project / "package.json").write_text(json.dumps({
        "imports": {"#tax": {internal: f"./tax.{ext}", "default": f"./reduced.{ext}"}},
    }))
    manifest = package / "package.json"
    manifest.write_text(json.dumps({
        "exports": {external: f"./unit.{ext}", "default": f"./old.{ext}"},
    }))
    for path, value in [(package / "unit", 120), (package / "old", 10),
                        (project / "tax", 6), (project / "reduced", 1)]:
        path.with_suffix("." + ext).write_text(f"{export}{value};\n")

    capsule = tmp_path / "invoice.capsule"
    graph = invoke("verify", "source-graph", project.name, entry.name, "--write-source-capsule", capsule)
    assert graph.pop("capsule_closure_verified") is True
    assert Path(graph.pop("capsule_path")) == capsule
    raw = capsule.read_bytes()
    digest = "sha256:" + hashlib.sha256(
        b"franken-node/module-source-capsule/v1\0" + len(raw).to_bytes(8, "little") + raw
    ).hexdigest()
    assert graph.pop("capsule_digest") == digest
    assert {
        edge["specifier"]: (edge["target"]["path"], edge["mappings"][0]["selection"]["branch"])
        for edge in graph["edges"]
    } == {
        "price-book": (f"node_modules/price-book/unit.{ext}", [{"kind": "condition", "value": external}]),
        "#tax": (f"tax.{ext}", [{"kind": "condition", "value": internal}]),
    }

    options = (
        entry.relative_to(operator), "--config", "franken_node.toml",
        "--policy", "balanced", "--runtime", "franken-engine",
    )
    frozen = ("--frozen-modules", "--frozen-module-graph-hash", graph["input_hash"])
    for mode in [(), frozen]:
        run = invoke(
            "run", *options, *mode,
            config={"FRANKEN_NODE_RUNTIME_FROZEN_MODULES": str(bool(mode)).lower()},
        )
        assert run["dispatch"]["used_fallback_runtime"] is False
        assert run["dispatch"]["captured_output"]["stdout"] == "126\n"
        if mode:
            assert run["receipt"]["native_module_graph"]["graph_input_hash"] == graph["input_hash"]
        else:
            assert run["receipt"].get("native_module_graph") is None

    # Moving default ahead of a built-in changes the live winner. The
    # operator's old pin must still reproduce its original selection offline.
    manifest.write_text(json.dumps({
        "exports": {"default": f"./old.{ext}", external: f"./unit.{ext}"},
    }))
    denied = invoke("run", *options, *frozen, expected=False)
    assert "ERR_MODULE_REGISTRY_PIN_MISMATCH" in json.dumps(denied)
    changed = invoke("run", *options, "--frozen-modules")
    assert changed["dispatch"]["captured_output"]["stdout"] == "16\n"
    replay = invoke(
        "verify", "source-graph", "--replay-source-capsule", capsule,
        "--expected-capsule-hash", digest,
    )
    assert replay == graph


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
def test_async_storage_keeps_invoice_scopes_across_shared_settlement(native_project, tmp_path, ext):
    operator, _, invoke = native_project
    project = operator / "orders"
    project.mkdir()
    (project / "package.json").write_text('{"name":"orders"}\n')
    entry = project / f"invoice.{ext}"
    if ext == "cjs":
        load = (
            "const {AsyncLocalStorage: A} = require('async_hooks'); "
            "const {channel: channelFor} = require('node:diagnostics_channel');"
        )
    else:
        load = (
            "import {AsyncLocalStorage as A} from 'node:async_hooks'; "
            "import {channel as channelFor} from 'diagnostics_channel';"
        )
    entry.write_text(load + """
        const scope = new A({defaultValue:'root'});
        const events = [];
        const channel = channelFor('orders');
        channel.bindStore(scope, message => message.invoice);
        let release;
        const open = new Promise(resolve => { release = resolve; });
        function note(step) { events.push(step + ':' + scope.getStore()); }
        open.then(note);
        channel.runStores({invoice: 'north'}, () => {
            open.then(note);
            queueMicrotask(() => note('queued'));
        });
        scope.run('south', async () => {
            await open;
            note('await');
            try { scope.exit(() => { throw 'cancel'; }); }
            catch (reason) { note(reason); }
        });
        scope.run('other', () => release('settled'));
        open.then(() => {
            note('done');
            console.log(events.join('|'));
        });
    """)
    # Builtins remain runtime-required edges. Explicit capsule export asks
    # the native resolver to verify both terminal providers before freezing.
    graph = invoke(
        "verify", "source-graph", project.name, entry.name,
        "--write-source-capsule", tmp_path / "orders.capsule",
    )
    assert graph["capsule_closure_verified"] is True
    assert graph["fully_resolved"] is False
    assert sorted((edge["specifier"].removeprefix("node:"), edge["state"]) for edge in graph["edges"]) == [
        ("async_hooks", "runtime_required"), ("diagnostics_channel", "runtime_required"),
    ]
    frozen = ("--frozen-modules", "--frozen-module-graph-hash", graph["input_hash"])
    for mode in [(), frozen]:
        run = invoke(
            "run", entry.relative_to(operator), "--config", "franken_node.toml",
            "--runtime", "franken-engine", "--policy", "balanced", *mode,
            config={"FRANKEN_NODE_RUNTIME_FROZEN_MODULES": str(bool(mode)).lower()},
        )
        dispatch = run["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"]["stdout"] == (
            "queued:north|settled:root|settled:north|await:south|cancel:south|done:root\n"
        )
        receipt = json.loads(Path(run["receipt_path"]).read_bytes())
        assert receipt == run["receipt"]
        assert receipt["exit_code"] == 0
        if mode:
            assert receipt["native_module_graph"]["graph_input_hash"] == graph["input_hash"]
        else:
            assert receipt.get("native_module_graph") is None


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
@pytest.mark.parametrize("frozen", [False, True], ids=["disk", "frozen"])
def test_process_module_scheduling_and_shape_permissions(native_project, ext, frozen):
    operator, _, invoke = native_project
    if ext == "cjs":
        load = "const proc = require('process'); const tick = require('node:process').nextTick;"
    else:
        load = "import proc, { nextTick as tick } from 'node:process';"

    def run(name, body, allow=False, denied=None):
        # A fresh package per invocation keeps the live loader distinct from
        # the automatic capture required once operator files exist in a root.
        guest = operator / name
        guest.mkdir()
        (guest / "package.json").write_text(json.dumps({"name": name}))
        entry = guest / f"report.{ext}"
        entry.write_text(load + "\n" + body + "\n")
        report = invoke(
            "run", entry.relative_to(operator), "--config", "franken_node.toml",
            "--runtime", "franken-engine", "--policy", "balanced", "--", "north", "retail",
            expected=denied is None,
            config={
                "FRANKEN_NODE_RUNTIME_FROZEN_MODULES": str(frozen).lower(),
                "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": str(allow).lower(),
                "FRANKEN_PROCESS_TEST_VALUE": "operator-only",
            },
        )
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        receipt = report["receipt"]
        assert receipt["process_shape_read_allowed"] is allow
        assert dispatch["invocation_settings"]["process_shape_read_allowed"] is allow
        assert json.loads(Path(report["receipt_path"]).read_bytes()) == receipt
        if denied is None:
            assert receipt["exit_code"] == 0
            assert bool(receipt.get("native_module_graph")) is frozen
        else:
            # A typed failure retains the invocation grant, with no
            # completed engine decision or successful graph attribution.
            assert receipt["exit_code"] == 1
            assert dispatch.get("engine_decision") is None
            assert receipt.get("native_module_graph") is None
            assert denied in report["error"]
            assert denied in receipt["execution_failure"]
        return dispatch["captured_output"]["stdout"]

    output = run("scheduling", """
        console.log(proc.nextTick === tick, typeof proc.env, typeof proc.exit, typeof proc.kill);
        tick((price) => {
            console.log(price + 3);
            proc.nextTick(() => console.log('nested'));
        }, 39);
        tick(() => console.log('second'));
        console.log('sync');
    """)
    # Importing the module exposes the guest environment object and exit
    # function. Neither the import nor an argv grant permits a named read.
    assert output == "true object function undefined\nsync\n42\nsecond\nnested\n"
    for grant in (False, True):
        assert run(
            f"env-{grant}", "console.log(proc.env.FRANKEN_PROCESS_TEST_VALUE);",
            allow=grant, denied="capability denied: env_read",
        ) == ""
    assert run("guest-exit", """
        proc.on('exit', code => console.log('exit', code));
        proc.nextTick(() => console.log('queued'));
        proc.exit(0);
        console.log('unreachable');
    """) == "exit 0\n"
    access = """
        const args = proc.argv.slice(2);
        const flags = proc.execArgv;
        console.log(args.join(','), Array.isArray(flags), flags.length, flags === proc.execArgv);
        flags.push('--guest');
        console.log(proc.execArgv.join(','), proc.argv.slice(2).join(','));
    """
    assert run("denied", access, denied="builtin:UtilProcessArgv") == ""
    assert run(
        "denied-flags", "console.log(proc.execArgv);", denied="builtin:UtilProcessExecArgv",
    ) == ""
    assert run("granted", access, allow=True) == "north,retail true 0 true\n--guest north,retail\n"


def test_native_cli_disconnected_input_and_argument_replay(native_project, tmp_path):
    project, _, invoke = native_project
    entry = project / "parse.cjs"
    (project / "options.cjs").write_text("""
        function parseFile(arg = process.argv[2]) {
            return { file: arg, input: process.stdin };
        }
        module.exports = parseFile;
    """)
    entry.write_text("""
        const options = require('./options.cjs')();
        const input = options.input;
        input.resume();
        input.on('data', () => console.log('unexpected data'));
        input.on('end', () => console.log('end', input === process.stdin, input.readableEnded));
        console.log(options.file, input.readableObjectMode, typeof input.fd);
    """)
    command = ("run", entry.name, "--frozen-modules", "--runtime", "franken-engine",
               "--policy", "balanced")
    guest = ("--", "invoice ledger.json")
    denied = invoke(*command, *guest, expected=False)
    assert denied["receipt"]["process_shape_read_allowed"] is False
    assert denied["dispatch"]["captured_output"]["stdout"] == ""
    assert "process.shape_read" in denied["error"]
    report = invoke(
        *command, "--capture-replay", *guest, stdin="private operator input\n",
        config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"},
    )
    dispatch = report["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["captured_output"]["stdout"] == (
        "invoice ledger.json false undefined\nend true true\n"
    )
    assert report["receipt"]["process_shape_read_allowed"] is True
    assert report["receipt"] == json.loads(Path(report["receipt_path"]).read_bytes())
    assert not dispatch["host_effect_ledger"]["entries"]
    check_argument_replay(native_project, tmp_path, report)


def test_readme_range_batch_uses_one_budget_and_replays_public_arguments(native_project, tmp_path):
    project, _, invoke = native_project
    section = (ROOT / "README.md").read_text().split(
        "### Processing a batch in one supervised run\n", 1
    )[1].split("\n### ", 1)[0]
    source = section.split("```js\n", 1)[1].split("```", 1)[0]
    entry = project / "ranges.cjs"
    entry.write_text(source)
    command = ("run", entry.name, "--policy", "balanced", "--frozen-modules")
    grant = {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    argument = section.split("-- '", 1)[1].split("'", 1)[0]

    denied = invoke(*command, "--", argument, expected=False)
    assert denied["receipt"]["process_shape_read_allowed"] is False
    assert denied["dispatch"]["captured_output"]["stdout"] == ""
    assert "process.shape_read" in denied["error"]
    for data, answer in [("[]", "[]"), ("[[0,0,1],[1999999,2000000,7]]", "[0,1]")]:
        assert invoke(*command, "--console-only", "--", data, config=grant,
                      output="stdout") == answer + "\n"
    for data in ("[[0,2,7],[1,2,0]]", "[[0,1.5,2]]", json.dumps([[0, 1, 1]] * 33)):
        failed = invoke(*command, "--", data, config=grant, expected=False)
        assert "RangeError" in failed["error"]
        assert failed["dispatch"]["captured_output"]["stdout"] == ""

    # Check the whole answer independently, including order and exclusive ends.
    def prefix(stop):
        return stop * (stop - 1) * (2 * stop - 1) // 6

    sums = [(prefix(b) - prefix(a)) % m for a, b, m in json.loads(argument)]
    assert sums == [543, 1284, 180]
    limited = grant | {"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": "10000000"}
    for item, total in zip(json.loads(argument), sums, strict=True):
        single = invoke(*command, "--", json.dumps([item]), config=limited)
        assert single["dispatch"]["captured_output"]["stdout"] == f"[{total}]\n"
    exhausted = invoke(*command, "--", argument, config=limited, expected=False)
    assert "instruction budget" in exhausted["error"].lower()
    assert exhausted["dispatch"]["captured_output"]["stdout"] == ""

    report = invoke(*command, "--capture-replay", "--", argument, config=grant)
    dispatch = report["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["captured_output"]["stdout"] == json.dumps(sums, separators=(",", ":")) + "\n"
    assert report["receipt"]["process_shape_read_allowed"] is True
    assert report["receipt"] == json.loads(Path(report["receipt_path"]).read_bytes())
    assert not dispatch["host_effect_ledger"]["entries"]
    check_argument_replay(native_project, tmp_path, report)


def test_public_loop_with_file_data_preserves_effect_budget_and_replay(native_project, tmp_path):
    project, _, invoke = native_project
    data = project / "input.txt"
    entry = project / "series.cjs"
    entry.write_text("""
        const seed = Number(require('node:fs').readFileSync('input.txt', 'utf8'));
        function series(initial) {
            let value = initial;
            for (let i = 0; i < 25000; ++i) value = (value * 37 + i * i) % 777037;
            return value;
        }
        console.log(series(seed), series(3));
    """)

    def series(value):
        for i in range(25000):
            value = (value * 37 + i * i) % 777037
        return value

    command = ("run", entry.name, "--runtime", "franken-engine", "--frozen-modules")

    def run(seed, *args):
        data.write_text(str(seed))
        report = invoke(*command, *args)
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"]["stdout"] == f"{series(seed)} {series(3)}\n"
        effect, = dispatch["host_effect_ledger"]["entries"]
        read = effect["receipt"]
        assert read["effect_kind"] == "fs_read"
        assert read["policy_outcome"]["outcome"] == "allowed"
        return report, read["result_hash"], dispatch["engine_decision"]["instructions_executed"]

    first, original, ticks = run(11, "--capture-replay")
    second, changed, repeated = run(19)
    assert first["receipt"]["receipt_id"] != second["receipt"]["receipt_id"]
    assert original != changed
    assert ticks == repeated and ticks > 50000
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 4)})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    assert limited["dispatch"]["host_effect_ledger"]["effect_count"] == 1
    capture = invoke("incident", "capture", "--from-run", first["receipt"]["receipt_id"])
    assert capture["effect_count"] == 1
    check_captured_run(native_project, tmp_path, capture, first["dispatch"])


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
def test_module_loops_share_fuel_and_replay(native_project, tmp_path, ext):
    project, _, invoke = native_project
    library = project / f"series.{ext}"
    entry = project / f"app.{ext}"
    setup = """
        let total = 0;
        for (let i = 0; i < 40000; ++i) total = (total + i * i) % 1000003;
        function sum(start, stop) {
            let value = 0;
            for (let i = start; i < stop; ++i) value = (value + i * i) % 1000003;
            return value;
        }
    """
    if ext == "cjs":
        library.write_text(setup + "module.exports = {total, sum};\n")
        load = "const a = require('./series.cjs'); const b = require('./series.cjs');"
    else:
        library.write_text(setup + "export {total, sum};\n")
        load = "import * as a from './series.mjs'; import * as b from './series.mjs';"
    entry.write_text(load + "\nconsole.log(a === b, a.total, b.sum(40000, 80000));\n")
    command = ("run", entry.name, "--policy", "balanced", "--frozen-modules")
    report = invoke(*command, "--capture-replay")
    dispatch = report["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    expected = [sum(i * i for i in range(start, start + 40000)) % 1000003
                for start in (0, 40000)]
    assert dispatch["captured_output"]["stdout"] == f"true {expected[0]} {expected[1]}\n"
    decision = dispatch["engine_decision"]
    assert decision["frozen_modules"] == report["receipt"]["native_module_graph"]
    ticks = decision["instructions_executed"]
    assert ticks > 80000
    # Equal-sized loops span initialization and the subsequent exported call.
    # Neither a fresh budget on import nor free iterations may reach the log.
    for cut in (ticks // 4, 3 * ticks // 4):
        limited = invoke(*command, expected=False,
                         config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(cut)})
        assert "instruction budget" in limited["error"].lower()
        assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
def test_method_reads_recheck_live_slots_and_replay(native_project, tmp_path, ext):
    project, _, invoke = native_project
    library = project / f"cursor.{ext}"
    entry = project / f"scan.{ext}"
    library.write_text("""
        function position() { return this.pos; }
    """ + ("module.exports = position;" if ext == "cjs" else "export default position;"))
    load = ("const position = require('./cursor.cjs');" if ext == "cjs"
            else "import position from './cursor.mjs';")
    entry.write_text(load + """
        const left = {source: 'left', pos: 3, position};
        const right = {pos: 5, source: 'right', position};
        const answers = [];
        for (let i = 0; i < 8; i++) {
            const cursor = i % 2 ? right : left;
            answers.push(cursor.position());
            cursor.pos += 2;
        }
        let hits = 0;
        Object.defineProperty(left, 'pos', {
            configurable: true, get() { ++hits; return 41; }
        });
        answers.push(left.position());
        delete left.pos;
        Object.setPrototypeOf(left, {pos: 17});
        answers.push(left.position());
        left.pos = 29;
        answers.push(left.position());
        console.log(answers.join(','), hits);
    """)
    command = ("run", entry.name, "--policy", "balanced", "--frozen-modules")
    report = invoke(*command, "--capture-replay")
    dispatch = report["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["captured_output"]["stdout"] == "3,5,5,7,7,9,9,11,41,17,29 1\n"
    ticks = dispatch["engine_decision"]["instructions_executed"]
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 2)})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


@pytest.fixture
def link_commonjs():
    parser = os.environ.get("FRANKEN_NODE_ACORN_JS")
    if not parser:
        pytest.skip("set FRANKEN_NODE_ACORN_JS to Acorn 8.17.0 dist/acorn.js")
    node = shutil.which("node")
    assert node, "the offline CommonJS linker needs Node"

    def link(entry, output, error=None, *, acorn=parser, calls=False, commands=False,
             inline=False, split=False, fold=False, tabulate=False):
        options = ["--calls"] if calls else []
        if commands:
            options.append("--commands")
        if inline:
            options.append("--inline-arithmetic")
        if split:
            options.append("--split-reductions")
        if fold:
            options.append("--fold-reductions")
        if tabulate:
            options.append("--tabulate")
        result = subprocess.run(
            [node, ROOT / "scripts/link_commonjs.cjs", *options, acorn, entry, output],
            capture_output=True, text=True, timeout=15,
        )
        if error is not None:
            assert result.returncode == 1 and not result.stdout
            assert error in result.stderr
            return
        assert result.returncode == 0 and not result.stderr, result.stderr
        manifest = json.loads(result.stdout)
        assert sha256(output) == manifest["sha256"]
        for item in manifest["inputs"]:
            assert item["sha256"] == sha256(entry.parent / item["name"])
        return manifest

    return link


def check_linked_numeric_run(native_project, tmp_path, built, expected):
    _, _, invoke = native_project
    command = ("run", built.name, "--runtime", "franken-engine", "--frozen-modules")
    report = invoke(*command, "--capture-replay")
    dispatch = report["dispatch"]
    assert dispatch["captured_output"] == {"stdout": expected, "stderr": ""}
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["host_effect_ledger"]["entries"] == []
    assert report["receipt"]["runtime_used"] == "franken_engine"
    receipt = Path(report["receipt_path"])
    try:
        saved = json.loads(receipt.read_bytes())
    except json.JSONDecodeError as error:
        pytest.fail(f"Invalid persisted receipt {receipt} for {built.name}: {error}")
    assert saved == report["receipt"]
    ticks = dispatch["engine_decision"]["instructions_executed"]
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 2)})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)
    return ticks


def test_linked_fold_native_budget_and_replay(native_project, tmp_path, link_commonjs):
    project, _, _ = native_project
    entry = project / "score.cjs"
    section = (ROOT / "README.md").read_text().split(
        "#### Skipping iterations in exact integer reductions\n", 1
    )[1].split("#### ", 1)[0]
    entry.write_text(section.split("```js\n", 1)[1].split("```", 1)[0])
    built = project / "fast-score.cjs"
    assert link_commonjs(entry, built, fold=True)["folded"] == 1
    expected = subprocess.check_output(["node", entry], text=True, timeout=15)
    assert expected == "623625\n" and "# " + expected in section
    ticks = check_linked_numeric_run(native_project, tmp_path, built, expected)
    assert 0 < ticks < 5_000


def test_linked_fold_dynamic_coefficients_and_plain_sums(native_project, link_commonjs):
    project, _, invoke = native_project
    source = project / "steps.cjs"
    source.write_text("""
        const n = +process.argv[2], k = +process.argv[3], m = +process.argv[4];
        let out = +process.argv[5];
        for (let j=0; j<n; j++) out = ((out + 1) * k + (j+2)*(3+j)) % m;
        let squares = 3;
        for (let i=0; i<n; ++i) squares += (1+i)*(i+1);
        let linear = 0;
        for (let i=0; i<n; ++i) linear = i*k + linear;
        console.log(out, squares, linear);
    """)
    built = project / "jobs.cjs"
    assert link_commonjs(source, built, commands=True, fold=True)["folded"] == 3
    jobs = [(0, 0, 1, 21), (1, 9, 7, 12), (2, 0, 1, 7), (15, 8, 41, 722),
            (16, 2, 17, 100), (17, 12, 12, 34), (413, 5, 33554433, 99),
            (65537, 7, 33554432, 113), (3331, 33554431, 33554432, 113)]
    expected = []
    for n, k, m, seed in jobs:
        value = seed
        for j in range(n):
            value = ((value + 1) * k + (j+2)*(3+j)) % m
        squares = 3 + n*(n+1)*(2*n+1)//6
        expected.append(f"{value} {squares} {n*(n-1)*k//2}\n")
    arg = json.dumps([list(map(str, job)) for job in jobs])
    report = invoke("run", built.name, "--runtime", "franken-engine", "--frozen-modules",
                    "--", arg, config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"})
    assert not report["dispatch"]["used_fallback_runtime"]
    assert report["dispatch"]["captured_output"] == {"stdout": "".join(expected), "stderr": ""}
    assert report["dispatch"]["engine_decision"]["instructions_executed"] < 100_000

    # The last sum exceeds the safe integer range. The JS loop rounds on
    # individual additions, and even rounding the exact final sum differs.
    overflow = ["65537", "33554431", "33554432", "113"]
    reference = subprocess.check_output(["node", source, *overflow], text=True, timeout=10)
    assert float(reference.split()[-1]) != float(65537*65536*33554431//2)
    fallback = invoke("run", built.name, "--frozen-modules", "--", json.dumps([overflow]),
                      config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"})
    assert fallback["dispatch"]["captured_output"] == {"stdout": reference, "stderr": ""}
    assert fallback["dispatch"]["engine_decision"]["instructions_executed"] > 65537


def test_linked_fold_split_totals_and_periodic_replay(native_project, tmp_path, link_commonjs):
    project, _, _ = native_project
    readme = (ROOT / "README.md").read_text()
    sources = []
    for heading in ("Computing independent totals over one range", "Summing periodic samples"):
        section = readme.split("#### " + heading + "\n", 1)[1]
        sources.append(section.split("```js\n", 1)[1].split("```", 1)[0])
    entry, built = project / "combined.cjs", project / "folded.cjs"
    entry.write_text("\n".join(sources))
    manifest = link_commonjs(entry, built, split=True, fold=True)
    assert (manifest["split"], manifest["folded"]) == (2, 4)
    expected = subprocess.check_output(["node", entry], text=True, timeout=10)
    assert expected == "28670 348372\n686509 655114\n"
    ticks = check_linked_numeric_run(native_project, tmp_path, built, expected)
    assert 0 < ticks < 10_000


def test_linked_fold_split_guards_are_independent(native_project, link_commonjs):
    project, _, invoke = native_project
    source, built = project / "mixed.cjs", project / "partial.cjs"
    source.write_text("""
        function mix(length, factor, divisor) {
            const n = +length, k = +factor, m = +divisor;
            let a = 1, b = 7, c = 9;
            for (let i=0; i<n; ++i) {
                if (i%5===1) a = (k*a + (i+3)*i) % m;
                if (i%5===2) b += i*k;
                if (i%5===4) c += i/2;
            }
            console.log(a,b,c);
        }
        for (const n of [0,1,7,11,12,13,14,15,16,57.5,10241]) mix(n,7,7123);
        const weight=4503599627370497;
        let x=0, y=0;
        for (let i=0; i<29; ++i) {
            x += i*i;
            y += i*weight;
        }
        console.log(x,y);
        let p=1, q=3;
        for (let i=0; i<5; ++i) {
            p += i;
            q += p;
        }
        console.log(p,q);
    """)
    manifest = link_commonjs(source, built, split=True, fold=True)
    # The final loop cannot split. Its first update must not count as a fold.
    assert (manifest["split"], manifest["folded"]) == (2, 4)
    expected = subprocess.check_output(["node", source], text=True, timeout=10)
    assert subprocess.check_output(["node", built], text=True, timeout=10) == expected
    report = invoke("run", built.name, "--runtime", "franken-engine", "--frozen-modules")
    assert not report["dispatch"]["used_fallback_runtime"]
    assert report["dispatch"]["captured_output"] == {"stdout": expected, "stderr": ""}


def test_linked_fold_preserves_rounding_nonfinite_inputs_and_signs(native_project, link_commonjs):
    project, _, invoke = native_project
    source = project / "edge.cjs"
    source.write_text("""
        function calc(count, factor, divisor, seed) {
            const n = +count, k = +factor, m = +divisor;
            let a = +seed;
            for(let i=0;i<n;++i) a = (a*k + i*i) % m;
            let b = +seed;
            for(let i=0;i<n;++i) b += k*i;
            console.log(a, b, Object.is(b,-0));
        }
        calc(2.5, 1.5, 19, 3);
        calc(3, -11, 67, -1);
        calc(4, 3, 0, 2);
        calc(4, 3, 3.125, 1);
        calc(7, 0.1, 13, 1);
        calc(6, 2, 19, 9007199254740991);
        calc(6, 4503599627370497, 31, 2);
        calc(4, -0, 11, -0);
        calc(5, Infinity, 7003, 1);
        calc(NaN, 1, 3, 4);
    """)
    built = project / "checked.cjs"
    assert link_commonjs(source, built, fold=True)["folded"] == 2
    expected = subprocess.check_output(["node", source], text=True, timeout=10)
    assert subprocess.check_output(["node", built], text=True, timeout=10) == expected
    original, folded = [invoke("run", file.name, "--frozen-modules")["dispatch"]["captured_output"]
                        for file in (source, built)]
    assert folded == original == {"stdout": expected, "stderr": ""}


def test_linked_fold_declines_effects_and_nonpolynomial_updates(tmp_path, link_commonjs):
    source = tmp_path / "ordinary.cjs"
    source.write_text("""
        let hits = 0;
        const obj = { get value() { ++hits; return 3; }, valueOf(){ ++hits; return 2; } };
        let a = 1;
        for (let i=0; i<5; ++i) a += obj.value;
        let b = 1;
        for (let i=0; i<5; ++i) b = (b + i*obj) % 17;
        let c = 1;
        for (let i=0; i<5; ++i) c = (i*c + 1) % 17;
        let d = 1;
        for (let i=0; i<5; ++i) d = (d*d + 3) % 31;
        let e = 0;
        for (let i=0; i<5; ++i) e += i*i*i;
        let f = 1;
        for (let i=0; i<5; ++i) { f += i; ++hits; }
        let g = 1;
        for (let i=1; i<=5; ++i) g += i;
        let h = 1;
        for (let i=0; i<5; ++i) h = (h + i) % h;
        console.log(hits, a, b, c, d, e, f, g, h);
    """)
    built, plain = tmp_path / "checked.cjs", tmp_path / "plain.cjs"
    assert link_commonjs(source, built, fold=True)["folded"] == 0
    link_commonjs(source, plain)
    assert built.read_bytes() == plain.read_bytes()
    assert subprocess.check_output(["node", built], timeout=10).startswith(b"15 16 4 ")


def test_linked_tabulation_native_budget_and_replay(native_project, tmp_path, link_commonjs):
    project, _, _ = native_project
    entry = project / "routes.cjs"
    section = (ROOT / "README.md").read_text().split(
        "#### Computing overlapping subproblems once\n", 1
    )[1]
    entry.write_text(section.split("```js\n", 1)[1].split("```", 1)[0])
    built = project / "counted.cjs"
    assert link_commonjs(entry, built, tabulate=True)["tabulated"] == 1
    # Count by number of diagonal steps, independently of the row algorithm.
    expected = sum(math.comb(11, k) * math.comb(23 - k, 11) for k in range(12))
    assert expected == 103274625
    ticks = check_linked_numeric_run(native_project, tmp_path, built, f"{expected}\n")
    assert 156 < ticks < 100_000


def test_linked_tabulation_numeric_boundaries_and_fallback(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "range.cjs"
    entry.write_text("""
        const jumps = function walk(n) {
            if (n < 8) return n + 1;
            return (walk(n - 1) * 3 + walk(n - 8)) % 997;
        };
        const ways = x => (x <= 1 ? x : ways(x - 1) + ways(x - 2));
        const cost = function (x, y) {
            return y < 1 || x <= 0 ? x + y :
                (cost(x, y - 1) - cost(x - 1, y - 1) * 2 + x) % 97;
        };
        console.log(jumps(8), jumps(37), ways(32), cost(12, 9));
        console.log(ways(0), ways(-2), ways(0.5), typeof ways('1'), ways(1 / 2));
    """)
    built = project / "linear.cjs"
    assert link_commonjs(entry, built, tabulate=True, inline=True, split=True)["tabulated"] == 3
    report = invoke("run", built.name, "--runtime", "franken-engine")
    jumps = list(range(1, 9))
    for i in range(8, 38):
        jumps.append((3 * jumps[i-1] + jumps[i-8]) % 997)

    def cost(x, y):
        if y == 0 or x == 0:
            return x + y
        return int(math.fmod(cost(x, y-1) - 2 * cost(x-1, y-1) + x, 97))

    expected = f"25 {jumps[37]} 2178309 {cost(12, 9)}\n0 -2 0.5 string 0.5\n"
    assert report["dispatch"]["captured_output"]["stdout"] == expected
    assert subprocess.check_output(["node", built], text=True, timeout=10) == expected


def test_linked_tabulation_rejects_effects_and_unproved_steps(tmp_path, link_commonjs):
    entry = tmp_path / "unsafe-steps.cjs"
    entry.write_text("""
        let hits = 0;
        const getter = {get x() { hits++; return 3; }};
        const f = n => n < 2 ? getter.x : f(n-1) + f(n-2);
        const g = n => n < 2 ? 1 : g(n-1) + g(n-3);
        const h = n => n < 2 ? 1 : h(n-1) + h(n);
        const a = n => n < 2 ? hits : a(n-1) + a(n-2);
        const b = n => n < 2 ? 1 : b(n-1) + f(n-2);
        const c = n => n < 2 ? 1 : c(n-1) + c(n-1);
        const d = n => n < 2 ? 1 : d(n-1) + d(n-2, hits++);
        const e = (x,y) => x < 1 || x < 2 ? 1 : e(x-1,y) + e(x,y-1);
        const p = (x,y) => x < 1 || y < 1 ? 1 : p(y-1,x) + p(x,y-1);
        const q = q => q < 2 ? 1 : q(q-1) + q(q-2);
        const r = (n,k) => n < 2 ? k : r(n-1,k) + r(n-2,k-1);
        const s = (n,k,m) => n < 2 ? m : s(n-1,k,m) + s(n-2,m,k);
        const z = x => y => x+y;
        let mutable = n => n < 2 ? 1 : mutable(n-1) + mutable(n-2);
        function bound(n) { return n < 2 ? 1 : bound(n-1) + bound(n-2); }
        function change() { bound = () => 99; }
        function alias(n) { return n < 2 ? 1 : alias(n-1) + alias(n-2); }
        const old = alias;
        console.log(f(4), hits, z(3)(4));
    """)
    built = tmp_path / "linked.cjs"
    plain = tmp_path / "plain.cjs"
    assert link_commonjs(entry, built, tabulate=True)["tabulated"] == 0
    assert "tabulated" not in link_commonjs(entry, plain)
    assert built.read_bytes() == plain.read_bytes()
    assert subprocess.check_output(["node", built], timeout=10) == b"15 5 7\n"


def test_linked_tabulation_does_not_consult_inherited_slots(tmp_path, link_commonjs):
    entry = tmp_path / "slots.cjs"
    entry.write_text("""
        const routes = (x,y) => x === 0 || y === 0 ? 1 :
            routes(x-1,y) + routes(x,y-1);
        let hits = 0;
        Object.defineProperty(Array.prototype, "117", {
            get() { ++hits; return 13; }, set(v) { ++hits; },
        });
        const value = routes(2, 120);
        console.log(value, hits);
    """)
    built = tmp_path / "slots-built.cjs"
    assert link_commonjs(entry, built, tabulate=True)["tabulated"] == 1
    expected = f"{math.comb(122, 2)} 0\n"
    for path in (entry, built):
        assert subprocess.check_output(["node", path], text=True, timeout=10) == expected


def test_linked_tabulation_declarations_boundaries_and_calls(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "jobs.cjs"
    entry.write_text("""
        function price(n) {
            if (n <= 1) return n;
            return (price(n-1) + price(n-2)) % 127;
        }
        module.exports = function paths(n, m) {
            if (m === 0 || n === 0) return 1;
            return (paths(n-1,m) + paths(n,m-1)) % 65521;
        };
        console.log(price(4095), module.exports(127, 127));
    """)
    built = project / "dense.cjs"
    assert link_commonjs(entry, built, tabulate=True)["tabulated"] == 2
    a, b = 0, 1
    for _ in range(4095):
        a, b = b, (a + b) % 127
    expected = f"{a} {math.comb(254, 127) % 65521}\n"
    report = invoke("run", built.name, "--runtime", "franken-engine")
    assert report["dispatch"]["captured_output"]["stdout"] == expected

    entry = project / "coercion.cjs"
    entry.write_text("""
        const ways = n => n < 2 ? n : ways(n-1) + ways(n-2);
        let calls = 0;
        const x = {valueOf() { calls++; return 0; }};
        console.log(ways(x) === x, calls, Object.is(ways(-0), -0), ways(1n) === 1n);
        module.exports = ways;
    """)
    out = project / "queue.cjs"
    assert link_commonjs(entry, out, tabulate=True, calls=True)["tabulated"] == 1
    assert subprocess.check_output(["node", out, "[0,1,7,30]"], timeout=10) == (
        b'true 1 true true\n{"calls":[0,1,13,832040]}\n'
    )


def test_linked_tabulation_preserves_parameters_per_call(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "fees.cjs"
    entry.write_text("""
        const fee = (n, rate, fixed, divisor) => n < 2 ? fixed :
            (fee(n-1,rate,fixed,divisor) * rate + fee(n-2,rate,fixed,divisor)) % divisor;
        const paths = (x,y,w) => x === 0 || y === 0 ? 1 :
            paths(x-1,y,w) + paths(x,y-1,w) + w*paths(x-1,y-1,w);
        let hits = 0;
        const observed = {valueOf() { ++hits; return 2; }};
        console.log(fee(35,3,7,1009), fee(35,2,9,73), paths(9,8,2), paths(9,8,0));
        console.log(fee(5,observed,1,1009), hits);
    """)
    built = project / "fees-built.cjs"
    assert link_commonjs(entry, built, tabulate=True)["tabulated"] == 2
    report = invoke("run", built.name, "--runtime", "franken-engine")

    def fee(rate, fixed, divisor):
        a = b = fixed
        for _ in range(34):
            a, b = b, (b * rate + a) % divisor
        return b

    weighted = sum(math.comb(9, k) * math.comb(8, k) * 3**k for k in range(9))
    expected = f"{fee(3, 7, 1009)} {fee(2, 9, 73)} {weighted} {math.comb(17, 8)}\n41 7\n"
    assert report["dispatch"]["captured_output"]["stdout"] == expected


def test_linked_periodic_native_budget_and_replay(native_project, tmp_path, link_commonjs):
    project, _, _ = native_project
    entry = project / "samples.cjs"
    section = (ROOT / "README.md").read_text().split("#### Summing periodic samples\n", 1)[1]
    entry.write_text(section.split("```js\n", 1)[1].split("```", 1)[0])
    built = project / "sums.cjs"
    assert link_commonjs(entry, built, split=True)["split"] == 1
    even = (7 + sum(i*i for i in range(0, 100001, 2))) % 1000003
    odd = (11 + sum(i*i for i in range(1, 100001, 2))) % 700001
    assert f"# {even} {odd}\n" in section.split("####", 1)[0]
    ticks = check_linked_numeric_run(native_project, tmp_path, built, f"{even} {odd}\n")
    assert ticks > 100001


def test_linked_periodic_sparse_and_incomplete_groups(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "groups.cjs"
    entry.write_text("""
        function visit(size) {
            const n = +size;
            let a=3, b=4;
            for(let i=0;i<n;++i) {
                if (i%5===4) { a = (a * 3 + i*i) % 97; }
                if (i%5===1) b -= i;
            }
            let c=1, d=2, e=3;
            for(let j=0;j<n;j++)
                if (j%3===2) c *= 2;
                else if (j%3===0) { d += j; }
                else e = (e + j*(j+1)) % 127;
            let f = 5;
            for(let i=0;i<n;++i) if(i%11===7) f += i;
            console.log(a,b,c,d,e,f);
        }
        visit(-1); visit(0); visit(1); visit(2); visit(2.5);
        visit(4); visit(5); visit(6); visit(9.25); visit(23); visit('34');
    """)
    built = project / "groups-built.cjs"
    assert link_commonjs(entry, built, split=True, inline=True, tabulate=True)["split"] == 3
    expected = []
    for n in (-1, 0, 1, 2, 2.5, 4, 5, 6, 9.25, 23, 34):
        a, b, c, d, e, f = 3, 4, 1, 2, 3, 5
        for i in range(math.ceil(n)):
            if i % 5 == 4:
                a = (a * 3 + i*i) % 97
            if i % 5 == 1:
                b -= i
            if i % 3 == 2:
                c *= 2
            elif i % 3 == 0:
                d += i
            else:
                e = (e + i*(i+1)) % 127
            if i % 11 == 7:
                f += i
        expected.append(f"{a} {b} {c} {d} {e} {f}\n")
    for path in (entry, built):
        assert subprocess.check_output(["node", path], text=True, timeout=10) == "".join(expected)
        report = invoke("run", path.name, "--runtime", "franken-engine")
        assert report["dispatch"]["captured_output"]["stdout"] == "".join(expected)


def test_linked_periodic_weighted_totals_keep_order_and_captures(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "weighted.cjs"
    entry.write_text("""
        function scores(length, scale, divisor) {
            const n = +length, weight = +scale, m = +divisor;
            let a=7, b=2, c=17, d=3;
            for(let i=0; i<n; ++i) {
                if (i%4===2) c = (weight*c + (i+3)*i) % m;
                else if (i%4===1) b = (7*b + (i+1)*i) % 700601;
                else if (i%4===3) d = (2*d + i*i) % 700003;
                else a = (3*a + i*i) % 1000003;
            }
            console.log(a,b,c,d);
        }
        scores(20483, 5, 700001);
        scores(31111, 6, 11237);
    """)
    built = project / "scores.cjs"
    assert link_commonjs(entry, built, split=True)["split"] == 1
    expected = []
    for n, weight, m in [(20483, 5, 700001), (31111, 6, 11237)]:
        totals = [7, 2, 17, 3]
        for r, (factor, bias, divisor) in enumerate([
            (3, 0, 1000003), (7, 1, 700601), (weight, 3, m), (2, 0, 700003),
        ]):
            for i in range(r, n, 4):
                totals[r] = (factor * totals[r] + (i + bias) * i) % divisor
        expected.append(" ".join(map(str, totals)) + "\n")
    counts = []
    for path in (entry, built):
        report = invoke("run", path.name, "--runtime", "franken-engine", "--frozen-modules")
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"] == {"stdout": "".join(expected), "stderr": ""}
        counts.append(dispatch["engine_decision"]["instructions_executed"])
    assert 0 < counts[1] < counts[0]


def test_linked_periodic_declines_ambiguous_or_observable_steps(tmp_path, link_commonjs):
    entry = tmp_path / "unsafe-steps.cjs"
    entry.write_text("""
        const n = 8;
        let a=0, b=1;
        for(let i=0;i<n;++i) { if(i%3===0) a+=i; else b+=i; }
        let c=0, d=1;
        for(let i=0;i<n;++i) { if(i%2===0) c+=i; else d+=c; }
        let e=0, f=1;
        for(let i=0;i<n;++i) { if(i%3===0) e+=i; if(i%2===1) f+=i; }
        let g=0, h=1;
        for(let i=0;i<n;++i) { if(i%2===0) g+=i; if(i%2===0) h+=i; }
        let hits=0;
        const obj = {valueOf(){ ++hits; return 3; }};
        let j=0;
        for(let i=0;i<n;++i) if(i%2===0) j+=obj;
        let k=0;
        for(let i=1;i<n;++i) if(i%2===0) k+=i;
        let m=0;
        for(let i=0;i<=n;++i) if(i%2===0) m+=i;
        let p=0;
        for(let i=0;i<n;++i) if(i%2===2) p+=i;
        let q=0;
        for(let i=0;i<n;++i) if(i%2===1) { q+=i; ++hits; }
        console.log(a,b,c,d,e,f,g,h,hits,j,k,m,p,q);
    """)
    built, plain = tmp_path / "built.cjs", tmp_path / "plain.cjs"
    assert link_commonjs(entry, built, split=True)["split"] == 0
    link_commonjs(entry, plain)
    assert built.read_bytes() == plain.read_bytes()
    assert subprocess.check_output(["node", built], timeout=10) == (
        b"9 20 12 21 9 17 12 13 8 12 12 20 0 16\n"
    )


def test_linked_periodic_preserves_rounding_and_counter_scope(tmp_path, link_commonjs):
    entry = tmp_path / "numeric.cjs"
    entry.write_text("""
        const n = 9;
        const bias = 9007199254740992;
        let i = 12;
        let a = 0, b = -1, c = 1, d = 0;
        for (let i=0; i<n; ++i) {
            if (i%4===2) a += (bias + i / 2) - bias;
            else if (i%4===0) b *= i;
            else if (i%4===1) c /= i - 1;
            else d += (i /* 🍐 */ + 1) * (i - 1);
        }
        console.log(a, Object.is(b, -0), c, d, i);
    """)
    built = tmp_path / "numeric-built.cjs"
    assert link_commonjs(entry, built, split=True)["split"] == 1
    for path in (entry, built):
        assert subprocess.check_output(["node", path], timeout=10) == b"4 true Infinity 56 12\n"


def test_linked_split_reductions_native_budget_and_replay(native_project, tmp_path, link_commonjs):
    project, _, invoke = native_project
    entry = project / "metrics.cjs"
    section = (ROOT / "README.md").read_text().split(
        "#### Computing independent totals over one range\n", 1
    )[1]
    entry.write_text(section.split("```js\n", 1)[1].split("```", 1)[0])
    built = project / "separate.cjs"
    assert link_commonjs(entry, built, split=True)["split"] == 1
    counts = []
    for path in (entry, built):
        command = ("run", path.name, "--runtime", "franken-engine", "--frozen-modules")
        report = invoke(*command, "--capture-replay")
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["host_effect_ledger"]["entries"] == []
        a, b = 1, 2
        for i in range(75000):
            a = (37 * a + i) % 100003
            b = (5 * b + i * i) % 777037
        assert dispatch["captured_output"]["stdout"] == f"{a} {b}\n"
        counts.append(dispatch["engine_decision"]["instructions_executed"])
    assert counts[1] > counts[0] > 75000
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(counts[0])})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


def test_linked_split_reductions_preserve_numeric_order_and_reject_dependencies(
    tmp_path, link_commonjs,
):
    source = tmp_path / "main.cjs"
    source.write_text("""
        // 🍐 Repeated headers preserve lexical scope and source offsets.
        const n = 4;
        let a = 0;
        let b = -1;
        let c = 1, d = 3;
        for (let i=n; i>=0; --i) {
            a += i
            b *= i
            c = (c + i*i) % 7
            d /= 2
        }
        console.log(a, Object.is(b, -0), c, d);
        let x=0, y=0;
        for (let i=0; i<n; ++i) { x += i; y += x; }
        let s=1, t=2;
        for (let i=0; i<n; i++) { s += t; t += i; }
        let hits=0;
        const hazard={valueOf(){ ++hits; return 3; }};
        let p=1, q=+(p=hazard);
        for (let i=0; i<n; i++) { p += i; q += i; }
        let r=0, u=1;
        for (let i=0; i<n; ++i) { r += +hazard; u += i; }
        let f=0, g=1;
        for (let i=0; i<n; ++i) { f += i; f += 1; }
        let e=0, h=1;
        for (let i=0; i<+hazard; ++i) { e += i; h += 2; }
        console.log(x,y,s,t,p,q,r,u,f,g,e,h,hits);
    """)
    out = tmp_path / "linked.cjs"
    untouched = tmp_path / "ordinary.cjs"
    assert "split" not in link_commonjs(source, untouched, inline=True)
    manifest = link_commonjs(source, out, inline=True, split=True)
    assert manifest["split"] == 1 and manifest["inlined"] == 0
    for path in (source, untouched, out):
        result = subprocess.run(["node", path], capture_output=True, text=True, check=True, timeout=10)
        assert result.stdout == "10 true 3 0.09375\n6 10 13 8 9 9 12 7 10 1 3 7 10\n"


def test_linked_arithmetic_native_limits_and_replay(native_project, tmp_path, link_commonjs):
    project, _, invoke = native_project
    entry = project / "source.cjs"
    entry.write_text("""
        const score = require('./score.cjs');
        console.log(score(75000, 13));
    """)
    (project / "score.cjs").write_text("""
        module.exports = function score(length, seed) {
            const n = +length, m = 37;
            const advance = (x, y, d) => (x * m + y * y) % d;
            let total = +seed;
            for (let i=0; i<n; i++) { total = advance(total, i, 10103); }
            return total;
        };
    """)
    plain = project / "ordinary.cjs"
    built = project / "linked.cjs"
    assert "inlined" not in link_commonjs(entry, plain)
    assert link_commonjs(entry, built, inline=True)["inlined"] == 1
    total = 13
    for i in range(75000):
        total = (total * 37 + i * i) % 10103
    counts = []
    for path in (plain, built):
        command = ("run", path.name, "--runtime", "franken-engine", "--frozen-modules")
        report = invoke(*command, "--capture-replay")
        dispatch = report["dispatch"]
        assert dispatch["captured_output"]["stdout"] == f"{total}\n"
        assert dispatch["used_fallback_runtime"] is False
        counts.append(dispatch["engine_decision"]["instructions_executed"])
    assert 0 < counts[1] < counts[0]
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(counts[1] // 2)})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


@pytest.mark.parametrize("member", [True, False], ids=["method", "callable"])
def test_linked_arithmetic_import_budget_and_replay(
    native_project, tmp_path, link_commonjs, member,
):
    project, _, _ = native_project
    entry = project / "counter.cjs"
    callee = "ops.advance" if member else "ops"
    entry.write_text(f"""
        'use strict';
        const n = 72000;
        const ops = require('./ops.cjs');
        let score = -7;
        for (let k = 0; k < n; ++k) score = {callee}(k, score);
        console.log(score);
    """)
    (project / "ops.cjs").write_text(
        "exports.advance = function add(k, score) { return (score + k % 071) | 0; };"
        if member else "module.exports = (k, score) => (score + k % 57) | 0;"
    )
    expected = f"{sum(k % 57 for k in range(72000)) - 7}\n"
    assert subprocess.check_output(["node", entry], text=True, timeout=10) == expected
    plain, built = project / "plain.cjs", project / "built.cjs"
    original = link_commonjs(entry, plain)
    assert "inlined" not in original
    result = link_commonjs(entry, built, inline=True)
    assert result["inputs"] == original["inputs"] and result["inlined"] == 1
    for path in (plain, built):
        (tmp_path / path.stem).mkdir()
    slow = check_linked_numeric_run(native_project, tmp_path / plain.stem, plain, expected)
    fast = check_linked_numeric_run(native_project, tmp_path / built.stem, built, expected)
    assert 0 < fast < slow


def test_linked_arithmetic_import_observes_prior_loads_and_setters(
    native_project, tmp_path, link_commonjs,
):
    project, _, invoke = native_project
    entry = project / "source.cjs"
    (project / "ops.cjs").write_text("exports.nextScore = (a, b) => a + b;")
    entry.write_text("""
        let writes = 0;
        Object.defineProperty(Object.prototype, 'nextScore', {
            set(fn) { writes++; }, get() { return (a, b) => a - b; }, configurable: true
        });
        const ops = require('./ops.cjs');
        let x = 10;
        for (let i=0; i<4; ++i) x = ops.nextScore(x, i);
        console.log(x, writes);
        delete Object.prototype.nextScore;
        Object.defineProperty(ops, 'nextScore', {value: (a, b) => a + b * 3});
        const again = require('./ops.cjs');
        let y = 10;
        for (let i=0; i<4; ++i) y = again.nextScore(y, i);
        console.log(y, again === ops);
    """)
    built = project / "built.cjs"
    assert link_commonjs(entry, built, inline=True)["inlined"] == 2
    for path in (entry, built):
        assert subprocess.check_output(["node", path], timeout=10) == b"4 1\n28 true\n"
    report = invoke("run", built.name, "--runtime", "franken-engine",
                    "--frozen-modules", "--capture-replay")
    dispatch = report["dispatch"]
    assert dispatch["captured_output"] == {"stdout": "4 1\n28 true\n", "stderr": ""}
    assert not dispatch["used_fallback_runtime"] and not dispatch["host_effect_ledger"]["entries"]
    check_argument_replay(native_project, tmp_path, report)


def test_linked_arithmetic_import_keeps_unknown_bindings_and_effects(tmp_path, link_commonjs):
    cases = [
        ("exports.f = x => x + outer;", "let s = 1;", "m.f(i)"),
        ("exports.f = x => x + this.k;", "let s = 1;", "m.f(i)"),
        ("exports.f = x => x++;", "let s = 1;", "m.f(i)"),
        ("exports.f = async x => x + 1;", "let s = 1;", "m.f(i)"),
        ("exports.f = (x=2) => x + 1;", "let s = 1;", "m.f(i)"),
        ("exports.f = x => x; exports.g = 2;", "let s = 1;", "m.f(i)"),
        ("exports.f = x => x;", "m.f = x => x + 2; let s = 1;", "m.f(i)"),
        ("exports.f = x => x;", "let s = +mutate(m);", "m.f(i)"),
        ("exports.f = x => x;", "let s = 1;", "m.g(i)"),
        ("exports.f = x => x;", "let s = 1;", "m['f'](i)"),
        ("exports.f = x => x;", "let s = 1;", "m.f(++s)"),
    ]
    for n, (leaf, init, call) in enumerate(cases):
        folder = tmp_path / str(n)
        folder.mkdir()
        (folder / "math.cjs").write_text(leaf)
        entry = folder / "entry.cjs"
        entry.write_text(f"""
            const outer = 13;
            const m = require('./math.cjs');
            {init}
            for (let i=0; i<4; ++i) s = {call};
        """)
        plain, built = folder / "plain.cjs", folder / "built.cjs"
        link_commonjs(entry, plain)
        assert link_commonjs(entry, built, inline=True)["inlined"] == 0
        assert built.read_bytes() == plain.read_bytes()


def test_linked_arithmetic_preserves_numbers_and_declines_effects(tmp_path, link_commonjs):
    entry = tmp_path / "source.cjs"
    built = tmp_path / "output.cjs"
    entry.write_text("""
        // 🍐 UTF-16 offsets, reordered arguments and nested subtraction
        const step = function(a,b) { return b - (a - 0.125); };
        let sum = 0;
        for (let i=7; i>=0; --i) sum += step(i, sum);
        console.log(sum);
        const negate = x => x * 0;
        let z = -4;
        for (let k=0; k<1; ++k) z = negate(z);
        console.log(Object.is(z, -0));
        const bad = x => x / 0;
        let v = 0;
        for (let i=0; i<1; ++i) v = bad(v);
        console.log(Number.isNaN(v));
        let seen = 0;
        const effect = x => x + (++seen);
        let value = 0;
        for (let i=0; i<3; ++i) value = effect(i);
        console.log(value, seen);
        const twice = x => x + x;
        let count = 0;
        for (let i=0; i<2; ++i) count = twice(++seen);
        console.log(count, seen);
        const obj = {valueOf() { ++seen; return 10; }};
        let other = obj;
        for (let i=0; i<1; ++i) other = twice(other);
        console.log(other, seen);
        const outer = 13;
        const capture = x => x + outer;
        let local = 1;
        for (let outer=0; outer<2; ++outer) local = capture(local);
        console.log(local);
        let calls = 0;
        try {
            const shadow = x => x - 1;
            let a = 0;
            for (let shadow=0; shadow<1; ++shadow) a = shadow(a);
        } catch (e) { calls += e instanceof TypeError; }
        console.log(calls);
    """)
    assert link_commonjs(entry, built, inline=True)["inlined"] == 3
    expected = 0
    for i in reversed(range(8)):
        expected += expected - (i - 0.125)
    for path in (entry, built):
        result = subprocess.run(["node", path], capture_output=True, text=True, check=True, timeout=10)
        assert result.stdout == f"{expected}\ntrue\ntrue\n5 3\n10 5\n20 7\n27\n1\n"


def test_linked_arithmetic_leaves_observable_reads_and_mutations(tmp_path, link_commonjs):
    entry = tmp_path / "source.cjs"
    built = tmp_path / "output.cjs"
    entry.write_text("""
        let hits = 0;
        const obj = {get value() { return ++hits; }};
        const add = (a, b) => a + b;
        let s = 0;
        for (let i=0; i<3; ++i) s = add(s, obj.value);
        console.log(s, hits);
        const withDefault = (x, y = ++hits) => x + y;
        let t = 0;
        for (let i=0; i<2; ++i) t = withDefault(t);
        console.log(t, hits);
        let mutable = x => x * 2;
        mutable = x => x - 1;
        let u = 5;
        for (let i=0; i<2; ++i) u = mutable(u);
        console.log(u);
        const odd = x => x + 1;
        let v = 0;
        for (let i=0; i<2; ++i) { v = odd(v); v = String(v); }
        console.log(v);
    """)
    assert link_commonjs(entry, built, inline=True)["inlined"] == 0
    plain = tmp_path / "ordinary.cjs"
    link_commonjs(entry, plain)
    assert built.read_bytes() == plain.read_bytes()
    assert subprocess.check_output(["node", built], timeout=10) == b"6 3\n9 5\n3\n11\n"


@pytest.fixture
def resident_engine(tmp_path, monkeypatch):
    explicit = os.environ.get("FRANKENCTL_BIN")
    binary = shutil.which(explicit or "frankenctl")
    if not explicit and not binary:
        pytest.skip("set FRANKENCTL_BIN to a release frankenctl with --calls")
    assert binary, f"FRANKENCTL_BIN is not executable: {explicit}"
    monkeypatch.setenv("FRANKENENGINE_STATE_DB", str(tmp_path / "engine.db"))
    return binary


def test_resident_calls_keep_state_check_replies_and_replay(tmp_path, resident_engine):
    from scripts.supervised_calls import CallError, ResidentCalls, _public_answer

    entry = tmp_path / "steps.cjs"
    entry.write_text("""
        let total = 0;
        exports.add = n => total += n;
        exports.inspect = label => ({value: total, label, rate: 1.9e-7});
        exports.empty = () => null;
    """)
    client = ResidentCalls(entry, tmp_path / "session", binary=resident_engine)

    async def run():
        async with client:
            assert await client.call("add", 3) == 3
            with pytest.raises(ValueError):
                await client.call("add", float("nan"))
            with pytest.raises(ValueError):
                await client.call("add", 1, budget=0)
            with pytest.raises(ValueError):
                await client.call("inspect", "🍐" * 17_000)
            assert await asyncio.gather(client.call("add", 4), client.call("add", 6)) == [7, 13]
            assert await client.call("empty") is None
            assert await client.call("inspect", "🍐\n") == {
                "value": 13, "label": "🍐\n", "rate": 1.9e-7,
            }
            assert not client.completed
        assert client.completed
        with pytest.raises(RuntimeError):
            await client.call("add", 1)

    asyncio.run(run())
    report = json.loads(client.report_path.read_bytes())
    records = report["replay_input"]["calls"]["records"]
    assert [row["call"]["export"] for row in records] == ["add"] * 3 + ["empty", "inspect"]
    assert report["calls"] == {"calls": 5, "head": records[-1]["head"]}
    replay = subprocess.run(
        [resident_engine, "replay", "run", "--trace", client.report_path, "--mode", "strict",
         "--trust-snapshot", client.trust_path,
         "--expected-trust-digest", report["evidence_trust_snapshot_digest"]],
        capture_output=True, check=True, timeout=30,
    )
    proof = json.loads(replay.stdout)
    assert proof["complete"] is True and proof["evidence_authenticated"] is True
    assert proof["replay_kind"] == "reexecution" and proof["divergence_count"] == 0

    # Bind the value as well as the request to the actual first chain head.
    first = records[0]
    answer = dict(id=0, index=0, outcome="returned", value=3, label="Public", open=True,
                  instructions=first["instructions"], head=first["head"])

    def decode(**changes):
        frame = json.dumps(answer | changes, separators=(",", ":")).encode()
        return _public_answer(frame, 0, first["call"], "")

    assert decode() == (3, first)
    for edit in (dict(value=4), dict(id=True), dict(label="Internal"), dict(open=False),
                 dict(head=records[-1]["head"]), dict(instructions=first["instructions"] + 1)):
        with pytest.raises(CallError):
            decode(**edit)

    frame = json.dumps(answer, separators=(",", ":")).encode()
    for bad in (b'NaN', b'{"a":1,"a":2}', b'3,"value":3'):
        with pytest.raises(CallError):
            _public_answer(frame.replace(b'"value":3', b'"value":' + bad), 0, first["call"], "")

    wrong_index = tmp_path / "wrong-index.json"
    records[0]["index"] = False
    wrong_index.write_text(json.dumps(report))
    client.report_path = wrong_index
    with pytest.raises(CallError, match="does not match"):
        client._check_report()
    records[0]["index"] = 0

    changed = tmp_path / "incomplete.json"
    records.pop()
    changed.write_text(json.dumps(report))
    client.report_path = changed
    with pytest.raises(CallError, match="does not match"):
        client._check_report()


def test_resident_calls_empty_session_and_failures(tmp_path, resident_engine):
    from scripts.supervised_calls import CallError, ResidentCalls

    entry = tmp_path / "failure.cjs"
    entry.write_text("""
        exports.nothing = () => undefined;
        exports.problem = () => { throw new Error('test'); };
        exports.noisy = () => { console.log(7); return 42; };
    """)

    async def run():
        async with ResidentCalls(entry, tmp_path / "unused", binary=resident_engine) as empty:
            pass
        assert empty.completed
        assert json.loads(empty.report_path.read_bytes())["calls"]["calls"] == 0
        for export in ("nothing", "problem", "noisy", "missing"):
            async with ResidentCalls(entry, tmp_path / export, binary=resident_engine) as client:
                with pytest.raises(CallError):
                    await client.call(export)
                with pytest.raises(RuntimeError):
                    await client.call("problem")
            assert not client.completed and client._process.returncode is not None
        with pytest.raises(FileExistsError):
            async with ResidentCalls(entry, tmp_path / "unused", binary=resident_engine):
                pytest.fail("must preserve the existing run")

    asyncio.run(run())


def test_resident_calls_cancel_in_flight_without_reusing_a_reply(tmp_path, resident_engine):
    from scripts.supervised_calls import CallError, ResidentCalls

    entry = tmp_path / "loop.cjs"
    entry.write_text("exports.loop = () => { while (true) {} };")

    async def run():
        async with ResidentCalls(entry, tmp_path / "cancel", binary=resident_engine) as client:
            task = asyncio.create_task(client.call("loop", budget=10_000_000_000))
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            with pytest.raises(RuntimeError):
                await client.call("loop")
        assert client._process.returncode is not None and not client.completed
        async with ResidentCalls(entry, tmp_path / "timeout", binary=resident_engine,
                                 timeout=0.01) as client:
            with pytest.raises(TimeoutError):
                await client.call("loop", budget=10_000_000_000)
        assert client._process.returncode is not None and not client.completed

        client = ResidentCalls(entry, tmp_path / "busy", binary=resident_engine)
        busy = None

        async def close_while_busy():
            nonlocal busy
            async with client:
                busy = asyncio.create_task(client.call("loop", budget=10_000_000_000))
                await asyncio.sleep(0)
                asyncio.get_running_loop().call_soon(asyncio.current_task().cancel)

        with pytest.raises(asyncio.CancelledError):
            await asyncio.create_task(close_while_busy())
        with pytest.raises(CallError):
            await busy
        assert client._process.returncode is not None and not client.completed

    asyncio.run(run())


def test_supervised_calls_snapshot_order_and_replay(
    native_project, runtime_binary, tmp_path, link_commonjs,
):
    from scripts.supervised_calls import CallError, SupervisedCalls

    project, owner, invoke = native_project
    (project / "adjust.cjs").write_text("module.exports = n => n * 3;")
    entry = project / "price.cjs"
    entry.write_text("""
        const adjust = require('./adjust.cjs');
        const ticket = {id: 0, label: '', price: 0};
        module.exports = function quote(row) {
            ++ticket.id;
            ticket.label = row.label;
            ticket.price = adjust(row.qty);
            return ticket;
        };
    """)
    artifact = project / "calls.cjs"
    link_commonjs(entry, artifact, calls=True)
    grant = {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    env = cli_environment(owner, tmp_path) | grant
    pin = invoke("verify", "source-graph", ".", artifact.name)["input_hash"]
    client = SupervisedCalls(project, artifact.name, binary=runtime_binary, env=env,
                             batch_size=3, capture_replay=True, graph_hash=pin)
    first = {"qty": 2, "label": "🍐"}
    jobs = [first, {"qty": 3, "label": "B"}, {"qty": 1, "label": "C"}]
    arg = json.dumps(jobs, ensure_ascii=False, separators=(",", ":"))

    async def submit():
        async with client:
            a, b, c = map(client.submit, jobs)
            first["qty"] = 20
            b.cancel()
            d = client.submit(first)
            await d
            with artifact.open("a") as source:
                source.write("// unreviewed revision\n")
            with pytest.raises(CallError, match="ERR_MODULE_REGISTRY_PIN_MISMATCH"):
                await client.submit(first)
        assert b.cancelled()
        with pytest.raises(RuntimeError):
            client.submit(first)
        return await asyncio.gather(a, c, d)

    a, c, d = asyncio.run(submit())
    assert [r.value for r in (a, c, d)] == [
        {"id": 1, "label": "🍐", "price": 6},
        {"id": 3, "label": "C", "price": 3},
        {"id": 1, "label": "🍐", "price": 60},
    ]
    assert [(r.index, r.size) for r in (a, c, d)] == [(0, 3), (2, 3), (0, 1)]
    assert a.receipt_path == c.receipt_path != d.receipt_path
    receipts = list((project / ".franken-node/state/execution-receipts").glob("*/*.json"))
    assert set(receipts) == {a.receipt_path, d.receipt_path}
    saved = json.loads(a.receipt_path.read_bytes())
    assert saved["native_module_graph"]["modules"] == 1
    assert saved["native_module_graph"]["graph_input_hash"] == pin
    captured = invoke("incident", "capture", "--from-run", saved["receipt_id"])
    command = ("run", artifact.name, "--runtime", "franken-engine", "--frozen-modules")
    report = invoke(*command, "--capture-replay", "--", arg, config=grant)
    rows = json.loads(report["dispatch"]["captured_output"]["stdout"])["calls"]
    assert rows == [a.value, {"id": 2, "label": "B", "price": 9}, c.value]
    # Replay the client's original receipt after the on-disk application
    # changed. The separate invocation supplies the operator's runtime key.
    check_captured_arguments(native_project, tmp_path, captured, report["dispatch"])
    ticks = report["dispatch"]["engine_decision"]["instructions_executed"]
    limited = invoke(*command, "--", arg, expected=False, config=grant | {
        "FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 2),
    })
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""


def test_supervised_calls_bound_queue_and_utf8(native_project, runtime_binary, tmp_path, link_commonjs):
    from scripts.supervised_calls import SupervisedCalls

    project, owner, _ = native_project
    entry = project / "length.cjs"
    entry.write_text("module.exports = s => s.length;")
    link_commonjs(entry, project / "calls.cjs", calls=True)
    env = cli_environment(owner, tmp_path) | {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    for bad in (0, 257, 1.5, True):
        with pytest.raises(ValueError):
            SupervisedCalls(project, "calls.cjs", batch_size=bad)

    async def submit():
        async with SupervisedCalls(project, "calls.cjs", binary=runtime_binary,
                                   batch_size=256, env=env) as client:
            with pytest.raises(ValueError, match="64 KiB"):
                client.submit("é" * 32767)
            with pytest.raises(ValueError):
                client.submit(float("nan"))
            a = client.submit("é" * 32766)
            b = client.submit("")
            pending = [client.submit("x" * i) for i in range(254)]
            with pytest.raises(asyncio.QueueFull):
                client.submit("")
            return await asyncio.gather(a, b, *pending)

    a, b, *rest = asyncio.run(submit())
    assert a.value == 32766 and a.size == 1
    assert b.value == 0 and b.size == 255 and b.receipt_path != a.receipt_path
    assert [r.value for r in rest] == list(range(254))
    assert all(r.receipt_path == b.receipt_path for r in rest)


def test_supervised_calls_failed_run_is_not_retried(
    native_project, runtime_binary, tmp_path, link_commonjs,
):
    from scripts.supervised_calls import CallError, SupervisedCalls

    project, owner, _ = native_project
    entry = project / "parse.cjs"
    entry.write_text("""
        module.exports = function parse(x) {
            if (x === 0) throw new RangeError('zero');
            if (x === 1) return undefined;
            if (x === 2) return Promise.resolve(7);
            if (x === 3) console.log('noise');
            return x;
        };
    """)
    link_commonjs(entry, project / "calls.cjs", calls=True)

    async def submit(grant, values):
        env = cli_environment(owner, tmp_path) | {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": grant}
        async with SupervisedCalls(project, "calls.cjs", binary=runtime_binary,
                                   batch_size=2, env=env) as client:
            return await asyncio.gather(*map(client.submit, values), return_exceptions=True)

    denied, = asyncio.run(submit("false", [7]))
    assert isinstance(denied, CallError) and "process.shape_read" in str(denied)
    results = asyncio.run(submit("true", [9, 0, 1, 7, 2, 8, 3, 5, None]))
    assert all(isinstance(result, CallError) for result in results[:-1])
    assert "zero" in str(results[0]) and "JSON result" in str(results[2])
    assert "synchronous result" in str(results[4])
    assert "driver on stdout" in str(results[6])
    assert results[-1].value is None and results[-1].size == 1
    receipts = list((project / ".franken-node/state/execution-receipts").glob("*/*.json"))
    assert len(receipts) == 6


def test_supervised_calls_driver_bounds_and_timeout(
    native_project, runtime_binary, tmp_path, link_commonjs,
):
    from scripts.supervised_calls import CallError, SupervisedCalls

    project, owner, invoke = native_project
    source = project / "task.cjs"
    source.write_text("module.exports = x => x + 1;")
    link_commonjs(source, project / "calls.cjs", calls=True)
    grant = {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    for jobs in (None, {}, [], [1] * 257):
        failed = invoke("run", "calls.cjs", "--frozen-modules", "--", json.dumps(jobs),
                        config=grant, expected=False)
        assert "expected 1 to 256 calls" in failed["error"]
        assert failed["dispatch"]["captured_output"]["stdout"] == ""
    full = invoke("run", "calls.cjs", "--frozen-modules", "--", json.dumps(list(range(256))),
                  config=grant)
    expected = json.dumps({"calls": list(range(1, 257))}, separators=(",", ":"))
    assert full["dispatch"]["captured_output"]["stdout"] == expected + "\n"

    async def expire():
        async with SupervisedCalls(project, "calls.cjs", binary=runtime_binary, batch_size=1,
                                   env=cli_environment(owner, tmp_path) | grant) as client:
            # Expire the outer deadline immediately on the real CLI.
            client._timeout = 0
            active, queued = client.submit(3), client.submit(4)
            with pytest.raises(CallError, match="outcome unknown"):
                await active
            with pytest.raises(CallError, match="not started"):
                await queued
            with pytest.raises(RuntimeError):
                client.submit(5)

    asyncio.run(expire())


def test_linked_commands_readme_permission_budget_and_replay(native_project, tmp_path, link_commonjs):
    project, _, invoke = native_project
    section = (ROOT / "README.md").read_text().split(
        "### Running an existing CommonJS command with several argument lists\n", 1
    )[1].split("### ", 1)[0]
    source = project / "total.cjs"
    source.write_text(section.split("```js\n", 1)[1].split("```", 1)[0])
    built = project / "totals.cjs"
    assert link_commonjs(source, built, commands=True)["commands"] is True
    argument = section.split("  -- '", 1)[1].split("'", 1)[0]
    expected = ""
    for label, limit, modulus in json.loads(argument):
        n = int(limit)
        total = (n * (n-1) * (2*n-1) // 6) % int(modulus)
        assert f"# {label} {total}\n" in section
        expected += f"{label} {total}\n"
    command = ("run", built.name, "--runtime", "franken-engine", "--frozen-modules",
               "--capture-replay", "--", argument)
    grant = "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE"
    denied = invoke(*command, expected=False, config={grant: "false"})
    assert denied["receipt"]["process_shape_read_allowed"] is False
    assert "process.shape_read" in denied["error"]
    assert denied["dispatch"]["captured_output"]["stdout"] == ""
    report = invoke(*command, config={grant: "true"})
    assert report["receipt"]["process_shape_read_allowed"] is True
    dispatch = report["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["captured_output"] == {"stdout": expected, "stderr": ""}
    ticks = dispatch["engine_decision"]["instructions_executed"]
    assert ticks > 1_000_000
    limited = invoke(*command, expected=False, config={
        grant: "true", "FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 2),
    })
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


@pytest.mark.parametrize("body", [
    # A standalone entry needs fresh bindings even when the previous call
    # returned early or changed both the elements and length of its argv.
    """
        'use strict';
        var seen = (seen || 0) + 1;
        const argument = () => (process).argv[2];
        console.log(typeof process.argv[0], typeof process.argv[1], seen,
                    JSON.stringify(process.argv.slice(2)));
        if (process.argv.length === 2) return;
        process.argv[2] = 'updated';
        process.argv.push('extra');
        console.log(argument(), process.argv.length);
    """,
    # A self import has just one input file, but needs a real entry record.
    """
        exports.initial = process.argv[2];
        const self = require('./single.cjs');
        console.log(self === exports, self.initial, module.exports === self);
        module.exports = {changed: true};
        console.log(require('./single.cjs').changed, self === module.exports);
    """,
    # Receiver use through an arrow and reassignment of the argv binding
    # must both remain local to the job.
    """
        'use strict';
        const root = () => this;
        const saved = process.argv;
        process.argv = ['replacement'];
        console.log(root() === exports, process.argv[0], JSON.stringify(saved.slice(2)));
    """,
])
def test_linked_commands_single_entry_job_state(native_project, link_commonjs, body):
    project, _, invoke = native_project
    source = project / "single.cjs"
    source.write_text(body)
    built = project / "jobs.cjs"
    manifest = link_commonjs(source, built, commands=True)
    assert [row["name"] for row in manifest["inputs"]] == ["single.cjs"]
    jobs = [[], ["repeat"], ["repeat"], ["café", "", "--", "a b"]]
    expected = "".join(subprocess.check_output(
        ["node", source, *args], text=True, timeout=10,
    ) for args in jobs)
    arg = json.dumps(jobs, ensure_ascii=False)
    assert subprocess.check_output(["node", built, arg], text=True, timeout=10) == expected
    report = invoke("run", built.name, "--frozen-modules", "--", arg,
                    config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"})
    assert report["dispatch"]["used_fallback_runtime"] is False
    assert report["dispatch"]["captured_output"] == {"stdout": expected, "stderr": ""}
    assert report["dispatch"]["host_effect_ledger"]["entries"] == []


def test_linked_commands_fresh_modules_and_vectors(native_project, link_commonjs):
    project, _, invoke = native_project
    source = project / "main.cjs"
    source.write_text("""
        'use strict';
        exports.phase = "start";
        const lib = require('./lib.cjs');
        exports.phase = "end";
        console.log(lib.phase, this === exports, lib.args === process.argv,
                    lib.next(), require('./lib.cjs').next(), JSON.stringify(process.argv.slice(2)));
        process.argv.push('must not escape');
    """)
    (project / "lib.cjs").write_text("""
        const entry = require('./main.cjs');
        exports.phase = entry.phase;
        exports.args = process.argv;
        let count = 0;
        exports.next = () => ++count;
    """)
    built = project / "jobs.cjs"
    manifest = link_commonjs(source, built, commands=True, inline=True, split=True, tabulate=True)
    assert [r["name"] for r in manifest["inputs"]] == ["main.cjs", "lib.cjs"]
    assert "external" not in manifest
    jobs = [[], ["--", "--policy", "a b", ""], ["café", "🍐"], ["1"], ["1"]]
    expected = "".join(subprocess.check_output(
        ["node", source, *args], text=True, timeout=10,
    ) for args in jobs)
    assert expected.count("start true true 1 2 ") == len(jobs)
    arg = json.dumps(jobs, ensure_ascii=False)
    assert subprocess.check_output(["node", built, arg], text=True, timeout=10) == expected
    report = invoke("run", built.name, "--frozen-modules", "--", arg,
                    config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"})
    assert report["dispatch"]["captured_output"] == {"stdout": expected, "stderr": ""}


def test_linked_commands_maximum_list_and_lexical_receiver(native_project, link_commonjs):
    project, _, invoke = native_project
    source = project / "labels.cjs"
    source.write_text("""
        'use strict';
        const label = require('./label.cjs');
        console.log(label());
    """)
    (project / "label.cjs").write_text("""
        'use strict';
        exports.text = process.argv[2];
        module.exports = () => this.text;
    """)
    built = project / "batch.cjs"
    link_commonjs(source, built, commands=True)
    labels = [str(i) for i in range(256)]
    arg = json.dumps([[label] for label in labels])
    expected = "".join(label + "\n" for label in labels)
    assert subprocess.check_output(["node", built, arg], text=True, timeout=10) == expected
    report = invoke("run", built.name, "--frozen-modules", "--", arg,
                    config={"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"})
    assert report["dispatch"]["captured_output"] == {"stdout": expected, "stderr": ""}


def test_linked_commands_live_reads_and_external_resolution(native_project, tmp_path, link_commonjs):
    project, _, invoke = native_project
    package = project / "node_modules/@books/price"
    package.mkdir(parents=True)
    (package / "package.json").write_text(
        '{"name":"@books/price","version":"1.0.0","main":"index.js"}'
    )
    (package / "index.js").write_text("exports.cost = amount => amount * 3;")
    source = project / "price.cjs"
    source.write_text("""
        const fs = require('fs');
        const price = require('@books/price');
        console.log(price.cost(+fs.readFileSync(process.argv[2], 'utf8')));
    """)
    built = project / "books.cjs"
    manifest = link_commonjs(source, built, commands=True)
    assert manifest["external"] == ["fs", "@books/price"]
    assert [r["name"] for r in manifest["inputs"]] == ["price.cjs"]
    (project / "first.txt").write_text("14")
    (project / "second.txt").write_text("8")
    grant = {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    report = invoke("run", built.name, "--runtime", "franken-engine", "--frozen-modules",
                    "--capture-replay", "--", '[["first.txt"],["second.txt"],["first.txt"]]',
                    config=grant)
    dispatch = report["dispatch"]
    assert dispatch["captured_output"] == {"stdout": "42\n24\n42\n", "stderr": ""}
    effects = dispatch["host_effect_ledger"]["entries"]
    assert [e["receipt"]["effect_kind"] for e in effects] == ["fs_read"] * 3
    assert all(e["receipt"]["policy_outcome"]["outcome"] == "allowed" for e in effects)
    capture = invoke("incident", "capture", "--from-run", report["receipt"]["receipt_id"])
    assert capture["effect_count"] == 3
    check_captured_run(native_project, tmp_path, capture, dispatch)


def test_linked_commands_checks_whole_list_and_stops_on_throw(native_project, link_commonjs):
    project, _, invoke = native_project
    source = project / "command.cjs"
    source.write_text("""
        if (process.argv[2] === 'stop') throw new Error('stop here');
        console.log(require('node:fs').readFileSync('message.txt', 'utf8'));
    """)
    (project / "message.txt").write_text("ok")
    built = project / "all.cjs"
    link_commonjs(source, built, commands=True)
    grant = {"FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE": "true"}
    for args in (["[]"], ["null"], ["{}"], ["[["], ['[[],1]'],
                 ['[[],["ok",null]]'], ['[[],["\\u0000"]]'],
                 [json.dumps([[]] * 257)], ["[[]]", "extra"]):
        report = invoke("run", built.name, "--frozen-modules", "--", *args,
                        expected=False, config=grant)
        assert report["dispatch"]["host_effect_ledger"]["entries"] == []
        assert report["dispatch"]["captured_output"]["stdout"] == ""
    stopped = invoke("run", built.name, "--frozen-modules", "--", '[[],["stop"],[]]',
                     expected=False, config=grant)
    assert "stop here" in stopped["error"]
    effect, = stopped["dispatch"]["host_effect_ledger"]["entries"]
    assert effect["receipt"]["effect_kind"] == "fs_read"


def test_linked_commands_decline_ambiguous_process_bindings(tmp_path, link_commonjs):
    target = tmp_path / "out.cjs"
    for i, body in enumerate([
        "const p = process;", "function f(process) { return process.argv; }",
        "process.exit(1);", "process['argv'];", "require('process');",
        "process?.argv[2];", "class C { #argv; get() { return process.#argv[2]; } }",
        "require('node:process');", "globalThis.process.argv;", "global.process.argv;",
    ]):
        source = tmp_path / f"bad{i}.cjs"
        source.write_text(body)
        link_commonjs(source, target, "commands", commands=True)
        assert not target.exists()
    link_commonjs(source, target, "usage", calls=True, commands=True)
    assert not target.exists()

    # Moving a bare require out of a nested module could change its package root.
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib/helper.cjs").write_text("require('package');")
    entry = tmp_path / "entry.cjs"
    entry.write_text("require('./lib/helper.cjs');")
    link_commonjs(entry, target, "relative", commands=True)
    assert not target.exists()


def test_linked_commonjs_one_entry_budget_and_signed_replay(native_project, tmp_path, link_commonjs):
    project, _, invoke = native_project
    sources = tmp_path / "source tree"
    (sources / "lib").mkdir(parents=True)
    entry = sources / "report.cjs"
    entry.write_text("""
        'use strict';
        const label = '🍐'; // require('./absent.cjs')
        const quote = require('./lib/quote.cjs');
        const again = require('./lib/quote.cjs');
        const counter = require('./counter.cjs');
        console.log(label, quote === again, quote(600), again(2), counter.next());
    """)
    (sources / "lib/quote.cjs").write_text("""
        const count = require('../counter.cjs');
        module.exports = function quote(n) {
            let sum = 0;
            for (let i=0; i<n; ++i) sum += i;
            return sum + count.next();
        };
    """)
    (sources / "counter.cjs").write_text("let n = 0; exports.next = () => ++n; // end")
    artifact = project / "daily.cjs"
    manifest = link_commonjs(entry, artifact)
    assert [row["name"] for row in manifest["inputs"]] == [
        "report.cjs", "lib/quote.cjs", "counter.cjs",
    ]
    assert json.loads(artifact.read_text().splitlines()[0].removeprefix(
        "// franken-node CommonJS inputs "
    )) == manifest["inputs"]
    assert link_commonjs(entry, tmp_path / "again.cjs") == manifest
    assert str(sources) not in artifact.read_text()
    expected = "🍐 true 179701 3 3\n"
    for path in (entry, artifact):
        result = subprocess.run(["node", path], capture_output=True, text=True, check=True, timeout=10)
        assert result.stdout == expected and not result.stderr
    command = ("run", artifact.name, "--policy", "balanced", "--frozen-modules")
    report = invoke(*command, "--capture-replay")
    assert report["dispatch"]["used_fallback_runtime"] is False
    assert report["dispatch"]["captured_output"]["stdout"] == expected
    graph = report["receipt"]["native_module_graph"]
    assert graph["modules"] == 1 and graph["routes"] == 0
    ticks = report["dispatch"]["engine_decision"]["instructions_executed"]
    limited = invoke(*command, expected=False,
                     config={"FRANKEN_NODE_RUNTIME_MAX_INSTRUCTIONS": str(ticks // 2)})
    assert "instruction budget" in limited["error"].lower()
    assert limited["dispatch"]["captured_output"]["stdout"] == ""
    check_argument_replay(native_project, tmp_path, report)


def test_linked_commonjs_lazy_cycles_and_failed_loads(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "main.cjs"
    entry.write_text("""
        exports.phase = 'started';
        const lib = require('./cycle.cjs');
        exports.phase = 'done';
        console.log(lib.phase, lib.receiver, lib.once(), lib.once());
        for (let i = 0; i < 2; ++i) {
            try { require('./failure.cjs'); } catch (e) { console.log(e); }
        }
        if (false) require('./unused.cjs');
    """)
    (project / "cycle.cjs").write_text("""
        'use strict';
        exports.phase = require('./main.cjs').phase;
        exports.receiver = this === exports;
        exports.once = () => require('./once.cjs');
    """)
    (project / "once.cjs").write_text("console.log('once'); module.exports = 0;")
    (project / "failure.cjs").write_text("throw 'retry';")
    (project / "unused.cjs").write_text("throw 'unused';")
    artifact = project / "linked.cjs"
    link_commonjs(entry, artifact)
    expected = "once\nstarted true 0 0\nretry\nretry\n"
    for path in (entry, artifact):
        result = subprocess.run(["node", path], capture_output=True, text=True, check=True, timeout=10)
        assert result.stdout == expected
    dispatch = invoke("run", artifact.name, "--policy", "balanced", "--frozen-modules")["dispatch"]
    assert dispatch["used_fallback_runtime"] is False
    assert dispatch["captured_output"]["stdout"] == expected


def test_linked_commonjs_retains_host_read(native_project, link_commonjs):
    project, _, invoke = native_project
    entry = project / "print.cjs"
    entry.write_text("console.log(require('./read.cjs')());")
    (project / "read.cjs").write_text("""
        const fs = require('node:fs');
        module.exports = () => fs.readFileSync('message.txt', 'utf8');
    """)
    artifact = project / "print-linked.cjs"
    link_commonjs(entry, artifact)
    for message in ("first", "second"):
        (project / "message.txt").write_text(message)
        report = invoke("run", artifact.name, "--policy", "balanced", "--frozen-modules")
        dispatch = report["dispatch"]
        assert dispatch["used_fallback_runtime"] is False
        assert dispatch["captured_output"]["stdout"] == message + "\n"
        effect, = dispatch["host_effect_ledger"]["entries"]
        assert effect["receipt"]["effect_kind"] == "fs_read"
        assert effect["receipt"]["policy_outcome"]["outcome"] == "allowed"

    # Process arguments require an independent grant in both layouts.
    (project / "args.cjs").write_text("module.exports = () => process.argv[2];")
    (project / "arg-print.cjs").write_text("console.log(require('./args.cjs')());")
    link_commonjs(project / "arg-print.cjs", project / "args-linked.cjs")
    setting = "FRANKEN_NODE_RUNTIME_ALLOW_PROCESS_SHAPE"
    for path in ("arg-print.cjs", "args-linked.cjs"):
        args = ("run", path, "--policy", "balanced", "--frozen-modules", "--", "north")
        denied = invoke(*args, expected=False, config={setting: "false"})
        assert "access to 'process.argv' requires effect 'process.shape_read'" in denied["error"]
        assert denied["receipt"]["process_shape_read_allowed"] is False
        assert denied["dispatch"]["captured_output"]["stdout"] == ""
        allowed = invoke(*args, config={setting: "true"})
        assert allowed["receipt"]["process_shape_read_allowed"] is True
        assert allowed["dispatch"]["captured_output"]["stdout"] == "north\n"


def test_commonjs_link_limits_apply_to_the_whole_graph(tmp_path, link_commonjs):
    entry = tmp_path / "main.cjs"
    output = tmp_path / "out.cjs"
    for i in range(256):
        (tmp_path / f"part{i}.cjs").write_text("module.exports = 1;")
    entry.write_text("".join(f"require('./part{i}.cjs');\n" for i in range(256)))
    link_commonjs(entry, output, "too many modules")
    assert not output.exists()
    large = tmp_path / "large.cjs"
    large.write_bytes(b" " * (4 * 1024 * 1024))
    (tmp_path / "other.cjs").write_text("require('./large.cjs');")
    link_commonjs(tmp_path / "other.cjs", output, "oversized source")
    assert not output.exists()
    (tmp_path / "invalid.cjs").write_bytes(b"//\xff")
    link_commonjs(tmp_path / "invalid.cjs", output, "not valid")
    assert not output.exists()


def test_commonjs_link_rejections_leave_output_alone(tmp_path, link_commonjs):
    root = tmp_path / "app"
    root.mkdir()
    target = tmp_path / "outside.cjs"
    target.write_text("throw 'must not run';")
    (root / "alias.cjs").symlink_to(target)
    (root / "lib").symlink_to(tmp_path, target_is_directory=True)
    output = root / "linked.cjs"
    for i, (source, error) in enumerate([
        ("require('../outside.cjs')", "outside"),
        ("require('./lib/outside.cjs')", "symlink"),
        ("require('./alias.cjs')", "symlink"),
        ("require('./node_modules/lib.cjs')", "local .cjs"),
        ("require('package')", "relative"),
        ("require('./a' + '.cjs')", "direct call"),
        ("const load = require;", "direct call"),
        ("function f(require) {}", "direct call"),
        ("require.resolve('./a.cjs')", "direct call"),
        ("require('./missing.cjs')", "ENOENT"),
        ("import('./dynamic.cjs')", "ImportExpression"),
        ("console.log(module.parent)", "module.exports"),
        ("console.log(__dirname)", "__dirname"),
        ("console.log(arguments[1])", "arguments"),
        (r"let __franken\u004cinkInit0", "reserved identifier"),
        ("eval('1')", "eval"),
        ("} console.log('outside wrapper')", "Unexpected token"),
    ]):
        entry = root / f"case{i}.cjs"
        entry.write_text(source)
        link_commonjs(entry, output, error)
        assert not output.exists()
    link_commonjs(target, output, "expected Acorn", acorn=target)
    assert not output.exists()
    output.write_text("retain these bytes")
    link_commonjs(target, output, "EEXIST")
    assert output.read_text() == "retain these bytes"


def check_argument_replay(native_project, tmp_path, report):
    _, _, invoke = native_project
    capture = invoke("incident", "capture", "--from-run", report["receipt"]["receipt_id"])
    check_captured_arguments(native_project, tmp_path, capture, report["dispatch"])


def check_captured_arguments(native_project, tmp_path, capture, dispatch):
    assert capture["effect_count"] == 0
    check_captured_run(native_project, tmp_path, capture, dispatch)


def check_captured_run(native_project, tmp_path, capture, dispatch):
    project, _, invoke = native_project
    assert capture["verification"]["receipt_binding"] == "authenticated"
    assert capture["native_replay_available"] is True
    exported = invoke("incident", "bundle", "--id", capture["incident_id"], "--verify")
    recipient = tmp_path / "offline"
    recipient.mkdir(mode=0o700)
    runtime_key = recipient / "runtime.pub"
    runtime_key.write_text(
        dispatch["runtime_evidence_identity_capture"]["product_root_verification_key_hex"]
    )
    run_key = project / ".franken-node/keys/receipt-signing.pub"
    bundle = recipient / "parse.fnbundle"
    shutil.copyfile(project / exported["bundle_path"], bundle)
    replay = invoke(
        "incident", "replay", "--bundle", bundle, "--execute", "--require-policy-equivalence",
        "--trusted-public-key", run_key, "--trusted-run-public-key", run_key,
        "--trusted-runtime-public-key", runtime_key, cwd=recipient, owner=recipient,
        stdin="unrelated replay input\n",
    )
    result = replay["execution_result"]
    assert replay["replay_kind"] == "native_reexecution"
    assert result["matched"] and result["console_match"] and result["host_effects_match"]
    assert result["decisions_match"] and result["instruction_count_match"]
    assert result["divergences"] == []


@pytest.mark.parametrize("frozen", [False, True], ids=["disk", "frozen"])
@pytest.mark.parametrize("failure", [False, True], ids=["settled", "throw"])
def test_commonjs_jobs_wait_for_require_and_stop_on_first_failure(native_project, frozen, failure):
    operator, owner, invoke = native_project
    guest = operator / "checkout"
    guest.mkdir()
    (guest / "package.json").write_text('{"name":"checkout","type":"commonjs"}\n')
    (guest / "tax.cjs").write_text("module.exports = 7;\n")
    (guest / "prices.cjs").write_text("""
        exports.price = 17;
        process.nextTick(() => {
            console.log("loaded", module.loaded, exports.price + require("./tax.cjs"));
            if (exports.reject) throw new Error("account closed");
        });
        Promise.resolve().then(() => console.log("settled", module.loaded));
    """)
    entry = guest / "index.cjs"
    entry.write_text("""
        process.nextTick(() => console.log("entry", module.loaded));
        try {
            const prices = require("./prices.cjs");
            console.log("returned", prices.price);
            prices.price = 35;
            prices.reject = %s;
        } catch (error) {
            console.log("caught", error.message);
        }
        process.nextTick(() => console.log("posted"));
    """ % json.dumps(failure))
    expected = "returned 17\nentry true\nloaded true 42\n"
    if not failure:
        expected += "posted\nsettled true\n"
    node = subprocess.run(
        ["node", entry.name], cwd=guest, text=True, capture_output=True,
        env=cli_environment(owner, operator.parent), timeout=15,
    )
    assert node.returncode == int(failure), node.stderr
    assert node.stdout == expected
    assert ("account closed" in node.stderr) is failure

    graph = invoke("verify", "source-graph", guest.name, entry.name)
    assert {edge["specifier"] for edge in graph["edges"]} == {"./prices.cjs", "./tax.cjs"}
    options = ("--frozen-modules", "--frozen-module-graph-hash", graph["input_hash"]) if frozen else ()
    run = invoke(
        "run", entry.relative_to(operator), "--config", "franken_node.toml",
        "--runtime", "franken-engine", "--policy", "balanced", *options,
        expected=not failure,
        config={"FRANKEN_NODE_RUNTIME_FROZEN_MODULES": str(frozen).lower()},
    )
    assert run["dispatch"]["used_fallback_runtime"] is False
    assert run["dispatch"]["captured_output"]["stdout"] == node.stdout
    receipt = json.loads(Path(run["receipt_path"]).read_bytes())
    assert receipt == run["receipt"]
    assert receipt["exit_code"] == node.returncode
    if failure:
        assert "account closed" in receipt["execution_failure"]
        assert run["dispatch"].get("engine_decision") is None
    elif frozen:
        assert receipt["native_module_graph"]["graph_input_hash"] == graph["input_hash"]
    else:
        assert receipt.get("native_module_graph") is None


@pytest.mark.parametrize("frozen", [False, True], ids=["disk", "frozen"])
@pytest.mark.parametrize("failure", [None, "module", "microtask", "tick"])
def test_dynamic_import_delivers_jobs_before_ticks(native_project, frozen, failure):
    operator, owner, invoke = native_project
    guest = operator / "invoices"
    guest.mkdir()
    (guest / "package.json").write_text('{"name":"invoices","type":"commonjs"}\n')
    (guest / "rates.mjs").write_text("""
        export const total = 42;
        const failure = %s;
        process.nextTick(() => {
            console.log("publish");
            if (failure === "tick") throw new Error("publication failed");
        });
        queueMicrotask(() => {
            console.log("price");
            if (failure === "microtask") throw new Error("pricing failed");
        });
        await Promise.resolve();
        if (failure === "module") throw new Error("rate expired");
    """ % json.dumps(failure))
    entry = guest / "index.cjs"
    entry.write_text("""
        process.nextTick(() => console.log("open"));
        import("./rates.mjs").then(
            rates => console.log("invoice", rates.total),
            error => console.log("refused", error.message)
        );
        Promise.resolve().then(() => console.log("read"));
    """)
    fatal = {"microtask": "pricing failed", "tick": "publication failed"}.get(failure)
    expected = "open\nread\nprice\n"
    if failure != "microtask":
        expected += "refused rate expired\n" if failure == "module" else "invoice 42\n"
        expected += "publish\n"
    node = subprocess.run(
        ["node", entry.name], cwd=guest, text=True, capture_output=True,
        env=cli_environment(owner, operator.parent), timeout=15,
    )
    assert node.returncode == int(fatal is not None), node.stderr
    assert node.stdout == expected
    if fatal:
        assert fatal in node.stderr

    graph = invoke("verify", "source-graph", guest.name, entry.name)
    assert [(edge["kind"], edge["specifier"]) for edge in graph["edges"]] == [
        ("dynamic_import", "./rates.mjs")
    ]
    options = ("--frozen-modules", "--frozen-module-graph-hash", graph["input_hash"]) if frozen else ()
    run = invoke(
        "run", entry.relative_to(operator), "--config", "franken_node.toml",
        "--runtime", "franken-engine", "--policy", "balanced", *options,
        expected=fatal is None,
        config={"FRANKEN_NODE_RUNTIME_FROZEN_MODULES": str(frozen).lower()},
    )
    assert run["dispatch"]["used_fallback_runtime"] is False
    assert run["dispatch"]["captured_output"]["stdout"] == node.stdout
    receipt = json.loads(Path(run["receipt_path"]).read_bytes())
    assert receipt == run["receipt"]
    assert receipt["exit_code"] == node.returncode
    if fatal:
        assert fatal in receipt["execution_failure"]
        assert run["dispatch"].get("engine_decision") is None
    elif frozen:
        assert receipt["native_module_graph"]["graph_input_hash"] == graph["input_hash"]
    else:
        assert receipt.get("native_module_graph") is None


def invoice_application(project, invoke):
    package = project / "node_modules/price-book"
    package.mkdir(parents=True)
    (project / "package.json").write_text(json.dumps({
        "name": "invoice-tools", "version": "1.0.0", "main": "index.js",
        "dependencies": {"price-book": "1.0.0"},
    }))
    (package / "package.json").write_text(
        '{"name":"price-book","version":"1.0.0","main":"index.js"}\n'
    )
    (package / "index.js").write_text("module.exports = 165;\n")
    (project / "index.js").write_text("console.log('Invoice total',require('price-book')*3);\n")
    extension = "npm:price-book"
    execution_receipts = project / ".franken-node/state/execution-receipts"
    scan = invoke("trust", "scan", ".")
    assert scan["created_cards"] == 1 and scan["items"][0]["extension_id"] == extension

    def run(denied_by=None):
        before = set(execution_receipts.rglob("*.json"))
        report = invoke(
            "run", "index.js", "--runtime", "franken-engine", "--frozen-modules",
            expected=denied_by is None,
        )
        after = set(execution_receipts.rglob("*.json"))
        if denied_by is None:
            assert report["success"] is True
            assert report["preflight"]["receipt"]["decision"] == "approved"
            assert report["dispatch"]["used_fallback_runtime"] is False
            assert report["dispatch"]["captured_output"]["stdout"] == "Invoice total 495\n"
            assert report["receipt"]["runtime_used"] == "franken_engine"
            saved = Path(report["receipt_path"])
            assert after == before | {saved} and saved not in before
            assert json.loads(saved.read_bytes()) == report["receipt"]
        else:
            assert report["verdict"]["status"] == "blocked"
            assert report["receipt"]["action_name"] == "run_preflight_trust_gate"
            assert report["receipt"]["decision"] == "denied"
            assert "dispatch" not in report and after == before
            assert [
                (v["kind"], v["extension_id"], v["dependency_name"])
                for v in report["verdict"]["violations"]
            ] == [(denied_by, extension, "price-book")]

    return extension, run


def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False,
    ).encode()


def framed(payload):
    return len(payload).to_bytes(8, "little") + payload


def decision_hash(value):
    return hashlib.sha256(b"decision_receipt_hash_v1:" + framed(canonical_json(value))).hexdigest()


def test_signed_trust_decisions_control_later_native_runs(native_project):
    from scripts.check_signed_receipt import verify_receipt_chain

    project, _, invoke = native_project
    extension, run = invoice_application(project, invoke)
    public = bytes.fromhex((project / ".franken-node/keys/receipt-signing.pub").read_text())

    def exported(name, action):
        rows = json.loads((project / name).read_bytes())
        verify_receipt_chain(rows, public)
        [signed] = rows
        assert signed["action_name"] == action
        assert signed["decision"] == "approved"
        return signed

    run()
    quarantine = invoke(
        "trust", "quarantine", "--artifact", extension, "--receipt-out", "quarantine.json",
    )
    assert quarantine["affected_cards"] == 1
    assert quarantine["cards"][0]["active_quarantine"] is True
    quarantine_receipt = exported("quarantine.json", "quarantine")
    run("quarantined")
    release = invoke(
        "trust", "release", "--artifact", extension, "--operator-id", "operator-security",
        "--reason", "package reviewed",
    )
    assert release["released_local_quarantines"] == 1 and release["remaining_quarantines"] == 0
    assert release["cards"][0]["active_quarantine"] is False
    run()
    revoked = invoke("trust", "revoke", extension, "--receipt-out", "revoked.json")
    assert revoked["revocation_status"]["status"] == "revoked"
    assert invoke("trust", "card", extension) == revoked
    revoked_receipt = exported("revoked.json", "revocation")
    run("revoked")
    assert invoke("trust", "scan", ".")["skipped_existing"] == 1
    run("revoked")

    for signed, request, result, evidence in [
        (quarantine_receipt, {"command": "trust.quarantine", "artifact": extension},
         quarantine, "fleet-incident:" + quarantine["fleet_incident_id"]),
        (revoked_receipt, {"command": "trust.revoke", "extension_id": extension},
         revoked, "trust-card:sha256:" + revoked["card_hash"]),
    ]:
        assert hmac.compare_digest(signed["input_hash"], decision_hash(request)), request
        assert hmac.compare_digest(signed["output_hash"], decision_hash(result)), request
        primary, ledger = signed["evidence_refs"]
        assert primary == evidence
        assert ledger.startswith("ledger:sha256:")
        assert len(bytes.fromhex(ledger.removeprefix("ledger:sha256:"))) == 32
    assert quarantine_receipt["evidence_refs"][1] != revoked_receipt["evidence_refs"][1]


@contextmanager
def fleet_coordinator(tmp_path, project, owner, binary):
    """Run an isolated coordinator and retain its own request log across shutdown."""
    token = project / ".franken-node/keys/fleet-control-plane.token"
    events = tmp_path / "coordinator.jsonl"
    errors = tmp_path / "coordinator.stderr"
    with events.open("xb") as stdout, errors.open("xb") as stderr:
        server = subprocess.Popen(
            [binary, "fleet", "serve", "--bind", "127.0.0.1:0",
             "--token-file", token, "--generate-token", "--json"],
            cwd=project, env=cli_environment(owner, tmp_path), stdout=stdout, stderr=stderr,
        )
        try:
            deadline = time.monotonic() + 15
            while b"\n" not in events.read_bytes():
                assert server.poll() is None and time.monotonic() < deadline, errors.read_text()
                time.sleep(0.02)
            ready = json.loads(events.read_bytes().splitlines()[0])
            assert ready["event_code"] == "FLEET_HTTP_LISTENING"
            assert ready["token_generated"] and ready["bound_addr"].startswith("127.0.0.1:")
            if os.name == "posix":
                assert token.stat().st_mode & 0o777 == 0o600
            yield {
                "FRANKEN_NODE_FLEET_CONTROL_PLANE_URL": "http://" + ready["bound_addr"],
                "FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH": str(token),
                "FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS": "15",
            }, events
        finally:
            if server.poll() is None:
                server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
                raise


def verify_fleet_release(report, incident, public):
    """Reconstruct both signed messages using only the wire fields and operator key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    def fields(*values):
        return b"".join(framed(value.encode()) for value in values)

    def verify(signature, scope, payload):
        assert hmac.compare_digest(signature["algorithm"], "ed25519")
        assert hmac.compare_digest(signature["public_key_hex"], public.hex())
        assert hmac.compare_digest(signature["trust_scope"], "fleet_" + scope)
        domain = f"fleet_{scope}_receipt_payload_v1:".encode()
        digest = hashlib.sha256(domain + framed(payload)).hexdigest()
        assert hmac.compare_digest(signature["signed_payload_sha256"], digest)
        key = Ed25519PublicKey.from_public_bytes(public)
        key.verify(bytes.fromhex(signature["signature_hex"]), payload)

    action = report["action"]
    operation = action["operation_id"]
    assert action["success"] and action["action_type"] == "release"
    receipt = action["receipt"]
    assert receipt["operation_id"] == operation and receipt["zone_id"] == "all"
    assert receipt["issuer"] == "cli-fleet-operator"
    decision = receipt["decision_payload"]
    assert decision == {
        "action_type": "release", "incident_id": incident, "scope": {"zone_id": "all"},
        "reason": "manual release via fleet CLI", "event_code": "FLEET-004",
    }
    # Optional extension absent, incident present, then no tenant, node count or severity.
    body = (fields("release") + b"\x00\x01" + fields(incident, "all") + b"\x00\x00\x00"
            + fields(decision["reason"], decision["event_code"]))
    claim = fields(operation, receipt["issuer"], "all", receipt["issued_at"]) + body
    assert receipt["payload_hash"] == hashlib.sha256(b"fleet_receipt_v1:" + claim).hexdigest()
    header = fields(operation, receipt["receipt_id"], receipt["issuer"], receipt["issued_at"],
                    "all", receipt["payload_hash"])
    verify(receipt["signature"], "decision", b"franken_node_fleet_decision_receipt_v1:" + header + body)
    convergence = report["convergence_receipt"].copy()
    signature = convergence.pop("signature")
    verify(signature, "convergence", canonical_json(convergence))
    assert convergence["operation_id"] == operation
    assert convergence["verdict"] == "converged" and not convergence["timed_out"]
    assert convergence["convergence"] == action["convergence"]
    assert action["convergence"]["total_nodes"] == action["convergence"]["converged_nodes"] == 1


def release_with_agent(issue, invoke, agent, incident, config):
    """Wait for a live acknowledgement independent of process startup order."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        release = pool.submit(
            issue, "fleet", "release", "--zone", "all", "--incident", incident, config=config,
        )
        deadline = time.monotonic() + 20
        while True:
            checkpoint = invoke(*agent, config=config)
            # Each --once process observes the full history. A second
            # observation of just the quarantine cannot confirm release.
            count = checkpoint["native_session_drain"]["applied_actions"]["action_count"]
            if count == 2 or release.done():
                break
            assert time.monotonic() < deadline, "release publication did not reach the agent"
            time.sleep(0.05)
        released = release.result(timeout=20)
    assert checkpoint["actions_processed"] == 2
    assert checkpoint["last_action_id"] == released["action"]["operation_id"]
    assert checkpoint["native_session_drain"]["applied_actions"]["action_count"] == 2
    return released, checkpoint


def test_fleet_metrics_preserve_the_live_database_and_zone_boundaries(native_project, tmp_path):
    project, _, invoke = native_project
    extension, _ = invoice_application(project, invoke)
    public = bytes.fromhex((project / ".franken-node/keys/receipt-signing.pub").read_text())
    agent = ("fleet", "agent", "--once", "--node-id", "branch-3", "--zone", "prod")
    assert invoke(*agent)["actions_processed"] == 0
    fleet = project / ".franken-node/state/fleet"
    files = [fleet / "fleet-state.db", fleet / "fleet-state.db-wal"]

    def snapshot():
        return [(file.stat().st_mtime_ns, sha256(file)) for file in files]

    def check_counts(active):
        before = snapshot()
        observed = invoke("ops", "metrics")
        assert observed["fleet_active_quarantines"] == active
        assert observed["fleet_node_records"] == 1
        text = invoke("ops", "metrics", output="stdout").splitlines()
        assert f"franken_node_fleet_active_quarantines {active}" in text
        assert "franken_node_fleet_node_records 1" in text
        return snapshot() == before

    unchanged = [check_counts(0)]
    quarantine = invoke("trust", "quarantine", "--artifact", extension)
    incident = quarantine["fleet_incident_id"]
    unchanged.append(check_counts(1))
    released, _ = release_with_agent(
        invoke, invoke, agent, incident, {"FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS": "15"},
    )
    verify_fleet_release(released, incident, public)
    unchanged.append(check_counts(0))

    # Replay the action history into independent legacy projects
    # with a second affected zone. Only the original zone receives the release.
    first, release = released["state"]["actions"]
    second = {
        **first, "action_id": first["action_id"] + "-eu",
        "action": {**first["action"], "zone_id": "eu"},
    }
    counts = []
    for expected, actions in [(2, [first, second]), (1, [first, second, release])]:
        other = tmp_path / f"outlets-{expected}"
        other.mkdir(mode=0o700)
        invoke("init", "--profile", "balanced", "--out-dir", ".", cwd=other)
        log = other / ".franken-node/state/fleet/actions.jsonl"
        log.write_text("".join(json.dumps(row) + "\n" for row in actions))
        legacy = invoke("ops", "metrics", cwd=other)
        assert not log.with_name("fleet-state.db").exists()
        imported = invoke("fleet", "status", "--zone", "all", cwd=other)
        assert imported["status"]["active_quarantines"] == expected
        assert log.with_name("fleet-state.db").is_file()
        durable = invoke("ops", "metrics", cwd=other)
        counts.append((legacy["fleet_active_quarantines"], durable["fleet_active_quarantines"]))
    assert (counts, unchanged) == ([(2, 2), (1, 1)], [True, True, True])


def test_live_fleet_quarantine_and_release_control_member_execution(
    native_project, tmp_path, runtime_binary,
):
    from scripts.check_signed_receipt import verify_receipt_chain

    member, _, invoke = native_project
    coordinator, issuer = tmp_path / "coordinator", tmp_path / "issuer"
    server_home, issuer_home = tmp_path / "server home", tmp_path / "issuer home"
    for folder, owner in ((coordinator, server_home), (issuer, issuer_home)):
        folder.mkdir(mode=0o700)
        owner.mkdir(mode=0o700)
        invoke("init", "--profile", "balanced", "--out-dir", ".", cwd=folder, owner=owner)

    def issue(*args, **kwargs):
        return invoke(*args, cwd=issuer, owner=issuer_home, **kwargs)

    extension, run = invoice_application(member, invoke)
    invoice_application(issuer, issue)
    public = bytes.fromhex((issuer / ".franken-node/keys/receipt-signing.pub").read_text())
    quarantine = ("trust", "quarantine", "--artifact", extension)
    agent = ("fleet", "agent", "--once", "--node-id", "worker-12", "--zone", "prod")
    status = ("fleet", "status", "--zone", "all")
    with fleet_coordinator(tmp_path, coordinator, server_home, runtime_binary) as (config, events):
        url = config["FRANKEN_NODE_FLEET_CONTROL_PLANE_URL"]
        wrong = issuer_home / "wrong-token"
        wrong.write_text("e1" * 32)
        wrong.chmod(0o600)
        denied = issue(
            *quarantine, "--receipt-out", "denied.json", expected=False,
            config=config | {"FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH": str(wrong)},
        )
        assert "HTTP 401" in denied["error"] and not (issuer / "denied.json").exists()
        assert not issue("trust", "card", extension)["active_quarantine"]
        assert issue(*status, config=config)["state"]["actions"] == []
        unsafe = invoke(
            *agent, config=config | {"XDG_STATE_HOME": str(member / "state")}, expected=False,
        )
        assert "must remain outside guest filesystem root" in unsafe["error"]
        run()
        initial = invoke(*agent, config=config)
        assert initial["actions_processed"] == 0 and initial["live_control_plane"]
        published = issue(*quarantine, "--receipt-out", "decision.json", config=config)
        incident = published["fleet_incident_id"]
        chain = json.loads((issuer / "decision.json").read_bytes())
        verify_receipt_chain(chain, public)
        [signed] = chain
        assert signed["action_name"] == "quarantine" and signed["decision"] == "approved"
        pending = issue(*status, config=config)
        [active] = pending["active_incidents"]
        assert active["target_id"] == extension and active["incident_id"] == incident
        assert active["convergence"]["converged_nodes"] == 0 and not pending["stale_nodes"]
        assert not invoke("trust", "card", extension)["active_quarantine"]
        applied = invoke(*agent, config=config)
        assert applied["actions_processed"] == 1 and "inc-" + applied["last_action_id"] == incident
        assert applied["native_session_drain"]["applied_actions"]["action_count"] == 1
        assert invoke("trust", "card", extension)["active_quarantine"]
        run("quarantined")

        released, checkpoint = release_with_agent(issue, invoke, agent, incident, config)
        verify_fleet_release(released, incident, public)
        assert not invoke("trust", "card", extension)["active_quarantine"]
        run()
        settled = issue(*status, config=config)
        assert settled["active_incidents"] == [] and settled["status"]["active_quarantines"] == 0
        [node] = settled["state"]["nodes"]
        assert (node["node_id"], node["zone_id"]) == ("worker-12", "prod")
        assert node["applied_actions"] == checkpoint["native_session_drain"]["applied_actions"]
        human = issue(*quarantine, config=config, output="stdout")

    # Read the coordinator's durable store after stopping the network service.
    local = invoke(*status, cwd=coordinator, owner=server_home)
    assert local["transport"] == "file" and not local["live_control_plane"]
    assert local["state"]["actions"][:2] == settled["state"]["actions"]
    [latest] = local["active_incidents"]
    assert latest["incident_id"] != incident and latest["target_id"] == extension
    assert f"http-transport incident={latest['incident_id']}" in human
    assert f"transport=http live_control_plane=true control_plane_url={url}" in human
    assert "another fleet agent" not in unsafe["error"]
    for report in (published, pending, released, settled):
        assert report["transport"] == "http" and report["live_control_plane"] is True
        assert report["activated_source"] == "http_control_plane_live"
        assert report["control_plane_url"] == url
    request = {"command": "trust.quarantine", "artifact": extension}
    assert hmac.compare_digest(signed["input_hash"], decision_hash(request))
    assert hmac.compare_digest(signed["output_hash"], decision_hash(published))
    primary, ledger = signed["evidence_refs"]
    assert primary == "fleet-incident:" + incident and ledger.startswith("ledger:sha256:")
    requests = [
        (row["method"], row["path"], row["status"])
        for row in map(json.loads, events.read_bytes().splitlines())
        if row["event_code"] == "FLEET_HTTP_REQUEST"
    ]
    assert ("GET", "/v2/fleet/nodes", 401) in requests
    snapshot = [("GET", f"/v2/fleet/{part}", 200) for part in ("health", "nodes", "state")]
    publish = ("POST", "/v2/fleet/actions", 201)
    assert requests.count(publish) == 3
    assert requests[-7:] == snapshot + snapshot + [publish]


@pytest.fixture
def invoice_capture(native_project):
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
    receipt = json.loads(Path(report["receipt_path"]).read_bytes())
    assert receipt == report["receipt"]
    run_id = receipt["receipt_id"]
    # Pin the operator's public keys before exporting the incident. The
    # recipient has an empty state directory and no original signing keys.
    run_public = (project / ".franken-node/keys/receipt-signing.pub").read_text().strip()
    captures = home / "state/franken-node/runtime-evidence/identity-captures"
    (capture_path,) = captures.glob("*.json")
    identity = json.loads(capture_path.read_bytes())
    assert identity == report["dispatch"]["runtime_evidence_identity_capture"]
    assert not hmac.compare_digest(identity["product_root_verification_key_hex"], run_public)
    captured = invoke("incident", "capture", "--from-run", run_id)
    assert captured["receipt_id"] == run_id
    assert captured["native_replay_available"] is True
    assert captured["effect_count"] == 1
    assert captured["verification"]["receipt_binding"] == "authenticated"
    return report, run_public, identity, captured


def flush_time(paths):
    """Render the newest observed filesystem timestamp at its original precision."""
    seconds, nanos = divmod(max(path.stat().st_mtime_ns for path in paths), 10**9)
    fraction = f"{nanos:09d}"
    while fraction.endswith("000"):
        fraction = fraction[:-3]
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + (
        f".{fraction}" if fraction else ""
    ) + "+00:00"


def test_health_reports_the_selected_build_and_actual_flush(native_project, invoice_capture, tmp_path):
    project, _, invoke = native_project
    empty = tmp_path / "empty project"
    empty.mkdir()
    initial = invoke("ops", "health-check", cwd=empty)
    field = "last_successful_evidence_ledger_flush_timestamp"
    assert initial["pass"] is False and initial[field] is None
    assert initial["active_session_count"] == 0

    report, _, _, _ = invoice_capture
    state = project / ".franken-node/state"
    (incident,) = (state / "incidents").rglob("evidence.v1.json")
    receipt = Path(report["receipt_path"])
    ledger = state / "evidence-ledger.db"
    expected = flush_time([ledger, receipt, incident])
    health = invoke("ops", "health-check", "--structured-logs-jsonl", event_code="OPS_HEALTH_CHECK")
    assert health["schema_version"] == "franken-node/ops-health-check-cli/v1"
    assert health["command"] == "ops.health-check"
    assert health["pass"] is True and health[field] == expected
    plain = invoke("ops", "health-check", output="stdout")
    assert "ops health-check: pass=true" in plain and f"{field}={expected}" in plain

    # Read the expected revisions from the source inputs, independently of
    # the executable. A staged source archive may supply its commit explicitly.
    node = os.environ.get("FRANKEN_NODE_SOURCE_GIT_SHA") or subprocess.check_output(
        ["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=ROOT, text=True, timeout=15,
    ).strip()
    (engine,) = [
        line.split(":", 1)[1].strip()
        for line in (ROOT / ".github/workflows/dist.yml").read_text().splitlines()
        if line.strip().startswith("FRANKEN_ENGINE_REVISION:")
    ]
    pins = {"franken_engine": engine}
    for line in (ROOT / "packaging/source-siblings.tsv").read_text().splitlines():
        if line and not line.startswith("#"):
            name, commit = line.split("\t")
            assert name not in pins
            pins[name] = commit
    assert set(pins) == {"franken_engine", "frankentui", "fastapi_rust", "sqlmodel_rust"}
    for revision in [node, *pins.values()]:
        assert len(revision) == 40 and bytes.fromhex(revision).hex() == revision
    for result in (initial, health):
        assert result["git_sha"] == node
        assert result["sibling_git_shas"] == pins
        assert result["source_revision"]["franken_node_commit"] == node
        assert result["source_revision"]["franken_engine_commit"] == engine
    assert f"git_sha={node}" in plain


def test_metrics_does_not_create_a_new_flush(native_project, invoice_capture):
    project, _, invoke = native_project
    state = project / ".franken-node/state"
    report, _, _, _ = invoice_capture
    (incident,) = (state / "incidents").rglob("evidence.v1.json")
    ledger = state / "evidence-ledger.db"
    files = [ledger, Path(report["receipt_path"]), incident]
    expected = flush_time(files)

    def snapshot():
        return {
            path.name: (path.stat().st_mtime_ns, sha256(path))
            for path in [*files, state / "evidence-ledger.db-wal"]
        }

    before = snapshot()
    field = "last_successful_evidence_ledger_flush_timestamp"
    for _ in range(2):
        metrics = invoke("ops", "metrics")
        assert metrics["health"]["pass"] is True and metrics["health"][field] == expected
        assert metrics[field + "_seconds"] == max(before[p.name][0] for p in files) // 10**9
        assert metrics["execution_receipts"] == metrics["incident_evidence_files"] == 1
        assert metrics["evidence_ledger_spill_entries"] == 1
        assert snapshot() == before
        assert invoke("ops", "health-check")[field] == expected


@pytest.mark.skipif(os.name != "posix", reason="creating unprivileged Unix symbolic links")
def test_health_refuses_borrowed_project_evidence(native_project, invoice_capture, tmp_path):
    project, _, invoke = native_project
    state = project / ".franken-node/state"
    report, _, _, _ = invoice_capture
    links = {
        ".franken-node": state.parent,
        ".franken-node/state": state,
        ".franken-node/state/evidence-ledger.db": state / "evidence-ledger.db",
        ".franken-node/state/spill.jsonl": Path(report["receipt_path"]),
        ".franken-node/state/incidents": state / "incidents",
        ".franken-node/state/execution-receipts": state / "execution-receipts",
        ".franken-node/state/sessions": Path(report["receipt_path"]).parent,
    }
    for index, (relative, source) in enumerate(links.items()):
        workspace = tmp_path / f"separate project {index}"
        link = workspace / relative
        link.parent.mkdir(parents=True)
        assert source.exists()
        link.symlink_to(source, target_is_directory=source.is_dir())
        for command in ("health-check", "metrics"):
            refusal = invoke("ops", command, cwd=workspace, expected=False)
            assert refusal["schema_version"] == "franken-node/ops-error-cli/v1"
            assert refusal["command"] == f"ops.{command}" and refusal["ok"] is False
            assert "local evidence" in refusal["error"]
            assert "pass" not in refusal and "health" not in refusal


def test_authenticated_replay_uses_recorded_source_io_and_policy(
    native_project, invoice_capture, tmp_path,
):
    project, _, invoke = native_project
    _, run_public, identity, captured = invoice_capture
    entry, data = project / "report.js", project / "prices.txt"
    recipient = tmp_path / "recipient"
    recipient.mkdir(mode=0o700)
    run_key, runtime_key = recipient / "run.pub", recipient / "runtime.pub"
    run_key.write_text(run_public + "\n")
    runtime_key.write_text(identity["product_root_verification_key_hex"])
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


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
def test_offline_robot_seeks_preserve_captured_modules_and_effects(project_cli, tmp_path, ext):
    project, _, invoke = project_cli
    invoke("init", "--profile", "legacy-risky", "--out-dir", ".")
    entry, helper = project / f"invoice.{ext}", project / f"rates.{ext}"
    if ext == "cjs":
        helper.write_text("module.exports = 7;\n")
        imports = "const fs = require('fs'); const rate = require('./rates.cjs');"
    else:
        helper.write_text("export default 7;\n")
        imports = "import fs from 'fs'; import rate from './rates.mjs';"
    entry.write_text(imports + """
const start = performance.now();
const units = Number(fs.readFileSync('units.txt', 'utf8'));
const receipt = { subtotal: units * rate, phase: 'priced-order' };
const priced = performance.now();
fs.writeFileSync('posted.txt', String(receipt.subtotal));
receipt.phase = 'posted-order';
const posted = performance.now();
console.log(receipt.phase, receipt.subtotal, start <= priced && priced <= posted);
""")
    units, output = project / "units.txt", project / "posted.txt"
    units.write_text("19")
    run = invoke(
        "run", entry.name, "--capture-replay", "--frozen-modules",
        "--policy", "legacy-risky", "--runtime", "franken-engine",
    )
    assert run["dispatch"]["captured_output"]["stdout"] == "posted-order 133 true\n"
    assert output.read_text() == "133"
    recipient = tmp_path / "offline reviewer"
    recipient.mkdir(mode=0o700)
    run_key, runtime_key = recipient / "run.pub", recipient / "runtime.pub"
    run_key.write_bytes((project / ".franken-node/keys/receipt-signing.pub").read_bytes())
    identity = run["dispatch"]["runtime_evidence_identity_capture"]
    runtime_key.write_text(identity["product_root_verification_key_hex"])
    captured = invoke("incident", "capture", "--from-run", run["receipt"]["receipt_id"])
    assert captured["effect_count"] == 2
    exported = invoke("incident", "bundle", "--id", captured["incident_id"], "--verify")
    bundle = recipient / "invoice.fnbundle"
    bundle.write_bytes((project / exported["bundle_path"]).read_bytes())
    helper.write_text("throw new Error('consulted live rates');\n")
    entry.write_text("throw new Error('consulted live entry');\n")
    units.write_text("100")
    output.write_text("operator edit")
    common = (
        "incident", "replay", "--bundle", bundle, "--execute", "--require-policy-equivalence",
        "--trusted-public-key", run_key, "--trusted-run-public-key", run_key,
        "--trusted-runtime-public-key",
    )
    report = invoke(*common, runtime_key, "--inspect-steps", cwd=recipient, owner=recipient)
    assert report["runtime_origin_verified"] is True
    for field in ("matched", "decisions_match", "lane_match", "host_effects_match", "ir4_witness_match"):
        assert report["execution_result"][field] is True, field
    travel = report["native_time_travel"]
    assert travel["policy_equivalence_certified"] is True
    assert travel["total_ticks"] == 3
    commands = [
        {"cmd": "inspect", "tick": 3}, {"cmd": "goto", "tick": 2}, {"cmd": "inspect"},
        {"cmd": "back"}, {"cmd": "inspect"}, {"cmd": "inspect", "tick": 0},
        {"cmd": "inspect", "tick": 4}, {"cmd": "inspect", "tick": 3}, {"cmd": "inspect"},
    ]

    def robot(key, expected=True):
        return invoke(
            *common, key, "--robot", cwd=recipient, owner=recipient, output="stdout",
            stdin="".join(json.dumps(command) + "\n" for command in commands),
            expected=expected,
        )

    assert robot(run_key, expected=False) == ""
    lines = robot(runtime_key).splitlines()
    assert len(lines) == len(commands)
    assert lines[0] == lines[7] and lines[4] == lines[8]
    responses = [json.loads(line) for line in lines]
    assert responses[6]["ok"] is False and "out of range" in responses[6]["error"]
    assert responses[1]["payload"]["state"]["tick"] == 2
    assert responses[3]["payload"]["state"]["tick"] == 1
    for index, tick in [(0, 3), (2, 2), (4, 1), (5, 0)]:
        reply = responses[index]
        assert reply["ok"] is True, reply.get("error")
        info = reply["payload"]
        assert info["kind"] == "inspection"
        assert info["tick"] == info["snapshot"]["tick"] == tick
        assert "secret_values_redacted" in info
    assert travel["state_snapshot_verified"] is True
    assert travel["state_snapshot"] == responses[0]["payload"]["snapshot"]
    assert "posted-order" in lines[0] and "posted-order" not in lines[2]
    assert "priced-order" in lines[2] and "priced-order" not in lines[4]
    assert "priced-order" not in lines[5] and "posted-order" not in lines[5]
    assert output.read_text() == "operator edit" and units.read_text() == "100"
    assert not (recipient / "posted.txt").exists()


@pytest.fixture(scope="module")
def standalone_verifier():
    return release_binary("release", "franken-verifier")


def test_standalone_verifier_binds_export_run_and_runtime(
    standalone_verifier, native_project, invoice_capture, tmp_path,
):
    from sdk.verifier.bindings.python.franken_verifier import VerifierError, verify_artifact

    project, _, invoke = native_project
    report, run_key, identity, captured = invoice_capture
    receipt = report["receipt"]
    runtime_key = identity["product_root_verification_key_hex"]
    # Give the exporter its own key. Substituting it for the original run
    # authority must fail even when the export itself is correctly signed.
    publisher = tmp_path / "incident publisher"
    publisher.mkdir(mode=0o700)
    invoke("init", "--profile", "balanced", "--out-dir", ".", cwd=publisher, owner=publisher)
    signing_key = publisher / ".franken-node/keys/receipt-signing.key"
    export_key = signing_key.with_suffix(".pub").read_text().strip()
    assert len({export_key, run_key, runtime_key}) == 3
    exported = invoke(
        "incident", "bundle", "--id", captured["incident_id"], "--verify",
        "--receipt-signing-key", signing_key,
    )
    artifact = (project / exported["bundle_path"]).read_bytes()
    recipient = tmp_path / "offline auditor"
    recipient.mkdir(mode=0o700)

    def sdk_audit(data, exporter, run, runtime):
        with chdir(recipient):
            return verify_artifact(
                data, exporter, verifier=standalone_verifier, trusted_run_public_key_hex=run,
                trusted_runtime_public_key_hex=runtime, timeline_from=1,
            )

    def audit(data, exporter=export_key, run=run_key, runtime=runtime_key, refusal=None):
        result = subprocess.run(
            [standalone_verifier, "verify", "--format", "incident-bundle", "--timeline-from", "1",
             "--trusted-key-hex", exporter, "--trusted-run-key-hex", run,
             "--trusted-runtime-key-hex", runtime],
            input=data, capture_output=True, timeout=30, cwd=recipient,
            env=cli_environment(recipient, recipient),
        )
        assert result.returncode == (1 if refusal else 0), (result.stdout[:600], result.stderr[:600])
        verdict = json.loads(result.stdout)
        assert verdict["schema_version"] == "franken-verifier-cli/v1"
        if refusal:
            assert verdict["verdict"] == "rejected"
            assert verdict["error"]["code"] == refusal
            assert "scope" not in verdict and "facts" not in verdict
            with pytest.raises(VerifierError) as rejected:
                sdk_audit(data, exporter, run, runtime)
            assert rejected.value.code == refusal
            assert rejected.value.exit_code == result.returncode
            assert str(rejected.value) == verdict["error"]["message"]
            assert rejected.value.stderr == result.stderr
        return verdict

    checked = audit(artifact)
    assert checked["verdict"] == "verified"
    assert checked["format"] == "incident-bundle"
    assert checked["scope"] == "authenticated_runtime_incident"
    assert hmac.compare_digest(checked["artifact_sha256"], hashlib.sha256(artifact).hexdigest())
    facts = checked["facts"]
    assert facts["incident_id"] == captured["incident_id"]
    assert hmac.compare_digest(facts["signer_public_key_hex"], export_key)
    assert facts["run_origin"]["receipt_id"] == receipt["receipt_id"]
    assert hmac.compare_digest(facts["run_origin"]["receipt_hash"], receipt["receipt_hash"])
    assert hmac.compare_digest(facts["run_origin"]["signer_public_key_hex"], run_key)
    assert hmac.compare_digest(facts["runtime_origin"]["session_nonce"], identity["session_nonce"])
    assert facts["runtime_origin"]["product_root_key_id"] == identity["product_root_key_id"]
    assert hmac.compare_digest(
        facts["native_capture"]["payload_sha256"], receipt["native_replay_payload_sha256"],
    )
    assert facts["native_capture"]["host_io_exchange_count"] == facts["event_count"] == 1
    [effect] = report["dispatch"]["host_effect_ledger"]["entries"]
    page = facts["timeline_page"]
    assert page["first_sequence"] == 1 and page["next_sequence"] is None
    [event] = page["events"]
    assert event["sequence_number"] == 1
    assert event["effect"] == {
        "effect_kind": "fs_read", "outcome": "allowed",
        "chain_hash": effect["chain_hash"], "receipt_hash": effect["receipt_hash"],
    }

    audit(artifact, exporter=run_key, refusal="SIGNER_UNTRUSTED")
    audit(artifact, run=export_key, refusal="RUN_ORIGIN_SIGNATURE_INVALID")
    audit(artifact, runtime=run_key, refusal="RUNTIME_ORIGIN_SIGNER_UNTRUSTED")
    original = receipt["receipt_id"].encode("ascii")
    assert original in artifact
    altered = original[:-1] + (b"0" if original[-1:] != b"0" else b"1")
    audit(artifact.replace(original, altered), refusal="INTEGRITY_MISMATCH")
    # A previous rejection must not poison a later verification.
    assert sdk_audit(artifact, export_key, run_key, runtime_key) == checked
    assert not list(recipient.iterdir())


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
    assert hmac.compare_digest(report["signature"]["scheme"], "ed25519")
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
