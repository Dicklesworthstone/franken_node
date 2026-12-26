"""Install real SRI-pinned archives into fresh application directories."""
import base64
import hashlib
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import install_locked_packages as installer
from scripts import npm_builtin_usage as usage
from scripts import project_compat_runner as runner
from scripts import project_scanner as scanner


def archive(entries):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for name, value in entries:
            info = tarfile.TarInfo("package/" + name)
            if value is None:
                info.type = tarfile.SYMTYPE
                info.linkname = "index.js"
                tar.addfile(info)
            else:
                raw = value if isinstance(value, bytes) else value.encode()
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
    return buffer.getvalue()


def sri(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()


def fixture(base, *, development=False):
    project = base / "application"
    project.mkdir()
    root = {
        "name": "installed-example", "version": "1.0.0",
        "dependencies": {"@fixture/dual": "^1.0.0", "leaf": "2.0.0", "peer": "~1.2.0"},
        "optionalDependencies": {"absent": "1.0.0", "extra": "*"},
    }
    (project / "main.js").write_text(
        'console.log(require("@fixture/dual") + ":" + require("leaf") + ":" + require("extra"));\n'
    )
    (project / "main.mjs").write_text(
        'import result from "@fixture/dual";\nconsole.log(result);\n'
    )
    packages = {"": root}
    archives = []

    def add(where, name, version, files, **spec):
        manifest = {"name": name, "version": version, **spec}
        raw = archive([("package.json", json.dumps(manifest)), *files.items()])
        target = base / f"package-{len(archives)}.tgz"
        target.write_bytes(raw)
        archives.append(target)
        packages["node_modules/" + where] = {
            "version": version, "integrity": sri(raw),
            "resolved": f"https://registry.invalid/{name}/{version}.tgz",
            **{k: spec[k] for k in ("dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta")
               if k in spec},
        }

    add("@fixture/dual", "@fixture/dual", "1.1.0", {
        "main.cjs": 'module.exports = "require:" + require("leaf") + ":" + require("peer");\n',
        "main.mjs": 'export default "import";\n',
    }, exports={".": {"require": "./main.cjs", "import": "./main.mjs"}},
        dependencies={"leaf": "^1.0.0"},
        peerDependencies={"peer": "^1.0.0", "missing-peer": "*"},
        peerDependenciesMeta={"missing-peer": {"optional": True}})
    add("@fixture/dual/node_modules/leaf", "leaf", "1.0.0", {"index.js": 'module.exports="inner";'})
    add("leaf", "leaf", "2.0.0", {"index.js": 'module.exports="outer";'})
    add("peer", "peer", "1.2.3", {"index.js": 'module.exports="peer";'})
    add("extra", "extra", "1.0.0", {"index.js": 'module.exports="optional";'})
    packages["node_modules/extra"]["optional"] = True
    if development:
        # A development declaration is also needed by a runtime peer. The tool
        # shares an optional dependency and has a private cyclic dependency.
        root["devDependencies"] = {"@tools/build": "1", "peer": root["dependencies"].pop("peer")}
        packages["node_modules/extra"].pop("optional")
        packages["node_modules/extra"]["devOptional"] = True
        add("@tools/build", "@tools/build", "1.0.0", {"index.js": "module.exports = 'tool';"},
            dependencies={"extra": "*", "leaf": "2"}, optionalDependencies={"node-addon-api": "^1"})
        add("@tools/build/node_modules/node-addon-api", "node-addon-api", "1.0.0",
            {"index.js": "module.exports = 'dev';"}, dependencies={"@tools/build": "1"})
        for path in ("node_modules/@tools/build", "node_modules/@tools/build/node_modules/node-addon-api"):
            packages[path]["dev"] = True
        packages["node_modules/@tools/build/node_modules/node-addon-api"]["optional"] = True
    (project / "package.json").write_text(json.dumps(root))
    lock = {"lockfileVersion": 3, "packages": packages}
    (project / "package-lock.json").write_text(json.dumps(lock))
    return project, base / "offline-cache", archives


def invoke(project, cache, archives=(), *options, error=None):
    args = [sys.executable, str(installer.__file__), str(project), "--cache", str(cache), "--json"]
    for path in archives:
        args.extend(["--archive", str(path)])
    result = subprocess.run([*args, *options], text=True, capture_output=True, timeout=20, check=False)
    assert result.returncode == (1 if error else 0), (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["ok"] == (error is None)
    assert report.get("code") == error
    assert report["policy"] == {
        "network": "denied", "lifecycle_scripts": "denied", "native_addons": "denied",
    }
    return report


def read_tree(project):
    root = project / "node_modules"
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def v2_fixture(base):
    project, cache, archives = fixture(base, development=True)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    packages = doc["packages"]
    packages[""]["dependencies"]["aliased"] = "npm:leaf@^2"
    packages["node_modules/aliased"] = {**packages["node_modules/leaf"], "name": "leaf"}
    (project / "package.json").write_text(json.dumps(packages[""]))

    def legacy(name, version, **fields):
        record = packages["node_modules/" + name]
        return {"version": version, "resolved": record["resolved"], "integrity": record["integrity"], **fields}

    # npm's nested view describes physical children. Peer requests live
    # only in packages, while optional requests are listed under requires.
    doc.update(lockfileVersion=2, requires=True, dependencies={
        "@fixture/dual": legacy("@fixture/dual", "1.1.0", requires={"leaf": "^1.0.0"}, dependencies={
            "leaf": legacy("@fixture/dual/node_modules/leaf", "1.0.0")}),
        "leaf": legacy("leaf", "2.0.0"),
        "aliased": legacy("aliased", "npm:leaf@2.0.0"),
        "peer": legacy("peer", "1.2.3"),
        "extra": legacy("extra", "1.0.0", devOptional=True),
        "@tools/build": legacy("@tools/build", "1.0.0", dev=True,
                               requires={"leaf": "2", "extra": "*", "node-addon-api": "^1"}, dependencies={
            "node-addon-api": legacy("@tools/build/node_modules/node-addon-api", "1.0.0",
                                     dev=True, optional=True, requires={"@tools/build": "1"})}),
    })
    lock.write_text(json.dumps(doc))
    return project, cache, archives


@pytest.mark.parametrize("filename", ["package-lock.json", "npm-shrinkwrap.json"])
@pytest.mark.parametrize("omit_dev", [False, True])
def test_v2_offline_install_matches_v3_without_double_counting(tmp_path, filename, omit_dev):
    project, cache, archives = v2_fixture(tmp_path)
    lock = project / filename
    if filename != "package-lock.json":
        (project / "package-lock.json").rename(lock)
    original = lock.read_bytes()
    options = ["--omit-dev"] if omit_dev else []
    result = invoke(project, cache, archives[:5] if omit_dev else archives, *options)
    assert lock.read_bytes() == original
    assert result["lock"] == filename and result["lockfile_version"] == 2
    assert result["cache_imports"] == (5 if omit_dev else 7)
    assert len(result["packages"]) == (6 if omit_dev else 8)
    assert invoke(project, cache, (), "--verify-only", *options)["tree_sha256"] == result["tree_sha256"]
    observed = subprocess.run(["node", "--no-global-search-paths", "-e",
                               "require('./main.js'); console.log(require('aliased'));"],
                              cwd=project, check=True, env={"PATH": os.environ["PATH"]},
                              capture_output=True, timeout=10)
    assert (observed.stdout, observed.stderr) == (b"require:inner:peer:outer:optional\nouter\n", b"")
    other = tmp_path / "v3"
    other.mkdir()
    (other / "package.json").write_bytes((project / "package.json").read_bytes())
    (other / filename).write_text(json.dumps({"lockfileVersion": 3, "packages": json.loads(original)["packages"]}))
    rebuilt = invoke(other, cache, (), *options)
    assert rebuilt["lockfile_version"] == 3 and rebuilt["lock_sha256"] != result["lock_sha256"]
    assert rebuilt["cache_imports"] == 0 and read_tree(other) == read_tree(project)
    assert rebuilt["install_sha256"] != result["install_sha256"]
    invoke(other, cache, (), *options, "--verify-only", "--expect-install-sha256", result["install_sha256"],
           error="install_mismatch")
    for key in ("packages", "routes", "tree_sha256", "file_count"):
        assert rebuilt[key] == result[key]
    request = project_request(tmp_path)
    captured, = runner.capture_project(project, request, include_installed=True)["cases"]
    checked = runner.verify_installed_capture(captured, project, cache, runner.Cancellation(), omit_dev=omit_dev)
    assert checked["lockfile_version"] == 2 and checked["tree_sha256"] == result["tree_sha256"]


def test_v2_legacy_only_drift_invalidates_existing_installation(tmp_path):
    project, cache, archives = v2_fixture(tmp_path)
    installed = invoke(project, cache, archives[:5], "--omit-dev")
    tree = read_tree(project)
    cached = {p.name: p.read_bytes() for p in cache.glob("*.tgz")}
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    checked = [*scanner, "--verify-installed-cache", str(cache), "--omit-dev"]
    verify = [sys.executable, str(installer.__file__), str(project), "--cache", str(cache),
              "--verify-only", "--omit-dev"]
    for command in (checked, verify):
        output = subprocess.check_output(command, text=True, timeout=15)
        assert "Verified package-lock.json (npm lockfile v2)" in output
    before = json.loads(subprocess.check_output([*checked, "--json"], timeout=15))
    summary = before["installed_dependencies"]
    assert summary["lockfile_version"] == 2 and summary["package_count"] == 6
    assert summary["tree_sha256"] == installed["tree_sha256"]
    alias, = [dep for dep in before["dependencies"] if dep["package_path"] == "node_modules/aliased"]
    assert (alias["name"], alias["version"]) == ("leaf", "2.0.0")

    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    doc["dependencies"]["@tools/build"]["integrity"] = doc["dependencies"]["leaf"]["integrity"]
    lock.write_text(json.dumps(doc))
    inventory = json.loads(subprocess.check_output([*scanner, "--json"], timeout=15))
    assert inventory["dependencies"] == before["dependencies"]
    assert "installed_dependencies" not in inventory
    failed = subprocess.run([*checked, "--json"], capture_output=True, timeout=15, check=False)
    assert failed.returncode == 2 and "lock_conflict" in json.loads(failed.stdout)["error"]
    invoke(project, cache, (), "--omit-dev", "--verify-only", error="lock_conflict")
    assert read_tree(project) == tree and {p.name: p.read_bytes() for p in cache.glob("*.tgz")} == cached


@pytest.mark.parametrize("mutation,error", [
    ("extra", "lock_conflict"), ("missing", "lock_conflict"), ("wrong_depth", "lock_conflict"),
    ("alias", "lock_conflict"), ("integrity", "lock_conflict"), ("resolved", "lock_conflict"),
    ("dev_child", "lock_conflict"), ("optional", "lock_conflict"), ("peer", "lock_conflict"),
    ("range", "lock_conflict"), ("flag_type", "invalid_metadata"), ("nested_type", "lock_conflict"),
    ("bundled", "unsupported_metadata"), ("root", "unsupported_lock"), ("no_requires", "unsupported_lock"),
    ("null_resolved", "invalid_metadata"), ("legacy_only", "unsupported_lock"),
    ("v1", "unsupported_lock"), ("v4", "unsupported_lock"), ("float", "unsupported_lock"),
])
def test_v2_conflicts_refused_before_cache_access_even_for_omitted_tools(tmp_path, mutation, error):
    project, cache, archives = v2_fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    old = doc["dependencies"]
    tool = old["@tools/build"]
    if mutation == "extra":
        old["unlisted"] = old["leaf"]
    elif mutation == "missing":
        old.pop("peer")
    elif mutation == "wrong_depth":
        tool["dependencies"]["leaf"] = old["@fixture/dual"]["dependencies"].pop("leaf")
    elif mutation == "alias":
        old["aliased"]["version"] = "2.0.0"
    elif mutation == "integrity":
        old["leaf"]["integrity"] = old["peer"]["integrity"]
    elif mutation == "resolved":
        old["leaf"]["resolved"] = old["peer"]["resolved"]
    elif mutation == "dev_child":
        tool["dependencies"]["node-addon-api"]["version"] = "1.0.1"
    elif mutation == "optional":
        tool["requires"].pop("node-addon-api")
    elif mutation == "peer":
        old["@fixture/dual"]["requires"]["peer"] = "^1.0.0"
    elif mutation == "range":
        tool["requires"]["leaf"] = "^2"
    elif mutation == "flag_type":
        tool["dev"] = 1
    elif mutation == "nested_type":
        tool["dependencies"] = []
    elif mutation == "bundled":
        tool["bundled"] = True
    elif mutation == "root":
        doc["requires"] = False
    elif mutation == "no_requires":
        doc.pop("requires")
    elif mutation == "null_resolved":
        doc["packages"]["node_modules/leaf"].pop("resolved")
        old["leaf"]["resolved"] = None
    elif mutation == "legacy_only":
        doc.pop("packages")
    else:
        doc["lockfileVersion"] = {"v1": 1, "v4": 4, "float": 2.0}[mutation]
    lock.write_text(json.dumps(doc))
    invoke(project, cache, archives[:5], "--omit-dev", error=error)
    assert not cache.exists() and not (project / "node_modules").exists()


def npm_object(root, archive):
    digest = hashlib.sha512(archive.read_bytes()).hexdigest()
    return root / "_cacache" / "content-v2" / "sha512" / digest[:2] / digest[2:4] / digest[4:]


def seed_npm_cache(root, archives):
    for path in archives:
        target = npm_object(root, path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())


@pytest.mark.parametrize("version", [2, 3])
def test_cache_only_transfers_a_pinned_selection_to_a_clean_project(tmp_path, version):
    project, cache, archives = v2_fixture(tmp_path) if version == 2 else fixture(tmp_path, development=True)
    npm = tmp_path / "npm"
    seed_npm_cache(npm, archives[:5])
    stale = project / "node_modules/local/keep.js"
    stale.parent.mkdir(parents=True)
    stale.write_bytes(b"untouched")
    reviewed = scanner.scan_project(project, archive_cache=(npm, "npm"), omit_dev=True)["archive_dependencies"]
    pin = reviewed["install_sha256"]
    options = ["--omit-dev", "--expect-install-sha256", pin]
    cached = invoke(project, cache, archives[:1], "--npm-cache", npm, "--cache-only", *options)
    assert cached["outcome"] == "cache_ready" and cached["install_sha256"] == pin
    assert cached["cache_imports"] == 5 and cached["npm_cache_imports"] == 4
    assert read_tree(project) == {"local/keep.js": b"untouched"} and not list(project.glob(".franken-install-*"))
    assert {p.name for p in cache.iterdir()} == {hashlib.sha512(p.read_bytes()).hexdigest() + ".tgz"
                                                for p in archives[:5]}
    invoke(project, cache, (), *options, "--verify-only", error="tree_conflict")
    app = tmp_path / "deploy"
    app.mkdir()
    for name in ("package.json", "package-lock.json", "main.js"):
        shutil.copyfile(project / name, app / name)
    portable = tmp_path / "offline"
    shutil.copytree(cache, portable)
    ready = invoke(app, portable, (), "--cache-only", *options)
    assert ready["cache_imports"] == 0 and not (app / "node_modules").exists()
    installed = invoke(app, portable, (), *options)
    assert installed["outcome"] == "installed" and installed["cache_imports"] == 0
    assert installed["tree_sha256"] == reviewed["tree_sha256"]
    assert installed["install_sha256"] == pin
    verified = invoke(app, portable, (), "--verify-only", *options)
    assert verified["outcome"] == "verified_existing" and verified["install_sha256"] == pin
    checked = scanner.scan_project(app, verify_installed_cache=portable, omit_dev=True, expected_install_sha256=pin)
    assert checked["installed_dependencies"]["install_sha256"] == pin
    proc = subprocess.run(["node", "--no-global-search-paths", "main.js"], cwd=app, timeout=15,
                          capture_output=True, check=True, env={"PATH": os.environ["PATH"]})
    assert proc.stdout == b"require:inner:peer:outer:optional\n" and not proc.stderr


@pytest.mark.parametrize("change", ["manifest", "lock", "lock_name", "dev", "optional", "bin"])
def test_install_pin_rejects_drift_before_import_or_publication(tmp_path, change):
    project, cache, archives = fixture(tmp_path)
    npm = tmp_path / "npm"
    seed_npm_cache(npm, archives)
    reviewed = scanner.scan_project(project, archive_cache=(npm, "npm"))["archive_dependencies"]
    lock = project / "package-lock.json"
    options = []
    if change == "lock_name":
        lock.rename(project / "npm-shrinkwrap.json")
    elif change in ("manifest", "lock"):
        path = lock if change == "lock" else project / "package.json"
        with path.open("ab") as stream:
            stream.write(b"\n")
    else:
        options.append({"dev": "--omit-dev", "optional": "--omit-optional", "bin": "--no-bin-links"}[change])
    pin = reviewed["install_sha256"]
    for mode in ([], ["--cache-only"]):
        invoke(project, cache, (), "--npm-cache", npm, *options, *mode, "--expect-install-sha256", pin,
               error="install_mismatch")
        assert not list(cache.glob("*")) and not list(project.glob(".franken-install-*"))
        assert not (project / "node_modules").exists()
    # These are independently valid selections. Only the optional selection
    # changes the installed bytes, so a plain tree pin cannot distinguish the rest.
    actual = invoke(project, cache, (), "--npm-cache", npm, "--cache-only", *options)
    assert actual["install_sha256"] != pin
    assert (actual["tree_sha256"] == reviewed["tree_sha256"]) == (change != "optional")


def test_cache_only_cancel_and_resume_preserves_verified_objects(tmp_path):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(tmp_path / "npm", archives)
    pin = scanner.scan_project(project, archive_cache=(tmp_path / "npm", "npm"))["archive_dependencies"]["install_sha256"]

    def interrupt():
        if next(cache.glob("*.tgz"), None):
            raise installer.Refusal("cancelled", "stop during cache import")

    with pytest.raises(installer.Refusal, match="stop during cache import"):
        installer.install(project, cache, archives, interrupt, cache_only=True, expected_install_sha256=pin)
    saved, = cache.iterdir()
    assert saved.name == hashlib.sha512(saved.read_bytes()).hexdigest() + ".tgz"
    before = saved.stat().st_ino
    invoke(project, cache, (), "--cache-only", error="cache_miss")
    ready = invoke(project, cache, (), "--cache-only", "--expect-install-sha256", pin,
                   "--npm-cache", tmp_path / "npm")
    assert ready["cache_imports"] == 4 and saved.stat().st_ino == before
    with saved.open("ab") as stream:
        stream.write(b"x")
    invoke(project, cache, (), "--cache-only", "--npm-cache", tmp_path / "npm", error="integrity_mismatch")
    assert not (project / "node_modules").exists() and not list(project.glob(".franken-install-*"))


def test_install_pin_cli_rejects_mixed_modes_and_unverifiable_requests(tmp_path, capsys):
    project, cache, archives = fixture(tmp_path)
    cmd = [sys.executable, installer.__file__, str(project), "--cache", str(cache), "--cache-only"]
    for path in archives:
        cmd.extend(["--archive", str(path)])
    output = subprocess.check_output(cmd, text=True, timeout=15)
    assert "cache_ready 5 packages" in output and "No node_modules installation was inspected" in output
    ready = invoke(project, cache, (), "--cache-only")
    pin = ready["install_sha256"]
    assert f"Install SHA-256 {pin}" in output
    flag = "--expect-install-sha256"
    invoke(project, cache, (), "--cache-only", "--verify-only", error="invalid_option")
    for extra in ([flag, pin, flag, pin], [flag, "A" * 64], [flag, "sha256:" + pin], [flag, ""]):
        invoke(project, cache, (), *extra, error="invalid_option")
    scan = [sys.executable, scanner.__file__, str(project), "--json"]
    dest = tmp_path / "run"
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--bin", sys.executable, "--artifacts-dir", str(dest)]
    source = ["--from-locked-cache", str(cache)]
    for opts, detail in [([flag, pin], "requires a verified npm cache"),
                         ([*source, flag, pin, flag, pin], "only once"),
                         ([*source, flag, "not-a-pin"], "64 lowercase"),
                         ([*source, flag, pin, "--omit-dev"], "install_mismatch")]:
        rejected = subprocess.run([*scan, *opts], capture_output=True, timeout=15)
        assert rejected.returncode == 2 and detail in json.loads(rejected.stdout)["error"]
        assert runner.main([*args, *opts]) == 2
        assert detail in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists()
    assert not (project / "node_modules").exists()


def test_duplicate_review_options_refuse_before_project_reads_or_runtime_probes(tmp_path, capsys):
    dest = tmp_path / "unstarted"
    pin = "sha256:" + "a" * 64
    for option, values, replacement in [
        ("--expect-corpus-sha256", [pin], ["sha256:" + "b" * 64]),
        ("--expect-selection-sha256", [pin], ["sha256:" + "c" * 64]),
        ("--expect-output-grants-sha256", [pin], ["none"]),
        ("--expect-staged-output-dirs-sha256", ["none"], [pin]),
        ("--expect-source", ["1" * 40, "2" * 40], ["3" * 40, "4" * 40]),
        ("--expect-install-sha256", ["a" * 64], ["0" * 64]),
        ("--expect-npm-tree-sha256", ["b" * 64], ["0" * 64]),
        ("--refresh-npm-trust", ["c" * 64], ["0" * 64]),
        ("--frozen-module-graph-hash", [pin], ["sha256:" + "d" * 64]),
        ("--output-scope", ["first", pin], ["second", pin]),
        ("--baseline-report", ["first"], ["second"]),
        ("--reference-change", ["update"], ["drift"]),
        ("--policy", ["all"], ["balanced"]),
        ("--bin", [sys.executable], ["missing"]),
        ("--node", ["node"], ["missing"]),
    ]:
        for last in (values, replacement):
            for mode in ([], ["--prepare-only"]):
                args = ["--corpus", str(tmp_path / "absent"), "--artifacts-dir", str(dest),
                        option, *values, option, *last, *mode]
                assert runner.main(args) == 2
                result = json.loads(capsys.readouterr().out)
                schema = runner.MATRIX_REPORT_SCHEMA if option == "--policy" else runner.REPORT_SCHEMA
                assert result["schema_version"] == (runner.PREPARATION_SCHEMA if mode else schema)
                assert result["verdict"] == "ERROR" and f"supply {option} only once" in result["detail"]
                assert not dest.exists()


def test_duplicate_cache_paths_cannot_redirect_scan_comparison_or_publication(tmp_path, capsys):
    project, cache, archives = fixture(tmp_path)
    other = tmp_path / "other"
    seed_npm_cache(other, archives)
    for extra in (["--cache", other], ["--npm-cache", cache, "--npm-cache", other], ["--timeout", "0", "--timeout", "60"]):
        invoke(project, cache, archives, *extra, error="invalid_option")
        assert not cache.exists() and not (project / "node_modules").exists()
        assert not list(other.glob("*.tgz"))
    dest = tmp_path / "refused"
    for option in ("--from-npm-cache", "--from-locked-cache", "--verify-installed-cache"):
        opts = [option, str(cache), option, str(other)]
        result = subprocess.run([sys.executable, scanner.__file__, str(project), *opts, "--json"],
                                capture_output=True, timeout=15)
        assert result.returncode == 2 and f"supply {option} only once" in json.loads(result.stdout)["error"]
        assert runner.main(["--project-dir", str(project), "--project-contract", "missing", *opts,
                            "--artifacts-dir", str(dest)]) == 2
        assert f"supply {option} only once" in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists() and not cache.exists()


def test_npm_cache_only_supplies_missing_digests_and_is_disposable(tmp_path):
    project, cache, archives = fixture(tmp_path)
    source = tmp_path / "npm"
    seed_npm_cache(source, archives[2:])
    # One explicit file, one already in the installer cache, three in npm.
    cache.mkdir()
    raw = archives[1].read_bytes()
    (cache / (hashlib.sha512(raw).hexdigest() + ".tgz")).write_bytes(raw)
    # Cached content is addressed by digest. No npm index or URL lookup.
    (source / "_cacache/index-v5").write_bytes(b"not an index")
    before = {p: p.read_bytes() for p in source.rglob("*") if p.is_file()}
    invoke(project, cache, archives[:1], error="cache_miss")
    installed = invoke(project, cache, archives[:1], "--npm-cache", source)
    assert installed["cache_imports"] == 4 and installed["npm_cache_imports"] == 3
    assert {p: p.read_bytes() for p in source.rglob("*") if p.is_file()} == before
    assert {p.read_bytes() for p in cache.glob("*.tgz")} == {p.read_bytes() for p in archives}
    assert invoke(project, cache, (), "--npm-cache", source)["npm_cache_imports"] == 0
    source.rename(tmp_path / "offline-npm")
    assert invoke(project, cache, (), "--verify-only")["tree_sha256"] == installed["tree_sha256"]
    fresh = tmp_path / "new"
    fresh.mkdir()
    for name in ("package.json", "package-lock.json", "main.js", "main.mjs"):
        (fresh / name).write_bytes((project / name).read_bytes())
    assert invoke(fresh, cache)["tree_sha256"] == installed["tree_sha256"]
    assert read_tree(fresh) == read_tree(project)
    for entry, output in [("main.js", b"require:inner:peer:outer:optional\n"), ("main.mjs", b"import\n")]:
        run = subprocess.run(["node", "--no-global-search-paths", entry], cwd=fresh, capture_output=True,
                             env={"PATH": os.environ["PATH"]}, timeout=10, check=True)
        assert run.stdout == output and not run.stderr


@pytest.mark.parametrize("kind,error", [
    ("absent", "cache_miss"), ("corrupt", "integrity_mismatch"), ("link", "invalid_file"),
    ("shard-link", "invalid_layout"), ("too-large", "invalid_file"), ("existing", "integrity_mismatch"),
])
def test_npm_cache_refusal_preserves_installation_and_cache(tmp_path, kind, error):
    project, cache, archives = fixture(tmp_path)
    invoke(project, tmp_path / "initial", archives)
    before = read_tree(project)
    source = tmp_path / "npm"
    seed_npm_cache(source, archives[:-1])
    target = npm_object(source, archives[-1])
    target.parent.mkdir(parents=True, exist_ok=True)
    cache.mkdir()
    if kind == "corrupt":
        target.write_bytes(archives[1].read_bytes())
    elif kind == "link":
        target.symlink_to(archives[-1])
    elif kind == "shard-link":
        target.write_bytes(archives[-1].read_bytes())
        shard = target.parent.rename(tmp_path / "outside")
        target.parent.symlink_to(shard, target_is_directory=True)
    elif kind == "too-large":
        with target.open("xb") as stream:
            stream.truncate(installer.MAX_ARCHIVE + 1)
    elif kind == "existing":
        target.write_bytes(archives[-1].read_bytes())
        digest = hashlib.sha512(archives[-1].read_bytes()).hexdigest()
        (cache / (digest + ".tgz")).write_bytes(b"bad")
    existing = {p: p.read_bytes() for p in cache.iterdir()}
    invoke(project, cache, (), "--npm-cache", source, error=error)
    assert read_tree(project) == before
    assert {p: p.read_bytes() for p in cache.iterdir()} == existing


def test_npm_import_rejects_overlaps_and_read_only_verification(tmp_path):
    project, cache, archives = fixture(tmp_path)
    source = tmp_path / "npm"
    seed_npm_cache(source, archives)
    link = tmp_path / "alias"
    link.symlink_to(source, target_is_directory=True)
    for dest, origin in [(cache, project), (cache, project / "npm"), (cache, tmp_path),
                         (source, source), (source / "inner", source), (cache, cache / "npm"),
                         (cache, link), (link / "inner", source)]:
        invoke(project, dest, (), "--npm-cache", origin, error="invalid_layout")
    invoke(project, cache, (), "--verify-only", "--npm-cache", source, error="invalid_option")
    assert not cache.exists() and not (source / "inner").exists()
    assert not (project / "node_modules").exists()


def test_npm_import_resumes_after_partial_cache_fill(tmp_path):
    project, cache, archives = fixture(tmp_path)
    source = tmp_path / "npm"
    seed_npm_cache(source, archives)

    def interrupt():
        if cache.exists() and next(cache.glob("*.tgz"), None):
            raise installer.Refusal("cancelled", "interrupt cache population")

    with pytest.raises(installer.Refusal, match="interrupt cache population"):
        installer.install(project, cache, [], interrupt, npm_cache=source)
    assert not (project / "node_modules").exists()
    cached, = cache.glob("*.tgz")
    assert cached.name == hashlib.sha512(cached.read_bytes()).hexdigest() + ".tgz"
    result = invoke(project, cache, (), "--npm-cache", source)
    assert result["cache_imports"] == result["npm_cache_imports"] == 4
    assert invoke(project, cache, (), "--verify-only")["tree_sha256"] == result["tree_sha256"]


def test_npm_import_shares_the_input_byte_limit_with_explicit_archives(tmp_path, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    source = tmp_path / "npm"
    seed_npm_cache(source, archives[1:])
    total = sum(path.stat().st_size for path in archives)
    monkeypatch.setattr(installer, "MAX_INPUT", total - 1)
    with pytest.raises(installer.Refusal) as error:
        installer.install(project, cache, archives[:1], lambda: None, npm_cache=source)
    assert error.value.code == "invalid_file"
    assert not list(cache.iterdir()) and not (project / "node_modules").exists()
    monkeypatch.setattr(installer, "MAX_INPUT", total)
    result = installer.install(project, cache, archives[:1], lambda: None, npm_cache=source)
    assert (result["cache_imports"], result["npm_cache_imports"]) == (5, 4)


def project_request(tmp_path, entry="main.js", sources=None, *, case_id="installed-project"):
    path = tmp_path / f"{case_id}.json"
    path.write_text(json.dumps({
        "schema_version": runner.CAPTURE_SCHEMA, "id": case_id,
        "category": "npm", "entry": entry, "sources": sources or [entry],
        "expected": {"stdout": ("import\n" if entry == "main.mjs" else "require:inner:peer:outer:optional\n"),
                     "stderr": "", "exit_code": 0},
    }))
    return path


def dual_contracts(tmp_path):
    return [project_request(tmp_path, "main.js", ["main.js", "main.mjs"], case_id="use-require"),
            project_request(tmp_path, "main.mjs", ["main.mjs", "main.js"], case_id="use-import")]


def test_repeated_project_contract_rejects_bad_inputs_even_when_unselected(tmp_path, capsys):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives)
    common, module = dual_contracts(tmp_path)
    different = project_request(tmp_path)
    invalid = project_request(tmp_path, "missing.js", ["main.js", "main.mjs"], case_id="bad-entry")
    dest = tmp_path / "blocked"
    args = ["--project-dir", str(project), "--from-npm-cache", str(cache), "--bin", sys.executable,
            "--artifacts-dir", str(dest), "--case", "use-import"]
    for path, error in [(tmp_path / "missing.json", "missing.json"), (module, "duplicate case id"),
                        (different, "same sources"), (invalid, "entry must name")]:
        assert runner.main([*args, "--project-contract", str(path), "--project-contract", str(module)]) == 2
        assert error in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists()
    with pytest.raises(ValueError, match="project contracts"):
        runner.capture_project(project, [common] * (runner.MAX_CASES + 1))
    both = [*args[:-2], "--project-contract", str(common), "--project-contract", str(module)]
    lock = hashlib.sha256((project / "package-lock.json").read_bytes()).hexdigest()
    # Both cases really do share one project. Its two incompatible leaf
    # versions must still be rejected before attempting to enroll either.
    for flags, error in [(["--refresh-npm-trust", lock], "multiple versions"),
                         (["--prepare-only"], "one selected case"),
                         (["--frozen-module-graph-hash", "sha256:" + "0" * 64], "one selected case"),
                         (["--expect-npm-tree-sha256", "0" * 64], "--expect-npm-tree-sha256"),
                         (["--expect-install-sha256", "0" * 64], "install_mismatch")]:
        assert runner.main([*both, *flags]) == 2
        assert error in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists()


def test_multiple_contracts_cannot_attest_different_files_or_exceed_the_corpus_budget(tmp_path, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    requests = dual_contracts(tmp_path)
    invoke(project, cache, archives)
    application = runner.capture_project(project, requests, include_lock=True)
    installed = runner.capture_project(project, requests, include_installed=True)
    for corpus, option in [(application, {"archive_project": (project, cache, "installer")}),
                           (installed, {"installed_project": (project, cache)})]:
        changed = json.loads(json.dumps(corpus))
        changed["cases"][1]["files"]["main.js"] = "throw new Error();"
        with pytest.raises(ValueError, match="same captured files"):
            runner.run_corpus(changed, Path(sys.executable), runner.executable("node"), tmp_path / "refused",
                              selected=["use-require"], **option)
        with pytest.raises(ValueError, match="same captured files"):
            runner.run_corpus(changed, Path(sys.executable), None, tmp_path / "refused", prepare_only=True,
                              selected=["use-require", "use-import"])
        assert not (tmp_path / "refused").exists()
    # Count both copies in corpus.json, even when they share memory in the runner.
    size = len(runner.encoded(installed))
    monkeypatch.setattr(runner, "MAX_MANIFEST_BYTES", size)
    assembled, _ = runner.assemble_cached_project(application, project, cache, "installer", runner.Cancellation())
    assert assembled == installed
    monkeypatch.setattr(runner, "MAX_MANIFEST_BYTES", size - 1)
    with pytest.raises(ValueError, match="manifest exceeds"):
        runner.assemble_cached_project(application, project, cache, "installer", runner.Cancellation())
    with pytest.raises(ValueError, match="manifest exceeds"):
        runner.capture_project(project, requests, include_installed=True)


def test_shared_project_files_preserve_case_pins_and_validate_unselected_entries(tmp_path, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    requests = dual_contracts(tmp_path)
    full = runner.capture_project(project, requests, include_installed=True)
    shared = runner.capture_project(project, requests, include_installed=True, share_project_files=True)
    assert shared["schema_version"] == runner.SHARED_SCHEMA
    assert all("files" not in case for case in shared["cases"])
    assert shared["project"]["files"] == full["cases"][0]["files"]
    assert runner.select_cases(shared, [], None) == runner.select_cases(full, [], None)
    assert runner.encoded(shared) != runner.encoded(full)
    application = runner.capture_project(project, requests, include_lock=True, share_project_files=True)
    assembled, _ = runner.assemble_cached_project(application, project, cache, "installer", runner.Cancellation())
    assert assembled == shared
    dest = tmp_path / "not-started"
    for edit, message in (
            (lambda c: c["cases"][1].update(files={}), "unknown"),
            (lambda c: c["cases"][1].update(package_links={}), "unknown"),
            (lambda c: c["cases"][1].update(node_modules_sha256="0" * 64), "unknown"),
            (lambda c: c["cases"][1].update(entry="absent.js"), "entry must name"),
            (lambda c: c["cases"][1].update(id="use-require"), "duplicate case"),
            (lambda c: c["project"].update(args=["hidden"]), "unknown"),
            (lambda c: c["project"]["files"].update({"node_modules/peer/index.js": ""}), "inconsistent"),
            (lambda c: c["project"]["files"].update({"../outside": ""}), "unsafe"),
            (lambda c: c["project"].pop("files"), "missing"),
            (lambda c: c.update(schema_version=runner.SCHEMA), "unknown")):
        changed = json.loads(runner.encoded(shared))
        edit(changed)
        with pytest.raises(ValueError, match=message):
            runner.run_corpus(changed, Path(sys.executable), runner.executable("node"), dest, selected=["use-require"])
        assert not dest.exists()
    size = len(runner.encoded(shared))
    monkeypatch.setattr(runner, "MAX_MANIFEST_BYTES", size)
    assert runner.capture_project(project, requests, include_installed=True, share_project_files=True) == shared
    with pytest.raises(ValueError, match="manifest exceeds"):
        runner.capture_project(project, requests, include_installed=True)
    monkeypatch.setattr(runner, "MAX_MANIFEST_BYTES", size - 1)
    with pytest.raises(ValueError, match="manifest exceeds"):
        runner.capture_project(project, requests, include_installed=True, share_project_files=True)


def test_native_shared_project_files_prepare_and_replay_both_formats(tmp_path, native_scanner_binary, capsys):
    project, cache, archives = fixture(tmp_path)
    npm = tmp_path / "npm"
    seed_npm_cache(npm, archives)
    installed = invoke(project, cache, archives)
    first, second = dual_contracts(tmp_path)
    binary = ["--bin", str(native_scanner_binary)]
    capture = [*binary, "--project-dir", str(project), "--project-contract", str(first),
               "--project-contract", str(second), "--share-project-files",
               "--expect-install-sha256", installed["install_sha256"]]
    prepared = tmp_path / "prepared"
    assert runner.main([*capture, "--from-npm-cache", str(npm), "--prepare-only", "--case", "use-import",
                        "--case", "use-require", "--artifacts-dir", str(prepared)]) == 0
    plan = json.loads(capsys.readouterr().out)
    assert plan["verdict"] == "PREPARED" and plan["execution_performed"] is False
    wire = (prepared / "corpus.json").read_bytes()
    assert json.loads(wire)["project"]["node_modules_sha256"] == installed["tree_sha256"]
    assert plan["corpus_sha256"] == "sha256:" + hashlib.sha256(wire).hexdigest()
    pins = ["--expect-corpus-sha256", plan["corpus_sha256"], "--expect-selection-sha256", plan["selection_sha256"]]
    dest = tmp_path / "installed"
    assert runner.main([*capture, *pins, "--verify-installed-cache", str(cache), "--artifacts-dir", str(dest)]) == 0
    assert json.loads(capsys.readouterr().out)["installed_dependencies"]["tree_sha256"] == installed["tree_sha256"]
    assert (dest / "corpus.json").read_bytes() == wire
    replay = [*binary, *pins, "--prepared-project", str(prepared), plan["preparation_sha256"]]
    refused = tmp_path / "refused"
    for flags in (["--case", "use-require"], ["--share-project-files"]):
        assert runner.main([*replay, *flags, "--artifacts-dir", str(refused)]) == 2
        assert json.loads(capsys.readouterr().out)["verdict"] == "ERROR"
        assert not refused.exists()
    with (project / "main.js").open("a") as source:
        source.write("\nthrow new Error('must never read the live checkout');\n")
    for name, args in (("prepared-run", replay), ("plain-run", [*binary, *pins, "--corpus", str(prepared / "corpus.json")])):
        target = tmp_path / name
        assert runner.main([*args, "--verify-node-resolution", "--verify-native-ledger", "--verify-native-replay",
                            "--artifacts-dir", str(target)]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["selection"] == plan["selection"]
        assert "archive_dependencies" not in report and "installed_dependencies" not in report
        assert report["native_ledger_counts"]["balanced"]["matched"] == 2
        assert report["native_replay_counts"]["balanced"]["matched"] == 2
        for selected in plan["selection"]:
            raw = (target / selected["id"] / "case.json").read_bytes()
            assert selected["case_sha256"] == "sha256:" + hashlib.sha256(raw).hexdigest()
            assert json.loads(raw)["files"] == json.loads(wire)["project"]["files"]


def test_native_repeated_contracts_compare_both_entries_and_prepare_only_the_selected_case(
        tmp_path, capsys, native_scanner_binary):
    project, cache, archives = fixture(tmp_path, development=True)
    common, module = dual_contracts(tmp_path)
    npm = tmp_path / "npm"
    seed_npm_cache(npm, archives[:5])
    binary = ["--bin", str(native_scanner_binary)]
    capture = [*binary, "--project-dir", str(project), "--project-contract", str(common),
               "--project-contract", str(module), "--omit-dev"]
    archive = tmp_path / "archive"
    assert runner.main([*capture, "--from-npm-cache", str(npm), "--artifacts-dir", str(archive),
                        "--verify-native-replay", "--verify-node-resolution",
                        "--case", "use-import", "--case", "use-require"]) == 0
    comparison = json.loads(capsys.readouterr().out)
    assert comparison["selected_case_count"] == comparison["passing_cases"] == 2
    assert [row["id"] for row in comparison["results"]] == ["use-require", "use-import"]
    assert not (project / "node_modules").exists()
    installed = invoke(project, cache, archives[:5], "--omit-dev")
    records = [json.loads(line) for line in (archive / "observations.jsonl").read_bytes().splitlines()]
    assert [row["id"] for row in records] == ["use-require", "use-import"]
    assert records[0]["module_graph_review"]["input_hash"] != records[1]["module_graph_review"]["input_hash"]
    for row, expected in zip(records, [
        ["@fixture/dual/main.cjs", "leaf/index.js", "extra/index.js",
         "@fixture/dual/node_modules/leaf/index.js", "peer/index.js"],
        ["@fixture/dual/main.mjs"],
    ], strict=True):
        proof = row["module_graph_review"]["node_resolution"]
        assert row["verify_node_resolution"] and proof["status"] == "matched"
        assert proof["references"]["reference"]["matched"] == len(expected)
        assert str(tmp_path) not in json.dumps(proof)
        answers = archive / row["id"] / "graph-review/reference-resolution/execution/stdout.log"
        assert sorted(json.loads(answers.read_bytes())) == sorted(["file", "node_modules/" + p] for p in expected)
    for row, output in zip(records, [b"require:inner:peer:outer:optional\n", b"import\n"], strict=True):
        assert row["archive_dependencies"]["install_sha256"] == installed["install_sha256"]
        assert row["candidate"]["native_replay"]["status"] == "matched"
        for role in ("reference", "candidate"):
            assert (archive / row["id"] / role / "execution/stdout.log").read_bytes() == output
    prepared = tmp_path / "prepared"
    assert runner.main([*capture, "--verify-installed-cache", str(cache), "--prepare-only", "--case", "use-import",
                        "--expect-install-sha256", installed["install_sha256"],
                        "--expect-npm-tree-sha256", installed["tree_sha256"],
                        "--expect-corpus-sha256", comparison["corpus_sha256"], "--artifacts-dir", str(prepared),
                        "--node", str(tmp_path / "absent")]) == 0
    review = json.loads(capsys.readouterr().out)
    assert review["execution_performed"] is False
    assert review["selection"] == comparison["selection"][1:]
    assert review["installed_dependencies"]["install_sha256"] == installed["install_sha256"]
    assert (prepared / "corpus.json").read_bytes() == (archive / "corpus.json").read_bytes()
    replay = [*binary, "--prepared-project", str(prepared), review["preparation_sha256"]]
    dest = tmp_path / "replay"
    for flags in (["--case", "use-require"], ["--case", "use-require", "--case", "use-import"],
                  ["--expect-selection-sha256", comparison["selection_sha256"]]):
        assert runner.main([*replay, *flags, "--artifacts-dir", str(dest)]) == 2
        assert json.loads(capsys.readouterr().out)["verdict"] == "ERROR"
        assert not dest.exists()
    assert runner.main([*replay, "--artifacts-dir", str(dest), "--expect-selection-sha256",
                        review["selection_sha256"], "--verify-native-replay"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert [row["id"] for row in result["results"]] == ["use-import"]
    assert result["selection"] == review["selection"] and not (dest / "use-require").exists()
    assert result["native_replay_counts"]["balanced"]["matched"] == 1


@pytest.mark.parametrize("concurrency", [[], ["--jobs", "2"]], ids=["serial", "parallel"])
def test_native_prepare_explicit_entries_and_replay_detached_with_exact_grants(
        tmp_path, native_scanner_binary, capsys, concurrency):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives)
    common, module = dual_contracts(tmp_path)
    dest = tmp_path / "review"
    grants = ["--grant-output", "use-require", "result.txt", "--stage-output-dir", "use-import", "stage"]
    binary = ["--bin", str(native_scanner_binary)]
    args = [*binary, "--prepare-only", "--project-dir", str(project), "--from-npm-cache", str(cache),
            "--project-contract", str(common), "--project-contract", str(module), *grants,
            "--case", "use-import", "--case", "use-require", "--artifacts-dir", str(dest),
            "--node", str(tmp_path / "missing"), "--bun", str(tmp_path / "absent")]
    assert runner.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    pin = report.pop("preparation_sha256")
    assert pin == "sha256:" + hashlib.sha256((dest / "preparation.json").read_bytes()).hexdigest()
    assert report["verdict"] == "PREPARED" and report["execution_performed"] is False
    assert [item["id"] for item in report["selection"]] == ["use-require", "use-import"]
    assert list(report["runtime_versions"]) == ["candidate"] and "module_graph_review" not in report
    reviews = report["module_graph_reviews"]
    assert {r["status"] for r in reviews.values()} == {"matched"}
    assert len({r["input_hash"] for r in reviews.values()}) == 2
    assert not list(dest.rglob(".franken-node")) and not (project / "node_modules").exists()
    portable = tmp_path / "portable"
    portable.mkdir()
    for name in ("preparation.json", "corpus.json"):
        shutil.copy(dest / name, portable / name)
    for case in ("use-require", "use-import"):
        directory = Path("graph-review") / case
        (portable / directory).mkdir(parents=True)
        shutil.copy(dest / directory / "source.capsule", portable / directory / "source.capsule")
    project.rename(tmp_path / "disconnected-project")
    cache.rename(tmp_path / "disconnected-cache")
    dest.rename(tmp_path / "disconnected-preparation")
    output = tmp_path / "comparison"
    replay = [*binary, "--prepared-project", str(portable), pin, "--artifacts-dir", str(output), *concurrency]
    for options, message in [
        (["--case", "use-import", *grants], "prepared project input changed"),
        (["--frozen-module-graph-hash", reviews["use-import"]["input_hash"], *grants], "one selected case"),
        (grants[:3], "staged directories"),
        (["--grant-output", "use-import", "result.txt", *grants[3:]], "output grants"),
    ]:
        assert runner.main([*replay, *options]) == 2
        assert message in json.loads(capsys.readouterr().out)["detail"] and not output.exists()
    assert runner.main([*replay, *grants, "--verify-node-resolution", "--verify-native-replay"]) == 0
    comparison = json.loads(capsys.readouterr().out)
    assert comparison["selection"] == report["selection"]
    assert comparison["native_replay_counts"]["balanced"]["matched"] == 2
    rows = [json.loads(line) for line in (output / "observations.jsonl").read_bytes().splitlines()]
    assert [(row["id"], row["requested_output_count"], row["staged_output_dir_count"]) for row in rows] == [
        ("use-require", 1, 0), ("use-import", 0, 1)]
    for row in rows:
        expected = reviews[row["id"]]["capsule"]
        assert row["prepared_input"] == {"preparation_sha256": pin, "capsule": expected}
        assert row["module_graph_review"]["capsule"] == expected
        assert row["candidate"]["native_module_graph"]["graph_input_hash"] == expected["graph_input_hash"]


@pytest.mark.parametrize("concurrency", [[], ["--jobs", "2"]], ids=["serial", "parallel"])
def test_native_prepared_batch_refuses_incomplete_or_exchanged_reviews_before_guests(
        tmp_path, native_scanner_binary, capsys, concurrency):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    common, module = dual_contracts(tmp_path)
    prepared = tmp_path / "prepared"
    binary = ["--bin", str(native_scanner_binary)]
    assert runner.main([*binary, "--prepare-only", "--project-dir", str(project),
                        "--project-contract", str(common), "--project-contract", str(module),
                        "--case", "use-require", "--case", "use-import", "--verify-installed-cache", str(cache),
                        "--artifacts-dir", str(prepared)]) == 0
    report = json.loads(capsys.readouterr().out)
    pin = report.pop("preparation_sha256")
    output = tmp_path / "comparison"
    first = Path("graph-review/use-require/source.capsule")
    last = Path("graph-review/use-import/source.capsule")
    pair = tmp_path / "portable"
    (pair / first.parent).mkdir(parents=True)
    (pair / last.parent).mkdir()
    for path in ("preparation.json", "corpus.json", first):
        shutil.copy(prepared / path, pair / path)

    def replay(directory, digest):
        return runner.main([*binary, "--prepared-project", str(directory), digest, "--policy", "all",
                            "--verify-native-replay", "--artifacts-dir", str(output), *concurrency])

    assert replay(pair, pin) == 2
    assert "source.capsule" in json.loads(capsys.readouterr().out)["detail"] and not output.exists()
    shutil.copy(prepared / first, pair / last)
    assert replay(pair, pin) == 2
    assert "source capsule differs" in json.loads(capsys.readouterr().out)["detail"] and not output.exists()

    # Re-pin inconsistent review metadata independently. No review document
    # can authorize a different lock inventory or a missing graph.
    for field in ("npm_refresh_inventory", "module_graph_reviews"):
        changed = json.loads(json.dumps(report))
        if field == "npm_refresh_inventory":
            changed[field]["versions"]["leaf"] = ["2.0.0"]
        else:
            changed[field].pop("use-import")
        raw = json.dumps(changed).encode()
        (pair / "preparation.json").write_bytes(raw)
        assert replay(pair, "sha256:" + hashlib.sha256(raw).hexdigest()) == 2
        message = json.loads(capsys.readouterr().out)["detail"]
        assert ("inventory differs" if field == "npm_refresh_inventory" else "reviews do not match") in message
        assert not output.exists()

    # The last capsule now agrees with its own checksum, but a fresh export
    # from that entry disagrees. This must also block the earlier Node guest.
    reviews = report["module_graph_reviews"]
    for key in ("capsule_digest", "capsule_bytes"):
        reviews["use-import"]["capsule"][key] = reviews["use-require"]["capsule"][key]
    raw = json.dumps(report).encode()
    (pair / "preparation.json").write_bytes(raw)
    assert replay(pair, "sha256:" + hashlib.sha256(raw).hexdigest()) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["blocked_case"] == "use-import"
    assert [r["module_graph_review"]["status"] for r in refused["results"]] == [
        "matched", "prepared_capsule_mismatch"]
    rows = [json.loads(line) for line in (output / "observations.jsonl").read_bytes().splitlines()]
    assert [r["phase"] for r in rows] == ["not_run"] * 3 + ["module_graph_review"] * 3
    assert all(not r["references"] and "setup" not in r and "candidate" not in r for r in rows)
    assert not list(output.glob("use-*/reference")) and not list(output.glob("use-*/*/candidate"))
    assert all(r["unobserved"] == 2 for r in refused["native_replay_counts"].values())


@pytest.mark.parametrize("interrupt", [True, False], ids=["cancel-between-entries", "changed-first-capsule"])
def test_native_prepared_batch_cannot_publish_partial_results(
        tmp_path, native_scanner_binary, monkeypatch, interrupt):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    corpus = runner.capture_project(project, dual_contracts(tmp_path), include_installed=True)
    dest = tmp_path / "prepared"
    cancellation = runner.Cancellation()
    review = runner.review_module_graph

    def after_export(case, *args, **kwargs):
        result = review(case, *args, **kwargs)
        assert result["status"] == "matched"
        if interrupt:
            cancellation.request(15)
        elif case["id"] == "use-import":
            with (dest / "graph-review/use-require/source.capsule").open("ab") as stream:
                stream.write(b"changed")
        return result

    monkeypatch.setattr(runner, "review_module_graph", after_export)
    report = runner.run_corpus(corpus, native_scanner_binary, None, dest, prepare_only=True,
                               selected=["use-require", "use-import"], cancellation=cancellation)
    assert report["verdict"] == ("CANCELLED" if interrupt else "ERROR")
    if interrupt:
        assert list(report["module_graph_reviews"]) == ["use-require"]
        assert not (dest / "graph-review/use-import").exists()
    else:
        assert "use-require: source capsule differs" in report["detail"]
    pin = "sha256:" + hashlib.sha256((dest / "preparation.json").read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="completed"):
        runner.load_prepared_project(dest, pin)


def test_native_node_resolution_distinguishes_equal_output_routes_and_bounds_observation(
        tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    manifest = json.loads((project / "package.json").read_bytes())
    manifest["imports"] = {"#impl": {"custom": "./custom.mjs", "default": "./ordinary.mjs"}}
    (project / "package.json").write_text(json.dumps(manifest))
    (project / "src").mkdir()
    (project / "src/entry.mjs").write_text('import "./load.mjs";\n')
    (project / "src/load.mjs").write_text('import "#impl";\n')
    for name in ("ordinary.mjs", "custom.mjs"):
        (project / name).write_text('console.log("same");\n')
    request = project_request(tmp_path, "src/entry.mjs", ["src", "ordinary.mjs", "custom.mjs"])
    inputs = runner.capture_project(project, request, include_installed=True)
    case, = inputs["cases"]
    case["conditions"] = ["custom"]
    case["expected"]["stdout"] = "same\n"
    node = runner.executable("node")
    output = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, node, output, verify_node_resolution=True)
    row, = report["results"]
    assert report["verdict"] == "PASS", row
    assert report["verify_native_graph"] and row["candidate"]["worker_audit"]["capsule_matched"]
    graph_dir = output / case["id"] / "graph-review"
    graph = runner.read_manifest(graph_dir / "replay/execution/stdout.log")
    assert [edge["target"]["path"] for edge in graph["edges"]] == ["src/load.mjs", "custom.mjs"]
    # Independently measure the alternate branch. Ordinary stdout parity
    # would miss the fact that the second request selects another file.
    plain = subprocess.run([str(node), "--no-global-search-paths", "src/entry.mjs"], cwd=project,
                           capture_output=True, check=True, timeout=10)
    assert plain.stdout == (output / case["id"] / "reference/execution/stdout.log").read_bytes() == b"same\n"
    limits = {"cancellation": runner.Cancellation(), "wall_time_ms": 10000}
    stale = runner.compare_node_resolution(graph, {**case, "conditions": []}, {"reference": node},
                                            tmp_path / "stale", limits, ())
    check = stale["references"]["reference"]
    assert stale["status"] == "mismatch" and check["first_mismatch"] == 1 and check["matched"] == 1
    assert runner.read_manifest(tmp_path / "stale/reference-resolution/execution/stdout.log") == [
        ["file", "src/load.mjs"], ["file", "ordinary.mjs"]]
    limited = runner.compare_node_resolution(graph, case, {"reference": node}, tmp_path / "short",
                                              {**limits, "max_output_bytes": 4}, ())
    assert limited["status"] == "incomplete"
    assert not limited["references"]["reference"]["observation"]["output_complete"]


def test_native_node_resolution_checks_ordered_commonjs_search_paths(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    (project / "src").mkdir()
    (project / "unused.cjs").write_text('throw new Error("metadata is not a load");\n')
    (project / "src/check.cjs").write_text(
        'require.resolve("leaf", {paths:["node_modules/@fixture/dual", "."]});\n'
        'require.resolve("leaf", {paths:[".", "node_modules/@fixture/dual"]});\n'
        'require.resolve("../unused.cjs", {paths:[__dirname]});\n'
        'require.resolve("./unused.cjs", {paths:["missing", "."]});\n'
        'try { require.resolve("leaf", {paths:[]}); } catch (e) { console.log(e.code); }\n'
        'console.log(require.resolve("node:fs", {paths:[]}));\n')
    request = project_request(tmp_path, "src/check.cjs", ["src", "unused.cjs"])
    inputs = runner.capture_project(project, request, include_installed=True)
    case, = inputs["cases"]
    case["expected"]["stdout"] = "MODULE_NOT_FOUND\nnode:fs\n"
    node = runner.executable("node")
    output = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, node, output,
                               verify_node_resolution=True, verify_native_replay=True)
    row, = report["results"]
    assert report["verdict"] == "PASS", row
    assert row["candidate"]["native_replay"]["status"] == "matched"
    proof = row["module_graph_review"]["node_resolution"]
    assert proof["search_path_requests"] == 6 and proof["edges"] == 7
    assert proof["references"]["reference"]["matched"] == 7
    assert "leaf" not in json.dumps(proof) and str(tmp_path) not in json.dumps(proof)
    assert json.loads((output / "observations.jsonl").read_bytes())["module_graph_review"]["node_resolution"] == proof
    folder = output / case["id"] / "graph-review"
    answers = runner.read_manifest(folder / "reference-resolution/execution/stdout.log")
    inner = ["file", "node_modules/@fixture/dual/node_modules/leaf/index.js"]
    outer = ["file", "node_modules/leaf/index.js"]
    assert answers == [inner, outer, ["file", "unused.cjs"], ["error", "MODULE_NOT_FOUND"],
                       ["file", "unused.cjs"], ["error", "MODULE_NOT_FOUND"], ["builtin", "fs"]]

    # The guest prints neither filename. Only independent resolution can
    # detect this change in package selection.
    graph = runner.read_manifest(folder / "replay/execution/stdout.log")
    edge = graph["edges"][0]
    edge["commonjs_search"]["paths"].reverse()
    limits = {"cancellation": runner.Cancellation(), "wall_time_ms": 10000}
    stale = runner.compare_node_resolution(graph, case, {"reference": node}, tmp_path / "stale", limits, ())
    check = stale["references"]["reference"]
    assert stale["status"] == "mismatch" and check["first_mismatch"] == 0 and check["matched"] == 6
    assert stale["requests_sha256"] != proof["requests_sha256"]
    assert stale["expected_sha256"] == proof["expected_sha256"]
    assert runner.read_manifest(tmp_path / "stale/reference-resolution/execution/stdout.log")[0] == outer

    for fields in ({"kind": "require"}, {"kind": "static_import"}, {"dirname_request": True},
                   {"commonjs_search": {"kind": "lookup_paths"}}, {"commonjs_search": None},
                   {"commonjs_search": {"kind": "paths", "paths": [], "other": 1}}):
        assert runner.node_lookup({**edge, **fields}, Path("."), case["files"]) is None
    # Relative requests are contained by each search directory's project,
    # even with a nested entrypoint and a different importer directory.
    relative = graph["edges"][2]
    relative["commonjs_search"]["paths"] = [""]
    refused = runner.compare_node_resolution(graph, case, {"reference": node}, tmp_path / "bad", limits, ())
    assert refused == {"status": "unsupported_edge", "edge_index": 2}
    assert not (tmp_path / "bad").exists()


def test_node_search_paths_rebase_only_canonical_directories():
    root = Path("packages/app")
    search = {"kind": "paths", "paths": ["deps", "", "deps"]}
    assert runner.node_search_paths(search, root, "leaf") == [
        "packages/app/deps", "packages/app", "packages/app/deps"]
    assert runner.node_search_paths(search, root, "./file") is None
    assert runner.node_search_paths({"kind": "paths", "paths": [""]}, root, "../outside") is None
    assert runner.node_search_paths({"kind": "paths", "paths": []}, root, "leaf") == []
    assert runner.node_search_paths({"kind": "paths", "paths": [""] * 32}, root, "leaf") == ["packages/app"] * 32
    for paths in (".", [None], [""] * 33, [".."], ["/abs"], ["."], ["a//b"], ["a/../b"],
                  ["a\\b"], ["a/.beads"], ["a/.Franken-Node"], ["a/FRANKEN_NODE.toml"],
                  ["bad\x7f"], ["a/" * 64 + "b"], ["x" * 1025]):
        assert runner.node_search_paths({"kind": "paths", "paths": paths}, root, "leaf") is None


def test_native_node_resolution_follows_proven_filename_loads(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    for folder in ("first", "second"):
        (project / folder).mkdir()
        (project / folder / "answer.cjs").write_text('module.exports = "same";\n')
    (project / "src").mkdir()
    (project / "src/load.cjs").write_text(
        'const load = require; // café\n'
        'const result = load.resolve("leaf", {paths:["node_modules/@fixture/dual", "."]});\n'
        'console.log(load(result));\n'
        'console.log(load(result));\n'
        'console.log(require(require.resolve("leaf")));\n'
        'console.log(require(require.resolve("./answer.cjs", {paths:["missing","second","first"]})));\n'
        'console.log(require(require.resolve("./answer.cjs", {paths:["first"]})));\n'
        'const other = load.resolve("leaf");\n'
        'console.log(load(other));\n')
    request = project_request(tmp_path, "src/load.cjs", ["src", "first", "second"])
    inputs = runner.capture_project(project, request, include_installed=True)
    case, = inputs["cases"]
    case["expected"]["stdout"] = "inner\ninner\nouter\nsame\nsame\nouter\n"
    node = runner.executable("node")
    output = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, node, output,
                               verify_node_resolution=True, verify_native_replay=True)
    assert report["verdict"] == "PASS", report["results"]
    row, = report["results"]
    assert row["candidate"]["native_replay"]["status"] == "matched"
    proof = row["module_graph_review"]["node_resolution"]
    assert proof["resolved_filename_requests"] == 6
    assert proof["search_path_requests"] == 5 and proof["edges"] == 13
    assert proof["references"]["reference"]["matched"] == 13
    folder = output / case["id"] / "graph-review"
    answers = runner.read_manifest(folder / "reference-resolution/execution/stdout.log")
    inner = ["file", "node_modules/@fixture/dual/node_modules/leaf/index.js"]
    outer = ["file", "node_modules/leaf/index.js"]
    first, second = ["file", "first/answer.cjs"], ["file", "second/answer.cjs"]
    assert answers == [inner, inner, inner, outer, outer, second,
                       ["error", "MODULE_NOT_FOUND"], second, first, first, first, outer, outer]

    graph = runner.read_manifest(folder / "replay/execution/stdout.log")
    edges = graph["edges"]
    limits = {"cancellation": runner.Cancellation(), "wall_time_ms": 10000}

    def compare(changed, destination):
        return runner.compare_node_resolution({**graph, "edges": changed}, case, {"reference": node},
                                              tmp_path / destination, limits, ())

    # Both files are loaded, have identical bytes, and are successful probes
    # at this call site. Only the second directory wins this ordered search.
    stale = edges.copy()
    stale[5] = {**edges[5], "specifier": "./first/answer.cjs", "target": edges[8]["target"]}
    mismatch = compare(stale, "stale")
    assert mismatch["status"] == "mismatch"
    assert mismatch["references"]["reference"]["first_mismatch"] == 5
    assert mismatch["references"]["reference"]["matched"] == 12
    assert mismatch["expected_sha256"] != proof["expected_sha256"]
    assert mismatch["requests_sha256"] == proof["requests_sha256"]
    assert runner.read_manifest(tmp_path / "stale/reference-resolution/execution/stdout.log") == answers

    # Substituting another real declaration, its lookup AND its result
    # must not turn load(other) into a successful check of load(result).
    forged = edges.copy()
    forged[12] = {**edges[1], "site": edges[12]["site"]}
    assert compare(forged, "refused") == {"status": "unsupported_edge", "edge_index": 12}
    for index, fields in [
        (1, {"resolved_filename_request": edges[4]["site"]}),
        (1, {"resolved_filename_binding": None}),
        (1, {"resolved_filename_binding": edges[2]["site"]}),
        (1, {"conditions": ["other"]}),
        (1, {"commonjs_search": {"kind": "paths", "paths": []}}),
        (3, {"resolved_filename_request": edges[0]["site"]}),
        (3, {"site": {**edges[3]["site"], "end_byte": 99999}}),
        (5, {"specifier": "./first/answer.cjs"}),
        (7, {"specifier": "./other.cjs"}),
        (8, {"commonjs_search": {"kind": "paths", "paths": []}}),
    ]:
        changed = edges.copy()
        changed[index] = {**edges[index], **fields}
        assert compare(changed, "refused")["status"] == "unsupported_edge", (index, fields)
    assert not (tmp_path / "refused").exists()


def test_native_node_resolution_refuses_ambiguous_filename_before_any_guest(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    (project / "main.js").write_text(
        'const filename = require.resolve(flag ? "leaf" : "extra");\n'
        'console.log(require(filename));\n')
    inputs = runner.capture_project(project, project_request(tmp_path), include_installed=True)
    output = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, runner.executable("node"), output,
                               verify_node_resolution=True)
    row, = report["results"]
    assert row["verdict"] == "ERROR" and row["module_graph_review"]["status"] == "node_resolution_unsupported_edge"
    folder = output / row["id"]
    graph = runner.read_manifest(folder / "graph-review/replay/execution/stdout.log")
    assert {edge["specifier"] for edge in graph["edges"] if edge["kind"] == "require_resolve"} == {"leaf", "extra"}
    assert not (folder / "graph-review/reference-resolution").exists()
    assert not (folder / "reference").exists() and not (folder / "candidate").exists()


def test_native_node_resolution_preserves_dirname_bases_and_directory_suffix(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    for folder in ("pick", "src/pick"):
        (project / folder).mkdir(parents=True)
        (project / folder / "index.js").write_text('module.exports = "same";\n')
    (project / "pick.js").write_text('module.exports = "file";\n')
    (project / "src/load.cjs").write_text(
        'const path = require("node:path");\n'
        'console.log(require(__dirname + "/pick/"));\n'
        'console.log(require(path.join(__dirname, "..", "pick/")));\n'
        'console.log(require(require.resolve(__dirname + "/../pick/")));\n'
        'const filename = require.resolve(path.resolve(__dirname, "..", "pick"));\n'
        'console.log(require(filename));\n')
    request = project_request(tmp_path, "src/load.cjs", ["src", "pick", "pick.js"])
    inputs = runner.capture_project(project, request, include_installed=True)
    case, = inputs["cases"]
    case["expected"]["stdout"] = "same\nsame\nsame\nfile\n"
    node = runner.executable("node")
    output = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, node, output,
                               verify_node_resolution=True, verify_native_replay=True)
    assert report["verdict"] == "PASS", report["results"]
    row, = report["results"]
    assert row["candidate"]["native_replay"]["status"] == "matched"
    proof = row["module_graph_review"]["node_resolution"]
    assert proof["dirname_requests"] == 4 and proof["resolved_filename_requests"] == 2
    folder = output / case["id"] / "graph-review"
    answers = runner.read_manifest(folder / "reference-resolution/execution/stdout.log")
    inner, outer, file = ["file", "src/pick/index.js"], ["file", "pick/index.js"], ["file", "pick.js"]
    assert answers == [["builtin", "path"], inner, outer, outer, outer, file, file]

    graph = runner.read_manifest(folder / "replay/execution/stdout.log")
    edge = graph["edges"][2]
    assert edge["normalized_dirname_request"] and edge["specifier"] == "./pick/"
    limits = {"cancellation": runner.Cancellation(), "wall_time_ms": 10000}
    for variant, answer in [("wrong-base", inner), ("missing-slash", file)]:
        changed = edge.copy()
        if variant == "wrong-base":
            changed.pop("normalized_dirname_request")
            changed["dirname_request"] = True
        else:
            changed["specifier"] = "./pick"
        graph["edges"][2] = changed
        destination = tmp_path / variant
        stale = runner.compare_node_resolution(graph, case, {"reference": node}, destination, limits, ())
        assert stale["status"] == "mismatch" and stale["references"]["reference"]["first_mismatch"] == 2
        assert runner.read_manifest(destination / "reference-resolution/execution/stdout.log")[2] == answer

    for fields in ({"dirname_request": True}, {"normalized_dirname_request": False}, {"kind": "dynamic_import"},
                   {"specifier": "pick"}, {"specifier": "./../pick"}, {"specifier": "./pick//index.js"},
                   {"specifier": "./.Franken-Node/state"}, {"specifier": "./src/../pick/"}):
        assert runner.node_lookup({**edge, **fields}, Path("."), case["files"]) is None
    root = Path("packages/app")
    assert runner.node_dirname_operand("./../pick/", root, "packages/app/src/main.js", False) == "./packages/app/src/../pick/"
    assert runner.node_dirname_operand("./pick/", root, "packages/app/src/main.js", True) == "./packages/app/pick/"
    assert runner.node_dirname_operand("./../../other", root, "packages/app/src/main.js", False) is None


def test_native_node_resolution_checks_urls_without_loading_targets(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    (project / "main.js").write_text('throw new Error("resolved file was evaluated");')
    (project / "main.mjs").write_text(
        'import.meta.resolve("./main.js");\n'
        'import.meta.resolve("@fixture/dual");\n'
        'import.meta.resolve("fs");\n'
        'import.meta.resolve("node:path");\n'
        'import.meta.resolve("./missing%20file.js?rev=1#view");\n'
        'import.meta.resolve("./node_modules/");\n'
        'if (false) import.meta.resolve("uninstalled-package");\n'
        'import.meta.resolve("./assets//missing.css?rev=2#");\n'
        'import.meta.resolve("./");\n'
        'import.meta.resolve("./missing%3Fpart%23one");\n'
        'console.log("import");\n')
    request = project_request(tmp_path, "main.mjs", ["main.mjs", "main.js"])
    inputs = runner.capture_project(project, request, include_installed=True)
    case, = inputs["cases"]
    node = runner.executable("node")
    dest = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, node, dest, verify_native_replay=True,
                               verify_node_resolution=True)
    row, = report["results"]
    assert report["verdict"] == "PASS", row
    assert row["candidate"]["native_replay"]["status"] == "matched"
    review = row["module_graph_review"]
    assert review["modules"] == 1
    assert review["node_resolution"]["url_requests"] == 10
    assert review["node_resolution"]["references"]["reference"]["matched"] == 10
    graph_dir = dest / case["id"] / "graph-review"
    assert runner.read_manifest(graph_dir / "reference-resolution/execution/stdout.log") == [
        ["file_url", "main.js", ""], ["file_url", "node_modules/@fixture/dual/main.mjs", ""],
        ["absolute_url", "node:fs"], ["absolute_url", "node:path"],
        ["file_url", "missing%20file.js", "?rev=1#view"], ["file_url", "node_modules/", ""],
        ["error", "ERR_MODULE_NOT_FOUND"], ["file_url", "assets//missing.css", "?rev=2#"],
        ["file_url", "", ""], ["file_url", "missing%3Fpart%23one", ""]]
    graph = runner.read_manifest(graph_dir / "replay/execution/stdout.log")
    # The module bytes and expected guest output are unchanged. Compare the
    # actual Node answers again with a different suffix and directory spelling.
    graph["edges"][4]["resolved_url"]["id"]["url_suffix"] = "?rev=2#view"
    graph["edges"][5]["resolved_url"]["id"]["path"] = "node_modules"
    stale = runner.compare_node_resolution(graph, case, {"reference": node}, tmp_path / "stale",
                                            {"cancellation": runner.Cancellation(), "wall_time_ms": 10000}, ())
    check = stale["references"]["reference"]
    assert stale["status"] == "mismatch" and check["first_mismatch"] == 4 and check["matched"] == 8
    edge = graph["edges"][0]
    for fields in ({"target": edge["resolved_url"]["id"]}, {"kind": "static_import"},
                   {"resolved_url": None}, {"resolution_base": "other.mjs"},
                   {"resolved_url": {"kind": "absolute", "url": "https://example.invalid/"}}):
        assert runner.node_lookup({**edge, **fields}, Path("."), case["files"]) is None


def test_native_node_resolution_preserves_observable_url_escapes_before_any_guest(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    (project / "main.mjs").write_text(
        'console.log(import.meta.resolve("./no-%61.js").endsWith("/no-%61.js"));\n')
    inputs = runner.capture_project(project, project_request(tmp_path, "main.mjs"), include_installed=True)
    case, = inputs["cases"]
    case["expected"]["stdout"] = "true\n"
    dest = tmp_path / "comparison"
    report = runner.run_corpus(inputs, native_scanner_binary, runner.executable("node"), dest,
                               verify_node_resolution=True)
    row, = report["results"]
    folder = dest / case["id"]
    assert row["verdict"] == "ERROR" and row["module_graph_review"]["status"] == "node_resolution_mismatch"
    graph = runner.read_manifest(folder / "graph-review/replay/execution/stdout.log")
    assert graph["edges"][0]["resolved_url"]["id"]["path"] == "no-a.js"
    assert runner.read_manifest(folder / "graph-review/reference-resolution/execution/stdout.log") == [
        ["file_url", "no-%61.js", ""]]
    assert not (folder / "reference").exists() and not (folder / "candidate").exists()


def test_node_resolution_rejects_empty_unsupported_or_unbound_graphs_before_any_guest(
        tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    node = runner.executable("node")
    request = project_request(tmp_path, "main.mjs", ["main.mjs", "main.js"])
    with pytest.raises(ValueError, match="captured npm"):
        runner.run_corpus(runner.capture_project(project, request), native_scanner_binary, node, tmp_path / "plain",
                          verify_node_resolution=True)
    for kind, source in [("no_edges", 'console.log("import");'),
                         ("unsupported_edge", 'import.meta.resolve("data:text/plain,hello"); console.log("import");')]:
        (project / "main.mjs").write_text(source)
        corpus = runner.capture_project(project, request, include_installed=True)
        dest = tmp_path / kind
        report = runner.run_corpus(corpus, native_scanner_binary, node, dest, verify_node_resolution=True)
        row, = report["results"]
        assert report["verdict"] == "FAIL" and row["verdict"] == "ERROR"
        assert row["module_graph_review"]["status"] == "node_resolution_" + kind
        assert not (dest / row["id"] / "reference").exists() and not (dest / row["id"] / "candidate").exists()
        record = json.loads((dest / "observations.jsonl").read_bytes())
        assert record["phase"] == "module_graph_review" and record["references"] == {}


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("omit_dev,omit_optional", [(False, False), (True, False), (False, True), (True, True)])
def test_archive_capture_matches_a_separate_installation_byte_for_byte(tmp_path, version, omit_dev, omit_optional):
    project, cache, archives = v2_fixture(tmp_path) if version == 2 else fixture(tmp_path, development=True)
    chosen = archives[:(4 if omit_optional else 5)] if omit_dev else archives[:6] if omit_optional else archives
    flags = (["--omit-dev"] if omit_dev else []) + (["--omit-optional"] if omit_optional else [])
    request = project_request(tmp_path, "main.mjs")
    npm = tmp_path / "npm"
    seed_npm_cache(npm, chosen)
    # A content object is the only allowed npm input. This index cannot resolve packages.
    (npm / "_cacache/index-v5").write_bytes(b"not an index")
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    application = runner.capture_project(project, request, include_lock=True)
    frozen, summary = runner.assemble_cached_project(application, project, npm, "npm", runner.Cancellation(),
                                                     omit_dev=omit_dev, omit_optional=omit_optional)
    assert summary["archive_source"] == "npm"
    assert not (project / "node_modules").exists() and not cache.exists()
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before
    assert "node_modules_sha256" not in application["cases"][0]
    installed = invoke(project, cache, chosen, *flags)
    assert summary["package_count"] == len(installed["packages"])
    assert summary["tree_sha256"] == installed["tree_sha256"]
    assert runner.captured_modules(frozen["cases"][0]["files"]) == read_tree(project)
    assert runner.capture_project(project, request, include_installed=True) == frozen
    second, info = runner.assemble_cached_project(application, project, cache, "installer", runner.Cancellation(),
                                                 omit_dev=omit_dev, omit_optional=omit_optional)
    assert second == frozen and info == {**summary, "archive_source": "installer"}


@pytest.mark.parametrize("source", ["installer", "npm"])
def test_archive_capture_requires_authentic_objects_from_the_selected_cache(tmp_path, source, capsys):
    project, cache, archives = fixture(tmp_path)
    request = project_request(tmp_path)
    cache.mkdir()
    # Even a complete installation and valid objects of the other format
    # must not supply a missing or corrupt object.
    invoke(project, tmp_path / "installed", archives)
    paths = [cache / (hashlib.sha512(p.read_bytes()).hexdigest() + ".tgz") for p in archives]
    seed_npm_cache(cache, archives if source == "installer" else archives[1:])
    for i, path in enumerate(paths):
        if i or source == "npm":
            path.write_bytes(archives[i].read_bytes())
    flag = "--from-locked-cache" if source == "installer" else "--from-npm-cache"
    dest = tmp_path / "blocked"
    options = ["--project-dir", str(project), "--project-contract", str(request), flag, str(cache),
               "--bin", sys.executable, "--artifacts-dir", str(dest)]
    for code in ("cache_miss", "integrity_mismatch"):
        assert runner.main(options) == 2
        assert json.loads(capsys.readouterr().out)["detail"].startswith(code + ":")
        scan = subprocess.run([sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project),
                               flag, str(cache), "--json"], capture_output=True, timeout=15, check=False)
        assert scan.returncode == 2 and json.loads(scan.stdout)["error"].startswith(code + ":")
        assert not dest.exists()
        if code == "cache_miss":
            missing = paths[0] if source == "installer" else npm_object(cache, archives[0])
            missing.parent.mkdir(parents=True, exist_ok=True)
            missing.write_bytes(archives[1].read_bytes())


@pytest.mark.parametrize("limit", ["MAX_FILES", "MAX_PROJECT_BYTES"])
def test_archive_capture_charges_dependency_placements_against_remaining_space(tmp_path, monkeypatch, limit):
    project, cache, archives = v2_fixture(tmp_path)
    seed_npm_cache(cache, archives)
    application = runner.capture_project(project, project_request(tmp_path), include_lock=True)
    installed = invoke(project, tmp_path / "installed", archives)
    inputs = application["cases"][0]["files"]
    required = (len(inputs) + installed["file_count"] if limit == "MAX_FILES" else
                sum(len(value.encode()) for value in inputs.values()) + sum(map(len, read_tree(project).values())))
    monkeypatch.setattr(runner, limit, required)
    exact, _ = runner.assemble_cached_project(application, project, cache, "npm", runner.Cancellation())
    assert runner.captured_modules(exact["cases"][0]["files"]) == read_tree(project)
    monkeypatch.setattr(runner, limit, required - 1)
    with pytest.raises(installer.Refusal, match="expanded tree budget"):
        runner.assemble_cached_project(application, project, cache, "npm", runner.Cancellation())


def test_archive_capture_stops_on_ambiguous_stale_or_cancelled_inputs(tmp_path):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives)
    request = project_request(tmp_path)
    initial = runner.capture_project(project, request, include_lock=True)
    cancelled = runner.Cancellation()
    cancelled.request(15)
    with pytest.raises(ValueError, match="cancelled"):
        runner.assemble_cached_project(initial, project, cache, "npm", cancelled)
    with pytest.raises(ValueError, match="without node_modules"):
        runner.capture_project(project, project_request(tmp_path, sources=["main.js", "node_modules"]), include_lock=True)
    with pytest.raises(installer.Refusal, match="outside the project"):
        runner.assemble_cached_project(initial, project, project / "cache", "npm", runner.Cancellation())
    (project / "src/node_modules").mkdir(parents=True)
    (project / "src/main.js").write_text("require('leaf');")
    nested = runner.capture_project(project, project_request(tmp_path, "src/main.js"), include_lock=True)
    with pytest.raises(ValueError, match="unverified dependency tree"):
        runner.assemble_cached_project(nested, project, cache, "npm", runner.Cancellation())
    lock = project / "package-lock.json"
    lock.write_bytes(lock.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="captured package-lock.json differs"):
        runner.assemble_cached_project(initial, project, cache, "npm", runner.Cancellation())
    assert not (project / "node_modules").exists()


def test_package_sources_require_native_parser_and_explicit_cache(tmp_path):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives)
    args = [sys.executable, scanner.__file__, str(project), "--scan-package-sources", "--json"]
    for flags in (["--from-npm-cache", str(cache)], ["--franken-node", sys.executable]):
        run = subprocess.run([*args, *flags], capture_output=True, timeout=15, check=False)
        failure = json.loads(run.stdout)
        assert run.returncode == 2 and "--scan-package-sources requires" in failure["error"]
        assert "summary" not in failure
    with pytest.raises(scanner.InventoryError, match="native source inventory failed"):
        scanner.scan_project(project, archive_cache=(cache, "npm"), scan_package_sources=True,
                             franken_node=Path(sys.executable))
    assert not (project / "node_modules").exists()


@pytest.mark.parametrize("limit", ["files", "bytes", "encoding"])
def test_package_sources_share_application_limits_and_require_exact_bytes(tmp_path, monkeypatch, limit):
    raw = b"\xff" if limit == "encoding" else b"const flag = true;"
    project, cache, archives = command_fixture(tmp_path, additional_files=[("unused.ts", raw)])
    seed_npm_cache(cache, archives)
    application = [project / name for name in ("main.js", "main.mjs", "print.cjs")]
    if limit == "files":
        monkeypatch.setattr(scanner, "MAX_SOURCE_FILES", len(application))
    elif limit == "bytes":
        monkeypatch.setattr(scanner, "MAX_TOTAL_SOURCE_BYTES", sum(p.stat().st_size for p in application))
    reason = {"files": "file limit", "bytes": "byte limit", "encoding": "source is not UTF-8"}[limit]
    with pytest.raises(scanner.InventoryError, match=reason):
        scanner.scan_project(project, archive_cache=(cache, "npm"), scan_package_sources=True,
                             franken_node=Path(sys.executable), no_bin_links=True)
    assert not (project / "node_modules").exists()


@pytest.fixture(scope="module")
def native_scanner_binary():
    """Resolve the operator-selected parser once, outside any guest project."""
    configured = os.environ.get("FRANKEN_NODE_BIN")
    if not configured:
        pytest.skip("set FRANKEN_NODE_BIN for real source scanning")
    binary = runner.executable(configured)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        pytest.fail("FRANKEN_NODE_BIN must identify an executable file")
    return binary


@pytest.fixture
def pinned_npm_probe(tmp_path, native_scanner_binary):
    """Run the real package entry points with an operator-provided offline tree."""
    modules = os.environ.get("NODE_MODULES_DIR")
    if not modules:
        pytest.skip("set NODE_MODULES_DIR to the pinned offline npm tree")

    def compare(tree, dest, *flags):
        return subprocess.run(
            [str(ROOT / "scripts/probe_npm_ecosystem.sh"), "--bin", str(native_scanner_binary),
             "--node-modules-dir", str(tree), "--out-jsonl", str(dest), *flags],
            cwd=tmp_path, env={"PATH": os.environ["PATH"]}, text=True, capture_output=True, timeout=600, check=False,
        )

    return Path(modules).resolve(strict=True), compare


def test_builtin_observer_counts_package_sites_without_arguments_or_harness_calls(tmp_path):
    results = []
    for label in ("one", "two"):
        root = tmp_path / label / "project"
        package = root / "node_modules/private-package"
        package.mkdir(parents=True)
        (root / "main.js").write_text("""
require("node:path").basename("entrypoint");
require("private-package");
""")
        # Two calls on the same line are distinct sites. The third is
        # dynamic multiplicity at the first site. Include a constructor,
        # an aliased global and a throwing call.
        (package / "index.js").write_text("""
const {basename} = require("node:path");
for (let n = 0; n < 2; n++) basename("private-value"); basename("separate");
const {URL} = require("node:url");
class Relative extends URL {}
const url = new Relative("/private", "https://example.invalid");
if (!(url instanceof Relative)) throw Error("wrong newTarget");
clearTimeout(setTimeout(() => { throw Error("unexpected timer"); }, 1000));
try { require("node:assert").strictEqual(1, 2); } catch (e) { console.log(e.code); }
""")
        result = subprocess.run(
            [str(runner.executable("node")), "--no-global-search-paths", "--require", str(usage.PRELOAD), "main.js"],
            cwd=root, env={"PATH": os.environ["PATH"], "FRANKEN_NPM_APIS": ",".join(usage.APIS)},
            capture_output=True, timeout=15, check=True,
        )
        assert result.stdout == b"ERR_ASSERTION\n" and not result.stderr
        raw = (root.parent / "calls.json").read_bytes()
        for value in (b"private", b"example.invalid", b"entrypoint", b"index.js", os.fsencode(root)):
            assert value not in raw
        rows = usage.validate_sites(json.loads(raw))
        assert sorted((api, count) for api, site, count in rows) == [
            ("assert.strictEqual", 1), ("path.basename", 1), ("path.basename", 2),
            ("timers.clearTimeout", 1), ("timers.setTimeout", 1), ("url.URL", 1)]
        results.append(rows)
    assert results[0] == results[1]


def test_usage_rejects_bad_sites_truncation_and_observer_drift(tmp_path):
    site = ["path.basename", "0" * 64, 1]
    for invalid in ([[*site[:2], n]] for n in (False, 0, -1, 2**53, 1.5)):
        with pytest.raises(ValueError):
            usage.validate_sites(invalid)
    for invalid in ([site, site], [["undeclared", *site[1:]]], [[site[0], "/guest", 1]], [site + ["input"]]):
        with pytest.raises(ValueError):
            usage.validate_sites(invalid)
    normal = {"outcome": "completed", "exit_code": 0, "elapsed_ms": 1.2, "output_complete": True,
              "stdin_delivery_complete": True, "stdout_sha256": runner.digest(b"a"), "stdout_bytes": 1,
              "stderr_sha256": runner.digest(b""), "stderr_bytes": 0}
    path = tmp_path / "calls.json"
    assert usage.profile_result(normal, normal, path)["status"] == "invalid_counts"
    path.write_text(json.dumps([site]))
    link = tmp_path / "link"
    link.symlink_to(path)
    assert usage.profile_result(normal, normal, link)["sites"] is None
    for change, reason in (({"stdout_sha256": runner.digest(b"b")}, "stdout"), ({"stderr_bytes": 1}, "stderr"),
                           ({"exit_code": 1}, "termination"), ({"output_complete": False}, "completeness"),
                           ({"stdin_delivery_complete": False}, "completeness")):
        rejected = usage.profile_result(normal, {**normal, **change}, path)
        assert rejected["sites"] is None and rejected["disagreements"] == [reason]


def test_usage_shared_sites_and_zero_weight_never_prove_coverage():
    def row(name, verdict, calls):
        return {"package": name, "workload": verdict, "profile": {"status": "observed", "sites": calls}}

    a = row("one", "matched", [["util.inherits", "1" * 64, 3]])
    b = row("two", "mismatched", [["util.inherits", "1" * 64, 7], ["util.inherits", "2" * 64, 1]])
    zero = row("zero", "matched", [])
    missing = {"package": "lost", "profile": {"status": "incomplete", "sites": None}}
    names = ["one", "two", "zero", "lost", "absent"]
    result = usage.aggregate([a, b, zero, missing], names)
    assert result == usage.aggregate([missing, zero, b, a], list(reversed(names)))
    assert result["missing_profiles"] == ["absent", "lost"]
    assert result["by_api_and_workload"]["util.inherits"] == {
        "sites": 2, "calls": 11, "matched": 3, "mismatched": 8, "inconclusive": 0}
    assert result["api_weights"] == {"total": 11, "covered": 0, "conformant": 0, "diverged": 0, "unknown": 11}
    empty = usage.aggregate([zero], ["zero"])
    assert not empty["frequency_claim_passed"] and not empty["denominator_bounded"]
    assert empty["api_weights"]["total"] == 0 and not empty["missing_profiles"]
    with pytest.raises(ValueError, match="duplicate"):
        usage.aggregate([a, a], names)


def test_usage_verifies_the_selection_even_in_a_resigned_report():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    selection = usage.sign({"schema_version": "franken-node/npm-selection/v1",
                            "packages": {"example": {"version": "1.0.0"}}}, key)
    report = {"schema_version": "franken-node/npm-usage/v1", "selection": selection,
              "packages": [], "summary": usage.aggregate([], ["example"])}
    public_key = selection["public_key"]
    assert usage.verify(usage.sign(report, key), public_key)["missing_profiles"] == ["example"]
    report["summary"]["frequency_claim_passed"] = True
    with pytest.raises(ValueError, match="inconsistent"):
        usage.verify(usage.sign(report, key), public_key)
    selection["payload"]["packages"]["example"]["version"] = "2.0.0"
    with pytest.raises(InvalidSignature):
        usage.verify(usage.sign(report, key), public_key)


def test_usage_requires_a_frozen_tree_before_runtime_launch(tmp_path):
    dest = tmp_path / "profile.json"
    probe = str(ROOT / "scripts/probe_npm_ecosystem.sh")
    for flags, error in [
        ([], "requires --node-modules-dir"),
        (["--node-modules-dir", str(tmp_path)], "requires --node-modules-dir"),
        (["--node-modules-dir", str(tmp_path), "--expect-modules-sha256", "0"], "outside the package tree"),
        (["--node-modules-dir", str(tmp_path), "--expect-modules-sha256", "0", "--out-jsonl", str(dest)],
         "choose distinct evidence outputs"),
    ]:
        run = subprocess.run([probe, "--builtin-usage", str(dest), *flags], env={"PATH": os.environ["PATH"]},
                             capture_output=True, timeout=15, check=False)
        assert run.returncode != 0 and error.encode() in run.stderr
        assert not dest.exists()


def test_live_package_comparison_checks_bun_and_each_native_decision(tmp_path, pinned_npm_probe):
    modules, compare = pinned_npm_probe
    dest = tmp_path / "packages.jsonl"
    result = compare(modules, dest)
    assert dest.is_file(), result.stderr
    rows = [json.loads(line) for line in dest.read_bytes().splitlines()]
    assert [row["probe"] for row in rows] == [
        "dir_entry", "ms", "minimist", "semver", "dayjs", "lodash", "uuid", "commander", "express"]
    assert len({row["modules_sha256"] for row in rows}) == 1
    assert len({row["native_ledger"]["public_key_sha256"] for row in rows}) == 9
    assert result.returncode == (0 if all(row["match"] for row in rows) else 1)
    bun = runner.fingerprint(runner.executable("bun"))["sha256"]
    for row in rows:
        assert row["bun_sha256"] == bun
        assert len({row[key + "_sha256"] for key in ("node", "bun", "franken")}) == 3
        assert row["bun_exit"] == row["node_exit"] == 0
        assert row["bun_stdout_sha256"] == row["node_stdout_sha256"]
        assert not row["reference_disagreements"]
        assert row["native_ledger"]["status"] in ("matched", "execution_denied", "preflight_denied")
        if row["match"]:
            assert row["node_match"] and row["bun_match"]
            assert row["franken_stdout_sha256"] == row["node_stdout_sha256"]
            assert row["native_receipt"]["status"] == row["native_ledger"]["status"] == "matched"
    assert rows[0]["bun_stdout"] == "dir-entry:60000"
    assert rows[-1]["bun_stdout_sha256"] == hashlib.sha256(b'200 {"ok":true,"msg":"pong"}\n').hexdigest()

    # Keep the scored-only run above as a control. Select the same tree,
    # overlap cases and collect the profile after the last comparison.
    dest = tmp_path / "profiled.jsonl"
    profile = tmp_path / "usage.json"
    observed = compare(modules, dest, "--jobs", "4", "--expect-modules-sha256", rows[0]["modules_sha256"],
                       "--builtin-usage", str(profile))
    assert observed.returncode == result.returncode, observed.stderr
    rerun = [json.loads(line) for line in dest.read_bytes().splitlines()]
    for before, after in zip(rows, rerun, strict=True):
        for field in ("probe", "version", "match", "node_match", "bun_match", "reference_disagreements",
                      "source_sha256", "node_stdout_sha256", "bun_stdout_sha256", "franken_stdout_sha256"):
            assert before[field] == after[field]
    raw = profile.read_bytes()
    for private in (b"dir-entry:60000", b"hello-world", b"pong", os.fsencode(tmp_path), b"stderr_sha256"):
        assert private not in raw
    receipt = json.loads(raw)
    key = observed.stdout.splitlines()[0].removeprefix("Usage signing key ")
    summary = usage.verify(receipt, key)
    report = receipt["payload"]
    pin = observed.stdout.splitlines()[1].removeprefix("Selection ")
    assert runner.matches_sha256(runner.digest(runner.encoded(report["selection"])), pin)
    assert report["selection"]["payload"]["excluded"] == ["dir_entry"]
    assert [r["package"] for r in report["packages"]] == [row["probe"] for row in rows[1:]]
    assert not summary["missing_profiles"] and not summary["frequency_claim_passed"]
    assert summary["by_api_and_workload"]["http.createServer"]["calls"] == 1
    assert summary["by_api_and_workload"]["crypto.randomUUID"]["calls"] == 1
    assert summary["api_weights"]["unknown"] == summary["api_weights"]["total"] > 0
    from cryptography.exceptions import InvalidSignature
    with pytest.raises(ValueError):
        usage.verify(receipt, "0" * 64)
    report["packages"][-1]["profile"]["sites"][0][2] += 1
    with pytest.raises(InvalidSignature):
        usage.verify(receipt, key)


def test_live_package_inherits_keeps_the_existing_prototype_and_replays(
        tmp_path, native_scanner_binary, pinned_npm_probe):
    # http-errors builds its client and server constructors with this
    # transitive dependency. Exercise the published entry and its fallback
    # together, without charging the result to the Express application.
    modules, _ = pinned_npm_probe
    package = modules / "inherits"
    if not package.is_dir() or json.loads((package / "package.json").read_bytes())["version"] != "2.0.4":
        pytest.skip("the separate constructor replay needs inherits@2.0.4 in the offline tree")
    files = {f"node_modules/inherits/{name}": (package / name).read_bytes().decode()
             for name in ("package.json", "inherits.js", "inherits_browser.js")}
    files["main.cjs"] = """const inherits = require('inherits');
const util = require('node:util');
function Parent() {}
Parent.prototype.kind = 'status';
function ClientError(code) { this.code = code; }
ClientError.prototype.expose = true;
const before = ClientError.prototype;
const result = inherits(ClientError, Parent);
const error = new ClientError(404);
console.log(inherits === util.inherits, result === undefined, before === ClientError.prototype);
console.log(error instanceof Parent, error instanceof ClientError, error.code, error.kind, error.expose);
const desc = Object.getOwnPropertyDescriptor(ClientError, 'super_');
console.log(desc.value === Parent, desc.configurable, desc.writable, desc.enumerable);
try { inherits(ClientError, null); } catch (e) { console.log(e.name, e.code); }
"""
    case = {"id": "inherits-constructor-contract", "category": "npm-package", "entry": "main.cjs",
            "files": files, "expected": {"exit_code": 0, "stderr": "",
            "stdout": "true true true\ntrue true 404 status true\ntrue true true false\nTypeError ERR_INVALID_ARG_TYPE\n"}}
    report = runner.run_corpus({"schema_version": runner.SCHEMA, "cases": [case]}, native_scanner_binary,
                               runner.executable("node"), tmp_path / "replay", bun=runner.executable("bun"),
                               policy="all", verify_native_ledger=True, verify_native_replay=True)
    assert report["verdict"] == "PASS"
    row, = report["results"]
    assert not row["reference_disagreements"]
    for policy in ("strict", "balanced", "legacy-risky"):
        candidate = row["profiles"][policy]["candidate"]
        assert candidate["native_replay"]["status"] == candidate["native_ledger"]["status"] == "matched"


def test_live_package_comparison_rejects_input_drift_and_bun_only_difference(tmp_path, pinned_npm_probe):
    modules, compare = pinned_npm_probe
    dest = tmp_path / "control.jsonl"
    tree = tmp_path / "node_modules"
    shutil.copytree(modules, tree, symlinks=True)
    mismatch = compare(tree, dest, "--expect-modules-sha256", "sha256:" + "0" * 64)
    assert mismatch.returncode != 0
    assert "differs from --expect-modules-sha256" in mismatch.stderr
    assert not dest.exists()

    # Keep the published implementation. Introduce a real conditional
    # export in this private copy that adds one newline only on Bun.
    package = tree / "ms"
    manifest = package / "package.json"
    spec = json.loads(manifest.read_bytes())
    spec["exports"] = {"bun": "./extra.cjs", "default": "./index.js"}
    manifest.write_text(json.dumps(spec))
    (package / "extra.cjs").write_text('console.log(); module.exports = require("./index.js");\n')
    compared = compare(tree, dest, "--jobs", "4")
    assert compared.returncode == 1, compared.stderr
    rows = [json.loads(line) for line in dest.read_bytes().splitlines()]
    assert len(rows) == 9
    assert [row["probe"] for row in rows[:2]] == ["dir_entry", "ms"]
    for row in rows[:2]:
        assert row["bun_exit"] == 0
        assert row["node_stdout"] == row["bun_stdout"]
        assert row["node_stdout_sha256"] != row["bun_stdout_sha256"]
        assert row["reference_disagreements"] == ["stdout"]
        assert row["node_match"]
        assert not (row["bun_match"] or row["match"])

    # Refuse the batch if a reference changes its dependency copy.
    spec["exports"] = {"node": "./edit.cjs", "default": "./index.js"}
    manifest.write_text(json.dumps(spec))
    (package / "edit.cjs").write_text(
        'require("node:fs").writeFileSync(__dirname + "/mutation", "x");\n'
        'module.exports = require("./index.js");\n')
    refused = tmp_path / "refused.jsonl"
    changed = compare(tree, refused)
    assert changed.returncode != 0
    assert "inputs changed during dir_entry for node" in changed.stderr
    assert not refused.exists()
    assert not (package / "mutation").exists()


def test_native_package_sources_match_verified_bytes_across_aliases_and_nested_placements(
        tmp_path, monkeypatch, native_scanner_binary):
    marker = tmp_path / "unexpected-guest-effect"
    source = ('// café\r\nconst io = require("node:fs");\r\n'
              f'io.writeFileSync({json.dumps(str(marker))}, "ran");\r\n')
    project, cache, archives = command_fixture(
        tmp_path, additional_files=[("unused.cjs", source), ("notes.txt", "new Function('');"),
                                    *[(f"extra/{n}.js", "// benign") for n in range(129)]])
    lock_path = project / "package-lock.json"
    lock = json.loads(lock_path.read_bytes())
    nested = "node_modules/@fixture/dual/node_modules/leaf"
    for index, placement, version, text in [
        (1, nested, "1.0.0", "process.argv;"), (4, "node_modules/extra", "1.0.0", "new Function('');"),
    ]:
        manifest = {"name": placement.split("/")[-1], "version": version}
        data = archive([("package.json", json.dumps(manifest)), ("index.js", text)])
        archives[index] = tmp_path / f"source-{index}.tgz"
        archives[index].write_bytes(data)
        lock["packages"][placement]["integrity"] = sri(data)
    lock_path.write_text(json.dumps(lock))
    npm = tmp_path / "npm"
    seed_npm_cache(npm, archives)
    args = [str(project), "--franken-node", str(native_scanner_binary), "--no-bin-links", "--omit-dev"]

    def run(*options):
        return json.loads(subprocess.check_output(
            [sys.executable, scanner.__file__, *args, *options, "--json"], timeout=30))

    default = run("--from-npm-cache", str(npm))
    assert "package_sources" not in default
    args.append("--scan-package-sources")
    original = run("--from-npm-cache", str(npm))
    assert not (project / "node_modules").exists()
    options = dict(archive_cache=(npm, "npm"), franken_node=native_scanner_binary, omit_dev=True,
                   no_bin_links=True, scan_package_sources=True)
    monkeypatch.setattr(scanner, "MAX_COMBINED_SITES", 3)
    assert scanner.scan_project(project, **options)["api_usage"] == original["api_usage"]
    monkeypatch.setattr(scanner, "MAX_COMBINED_SITES", 2)
    with pytest.raises(scanner.InventoryError, match="operation limit"):
        scanner.scan_project(project, **options)
    installed = invoke(project, cache, archives[:6], "--no-bin-links", "--omit-dev")
    sources = original["package_sources"]
    assert sources["executed"] is False
    assert sources["source_files"] == 138 and sources["other_files"] == 7
    assert sources["tree_sha256"] == installed["tree_sha256"]
    findings = [item for item in original["api_usage"] if "package_path" in item]
    assert len(findings) == sources["sites"] == 3
    assert original["dependencies"] == default["dependencies"]
    assert [item for item in original["api_usage"] if "package_path" not in item] == default["api_usage"]
    assert any(item["package_path"] == nested and item["api_name"] == "argv" for item in findings)
    write, = [item for item in findings if item["api_name"] == "writeFileSync"]
    assert write["package_path"] == "node_modules/print-alias"
    assert write["source_file"] == "node_modules/print-alias/unused.cjs"
    assert write["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    start = write["byte_range"]["start"]
    assert source.encode()[start:].startswith(b"io.writeFileSync(")
    # Omitted node-addon-api remains a critical metadata finding. Only
    # the extra package contributes a critical operation in its source.
    assert [dep["name"] for dep in original["dependencies"] if dep["risk_level"] == "critical"] == ["node-addon-api"]
    assert [op["package_path"] for op in findings if op["risk_level"] == "critical"] == ["node_modules/extra"]
    assert original["summary"]["risk_distribution"]["critical"] == 2
    assert original["summary"]["migration_readiness"] == "not-ready"
    checked = run("--verify-installed-cache", str(cache))
    assert checked["package_sources"] == sources and checked["api_usage"] == original["api_usage"]
    selected = run("--from-locked-cache", str(cache), "--omit-optional")
    assert selected["summary"]["risk_distribution"]["critical"] == 1
    assert selected["package_sources"]["sites"] == 2
    assert all(op.get("package_path") != "node_modules/extra" for op in selected["api_usage"])
    assert selected["dependencies"] == original["dependencies"]
    assert selected["package_sources"]["source_files"] == 137
    assert selected["package_sources"]["tree_sha256"] != installed["tree_sha256"]
    stale = project / write["source_file"]
    stale.write_text("// replaced")
    assert run("--from-locked-cache", str(cache))["api_usage"] == original["api_usage"]
    failed = subprocess.run(
        [sys.executable, scanner.__file__, *args, "--verify-installed-cache", str(cache), "--json"],
        capture_output=True, timeout=20, check=False)
    assert failed.returncode == 2 and "tree_conflict" in json.loads(failed.stdout)["error"]
    human = subprocess.check_output(
        [sys.executable, scanner.__file__, *args, "--from-locked-cache", str(cache)], text=True, timeout=30)
    assert "Included 138 package sources" in human and "No guest executed" in human
    assert not marker.exists() and stale.read_text() == "// replaced"


def test_package_sources_allow_empty_selection_without_cache_or_publication(tmp_path):
    project = tmp_path / "empty"
    project.mkdir()
    (project / "package.json").write_text("{}")
    (project / "package-lock.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}')
    cache = tmp_path / "unused"
    report = scanner.scan_project(project, archive_cache=(cache, "installer"), scan_package_sources=True,
                                  franken_node=Path(sys.executable))
    sources = report["package_sources"]
    assert sources["sites"] == sources["unresolved_sites"] == sources["source_files"] == sources["other_files"] == 0
    assert sources["tree_sha256"] == report["archive_dependencies"]["tree_sha256"]
    assert not cache.exists() and not (project / "node_modules").exists()


def test_archive_scanner_keeps_omitted_risks_and_runner_rejects_a_different_selection(tmp_path, capsys):
    project, cache, archives = v2_fixture(tmp_path)
    seed_npm_cache(cache, archives)
    scan = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    before = json.loads(subprocess.check_output([*scan, "--json"], timeout=15))
    selected = ["--from-npm-cache", str(cache), "--omit-dev", "--omit-optional"]
    report = json.loads(subprocess.check_output([*scan, *selected, "--json"], timeout=15))
    assert report["dependencies"] == before["dependencies"]
    assert report["summary"] == before["summary"]
    assert "installed_dependencies" not in report
    verified = report["archive_dependencies"]
    assert verified["archive_source"] == "npm"
    assert verified["omitted_dev_count"] == 2 and verified["omitted_optional_count"] == 1
    assert verified["package_count"] == 5
    human = subprocess.check_output([*scan, *selected], text=True, timeout=15)
    assert "Read npm cache without inspecting the installed tree" in human
    assert "Omitted 1 optional placement from the archive selection" in human
    assert verified["tree_sha256"] in human
    assert f"Install SHA-256 {verified['install_sha256']}" in human
    dest = tmp_path / "blocked"
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--bin", sys.executable, "--artifacts-dir", str(dest), "--expect-npm-tree-sha256", verified["tree_sha256"]]
    for flags in (selected[:-1], [*selected, "--expect-npm-tree-sha256", "0" * 64]):
        assert runner.main([*args, *flags]) == 2
        assert "--expect-npm-tree-sha256" in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists()
    assert not (project / "node_modules").exists()


@pytest.mark.parametrize("source", ["installer", "npm"])
def test_archive_capture_empty_tree_and_artifact_boundaries(tmp_path, source):
    project = tmp_path / "app"
    project.mkdir()
    cache = tmp_path / "absent"
    (project / "main.js").write_text("console.log('no dependencies');")
    (project / "package.json").write_text("{}")
    (project / "npm-shrinkwrap.json").write_text('{"lockfileVersion":3,"packages":{"":{}}}')
    application = runner.capture_project(project, project_request(tmp_path), include_lock=True)
    frozen, summary = runner.assemble_cached_project(application, project, cache, source, runner.Cancellation())
    assert summary["package_count"] == summary["file_count"] == 0
    assert summary["lock"] == "npm-shrinkwrap.json"
    assert "node_modules_sha256" in frozen["cases"][0]
    with pytest.raises(ValueError, match="cannot overlay"):
        runner.assemble_cached_project(frozen, project, cache, source, runner.Cancellation())
    for parent in (project, cache):
        with pytest.raises(ValueError, match="outside the project"):
            runner.run_corpus(application, Path(sys.executable), runner.executable("node"), parent / "run",
                              archive_project=(project, cache, source))
        assert not (parent / "run").exists()
    assert not cache.exists() and not (project / "node_modules").exists()


def command_fixture(base, *, version=3, lock_bin="bin/run.js", manifest_bin="./bin/run.js",
                    extra_manifest=None, additional_files=()):
    """A scoped package imported through an alias, with an unused CLI."""
    project, cache, archives = v2_fixture(base) if version == 2 else fixture(base, development=True)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    packages = doc["packages"]
    packages[""]["dependencies"]["print-alias"] = "npm:@fixture/printer@1"
    manifest = {"name": "@fixture/printer", "version": "1.0.0", "bin": manifest_bin,
                **(extra_manifest or {})}
    raw = archive([("package.json", json.dumps(manifest)),
                   ("index.js", "module.exports = (a, b, c) => [a, b, c].join(':');"),
                   ("bin/run.js", "#!/usr/bin/env node\nthrow Error('unexpected command execution');\n"),
                   *additional_files])
    command = base / "printer.tgz"
    command.write_bytes(raw)
    archives.insert(5, command)
    package = packages["node_modules/print-alias"] = {
        "name": manifest["name"], "version": manifest["version"], "integrity": sri(raw)}
    if lock_bin is not None:
        package["bin"] = {"printer": lock_bin} if isinstance(lock_bin, str) else lock_bin
    if version == 2:
        doc["dependencies"]["print-alias"] = {"version": "npm:@fixture/printer@1.0.0", "integrity": sri(raw)}
    (project / "print.cjs").write_text(
        'const format = require("print-alias");\n'
        'console.log(format(require("@fixture/dual"), require("leaf"), require("extra")));\n')
    (project / "package.json").write_text(json.dumps(packages[""]))
    lock.write_text(json.dumps(doc))
    return project, cache, archives


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("omit_dev", [False, True])
def test_no_bin_links_installs_a_real_library_preserving_command_bytes(tmp_path, version, omit_dev):
    project, cache, archives = command_fixture(tmp_path, version=version)
    options = ["--omit-dev"] if omit_dev else []
    selected = archives[:6] if omit_dev else archives
    invoke(project, cache, selected, *options, error="unsupported_metadata")
    assert not cache.exists() and not (project / "node_modules").exists()
    options.append("--no-bin-links")
    result = invoke(project, cache, selected, *options)
    assert result["no_bin_links"] is True and result["omitted_bin_link_count"] == 1
    placed, = [pkg for pkg in result["packages"] if "bin" in pkg]
    assert placed["name"] == "@fixture/printer" and placed["path"] == "node_modules/print-alias"
    assert placed["bin"] == {"printer": "bin/run.js"}
    assert ("omitted_dev" in result) == omit_dev
    modules = project / "node_modules"
    assert not list(modules.rglob(".bin")) and not any(p.is_symlink() for p in modules.rglob("*"))
    command = modules / "print-alias/bin/run.js"
    with tarfile.open(selected[5]) as source:
        assert command.read_bytes() == source.extractfile("package/bin/run.js").read()
    assert command.stat().st_mode & 0o111 == 0
    run = subprocess.run(["node", "--no-global-search-paths", "print.cjs"], cwd=project, check=True,
                         capture_output=True, timeout=10, env={"PATH": os.environ["PATH"]})
    assert (run.stdout, run.stderr) == (b"require:inner:peer:outer:optional\n", b"")
    verified = invoke(project, cache, (), *options, "--verify-only")
    assert verified["outcome"] == "verified_existing" and verified["tree_sha256"] == result["tree_sha256"]
    assert invoke(project, cache, (), *options)["cache_imports"] == 0
    command.chmod(0o700)
    invoke(project, cache, (), *options, "--verify-only", error="tree_conflict")
    assert command.stat().st_mode & 0o100


@pytest.mark.parametrize("changes,error", [
    ({"lock_bin": None}, "archive_drift"),
    ({"manifest_bin": {}}, "archive_drift"),
    ({"lock_bin": "index.js"}, "archive_drift"),
    ({"lock_bin": "absent", "manifest_bin": "./absent"}, "invalid_archive"),
    ({"manifest_bin": ["bin/run.js"]}, "invalid_metadata"),
    ({"lock_bin": {"../printer": "bin/run.js"}}, "invalid_metadata"),
    ({"lock_bin": {"printer": False}}, "invalid_metadata"),
    ({"lock_bin": "../run.js"}, "invalid_metadata"),
    ({"manifest_bin": "/bin/run.js"}, "invalid_metadata"),
    ({"manifest_bin": "bin\\run.js"}, "invalid_metadata"),
    ({"extra_manifest": {"directories": {"bin": "bin"}}}, "unsupported_metadata"),
    ({"extra_manifest": {"scripts": {"prepare": "exit 1"}}}, "lifecycle_denied"),
    ({"additional_files": [("addon.node", "native")]}, "native_denied"),
    ({"additional_files": [("linked", None)]}, "unsupported_member"),
])
def test_no_bin_links_refuses_drift_and_unsupported_packages_before_publication(tmp_path, changes, error):
    project, cache, archives = command_fixture(tmp_path, **changes)
    invoke(project, cache, archives, "--no-bin-links", error=error)
    assert not (project / "node_modules").exists()
    assert not cache.exists() or not list(cache.iterdir())


def test_no_bin_links_cancellation_and_retry_do_not_publish_partial_commands(tmp_path):
    project, cache, archives = command_fixture(tmp_path)

    def interrupt():
        if next(project.glob(".franken-install-*/print-alias/bin/run.js"), None):
            raise installer.Refusal("cancelled", "interrupt after writing command")

    with pytest.raises(installer.Refusal, match="interrupt after writing command"):
        installer.install(project, cache, archives, interrupt, no_bin_links=True)
    assert not (project / "node_modules").exists()
    assert invoke(project, cache, (), "--no-bin-links")["cache_imports"] == 0
    (project / "node_modules/.bin").mkdir()
    (project / "node_modules/.bin/printer").symlink_to("../print-alias/bin/run.js")
    invoke(project, cache, (), "--verify-only", "--no-bin-links", error="tree_conflict")


def test_no_bin_links_scanner_and_capture_require_fresh_selection_and_complete_bytes(tmp_path):
    commands = {"print": "bin/run.js", "preview": "bin/run.js"}
    project, cache, archives = command_fixture(tmp_path, version=2, lock_bin=commands, manifest_bin=commands)
    selected = ["--omit-dev", "--no-bin-links"]
    installed = invoke(project, cache, archives[:6], *selected)
    assert installed["omitted_bin_link_count"] == 2
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    verify = ["--verify-installed-cache", str(cache), *selected]
    original = json.loads(subprocess.check_output([*scanner, "--json"], timeout=15))
    result = json.loads(subprocess.check_output([*scanner, *verify, "--json"], timeout=15))
    assert original["dependencies"] == result["dependencies"]
    assert original["summary"] == result["summary"]
    scan_text = subprocess.check_output([*scanner, *verify], text=True, timeout=15)
    assert "Verified library-only tree without bin links (2 commands)" in scan_text
    install_text = subprocess.check_output(
        [sys.executable, str(installer.__file__), str(project), "--cache", str(cache), "--verify-only", *selected],
        text=True, timeout=15)
    assert "Library-only installation without bin links (2 commands)" in install_text
    request = project_request(tmp_path, "print.cjs")
    captured, = runner.capture_project(project, request, include_installed=True)["cases"]
    checked = runner.verify_installed_capture(captured, project, cache, runner.Cancellation(),
                                              omit_dev=True, no_bin_links=True)
    for info in (result["installed_dependencies"], checked):
        assert info["tree_sha256"] == installed["tree_sha256"]
        assert info["omit_dev"] and info["omitted_dev_count"] == 2
        assert info["no_bin_links"] and info["omitted_bin_link_count"] == 2
        assert "bin/run.js" not in json.dumps(info)
    output = tmp_path / "runs"
    compare = [sys.executable, str(runner.__file__), "--project-dir", str(project), "--project-contract",
               str(request), "--artifacts-dir", str(output), "--bin", sys.executable, "--node", "node"]

    def refuse(options, reason):
        for cmd in (scanner + ["--json"], compare):
            rejected = subprocess.run([*cmd, *options], capture_output=True, timeout=15, text=True, check=False)
            assert rejected.returncode == 2 and reason in rejected.stdout
            assert not output.exists()

    refuse(["--no-bin-links"], "--verify-installed-cache")
    refuse(["--verify-installed-cache", str(cache), "--omit-dev"], "unsupported_metadata")
    (project / "node_modules/print-alias/bin/run.js").write_bytes(b"changed")
    refuse(verify, "tree_conflict")


def test_prepare_only_rejects_execution_options_and_partial_inputs(tmp_path, capsys):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives[:-1])
    dest = tmp_path / "preparation"
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--from-npm-cache", str(cache), "--prepare-only", "--bin", sys.executable,
            "--node", str(tmp_path / "no-node"), "--artifacts-dir", str(dest)]
    for opts in (["--verify-native-replay"], ["--verify-node-resolution"],
                 ["--refresh-npm-trust", "0" * 64], ["--policy", "all"],
                 ["--scan-installed"], ["--require-native-receipt"], ["--audit-native-worker"]):
        assert runner.main([*args, *opts]) == 2
        error = json.loads(capsys.readouterr().out)
        assert error["schema_version"] == "franken-node/project-preparation/v1"
        assert "--prepare-only" in error["detail"] and not dest.exists()
    assert runner.main(args) == 2
    assert "cache_miss" in json.loads(capsys.readouterr().out)["detail"]
    assert not dest.exists() and not (project / "node_modules").exists()
    assert runner.main([*args[:-1], str(project / "output")]) == 2
    assert "outside the project" in json.loads(capsys.readouterr().out)["detail"]
    assert not (project / "output").exists()


def test_native_prepare_only_detaches_verified_npm_inputs_and_checks_all_pins(
        tmp_path, capsys, native_scanner_binary):
    project, cache, archives = fixture(tmp_path, development=True)
    seed_npm_cache(cache, archives[:5])
    dest = tmp_path / "preparation"
    binary = ["--bin", str(native_scanner_binary)]
    missing = str(tmp_path / "no-references")
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--from-npm-cache", str(cache), "--omit-dev", "--prepare-only", *binary,
            "--node", missing, "--node-current", missing, "--bun", missing, "--artifacts-dir", str(dest)]
    assert runner.main(args) == 0
    report = json.loads(capsys.readouterr().out)
    pin = report.pop("preparation_sha256")
    raw = (dest / "preparation.json").read_bytes()
    assert pin == "sha256:" + hashlib.sha256(raw).hexdigest()
    assert report == json.loads(raw) and report["verdict"] == "PREPARED"
    assert report["execution_performed"] is False
    assert list(report["runtime_versions"]) == ["candidate"]
    assert not {"results", "policy", "reference", "transcript", "oracle"}.intersection(report)
    assert not (dest / "report.json").exists() and not (dest / "observations.jsonl").exists()
    assert not dest.stat().st_mode & 0o077 and not (project / "node_modules").exists()
    assert not (dest / "corpus.json").stat().st_mode & 0o077
    inventory = report["npm_refresh_inventory"]
    assert inventory["versions"]["leaf"] == ["1.0.0", "2.0.0"] and inventory["multiple_versions"]
    assert inventory["versions"]["@tools/build"] == ["1.0.0"]
    assert inventory["missing_optional_requests"] == 2
    assert inventory["missing_optional_names"] == ["absent", "missing-peer"]
    assert report["archive_dependencies"]["omitted_dev_count"] == 2
    assert not list(dest.rglob(".franken-node"))
    commands = [json.loads(p.read_bytes())["command"][1:] for p in dest.rglob("watchdog.json")]
    assert len(commands) == 3 and ["--version"] in commands
    assert sum(cmd[:2] == ["verify", "source-graph"] for cmd in commands) == 2

    frozen = tmp_path / "portable"
    (frozen / "graph-review").mkdir(parents=True, mode=0o700)
    capsule = "graph-review/source.capsule"
    for name in ("preparation.json", "corpus.json", capsule):
        (frozen / name).write_bytes((dest / name).read_bytes())
        (frozen / name).chmod(0o600)
    project.rename(tmp_path / "old-project")
    cache.rename(tmp_path / "old-cache")
    output = tmp_path / "comparison"
    prepared_input = ["--prepared-project", str(frozen), pin]
    destination = ["--artifacts-dir", str(output)]
    # A single replacement must reach the prepared binary digest check.
    # A second --bin is independently invalid even before that check.
    assert runner.main([*prepared_input, "--bin", sys.executable, *destination]) == 2
    assert "candidate binary differs" in json.loads(capsys.readouterr().out)["detail"] and not output.exists()
    replay = [*prepared_input, *binary, *destination]
    for options, message in [
        (["--expect-corpus-sha256", "sha256:" + "0" * 64], "corpus digest"),
        (["--frozen-module-graph-hash", "sha256:" + "0" * 64], "graph differs"),
        (["--grant-output", "installed-project", "extra.txt"], "output grants"),
        (["--stage-output-dir", "installed-project", "out"], "staged directories"),
        (["--frozen-module-symlinks"], "symlinks"),
        (["--refresh-npm-trust", inventory["lock_sha256"]], "multiple versions"),
        (["--bin", sys.executable], "supply --bin only once"),
    ]:
        assert runner.main([*replay, *options]) == 2
        assert message in json.loads(capsys.readouterr().out)["detail"] and not output.exists()
    assert runner.main([*replay, "--verify-native-replay"]) == 0
    compared = json.loads(capsys.readouterr().out)
    assert compared["verdict"] == "PASS" and compared["corpus_sha256"] == report["corpus_sha256"]
    assert not {"archive_dependencies", "installed_dependencies", "npm_trust_refresh"}.intersection(compared)
    row = json.loads((output / "observations.jsonl").read_bytes())
    assert row["prepared_input"]["preparation_sha256"] == pin
    assert row["module_graph_review"]["capsule"] == report["module_graph_review"]["capsule"]
    assert row["candidate"]["worker_audit"]["status"] == row["candidate"]["native_replay"]["status"] == "matched"
    assert (output / "installed-project/reference/execution/stdout.log").read_bytes() == b"require:inner:peer:outer:optional\n"
    for name, message in [(capsule, "source capsule"), ("corpus.json", "corpus.json"),
                          ("preparation.json", "preparation.json")]:
        # Checks run in this order, with the most recently damaged input
        # rejected first. No command may need the missing source or cache.
        with (frozen / name).open("ab") as stream:
            stream.write(b" ")
        blocked = tmp_path / "refused"
        assert runner.main([*replay[:-1], str(blocked)]) == 2
        assert message in json.loads(capsys.readouterr().out)["detail"] and not blocked.exists()


def test_native_preparation_checks_graph_before_reference_guest_and_never_grants_implicitly(
        tmp_path, capsys, native_scanner_binary):
    project = tmp_path / "app"
    project.mkdir()
    marker = tmp_path / "guest-started"
    (project / "main.js").write_text(f'require("node:fs").writeFileSync({json.dumps(str(marker))}, "ran");')
    request = project_request(tmp_path)
    binary = ["--bin", str(native_scanner_binary)]
    args = ["--project-dir", str(project), "--project-contract", str(request), "--prepare-only", *binary]
    grant = ["--grant-output", "installed-project", "approved.txt"]
    dest = tmp_path / "prepared"
    assert runner.main([*args, *grant, "--artifacts-dir", str(dest)]) == 0
    prepared = json.loads(capsys.readouterr().out)
    assert not marker.exists() and prepared["verdict"] == "PREPARED"
    blocked = tmp_path / "blocked"
    assert runner.main(["--prepared-project", str(dest), prepared["preparation_sha256"], *binary,
                        "--artifacts-dir", str(blocked)]) == 2
    assert "repeat the exact reviewed output grants" in json.loads(capsys.readouterr().out)["detail"]
    assert not blocked.exists() and not marker.exists()
    failed = tmp_path / "failed"
    assert runner.main([*args, "--frozen-module-graph-hash", "sha256:" + "0" * 64,
                        "--artifacts-dir", str(failed)]) == 1
    error = json.loads(capsys.readouterr().out)
    assert error["verdict"] == "ERROR" and error["module_graph_review"]["status"] == "pin_mismatch"
    assert "preparation_sha256" not in error
    bad_pin = "sha256:" + hashlib.sha256((failed / "preparation.json").read_bytes()).hexdigest()
    assert runner.main(["--prepared-project", str(failed), bad_pin, *binary, "--artifacts-dir", str(blocked)]) == 2
    assert "completed" in json.loads(capsys.readouterr().out)["detail"]
    assert not marker.exists() and not blocked.exists()

    # Even an internally pinned capsule from another real project must
    # agree with a new export from the reviewed corpus before Node runs.
    other = tmp_path / "other"
    other.mkdir()
    (other / "main.js").write_text('console.log("other");')
    second = tmp_path / "second"
    assert runner.main(["--project-dir", str(other), *args[2:], "--artifacts-dir", str(second)]) == 0
    second_report = json.loads(capsys.readouterr().out)
    mixed = tmp_path / "mixed"
    (mixed / "graph-review").mkdir(parents=True)
    (mixed / "corpus.json").write_bytes((dest / "corpus.json").read_bytes())
    capsule = "graph-review/source.capsule"
    (mixed / capsule).write_bytes((second / capsule).read_bytes())
    (mixed / capsule).chmod(0o600)
    prepared.pop("preparation_sha256")
    for key in ("capsule_digest", "capsule_bytes"):
        prepared["module_graph_review"]["capsule"][key] = second_report["module_graph_review"]["capsule"][key]
    raw = json.dumps(prepared).encode()
    (mixed / "preparation.json").write_bytes(raw)
    pin = "sha256:" + hashlib.sha256(raw).hexdigest()
    assert runner.main(["--prepared-project", str(mixed), pin, *binary, *grant,
                        "--artifacts-dir", str(blocked)]) == 1
    refused = json.loads(capsys.readouterr().out)
    assert refused["results"][0]["module_graph_review"]["status"] == "prepared_capsule_mismatch"
    assert not (blocked / "installed-project/reference").exists() and not marker.exists()

    cancelled = runner.Cancellation()
    cancelled.request(15)
    report = runner.run_corpus(runner.capture_project(project, request), native_scanner_binary, None,
                               tmp_path / "cancelled", prepare_only=True, cancellation=cancelled)
    assert report["verdict"] == "CANCELLED" and "module_graph_review" not in report
    assert not marker.exists()


def test_native_prepared_source_pins_must_be_rechecked(tmp_path, capsys, native_scanner_binary):
    project = tmp_path / "source"
    project.mkdir()
    (project / "main.js").write_text('console.log("do not run");')
    dest = tmp_path / "prepared"
    binary = ["--bin", str(native_scanner_binary)]
    assert runner.main(["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
                        "--prepare-only", *binary, "--artifacts-dir", str(dest)]) == 0
    prepared = json.loads(capsys.readouterr().out)
    prepared.pop("preparation_sha256")
    # A mistaken review could bind the right executable to the wrong product
    # revisions. Pin those bytes explicitly to exercise the fresh native probe.
    prepared["candidate_source_binding"] = "matched_embedded_revisions"
    prepared["source_probe"] = {"matched": True, "expected": {
        "schema_version": "franken-node/source-revision/v1",
        "franken_node_commit": "0" * 40, "franken_engine_commit": "0" * 40}}
    raw = json.dumps(prepared).encode()
    (dest / "preparation.json").write_bytes(raw)
    pin = "sha256:" + hashlib.sha256(raw).hexdigest()
    output = tmp_path / "comparison"
    replay = ["--prepared-project", str(dest), pin, *binary, "--artifacts-dir", str(output)]
    assert runner.main([*replay, "--expect-source", "1" * 40, "2" * 40]) == 2
    assert "source revisions differ" in json.loads(capsys.readouterr().out)["detail"]
    assert not output.exists()
    assert runner.main(replay) == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["provenance_errors"] == ["candidate did not report the expected source pair"]
    assert failed["source_probe"]["matched"] is False
    assert not failed["results"] and not (output / "installed-project").exists()


@pytest.mark.parametrize("flag,entry", [("--from-npm-cache", "print.cjs"), ("--from-locked-cache", "main.mjs")])
def test_native_archive_capture_pins_dependencies_and_replays_without_cache(
        tmp_path, capsys, flag, entry, native_scanner_binary):
    project, cache, archives = command_fixture(tmp_path, additional_files=[("data.bin", "\0é")])
    request = project_request(tmp_path, entry)
    if flag == "--from-npm-cache":
        seed_npm_cache(cache, archives[:6])
    else:
        cache.mkdir()
        for path in archives[:6]:
            data = path.read_bytes()
            (cache / (hashlib.sha512(data).hexdigest() + ".tgz")).write_bytes(data)
    # A stale checkout dependency must be ignored and preserved, even if a
    # dependency of the same name is present in the selected archives.
    stale = project / "node_modules/leaf/index.js"
    stale.parent.mkdir(parents=True)
    stale.write_text("throw Error('wrong dependency');\n")
    before = {p: p.read_bytes() for root in (project, cache) for p in root.rglob("*") if p.is_file()}
    dest = tmp_path / "captured"
    binary = native_scanner_binary
    scan = json.loads(subprocess.check_output(
        [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project), flag, str(cache),
         "--franken-node", str(binary), "--json", "--omit-dev", "--no-bin-links"], timeout=20))
    pin = scan["archive_dependencies"]["tree_sha256"]
    install_pin = scan["archive_dependencies"]["install_sha256"]
    status = runner.main(["--project-dir", str(project), "--project-contract", str(request),
                          flag, str(cache), "--omit-dev", "--no-bin-links", "--verify-native-replay",
                          "--expect-install-sha256", install_pin,
                          "--expect-npm-tree-sha256", pin, "--bin", str(binary), "--artifacts-dir", str(dest)])
    checked = json.loads(capsys.readouterr().out)
    assert status == 0 and checked["verdict"] == "PASS", checked.get("results", checked)
    assert {p: p.read_bytes() for root in (project, cache) for p in root.rglob("*") if p.is_file()} == before
    assert not dest.stat().st_mode & 0o077
    row = json.loads((dest / "observations.jsonl").read_bytes())
    info = checked["archive_dependencies"]
    assert row["archive_dependencies"] == info
    assert row["expected_npm_tree_sha256"] == checked["expected_npm_tree_sha256"] == info["tree_sha256"] == pin
    assert row["expected_install_sha256"] == checked["expected_install_sha256"] == info["install_sha256"] == install_pin
    assert "installed_dependencies" not in row and "installed_dependencies" not in checked
    assert info["archive_source"] == ("npm" if flag == "--from-npm-cache" else "installer")
    assert info["no_bin_links"] and info["omitted_bin_link_count"] == 1
    assert info["omit_dev"] and info["omitted_dev_count"] == 2
    assert row["candidate"]["native_replay"]["status"] == "matched"
    assert str(cache) not in json.dumps(row)
    frozen = runner.load_corpus(dest / "corpus.json")
    for role in ("candidate", "reference"):
        staged = dest / "installed-project" / role / "project"
        assert read_tree(staged) == runner.captured_modules(frozen["cases"][0]["files"])
        assert (staged / "node_modules/print-alias/data.bin").read_bytes() == b"\0\xc3\xa9"
        assert not (staged / "node_modules/.bin").exists()
        assert not (staged / "node_modules/print-alias/bin/run.js").stat().st_mode & 0o111
    replay = runner.run_corpus(frozen, binary, runner.executable("node"), tmp_path / "replay",
                               expected_corpus_sha256=checked["corpus_sha256"], expected_npm_tree_sha256=pin,
                               verify_native_graph=True)
    assert replay["verdict"] == "PASS"
    assert "archive_dependencies" not in replay and "installed_dependencies" not in replay
    assert "archive_dependencies" not in json.loads((tmp_path / "replay/observations.jsonl").read_bytes())


@pytest.mark.skipif(not os.environ.get("FRANKEN_NODE_BIN"), reason="set FRANKEN_NODE_BIN for real npm execution")
def test_native_installed_no_bin_links_pins_the_library_and_replays_without_cache_claim(tmp_path, capsys):
    project, cache, archives = command_fixture(tmp_path)
    report = invoke(project, cache, archives, "--no-bin-links")
    request = project_request(tmp_path, "print.cjs")
    dest = tmp_path / "verified"
    binary = runner.executable(os.environ["FRANKEN_NODE_BIN"])
    status = runner.main(["--project-dir", str(project), "--project-contract", str(request),
                          "--verify-installed-cache", str(cache), "--no-bin-links", "--verify-native-graph",
                          "--bin", str(binary), "--artifacts-dir", str(dest)])
    checked = json.loads(capsys.readouterr().out)
    assert status == 0 and checked["verdict"] == "PASS", checked["results"]
    row = json.loads((dest / "observations.jsonl").read_bytes())
    info = row["installed_dependencies"]
    assert info == checked["installed_dependencies"]
    assert info["no_bin_links"] and info["omitted_bin_link_count"] == 1
    assert info["tree_sha256"] == report["tree_sha256"]
    assert row["candidate"]["worker_audit"]["capsule_matched"] is True
    path = dest / "installed-project"
    graph = runner.read_manifest(path / "graph-review/replay/execution/stdout.log")
    loaded = {m["id"]["path"] for m in graph["modules"]}
    assert "node_modules/print-alias/index.js" in loaded
    assert "node_modules/print-alias/bin/run.js" not in loaded
    for role in ("candidate", "reference"):
        assert (path / role / "execution/stdout.log").read_bytes() == b"require:inner:peer:outer:optional\n"
        assert read_tree(path / role / "project") == read_tree(project)
    replay = runner.run_corpus(runner.load_corpus(dest / "corpus.json"), binary, runner.executable("node"),
                               tmp_path / "replay", verify_native_graph=True,
                               expected_corpus_sha256=checked["corpus_sha256"],
                               frozen_module_graph_hash=graph["input_hash"])
    assert replay["verdict"] == "PASS", replay["results"]
    assert "installed_dependencies" not in replay
    assert "installed_dependencies" not in json.loads((tmp_path / "replay/observations.jsonl").read_bytes())


@pytest.mark.parametrize("version", [2, 3])
@pytest.mark.parametrize("omit_dev", [False, True])
def test_omit_optional_keeps_required_peers_and_dev_optional_until_both_selections(tmp_path, version, omit_dev):
    project, cache, archives = v2_fixture(tmp_path) if version == 2 else fixture(tmp_path, development=True)
    options = ["--omit-optional"]
    if omit_dev:
        options.append("--omit-dev")
    # The tool needs extra even though the application's own edge is optional.
    # Its optional cyclic child never needs an archive for this selection.
    retained = archives[:4] if omit_dev else archives[:6]
    result = invoke(project, cache, retained, *options)
    tool = "node_modules/@tools/build"
    child = tool + "/node_modules/node-addon-api"
    extra = "node_modules/extra"
    assert result["lockfile_version"] == version
    assert result["cache_imports"] == len(retained)
    assert result["omitted_optional"] == ([extra] if omit_dev else [child])
    assert result.get("omitted_dev", []) == ([tool, child] if omit_dev else [])
    packages = {pkg["path"] for pkg in result["packages"]}
    assert len(packages) == len(retained) + (version == 2)
    assert (tool in packages) == (extra in packages) == (not omit_dev)
    assert child not in packages
    targets = {(edge["from"], edge["name"]): edge["to"] for edge in result["routes"]}
    assert targets["node_modules/@fixture/dual", "peer"] == "node_modules/peer"
    assert targets["", "extra"] == (None if omit_dev else extra)
    if not omit_dev:
        assert targets[tool, "extra"] == extra
        assert targets[tool, "node-addon-api"] is None
    assert all(src in packages | {""} and (dst is None or dst in packages)
               for (src, _), dst in targets.items())
    verified = invoke(project, cache, (), "--verify-only", *options)
    assert verified["tree_sha256"] == result["tree_sha256"] and verified["cache_imports"] == 0
    assert verified["routes"] == result["routes"]
    scan = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    verify = ["--verify-installed-cache", str(cache), *options]
    baseline = json.loads(subprocess.check_output([*scan, "--json"], timeout=15))
    observed = json.loads(subprocess.check_output([*scan, *verify, "--json"], timeout=15))
    assert baseline["dependencies"] == observed["dependencies"]
    assert baseline["summary"] == observed["summary"]
    assert any(dep["package_path"] == child and dep["risk_level"] == "critical"
               for dep in observed["dependencies"])
    info = observed["installed_dependencies"]
    assert info["omit_optional"] and info["omitted_optional_count"] == 1
    assert info["package_count"] == len(packages) and info["tree_sha256"] == result["tree_sha256"]
    assert "Omitted 1 optional placement from" in subprocess.check_output([*scan, *verify], text=True, timeout=15)


@pytest.mark.parametrize("constraint", ["*", "^1"])
def test_omit_optional_rechecks_hoisted_fallback_before_reading_any_archive(tmp_path, constraint):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    dual = "node_modules/@fixture/dual"
    nested = dual + "/node_modules/leaf"
    doc["packages"][nested]["optional"] = True
    record = doc["packages"][dual]
    del record["dependencies"]
    record["optionalDependencies"] = {"leaf": constraint}
    manifest = {"name": "@fixture/dual", "version": "1.1.0", "optionalDependencies": {"leaf": constraint},
                "peerDependencies": record["peerDependencies"], "peerDependenciesMeta": record["peerDependenciesMeta"]}
    raw = archive([("package.json", json.dumps(manifest)), ("index.js", 'module.exports = require("leaf");')])
    record["integrity"] = sri(raw)
    lock.write_text(json.dumps(doc))
    if constraint == "^1":
        invoke(project, cache, (), "--omit-optional", error="version_conflict")
        assert not cache.exists() and not (project / "node_modules").exists()
        return
    replacement = tmp_path / "dual.tgz"
    replacement.write_bytes(raw)
    installed = invoke(project, cache, [replacement, archives[2], archives[3]], "--omit-optional")
    assert installed["omitted_optional"] == [nested, "node_modules/extra"]
    assert {"from": dual, "section": "optionalDependencies", "name": "leaf",
            "to": "node_modules/leaf"} in installed["routes"]
    assert subprocess.check_output(["node", "--no-global-search-paths", "-p", "require('@fixture/dual')"],
                                   cwd=project, timeout=10) == b"outer\n"


def test_omit_optional_excludes_optional_peers_and_their_required_children_without_cache(tmp_path):
    root = {"peerDependencies": {"plugin": "^1"}, "peerDependenciesMeta": {"plugin": {"optional": True}}}
    plugin = {"version": "1.0.0", "integrity": sri(b"plugin"), "optional": True,
              "dependencies": {"helper": "1"}}
    helper = {"version": "1.0.0", "integrity": sri(b"helper"), "optional": True}
    project = tmp_path / "app"
    project.mkdir()
    (project / "package.json").write_text(json.dumps(root))
    (project / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"": root, "node_modules/plugin": plugin, "node_modules/helper": helper}}))
    cache = tmp_path / "cache"
    invoke(project, cache, error="cache_miss")
    result = invoke(project, cache, (), "--omit-optional")
    assert result["packages"] == []
    assert result["omitted_optional"] == ["node_modules/helper", "node_modules/plugin"]
    assert result["routes"] == [{"from": "", "section": "peerDependencies", "name": "plugin", "to": None}]
    assert not cache.exists() and (project / "node_modules").is_dir() and not read_tree(project)
    assert invoke(project, cache, (), "--verify-only", "--omit-optional")["file_count"] == 0


@pytest.mark.parametrize("change,error", [
    ({"optional": False}, "dev_conflict"),
    ({"devOptional": True}, "dev_conflict"),
    ({"integrity": "sha512-invalid"}, "unsupported_integrity"),
    ({"hasInstallScript": True}, "lifecycle_denied"),
    ({"gypfile": True}, "native_denied"),
    ({"cpu": ["arm64"]}, "unsupported_metadata"),
    ({"dependencies": {"missing": "1"}}, "missing_dependency"),
])
def test_omit_optional_rejects_bad_metadata_even_on_omitted_placements(tmp_path, change, error):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    doc["packages"]["node_modules/extra"].update(change)
    lock.write_text(json.dumps(doc))
    invoke(project, cache, archives[:4], "--omit-optional", error=error)
    assert not cache.exists() and not (project / "node_modules").exists()


def test_omit_optional_checks_tree_and_requires_explicit_cache_verification(tmp_path):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives[:4], error="cache_miss")
    assert not (project / "node_modules").exists()
    invoke(project, cache, archives, "--omit-optional", error="unexpected_archive")
    invoke(project, cache, archives)
    full = read_tree(project)
    invoke(project, cache, (), "--omit-optional", error="tree_conflict")
    assert full == read_tree(project)
    output = tmp_path / "runs"
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project), "--json"]
    compare = [sys.executable, str(runner.__file__), "--project-dir", str(project), "--project-contract",
               str(project_request(tmp_path)), "--artifacts-dir", str(output), "--bin", sys.executable]
    for cmd in (scanner, compare):
        for options, reason in [([], "--verify-installed-cache"),
                                (["--verify-installed-cache", str(cache)], "tree_conflict")]:
            result = subprocess.run([*cmd, "--omit-optional", *options], capture_output=True,
                                    timeout=15, text=True, check=False)
            assert result.returncode == 2 and reason in result.stdout, (result.stdout, result.stderr)
            assert not output.exists()


@pytest.mark.skipif(not os.environ.get("FRANKEN_NODE_BIN"), reason="set FRANKEN_NODE_BIN for real npm execution")
def test_native_installed_omit_optional_observes_missing_route_and_executes_fallback(tmp_path, capsys):
    project, cache, archives = fixture(tmp_path, development=True)
    options = ["--omit-dev", "--omit-optional"]
    installed = invoke(project, cache, archives[:4], *options)
    (project / "app.cjs").write_text("""
let extra;
try {
    extra = require("extra");
} catch (error) {
    if (error.code !== "MODULE_NOT_FOUND") throw error;
    extra = "fallback";
}
console.log(require("@fixture/dual") + ":" + extra);
""")
    request = tmp_path / "request.json"
    request.write_text(json.dumps({
        "schema_version": runner.CAPTURE_SCHEMA, "id": "fallback", "category": "npm",
        "entry": "app.cjs", "sources": ["app.cjs"],
        "expected": {"stdout": "require:inner:peer:fallback\n", "stderr": "", "exit_code": 0},
    }))
    dest = tmp_path / "verified"
    status = runner.main(["--project-dir", str(project), "--project-contract", str(request),
                          "--verify-installed-cache", str(cache), *options, "--verify-native-graph",
                          "--verify-node-resolution",
                          "--bin", os.environ["FRANKEN_NODE_BIN"], "--artifacts-dir", str(dest)])
    checked = json.loads(capsys.readouterr().out)
    assert status == 0 and checked["verdict"] == "PASS", checked["results"]
    row = json.loads((dest / "observations.jsonl").read_bytes())
    info = row["installed_dependencies"]
    assert info == checked["installed_dependencies"] and info["tree_sha256"] == installed["tree_sha256"]
    assert info["omit_optional"] and info["omitted_optional_count"] == 1
    assert info["omit_dev"] and info["omitted_dev_count"] == 2
    assert row["candidate"]["worker_audit"]["capsule_matched"] is True
    path = dest / "fallback"
    graph = runner.read_manifest(path / "graph-review/replay/execution/stdout.log")
    edge, = [e for e in graph["edges"] if e["specifier"] == "extra"]
    assert edge["target"] is None and edge["error"]["code"] == "MODULE_NOT_FOUND"
    answers = runner.read_manifest(path / "graph-review/reference-resolution/execution/stdout.log")
    assert answers[graph["edges"].index(edge)] == ["error", "MODULE_NOT_FOUND"]
    assert row["module_graph_review"]["node_resolution"]["status"] == "matched"
    for role in ("candidate", "reference"):
        assert (path / role / "execution/stdout.log").read_bytes() == b"require:inner:peer:fallback\n"
        assert read_tree(path / role / "project") == read_tree(project)


def test_omit_dev_keeps_shared_and_peer_routes_without_reading_tool_archives(tmp_path):
    project, cache, archives = fixture(tmp_path, development=True)
    source = tmp_path / "source"
    seed_npm_cache(source, archives[:5])
    omitted = ["node_modules/@tools/build", "node_modules/@tools/build/node_modules/node-addon-api"]
    result = invoke(project, cache, (), "--omit-dev", "--npm-cache", source)
    assert result["omitted_dev"] == omitted
    assert result["npm_cache_imports"] == result["cache_imports"] == 5
    assert len(result["packages"]) == 5
    assert not (project / "node_modules/@tools").exists()
    assert all(r["from"] not in omitted and r["to"] not in omitted and r["section"] != "devDependencies"
               for r in result["routes"])
    assert {"from": "node_modules/@fixture/dual", "name": "peer", "to": "node_modules/peer",
            "section": "peerDependencies"} in result["routes"]
    observed = subprocess.run(["node", "--no-global-search-paths", "main.js"], cwd=project, check=True,
                              env={"PATH": os.environ["PATH"]}, capture_output=True, timeout=10)
    assert (observed.stdout, observed.stderr) == (b"require:inner:peer:outer:optional\n", b"")
    before = read_tree(project)
    assert invoke(project, cache, (), "--omit-dev", "--verify-only")["tree_sha256"] == result["tree_sha256"]
    invoke(project, cache, error="cache_miss")
    invoke(project, cache, archives, error="tree_conflict")
    assert read_tree(project) == before and len(list(cache.glob("*.tgz"))) == 5
    # Independent full install of the same runtime files with no dev declarations.
    plain = tmp_path / "plain"
    plain.mkdir()
    app, plain_cache, plain_archives = fixture(plain)
    assert invoke(app, plain_cache, plain_archives)["tree_sha256"] == result["tree_sha256"]
    assert read_tree(app) == before


def test_omit_dev_removes_only_the_dev_alias_of_a_shared_archive(tmp_path):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    packages = doc["packages"]
    packages[""]["devDependencies"] = {"leaf-tool": "npm:leaf@2"}
    packages["node_modules/leaf-tool"] = {**packages["node_modules/leaf"], "name": "leaf", "dev": True}
    (project / "package.json").write_text(json.dumps(packages[""]))
    lock.write_text(json.dumps(doc))
    result = invoke(project, cache, archives, "--omit-dev")
    assert result["omitted_dev"] == ["node_modules/leaf-tool"]
    assert result["cache_imports"] == len(archives) == 5
    assert (project / "node_modules/leaf/index.js").read_text() == 'module.exports="outer";'
    assert not (project / "node_modules/leaf-tool").exists()
    checked = subprocess.run([sys.executable, str(installer.__file__), str(project), "--cache", str(cache),
                              "--verify-only", "--omit-dev"], text=True, capture_output=True, timeout=15, check=True)
    assert "Omitted 1 development-only placement" in checked.stdout.splitlines()
    assert result["tree_sha256"] in checked.stdout


def test_omit_dev_refuses_to_prune_a_full_tree_and_preserves_a_cancelled_retry(tmp_path):
    project, cache, archives = fixture(tmp_path, development=True)
    full = invoke(project, cache, archives)
    assert len(full["packages"]) == 7 and "omitted_dev" not in full
    before = read_tree(project)
    invoke(project, cache, (), "--omit-dev", error="tree_conflict")
    invoke(project, cache, (), "--verify-only", "--omit-dev", error="tree_conflict")
    assert read_tree(project) == before
    app = tmp_path / "retry"
    app.mkdir()
    for name in ("package.json", "package-lock.json"):
        (app / name).write_bytes((project / name).read_bytes())

    def interrupt():
        if any(app.glob(".franken-install-*/**/package.json")):
            raise installer.Refusal("cancelled", "interrupted during staging")

    with pytest.raises(installer.Refusal, match="during staging"):
        installer.install(app, cache, [], interrupt, omit_dev=True)
    assert not (app / "node_modules").exists()
    installed = invoke(app, cache, (), "--omit-dev")
    assert installed["cache_imports"] == 0 and installed["tree_sha256"] != full["tree_sha256"]
    assert read_tree(app) == {k: v for k, v in before.items() if not k.startswith("@tools/")}


@pytest.mark.parametrize("target,change,error", [
    ("peer", {"dev": True}, "dev_conflict"),
    ("@fixture/dual/node_modules/leaf", {"dev": True}, "dev_conflict"),
    ("extra", {"dev": True}, "dev_conflict"),
    ("extra", {"devOptional": False}, "dev_conflict"),
    ("extra", {"optional": True}, "dev_conflict"),
    ("leaf", {"devOptional": True}, "dev_conflict"),
    ("peer", {"optional": True}, "dev_conflict"),
    ("@tools/build", {"dev": False}, "dev_conflict"),
    ("@tools/build", {"optional": True}, "dev_conflict"),
    ("@tools/build", {"devOptional": True}, "dev_conflict"),
    ("@tools/build/node_modules/node-addon-api", {"optional": False}, "dev_conflict"),
    ("@tools/build", {"hasInstallScript": True}, "lifecycle_denied"),
    ("@tools/build", {"gypfile": True}, "native_denied"),
    ("@tools/build", {"integrity": "sha512-invalid"}, "unsupported_integrity"),
    ("@tools/build", {"dependencies": {"leaf": "9"}}, "version_conflict"),
    ("@tools/build", {"dependencies": {"missing": "1"}}, "missing_dependency"),
    ("peer", {"bin": {"peer": "cli.js"}}, "unsupported_metadata"),
])
def test_omit_dev_checks_the_entire_lock_before_any_writes(tmp_path, target, change, error):
    project, cache, archives = fixture(tmp_path, development=True)
    path = project / "package-lock.json"
    doc = json.loads(path.read_bytes())
    doc["packages"]["node_modules/" + target].update(change)
    path.write_text(json.dumps(doc))
    invoke(project, cache, archives[:5], "--omit-dev", error=error)
    assert not cache.exists() and not (project / "node_modules").exists()


def test_omit_dev_can_leave_an_empty_tree_without_any_cache(tmp_path):
    project = tmp_path / "app"
    project.mkdir()
    root = {"devDependencies": {"tool": "^1"}}
    binary = {"version": "1.0.0", "integrity": sri(b"not available"), "bin": {"tool": "cli.js"}, "dev": True}
    (project / "package.json").write_text(json.dumps(root))
    (project / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3, "packages": {"": root, "node_modules/tool": binary}}))
    cache = tmp_path / "unused"
    invoke(project, cache, error="unsupported_metadata")
    report = invoke(project, cache, (), "--omit-dev")
    assert report["packages"] == report["routes"] == []
    assert report["omitted_dev"] == ["node_modules/tool"]
    assert invoke(project, cache, (), "--omit-dev", "--verify-only")["file_count"] == 0
    assert (project / "node_modules").is_dir() and not read_tree(project) and not cache.exists()


def test_omit_dev_scanner_keeps_development_risks_and_runner_binds_runtime_bytes(tmp_path):
    project, cache, archives = fixture(tmp_path, development=True)
    installed = invoke(project, cache, archives[:5], "--omit-dev")
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    verify = ["--verify-installed-cache", str(cache), "--omit-dev"]

    def run(command, code=0):
        proc = subprocess.run(command, capture_output=True, timeout=15, text=True, check=False)
        assert proc.returncode == code, (proc.stdout, proc.stderr)
        return proc.stdout

    baseline = json.loads(run([*scanner, "--json"]))
    observed = json.loads(run([*scanner, *verify, "--json"]))
    assert baseline["dependencies"] == observed["dependencies"]
    assert observed["summary"] == baseline["summary"]
    addon, = [dep for dep in observed["dependencies"]
              if dep["package_path"] == "node_modules/@tools/build/node_modules/node-addon-api"]
    assert addon["dev"] is True and addon["risk_level"] == "critical"
    info = observed["installed_dependencies"]
    assert info["omit_dev"] and info["omitted_dev_count"] == 2 and info["package_count"] == 5
    assert "Omitted 2 development-only placements" in run([*scanner, *verify])
    assert "--verify-installed-cache" in run([*scanner, "--omit-dev", "--json"], 2)

    request = project_request(tmp_path)
    captured = runner.capture_project(project, request, include_installed=True)
    case = captured["cases"][0]
    verified = runner.verify_installed_capture(case, project, cache, runner.Cancellation(), omit_dev=True)
    assert verified["omit_dev"] and verified["omitted_dev_count"] == 2 and verified["package_count"] == 5
    assert verified["tree_sha256"] == info["tree_sha256"] == installed["tree_sha256"]
    assert runner.captured_modules(case["files"]) == read_tree(project)
    with pytest.raises(installer.Refusal, match="missing"):
        runner.verify_installed_capture(case, project, cache, runner.Cancellation())
    output = tmp_path / "artifacts"
    command = [sys.executable, str(runner.__file__), "--project-dir", str(project), "--project-contract",
               str(request), "--artifacts-dir", str(output), "--bin", sys.executable, "--node", "node"]
    assert "--verify-installed-cache" in run([*command, "--omit-dev"], 2)
    (project / "node_modules/peer/index.js").write_text("changed")
    assert "tree_conflict" in run([*command, *verify], 2)
    assert not output.exists()


@pytest.mark.parametrize("entry", ["main.js", "main.mjs"])
def test_frozen_installation_replays_both_conditions_without_project_or_cache(tmp_path, entry):
    project, cache, archives = fixture(tmp_path)
    installed = invoke(project, cache, archives)
    request = project_request(tmp_path, entry)
    captured = runner.capture_project(project, request, include_installed=True)
    case = captured["cases"][0]
    verified = runner.verify_installed_capture(case, project, cache, runner.Cancellation())
    assert verified["status"] == "verified" and verified["package_count"] == 5
    for key in ("tree_sha256", "manifest_sha256", "lock_sha256", "file_count"):
        assert verified[key] == installed[key]
    assert case["node_modules_sha256"] == installed["tree_sha256"]
    assert len(case["files"]) == 14 and entry in case["files"]
    assert runner.captured_modules(case["files"]) == read_tree(project)
    manifest = tmp_path / "corpus.json"
    manifest.write_bytes(runner.encoded(captured))
    project.rename(tmp_path / "unavailable-project")
    cache.rename(tmp_path / "unavailable-cache")
    target = tmp_path / "replay"
    runner.stage(runner.load_corpus(manifest)["cases"][0], target)
    result = subprocess.run(["node", entry], cwd=target, capture_output=True, check=True,
                            env={"PATH": os.environ["PATH"]}, timeout=10)
    assert result.stdout == case["expected"]["stdout"].encode()
    assert result.stderr == b""


@pytest.mark.skipif(not os.environ.get("FRANKEN_NODE_BIN"), reason="set FRANKEN_NODE_BIN for native npm execution")
@pytest.mark.parametrize("entry", ["main.js", "main.mjs"])
@pytest.mark.parametrize("omit_dev", [False, True], ids=["full", "omit-dev"])
def test_native_installed_package_matches_node_across_policies(tmp_path, entry, omit_dev):
    project, cache, archives = fixture(tmp_path, development=omit_dev)
    installed = invoke(project, cache, archives[:5], *(["--omit-dev"] if omit_dev else []))
    request = project_request(tmp_path, entry)
    captured = runner.capture_project(project, request, include_installed=True)
    report = runner.run_corpus(
        captured, runner.executable(os.environ["FRANKEN_NODE_BIN"]), runner.executable("node"),
        tmp_path / "comparison", installed_project=(project, cache), omit_dev=omit_dev,
        policy="all", require_native_receipt=True,
    )
    assert report["installed_dependencies"]["tree_sha256"] == installed["tree_sha256"]
    if omit_dev:
        assert report["installed_dependencies"]["omitted_dev_count"] == 2
    assert report["native_receipt_required"] is True
    assert len(report["results"]) == 1, report["provenance_errors"]
    result = report["results"][0]
    assert set(result["profiles"]) == {"strict", "balanced", "legacy-risky"}
    expected = runner.read_manifest(request)["expected"]["stdout"].encode()
    for role in ["reference", *(f"{name}/candidate" for name in result["profiles"])]:
        execution = tmp_path / "comparison" / "installed-project" / role / "execution"
        assert execution.is_dir(), result
        stderr = (execution / "stderr.log").read_bytes()
        assert runner.read_manifest(execution / "watchdog.json")["runtime_exit_code"] == 0, (role, stderr)
        assert stderr == b"", role
        assert (execution / "stdout.log").read_bytes() == expected, role
    records = [json.loads(line) for line in (tmp_path / "comparison/observations.jsonl").read_bytes().splitlines()]
    assert [row["policy"] for row in records] == list(runner.POLICIES)
    for row in records:
        policy = row["policy"]
        assert row["installed_dependencies"] == report["installed_dependencies"]
        root = tmp_path / "comparison/installed-project" / policy / "candidate/project"
        receipt, = (root / ".franken-node/state/execution-receipts").glob("*/*.json")
        raw = receipt.read_bytes()
        doc = json.loads(raw)
        assert doc["app_path"] == "./" + entry
        assert doc["runtime_used"] == "franken_engine" and doc["profile"] == doc["policy_mode"] == policy
        observed = {"status": "matched", "sha256": "sha256:" + hashlib.sha256(raw).hexdigest()}
        assert row["native_receipt_required"] is True
        assert row["candidate"]["native_receipt"] == result["profiles"][policy]["candidate"]["native_receipt"] == observed
    assert report["verdict"] == "PASS", report["results"]


@pytest.mark.parametrize("scan,reason", [(False, "untracked"), (True, "revocation_stale")])
def test_native_ledger_reports_signed_policy_refusals(tmp_path, native_scanner_binary, scan, reason, capsys):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    dest = tmp_path / "decisions"
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--verify-installed-cache", str(cache), "--bin", str(native_scanner_binary), "--policy", "all",
            "--verify-native-ledger", "--artifacts-dir", str(dest)]
    assert runner.main([*args, *(["--scan-installed"] if scan else [])]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "FAIL" and report["native_receipt_required"]
    assert "verify_native_replay" not in report and "npm_trust_refresh" not in report
    assert dest.stat().st_mode & 0o077 == 0
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["policy"] for row in rows] == list(runner.POLICIES)
    assert len({row["candidate"]["native_ledger"]["public_key_sha256"] for row in rows}) == 3
    for row in rows:
        policy = row["policy"]
        counts = report["native_ledger_counts"][policy]
        assert row["verify_native_ledger"] and sum(counts.values()) == 1
        candidate = dest / "installed-project" / policy / "candidate"
        ledger = row["candidate"]["native_ledger"]
        assert ledger == report["results"][0]["profiles"][policy]["candidate"]["native_ledger"]
        assert ledger["database"]["exit_code"] == ledger["decision"]["exit_code"] == 0
        if scan:
            assert row["setup"]["public_key_sha256"] == ledger["public_key_sha256"]
        proof = runner.read_manifest(candidate / "native-ledger/decision/stdout.log")
        assert proof["checkpoint_verified"] is True and proof["head_hash"] == ledger["head_hash"]
        if policy == "strict":
            assert (row["verdict"], row["phase"]) == ("FAIL", "trust_preflight")
            assert counts["preflight_denied"] == 1 and ledger["status"] == "preflight_denied"
            assert row["candidate"]["native_receipt"]["status"] == "missing"
            assert "native_execution_failure" in row["candidate"]["differences"]
            original = runner.read_manifest(candidate / "native-ledger/decision.jsonl")
            violations = original["payload"]["verdict"]["violations"]
            assert ledger["violation_kinds"] == {reason: len(violations)} and len(violations) > 0
            assert all(item["kind"] == reason for item in violations)
            for private in (str(dest), "@fixture", "dependency_name", "detail", "receipt_path", "app_path"):
                assert private not in json.dumps(ledger)
        else:
            assert (row["verdict"], row["phase"]) == ("PASS", "match")
            assert counts["matched"] == 1 and ledger["decision_kind"] == "admit"
            assert row["candidate"]["native_receipt"]["status"] == "matched"
            assert "violation_kinds" not in ledger

    if not scan:
        # A real reference can produce byte-identical streams and exit 1.
        # Those observations cannot turn a preflight denial into a guest run.
        stderr = (dest / "installed-project/strict/candidate/execution/stderr.log").read_text()
        corpus = runner.load_corpus(dest / "corpus.json")
        case, = corpus["cases"]
        case["files"]["main.js"] = f"process.stderr.write({json.dumps(stderr)}); process.exitCode = 1;\n"
        case["expected"] = {"stdout": "", "stderr": stderr, "exit_code": 1}
        same = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"),
                                 tmp_path / "same-output", policy="strict", verify_native_ledger=True)
        row, = same["results"]
        assert row["reference"]["differences"] == []
        assert set(row["candidate"]["differences"]) == {"native_receipt", "native_ledger", "native_execution_failure"}
        assert row["verdict"] == "FAIL" and row["candidate"]["native_ledger"]["status"] == "preflight_denied"


def test_npm_refresh_refuses_unreviewed_or_multiversion_locks_before_launch(tmp_path, capsys, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives)
    pin = hashlib.sha256((project / "package-lock.json").read_bytes()).hexdigest()
    dest = tmp_path / "not-started"
    args = ["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
            "--from-npm-cache", str(cache), "--bin", sys.executable, "--artifacts-dir", str(dest)]
    flag = "--refresh-npm-trust"
    for options, detail in [([flag, pin, flag, pin], "only once"), ([flag, "0" * 64], "lock_sha256"),
                            ([flag, pin], "multiple versions"), ([flag, pin.upper()], "lock_sha256")]:
        assert runner.main([*args, *options]) == 2
        assert detail in json.loads(capsys.readouterr().out)["detail"]
        assert not dest.exists()
    with pytest.raises(SystemExit) as exc:
        runner.main([*args, "--refresh-npm", pin])
    assert exc.value.code == 2 and "unrecognized arguments" in capsys.readouterr().err
    monkeypatch.setenv("FRANKEN_NODE_OSV_QUERY_URL", "https://example.invalid")
    assert runner.main([*args, flag, pin]) == 2
    assert "FRANKEN_NODE_OSV_QUERY_URL" in json.loads(capsys.readouterr().out)["detail"]
    assert not dest.exists() and not (project / "node_modules").exists()


def test_npm_refresh_requires_one_nonempty_captured_lock_and_honors_cancellation(tmp_path):
    project = tmp_path / "app"
    project.mkdir()
    raw = b'{"lockfileVersion":3,"packages":{"":{}}}'
    (project / "npm-shrinkwrap.json").write_bytes(raw)
    (project / "package.json").write_text("{}")
    (project / "main.js").write_text("console.log('no dependencies');")
    pin = hashlib.sha256(raw).hexdigest()
    app = runner.capture_project(project, project_request(tmp_path), include_lock=True)
    cancel = runner.Cancellation()
    corpus, _ = runner.assemble_cached_project(app, project, tmp_path / "absent", "installer", cancel)
    cases = corpus["cases"]
    for invalid in ([], cases * 2, app["cases"]):
        with pytest.raises(ValueError, match="one captured npm project"):
            runner.npm_refresh_scope(invalid, pin, cancel)
    with pytest.raises(ValueError, match="nonempty"):
        runner.npm_refresh_scope(cases, pin, cancel)
    cancel.request(15)
    with pytest.raises(ValueError, match="cancelled"):
        runner.npm_refresh_scope(cases, pin, cancel)


def single_version_npm_cases(tmp_path):
    project, cache, archives = fixture(tmp_path)
    root = {"dependencies": {"leaf": "2.0.0"}}
    lock = project / "package-lock.json"
    leaf = json.loads(lock.read_bytes())["packages"]["node_modules/leaf"]
    (project / "package.json").write_text(json.dumps(root))
    lock.write_text(json.dumps({"lockfileVersion": 3, "packages": {"": root, "node_modules/leaf": leaf}}))
    invoke(project, cache, archives[2:3])
    pin = hashlib.sha256(lock.read_bytes()).hexdigest()
    corpus = runner.capture_project(project, dual_contracts(tmp_path), include_installed=True)
    return corpus, pin


def test_npm_refresh_never_extends_a_lock_approval_to_another_capture(tmp_path):
    corpus, pin = single_version_npm_cases(tmp_path)
    assert runner.npm_refresh_scope(corpus["cases"], pin, runner.Cancellation()) == {"leaf": "2.0.0"}
    for changed in ("main.js", "package.json", "package-lock.json", "node_modules/leaf/index.js"):
        altered = json.loads(json.dumps(corpus))
        second = altered["cases"][1]
        second["files"][changed] += "\n"
        if changed.startswith("node_modules/"):
            second["node_modules_sha256"] = installer.tree_digest(runner.captured_modules(second["files"]))
        frozen = tmp_path / "different.json"
        frozen.write_bytes(runner.encoded(altered))
        dest = tmp_path / "unstarted"
        with pytest.raises(ValueError, match="same captured files"):
            runner.run_corpus(runner.load_corpus(frozen), Path(sys.executable), runner.executable("node"),
                              dest, refresh_npm_trust=pin)
        assert not dest.exists()


def test_native_truncated_offline_scan_stops_every_guest(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    marker = tmp_path / "ran"
    (project / "main.js").write_text(f'require("node:fs").writeFileSync({json.dumps(str(marker))}, "ran");\n')
    corpus = runner.capture_project(project, project_request(tmp_path), include_installed=True)
    dest = tmp_path / "result"
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               policy="all", scan_installed=True, max_output_bytes=512)
    assert report["verdict"] == "FAIL" and report["blocked_case"] == "installed-project"
    result, = report["results"]
    assert result["blocked_policy"] == "balanced"
    assert result["profiles"]["balanced"]["setup"]["outcome"] == "output_limit_exceeded"
    assert not marker.exists() and not (dest / "installed-project/reference").exists()
    assert not list(dest.glob("*/*/candidate/execution")) and not list(dest.glob("*/*/trust-refresh"))
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["phase"] for row in rows] == ["setup", "not_run", "not_run"]
    assert all(not row["references"] and "candidate" not in row for row in rows)


@pytest.mark.parametrize("jobs", [1, 2])
def test_native_direct_npm_comparison_checks_last_lookup_before_first_guest(tmp_path, native_scanner_binary, jobs):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    (project / "main.mjs").write_text('import.meta.resolve("data:text/plain,unsupported");\n')
    corpus = runner.capture_project(project, dual_contracts(tmp_path), include_installed=True)
    dest = tmp_path / "result"
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               jobs=jobs, verify_node_resolution=True, verify_native_replay=True)
    assert report["verdict"] == "FAIL" and report["blocked_case"] == "use-import"
    first, last = report["results"]
    assert first["verdict"] == "NOT_RUN" and first["module_graph_review"]["node_resolution"]["status"] == "matched"
    assert last["verdict"] == "ERROR" and last["module_graph_review"]["status"] == "node_resolution_unsupported_edge"
    assert report["native_replay_counts"]["balanced"]["unobserved"] == 2
    for case in corpus["cases"]:
        folder = dest / case["id"]
        assert not (folder / "reference").exists() and not (folder / "candidate").exists()
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["phase"] for row in rows] == ["not_run", "module_graph_review"]
    assert all(not row["references"] and "candidate" not in row for row in rows)


def test_native_parallel_admission_waits_for_all_graphs_and_scans(
        tmp_path, native_scanner_binary, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    corpus = runner.capture_project(project, dual_contracts(tmp_path), include_installed=True)
    review_case, initialize_candidate, run_case = runner.review_case, runner.initialize_candidate, runner.run_case
    reviewed = {case["id"]: threading.Event() for case in corpus["cases"]}
    scanned = {case_id: threading.Event() for case_id in reviewed}

    # Force opposite completion orders in two real phases. Holding a worker
    # until its peer finishes detects serialization without timing a speedup.
    def review_entry(case, *args, **kwargs):
        if case["id"] == "use-require":
            assert reviewed["use-import"].wait(10), "graph reviews did not overlap"
        row = review_case(case, *args, **kwargs)
        assert row["module_graph_review"]["node_resolution"]["status"] == "matched"
        reviewed[case["id"]].set()
        return row

    def initialize_entry(case, *args, **kwargs):
        assert all(done.is_set() for done in reviewed.values())
        if case["id"] == "use-import":
            assert scanned["use-require"].wait(10), "offline scans did not overlap"
        initialize_candidate(case, *args, **kwargs)
        scanned[case["id"]].set()

    def execute_entry(case, *args, **kwargs):
        assert all(done.is_set() for done in scanned.values())
        return run_case(case, *args, **kwargs)

    monkeypatch.setattr(runner, "review_case", review_entry)
    monkeypatch.setattr(runner, "initialize_candidate", initialize_entry)
    monkeypatch.setattr(runner, "run_case", execute_entry)
    dest = tmp_path / "comparison"
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               jobs=2, verify_node_resolution=True, scan_installed=True, verify_native_ledger=True)
    assert report["verdict"] == "PASS", report["results"]
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["id"] for row in rows] == ["use-require", "use-import"]
    assert len({row["candidate"]["native_ledger"]["public_key_sha256"] for row in rows}) == 2
    for row in rows:
        assert row["setup"]["trust_scan"]["status"] == "completed"
        assert row["candidate"]["native_ledger"]["status"] == "matched"
        assert row["candidate"]["worker_audit"]["status"] == "matched"


@pytest.mark.parametrize("interrupt", [False, True], ids=["two-errors", "cancel-both"])
def test_native_parallel_scan_drains_failures_without_starting_another_entry(
        tmp_path, native_scanner_binary, monkeypatch, interrupt):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    waiting = project_request(tmp_path, "main.js", ["main.js", "main.mjs"], case_id="waiting")
    corpus = runner.capture_project(project, [*dual_contracts(tmp_path), waiting], include_installed=True)
    cancellation = runner.Cancellation()
    initialize, completions = runner.initialize_candidate, runner.case_completions
    both_scanned = threading.Barrier(2, timeout=10)
    second_failed = threading.Event()
    dest = tmp_path / "comparison"

    def after_scan(case, binary, folder, policy, *args, **kwargs):
        assert case["id"] != "waiting" and policy == "balanced"
        initialize(case, binary, folder, policy, *args, **kwargs)
        both_scanned.wait()
        if case["id"] == "use-require":
            assert second_failed.wait(10)
        if interrupt:
            cancellation.request(15)
        else:
            with (folder / "candidate/project/node_modules/leaf/index.js").open("ab") as file:
                file.write(b"\n")

    def observed(*args, **kwargs):
        for index, row in completions(*args, **kwargs):
            if row["id"] == "use-import" and row["verdict"] != "NOT_RUN":
                second_failed.set()
            yield index, row

    monkeypatch.setattr(runner, "initialize_candidate", after_scan)
    monkeypatch.setattr(runner, "case_completions", observed)
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest, jobs=2,
                               policy="all", scan_installed=True, cancellation=cancellation, verify_native_ledger=True)
    assert report["verdict"] == ("CANCELLED" if interrupt else "FAIL")
    assert report["blocked_case"] == "use-require"
    assert all(report["native_ledger_counts"][name]["unobserved"] == 3 for name in runner.POLICIES)
    for row in report["results"][:2]:
        assert row["blocked_policy"] == "balanced"
        if not interrupt:
            assert "changed installed dependencies" in row["profiles"]["balanced"]["detail"]
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [(row["id"], row["policy"]) for row in rows] == [
        (case, policy) for case in ("use-require", "use-import", "waiting") for policy in runner.POLICIES]
    failure = "CANCELLED" if interrupt else "ERROR"
    assert [row["verdict"] for row in rows] == [failure, "NOT_RUN", "NOT_RUN"] * 2 + ["NOT_RUN"] * 3
    assert [row["id"] for row in rows if "setup" in row] == ["use-require", "use-import"]
    assert all(not row["references"] and "candidate" not in row and "trust_refresh" not in row for row in rows)


@pytest.mark.parametrize("change", ["cancel-last-scan", "changed-first-tree", "changed-first-key", "prior-ledger"])
def test_native_offline_scan_rechecks_every_candidate_before_guests(
        tmp_path, native_scanner_binary, monkeypatch, change):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    corpus = runner.capture_project(project, dual_contracts(tmp_path), include_installed=True)
    dest = tmp_path / "result"
    cancellation = runner.Cancellation()
    supervise = runner.supervise
    interrupt = change == "cancel-last-scan"
    ledger = change in ("changed-first-key", "prior-ledger")

    def after_scan(command, directory, **options):
        assert directory.name != "trust-refresh"
        receipt = supervise(command, directory, **options)
        if directory == dest / "use-import/legacy-risky/setup":
            first = dest / "use-require/balanced/candidate/project"
            if interrupt:
                cancellation.request(15)
            elif change == "changed-first-key":
                key = Path(".franken-node/keys/receipt-signing.pub")
                other = directory.parent / "candidate/project" / key
                (first / key).write_bytes(other.read_bytes())
            elif change == "prior-ledger":
                with (first / ".franken-node/state/evidence-ledger.db").open("xb") as file:
                    file.write(b"unexpected preexisting ledger")
            else:
                with (first / "node_modules/leaf/index.js").open("ab") as file:
                    file.write(b"\n")
        return receipt

    monkeypatch.setattr(runner, "supervise", after_scan)
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               policy="all", scan_installed=True, cancellation=cancellation, verify_native_ledger=ledger)
    assert report["verdict"] == ("CANCELLED" if interrupt else "FAIL")
    assert report["blocked_case"] == ("use-import" if interrupt else "use-require")
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [(row["id"], row["policy"]) for row in rows] == [
        (case, policy) for case in ("use-require", "use-import") for policy in runner.POLICIES]
    assert all(row["setup"]["trust_scan"]["status"] == "completed" for row in rows)
    assert all(not row["references"] and "candidate" not in row and "trust_refresh" not in row for row in rows)
    assert [row["verdict"] for row in rows] == (
        ["NOT_RUN"] * 5 + ["CANCELLED"] if interrupt else ["ERROR"] + ["NOT_RUN"] * 5)
    if ledger:
        detail = "public key changed" if change == "changed-first-key" else "expected an empty ledger"
        assert detail in report["results"][0]["profiles"]["balanced"]["detail"]
        assert all(report["native_ledger_counts"][name]["unobserved"] == 2 for name in runner.POLICIES)
    elif not interrupt:
        assert "changed installed dependencies" in report["results"][0]["profiles"]["balanced"]["detail"]
    for row in rows:
        folder = dest / row["id"]
        assert not (folder / "reference").exists()
        assert not (folder / row["policy"] / "candidate/execution").exists()


@pytest.mark.parametrize("interrupt", [True, False], ids=["cancel-last-scan", "changed-first-lock"])
def test_native_npm_refresh_rechecks_the_batch_before_disclosure(
        tmp_path, native_scanner_binary, monkeypatch, interrupt):
    corpus, pin = single_version_npm_cases(tmp_path)
    dest = tmp_path / "result"
    cancellation = runner.Cancellation()
    supervise = runner.supervise

    def interrupt_after_last_scan(command, directory, **options):
        assert directory.name != "trust-refresh", "synthetic package must never be disclosed"
        receipt = supervise(command, directory, **options)
        if directory == dest / "use-import/setup":
            if interrupt:
                cancellation.request(15)
            else:
                with (dest / "use-require/candidate/project/package-lock.json").open("ab") as lock:
                    lock.write(b"\n")
        return receipt

    monkeypatch.setattr(runner, "supervise", interrupt_after_last_scan)
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               policy="strict", refresh_npm_trust=pin, cancellation=cancellation)
    assert report["verdict"] == ("CANCELLED" if interrupt else "FAIL")
    assert report["blocked_case"] == ("use-import" if interrupt else "use-require")
    first, last = report["results"]
    if interrupt:
        assert first["verdict"] == "NOT_RUN" and last["verdict"] == "CANCELLED"
    else:
        assert first["verdict"] == "ERROR" and last["verdict"] == "NOT_RUN"
        assert "npm metadata changed" in first["detail"]
    for row in (first, last):
        assert row["setup"]["trust_scan"]["status"] == "completed"
        assert not {"trust_refresh", "reference", "candidate"}.intersection(row)
        assert not (dest / row["id"] / "reference").exists()
        assert not (dest / row["id"] / "candidate/execution").exists()


@pytest.mark.parametrize("jobs", [1, 2])
def test_native_scans_recheck_later_entry_before_first_disclosure(
        tmp_path, native_scanner_binary, monkeypatch, jobs):
    corpus, pin = single_version_npm_cases(tmp_path)
    dest = tmp_path / "result"
    verify, supervise = runner.check_candidate_inputs, runner.supervise

    def after_check(case, workspace, cancellation):
        verify(case, workspace, cancellation)
        # The second entry passed its local check. If the coordinator only
        # rechecks one at a time, the first lookup leaks before it notices.
        if case["id"] == "use-import":
            with (workspace / "package-lock.json").open("ab") as lock:
                lock.write(b"\n")

    def no_disclosure(command, directory, **options):
        assert directory.name != "trust-refresh", "synthetic package must never be disclosed"
        return supervise(command, directory, **options)

    monkeypatch.setattr(runner, "check_candidate_inputs", after_check)
    monkeypatch.setattr(runner, "supervise", no_disclosure)
    report = runner.run_corpus(corpus, native_scanner_binary, runner.executable("node"), dest,
                               jobs=jobs, policy="strict", refresh_npm_trust=pin)
    assert report["verdict"] == "FAIL" and report["blocked_case"] == "use-import"
    first, last = report["results"]
    assert first["verdict"] == "NOT_RUN" and last["verdict"] == "ERROR"
    assert "npm metadata changed" in last["detail"]
    for row in (first, last):
        assert row["setup"]["trust_scan"]["status"] == "completed"
        assert not {"trust_refresh", "reference", "candidate"}.intersection(row)


@pytest.mark.parametrize("policy", ["strict", "all"])
def test_failed_npm_enrollment_never_starts_the_reference_guest(tmp_path, capsys, policy):
    project, cache, archives = fixture(tmp_path)
    seed_npm_cache(cache, archives[2:3])
    marker = tmp_path / "ran"
    (project / "main.js").write_text(f'require("node:fs").writeFileSync({json.dumps(str(marker))}, "ran");')
    root = {"dependencies": {"leaf": "2.0.0"}}
    (project / "package.json").write_text(json.dumps(root))
    lock = project / "package-lock.json"
    leaf = json.loads(lock.read_bytes())["packages"]["node_modules/leaf"]
    raw = json.dumps({"lockfileVersion": 3, "packages": {"": root, "node_modules/leaf": leaf}}).encode()
    lock.write_bytes(raw)
    dest = tmp_path / "result"
    # Python passes the version check but cannot initialize a franken-node project.
    code = runner.main(["--project-dir", str(project), "--project-contract", str(project_request(tmp_path)),
                        "--from-npm-cache", str(cache), "--refresh-npm-trust", hashlib.sha256(raw).hexdigest(),
                        "--policy", policy, "--bin", sys.executable, "--artifacts-dir", str(dest)])
    report = json.loads(capsys.readouterr().out)
    assert code == 1 and report["verdict"] == "FAIL"
    result, = report["results"]
    assert result["blocked_policy"] == ("balanced" if policy == "all" else "strict")
    assert "reference" not in result and not marker.exists()
    folder = dest / "installed-project"
    assert not (folder / "reference").exists() and not list(folder.rglob("trust-refresh"))
    assert not list(folder.glob("**/candidate/execution"))
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["phase"] for row in rows] == (["setup", "not_run", "not_run"] if policy == "all" else ["setup"])
    assert rows[0]["setup"]["exit_code"] != 0
    assert all(not row["references"] and "candidate" not in row for row in rows)


def test_native_npm_refresh_checks_exact_card_identities_before_authorizing_queries(tmp_path, native_scanner_binary):
    project, _, _ = fixture(tmp_path)
    setup = runner.supervise([str(native_scanner_binary), "init", "--out-dir", ".", "--profile", "strict",
                              "--scan", "--json"], tmp_path / "init", cwd=project, wall_time_ms=15000,
                             env={**os.environ, "XDG_STATE_HOME": str(tmp_path / "state")})
    assert setup["outcome"] == "completed"
    # This fixture has two leaf versions and an uninstalled optional dependency.
    # Without a reviewed scope the ordinary offline scan remains available.
    assert runner.offline_scan_summary(setup, project, "strict")["status"] == "completed"
    requested = {"@fixture/dual": "1.1.0", "extra": "1.0.0", "leaf": "2.0.0", "peer": "1.2.3"}
    for scope in (requested, {}, {**requested, "extra": "1.0.1"}, {**requested, "other": "1.0.0"}):
        checked = runner.offline_scan_summary(setup, project, "strict", scope)
        assert checked["status"] == "scope_mismatch" and "items" not in checked


def test_native_npm_enrollment_rechecks_the_project_after_reference_execution(tmp_path, native_scanner_binary):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    case, = runner.capture_project(project, project_request(tmp_path), include_installed=True)["cases"]
    directory = tmp_path / "comparison"
    limits = {"cancellation": runner.Cancellation(), "wall_time_ms": 15000}
    record = {}
    runner.initialize_candidate(case, native_scanner_binary, directory, "balanced", limits, (), record,
                                scan_installed=True)
    workspace = directory / "candidate/project"
    runner.check_candidate_inputs(case, workspace, limits["cancellation"])
    reference = directory / "reference"
    runner.stage(case, reference / "project")
    command = runner.reference_command(runner.executable("node"), case)
    observed = runner.observe_project(case, command, reference, limits)
    assert observed["differences"] == []
    with (workspace / "node_modules/peer/index.js").open("ab") as output:
        output.write(b"\n")
    result = runner.observe_candidate(case, native_scanner_binary, "./main.js", directory, "balanced",
                                      limits, "PASS", False, observed, scan_installed=True, enrollment=record)
    assert result["setup"]["trust_scan"]["status"] == "completed"
    assert result["verdict"] == "ERROR" and "changed installed dependencies" in result["detail"]
    assert "candidate" not in result and not (directory / "candidate/execution").exists()


def test_npm_refresh_rejects_incomplete_native_reports_even_on_exit_zero(tmp_path):
    # Corrupt each success condition of the native trust-sync-cli/v1 response.
    # No network access or registry is needed to exercise the report reader.
    path = tmp_path / "stdout.log"
    receipt = {"stdout_path": str(path), "outcome": "completed", "runtime_exit_code": 0,
               "output_complete": True, "stdin_delivery_complete": True}
    complete = {"schema_version": "franken-node/trust-sync-cli/v1", "command": "trust.sync", "force": True,
                "cards": 2, "refreshed": 2, "forced_refreshes": 2, "cache_hits": 0, "cache_misses": 0,
                "stale_refreshes": 0, "network_errors": 0, "risk_lowering_rejections": 0,
                "incomplete_version_scopes": 0, "vulnerabilities": 0, "revoked": 0, "quarantined": 0,
                "critical_risk": 0, "warnings": []}
    path.write_text(json.dumps(complete))
    for field, change in (("runtime_exit_code", 1), ("outcome", "cancelled"), ("outcome", "timeout"),
                          ("output_complete", False), ("stdin_delivery_complete", False)):
        assert runner.trust_sync_summary({**receipt, field: change}, 2)["status"] == "incomplete"
    assert runner.trust_sync_summary(receipt, 1)["status"] == "blocked"
    for field, change in (("cards", 0), ("refreshed", 1), ("forced_refreshes", 1), ("cache_hits", 1),
                          ("cache_misses", 1), ("stale_refreshes", 1), ("network_errors", 1),
                          ("risk_lowering_rejections", 1), ("incomplete_version_scopes", 1),
                          ("quarantined", 1), ("revoked", 1), ("critical_risk", 1),
                          ("warnings", ["private warning"]), ("revocation_frontier_block_reason", "private reason")):
        path.write_text(json.dumps({**complete, field: change}))
        summary = runner.trust_sync_summary(receipt, 2)
        assert summary["status"] == "blocked" and "private" not in json.dumps(summary), field
    for field, change in (("force", False), ("cards", True), ("refreshed", -1), ("command", "other"),
                          ("warnings", 0), ("schema_version", "other"), ("network_errors", None)):
        path.write_text(json.dumps({**complete, field: change}))
        assert runner.trust_sync_summary(receipt, 2)["status"] == "invalid", field
    for raw in ('{"cards":1,"cards":2}', '{', '[]'):
        path.write_text(raw)
        assert runner.trust_sync_summary(receipt, 2)["status"] == "invalid"


def public_json5_refresh_args(tmp_path, native_scanner_binary, *, missing_optional=False, second_entry=False):
    project = tmp_path / "project"
    project.mkdir()
    root = {"name": "public-example", "version": "1.0.0", "dependencies": {"json5": "2.2.3"}}
    if missing_optional:
        root["optionalDependencies"] = {"jsesc": "3.1.0"}
    (project / "package.json").write_text(json.dumps(root))
    (project / "main.cjs").write_text("console.log(require('json5').parse('{port:0x50,}').port);\n")
    package = {"version": "2.2.3", "bin": {"json5": "lib/cli.js"},
               "integrity": "sha512-XmOWe7eyHYH14cLdVPoyg+GOH3rYX++KpzrylJwSW98t3Nk+U8XOl8FWKOgwtzdb8lXGf6zYwDUzeHMWfxasyg=="}
    raw = json.dumps({"lockfileVersion": 3, "packages": {"": root, "node_modules/json5": package}}).encode()
    (project / "package-lock.json").write_bytes(raw)
    sources = ["main.cjs", "main.mjs"] if second_entry else ["main.cjs"]
    contract = tmp_path / "contract.json"
    contract.write_text(json.dumps({"schema_version": runner.CAPTURE_SCHEMA, "id": "public-app", "category": "npm",
                                    "entry": "main.cjs", "sources": sources,
                                    "expected": {"stdout": "80\n", "stderr": "", "exit_code": 0}}))
    args = ["--project-dir", str(project), "--project-contract", str(contract),
            "--from-npm-cache", os.environ["FRANKEN_TEST_LIVE_OSV_NPM_CACHE"], "--no-bin-links",
            "--refresh-npm-trust", hashlib.sha256(raw).hexdigest(),
            "--verify-native-replay", "--bin", str(native_scanner_binary),
            "--artifacts-dir", str(tmp_path / "result"), "--wall-time-ms", "30000"]
    if second_entry:
        (project / "main.mjs").write_text("import JSON5 from 'json5';\nconsole.log(JSON5.parse('{n:0x2a}').n);\n")
        module = tmp_path / "module.json"
        module.write_text(json.dumps({"schema_version": runner.CAPTURE_SCHEMA, "id": "public-esm", "category": "npm",
                                      "entry": "main.mjs", "sources": sources,
                                      "expected": {"stdout": "42\n", "stderr": "", "exit_code": 0}}))
        args.extend(["--project-contract", str(module)])
    return args


@pytest.mark.skipif(not os.environ.get("FRANKEN_TEST_LIVE_OSV_NPM_CACHE"),
                    reason="explicit live OSV opt-in and cached public json5 archive required")
def test_native_npm_refresh_both_entries_before_first_guest(tmp_path, native_scanner_binary, capsys):
    args = public_json5_refresh_args(tmp_path, native_scanner_binary, second_entry=True)
    dest = tmp_path / "result"
    code = runner.main([*args, "--policy", "strict", "--verify-node-resolution"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0 and report["verdict"] == "PASS", report
    assert report["native_replay_counts"]["strict"]["matched"] == 2
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["id"] for row in rows] == ["public-app", "public-esm"]
    for row, output in zip(rows, [b"80\n", b"42\n"], strict=True):
        assert row["setup"]["trust_scan"]["created_cards"] == 1
        assert row["trust_refresh"]["trust_sync"]["status"] == "completed"
        assert row["candidate"]["native_replay"]["status"] == "matched"
        assert row["module_graph_review"]["node_resolution"]["status"] == "matched"
        assert (dest / row["id"] / "candidate/execution/stdout.log").read_bytes() == output
    assert (dest / "public-esm/setup/watchdog.json").stat().st_mtime_ns <= (
        dest / "public-app/trust-refresh/watchdog.json").stat().st_mtime_ns
    assert (dest / "public-esm/trust-refresh/watchdog.json").stat().st_mtime_ns <= (
        dest / "public-app/reference/execution/watchdog.json").stat().st_mtime_ns


@pytest.mark.skipif(not os.environ.get("FRANKEN_TEST_LIVE_OSV_NPM_CACHE") or not shutil.which("bwrap"),
                    reason="requires the cached public json5 archive and an isolated network namespace")
@pytest.mark.parametrize("bad_graph", [True, False], ids=["last-graph-refused", "first-sync-disconnected"])
def test_native_npm_refresh_batch_refusal_preserves_unrun_entries(tmp_path, native_scanner_binary, bad_graph):
    args = public_json5_refresh_args(tmp_path, native_scanner_binary, second_entry=True)
    dest = tmp_path / "result"
    if bad_graph:
        (tmp_path / "project/main.mjs").write_text("console.log('no module lookups');\n")
    proc = subprocess.run(["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                           "--bind", str(tmp_path), str(tmp_path), "--", sys.executable, runner.__file__,
                           *args, "--policy", "all", "--verify-node-resolution"],
                          capture_output=True, timeout=60, check=False)
    assert proc.returncode == 1, (proc.stdout, proc.stderr)
    report = json.loads(proc.stdout)
    assert report["verdict"] == "FAIL" and report["selected_case_count"] == 2
    assert all(r["unobserved"] == 2 and r["matched"] == 0 for r in report["native_replay_counts"].values())
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [(r["id"], r["policy"]) for r in rows] == [
        (name, policy) for name in ("public-app", "public-esm") for policy in runner.POLICIES]
    assert all(not row["references"] and "candidate" not in row for row in rows)
    for case in ("public-app", "public-esm"):
        assert not any((dest / case / role).exists() for role in ("reference", "node_current", "bun"))
        assert not list((dest / case).glob("*/candidate/execution"))
    if bad_graph:
        assert report["blocked_case"] == "public-esm"
        assert [r["phase"] for r in rows] == ["not_run"] * 3 + ["module_graph_review"] * 3
        assert rows[-1]["module_graph_review"]["status"] == "node_resolution_no_edges"
        assert not list(dest.glob("*/*/setup")) and not list(dest.glob("*/*/trust-refresh"))
    else:
        assert report["blocked_case"] == "public-app" and report["results"][0]["blocked_policy"] == "balanced"
        assert [r["phase"] for r in rows] == ["trust_refresh"] + ["not_run"] * 5
        assert all(r["setup"]["trust_scan"]["status"] == "completed" for r in rows)
        assert rows[0]["trust_refresh"]["trust_sync"]["status"] == "blocked"
        assert list(dest.glob("*/*/trust-refresh")) == [dest / "public-app/balanced/trust-refresh"]


@pytest.mark.skipif(not os.environ.get("FRANKEN_TEST_LIVE_OSV_NPM_CACHE"),
                    reason="explicit live OSV opt-in and cached public json5 archive required")
def test_native_npm_refresh_rechecks_earlier_entries_after_the_last_sync(
        tmp_path, native_scanner_binary, monkeypatch, capsys):
    args = public_json5_refresh_args(tmp_path, native_scanner_binary, second_entry=True)
    dest = tmp_path / "result"
    supervise = runner.supervise

    def change_first_input_after_sync(command, directory, **options):
        receipt = supervise(command, directory, **options)
        if directory == dest / "public-esm/trust-refresh":
            with (dest / "public-app/candidate/project/main.cjs").open("ab") as source:
                source.write(b"\n")
        return receipt

    monkeypatch.setattr(runner, "supervise", change_first_input_after_sync)
    code = runner.main([*args, "--policy", "strict"])
    report = json.loads(capsys.readouterr().out)
    assert code == 1 and report["verdict"] == "FAIL" and report["blocked_case"] == "public-app"
    first, last = report["results"]
    assert first["blocked_policy"] == "strict" and "changed fixture input: main.cjs" in first["detail"]
    assert first["verdict"] == "ERROR" and last["verdict"] == "NOT_RUN"
    for row in (first, last):
        assert row["trust_refresh"]["trust_sync"]["status"] == "completed"
        assert not {"reference", "candidate"}.intersection(row)
        assert not (dest / row["id"] / "reference").exists()
        assert not (dest / row["id"] / "candidate/execution").exists()


@pytest.mark.skipif(not os.environ.get("FRANKEN_TEST_LIVE_OSV_NPM_CACHE"),
                    reason="explicit live OSV opt-in and cached public json5 archive required")
def test_native_npm_refresh_live_strict_replay(tmp_path, native_scanner_binary, capsys):
    """Only public json5 2.2.3 is disclosed. Never import trust state from the host."""
    project = tmp_path / "project"
    dest = tmp_path / "result"
    args = public_json5_refresh_args(tmp_path, native_scanner_binary)
    raw = (project / "package-lock.json").read_bytes()
    code = runner.main([*args, "--policy", "strict"])
    report = json.loads(capsys.readouterr().out)
    assert code == 0 and report["verdict"] == "PASS", report
    row = json.loads((dest / "observations.jsonl").read_bytes())
    assert row["setup"]["trust_scan"]["created_cards"] == 1
    sync = row["trust_refresh"]["trust_sync"]
    assert sync["status"] == "completed" and sync["refreshed"] == sync["forced_refreshes"] == 1
    assert row["candidate"]["native_receipt"]["status"] == row["candidate"]["native_replay"]["status"] == "matched"
    assert row["npm_trust_refresh"]["lock_sha256"] == hashlib.sha256(raw).hexdigest()
    assert "json5" not in json.dumps(row) and "receipt_path" not in row["trust_refresh"]
    assert (dest / "public-app/candidate/execution/stdout.log").read_bytes() == b"80\n"
    assert (dest / "public-app/trust-refresh/watchdog.json").stat().st_mtime_ns <= (
        dest / "public-app/reference/execution/watchdog.json").stat().st_mtime_ns
    assert not (project / "node_modules").exists() and not (project / ".franken-node").exists()


@pytest.mark.skipif(not os.environ.get("FRANKEN_TEST_LIVE_OSV_NPM_CACHE") or not shutil.which("bwrap"),
                    reason="requires the cached public json5 archive and an isolated network namespace")
@pytest.mark.parametrize("missing_optional", [False, True], ids=["disconnected", "extra-card"])
def test_native_npm_refresh_matrix_refusal_precedes_all_guests(tmp_path, native_scanner_binary, missing_optional):
    args = public_json5_refresh_args(tmp_path, native_scanner_binary, missing_optional=missing_optional)
    dest = tmp_path / "result"
    folder = dest / "public-app"
    proc = subprocess.run(["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                           "--bind", str(tmp_path), str(tmp_path), "--", sys.executable, runner.__file__,
                           *args, "--policy", "all"], capture_output=True, timeout=60, check=False)
    assert proc.returncode == 1 and proc.stdout, proc.stderr
    report = json.loads(proc.stdout)
    result, = report["results"]
    assert report["verdict"] == "FAIL" and result["blocked_policy"] == "balanced"
    assert result["module_graph_review"]["status"] == "matched"
    assert "reference" not in result and not (folder / "reference").exists()
    assert not list(folder.glob("*/candidate/execution"))
    assert all(c["unobserved"] == 1 and c["matched"] == 0 for c in report["native_replay_counts"].values())
    rows = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    first, second, third = rows
    assert [r["policy"] for r in rows] == ["balanced", "strict", "legacy-risky"]
    assert all(not row["references"] and "candidate" not in row for row in rows)
    assert second["phase"] == third["phase"] == "not_run"
    assert first["verdict"] == "ERROR" and second["verdict"] == third["verdict"] == "NOT_RUN"
    if missing_optional:
        assert first["phase"] == "setup" and first["setup"]["trust_scan"]["status"] == "scope_mismatch"
        assert not list(folder.glob("*/trust-refresh"))
    else:
        assert all(r["setup"]["trust_scan"]["status"] == "completed" for r in rows)
        assert first["phase"] == "trust_refresh" and first["trust_refresh"]["exit_code"] == 0
        sync = first["trust_refresh"]["trust_sync"]
        assert sync["status"] == "blocked" and sync["network_errors"] == 1
        assert list(folder.glob("*/trust-refresh")) == [folder / "balanced/trust-refresh"]


@pytest.mark.skipif(not os.environ.get("FRANKEN_NODE_BIN"), reason="set FRANKEN_NODE_BIN for real offline scans")
@pytest.mark.parametrize("entry", ["main.js", "main.mjs"])
def test_native_installed_offline_scan_preserves_graph_and_strict_refusal(tmp_path, entry, capsys):
    binary = runner.executable(os.environ["FRANKEN_NODE_BIN"])
    project, cache, archives = fixture(tmp_path, development=True)
    installed = invoke(project, cache, archives[:5], "--omit-dev")
    contract = project_request(tmp_path, entry)
    dest = tmp_path / "verified"
    status = runner.main(["--project-dir", str(project), "--project-contract", str(contract),
                          "--verify-installed-cache", str(cache), "--omit-dev", "--scan-installed",
                          "--verify-module-graph", "--audit-native-worker", "--policy", "all", "--bin", str(binary),
                          "--artifacts-dir", str(dest)])
    report = json.loads(capsys.readouterr().out)
    assert status == 1 and report["verdict"] == "FAIL", report
    assert report["installed_dependencies"]["tree_sha256"] == installed["tree_sha256"]
    result, = report["results"]
    review = result["module_graph_review"]
    assert review["status"] == "matched" and not result["reference"]["differences"]
    graph = runner.read_manifest(dest / "installed-project/graph-review/execution/stdout.log")
    assert graph["input_hash"] == review["input_hash"] and graph["execution_performed"] is False
    selected = "main.mjs" if entry == "main.mjs" else "main.cjs"
    assert "node_modules/@fixture/dual/" + selected in {m["id"]["path"] for m in graph["modules"]}
    # Equal stdout can hide a different installation route. Ask Node for the
    # complete fixture import set independently, including the private leaf.
    resolve = """
        import {createRequire} from 'node:module';
        import {relative, resolve} from 'node:path';
        import {fileURLToPath} from 'node:url';
        const entry = process.argv[1];
        const local = file => relative(process.cwd(), file);
        const edges = [];
        function visit(file, names) {
            const loader = createRequire(resolve(file));
            for (const name of names) edges.push([file, name, local(loader.resolve(name))]);
        }
        if (entry === 'main.mjs') {
            edges.push([entry, '@fixture/dual', local(fileURLToPath(import.meta.resolve('@fixture/dual')))]);
        } else {
            visit(entry, ['@fixture/dual', 'leaf', 'extra']);
            visit(edges[0][2], ['leaf', 'peer']);
        }
        console.log(JSON.stringify(edges));
    """
    node = runner.supervise([str(runner.executable("node")), "--no-global-search-paths",
                             "--input-type=module", "--eval", resolve, entry],
                            tmp_path / "node-resolution", cwd=project, wall_time_ms=10000)
    assert node["outcome"] == "completed" and node["output_complete"], Path(node["stderr_path"]).read_text()
    routes = [[edge["importer"]["path"], edge["specifier"], edge["target"]["path"]] for edge in graph["edges"]]
    assert sorted(routes) == sorted(runner.read_manifest(Path(node["stdout_path"])))
    records = [json.loads(line) for line in (dest / "observations.jsonl").read_bytes().splitlines()]
    assert [row["policy"] for row in records] == list(runner.POLICIES)
    for row in records:
        policy = row["policy"]
        base = dest / "installed-project" / policy
        setup = runner.read_manifest(base / "setup/stdout.log")["trust_scan"]
        assert setup["deep"] is setup["audit"] is setup["refresh"] is False
        assert setup["created_cards"] == len(setup["items"]) > 0
        summary = row["setup"]["trust_scan"]
        assert summary == result["profiles"][policy]["setup"]["trust_scan"]
        assert summary["created_cards"] == setup["created_cards"]
        assert summary["warning_count"] == len(setup["warnings"])
        assert "project_root" not in summary and "registry_path" not in summary
        assert row["scan_installed"] and row["verify_module_graph"] and row["native_receipt_required"]
        assert row["module_graph_review"]["input_hash"] == graph["input_hash"]
        assert row["audit_native_worker"]
        worker = row["candidate"]["worker_audit"]
        if policy == "strict":
            # Enrollment alone cannot create a fresh revocation frontier.
            assert row["verdict"] == "FAIL" and row["candidate"]["exit_code"] != 0
            assert (base / "candidate/execution/stdout.log").read_bytes() == b""
            assert b"revocation freshness" in (base / "candidate/execution/stderr.log").read_bytes()
            assert row["candidate"]["native_receipt"]["status"] == "missing"
            assert worker["status"] == "missing"
            assert worker["retained_session_status"] == "missing"
            assert set(worker["observations"]) == {"inventory", "incident-sessions"}
            discovery = runner.read_manifest(base / "candidate/worker-audit/incident-sessions/stdout.log")
            assert discovery["records"] == discovery["source_errors"] == discovery["untracked_identity_captures"] == []
        else:
            assert row["verdict"] == "PASS", row
            assert row["candidate"]["native_module_graph"]["graph_input_hash"] == graph["input_hash"]
            assert row["candidate"]["native_receipt"]["status"] == "matched"
            assert worker["status"] == "matched"
            assert worker["retained_session_status"] == "matched"
            assert set(worker["observations"]) == {
                "inventory", "incident-sessions", "supervision-audit", "region-quiescence-audit"}

    replay = runner.run_corpus(runner.load_corpus(dest / "corpus.json"), binary, runner.executable("node"),
                               tmp_path / "replay", expected_corpus_sha256=report["corpus_sha256"],
                               verify_module_graph=True, frozen_module_graph_hash=graph["input_hash"],
                               scan_installed=True)
    assert replay["verdict"] == "PASS", replay["results"]
    assert "installed_dependencies" not in replay
    assert replay["results"][0]["setup"]["trust_scan"] == result["profiles"]["balanced"]["setup"]["trust_scan"]
    native = runner.run_corpus(runner.load_corpus(dest / "corpus.json"), binary, runner.executable("node"),
                               tmp_path / "capsule", expected_corpus_sha256=report["corpus_sha256"],
                               verify_native_graph=True, frozen_module_graph_hash=graph["input_hash"],
                               scan_installed=True)
    assert native["verdict"] == "PASS", native["results"]
    observed, = native["results"]
    assert observed["module_graph_review"]["fully_resolved"] is True
    assert observed["module_graph_review"]["replay"]["exit_code"] == 0
    assert observed["module_graph_review"]["input_hash"] == graph["input_hash"]
    assert observed["candidate"]["worker_audit"]["capsule_matched"] is True
    assert observed["setup"]["trust_scan"] == replay["results"][0]["setup"]["trust_scan"]
    assert not (project / ".franken-node").exists()


@pytest.mark.skipif(not os.environ.get("FRANKEN_NODE_BIN"), reason="set FRANKEN_NODE_BIN for native graph admission")
@pytest.mark.parametrize("entry", ["main.js", "main.mjs"])
def test_native_installed_graph_pin_binds_the_selected_export_before_execution(tmp_path, entry):
    binary = runner.executable(os.environ["FRANKEN_NODE_BIN"])
    project, cache, archives = fixture(tmp_path, development=True)
    installed = invoke(project, cache, archives[:5], "--omit-dev")
    request = project_request(tmp_path, entry)
    review = runner.supervise([str(binary), "verify", "source-graph", str(project), entry, "--json"],
                              tmp_path / "review", cwd=tmp_path, wall_time_ms=20000)
    assert review["outcome"] == "completed" and review["output_complete"], review
    assert review["runtime_exit_code"] == 0, Path(review["stderr_path"]).read_text()
    graph = runner.read_manifest(Path(review["stdout_path"]))
    assert graph["fully_resolved"] and not graph["execution_performed"]
    pin = graph["input_hash"]

    def compare(name):
        captured = runner.capture_project(project, request, include_installed=True)
        return runner.run_corpus(captured, binary, runner.executable("node"), tmp_path / name,
                                 installed_project=(project, cache), omit_dev=True,
                                 frozen_module_graph_hash=pin)

    approved = compare("approved")
    assert approved["verdict"] == "PASS", approved["results"]
    assert approved["installed_dependencies"]["tree_sha256"] == installed["tree_sha256"]
    row = json.loads((tmp_path / "approved/observations.jsonl").read_bytes())
    assert row["frozen_module_graph_hash"] == pin and row["native_receipt_required"]
    observed = row["candidate"]["native_module_graph"]
    assert observed["graph_input_hash"] == pin and observed["status"] == "matched"
    assert observed["modules"] >= 2 and observed["routes"] >= 1
    assert observed["contained_symlinks"] is False

    # Keep package bytes and observable behavior the same. A stale source
    # graph must still stop the guest before it emits anything.
    with (project / entry).open("a") as source:
        source.write("// revised application\n")
    changed = compare("changed")
    assert changed["installed_dependencies"] == approved["installed_dependencies"]
    assert changed["corpus_sha256"] != approved["corpus_sha256"]
    assert changed["verdict"] == "FAIL", changed["results"]
    result, = changed["results"]
    assert not result["reference"]["differences"]
    candidate = result["candidate"]
    execution = Path(candidate["receipt_path"]).parent
    assert candidate["exit_code"] != 0 and not (execution / "stdout.log").read_bytes()
    assert b"ERR_MODULE_REGISTRY_PIN_MISMATCH" in (execution / "stderr.log").read_bytes()


@pytest.mark.parametrize("change", ["package.json", "package-lock.json", "node_modules/peer/index.js"])
def test_frozen_installation_refuses_valid_but_different_current_bytes(tmp_path, change):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    path = project / change
    genuine = path.read_bytes()
    path.write_bytes(genuine + b"\n")
    captured = runner.capture_project(project, project_request(tmp_path), include_installed=True)
    path.write_bytes(genuine)
    # The current installation is independently valid. The selected bytes are stale.
    invoke(project, cache, (), "--verify-only")
    with pytest.raises(ValueError, match="differs from the verified installation"):
        runner.run_corpus(captured, Path("absent-candidate"), Path("absent-node"),
                          tmp_path / "artifacts", installed_project=(project, cache))
    assert not (tmp_path / "artifacts").exists()


@pytest.mark.parametrize("change,reason", [
    ("cache", "integrity_mismatch"), ("cold-cache", "cache_miss"),
    ("file", "tree_conflict"), ("shadow", "unverified dependency tree"),
    ("unselected-shadow", "unverified dependency tree"),
    ("partial", "entire node_modules"), ("link", "package link"),
    ("extra-lock", "unsupported_lock"), ("ambient", "ancestor node_modules"),
    ("cache-output", "outside the project and offline cache"),
])
def test_comparison_refuses_unverified_inputs_before_runtime_probes(tmp_path, change, reason):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    sources = ["main.js"]
    output = tmp_path / "comparison"
    if change == "cache":
        next(cache.glob("*.tgz")).write_bytes(b"corrupt")
    elif change == "cold-cache":
        cache = tmp_path / "cold"
    elif change == "file":
        (project / "node_modules/extra/other.js").write_bytes(b"untracked")
    elif change in ("shadow", "unselected-shadow"):
        shadow = project / "src/node_modules/peer"
        shadow.mkdir(parents=True)
        (shadow / "index.js").write_text("module.exports = 'another';")
        (project / "src/handler.js").write_text("module.exports = require('peer');")
        sources.append("src" if change == "shadow" else "src/handler.js")
    elif change == "partial":
        sources.append("node_modules/extra")
    elif change == "link":
        (project / "node_modules/alias").symlink_to("peer")
    elif change == "extra-lock":
        (project / "yarn.lock").write_text("")
    elif change == "ambient":
        (tmp_path / "node_modules").mkdir()
    elif change == "cache-output":
        output = cache / "comparison"
    request = project_request(tmp_path, sources=sources)
    before = read_tree(project)
    # Both executable arguments are real, distinct binaries. Neither should
    # even be probed when input verification fails.
    result = subprocess.run(
        [sys.executable, str(runner.__file__), "--project-dir", str(project),
         "--project-contract", str(request), "--verify-installed-cache", str(cache),
         "--artifacts-dir", str(output), "--bin", sys.executable, "--node", "node"],
        text=True, capture_output=True, timeout=15, check=False, env={"PATH": os.environ["PATH"]},
    )
    assert result.returncode == 2, (result.stdout, result.stderr)
    report = json.loads(result.stdout)
    assert report["verdict"] == "ERROR" and reason in report["detail"]
    assert "installed_dependencies" not in report and not output.exists()
    assert read_tree(project) == before
    if change == "cold-cache":
        assert not cache.exists()


def test_captured_dependency_digest_detects_a_changed_replay_and_cancelled_verification(tmp_path, monkeypatch):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    request = project_request(tmp_path, sources=["main.js", "package.json", "node_modules"])
    captured = runner.capture_project(project, request, include_installed=True)
    case = captured["cases"][0]
    cancelled = runner.Cancellation()
    cancelled.request(2)
    with pytest.raises(ValueError, match="cancelled"):
        runner.verify_installed_capture(case, project, cache, cancelled)
    # A second digest binds the captured files to the freshly checked tree.
    # A cancellation during that comparison must also stop admission.
    later = runner.Cancellation()
    captured_modules = runner.captured_modules

    def interrupt_comparison(files):
        tree = captured_modules(files)
        later.request(15)
        return tree

    with monkeypatch.context() as patch:
        patch.setattr(runner, "captured_modules", interrupt_comparison)
        with pytest.raises(ValueError, match="cancelled"):
            runner.verify_installed_capture(case, project, cache, later)
    case["files"]["node_modules/extra/index.js"] = "module.exports = false;"
    with pytest.raises(ValueError, match="inconsistent captured node_modules"):
        runner.validate_corpus(captured)


def test_offline_layout_matches_node_routes_and_conditional_exports(tmp_path):
    project, cache, archives = fixture(tmp_path)
    result = invoke(project, cache, archives)
    assert result["outcome"] == "installed"
    assert len(result["packages"]) == 5
    assert result["file_count"] == 11
    assert len(list(cache.glob("*.tgz"))) == 5
    routes = {(r["from"], r["name"]): r["to"] for r in result["routes"]}
    dual = "node_modules/@fixture/dual"
    assert routes[dual, "peer"] == "node_modules/peer"
    assert routes[dual, "leaf"] == dual + "/node_modules/leaf"
    assert routes[dual, "missing-peer"] is None
    assert routes["", "absent"] is None
    # Ask Node which files each loader would select without loading the packages.
    probe = """
        import {createRequire} from 'node:module';
        import {fileURLToPath} from 'node:url';
        import {relative} from 'node:path';
        const app = createRequire(import.meta.url);
        const cjs = app.resolve('@fixture/dual');
        const nested = createRequire(cjs);
        console.log(JSON.stringify([
          cjs, fileURLToPath(import.meta.resolve('@fixture/dual')),
          app.resolve('leaf'), nested.resolve('leaf'), nested.resolve('peer'), app.resolve('extra')
        ].map(file => relative(process.cwd(), file))));
    """
    resolved = subprocess.run(["node", "--input-type=module", "-e", probe], cwd=project,
                              env={"PATH": os.environ["PATH"]}, capture_output=True, check=True, timeout=10)
    assert json.loads(resolved.stdout) == [
        routes["", "@fixture/dual"] + "/main.cjs", routes["", "@fixture/dual"] + "/main.mjs",
        routes["", "leaf"] + "/index.js", routes[dual, "leaf"] + "/index.js",
        routes[dual, "peer"] + "/index.js", routes["", "extra"] + "/index.js",
    ]
    for entry, output in [("main.js", "require:inner:peer:outer:optional\n"), ("main.mjs", "import\n")]:
        run = subprocess.run(["node", entry], cwd=project, check=True, capture_output=True,
                             env={"PATH": os.environ["PATH"]}, text=True, timeout=10)
        assert run.stdout == output
    again = invoke(project, cache, (), "--verify-only")
    assert again["outcome"] == "verified_existing"
    assert again["tree_sha256"] == result["tree_sha256"]
    assert invoke(project, cache, archives)["cache_imports"] == 0
    second = tmp_path / "second"
    second.mkdir()
    for name in ("package.json", "package-lock.json"):
        (second / name).write_bytes((project / name).read_bytes())
    invoke(second, cache, (), "--verify-only", error="missing_tree")
    assert not (second / "node_modules").exists()
    fresh = invoke(second, cache)
    assert fresh["tree_sha256"] == result["tree_sha256"]
    assert read_tree(second) == read_tree(project)


@pytest.mark.parametrize("filename", ["package-lock.json", "npm-shrinkwrap.json"])
@pytest.mark.parametrize("version", [2, 3])
def test_empty_lock_does_not_need_or_populate_a_cache(tmp_path, filename, version):
    project = tmp_path / "empty"
    project.mkdir()
    cache = tmp_path / "absent"
    (project / "package.json").write_text("{}")
    lock = {"lockfileVersion": version, "packages": {"": {}}}
    if version == 2:
        lock["requires"] = True
    (project / filename).write_text(json.dumps(lock))
    invoke(project, cache, (), "--verify-only", error="missing_tree")
    invoke(project, cache, [tmp_path / "unneeded.tgz"], error="unexpected_archive")
    assert not (project / "node_modules").exists()
    result = invoke(project, cache)
    assert result["lock"] == filename and result["cache_imports"] == 0
    assert result["lockfile_version"] == version
    assert result["packages"] == [] and result["routes"] == []
    assert result["file_count"] == 0 and list((project / "node_modules").iterdir()) == []
    assert invoke(project, cache, (), "--verify-only")["tree_sha256"] == result["tree_sha256"]
    assert not cache.exists()


def test_failure_never_mutates_previously_installed_tree(tmp_path):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    before = read_tree(project)
    invoke(project, tmp_path / "cold", error="cache_miss")
    cache_entry = next(cache.glob("*.tgz"))
    cache_entry.write_bytes(b"corrupt")
    invoke(project, cache, error="integrity_mismatch")
    (project / "package.json").write_text('{"dependencies":{"unlocked":"1.0.0"}}')
    invoke(project, cache, error="manifest_drift")
    assert read_tree(project) == before


def test_scanner_joins_the_real_tree_without_upgrading_inventory_or_publishing(tmp_path):
    project, cache, archives = fixture(tmp_path)
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project)]
    checked = [*scanner, "--verify-installed-cache", str(cache)]

    def run(command, code=0):
        proc = subprocess.run(command, capture_output=True, timeout=15, text=True, check=False)
        assert proc.returncode == code, (proc.stdout, proc.stderr)
        return proc.stdout

    baseline = json.loads(run([*scanner, "--json"]))
    assert "installed_dependencies" not in baseline
    error = json.loads(run([*checked, "--json"], 2))
    assert error["status"] == "error" and "cache_miss" in error["error"]
    assert not cache.exists() and not (project / "node_modules").exists()
    result = invoke(project, cache, archives)
    report = json.loads(run([*checked, "--json"]))
    assert report["dependencies"] == baseline["dependencies"]
    assert report["summary"] == baseline["summary"]
    summary = report["installed_dependencies"]
    assert summary["package_count"] == 5 and summary["file_count"] == 11
    assert summary["tree_sha256"] == result["tree_sha256"]
    assert "Verified 5 locked packages" in run(checked)
    assert run([*checked, "--self-test", "--json"], 2) == ""
    (project / "node_modules/peer/index.js").write_text("different")
    failed = json.loads(run([*checked, "--json"], 2))
    assert "tree_conflict" in failed["error"] and "summary" not in failed


@pytest.mark.parametrize("mutation,error", [
    ("v2", "unsupported_lock"), ("multiple", "unsupported_lock"),
    ("layout", "invalid_layout"), ("unreachable", "unreachable_package"),
    ("missing-peer", "missing_dependency"), ("private-peer", "peer_conflict"),
    ("range", "version_conflict"), ("native", "native_denied"),
    ("script", "lifecycle_denied"), ("alias", "version_conflict"),
    ("ambiguous", "invalid_metadata"), ("sri", "unsupported_integrity"),
    ("invalid-flag", "invalid_metadata"),
])
def test_refuse_unsupported_lock_before_publication(tmp_path, mutation, error):
    project, cache, archives = fixture(tmp_path)
    path = project / "package-lock.json"
    lock = json.loads(path.read_text())
    packages = lock["packages"]
    dep = packages["node_modules/@fixture/dual"]
    if mutation == "v2":
        lock["lockfileVersion"] = 2
    elif mutation == "multiple":
        (project / "yarn.lock").write_text("")
    elif mutation == "layout":
        packages["node_modules/foo/extra"] = dep
    elif mutation == "unreachable":
        packages["node_modules/stray"] = packages["node_modules/peer"]
    elif mutation == "missing-peer":
        dep["peerDependencies"]["other"] = "1.0.0"
    elif mutation == "private-peer":
        packages["node_modules/@fixture/dual/node_modules/peer"] = packages["node_modules/peer"]
    elif mutation == "range":
        packages["node_modules/peer"]["version"] = "1.3.0"
    elif mutation == "native":
        dep["gypfile"] = True
    elif mutation == "script":
        dep["hasInstallScript"] = True
    elif mutation == "invalid-flag":
        dep["optional"] = "false"
    elif mutation == "alias":
        dep["name"] = "another"
    elif mutation == "sri":
        dep["integrity"] = "sha512-Zm9v"
    path.write_text(json.dumps(lock) if mutation != "ambiguous" else '{"packages":{},"packages":{}}')
    invoke(project, cache, archives, error=error)
    assert not (project / "node_modules").exists()
    assert not cache.exists()


@pytest.mark.parametrize("mutation,error", [
    ("symlink", "unsupported_member"), ("native", "native_denied"),
    ("gyp", "native_denied"), ("duplicate", "invalid_layout"), ("path", "invalid_metadata"),
    ("hook", "lifecycle_denied"), ("drift", "archive_drift"), ("bin", "unsupported_metadata"),
    ("trailing", "invalid_archive"), ("bundled", "invalid_layout"),
])
def test_integrity_alone_cannot_admit_an_unsupported_archive(tmp_path, mutation, error):
    project, cache, archives = fixture(tmp_path)
    manifest = {"name": "extra", "version": "1.0.0"}
    if mutation == "drift":
        manifest["dependencies"] = {"other": "*"}
    if mutation == "hook":
        manifest["scripts"] = {"postinstall": f"touch {tmp_path}/started"}
    if mutation == "bin":
        manifest["bin"] = {"extra": "index.js"}
    entries = [("package.json", json.dumps(manifest)), ("index.js", "module.exports=1")]
    additions = {
        "symlink": ("linked", None), "native": ("addon.node", "native"),
        "gyp": ("binding.gyp", "{}"), "duplicate": ("index.js", "two"),
        "path": ("../other", "other"), "bundled": ("node_modules/child/package.json", "{}"),
    }
    if mutation in additions:
        entries.append(additions[mutation])
    raw = archive(entries) + (b"tail" if mutation == "trailing" else b"")
    archives[-1].write_bytes(raw)
    lock_path = project / "package-lock.json"
    lock = json.loads(lock_path.read_text())
    lock["packages"]["node_modules/extra"]["integrity"] = sri(raw)
    lock_path.write_text(json.dumps(lock))
    invoke(project, cache, archives, error=error)
    assert not (tmp_path / "started").exists()
    assert not (project / "node_modules").exists()
    assert not list(cache.iterdir())


def test_complete_cache_stays_read_only_until_project_local_publication(tmp_path):
    source, cache, archives = fixture(tmp_path)
    original = invoke(source, cache, archives)
    before = {path.name: path.read_bytes() for path in cache.iterdir()}
    app = tmp_path / "deploy"
    app.mkdir()
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(source / name, app / name)
    target = app / "node_modules"
    staged = set()

    def inspect_stage():
        assert not target.exists()
        assert {path.name for path in cache.iterdir()} == set(before)
        for stage in app.glob(".franken-install-*"):
            assert stage.is_dir() and not stage.stat().st_mode & 0o077
            staged.add(stage.stat().st_ino)

    mode = cache.stat().st_mode & 0o777
    cache.chmod(0o555)
    try:
        installed = installer.install(app, cache, (), inspect_stage)
        assert installed["outcome"] == "installed" and installed["cache_imports"] == 0
        assert staged == {target.stat().st_ino} and not list(app.glob(".franken-install-*"))
        assert installed["tree_sha256"] == original["tree_sha256"]
        assert read_tree(app) == read_tree(source)
        assert invoke(app, cache, (), "--verify-only")["outcome"] == "verified_existing"
        assert {path.name: path.read_bytes() for path in cache.iterdir()} == before
    finally:
        cache.chmod(mode)


def test_cancellation_between_files_and_retry_from_cache(tmp_path):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives, "--timeout", "0", error="deadline")
    assert not cache.exists()

    def cancel_after_first_write():
        if any(project.glob(".franken-install-*/**/package.json")):
            raise installer.Refusal("cancelled", "cancel during staging")

    with pytest.raises(installer.Refusal, match="cancel during staging"):
        installer.install(project, cache, archives, cancel_after_first_write)
    assert not (project / "node_modules").exists()
    assert invoke(project, cache)["outcome"] == "installed"


@pytest.mark.parametrize("phase", ["final-verification", "verified-stage", "published"])
def test_install_signal_allows_pinned_offline_retry(tmp_path, monkeypatch, capsys, phase):
    project, cache, archives = fixture(tmp_path)
    verify_only = phase == "final-verification"
    review = invoke(project, cache, archives) if verify_only else invoke(project, cache, archives, "--cache-only")
    pin = ["--expect-install-sha256", review["install_sha256"]]
    cached = {p.name: (p.stat().st_ino, p.read_bytes()) for p in cache.iterdir()}
    original = read_tree(project) if verify_only else None
    # Deliver the signal to the CLI's actual handler at a deterministic point.
    target, operation = {"final-verification": (installer, "tree_report"),
                         "verified-stage": (installer, "verify_tree"),
                         "published": (os, "rename")}[phase]
    finish = getattr(target, operation)
    delivered = False

    def interrupt(*args, **kwargs):
        nonlocal delivered
        result = finish(*args, **kwargs)
        if phase == "published":
            assert args[1] == project / "node_modules" and args[1].is_dir()
        assert callable(signal.getsignal(signal.SIGTERM))
        signal.raise_signal(signal.SIGTERM)
        delivered = True
        return result

    options = ["--verify-only"] if verify_only else []
    monkeypatch.setattr(sys, "argv", [installer.__file__, str(project), "--cache", str(cache),
                                     *pin, *options, "--json"])
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        with monkeypatch.context() as patch:
            patch.setattr(target, operation, interrupt)
            code = installer.main()
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    report = json.loads(capsys.readouterr().out)
    assert delivered
    if phase == "published":
        assert code == 0 and report["ok"] and report["outcome"] == "installed"
        assert report["install_sha256"] == review["install_sha256"]
    else:
        assert code == 1 and not report["ok"] and report["code"] == "cancelled"
        assert "outcome" not in report and "install_sha256" not in report
    if verify_only:
        assert read_tree(project) == original
    elif phase == "verified-stage":
        assert not (project / "node_modules").exists()
        stage, = project.glob(".franken-install-*")
        assert (stage / "@fixture/dual/main.cjs").is_file()
    retried = invoke(project, cache, (), *pin, *options)
    assert retried["outcome"] == ("installed" if phase == "verified-stage" else "verified_existing")
    assert retried["cache_imports"] == 0
    verified = invoke(project, cache, (), *pin, "--verify-only")
    for key in ("tree_sha256", "install_sha256"):
        assert verified[key] == retried[key] == review[key]
    assert {p.name: (p.stat().st_ino, p.read_bytes()) for p in cache.iterdir()} == cached


@pytest.mark.parametrize("metadata", ["package.json", "package-lock.json"])
def test_cache_read_rechecks_inputs_after_hashing_the_tree(tmp_path, monkeypatch, metadata):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives, "--cache-only")
    finish = installer.tree_report

    def change_during_report(*args, **kwargs):
        report = finish(*args, **kwargs)
        with (project / metadata).open("ab") as stream:
            stream.write(b"\n")
        return report

    monkeypatch.setattr(installer, "tree_report", change_during_report)
    with pytest.raises(installer.Refusal) as exc:
        installer.read_cached_tree(project, cache, lambda: None, source="installer")
    assert exc.value.code == "input_changed" and not (project / "node_modules").exists()


def test_existing_unmanaged_tree_is_never_replaced(tmp_path):
    project, cache, archives = fixture(tmp_path)
    root = project / "node_modules"
    root.mkdir()
    (root / "unmanaged").write_text("keep")
    invoke(project, cache, archives, error="tree_conflict")
    assert read_tree(project) == {"unmanaged": b"keep"}


@pytest.mark.parametrize("kind", ["changed", "extra", "link", "hardlink"])
def test_verify_only_refuses_unexpected_installed_content(tmp_path, kind):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives)
    entry = project / "node_modules/peer/index.js"
    if kind == "changed":
        entry.write_bytes(b"x" * entry.stat().st_size)
    elif kind == "extra":
        (entry.parent / "other.js").write_text("extra")
    elif kind == "link":
        (entry.parent / "sibling").symlink_to(tmp_path)
    else:
        (tmp_path / "shared").hardlink_to(entry)
    before = read_tree(project)
    invoke(project, cache, (), "--verify-only", error="tree_conflict")
    assert read_tree(project) == before


@pytest.mark.parametrize("lock_target", ["project", "cache"])
def test_offline_readers_can_overlap_but_still_exclude_installers(tmp_path, lock_target):
    project, cache, archives = fixture(tmp_path)
    original = invoke(project, cache, archives)
    target = project if lock_target == "project" else cache
    scanner = [sys.executable, str(ROOT / "scripts/project_scanner.py"), str(project),
               "--from-locked-cache", str(cache), "--json"]
    before = read_tree(project)
    with installer.locked_directory(target, read_only=True):
        scanned = json.loads(subprocess.check_output(scanner, timeout=15))
        assert scanned["archive_dependencies"]["tree_sha256"] == original["tree_sha256"]
        assert invoke(project, cache, (), "--verify-only")["tree_sha256"] == original["tree_sha256"]
        invoke(project, cache, error="busy")
    with installer.locked_directory(target):
        busy = subprocess.run(scanner, capture_output=True, timeout=15, check=False)
        assert busy.returncode == 2 and "busy" in json.loads(busy.stdout)["error"]
        invoke(project, cache, (), "--verify-only", error="busy")
        invoke(project, cache, error="busy")
    assert read_tree(project) == before


def test_writer_contention_and_input_change_before_rename(tmp_path):
    project, cache, archives = fixture(tmp_path)
    with installer.locked_directory(project):
        invoke(project, cache, archives, error="busy")
    assert not cache.exists()
    modified = False

    def change_during_staging():
        nonlocal modified
        if not modified and any(project.glob(".franken-install-*/**/package.json")):
            assert not (project / "node_modules").exists()
            modified = True
            with (project / "package.json").open("a") as out:
                out.write("\n")

    with pytest.raises(installer.Refusal, match="project changed"):
        installer.install(project, cache, archives, change_during_staging)
    assert modified and not (project / "node_modules").exists()
    invoke(project, cache)


def test_shared_archive_at_two_locations_and_offline_retry(tmp_path):
    project, cache, archives = fixture(tmp_path)
    path = project / "package-lock.json"
    lock = json.loads(path.read_text())
    packages = lock["packages"]
    packages["node_modules/leaf"] = packages["node_modules/@fixture/dual/node_modules/leaf"]
    packages[""]["dependencies"]["leaf"] = "1.0.0"
    (project / "package.json").write_text(json.dumps(packages[""]))
    path.write_text(json.dumps(lock))
    result = invoke(project, cache, [*archives[:2], *archives[3:]])
    assert result["cache_imports"] == 4 and len(result["packages"]) == 5
    assert invoke(project, cache)["tree_sha256"] == result["tree_sha256"]
    tree = read_tree(project)
    assert tree["leaf/index.js"] == tree["@fixture/dual/node_modules/leaf/index.js"]
    source = tmp_path / "npm"
    seed_npm_cache(source, archives)
    other_cache = tmp_path / "new-cache"
    imported = invoke(project, other_cache, (), "--npm-cache", source)
    assert imported["cache_imports"] == imported["npm_cache_imports"] == 4
    assert imported["tree_sha256"] == result["tree_sha256"]


def test_archive_limit_and_no_process_spawn_on_refusal(tmp_path):
    project, cache, archives = fixture(tmp_path)
    with archives[-1].open("ab") as out:
        out.truncate(installer.MAX_ARCHIVE + 1)
    invoke(project, cache, archives, error="invalid_file")
    assert not (project / "node_modules").exists()
    doc = json.loads((project / "package.json").read_text())
    marker = tmp_path / "started"
    doc["scripts"] = {"preinstall": f"touch {marker}"}
    (project / "package.json").write_text(json.dumps(doc))
    invoke(project, cache, archives, error="lifecycle_denied")
    assert not marker.exists() and not (project / "node_modules").exists()


def test_alias_keeps_its_placement_and_unsupported_ranges_are_refused(tmp_path):
    project, cache, archives = fixture(tmp_path)
    path = project / "package-lock.json"
    lock = json.loads(path.read_text())
    packages = lock["packages"]
    packages["node_modules/fork"] = {**packages.pop("node_modules/leaf"), "name": "leaf"}
    deps = packages[""]["dependencies"]
    deps.pop("leaf")
    deps["fork"] = "npm:leaf@^2.0.0"
    (project / "package.json").write_text(json.dumps(packages[""]))
    path.write_text(json.dumps(lock))
    result = invoke(project, cache, archives)
    assert any(p["name"] == "leaf" and p["path"] == "node_modules/fork" for p in result["packages"])
    before = read_tree(project)
    deps["fork"] = "npm:leaf@latest"
    (project / "package.json").write_text(json.dumps(packages[""]))
    path.write_text(json.dumps(lock))
    invoke(project, cache, error="unsupported_version")
    assert read_tree(project) == before


def test_root_and_cache_symlinks_refused_before_any_write(tmp_path):
    project, cache, archives = fixture(tmp_path)
    alias = tmp_path / "indirect"
    alias.symlink_to(project, target_is_directory=True)
    invoke(alias, cache, archives, error="invalid_layout")
    invoke(project, alias, archives, error="invalid_layout")
    invoke(project, project / "cache", archives, error="invalid_layout")
    assert not (project / "node_modules").exists()


@pytest.mark.parametrize("spec,version,expected", [
    ("^0.2.3", "0.2.9", True), ("^0.2.3", "0.3.0", False),
    ("^0.0.2", "0.0.3", False), ("^0.0.0", "0.0.1", False),
    ("~1.2.3", "1.2.2", False), ("~1.2.3", "1.3.0", False),
    ("^1.0.0", "1.99.0", True), ("^1.0.0", "2.0.0", False),
    ("4", "4.4.3", True), ("4", "5.0.0", False),
    ("1.2.x", "1.2.999", True), ("1.X", "2.0.0", False),
    ("= 2.*", "2.3.0", True), ("~1", "1.7.2", True),
    ("^0.0", "0.0.9", True), ("^0.0.x", "0.1.0", False),
    ("^0", "0.8.2", True), ("^0.2", "0.3.0", False),
    ("^3 || ^4", "4.0.4", True), ("^3||^4", "5.0.0", False),
    (">= 2.1.2 < 3.0.0", "2.1.2", True), (">= 2.1.2 < 3.0.0", "3.0.0", False),
    (">1.2", "1.2.99", False), (">1.2", "1.3.0", True),
    ("<=1.2", "1.2.99", True), ("<1.2", "1.2.0", False),
    (">=2.3 <3 || >=4 <5", "3.1.0", False), (">=2.3 <3 || >=4 <5", "4.9.9", True),
    ("1.2 - 2.3", "2.3.99", True), ("1.2 - 2.3", "2.4.0", False),
    ("1 - 2.3.4", "2.3.4", True), ("1 - 2.3.4", "2.3.5", False),
    (">=999999999.999999999.999999999", "999999999.999999999.999999999", True),
])
def test_locked_version_boundaries(spec, version, expected):
    assert installer.accepts(spec, installer.numeric(version)) is expected


@pytest.mark.parametrize("spec", [
    "1 || latest", "* || file:local", "1 ||", "|| 1", "1 || || 2", "1 | 2",
    "<0.0.0 bad", "<1 - 2", "1.2.3 -", "1.x.2", "1..2", "01", "1.02", "1.2.003", "1.2.3.4",
    "1.2.3-beta", "1.2.3+build", "~>", ">=", "^ ~1", ">=1.0.0<2", "1 - 3 <2",
])
def test_invalid_range_never_hides_behind_a_matching_or_impossible_term(spec):
    with pytest.raises(installer.Refusal) as error:
        installer.accepts(spec, (1, 0, 0))
    assert error.value.code == "unsupported_version"


@pytest.mark.parametrize("version", ["1", "2.0", "1.x", "1.2.*", ">=1.0.0", "1.0.0 || 2.0.0",
                                     "1000000000.0.0", "." * 2000, None])
def test_ranges_are_only_for_requests_and_never_for_lock_versions(tmp_path, version):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    doc["packages"]["node_modules/peer"]["version"] = version
    lock.write_text(json.dumps(doc))
    result = invoke(project, cache, archives, error="unsupported_version")
    assert "node_modules/peer" in result["error"] and len(result["error"]) < 200
    assert not cache.exists() and not (project / "node_modules").exists()


def test_optional_peer_ranges_and_annotations_survive_install_and_refusal(tmp_path):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    packages = doc["packages"]
    packages[""]["dependencies"]["peer"] = "1.x"
    (project / "package.json").write_text(json.dumps(packages[""]))
    dual = packages["node_modules/@fixture/dual"]
    dual["peerDependencies"] = {"peer": "^0.5 || >= 1.2 < 2", "missing-peer": "^3 || ^4"}
    dual["peerDependenciesMeta"] = {"peer": {"optional": True}, "missing-peer": {"optional": True},
                                    "annotation-only": {"optional": True}}
    dual["dependencies"]["leaf"] = "1.0 - 1.9"
    manifest = {"name": "@fixture/dual", "version": dual["version"],
                **{k: dual[k] for k in ("peerDependencies", "peerDependenciesMeta", "dependencies")}}
    raw = archive([("package.json", json.dumps(manifest)), ("index.js", 'module.exports = require("peer");')])
    archives[0].write_bytes(raw)
    dual["integrity"] = sri(raw)
    lock.write_text(json.dumps(doc))
    result = invoke(project, cache, archives)
    peers = {r["name"]: r["to"] for r in result["routes"] if r["section"] == "peerDependencies"}
    assert peers == {"peer": "node_modules/peer", "missing-peer": None}
    before = read_tree(project)
    for spec, code in [("^0 || >= 2", "version_conflict"), ("1.x || unsupported", "unsupported_version")]:
        dual["peerDependencies"]["peer"] = spec
        lock.write_text(json.dumps(doc))
        invoke(project, cache, error=code)
        assert read_tree(project) == before
    dual["peerDependencies"]["peer"] = "^0.5 || >= 1.2 < 2"
    dual["peerDependencies"]["missing-peer"] = "3 || git:local"
    lock.write_text(json.dumps(doc))
    result = invoke(project, cache, error="unsupported_version")
    assert "node_modules/@fixture/dual requests missing-peer@3 || git:local" in result["error"]
    dual["peerDependencies"]["missing-peer"] = "^3 || ^4"
    del dual["peerDependenciesMeta"]["annotation-only"]
    lock.write_text(json.dumps(doc))
    invoke(project, cache, error="archive_drift")
    assert read_tree(project) == before


@pytest.mark.parametrize("flags", [None, {}, {"optional": False}, {"optional": 1},
                                    {"optional": True, "extra": True}])
def test_annotation_without_a_peer_requires_exact_optional_metadata(tmp_path, flags):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    doc["packages"]["node_modules/peer"]["peerDependenciesMeta"] = {"unrequested": flags}
    lock.write_text(json.dumps(doc))
    invoke(project, cache, archives, error="invalid_metadata")
    assert not cache.exists() and not (project / "node_modules").exists()


def test_nested_conflict_never_falls_back_to_matching_hoisted_version(tmp_path):
    project, cache, archives = fixture(tmp_path)
    lock = project / "package-lock.json"
    doc = json.loads(lock.read_bytes())
    dual = doc["packages"]["node_modules/@fixture/dual"]
    # Private leaf@1.0.0 wins lookup even though only hoisted leaf@2.0.0 fits.
    dual["dependencies"]["leaf"] = ">= 2 < 3 || 4.x"
    lock.write_text(json.dumps(doc))
    result = invoke(project, cache, archives, error="version_conflict")
    assert "node_modules/@fixture/dual/node_modules/leaf@1.0.0" in result["error"]
    assert not cache.exists() and not (project / "node_modules").exists()
