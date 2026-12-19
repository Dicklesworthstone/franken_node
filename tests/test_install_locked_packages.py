"""Install real SRI-pinned archives into fresh application directories."""
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts import install_locked_packages as installer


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
                raw = value.encode()
                info.size = len(raw)
                tar.addfile(info, io.BytesIO(raw))
    return buffer.getvalue()


def sri(raw):
    return "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()


def fixture(base):
    project = base / "application"
    project.mkdir()
    root = {
        "name": "installed-example", "version": "1.0.0",
        "dependencies": {"@fixture/dual": "^1.0.0", "leaf": "2.0.0", "peer": "~1.2.0"},
        "optionalDependencies": {"absent": "1.0.0", "extra": "*"},
    }
    (project / "package.json").write_text(json.dumps(root))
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
            **{k: spec[k] for k in ("dependencies", "peerDependencies", "peerDependenciesMeta")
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
def test_empty_lock_does_not_need_or_populate_a_cache(tmp_path, filename):
    project = tmp_path / "empty"
    project.mkdir()
    cache = tmp_path / "absent"
    (project / "package.json").write_text("{}")
    (project / filename).write_text('{"lockfileVersion":3,"packages":{"":{}}}')
    invoke(project, cache, (), "--verify-only", error="missing_tree")
    invoke(project, cache, [tmp_path / "unneeded.tgz"], error="unexpected_archive")
    assert not (project / "node_modules").exists()
    result = invoke(project, cache)
    assert result["lock"] == filename and result["cache_imports"] == 0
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
    ("hook", "lifecycle_denied"), ("drift", "archive_drift"),
    ("trailing", "invalid_archive"), ("bundled", "invalid_layout"),
])
def test_integrity_alone_cannot_admit_an_unsupported_archive(tmp_path, mutation, error):
    project, cache, archives = fixture(tmp_path)
    manifest = {"name": "extra", "version": "1.0.0"}
    if mutation == "drift":
        manifest["dependencies"] = {"other": "*"}
    if mutation == "hook":
        manifest["scripts"] = {"postinstall": f"touch {tmp_path}/started"}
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


def test_cancellation_between_files_and_retry_from_cache(tmp_path):
    project, cache, archives = fixture(tmp_path)
    invoke(project, cache, archives, "--timeout", "0", error="deadline")
    assert not cache.exists()

    def cancel_after_first_write():
        if any(cache.glob(".franken-install-*/**/package.json")):
            raise installer.Refusal("cancelled", "cancel during staging")

    with pytest.raises(installer.Refusal, match="cancel during staging"):
        installer.install(project, cache, archives, cancel_after_first_write)
    assert not (project / "node_modules").exists()
    assert invoke(project, cache)["outcome"] == "installed"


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


def test_writer_contention_and_input_change_before_rename(tmp_path):
    project, cache, archives = fixture(tmp_path)
    with installer.locked_directory(project):
        invoke(project, cache, archives, error="busy")
    assert not cache.exists()
    modified = False

    def change_during_staging():
        nonlocal modified
        if not modified and any(cache.glob(".franken-install-*/**/package.json")):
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
])
def test_locked_version_boundaries(spec, version, expected):
    assert installer.accepts(spec, installer.numeric(version)) is expected
