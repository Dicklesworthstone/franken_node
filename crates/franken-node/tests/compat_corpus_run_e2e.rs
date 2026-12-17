//! bd-kfseq — genuine compatibility-corpus lockstep runner.
//!
//! Two layers of coverage:
//! 1. Pure contract tests over `ops::compat_corpus_run` — manifest discovery
//!    validation (fail-closed on malformed corpora) and the results-document
//!    builder (digest binding, totals re-derivation, honest gate evaluation,
//!    ratchet baseline semantics, evidence-block carry-forward).
//! 2. A mock-free e2e that drives the real `franken-node ops
//!    compat-corpus-run` binary over a tiny two-case corpus: bun reference
//!    leg vs the native engine leg, adjudicated by the real oracle. Skipped
//!    when bun is not on PATH (the producer itself fails closed there).

use frankenengine_node::ops::close_condition::{
    COMPATIBILITY_CORPUS_ONLINE_PROVENANCE, COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
    compute_compatibility_corpus_result_digest, validate_compatibility_corpus_runtime_observations,
};
use frankenengine_node::ops::compat_corpus_run::{
    CaseOutcome, RuntimeLegObservation, build_corpus_results_document,
    build_corpus_results_document_with_references,
};
#[cfg(unix)]
use frankenengine_node::ops::compat_corpus_run::{
    MAX_CASE_FILE_BYTES, MAX_SUPPORT_FILES_PER_FAMILY, MAX_SUPPORT_FILES_TOTAL,
    MAX_SUPPORT_TOTAL_BYTES, capture_corpus, content_addressed_corpus_version,
};
#[cfg(unix)]
use serde_json::Value;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::{Path, PathBuf};

#[cfg(unix)]
fn write_family(
    root: &Path,
    dir_name: &str,
    family: &str,
    bead: &str,
    cases: &[(&str, &str, &str, &str, &str)],
) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create family dir");
    let mut manifest_cases = Vec::new();
    for (id, file, source, band, risk) in cases {
        let case_path = dir.join(file);
        if let Some(parent) = case_path.parent() {
            std::fs::create_dir_all(parent).expect("create case parent");
        }
        std::fs::write(case_path, source).expect("write case file");
        manifest_cases.push(json!({
            "id": id,
            "file": file,
            "api": "test.api",
            "requirement": "test requirement",
            "divergence_axes": ["output", "exit"],
            "band": band,
            "risk_band": risk,
        }));
    }
    let manifest = json!({
        "schema_version": "compat-corpus-fixture-v1",
        "api_family": family,
        "investigation_bead_id": bead,
        "cases": manifest_cases,
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest).expect("render manifest"),
    )
    .expect("write manifest");
}

#[cfg(unix)]
fn write_executable(path: &Path, contents: &str) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::write(path, contents).expect("write executable fixture");
    let mut permissions = std::fs::metadata(path)
        .expect("executable fixture metadata")
        .permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(path, permissions).expect("make fixture executable");
}

#[cfg(unix)]
#[test]
fn discover_corpus_resolves_valid_families_sorted() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_family(
        root.path(),
        "beta",
        "path",
        "bd-test1",
        &[(
            "tc::path::0001",
            "a.js",
            "console.log(1);\n",
            "core",
            "critical",
        )],
    );
    write_family(
        root.path(),
        "alpha",
        "fs",
        "bd-test2",
        &[("tc::fs::0001", "b.js", "console.log(2);\n", "edge", "low")],
    );
    let snapshot = capture_corpus(root.path()).expect("capture");
    let cases: Vec<_> = snapshot.resolved_cases().collect();
    assert_eq!(cases.len(), 2);
    // Sorted by directory name: alpha (fs) before beta (path).
    assert_eq!(cases[0].test_id, "tc::fs::0001");
    assert_eq!(cases[0].api_family, "fs");
    assert_eq!(cases[0].investigation_bead_id.as_deref(), Some("bd-test2"));
    assert_eq!(cases[1].test_id, "tc::path::0001");
}

#[cfg(unix)]
#[test]
fn discover_corpus_refuses_duplicate_ids_across_families() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_family(
        root.path(),
        "one",
        "fs",
        "bd-x",
        &[("tc::dup::0001", "a.js", "console.log(1);\n", "core", "high")],
    );
    write_family(
        root.path(),
        "two",
        "path",
        "bd-x",
        &[("tc::dup::0001", "b.js", "console.log(2);\n", "core", "high")],
    );
    let err = capture_corpus(root.path()).expect_err("duplicate ids must refuse");
    assert!(err.to_string().contains("duplicate corpus case id"));
}

#[cfg(unix)]
#[test]
fn discover_corpus_refuses_invalid_band_and_traversal_and_missing_file() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_family(
        root.path(),
        "bad-band",
        "fs",
        "bd-x",
        &[("tc::fs::0001", "a.js", "console.log(1);\n", "mega", "high")],
    );
    let err = capture_corpus(root.path()).expect_err("invalid band must refuse");
    assert!(err.to_string().contains("invalid band"));

    let root = tempfile::TempDir::new().expect("tempdir");
    write_family(
        root.path(),
        "trav",
        "fs",
        "bd-x",
        &[("tc::fs::0001", "a.js", "console.log(1);\n", "core", "high")],
    );
    // Rewrite the manifest with a traversal path after the helper validated one.
    let manifest = json!({
        "schema_version": "compat-corpus-fixture-v1",
        "api_family": "fs",
        "cases": [{"id": "tc::fs::0002", "file": "../escape.js", "band": "core", "risk_band": "high"}],
    });
    std::fs::write(
        root.path().join("trav/manifest.json"),
        serde_json::to_string(&manifest).expect("render"),
    )
    .expect("write");
    let err = capture_corpus(root.path()).expect_err("traversal must refuse");
    assert!(err.to_string().contains("must stay within"));

    let root = tempfile::TempDir::new().expect("tempdir");
    let dir = root.path().join("missing");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let manifest = json!({
        "schema_version": "compat-corpus-fixture-v1",
        "api_family": "fs",
        "cases": [{"id": "tc::fs::0003", "file": "ghost.js", "band": "core", "risk_band": "high"}],
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).expect("render"),
    )
    .expect("write");
    let err = capture_corpus(root.path()).expect_err("missing fixture must refuse");
    assert!(err.to_string().contains("fixture missing"));
}

#[cfg(unix)]
fn write_manifest_only(root: &Path, dir_name: &str, id: &str, file: &str) {
    let dir = root.join(dir_name);
    std::fs::create_dir_all(&dir).expect("create manifest-only family");
    let manifest = json!({
        "schema_version": "compat-corpus-fixture-v1",
        "api_family": "stream",
        "investigation_bead_id": "bd-nc5b8",
        "cases": [{
            "id": id,
            "file": file,
            "band": "core",
            "risk_band": "critical",
        }],
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("render manifest-only family"),
    )
    .expect("write manifest-only family");
}

#[cfg(unix)]
#[test]
fn snapshot_refuses_case_parent_and_support_symlinks() {
    use std::os::unix::fs::symlink;

    let outside = tempfile::TempDir::new().expect("outside tempdir");
    std::fs::write(outside.path().join("case.mjs"), "console.log('outside');\n")
        .expect("write outside case");

    let manifest_link = tempfile::TempDir::new().expect("manifest-link tempdir");
    let manifest_family = manifest_link.path().join("stream");
    std::fs::create_dir_all(&manifest_family).expect("create manifest-link family");
    let outside_manifest = json!({
        "schema_version": "compat-corpus-fixture-v1",
        "api_family": "stream",
        "cases": [{
            "id": "tc::stream::manifest-link",
            "file": "case.mjs",
            "band": "core",
            "risk_band": "critical",
        }],
    });
    std::fs::write(
        outside.path().join("manifest.json"),
        serde_json::to_vec(&outside_manifest).expect("render outside manifest"),
    )
    .expect("write outside manifest");
    symlink(
        outside.path().join("manifest.json"),
        manifest_family.join("manifest.json"),
    )
    .expect("symlink manifest");
    let error = capture_corpus(manifest_link.path()).expect_err("manifest symlink must refuse");
    assert!(error.to_string().contains("non-symlink manifest"));

    let direct = tempfile::TempDir::new().expect("direct tempdir");
    write_manifest_only(direct.path(), "stream", "tc::stream::direct", "case.mjs");
    symlink(
        outside.path().join("case.mjs"),
        direct.path().join("stream/case.mjs"),
    )
    .expect("symlink direct case");
    let error = capture_corpus(direct.path()).expect_err("direct symlink must refuse");
    assert!(error.to_string().contains("missing or unsafe"));

    let parent = tempfile::TempDir::new().expect("parent tempdir");
    write_manifest_only(
        parent.path(),
        "stream",
        "tc::stream::parent",
        "nested/case.mjs",
    );
    symlink(outside.path(), parent.path().join("stream/nested")).expect("symlink parent directory");
    let error = capture_corpus(parent.path()).expect_err("parent symlink must refuse");
    assert!(error.to_string().contains("missing or unsafe"));

    let support = tempfile::TempDir::new().expect("support tempdir");
    write_version_family(
        support.path(),
        "stream",
        "tc::stream::support",
        "console.log('case');\n",
    );
    symlink(
        outside.path().join("case.mjs"),
        support.path().join("stream/_support.mjs"),
    )
    .expect("symlink support file");
    let error = capture_corpus(support.path()).expect_err("support symlink must refuse");
    assert!(error.to_string().contains("non-symlink"));
}

#[cfg(unix)]
#[test]
fn snapshot_refuses_case_support_staging_collision() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_family(
        root.path(),
        "stream",
        "stream",
        "bd-nc5b8",
        &[(
            "tc::stream::collision",
            "_support.mjs",
            "console.log('case');\n",
            "core",
            "critical",
        )],
    );
    let error = capture_corpus(root.path()).expect_err("collision must refuse");
    assert!(error.to_string().contains("case/support staging collision"));
}

#[cfg(unix)]
#[test]
fn snapshot_freezes_case_and_support_bytes_after_capture() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        root.path(),
        "stream",
        "tc::stream::freeze",
        "console.log('before');\n",
    );
    std::fs::write(
        root.path().join("stream/_support.mjs"),
        "export const value = 'before';\n",
    )
    .expect("write original support");
    let snapshot = capture_corpus(root.path()).expect("capture snapshot");
    let captured_version =
        content_addressed_corpus_version(&snapshot).expect("hash captured snapshot");

    std::fs::write(
        root.path().join("stream/case.mjs"),
        "console.log('after');\n",
    )
    .expect("mutate case after snapshot");
    std::fs::write(
        root.path().join("stream/_support.mjs"),
        "export const value = 'after';\n",
    )
    .expect("mutate support after snapshot");

    assert_eq!(
        content_addressed_corpus_version(&snapshot).expect("rehash captured snapshot"),
        captured_version,
        "an existing snapshot must never re-read mutable corpus files"
    );
    let refreshed = capture_corpus(root.path()).expect("refresh snapshot");
    assert_ne!(
        content_addressed_corpus_version(&refreshed).expect("hash refreshed snapshot"),
        captured_version,
        "a new snapshot must observe the changed executable inputs"
    );
}

#[cfg(unix)]
fn corpus_version(root: &Path) -> String {
    let snapshot = capture_corpus(root).expect("snapshot version fixture");
    content_addressed_corpus_version(&snapshot).expect("hash version fixture")
}

#[cfg(unix)]
fn write_version_family(root: &Path, dir_name: &str, id: &str, source: &str) {
    write_family(
        root,
        dir_name,
        "stream",
        "bd-b37oe",
        &[(id, "case.mjs", source, "core", "critical")],
    );
}

#[cfg(unix)]
fn write_project_family(root: &Path) -> Value {
    let mut cases = Vec::new();
    for name in ["one", "two"] {
        let dir = root.join("path").join(name);
        std::fs::create_dir_all(dir.join("lib")).unwrap();
        std::fs::write(
            dir.join("entry.mjs"),
            "import { value } from './lib/message.mjs'; console.log(value);\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("lib/message.mjs"),
            format!("export const value = '{name}';\n"),
        )
        .unwrap();
        std::fs::write(dir.join("_private.mjs"), "export default 'undeclared';\n").unwrap();
        cases.push(json!({
            "id": format!("tc::path::{name}"),
            "file": format!("{name}/entry.mjs"),
            "project_files": [format!("{name}/lib/message.mjs")],
            "band": "core",
            "risk_band": "critical",
        }));
    }
    let manifest = json!({
        "schema_version": "compat-corpus-fixture-v2",
        "api_family": "path",
        "investigation_bead_id": "bd-reality-20260923-26n9r.12",
        "cases": cases,
    });
    std::fs::write(
        root.join("path/manifest.json"),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    manifest
}

#[cfg(unix)]
#[test]
fn project_digest_binds_declared_bytes_and_keeps_the_captured_snapshot_immutable() {
    let root = tempfile::tempdir().unwrap();
    write_project_family(root.path());
    let snapshot = capture_corpus(root.path()).unwrap();
    let original = content_addressed_corpus_version(&snapshot).unwrap();
    std::fs::write(root.path().join("path/one/lib/unlisted.js"), "unused").unwrap();
    assert_eq!(corpus_version(root.path()), original);
    std::fs::write(
        root.path().join("path/one/lib/message.mjs"),
        "export const value = 'six';\n",
    )
    .unwrap();
    assert_ne!(corpus_version(root.path()), original);
    assert_eq!(
        content_addressed_corpus_version(&snapshot).unwrap(),
        original
    );
}

#[cfg(unix)]
#[test]
fn project_inputs_require_versioned_canonical_paths_within_their_own_case() {
    use std::os::unix::fs::symlink;

    let root = tempfile::tempdir().unwrap();
    let pristine = write_project_family(root.path());
    let manifest_path = root.path().join("path/manifest.json");
    let capture = |manifest: &Value| {
        std::fs::write(&manifest_path, serde_json::to_vec(manifest).unwrap()).unwrap();
        capture_corpus(root.path())
    };
    capture(&pristine).unwrap();
    let mut legacy = pristine.clone();
    legacy["schema_version"] = json!("compat-corpus-fixture-v1");
    assert!(
        capture(&legacy).is_err(),
        "v1 cannot silently ignore project_files"
    );

    let helper = "one/lib/message.mjs";
    for paths in [
        Value::Null,
        json!([helper, helper]),
        json!(["one/entry.mjs"]),
        json!(["two/lib/message.mjs"]),
        json!(["one//lib/message.mjs"]),
        json!(["one/./lib/message.mjs"]),
        json!(["one/lib/../lib/message.mjs"]),
        json!(["one/../two/lib/message.mjs"]),
    ] {
        let mut invalid = pristine.clone();
        invalid["cases"][0]["project_files"] = paths.clone();
        assert!(
            capture(&invalid).is_err(),
            "unexpected admission of {paths}"
        );
    }

    // A second case's entry inside this case's root makes the sandbox
    // boundary ambiguous, even when its own list omits that entry.
    std::fs::write(root.path().join("path/one/lib/other.mjs"), "console.log(2)").unwrap();
    let mut nested = pristine.clone();
    nested["cases"][1]["file"] = json!("one/lib/other.mjs");
    nested["cases"][1]["project_files"] = json!(["one/lib/nested-only.mjs"]);
    std::fs::write(root.path().join("path/one/lib/nested-only.mjs"), "").unwrap();
    assert!(
        capture(&nested).is_err(),
        "overlapping project roots must refuse"
    );

    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("target.js"), "outside").unwrap();
    let project_dir = root.path().join("path/one");
    symlink(
        outside.path().join("target.js"),
        project_dir.join("leaf.js"),
    )
    .unwrap();
    symlink(outside.path(), project_dir.join("linked")).unwrap();
    for path in ["one/leaf.js", "one/linked/target.js"] {
        let mut linked = pristine.clone();
        linked["cases"][0]["project_files"] = json!([path]);
        assert!(
            capture(&linked).is_err(),
            "unexpected admission through {path}"
        );
    }
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn project_cases_stage_private_frozen_module_trees_in_each_leg() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("corpus");
    write_project_family(&root);
    let bin = work.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    // Probe the files actually visible to each reference subprocess. Each
    // changes its own copy before the next leg reads the original helper.
    let probe = r#"#!/bin/sh
set -eu
case "$1" in
  -e) printf 'node|undefined'; exit 0 ;;
  --version)
    case "$0" in */bun) printf '1.3.14\n' ;; *) printf 'v22.14.0\n' ;; esac
    exit 0 ;;
esac
case "$0:$1" in
  */bun:--no-install|*/node:--no-global-search-paths) shift ;;
  *) exit 81 ;;
esac
case "$1" in
  one/entry.mjs) own=one; other=two ;;
  two/entry.mjs) own=two; other=one ;;
  *) exit 80 ;;
esac
test ! -e "$other"
test ! -e "$own/_private.mjs"
IFS= read -r line < "$own/lib/message.mjs"
test "$line" = "export const value = '$own';"
printf 'export const value = "mutated";\n' > "$own/lib/message.mjs"
printf '%s\n' "$own"
"#;
    write_executable(&bin.join("node"), probe);
    write_executable(&bin.join("bun"), probe);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &bin)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let document: Value =
        serde_json::from_slice(&std::fs::read(work.path().join("results.json")).unwrap()).unwrap();
    let rows = document["per_test_results"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    for name in ["one", "two"] {
        let id = format!("tc::path::{name}");
        let row = rows
            .iter()
            .find(|row| row["test_id"] == id.as_str())
            .unwrap();
        let expected = sha256_prefixed(format!("{name}\n").as_bytes());
        for runtime in ["bun", "node", "franken-engine-native"] {
            let observation = &row["runtime_observations"][runtime];
            assert_eq!(observation["exit_code"], 0, "{row}");
            assert_eq!(observation["stdout_digest"], expected.as_str(), "{row}");
        }
        assert_eq!(
            std::fs::read_to_string(root.join(format!("path/{name}/lib/message.mjs"))).unwrap(),
            format!("export const value = '{name}';\n"),
        );
    }
}

#[cfg(unix)]
#[test]
fn corpus_version_binds_staged_support_content_and_set() {
    let without_support = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        without_support.path(),
        "stream",
        "tc::stream::0001",
        "console.log('case');\n",
    );

    let support_a = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        support_a.path(),
        "stream",
        "tc::stream::0001",
        "console.log('case');\n",
    );
    std::fs::write(
        support_a.path().join("stream/_support.mjs"),
        "export const value = 'a';\n",
    )
    .expect("write support a");

    let support_b = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        support_b.path(),
        "stream",
        "tc::stream::0001",
        "console.log('case');\n",
    );
    std::fs::write(
        support_b.path().join("stream/_support.mjs"),
        "export const value = 'b';\n",
    )
    .expect("write support b");

    let two_support_files = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        two_support_files.path(),
        "stream",
        "tc::stream::0001",
        "console.log('case');\n",
    );
    std::fs::write(
        two_support_files.path().join("stream/_support.mjs"),
        "export const value = 'a';\n",
    )
    .expect("write first support");
    std::fs::write(
        two_support_files.path().join("stream/_second.mjs"),
        "export const second = true;\n",
    )
    .expect("write second support");

    let versions = [
        corpus_version(without_support.path()),
        corpus_version(support_a.path()),
        corpus_version(support_b.path()),
        corpus_version(two_support_files.path()),
    ];
    assert_eq!(
        versions[0], "compat-corpus-v2-1b42e4db786b1a7e42be195f9e327b0f",
        "the canonical v2 framing stays byte-for-byte pinned"
    );
    assert_eq!(versions[0].len(), "compat-corpus-v2-".len() + 32);
    let unique: std::collections::BTreeSet<_> = versions.iter().collect();
    assert_eq!(
        unique.len(),
        versions.len(),
        "helper presence, content, and set must all affect the version: {versions:?}"
    );
}

#[cfg(unix)]
#[test]
fn corpus_version_binds_raw_manifest_bytes_even_when_parsed_behavior_is_unchanged() {
    let root = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        root.path(),
        "stream",
        "tc::stream::manifest-binding",
        "console.log('case');\n",
    );
    let before = corpus_version(root.path());
    let manifest_path = root.path().join("stream/manifest.json");
    let mut manifest: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).expect("read original manifest"))
            .expect("parse original manifest");
    manifest.as_object_mut().expect("manifest object").insert(
        "description".to_string(),
        json!("ignored by execution but retained as corpus evidence"),
    );
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("render changed manifest"),
    )
    .expect("write changed manifest");

    assert_ne!(
        corpus_version(root.path()),
        before,
        "every captured manifest byte must be committed by the content version"
    );
}

#[cfg(unix)]
#[test]
fn corpus_version_support_paths_are_relative_and_order_independent() {
    let first = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        first.path(),
        "beta",
        "tc::stream::0002",
        "console.log('beta');\n",
    );
    std::fs::write(first.path().join("beta/_z.mjs"), "export default 2;\n")
        .expect("write beta support");
    write_version_family(
        first.path(),
        "alpha",
        "tc::stream::0001",
        "console.log('alpha');\n",
    );
    std::fs::write(first.path().join("alpha/_z.mjs"), "export default 3;\n")
        .expect("write alpha z support");
    std::fs::write(first.path().join("alpha/_a.mjs"), "export default 1;\n")
        .expect("write alpha a support");

    let second = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        second.path(),
        "alpha",
        "tc::stream::0001",
        "console.log('alpha');\n",
    );
    std::fs::write(second.path().join("alpha/_a.mjs"), "export default 1;\n")
        .expect("write alpha a support");
    std::fs::write(second.path().join("alpha/_z.mjs"), "export default 3;\n")
        .expect("write alpha z support");
    write_version_family(
        second.path(),
        "beta",
        "tc::stream::0002",
        "console.log('beta');\n",
    );
    std::fs::write(second.path().join("beta/_z.mjs"), "export default 2;\n")
        .expect("write beta support");

    assert_eq!(
        corpus_version(first.path()),
        corpus_version(second.path()),
        "filesystem creation/traversal order must not affect the version"
    );

    let renamed = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        renamed.path(),
        "alpha",
        "tc::stream::0001",
        "console.log('alpha');\n",
    );
    std::fs::write(
        renamed.path().join("alpha/_renamed.mjs"),
        "export default 1;\n",
    )
    .expect("write renamed support");

    let alpha_only = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        alpha_only.path(),
        "alpha",
        "tc::stream::0001",
        "console.log('alpha');\n",
    );
    std::fs::write(
        alpha_only.path().join("alpha/_a.mjs"),
        "export default 1;\n",
    )
    .expect("write alpha-only support");

    assert_ne!(
        corpus_version(alpha_only.path()),
        corpus_version(renamed.path()),
        "the staged helper's corpus-relative path must affect the version"
    );
}

#[cfg(unix)]
#[test]
fn corpus_version_binds_case_path_metadata_and_length_boundaries() {
    let path_a = tempfile::TempDir::new().expect("tempdir");
    write_family(
        path_a.path(),
        "stream",
        "stream",
        "bd-v1ccz",
        &[(
            "tc::stream::path",
            "a/case.mjs",
            "console.log('same');\n",
            "core",
            "critical",
        )],
    );
    let path_b = tempfile::TempDir::new().expect("tempdir");
    write_family(
        path_b.path(),
        "stream",
        "stream",
        "bd-v1ccz",
        &[(
            "tc::stream::path",
            "b/case.mjs",
            "console.log('same');\n",
            "core",
            "critical",
        )],
    );
    assert_ne!(
        corpus_version(path_a.path()),
        corpus_version(path_b.path()),
        "a behavior-relevant staged case path must affect the version"
    );

    let metadata_a = tempfile::TempDir::new().expect("tempdir");
    write_family(
        metadata_a.path(),
        "family",
        "stream",
        "bd-v1ccz",
        &[(
            "tc::metadata::0001",
            "case.mjs",
            "console.log('same');\n",
            "core",
            "critical",
        )],
    );
    let metadata_b = tempfile::TempDir::new().expect("tempdir");
    write_family(
        metadata_b.path(),
        "family",
        "timers",
        "bd-v1ccz",
        &[(
            "tc::metadata::0001",
            "case.mjs",
            "console.log('same');\n",
            "edge",
            "low",
        )],
    );
    assert_ne!(
        corpus_version(metadata_a.path()),
        corpus_version(metadata_b.path()),
        "family and gate metadata must affect the version"
    );

    // These two case records collide under the legacy delimiter framing:
    // `id='a', bytes='b\\x1f'` versus `id='a\\x1fb', bytes=''`.
    let boundary_a = tempfile::TempDir::new().expect("tempdir");
    write_version_family(boundary_a.path(), "stream", "a", "b\u{001f}");
    let boundary_b = tempfile::TempDir::new().expect("tempdir");
    write_version_family(boundary_b.path(), "stream", "a\u{001f}b", "");
    assert_ne!(
        corpus_version(boundary_a.path()),
        corpus_version(boundary_b.path()),
        "v2 length framing must separate legacy delimiter-boundary collisions"
    );
}

#[cfg(unix)]
fn write_support_files(root: &Path, family: &str, count: usize, bytes: &[u8]) {
    for index in 0..count {
        std::fs::write(
            root.join(family).join(format!("_support_{index:03}.mjs")),
            bytes,
        )
        .expect("write bounded support fixture");
    }
}

#[cfg(unix)]
#[test]
fn snapshot_enforces_per_family_and_global_support_count_bounds() {
    let exact = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        exact.path(),
        "stream",
        "tc::support::exact",
        "console.log('case');\n",
    );
    write_support_files(exact.path(), "stream", MAX_SUPPORT_FILES_PER_FAMILY, b"");
    capture_corpus(exact.path()).expect("exact per-family support limit succeeds");

    let over_family = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        over_family.path(),
        "stream",
        "tc::support::over-family",
        "console.log('case');\n",
    );
    write_support_files(
        over_family.path(),
        "stream",
        MAX_SUPPORT_FILES_PER_FAMILY + 1,
        b"",
    );
    let error = capture_corpus(over_family.path()).expect_err("family count must refuse");
    assert!(error.to_string().contains("maximum is"));

    let over_global = tempfile::TempDir::new().expect("tempdir");
    let family_count = 3;
    let helpers_per_family = MAX_SUPPORT_FILES_TOTAL / family_count + 1;
    assert!(helpers_per_family <= MAX_SUPPORT_FILES_PER_FAMILY);
    for family_index in 0..family_count {
        let family = format!("family-{family_index}");
        let id = format!("tc::support::global::{family_index}");
        write_version_family(over_global.path(), &family, &id, "console.log('case');\n");
        write_support_files(over_global.path(), &family, helpers_per_family, b"");
    }
    let error = capture_corpus(over_global.path()).expect_err("global count must refuse");
    assert!(error.to_string().contains("corpus has"));
}

#[cfg(unix)]
#[test]
fn snapshot_enforces_combined_support_byte_bound() {
    assert_eq!(MAX_SUPPORT_TOTAL_BYTES % MAX_CASE_FILE_BYTES, 0);
    let files_at_limit = MAX_SUPPORT_TOTAL_BYTES / MAX_CASE_FILE_BYTES;
    let payload = vec![b'x'; MAX_CASE_FILE_BYTES];

    let exact = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        exact.path(),
        "stream",
        "tc::support-bytes::exact",
        "console.log('case');\n",
    );
    write_support_files(exact.path(), "stream", files_at_limit, &payload);
    capture_corpus(exact.path()).expect("exact support byte limit succeeds");

    let over = tempfile::TempDir::new().expect("tempdir");
    write_version_family(
        over.path(),
        "stream",
        "tc::support-bytes::over",
        "console.log('case');\n",
    );
    write_support_files(over.path(), "stream", files_at_limit + 1, &payload);
    let error = capture_corpus(over.path()).expect_err("support bytes must refuse");
    assert!(error.to_string().contains("support-file snapshot exceeds"));
}

fn outcome(
    test_id: &str,
    family: &str,
    band: &str,
    risk: &str,
    status: &'static str,
    bead: Option<&str>,
) -> CaseOutcome {
    let observation = RuntimeLegObservation {
        stdout_digest: format!("sha256:{}", hex::encode(Sha256::digest([]))),
        stderr_digest: format!("sha256:{}", hex::encode(Sha256::digest([]))),
        stdout_bytes: 0,
        stderr_bytes: 0,
        stdout_truncated: false,
        stderr_truncated: false,
        exit_code: Some(0),
        termination_kind: "exited".to_string(),
        timed_out: false,
        elapsed_ms: 1,
    };
    // A failing case must actually diverge from the reference: the builder
    // refuses a `fail` whose franken leg matches it (12bc351d1).
    let mut franken_observation = observation.clone();
    if status == "fail" {
        franken_observation.stdout_digest = format!("sha256:{}", hex::encode(Sha256::digest(b"x")));
        franken_observation.stdout_bytes = 1;
    }
    CaseOutcome {
        test_id: test_id.to_string(),
        api_family: family.to_string(),
        band: band.to_string(),
        risk_band: risk.to_string(),
        status,
        failure_reason: (status == "fail")
            .then(|| "lockstep divergence: output mismatch vs bun reference".to_string()),
        investigation_bead_id: bead.map(str::to_string),
        runtime_observations: BTreeMap::from([
            ("bun".to_string(), observation),
            ("franken-engine-native".to_string(), franken_observation),
        ]),
    }
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[test]
fn document_builder_binds_digest_and_rederives_totals_honestly() {
    let outcomes = vec![
        outcome(
            "tc::fs::0001",
            "fs",
            "core",
            "critical",
            "pass",
            Some("bd-a"),
        ),
        outcome("tc::fs::0002", "fs", "core", "high", "fail", Some("bd-a")),
        outcome(
            "tc::path::0001",
            "path",
            "high-value",
            "medium",
            "pass",
            Some("bd-b"),
        ),
        outcome(
            "tc::path::0002",
            "path",
            "edge",
            "low",
            "pass",
            Some("bd-b"),
        ),
    ];
    let doc = build_corpus_results_document(
        None,
        &outcomes,
        "compat-corpus-v1-testtesttest",
        "1.3.14",
        "2026-07-12T00:00:00Z",
        "corpus",
    )
    .expect("build document");

    assert_eq!(doc["totals"]["total_test_cases"], 4);
    assert_eq!(doc["totals"]["passed_test_cases"], 3);
    assert_eq!(doc["totals"]["failed_test_cases"], 1);
    assert_eq!(doc["totals"]["errored_test_cases"], 0);
    assert_eq!(doc["totals"]["overall_pass_rate_pct"], 75.0);
    assert_eq!(
        doc["corpus"]["provenance"],
        COMPATIBILITY_CORPUS_ONLINE_PROVENANCE
    );

    // The declared digest must recompute from the emitted per_test_results.
    let rows = doc["per_test_results"].as_array().expect("rows").clone();
    let recomputed = compute_compatibility_corpus_result_digest(&rows);
    assert_eq!(
        doc["corpus"]["result_digest"].as_str(),
        Some(recomputed.as_str())
    );
    assert_eq!(
        doc["corpus"]["runtime_observations_schema_version"],
        COMPATIBILITY_RUNTIME_OBSERVATIONS_SCHEMA_VERSION
    );
    let observation_digest = validate_compatibility_corpus_runtime_observations(&doc)
        .expect("runtime observations are topology-bound and digest-bound");
    assert_eq!(
        doc["corpus"]["runtime_observations_digest"],
        observation_digest
    );
    assert_eq!(
        rows[0]["runtime_observations"]
            .as_object()
            .expect("runtime observations")
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from(["bun", "franken-engine-native"])
    );

    // Honest gate evaluation: 75% < 95% => blocked with a measured reason.
    assert_eq!(doc["ci_gate"]["threshold_met"], false);
    assert_eq!(doc["ci_gate"]["release_blocked"], true);
    let reason = doc["ci_gate"]["release_blocked_reason"]
        .as_str()
        .expect("reason");
    assert!(
        reason.contains("75.00%"),
        "measured rate in reason: {reason}"
    );

    // Tracking entries cover exactly the failing tests, bound to the family bead.
    let tracking = doc["failing_tests_tracking"].as_array().expect("tracking");
    assert_eq!(tracking.len(), 1);
    assert_eq!(tracking[0]["test_id"], "tc::fs::0002");
    assert_eq!(tracking[0]["investigation_bead_id"], "bd-a");
    assert_eq!(tracking[0]["investigation_status"], "open");

    // First genuine run: the ratchet baseline resets with an explicit note.
    assert_eq!(doc["previous_release"]["overall_pass_rate_pct"], 75.0);
    assert!(
        doc["previous_release"]["note"]
            .as_str()
            .expect("note")
            .contains("first genuine lockstep-oracle-run baseline")
    );
    assert_eq!(doc["ci_gate"]["regression_detected"], false);
}

#[test]
fn observation_digest_is_run_specific_without_changing_semantic_result_digest() {
    let baseline = outcome("tc::fs::0001", "fs", "core", "critical", "pass", None);
    let baseline_doc = build_corpus_results_document(
        None,
        std::slice::from_ref(&baseline),
        "compat-corpus-v2-observation",
        "1.3.14",
        "2026-08-19T00:00:00Z",
        "corpus",
    )
    .expect("build baseline document");
    let mut later = baseline;
    for observation in later.runtime_observations.values_mut() {
        observation.elapsed_ms += 1;
    }
    let later_doc = build_corpus_results_document(
        None,
        &[later],
        "compat-corpus-v2-observation",
        "1.3.14",
        "2026-08-19T00:00:00Z",
        "corpus",
    )
    .expect("build later document");

    assert_eq!(
        baseline_doc["corpus"]["result_digest"],
        later_doc["corpus"]["result_digest"]
    );
    assert_ne!(
        baseline_doc["corpus"]["runtime_observations_digest"],
        later_doc["corpus"]["runtime_observations_digest"]
    );
}

#[test]
fn document_builder_refuses_partial_or_incomplete_runtime_observations() {
    let mut partial = outcome("tc::fs::partial", "fs", "core", "critical", "fail", None);
    partial.runtime_observations.remove("bun");
    let error = build_corpus_results_document(None, &[partial], "v", "b", "t", "c")
        .expect_err("partial topology must refuse");
    assert!(error.to_string().contains("do not match expected topology"));

    let mut timed_out_pass = outcome("tc::fs::timeout", "fs", "core", "critical", "pass", None);
    for observation in timed_out_pass.runtime_observations.values_mut() {
        observation.exit_code = None;
        observation.termination_kind = "timed_out".to_string();
        observation.timed_out = true;
    }
    let error = build_corpus_results_document(None, &[timed_out_pass], "v", "b", "t", "c")
        .expect_err("timed-out pass must refuse");
    assert!(error.to_string().contains("cannot pass with timed-out"));
}

#[test]
fn triad_document_builder_binds_exact_reference_topology() {
    let mut triad_outcome = outcome("tc::fs::0001", "fs", "core", "critical", "pass", None);
    triad_outcome.runtime_observations.insert(
        "node".to_string(),
        triad_outcome
            .runtime_observations
            .get("bun")
            .expect("bun observation")
            .clone(),
    );
    let outcomes = vec![triad_outcome];
    let document = build_corpus_results_document_with_references(
        None,
        &outcomes,
        "compat-corpus-v2-triad",
        "1.3.14",
        Some("v22.14.0"),
        "2026-08-17T00:00:00Z",
        "corpus",
    )
    .expect("build triad document");

    assert_eq!(document["corpus"]["lockstep_topology"], "triad");
    assert_eq!(
        document["corpus"]["reference_runtimes"],
        json!([
            {
                "runtime_id": "node",
                "runtime_name": "node",
                "version": "v22.14.0",
                "is_reference": true,
            },
            {
                "runtime_id": "bun",
                "runtime_name": "bun",
                "version": "1.3.14",
                "is_reference": true,
            }
        ])
    );
    assert_eq!(
        document["corpus"]["product_runtime"]["runtime_id"],
        "franken-engine-native"
    );
    assert_eq!(document["corpus"]["product_runtime"]["is_reference"], false);
    assert!(
        document["reproducibility"]["external_repro_command"]
            .as_str()
            .expect("repro command")
            .contains("--require-node-reference")
    );
}

#[test]
fn document_builder_ratchets_only_against_genuine_previous_runs() {
    // Prior artifact with AUTHORED provenance: not a valid ratchet floor.
    let authored_existing = json!({
        "corpus": {"provenance": "authored-fixture-expectations",
                    "franken_node_version": "0.1.0-dev", "corpus_version": "old"},
        "totals": {"overall_pass_rate_pct": 98.75},
        "proof_carrying_effects": {"schema_version": "franken-node/l1-proof-carrying-effects/v2"},
    });
    let outcomes = vec![outcome(
        "tc::fs::0001",
        "fs",
        "core",
        "critical",
        "pass",
        None,
    )];
    let doc = build_corpus_results_document(
        Some(&authored_existing),
        &outcomes,
        "v",
        "1.3.14",
        "2026-07-12T00:00:00Z",
        "corpus",
    )
    .expect("build");
    assert_eq!(doc["ci_gate"]["regression_detected"], false);
    assert!(doc["previous_release"]["note"].is_string());
    // Evidence carry-forward: the proof block survives the rewrite verbatim.
    assert_eq!(
        doc["proof_carrying_effects"]["schema_version"],
        "franken-node/l1-proof-carrying-effects/v2"
    );

    // Prior artifact with GENUINE provenance and a higher rate: regression.
    let genuine_existing = json!({
        "corpus": {"provenance": COMPATIBILITY_CORPUS_ONLINE_PROVENANCE,
                    "franken_node_version": "0.1.0-dev", "corpus_version": "prev"},
        "totals": {"overall_pass_rate_pct": 99.0},
    });
    let doc = build_corpus_results_document(
        Some(&genuine_existing),
        &outcomes,
        "v",
        "1.3.14",
        "2026-07-12T00:00:00Z",
        "corpus",
    )
    .expect("build");
    assert_eq!(doc["previous_release"]["overall_pass_rate_pct"], 99.0);
    assert_eq!(doc["previous_release"]["corpus_version"], "prev");
    // 100% >= 99% => no regression this way round.
    assert_eq!(doc["ci_gate"]["regression_detected"], false);

    let failing = vec![
        outcome("tc::fs::0001", "fs", "core", "critical", "pass", None),
        outcome("tc::fs::0002", "fs", "core", "critical", "fail", None),
    ];
    let doc = build_corpus_results_document(
        Some(&genuine_existing),
        &failing,
        "v",
        "1.3.14",
        "2026-07-12T00:00:00Z",
        "corpus",
    )
    .expect("build");
    // 50% < 99% previous genuine rate => regression detected and blocked.
    assert_eq!(doc["ci_gate"]["regression_detected"], true);
    assert_eq!(doc["ci_gate"]["release_blocked"], true);
}

#[test]
fn document_builder_preserves_stricter_floors_and_restores_charter_minimums() {
    let prior = json!({"thresholds": {
        "overall_pass_rate_min_pct": 50.0,
        "per_family_pass_rate_min_pct": 0.0,
        "band_pass_rate_min_pct": {"high-value": 98.0, "edge": 40.0},
    }});
    let cases = [outcome("tc::fs::0001", "fs", "core", "high", "pass", None)];
    let build = |prior: &serde_json::Value| {
        build_corpus_results_document(Some(prior), &cases, "v", "b", "t", "c")
    };
    let report = build(&prior).expect("valid historical thresholds");
    assert_eq!(
        report["thresholds"],
        json!({
            "overall_pass_rate_min_pct": 95.0,
            "per_family_pass_rate_min_pct": 80.0,
            "band_pass_rate_min_pct": {"core": 99.0, "edge": 90.0, "high-value": 98.0},
        })
    );
    assert_eq!(report["ci_gate"]["release_blocked"], true);
    let invalid = json!({"thresholds": {"band_pass_rate_min_pct": {"core": "99"}}});
    assert!(build(&invalid).unwrap_err().to_string().contains("core"));
}

#[test]
fn core_floor_uses_measured_counts_even_when_display_rounds_up_to_99_percent() {
    let mut cases = (0..999)
        .map(|index| {
            let status = if index < 989 { "pass" } else { "fail" };
            outcome(
                &format!("core-{index}"),
                "fs",
                "core",
                "high",
                status,
                Some("bd-a"),
            )
        })
        .collect::<Vec<_>>();
    cases.push(outcome("edge", "path", "edge", "low", "pass", None));
    cases.push(outcome(
        "high-value",
        "http",
        "high-value",
        "medium",
        "pass",
        None,
    ));
    let report = build_corpus_results_document(None, &cases, "v", "b", "t", "c").unwrap();
    assert_eq!(report["bands"][0]["band"], "core");
    assert_eq!(report["bands"][0]["pass_rate_pct"], 99.0);
    assert_eq!(report["ci_gate"]["threshold_met"], false);
    cases.push(outcome("core-extra", "fs", "core", "high", "pass", None));
    let boundary = build_corpus_results_document(None, &cases, "v", "b", "t", "c").unwrap();
    assert_eq!(boundary["ci_gate"]["threshold_met"], true);
}

#[test]
fn document_builder_refuses_empty_and_unknown_statuses() {
    let err = build_corpus_results_document(None, &[], "v", "b", "t", "c")
        .expect_err("empty outcomes must refuse");
    assert!(err.to_string().contains("zero outcomes"));

    let bad = vec![outcome("tc::x::0001", "fs", "core", "high", "skip", None)];
    let err = build_corpus_results_document(None, &bad, "v", "b", "t", "c")
        .expect_err("unknown status must refuse");
    assert!(err.to_string().contains("unexpected status"));
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn compat_corpus_run_preflights_template_collisions_before_bun() {
    use std::os::unix::fs::PermissionsExt;

    let work = tempfile::TempDir::new().expect("tempdir");
    let corpus_root = work.path().join("corpus");
    write_family(
        &corpus_root,
        "collision",
        "path",
        "bd-nc5b8",
        &[
            (
                "tc::path::safe-before-collision",
                "safe.mjs",
                "console.log('must-not-run');\n",
                "core",
                "critical",
            ),
            (
                "tc::path::template-collision",
                "franken_node.toml",
                "console.log('must-not-run');\n",
                "core",
                "critical",
            ),
        ],
    );

    let fake_bin = work.path().join("fake-bin");
    std::fs::create_dir_all(&fake_bin).expect("create fake bin");
    let fake_bun = fake_bin.join("bun");
    std::fs::write(
        &fake_bun,
        "#!/bin/sh\nprintf invoked > \"$BUN_MARKER\"\nexit 99\n",
    )
    .expect("write fake bun");
    let mut permissions = std::fs::metadata(&fake_bun)
        .expect("fake bun metadata")
        .permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&fake_bun, permissions).expect("make fake bun executable");
    let marker = work.path().join("bun-invoked");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "artifacts/corpus_results.json",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &fake_bin)
        .env("BUN_MARKER", &marker)
        .output()
        .expect("spawn collision preflight");
    assert!(!output.status.success(), "template collision must refuse");
    let diagnostic = format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        diagnostic.contains("would overwrite workspace template entry"),
        "unexpected collision diagnostic: {diagnostic}"
    );
    assert!(
        !marker.exists(),
        "Bun must not be invoked before all staging targets pass preflight"
    );
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn release_triad_fails_closed_when_node_is_missing() {
    let work = tempfile::TempDir::new().expect("tempdir");
    write_family(
        &work.path().join("corpus"),
        "path",
        "path",
        "bd-2djfa",
        &[(
            "tc::path::missing-node",
            "case.js",
            "console.log('must-not-run');\n",
            "core",
            "critical",
        )],
    );
    let fake_bin = work.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake bin");
    write_executable(
        &fake_bin.join("bun"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '1.3.14\\n'; exit 0; fi\nprintf invoked > \"$BUN_CASE_MARKER\"\nprintf 'must-not-run\\n'\n",
    );
    let marker = work.path().join("bun-case-invoked");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &fake_bin)
        .env("BUN_CASE_MARKER", &marker)
        .output()
        .expect("run missing-node triad");

    assert!(!output.status.success());
    let diagnostic = format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(diagnostic.contains("node is required for the corpus reference leg"));
    assert!(
        !marker.exists(),
        "no corpus case may execute without Node.js"
    );
    assert!(!work.path().join("results.json").exists());
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn release_triad_refuses_a_node_command_that_is_a_bun_shim() {
    let work = tempfile::TempDir::new().expect("tempdir");
    write_family(
        &work.path().join("corpus"),
        "path",
        "path",
        "bd-2djfa",
        &[(
            "tc::path::bun-shim",
            "case.js",
            "console.log('must-not-run');\n",
            "core",
            "critical",
        )],
    );
    let fake_bin = work.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake bin");
    write_executable(
        &fake_bin.join("bun"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '1.3.14\\n'; exit 0; fi\nprintf 'must-not-run\\n'\n",
    );
    write_executable(
        &fake_bin.join("node"),
        "#!/bin/sh\nif [ \"$1\" = \"-e\" ]; then printf 'node|object'; exit 0; fi\nif [ \"$1\" = \"--version\" ]; then printf 'v22.14.0\\n'; exit 0; fi\nprintf invoked > \"$NODE_CASE_MARKER\"\n",
    );
    let marker = work.path().join("node-case-invoked");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &fake_bin)
        .env("NODE_CASE_MARKER", &marker)
        .output()
        .expect("run Bun-shim triad");

    assert!(!output.status.success());
    let diagnostic = format!(
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(diagnostic.contains("Node.js identity probe failed"));
    assert!(diagnostic.contains("refusing a Bun shim or unknown executor"));
    assert!(
        !marker.exists(),
        "the shim must be refused before case execution"
    );
    assert!(!work.path().join("results.json").exists());
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn release_triad_records_node_only_divergence_as_a_measured_failure() {
    let work = tempfile::TempDir::new().expect("tempdir");
    write_family(
        &work.path().join("corpus"),
        "path",
        "path",
        "bd-2djfa",
        &[(
            "tc::path::node-only-divergence",
            "case.js",
            "console.log('common');\n",
            "core",
            "critical",
        )],
    );
    let fake_bin = work.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake bin");
    write_executable(
        &fake_bin.join("bun"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '1.3.14\\n'; exit 0; fi\nprintf 'common\\n'\n",
    );
    write_executable(
        &fake_bin.join("node"),
        "#!/bin/sh\nif [ \"$1\" = \"-e\" ]; then printf 'node|undefined'; exit 0; fi\nif [ \"$1\" = \"--version\" ]; then printf 'v22.14.0\\n'; exit 0; fi\nprintf 'node-only\\n'\n",
    );

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &fake_bin)
        .output()
        .expect("run Node-divergence triad");
    assert!(
        output.status.success(),
        "behavioral divergence must produce an honest artifact, not an infrastructure error: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let artifact: Value = serde_json::from_str(
        &std::fs::read_to_string(work.path().join("results.json")).expect("read triad artifact"),
    )
    .expect("parse triad artifact");
    assert_eq!(artifact["corpus"]["lockstep_topology"], "triad");
    assert_eq!(artifact["totals"]["failed_test_cases"], 1);
    assert_eq!(artifact["per_test_results"][0]["status"], "fail");
    let observations = artifact["per_test_results"][0]["runtime_observations"]
        .as_object()
        .expect("triad runtime observations");
    assert_eq!(
        observations.keys().map(String::as_str).collect::<Vec<_>>(),
        vec!["bun", "franken-engine-native", "node"]
    );
    assert_eq!(
        observations["bun"]["stdout_digest"],
        sha256_prefixed(b"common\n")
    );
    assert_eq!(observations["bun"]["stdout_bytes"], 7);
    assert_eq!(observations["bun"]["stderr_bytes"], 0);
    assert_eq!(observations["bun"]["exit_code"], 0);
    assert_eq!(observations["bun"]["termination_kind"], "exited");
    assert_eq!(observations["bun"]["timed_out"], false);
    assert!(observations["bun"]["elapsed_ms"].is_u64());
    assert_eq!(
        observations["node"]["stdout_digest"],
        sha256_prefixed(b"node-only\n")
    );
    assert_eq!(observations["node"]["stdout_bytes"], 10);
    validate_compatibility_corpus_runtime_observations(&artifact)
        .expect("triad observations must be bound");
    let serialized = serde_json::to_string(&artifact).expect("serialize triad artifact");
    assert!(!serialized.contains("node-only\\n"));
    assert!(!serialized.contains("common\\n"));
    assert_eq!(
        artifact["failing_tests_tracking"][0]["reason"],
        "lockstep divergence: node and bun reference legs disagree"
    );
}

#[cfg(all(feature = "engine", unix))]
#[test]
fn release_triad_passes_when_franken_matches_node_and_bun_disagrees() {
    let work = tempfile::TempDir::new().expect("tempdir");
    write_family(
        &work.path().join("corpus"),
        "path",
        "path",
        "bd-2djfa",
        &[(
            "tc::path::node-canonical-split",
            "case.js",
            "console.log('common');\n",
            "core",
            "critical",
        )],
    );
    let fake_bin = work.path().join("fake-bin");
    std::fs::create_dir(&fake_bin).expect("create fake bin");
    write_executable(
        &fake_bin.join("bun"),
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then printf '1.3.14\\n'; exit 0; fi\nprintf 'bun-only\\n'\n",
    );
    write_executable(
        &fake_bin.join("node"),
        "#!/bin/sh\nif [ \"$1\" = \"-e\" ]; then printf 'node|undefined'; exit 0; fi\nif [ \"$1\" = \"--version\" ]; then printf 'v22.14.0\\n'; exit 0; fi\nprintf 'common\\n'\n",
    );

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "results.json",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path())
        .env("PATH", &fake_bin)
        .output()
        .expect("run Node-canonical split triad");
    assert!(
        output.status.success(),
        "matching Node must produce an artifact: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let artifact: Value = serde_json::from_str(
        &std::fs::read_to_string(work.path().join("results.json")).expect("read split artifact"),
    )
    .expect("parse split artifact");
    assert_eq!(artifact["corpus"]["lockstep_topology"], "triad");
    assert_eq!(artifact["totals"]["passed_test_cases"], 1);
    assert_eq!(artifact["totals"]["failed_test_cases"], 0);
    assert_eq!(artifact["per_test_results"][0]["status"], "pass");
    assert_eq!(
        artifact["failing_tests_tracking"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(usize::MAX),
        0
    );
    let observations = artifact["per_test_results"][0]["runtime_observations"]
        .as_object()
        .expect("split runtime observations");
    assert_eq!(
        observations["node"]["stdout_digest"],
        observations["franken-engine-native"]["stdout_digest"]
    );
    assert_ne!(
        observations["bun"]["stdout_digest"],
        observations["node"]["stdout_digest"]
    );
    validate_compatibility_corpus_runtime_observations(&artifact)
        .expect("split observations must be bound");
}

/// Mock-free process-authority e2e: the corpus runner signs an exact
/// run-scoped policy, authenticates its same-executable child over the private
/// channel, and the native Bubblewrap worker re-verifies that authority before
/// executing the fixture.
#[cfg(all(feature = "engine", target_os = "linux"))]
#[test]
fn compat_corpus_run_authenticates_run_scoped_child_process_authority() {
    let configured_bun = std::env::var_os("FRANKEN_NODE_TEST_BUN_BIN");
    let bun_executable = configured_bun
        .as_ref()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("bun"));
    let bun_available = std::process::Command::new(&bun_executable)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !bun_available {
        eprintln!(
            "SKIP compat_corpus_run_authenticates_run_scoped_child_process_authority: \
             bun is not on PATH; the corpus reference leg requires it"
        );
        return;
    }
    if !Path::new("/usr/bin/bwrap").is_file() {
        eprintln!(
            "SKIP compat_corpus_run_authenticates_run_scoped_child_process_authority: \
             canonical /usr/bin/bwrap is unavailable"
        );
        return;
    }

    let work = tempfile::TempDir::new().expect("tempdir");
    let corpus_root = work.path().join("corpus");
    write_family(
        &corpus_root,
        "child_process",
        "child_process",
        "bd-91tpy",
        &[(
            "tc::child_process::authority-e2e",
            "spawn_sync_echo.js",
            "const cp=require('child_process');\
             const r=cp.spawnSync('echo',['authority-ok'],{encoding:'utf8'});\
             console.log(r.stdout.trim()+':'+r.status);\n",
            "core",
            "critical",
        )],
    );

    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"));
    command
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "artifacts/corpus_results.json",
            "--case-timeout-secs",
            "30",
            "--require-node-reference",
            "--json",
        ])
        .current_dir(work.path());
    if let Some(configured_bun) = configured_bun {
        let bun_directory = Path::new(&configured_bun)
            .parent()
            .expect("configured Bun binary has a parent directory");
        let inherited_path = std::env::var_os("PATH").unwrap_or_default();
        let mut launch_path = vec![bun_directory.to_path_buf()];
        launch_path.extend(std::env::split_paths(&inherited_path));
        command.env(
            "PATH",
            std::env::join_paths(launch_path).expect("compose product launch PATH"),
        );
    }
    let output = command
        .output()
        .expect("spawn authenticated child-process corpus run");
    assert!(
        output.status.success(),
        "authenticated child-process corpus run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let artifact: Value = serde_json::from_str(
        &std::fs::read_to_string(work.path().join("artifacts/corpus_results.json"))
            .expect("read child-process artifact"),
    )
    .expect("parse child-process artifact");
    assert_eq!(artifact["totals"]["total_test_cases"], 1);
    assert_eq!(
        artifact["totals"]["passed_test_cases"],
        1,
        "child-process case did not pass: artifact={} stdout={} stderr={}",
        artifact,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        artifact["per_test_results"][0]["test_id"],
        "tc::child_process::authority-e2e"
    );
    assert_eq!(artifact["per_test_results"][0]["status"], "pass");
    let observations = &artifact["per_test_results"][0]["runtime_observations"];
    let expected = b"authority-ok:0\n";
    for runtime in ["node", "bun", "franken-engine-native"] {
        let leg = &observations[runtime];
        assert_eq!(leg["exit_code"], 0, "{runtime} failed");
        assert_eq!(leg["termination_kind"], "exited", "{runtime}");
        assert_eq!(leg["timed_out"], false, "{runtime}");
        assert_eq!(leg["stdout_truncated"], false, "{runtime}");
        assert_eq!(leg["stderr_truncated"], false, "{runtime}");
        assert_eq!(leg["stdout_bytes"], expected.len(), "{runtime}");
        assert_eq!(leg["stdout_digest"], sha256_prefixed(expected), "{runtime}");
        assert_eq!(leg["stderr_bytes"], 0, "{runtime}");
        assert_eq!(leg["stderr_digest"], sha256_prefixed(b""), "{runtime}");
    }
}

/// Mock-free e2e: the real binary runs a tiny corpus across bun and the
/// native engine and emits a genuine, digest-bound artifact.
#[cfg(all(feature = "engine", unix))]
#[test]
fn compat_corpus_run_cli_emits_genuine_digest_bound_artifact() {
    let bun_available = std::process::Command::new("bun")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !bun_available {
        eprintln!(
            "SKIP compat_corpus_run_cli_emits_genuine_digest_bound_artifact: \
             bun is not on PATH; the corpus reference leg requires it"
        );
        return;
    }

    let work = tempfile::TempDir::new().expect("tempdir");
    let corpus_root = work.path().join("corpus");
    write_family(
        &corpus_root,
        "path",
        "path",
        "bd-e2e-corpus",
        &[
            (
                "tc::path::0001",
                "pure_compute.js",
                "const xs=[];for(let i=1;i<=3;i++)xs.push(i*i);console.log('r:'+xs.join(','));\n",
                "core",
                "critical",
            ),
            (
                "tc::path::0002",
                "runtime_fingerprint.js",
                "console.log(typeof Bun);\n",
                "core",
                "high",
            ),
            (
                "tc::path::0003",
                "relative_support_import.mjs",
                "import { message } from './_support.mjs'; console.log(message);\n",
                "core",
                "critical",
            ),
            (
                "tc::path::0004",
                "nested/relative_support_import.mjs",
                "import { message } from '../_support.mjs'; console.log(message);\n",
                "core",
                "critical",
            ),
            (
                "tc::path::0005",
                "nested/local_support_import.mjs",
                "import { localMessage } from './_local.mjs'; console.log(localMessage);\n",
                "core",
                "critical",
            ),
            (
                "tc::path::0006",
                "nested/deep/parent_support_import.mjs",
                "import { localMessage } from '../_local.mjs'; console.log(localMessage);\n",
                "core",
                "critical",
            ),
        ],
    );
    std::fs::write(
        corpus_root.join("path/_support.mjs"),
        "export const message = 'support-ok';\n",
    )
    .expect("write staged support module");
    std::fs::write(
        corpus_root.join("path/nested/_local.mjs"),
        "export const localMessage = 'local-support-ok';\n",
    )
    .expect("write nested staged support module");

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--out",
            "artifacts/corpus_results.json",
            "--json",
        ])
        .current_dir(work.path())
        .output()
        .expect("spawn compat-corpus-run");
    assert!(
        output.status.success(),
        "compat-corpus-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let summary: Value = serde_json::from_slice(&output.stdout)
        .expect("compat-corpus-run --json stdout must be JSON");
    assert_eq!(
        summary["schema_version"],
        "franken-node/ops-compat-corpus-run-cli/v1"
    );
    assert_eq!(summary["command"], "ops.compat-corpus-run");
    assert_eq!(
        summary["out"], "artifacts/corpus_results.json",
        "stdout envelope must point at --out rather than pretending to be the artifact"
    );

    let artifact: Value = serde_json::from_str(
        &std::fs::read_to_string(work.path().join("artifacts/corpus_results.json"))
            .expect("read artifact"),
    )
    .expect("parse artifact");

    assert_eq!(
        artifact["corpus"]["provenance"],
        COMPATIBILITY_CORPUS_ONLINE_PROVENANCE
    );
    assert_eq!(artifact["totals"]["total_test_cases"], 6);
    assert_eq!(artifact["totals"]["errored_test_cases"], 0);

    // The digest must recompute from the emitted rows (the same check the
    // close-condition L1 leg and the Python gate perform).
    let rows = artifact["per_test_results"]
        .as_array()
        .expect("rows")
        .clone();
    let recomputed = compute_compatibility_corpus_result_digest(&rows);
    assert_eq!(
        artifact["corpus"]["result_digest"].as_str(),
        Some(recomputed.as_str())
    );

    // Genuinely measured statuses: the pure-compute case agrees across
    // runtimes; the deliberate reference-runtime fingerprint differs and
    // must be a measured fail bound to the family's investigation bead.
    let status_of = |id: &str| {
        rows.iter()
            .find(|row| row["test_id"] == id)
            .map(|row| row["status"].as_str().expect("status").to_string())
            .expect("row present")
    };
    assert_eq!(status_of("tc::path::0001"), "pass");
    assert_eq!(status_of("tc::path::0002"), "fail");
    assert_eq!(status_of("tc::path::0003"), "pass");
    assert_eq!(status_of("tc::path::0004"), "pass");
    assert_eq!(status_of("tc::path::0005"), "pass");
    assert_eq!(status_of("tc::path::0006"), "pass");
    let tracking = artifact["failing_tests_tracking"]
        .as_array()
        .expect("tracking");
    assert!(
        tracking
            .iter()
            .any(|entry| entry["test_id"] == "tc::path::0002"
                && entry["investigation_bead_id"] == "bd-e2e-corpus"),
        "failing case must be tracked against the family bead: {tracking:?}"
    );

    // Honest gate state for an 83.33% run: blocked, no fabricated pass.
    assert_eq!(artifact["ci_gate"]["threshold_met"], false);
    assert_eq!(artifact["ci_gate"]["release_blocked"], true);

    // bd-reality-20260923-26n9r.12 d3: the artifact names the exact build
    // that produced it and the host conditions it ran under.
    let provenance = &artifact["run_provenance"];
    let binary = std::fs::read(env!("CARGO_BIN_EXE_franken-node")).expect("read binary");
    assert_eq!(
        provenance["binary_sha256"].as_str(),
        Some(sha256_prefixed(&binary).as_str()),
        "{provenance}"
    );
    assert_eq!(provenance["policy_mode"], "legacy-risky");
    assert_eq!(provenance["host"]["os"], std::env::consts::OS);
    assert!(provenance["host"]["available_parallelism"].as_u64() >= Some(1));
    assert!(
        provenance["source_revision_note"].is_string(),
        "{provenance}"
    );
}

#[test]
fn compat_corpus_run_json_fails_closed_when_corpus_root_flag_missing() {
    let work = tempfile::TempDir::new().expect("tempdir");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args(["ops", "compat-corpus-run", "--json"])
        .current_dir(work.path())
        .output()
        .expect("spawn compat-corpus-run missing --corpus-root");
    assert!(
        !output.status.success(),
        "ops compat-corpus-run --json should fail when --corpus-root is omitted"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "missing --corpus-root --json must be JSON, not a clap usage dump ({err}):\n{stdout}"
        )
    });
    assert_eq!(payload["schema_version"], "franken-node/ops-error-cli/v1");
    assert_eq!(payload["command"], "ops.compat-corpus-run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--corpus-root"),
        "missing --corpus-root --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided"),
        "--json must not append a human clap line after the JSON report: {stderr}"
    );
}

#[test]
fn compat_corpus_run_json_fails_closed_when_out_flag_missing() {
    let work = tempfile::TempDir::new().expect("tempdir");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_franken-node"))
        .args([
            "ops",
            "compat-corpus-run",
            "--corpus-root",
            "corpus",
            "--json",
        ])
        .current_dir(work.path())
        .output()
        .expect("spawn compat-corpus-run missing --out");
    assert!(
        !output.status.success(),
        "ops compat-corpus-run --json should fail when --out is omitted"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let payload: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!("missing --out --json must be JSON, not a clap usage dump ({err}):\n{stdout}")
    });
    assert_eq!(payload["schema_version"], "franken-node/ops-error-cli/v1");
    assert_eq!(payload["command"], "ops.compat-corpus-run");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--out"),
        "missing --out --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided"),
        "--json must not append a human clap line after the JSON report: {stderr}"
    );
}
