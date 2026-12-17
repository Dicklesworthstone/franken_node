//! End-to-end regression test for `franken-node init` first-run bootstrap.
//!
//! Before the bridge-plan fix at `config.rs::Config::resolve_with_bootstrap`,
//! running `franken-node init` on a directory with no existing
//! `franken_node.toml` failed fail-closed with:
//!
//!     config validation failed: trust.registry_signing_key must be configured
//!
//! followed (once the operator hand-crafted a partial config) by:
//!
//!     config validation failed: security.authorized_api_keys must be explicitly configured
//!
//! Both are fail-closed security boundaries that `init` is meant to *populate*,
//! not depend on. The reality-check skill flagged this as the single most
//! visible operator-on-ramp bug. This integration test pins the fixed
//! behavior: `init` succeeds on an empty directory, writes a complete
//! `franken_node.toml` with synthesized values, and the resulting config
//! passes `Config::resolve` on the next invocation (no second-run regression).
//!
//! Additionally, this file asserts that the trust-card registry written by
//! init is HMAC-signed with the config's signing key (not the in-crate
//! `DEFAULT_REGISTRY_KEY` placeholder) so subsequent `trust list` / `trust
//! card` calls can re-validate it cleanly. See `main.rs::bootstrap_state_directory`
//! for the corresponding production-code change.

use std::process::Command;
use tempfile::TempDir;

/// Every case requires the actual binary selected by Cargo for this target.
fn franken_node_binary() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_BIN_EXE_franken-node"))
}

#[cfg(unix)]
fn init_with_public_umask(
    root: &std::path::Path,
    home: &std::path::Path,
    flags: &[&str],
) -> std::process::Output {
    Command::new("/bin/sh")
        .args(["-c", "umask 022; exec \"$@\"", "init-permissions"])
        .arg(franken_node_binary())
        .args([
            "init",
            "--profile",
            "balanced",
            "--no-state",
            "--out-dir",
            ".",
        ])
        .args(flags)
        .current_dir(root)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home)
        .output()
        .expect("execute the actual init with a child-only umask")
}

#[cfg(unix)]
#[test]
fn init_config_and_backups_stay_private_across_all_write_policies() {
    use std::os::unix::fs::PermissionsExt as _;

    let project = TempDir::new().expect("private project");
    let home = TempDir::new().expect("isolated home");
    let root = project.path();
    let config = root.join("franken_node.toml");
    let examples = root.join("franken_node.profile_examples.toml");
    let mut modes = Vec::new();
    let initial = init_with_public_umask(root, home.path(), &[]);
    assert!(initial.status.success(), "{initial:?}");
    let original = std::fs::read(&config).expect("generated credential config");
    let parsed: toml::Value = toml::from_str(std::str::from_utf8(&original).unwrap()).unwrap();
    assert!(
        !parsed["trust"]["registry_signing_key"]
            .as_str()
            .unwrap()
            .is_empty()
    );
    assert!(
        !parsed["security"]["authorized_api_keys"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for path in [&config, &examples] {
        modes.push(std::fs::metadata(path).unwrap().permissions().mode() & 0o777);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let overwritten = init_with_public_umask(root, home.path(), &["--overwrite"]);
    assert!(overwritten.status.success(), "{overwritten:?}");
    assert!(
        std::fs::read(&config).unwrap() == original,
        "overwrite changed configured key values"
    );
    for path in [&config, &examples] {
        modes.push(std::fs::metadata(path).unwrap().permissions().mode() & 0o777);
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let backed_up = init_with_public_umask(root, home.path(), &["--backup-existing"]);
    assert!(backed_up.status.success(), "{backed_up:?}");
    assert!(
        std::fs::read(&config).unwrap() == original,
        "backup overwrite changed configured key values"
    );
    let backups: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .contains(".bak.")
        })
        .collect();
    assert_eq!(
        backups.len(),
        2,
        "config and profile backups must both be retained"
    );
    let config_backup = backups
        .iter()
        .find(|path| {
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("franken_node.toml.bak.")
        })
        .expect("credential config backup");
    assert!(
        std::fs::read(config_backup).unwrap() == original,
        "backup did not preserve configured values"
    );
    for path in [&config, &examples].into_iter().chain(backups.iter()) {
        modes.push(std::fs::metadata(path).unwrap().permissions().mode() & 0o777);
    }
    assert_eq!(modes.len(), 8);
    assert!(
        modes.iter().all(|mode| *mode == 0o600),
        "init exposed config or backup permissions: {modes:?}"
    );
}

#[cfg(unix)]
#[test]
fn init_refuses_dangling_generated_file_links_and_overwrites_only_the_link() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::fs::symlink;

    for (name, other) in [
        ("franken_node.toml", "franken_node.profile_examples.toml"),
        ("franken_node.profile_examples.toml", "franken_node.toml"),
    ] {
        let project = TempDir::new().expect("private project");
        let home = TempDir::new().expect("isolated home");
        let outside = TempDir::new().expect("private outside directory");
        let target = outside.path().join("must-not-create-config.toml");
        let link = project.path().join(name);
        symlink(&target, &link).unwrap();
        let output = init_with_public_umask(project.path(), home.path(), &[]);
        assert!(
            !output.status.success(),
            "init must refuse an occupied symlink path: {name}"
        );
        assert!(
            !target.exists(),
            "init wrote outside the requested project: {name}"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !project.path().join(other).exists(),
            "init created the other generated file before refusing {name}"
        );

        let replacement = init_with_public_umask(project.path(), home.path(), &["--overwrite"]);
        assert!(replacement.status.success(), "{replacement:?}");
        assert!(
            !target.exists(),
            "explicit overwrite followed the symlink target: {name}"
        );
        let metadata = std::fs::symlink_metadata(&link).unwrap();
        assert!(metadata.is_file(), "overwrite must replace the link itself");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn init_succeeds_on_empty_directory_and_synthesizes_security_defaults() {
    let bin = franken_node_binary();

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Sanity check: there is NO franken_node.toml in this directory yet.
    assert!(
        !root.join("franken_node.toml").exists(),
        "tempdir should start without a config file"
    );

    let output = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke init");

    assert!(
        output.status.success(),
        "init must succeed on a fresh empty directory (this is the bootstrap surface!) \
         exit={} stderr=\n{}\nstdout=\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout),
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("init --json must produce parseable JSON on stdout");
    assert_eq!(report["schema_version"], "franken-node/init-cli/v1");
    assert_eq!(report["command"], "init");

    // The synthesized values must be reported back to the operator so they
    // know what just landed in the config file.
    let synthesis = &report["bootstrap_synthesis"];
    assert!(
        synthesis["registry_signing_key_generated"]
            .as_bool()
            .unwrap_or(false),
        "init should have synthesized trust.registry_signing_key on first run; \
         got bootstrap_synthesis={synthesis}"
    );
    let api_keys = synthesis["authorized_api_keys_generated"]
        .as_array()
        .expect("authorized_api_keys_generated must be an array");
    assert!(
        !api_keys.is_empty(),
        "init should have synthesized at least one authorized_api_key; \
         got {synthesis}"
    );

    // The written config must contain the synthesized values verbatim so
    // subsequent `Config::resolve` calls see them.
    let toml_path = root.join("franken_node.toml");
    assert!(toml_path.is_file(), "franken_node.toml should now exist");
    let toml_body = std::fs::read_to_string(&toml_path).expect("read franken_node.toml");
    assert!(
        toml_body.contains("registry_signing_key"),
        "written config must carry the synthesized registry_signing_key"
    );
    assert!(
        toml_body.contains("authorized_api_keys"),
        "written config must carry the synthesized authorized_api_keys"
    );

    // The state subtree must exist with the trust-card registry primed in its
    // durable frankensqlite store (the legacy JSON pair is no longer written).
    assert!(
        root.join(".franken-node/state/trust-card-registry.v1.db")
            .is_file(),
        "init must create the durable trust-card registry store under state/"
    );
    assert!(
        root.join(".franken-node/.gitignore").is_file(),
        "init must create a .gitignore that excludes keys/ and execution-receipts/"
    );
}

#[cfg(unix)]
#[test]
fn init_backup_rejects_fifo_sources_without_blocking() {
    use std::os::unix::fs::FileTypeExt as _;

    let seed = TempDir::new().expect("bootstrap seed");
    let home = TempDir::new().expect("isolated home");
    let initial = init_with_public_umask(seed.path(), home.path(), &[]);
    assert!(initial.status.success(), "{initial:?}");
    for (name, other) in [
        ("franken_node.toml", "franken_node.profile_examples.toml"),
        ("franken_node.profile_examples.toml", "franken_node.toml"),
    ] {
        let project = TempDir::new().expect("private FIFO project");
        let mut preserved = b"# Keep this operator comment on refusal.\n".to_vec();
        preserved.extend(std::fs::read(seed.path().join(other)).unwrap());
        std::fs::write(project.path().join(other), &preserved).unwrap();
        let fifo = project.path().join(name);
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .expect("create an actual FIFO without a writer");

        let mut command = assert_cmd::Command::new(franken_node_binary());
        command
            .current_dir(project.path())
            .env_clear()
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .args([
                "init",
                "--profile",
                "balanced",
                "--no-state",
                "--out-dir",
                ".",
                "--backup-existing",
            ])
            .timeout(std::time::Duration::from_secs(3));
        // A killed timeout has no exit code and cannot satisfy this assertion.
        let assertion = command.assert().code(1);
        let error = String::from_utf8_lossy(&assertion.get_output().stderr);
        assert!(error.contains("regular file"), "{name}: {error}");
        assert!(
            std::fs::symlink_metadata(&fifo)
                .unwrap()
                .file_type()
                .is_fifo()
        );
        assert_eq!(
            std::fs::read(project.path().join(other)).unwrap(),
            preserved,
            "refusing {name} changed the other generated file"
        );
        assert_eq!(
            std::fs::read_dir(project.path()).unwrap().count(),
            2,
            "refusing {name} must not publish any backup or staging file"
        );
    }
}

#[cfg(unix)]
#[test]
fn init_backup_rejects_symlink_sources_without_modifying_targets() {
    use std::os::unix::fs::symlink;

    let seed = TempDir::new().expect("bootstrap seed");
    let home = TempDir::new().expect("isolated home");
    let initial = init_with_public_umask(seed.path(), home.path(), &[]);
    assert!(initial.status.success(), "{initial:?}");
    for (name, other) in [
        ("franken_node.toml", "franken_node.profile_examples.toml"),
        ("franken_node.profile_examples.toml", "franken_node.toml"),
    ] {
        let project = TempDir::new().expect("private symlink project");
        let outside = TempDir::new().expect("outside backup target");
        let original = std::fs::read(seed.path().join(name)).unwrap();
        let target = outside.path().join(name);
        std::fs::write(&target, &original).unwrap();
        let link = project.path().join(name);
        symlink(&target, &link).unwrap();
        let mut preserved = b"# Keep this operator comment on refusal.\n".to_vec();
        preserved.extend(std::fs::read(seed.path().join(other)).unwrap());
        std::fs::write(project.path().join(other), &preserved).unwrap();

        let mut command = assert_cmd::Command::new(franken_node_binary());
        command
            .current_dir(project.path())
            .env_clear()
            .env("HOME", home.path())
            .env("USERPROFILE", home.path())
            .env("XDG_CONFIG_HOME", home.path())
            .args([
                "init",
                "--profile",
                "balanced",
                "--no-state",
                "--out-dir",
                ".",
                "--backup-existing",
                "--json",
            ])
            .timeout(std::time::Duration::from_secs(3));
        let assertion = command.assert().code(1);
        let error: serde_json::Value =
            serde_json::from_slice(&assertion.get_output().stdout).expect("JSON init refusal");
        assert_eq!(error["schema_version"], "franken-node/init-error-cli/v1");
        assert_eq!(error["ok"], false);
        assert!(
            error["error"].as_str().unwrap().contains("regular file"),
            "{name}: {error}"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read(target).unwrap(), original);
        assert_eq!(
            std::fs::read(project.path().join(other)).unwrap(),
            preserved
        );
        assert_eq!(std::fs::read_dir(project.path()).unwrap().count(), 2);
    }
}

#[test]
fn init_is_idempotent_with_overwrite_preserving_signing_key() {
    let bin = franken_node_binary();

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // First init.
    let first = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke init #1");
    assert!(first.status.success(), "first init must succeed");
    let toml_body_first = std::fs::read_to_string(root.join("franken_node.toml"))
        .expect("read first franken_node.toml");

    // Second init with --overwrite must succeed AND must PRESERVE the
    // already-synthesized registry signing key. Synthesis only fires when
    // the field is `None`; the second pass loads the existing config (which
    // now has the key from run #1) and re-serializes it. This is the
    // security-correct behavior: regenerating the key on every init would
    // invalidate every trust card / receipt / bundle signed under the prior
    // key, silently breaking the operator's evidence chain.
    let second = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--overwrite",
            "--json",
        ])
        .current_dir(root)
        .output()
        .expect("invoke init #2");
    assert!(
        second.status.success(),
        "second init --overwrite must succeed; exit={} stderr=\n{}",
        second.status,
        String::from_utf8_lossy(&second.stderr),
    );
    let toml_body_second = std::fs::read_to_string(root.join("franken_node.toml"))
        .expect("read second franken_node.toml");

    assert_eq!(
        toml_body_first, toml_body_second,
        "second init --overwrite should be a no-op on the config (preserving \
         the synthesized signing key); regenerating would invalidate prior \
         trust artifacts signed under the previous key"
    );

    // Also confirm that the second run's JSON report shows synthesis DID
    // NOT fire (the key was already present in the loaded config).
    let report: serde_json::Value = serde_json::from_slice(&second.stdout)
        .expect("init --json must produce parseable JSON on stdout");
    let synthesis = &report["bootstrap_synthesis"];
    assert!(
        !synthesis["registry_signing_key_generated"]
            .as_bool()
            .unwrap_or(true),
        "second init must NOT synthesize a new signing key when one already \
         exists in the loaded config; got bootstrap_synthesis={synthesis}"
    );
}

#[test]
fn config_resolved_from_init_output_is_valid_for_subsequent_commands() {
    let bin = franken_node_binary();

    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    // Bootstrap with init.
    let init = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", "."])
        .current_dir(root)
        .output()
        .expect("invoke init");
    assert!(
        init.status.success(),
        "init must succeed before round-trip check: stderr=\n{}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Doctor reads the just-written config; if init's TOML couldn't be
    // parsed back by `Config::resolve`, this fails with a TOML parse error
    // (this was the `[security.network_policy]` round-trip bug the bridge
    // plan fixed in `SecurityOverrides`).
    let doctor = Command::new(&bin)
        .args(["doctor", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke doctor");
    assert!(
        doctor.status.success(),
        "doctor must accept the config init just wrote; exit={} stderr=\n{}",
        doctor.status,
        String::from_utf8_lossy(&doctor.stderr),
    );

    // trust list must succeed on the empty registry init created — this is
    // the high-water signature regression: pre-fix, init wrote the registry
    // with DEFAULT_REGISTRY_KEY while trust list re-validated with the
    // operator's key.
    let trust_list = Command::new(&bin)
        .args(["trust", "list"])
        .current_dir(root)
        .output()
        .expect("invoke trust list");
    assert!(
        trust_list.status.success(),
        "trust list must succeed on the post-init empty registry; exit={} stderr=\n{}",
        trust_list.status,
        String::from_utf8_lossy(&trust_list.stderr),
    );
}

/// The README's Quick Example bootstraps with a bare `init --profile
/// balanced`. That used to sign the new trust-card registry with a freshly
/// synthesized key and then only PRINT the config holding it, so the next
/// command failed with `trust.registry_signing_key must be configured` and
/// the signing key sat in terminal scrollback.
#[test]
fn init_without_out_dir_persists_config_beside_the_state_it_signed() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let init = Command::new(&bin)
        .args(["init", "--profile", "balanced"])
        .current_dir(root)
        .output()
        .expect("invoke bare init");
    assert!(
        init.status.success(),
        "bare init must succeed: stderr=\n{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let stdout = String::from_utf8_lossy(&init.stdout);
    assert!(
        !stdout.contains("registry_signing_key"),
        "bare init must not print the signing key to stdout: {stdout}"
    );
    let written = std::fs::read_to_string(root.join("franken_node.toml"))
        .expect("bare init writes franken_node.toml beside .franken-node/");
    assert!(written.contains("registry_signing_key"), "{written}");
    assert!(root.join(".franken-node/state").is_dir());

    let trust_list = Command::new(&bin)
        .args(["trust", "list", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke trust list");
    assert!(
        trust_list.status.success(),
        "trust list must open the registry bare init signed; exit={} stdout=\n{}\nstderr=\n{}",
        trust_list.status,
        String::from_utf8_lossy(&trust_list.stdout),
        String::from_utf8_lossy(&trust_list.stderr),
    );
    let trust_list_json: serde_json::Value =
        serde_json::from_slice(&trust_list.stdout).expect("trust list --json must emit valid JSON");
    assert_eq!(
        trust_list_json["schema_version"], "franken-node/trust-list-cli/v1",
        "empty trust list --json must emit a versioned envelope, not a bare []"
    );
    assert_eq!(trust_list_json["command"], "trust.list");
    assert_eq!(trust_list_json["count"], 0);
    assert_eq!(trust_list_json["cards"], serde_json::json!([]));
}

/// `--no-state` creates no keyed state, so without `--out-dir` it stays a
/// preview: the resolved config goes to stdout and nothing is written.
#[test]
fn init_no_state_without_out_dir_prints_config_and_writes_nothing() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();

    let init = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--no-state"])
        .current_dir(root)
        .output()
        .expect("invoke init --no-state");
    assert!(
        init.status.success(),
        "init --no-state must succeed: stderr=\n{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(String::from_utf8_lossy(&init.stdout).contains("[trust]"));
    let entries = std::fs::read_dir(root)
        .expect("read tempdir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect::<Vec<_>>();
    assert!(
        entries.is_empty(),
        "init --no-state without --out-dir must not write files: {entries:?}"
    );
}

fn assert_init_json_error(output: &std::process::Output, error_needle: &str) {
    assert!(
        !output.status.success(),
        "init --json should fail closed; stderr=\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("init --json failure stdout must be JSON");
    assert_eq!(payload["schema_version"], "franken-node/init-error-cli/v1");
    assert_eq!(payload["command"], "init");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains(error_needle),
        "init --json error must name the failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: "),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn init_scan_no_state_json_fails_closed() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let output = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--scan",
            "--no-state",
            "--json",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("invoke init --scan --no-state --json");
    assert_init_json_error(
        &output,
        "`init --scan` requires state bootstrapping; remove `--no-state`",
    );
}

#[test]
fn init_existing_files_json_fails_closed_without_overwrite() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let first = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("invoke first init");
    assert!(first.status.success(), "first init must succeed");

    let second = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
        .current_dir(tmp.path())
        .output()
        .expect("invoke second init without overwrite");
    assert_init_json_error(&second, "init target already contains generated files");
}

#[test]
fn init_overwrite_and_backup_json_fails_closed() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let output = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--overwrite",
            "--backup-existing",
            "--json",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("invoke init --overwrite --backup-existing --json");
    assert_init_json_error(
        &output,
        "--overwrite and --backup-existing are mutually exclusive",
    );
}

fn init_file_action(report: &serde_json::Value, path_suffix: &str) -> String {
    report["file_actions"]
        .as_array()
        .expect("init file_actions")
        .iter()
        .find(|action| {
            action["path"]
                .as_str()
                .is_some_and(|path| path.ends_with(path_suffix))
        })
        .and_then(|action| action["action"].as_str())
        .unwrap_or_else(|| panic!("no init file action for {path_suffix}: {report}"))
        .to_string()
}

/// bd-reality-20260923-26n9r.11: `init` provisions the RemoteCap signing key
/// and a trust-scan egress token scoped to the public metadata endpoints, so
/// `trust scan --deep/--audit` and `trust sync` work without env setup.
#[test]
fn init_provisions_trust_scan_remotecap_key_and_scoped_token() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let run = |args: &[&str]| {
        Command::new(&bin)
            .args(args)
            .env_remove("FRANKEN_NODE_REMOTECAP_KEY")
            .env_remove("FRANKEN_NODE_TRUST_SCAN_REMOTECAP_TOKEN")
            .current_dir(root)
            .output()
            .expect("invoke franken-node")
    };
    let init = |args: &[&str]| {
        let output = run(args);
        assert!(
            output.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("init --json")
    };
    let key_suffix = ".franken-node/keys/remotecap-signing.key";
    let token_suffix = ".franken-node/remotecap/trust-scan-token.json";
    let receipt_key_suffix = ".franken-node/keys/receipt-signing.key";

    let first = init(&["init", "--profile", "balanced", "--out-dir", ".", "--json"]);
    assert_eq!(init_file_action(&first, key_suffix), "created");
    assert_eq!(init_file_action(&first, token_suffix), "created");
    assert_eq!(init_file_action(&first, receipt_key_suffix), "created");
    for suffix in [key_suffix, receipt_key_suffix] {
        let key = std::fs::read_to_string(root.join(suffix)).expect("read signing key");
        assert_eq!(key.len(), 64, "{suffix}: 32 random bytes, hex encoded");
        assert!(key.bytes().all(|byte| byte.is_ascii_hexdigit()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for suffix in [key_suffix, token_suffix, receipt_key_suffix] {
            let mode = std::fs::metadata(root.join(suffix))
                .expect("stat provisioned file")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{suffix} must be private");
        }
    }
    let gitignore =
        std::fs::read_to_string(root.join(".franken-node/.gitignore")).expect("read .gitignore");
    assert!(gitignore.contains("remotecap/trust-scan-token.json"));

    // The token verifies under the provisioned key for the metadata hosts and
    // for nothing else.
    let verify = |endpoint: &str| {
        run(&[
            "remotecap",
            "verify",
            "--token-file",
            token_suffix,
            "--operation",
            "network_egress",
            "--endpoint",
            endpoint,
            "--json",
        ])
    };
    for endpoint in [
        "https://registry.npmjs.org/lodash",
        "https://api.deps.dev/v3alpha/systems/npm/packages/lodash",
        "https://api.osv.dev/v1/query",
    ] {
        let output = verify(endpoint);
        assert!(
            output.status.success(),
            "{endpoint}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(
        !verify("https://evil.example/exfil").status.success(),
        "the default token must not authorize other hosts"
    );

    // A second init keeps both.
    let token_before = std::fs::read(root.join(token_suffix)).expect("read token");
    let envelope: serde_json::Value = serde_json::from_slice(&token_before).expect("token JSON");
    let signature = envelope["token"]["signature"].as_str().expect("signature");
    assert_eq!(signature.len(), 128);
    assert!(
        signature
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    let second = init(&[
        "init",
        "--profile",
        "balanced",
        "--out-dir",
        ".",
        "--overwrite",
        "--json",
    ]);
    assert_eq!(init_file_action(&second, key_suffix), "skipped_existing");
    assert_eq!(init_file_action(&second, token_suffix), "skipped_existing");
    assert_eq!(
        init_file_action(&second, receipt_key_suffix),
        "skipped_existing"
    );
    assert_eq!(
        std::fs::read(root.join(token_suffix)).expect("reread token"),
        token_before
    );

    // Receipt export now finds and parses the provisioned default key: the
    // close-condition command gets past key loading and fails later, on the
    // oracle inputs this bare workspace does not have.
    let close_condition = run(&["doctor", "close-condition", "--json"]);
    assert!(!close_condition.status.success());
    let stdout = String::from_utf8_lossy(&close_condition.stdout);
    assert!(
        !stdout.contains("no signing key was configured") && !stdout.contains("failed decoding"),
        "the init-provisioned receipt key must be found and parsed: {stdout}"
    );
    assert!(
        stdout.contains("failed generating close-condition receipt"),
        "{stdout}"
    );
}

/// bd-reality-20260923-26n9r.17: an unknown key under
/// `[security.network_policy]` (for example a `mode = "enforced"` line an
/// operator believes switches enforcement on) is rejected instead of being
/// silently ignored.
#[test]
fn unknown_network_policy_key_is_rejected_not_ignored() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    let init = Command::new(&bin)
        .args(["init", "--profile", "balanced", "--out-dir", ".", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke init");
    assert!(init.status.success(), "init must succeed");

    let config_path = root.join("franken_node.toml");
    let config = std::fs::read_to_string(&config_path).expect("read config");
    assert!(config.contains("[security.network_policy]\n"), "{config}");
    std::fs::write(
        &config_path,
        config.replacen(
            "[security.network_policy]\n",
            "[security.network_policy]\nmode = \"enforced\"\n",
            1,
        ),
    )
    .expect("write config with unknown key");

    let doctor = Command::new(&bin)
        .args(["doctor", "--json"])
        .current_dir(root)
        .output()
        .expect("invoke doctor");
    assert_eq!(doctor.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        stdout.contains("unknown field `mode`"),
        "the unknown key must be named: {stdout}"
    );
}

fn parse_stderr_jsonl(stderr: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .collect()
}

/// bd-34d5: `init` deterministically detects all 5 standard project archetypes
/// (Express API, React SPA, CLI Tool, Monorepo, Serverless) plus Generic
/// Node.js and Unclassified fallbacks, reports actionable next-step commands,
/// and emits structured FMP-002 / FMP-004 pathway telemetry under
/// `--structured-logs-jsonl`.
#[test]
fn init_detects_all_five_project_archetypes_and_emits_fmp_telemetry() {
    let bin = franken_node_binary();

    struct Case<'a> {
        name: &'a str,
        files: &'a [(&'a str, &'a str)],
        expected_id: &'a str,
        expected_slug: &'a str,
        expected_label: &'a str,
        expected_signal: &'a str,
        expected_cmd_contains: Option<&'a str>,
    }

    let cases = [
        Case {
            name: "express_api",
            files: &[
                (
                    "package.json",
                    r#"{"name":"api","main":"server.js","dependencies":{"express":"^4.21.0"}}"#,
                ),
                ("server.js", "console.log('ok');"),
            ],
            expected_id: "A-1",
            expected_slug: "express_api",
            expected_label: "Express API",
            expected_signal: "package.json:dependencies.express",
            expected_cmd_contains: Some("franken-node run . --policy balanced"),
        },
        Case {
            name: "react_spa",
            files: &[
                (
                    "package.json",
                    r#"{"name":"spa","devDependencies":{"vite":"^5.0.0","react":"^18.3.0"}}"#,
                ),
                ("vite.config.ts", "export default {};"),
            ],
            expected_id: "A-2",
            expected_slug: "react_spa",
            expected_label: "React SPA",
            expected_signal: "package.json:devDependencies.vite",
            expected_cmd_contains: None,
        },
        Case {
            name: "cli_tool",
            files: &[
                (
                    "package.json",
                    r#"{"name":"my-cli","bin":{"my-cli":"bin/cli.js"}}"#,
                ),
                ("bin/cli.js", "console.log('cli');"),
            ],
            expected_id: "A-3",
            expected_slug: "cli_tool",
            expected_label: "CLI Tool",
            expected_signal: "package.json:bin",
            expected_cmd_contains: Some(
                "franken-node run . --policy balanced --package-bin=my-cli",
            ),
        },
        Case {
            name: "monorepo",
            files: &[
                ("turbo.json", r#"{"tasks":{}}"#),
                (
                    "package.json",
                    r#"{"name":"mono","workspaces":["packages/*"]}"#,
                ),
            ],
            expected_id: "A-4",
            expected_slug: "monorepo",
            expected_label: "Monorepo",
            expected_signal: "marker:turbo.json",
            expected_cmd_contains: None,
        },
        Case {
            name: "serverless",
            files: &[
                ("serverless.yml", "service: demo\n"),
                ("package.json", r#"{"name":"fn","main":"handler.js"}"#),
                ("handler.js", "console.log('handler');"),
            ],
            expected_id: "A-5",
            expected_slug: "serverless",
            expected_label: "Serverless",
            expected_signal: "marker:serverless.yml",
            expected_cmd_contains: Some("franken-node run . --policy balanced"),
        },
        Case {
            name: "generic_node",
            files: &[
                ("package.json", r#"{"name":"plain"}"#),
                ("index.js", "console.log(1);"),
            ],
            expected_id: "A-0",
            expected_slug: "generic_node",
            expected_label: "Generic Node.js",
            expected_signal: "marker:package.json",
            expected_cmd_contains: Some("franken-node run index.js --policy balanced"),
        },
        Case {
            name: "unclassified_empty",
            files: &[],
            expected_id: "NONE",
            expected_slug: "unclassified",
            expected_label: "Unclassified",
            expected_signal: "",
            expected_cmd_contains: None,
        },
    ];

    for case in cases {
        let tmp = TempDir::new().expect("tempdir");
        for (rel, body) in case.files {
            let path = tmp.path().join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(&path, body).unwrap();
        }
        let trace_id = format!("bd-34d5-{}", case.name);
        let output = Command::new(&bin)
            .args([
                "init",
                "--profile",
                "balanced",
                "--out-dir",
                ".",
                "--no-state",
                "--json",
                "--structured-logs-jsonl",
                "--trace-id",
                &trace_id,
            ])
            .current_dir(tmp.path())
            .output()
            .expect("invoke init");
        assert!(
            output.status.success(),
            "case {} failed: stderr={}",
            case.name,
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("parse init report");
        let arch = &report["project_archetype"];
        assert_eq!(arch["archetype_id"], case.expected_id, "case {}", case.name);
        assert_eq!(arch["slug"], case.expected_slug, "case {}", case.name);
        assert_eq!(arch["label"], case.expected_label, "case {}", case.name);
        if !case.expected_signal.is_empty() {
            let signals = arch["detected_signals"].as_array().expect("signals array");
            assert!(
                signals
                    .iter()
                    .any(|s| s.as_str() == Some(case.expected_signal)),
                "case {} missing signal {}: {signals:?}",
                case.name,
                case.expected_signal
            );
        }
        match case.expected_cmd_contains {
            Some(expected_cmd) => assert_eq!(
                arch["recommended_run_command"].as_str(),
                Some(expected_cmd),
                "case {}",
                case.name
            ),
            None => assert!(
                arch["recommended_run_command"].is_null(),
                "case {} expected no recommended command: {arch}",
                case.name
            ),
        }

        let logs = parse_stderr_jsonl(&output.stderr);
        let fmp = logs
            .iter()
            .find(|ev| ev["code"] == "FMP-002" && ev["event_code"] == "FMP-002")
            .unwrap_or_else(|| panic!("case {} missing FMP-002 event: {logs:?}", case.name));
        assert_eq!(fmp["step"], "init");
        assert_eq!(fmp["archetype"], case.expected_slug);
        assert_eq!(fmp["trace_id"], trace_id);
        assert!(fmp["elapsed_ms"].is_u64());
        assert!(fmp["timestamp_utc"].is_string());
        assert_eq!(fmp["metadata"]["archetype_id"], case.expected_id);
    }
}

#[test]
fn init_failure_emits_fmp_004_with_actionable_recovery_telemetry() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    std::fs::write(
        tmp.path().join("package.json"),
        r#"{"name":"api","dependencies":{"express":"^4.21.0"}}"#,
    )
    .unwrap();

    // First init succeeds.
    let first = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--no-state",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("first init");
    assert!(first.status.success());

    // Second init without --overwrite fails closed AND emits FMP-004 with recovery.
    let second = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--no-state",
            "--json",
            "--structured-logs-jsonl",
            "--trace-id",
            "bd-34d5-fail-trace",
        ])
        .current_dir(tmp.path())
        .output()
        .expect("second init");
    assert_init_json_error(&second, "init target already contains generated files");

    let logs = parse_stderr_jsonl(&second.stderr);
    let fmp_fail = logs
        .iter()
        .find(|ev| ev["code"] == "FMP-004" && ev["event_code"] == "FMP-004")
        .unwrap_or_else(|| panic!("missing FMP-004 event on init failure: {logs:?}"));
    assert_eq!(fmp_fail["step"], "init");
    assert_eq!(fmp_fail["archetype"], "express_api");
    assert_eq!(fmp_fail["trace_id"], "bd-34d5-fail-trace");
    assert!(
        fmp_fail["metadata"]["recovery"]
            .as_str()
            .is_some_and(|r| r.contains("--overwrite")),
        "FMP-004 must carry an actionable recovery suggestion: {fmp_fail}"
    );
}

#[cfg(unix)]
#[test]
fn init_recommended_command_runs_named_bin_from_quoted_output_directory() {
    let bin = franken_node_binary();
    let work = TempDir::new().expect("workspace");
    let directory = "-project's $(printf injected); directory";
    let project = work.path().join(directory);
    std::fs::create_dir(&project).unwrap();
    let command_name = "--tool's $(printf injected); name";
    std::fs::write(
        project.join("package.json"),
        serde_json::json!({"name":"quoted-cli", "bin":{(command_name):" cli .cjs"}}).to_string(),
    )
    .unwrap();
    std::fs::write(
        project.join(" cli .cjs"),
        "console.log('quoted-cli-ready');\n",
    )
    .unwrap();
    let state = work.path().join("state");
    let init = Command::new(&bin)
        .args(["init", "--json", &format!("--out-dir={directory}")])
        .env("FRANKEN_NODE_PROFILE", "strict")
        .env("XDG_STATE_HOME", &state)
        .current_dir(work.path())
        .output()
        .expect("initialize the actual quoted package");
    assert!(init.status.success(), "{init:?}");
    let report: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    assert_eq!(report["selected_profile"], "strict");
    assert_eq!(
        report["project_archetype"]["detected_entrypoint"],
        " cli .cjs"
    );
    let recommendation = report["project_archetype"]["recommended_run_command"]
        .as_str()
        .unwrap();

    let mut search_paths = vec![bin.parent().unwrap().to_path_buf()];
    search_paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let run = Command::new("/bin/sh")
        .args([
            "-c",
            &format!(
                "{recommendation} --console-only --runtime franken-engine --engine-bin \"$1\""
            ),
            "onboarding-command",
        ])
        .arg(&bin)
        .env("PATH", std::env::join_paths(search_paths).unwrap())
        .env("XDG_STATE_HOME", &state)
        .current_dir(work.path())
        .output()
        .expect("execute exactly the recommended command");
    assert!(
        run.status.success(),
        "recommendation={recommendation}\n{run:?}"
    );
    assert_eq!(run.stdout, b"quoted-cli-ready\n");
}

#[test]
fn init_only_recommends_existing_typed_or_unambiguous_package_entrypoints() {
    for (manifest, filename, expected_entry, expected_command) in [
        (
            serde_json::json!({"name":"typed"}),
            "index.mts",
            Some("index.mts"),
            Some("franken-node run index.mts --policy balanced"),
        ),
        (
            serde_json::json!({"name":"nested-typed"}),
            "src/index.cts",
            Some("src/index.cts"),
            Some("franken-node run src/index.cts --policy balanced"),
        ),
        (
            serde_json::json!({"name":"typed", "main":" entry .cts"}),
            " entry .cts",
            Some(" entry .cts"),
            Some("franken-node run . --policy balanced"),
        ),
        (
            serde_json::json!({"main":"missing.cjs"}),
            "server.js",
            None,
            None,
        ),
        (
            serde_json::json!({"bin":{"one":"index.cjs", "two":"index.cjs"}}),
            "index.cjs",
            None,
            None,
        ),
        (
            serde_json::json!({"bin":{"cli":"missing.cjs"}}),
            "index.cjs",
            None,
            None,
        ),
    ] {
        let work = TempDir::new().unwrap();
        std::fs::write(work.path().join("package.json"), manifest.to_string()).unwrap();
        let source_path = work.path().join(filename);
        std::fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        std::fs::write(source_path, "console.log('ready');\n").unwrap();
        let output = Command::new(franken_node_binary())
            .args([
                "init",
                "--profile",
                "balanced",
                "--out-dir",
                ".",
                "--no-state",
                "--json",
            ])
            .current_dir(work.path())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let archetype = &report["project_archetype"];
        assert_eq!(archetype["detected_entrypoint"].as_str(), expected_entry);
        assert_eq!(
            archetype["recommended_run_command"].as_str(),
            expected_command
        );
    }
}

#[cfg(unix)]
#[test]
fn init_archetype_detection_ignores_fifo_and_symlink_package_json_without_blocking() {
    let tmp = TempDir::new().expect("tempdir");
    let fifo = tmp.path().join("package.json");
    rustix::fs::mkfifoat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .expect("create FIFO package.json without writer");

    let mut cmd = assert_cmd::Command::new(franken_node_binary());
    cmd.current_dir(tmp.path())
        .args([
            "init",
            "--profile",
            "balanced",
            "--out-dir",
            ".",
            "--no-state",
            "--json",
        ])
        .timeout(std::time::Duration::from_secs(3));
    let out = cmd.assert().success();
    let report: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("JSON report");
    assert_eq!(report["project_archetype"]["slug"], "unclassified");
}

#[test]
fn init_then_run_structured_logs_emit_fmp_002_and_fmp_003_without_fmp_004() {
    let bin = franken_node_binary();
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    std::fs::write(
        root.join("package.json"),
        r#"{"name":"cli-demo","bin":{"demo":"cli.js"}}"#,
    )
    .unwrap();
    std::fs::write(root.join("cli.js"), "console.log('cli-ok');\n").unwrap();

    let init = Command::new(&bin)
        .args([
            "init",
            "--profile",
            "balanced",
            "--json",
            "--structured-logs-jsonl",
            "--trace-id",
            "bd-34d5-e2e",
        ])
        .current_dir(root)
        .output()
        .expect("invoke init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let init_report: serde_json::Value = serde_json::from_slice(&init.stdout).expect("init json");
    assert_eq!(init_report["project_archetype"]["slug"], "cli_tool");
    assert_eq!(
        init_report["project_archetype"]["recommended_run_command"],
        "franken-node run . --policy balanced --package-bin=demo"
    );

    let run = Command::new(&bin)
        .args([
            "run",
            ".",
            "--package-bin",
            "demo",
            "--policy",
            "balanced",
            "--structured-logs-jsonl",
            "--trace-id",
            "bd-34d5-e2e",
        ])
        .current_dir(root)
        .output()
        .expect("invoke run");
    assert!(
        run.status.success(),
        "run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let run_logs = parse_stderr_jsonl(&run.stderr);
    let fmp_step = run_logs
        .iter()
        .find(|ev| ev["code"] == "FMP-002")
        .unwrap_or_else(|| panic!("missing FMP-002 on run: {run_logs:?}"));
    let fmp_ok = run_logs
        .iter()
        .find(|ev| ev["code"] == "FMP-003")
        .unwrap_or_else(|| panic!("missing FMP-003 on run: {run_logs:?}"));
    assert!(
        !run_logs.iter().any(|ev| ev["code"] == "FMP-004"),
        "successful run must not emit FMP-004: {run_logs:?}"
    );
    assert_eq!(fmp_step["step"], "run");
    assert_eq!(fmp_step["archetype"], "cli_tool");
    assert_eq!(fmp_ok["step"], "run");
    assert_eq!(fmp_ok["archetype"], "cli_tool");
    assert_eq!(fmp_ok["metadata"]["policy"], "balanced");
}
