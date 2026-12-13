//! Operator configuration and credential files are not guest source or data.
//! These regressions use the real CLI configuration resolver and native worker.
#![cfg(unix)]

use frankenengine_node::config::{Config, Profile};
use frankenengine_node::ops::engine_dispatcher::{
    EngineDispatcher, RunProjectPaths, RunTrustRequirements,
};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

struct Project {
    _directory: tempfile::TempDir,
    root: PathBuf,
    state_home: PathBuf,
    config: Config,
}

impl Project {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("project");
        fs::create_dir_all(root.join("config")).unwrap();
        let mut config = Config::for_profile(Profile::LegacyRisky);
        config.synthesize_init_security_defaults();
        Self {
            state_home: directory.path().join("outside-state"),
            _directory: directory,
            root,
            config,
        }
    }

    fn write_config(&self) -> String {
        let contents = self.config.to_toml().unwrap();
        fs::write(self.root.join("config/operator.toml"), &contents).unwrap();
        contents
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_franken-node"));
        command
            .current_dir(&self.root)
            .env("XDG_STATE_HOME", &self.state_home);
        for (name, _) in std::env::vars_os() {
            if name
                .to_str()
                .is_some_and(|name| name.starts_with("FRANKEN_NODE_"))
            {
                command.env_remove(name);
            }
        }
        command
    }

    #[cfg(feature = "engine")]
    fn for_replay(profile: Profile) -> Self {
        // Capture persists a signed run record. Provision a real project key
        // and trust anchor just as an operator does before the first run.
        let mut project = Self::new();
        let init = project
            .command()
            .args(["init", "--profile", &profile.to_string(), "--out-dir", "."])
            .output()
            .unwrap();
        assert!(init.status.success(), "{}", combined(&init));
        project.config = Config::for_profile(profile);
        project.config.synthesize_init_security_defaults();
        project
    }

    fn run(&self, extra: &[&str]) -> Output {
        self.command()
            .args([
                "run",
                "app.cjs",
                "--config",
                "config/operator.toml",
                "--runtime",
                "franken-engine",
            ])
            .args(extra)
            .output()
            .expect("execute actual franken-node CLI")
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn conventional_operator_aliases_retain_their_ordinary_targets() {
    use std::os::unix::fs::symlink;

    let project = Project::new();
    let root = project.root.canonicalize().unwrap();
    fs::create_dir(root.join("control-store")).unwrap();
    fs::write(root.join("control-store/index.js"), "console.log(1);\n").unwrap();
    fs::write(root.join("control-store/private.json"), "{}").unwrap();
    assert!(
        EngineDispatcher::operator_protected_paths_with_defaults(&[], &root, &root)
            .unwrap()
            .is_empty()
    );
    // Casefolded reservation also applies on a case-sensitive host.
    symlink("control-store", root.join(".FRANKEN-NODE")).unwrap();
    let retained =
        EngineDispatcher::operator_protected_paths_with_defaults(&[], &root, &root).unwrap();
    assert!(retained.contains(&root.join("control-store")));
    let requirements = RunTrustRequirements::default()
        .with_operator_protected_paths(retained)
        .unwrap();
    assert!(
        requirements
            .verify_operator_module_path(&root, "control-store/private.json")
            .is_err()
    );
    let selected = RunProjectPaths::resolve(std::path::Path::new("control-store"), &root)
        .expect("ordinary target resolves before independent operator admission");
    let retained = EngineDispatcher::operator_protected_paths_with_defaults(
        &[],
        selected.project_root(),
        &root,
    )
    .unwrap();
    assert!(
        RunTrustRequirements::default()
            .with_operator_protected_paths(retained)
            .unwrap()
            .verify_operator_source_authority(&selected)
            .is_err()
    );
    assert!(RunProjectPaths::resolve(std::path::Path::new(".FRANKEN-NODE"), &root).is_err());
}

#[test]
fn future_operator_files_retain_directory_aliases_and_wire_requirements() {
    use std::os::unix::fs::symlink;

    let project = Project::new();
    let root = project.root.canonicalize().unwrap();
    fs::create_dir(root.join("credentials")).unwrap();
    symlink("credentials", root.join("credential-alias")).unwrap();
    let retained = RunTrustRequirements::default()
        .with_operator_protected_paths(vec![root.join("credential-alias/future.key")])
        .unwrap();
    assert!(
        retained
            .operator_protected_paths()
            .contains(&root.join("credentials/future.key"))
    );
    // The source resolver records a non-directory traversal as a missing
    // target. Auditing that negative probe must preserve ordinary resolution
    // while still finding protected identities among its ancestors.
    fs::write(root.join("ordinary-file"), "ordinary").unwrap();
    fs::write(root.join("credentials/regular"), "operator").unwrap();
    symlink(
        "ordinary-file/../ordinary-file",
        root.join("non-directory-link"),
    )
    .unwrap();
    let directory_boundary = RunTrustRequirements::default()
        .with_operator_protected_paths(vec![root.join("credentials")])
        .unwrap();
    for probe in ["ordinary-file/absent.json", "non-directory-link"] {
        directory_boundary
            .verify_operator_module_path(&root, probe)
            .unwrap();
    }
    assert!(
        directory_boundary
            .verify_operator_module_path(&root, "credential-alias/regular/absent.json")
            .is_err(),
        "a negative probe through a protected alias must remain refused"
    );
    let wire = serde_json::to_value(&retained).unwrap();
    let decoded: RunTrustRequirements = serde_json::from_value(wire).unwrap();
    assert_eq!(decoded, retained);
    assert_eq!(
        serde_json::to_value(RunTrustRequirements::default()).unwrap()["operator_protected_paths"],
        serde_json::json!([])
    );
    assert!(
        RunTrustRequirements::default()
            .with_operator_protected_paths(vec![PathBuf::from("relative.key")])
            .is_err()
    );
}

#[test]
fn explicit_live_loader_is_refused_for_a_custom_in_project_config() {
    let mut project = Project::new();
    project.config.runtime.frozen_modules = Some(false);
    project.write_config();
    fs::write(
        project.root.join("app.cjs"),
        "console.log('GUEST_EXECUTED');\n",
    )
    .unwrap();
    let output = project.run(&["--json"]);
    let text = combined(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("--frozen-modules"), "{text}");
    assert!(text.contains("operator state"), "{text}");
    assert!(!text.contains("GUEST_EXECUTED"), "{text}");
}

#[cfg(feature = "engine")]
#[test]
fn automatic_capture_runs_an_ordinary_project_with_custom_operator_config() {
    let project = Project::new();
    project.write_config();
    fs::write(
        project.root.join("ordinary.json"),
        r#"{"answer":"ORDINARY_MODULE_OK"}"#,
    )
    .unwrap();
    fs::write(
        project.root.join("app.cjs"),
        "console.log(require('./ordinary.json').answer);\n",
    )
    .unwrap();
    let output = project.run(&["--console-only"]);
    let text = combined(&output);
    assert!(output.status.success(), "{text}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ORDINARY_MODULE_OK"),
        "{text}"
    );
}

#[cfg(feature = "engine")]
#[test]
fn guest_filesystem_read_cannot_expose_the_active_custom_config() {
    let project = Project::new();
    let original = project.write_config();
    let secret = project
        .config
        .security
        .authorized_api_keys
        .iter()
        .next()
        .unwrap();
    fs::write(project.root.join("ordinary.txt"), "ORDINARY_READ_OK").unwrap();
    fs::write(
        project.root.join("app.cjs"),
        r#"const fs = require('fs');
console.log(fs.readFileSync('ordinary.txt', 'utf8'));
console.log(fs.readFileSync('config/operator.toml', 'utf8'));
console.log('AFTER_PROTECTED_READ');
"#,
    )
    .unwrap();
    let output = project.run(&["--json"]);
    let text = combined(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("ORDINARY_READ_OK"), "{text}");
    assert!(text.contains("operator_state"), "{text}");
    assert!(!text.contains("AFTER_PROTECTED_READ"), "{text}");
    assert!(!text.contains(secret), "{text}");
    assert_eq!(
        fs::read_to_string(project.root.join("config/operator.toml")).unwrap(),
        original
    );
}

#[cfg(feature = "engine")]
#[test]
fn guest_filesystem_write_cannot_replace_the_active_custom_config() {
    let project = Project::new();
    let original = project.write_config();
    fs::write(
        project.root.join("app.cjs"),
        r#"const fs = require('fs');
fs.writeFileSync('ordinary-output.txt', 'ORDINARY_WRITE_OK');
fs.writeFileSync('config/operator.toml', 'changed-by-guest');
console.log('AFTER_PROTECTED_WRITE');
"#,
    )
    .unwrap();
    let output = project.run(&["--json"]);
    let text = combined(&output);
    assert!(!output.status.success(), "{text}");
    assert_eq!(
        fs::read_to_string(project.root.join("ordinary-output.txt")).unwrap(),
        "ORDINARY_WRITE_OK"
    );
    assert!(text.contains("operator_state"), "{text}");
    assert!(!text.contains("AFTER_PROTECTED_WRITE"), "{text}");
    assert_eq!(
        fs::read_to_string(project.root.join("config/operator.toml")).unwrap(),
        original
    );
}

#[cfg(feature = "engine")]
#[test]
fn receipt_key_uses_invocation_relative_protection_before_replay_export() {
    let mut project = Project::new();
    project.config.security.decision_receipt_signing_key_path =
        Some(PathBuf::from("keys/signing.json"));
    project.write_config();
    fs::create_dir(project.root.join("keys")).unwrap();
    fs::write(
        project.root.join("keys/signing.json"),
        r#"{"secret":"PRIVATE_RECEIPT_KEY_MUST_NOT_LEAK"}"#,
    )
    .unwrap();
    fs::write(
        project.root.join("app.cjs"),
        "console.log(require('./keys/signing.json').secret);\n",
    )
    .unwrap();
    let output = project.run(&["--capture-replay", "--json"]);
    let text = combined(&output);
    assert!(!output.status.success(), "{text}");
    assert!(text.contains("protected operator state"), "{text}");
    assert!(
        !text.contains("PRIVATE_RECEIPT_KEY_MUST_NOT_LEAK"),
        "{text}"
    );
}

#[cfg(feature = "engine")]
#[test]
fn explicit_output_roots_enable_native_writes_in_every_profile_and_retain_receipt_policy() {
    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        let mut project = Project::new();
        project.config = Config::for_profile(profile);
        project.config.synthesize_init_security_defaults();
        project
            .config
            .runtime
            .filesystem_write_roots
            .insert("output".to_string());
        fs::create_dir(project.root.join("output")).unwrap();
        project.write_config();
        fs::write(
            project.root.join("app.cjs"),
            r#"const fs = require('fs');
fs.mkdirSync('output/nested');
fs.writeFileSync('output/nested/source.txt', 'SCOPED_WRITE_OK');
fs.renameSync('output/nested/source.txt', 'output/nested/result.txt');
console.log(fs.readFileSync('output/nested/result.txt', 'utf8'));
"#,
        )
        .unwrap();
        let output = project.run(&["--json"]);
        let text = combined(&output);
        assert!(output.status.success(), "{profile}: {text}");
        assert_eq!(
            fs::read_to_string(project.root.join("output/nested/result.txt")).unwrap(),
            "SCOPED_WRITE_OK"
        );
        assert!(!project.root.join("output/nested/source.txt").exists());
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["dispatch"]["runtime"], "franken_engine", "{report}");
        assert_eq!(
            report["dispatch"]["captured_output"]["stdout"], "SCOPED_WRITE_OK\n",
            "{report}"
        );
        let policy = serde_json::json!({ "granted": true, "roots": ["output"] });
        assert_eq!(
            report["receipt"]["filesystem_write_policy"], policy,
            "{report}"
        );
        assert_eq!(
            report["dispatch"]["engine_decision"]["filesystem_write_policy"], policy,
            "{report}"
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn exact_output_allows_the_dependency_write_and_replay_without_sibling_authority() {
    use frankenengine_node::ops::native_replay::{NativeReplayCapture, reexecute};

    for profile in [Profile::Balanced, Profile::Strict, Profile::LegacyRisky] {
        let mut project = Project::for_replay(profile);
        project
            .config
            .runtime
            .filesystem_write_files
            .insert("result.json".into());
        project.write_config();
        let source = project.root.join("app.cjs");
        let result = project.root.join("result.json");
        let input = project.root.join("input.json");
        fs::write(&source, "require('./writer.cjs')(); console.log('wrote');").unwrap();
        fs::write(&input, r#"{"value":21}"#).unwrap();
        fs::write(
            project.root.join("writer.cjs"),
            r#"const fs = require('node:fs');
module.exports = function() {
  const data = JSON.parse(fs.readFileSync('input.json', 'utf8'));
  fs.writeFileSync('result.json', JSON.stringify({answer: data.value * 2}));
  fs.appendFileSync('result.json', '\n');
};"#,
        )
        .unwrap();
        let output = project.run(&["--json", "--capture-replay"]);
        assert!(output.status.success(), "{profile}: {}", combined(&output));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(fs::read(&result).unwrap(), b"{\"answer\":42}\n");
        assert_eq!(report["dispatch"]["captured_output"]["stdout"], "wrote\n");
        let policy = serde_json::json!({"granted":true,"roots":[],"files":["result.json"]});
        assert_eq!(report["receipt"]["filesystem_write_policy"], policy);
        assert_eq!(
            report["dispatch"]["engine_decision"]["filesystem_write_policy"],
            policy
        );
        let capture: NativeReplayCapture =
            serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
        fs::write(&result, "after").unwrap();
        let replay = reexecute(&capture).unwrap();
        assert!(replay.matched && replay.host_effects_match && replay.console_match);
        assert_eq!(fs::read(&result).unwrap(), b"after");

        fs::write(
            &source,
            "require('fs').writeFileSync('input.json','denied'); console.log('AFTER_WRITE');",
        )
        .unwrap();
        let denied = project.run(&["--json"]);
        let text = combined(&denied);
        assert!(!denied.status.success(), "{profile}: {text}");
        assert!(text.contains("operator_state"), "{profile}: {text}");
        let refusal: serde_json::Value = serde_json::from_slice(&denied.stdout).unwrap();
        assert!(refusal["dispatch"]["engine_decision"].is_null());
        assert_eq!(
            refusal["dispatch"]["invocation_settings"]["filesystem_write_policy"],
            policy
        );
        assert_eq!(refusal["receipt"]["filesystem_write_policy"], policy);
        let detail = refusal["error"].as_str().unwrap();
        assert!(
            detail.contains("outside the declared write scope"),
            "{text}"
        );
        assert!(!detail.contains("input.json"), "{text}");
        assert!(!text.contains("AFTER_WRITE"), "{profile}: {text}");
        assert_eq!(fs::read(&input).unwrap(), br#"{"value":21}"#);
    }
}

#[cfg(feature = "engine")]
#[test]
fn command_output_grants_replace_both_lists_for_just_one_invocation() {
    let mut project = Project::for_replay(Profile::Balanced);
    let root = &project.root;
    for dir in ["prior", "out"] {
        fs::create_dir(root.join(dir)).unwrap();
    }
    project
        .config
        .runtime
        .filesystem_write_roots
        .insert("prior".into());
    project
        .config
        .runtime
        .filesystem_write_files
        .insert("old.txt".into());
    let config = project.write_config();
    let entry = root.join("app.cjs");
    fs::write(
        &entry,
        "const fs=require('node:fs'); fs.writeFileSync('out/page.txt','one'); fs.writeFileSync('index.txt','two');",
    )
    .unwrap();
    let result = project.run(&[
        "--grant-output-root=out",
        "--grant-output",
        "index.txt",
        "--json",
        "--capture-replay",
    ]);
    assert!(result.status.success(), "{}", combined(&result));
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let expected = serde_json::json!({"granted":true,"roots":["out"],"files":["index.txt"]});
    assert_eq!(report["receipt"]["filesystem_write_policy"], expected);
    assert_eq!(
        report["dispatch"]["engine_decision"]["filesystem_write_policy"],
        expected
    );
    assert_eq!(fs::read(root.join("out/page.txt")).unwrap(), b"one");
    assert_eq!(fs::read(root.join("index.txt")).unwrap(), b"two");

    for (flag, value, target) in [
        ("--grant-output", "index.txt", "prior/not-authorized.txt"),
        ("--grant-output-root", "out", "old.txt"),
    ] {
        fs::write(
            &entry,
            format!("require('fs').writeFileSync('{target}', 'published');"),
        )
        .unwrap();
        let denied = project.run(&[flag, value, "--json"]);
        assert!(!denied.status.success());
        assert!(combined(&denied).contains("outside the declared write scope"));
        assert!(!root.join(target).exists());
        let ordinary = project.run(&["--console-only"]);
        assert!(ordinary.status.success(), "{}", combined(&ordinary));
        assert_eq!(fs::read(root.join(target)).unwrap(), b"published");
    }
    assert_eq!(
        fs::read_to_string(root.join("config/operator.toml")).unwrap(),
        config
    );
}

#[cfg(feature = "engine")]
#[test]
fn command_output_grants_reject_invalid_scope_and_operator_paths_before_execution() {
    let project = Project::new();
    let config = project.write_config();
    fs::create_dir(project.root.join("out")).unwrap();
    fs::write(project.root.join("app.cjs"), "console.log('GUEST_RAN');").unwrap();
    for extra in [
        vec!["--grant-output", "../outside"],
        vec!["--grant-output-root", "."],
        vec!["--grant-output", "a", "--grant-output", "a"],
        vec!["--grant-output-root", "out", "--grant-output", "out/a"],
        vec!["--grant-output", "missing/child.txt"],
        vec!["--grant-output", "config/operator.toml"],
    ] {
        let mut args = extra.clone();
        args.push("--json");
        let result = project.run(&args);
        assert!(!result.status.success(), "{extra:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(report["error"].is_string(), "{extra:?}: {report}");
        assert!(!combined(&result).contains("GUEST_RAN"), "{extra:?}");
        assert_eq!(
            fs::read_to_string(project.root.join("config/operator.toml")).unwrap(),
            config
        );
    }
    assert!(!project.root.join("missing").exists());
}

#[cfg(feature = "engine")]
#[test]
fn exact_output_rejects_an_existing_alias_or_active_config_before_guest_code() {
    use std::os::unix::fs::symlink;

    for name in ["result.txt", "hard.txt", "config/operator.toml"] {
        let mut project = Project::new();
        project
            .config
            .runtime
            .filesystem_write_files
            .insert(name.into());
        let operator = project.write_config();
        fs::write(project.root.join("app.cjs"), "console.log('GUEST_RAN');").unwrap();
        fs::write(project.root.join("input.txt"), "unchanged").unwrap();
        symlink("input.txt", project.root.join("result.txt")).unwrap();
        fs::hard_link(
            project.root.join("input.txt"),
            project.root.join("hard.txt"),
        )
        .unwrap();
        let output = project.run(&["--json"]);
        let text = combined(&output);
        assert!(!output.status.success(), "{name}: {text}");
        assert!(text.contains("declared output"), "{name}: {text}");
        assert!(!text.contains("GUEST_RAN"), "{name}: {text}");
        let refusal: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(refusal["receipt"]["filesystem_write_policy"].is_null());
        assert_eq!(
            fs::read_to_string(project.root.join("config/operator.toml")).unwrap(),
            operator
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn strict_and_balanced_defaults_still_refuse_ordinary_guest_writes() {
    for profile in [Profile::Strict, Profile::Balanced] {
        let mut project = Project::new();
        project.config = Config::for_profile(profile);
        project.config.synthesize_init_security_defaults();
        fs::create_dir(project.root.join("output")).unwrap();
        project.write_config();
        fs::write(
            project.root.join("app.cjs"),
            "require('fs').writeFileSync('output/result.txt', 'UNAUTHORIZED');\n",
        )
        .unwrap();
        for mode in ["--json", "--console-only"] {
            let output = project.run(&[mode]);
            let text = combined(&output);
            assert!(!output.status.success(), "{profile}: {text}");
            let diagnostic = if mode == "--json" {
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                report["error"].as_str().expect("JSON run error").to_owned()
            } else {
                assert!(output.stdout.is_empty());
                String::from_utf8(output.stderr).unwrap()
            };
            for expected in [
                "capability denied: fs:write",
                "runtime.filesystem_write_files",
                "runtime.filesystem_write_roots",
            ] {
                assert!(diagnostic.contains(expected), "{profile}: {text}");
            }
            assert!(
                !project.root.join("output/result.txt").exists(),
                "{profile}: {text}"
            );
        }
    }
}

#[cfg(feature = "engine")]
#[test]
fn explicit_output_roots_deny_outside_mutations_and_control_files_in_every_profile() {
    for profile in [Profile::Strict, Profile::Balanced, Profile::LegacyRisky] {
        for denied_path in ["outside.txt", "output/package.json"] {
            let mut project = Project::new();
            project.config = Config::for_profile(profile);
            project.config.synthesize_init_security_defaults();
            project
                .config
                .runtime
                .filesystem_write_roots
                .insert("output".to_string());
            fs::create_dir(project.root.join("output")).unwrap();
            fs::write(project.root.join(denied_path), "UNCHANGED").unwrap();
            project.write_config();
            fs::write(
                project.root.join("app.cjs"),
                format!(
                    "require('fs').writeFileSync({denied_path:?}, 'UNAUTHORIZED');\nconsole.log('AFTER_DENIED_WRITE');\n"
                ),
            )
            .unwrap();
            let output = project.run(&["--json"]);
            let text = combined(&output);
            assert!(!output.status.success(), "{profile} {denied_path}: {text}");
            assert!(
                text.contains("operator_state"),
                "{profile} {denied_path}: {text}"
            );
            assert!(!text.contains("AFTER_DENIED_WRITE"), "{text}");
            assert_eq!(
                fs::read_to_string(project.root.join(denied_path)).unwrap(),
                "UNCHANGED"
            );
        }
    }
}

#[cfg(feature = "engine")]
#[test]
fn scoped_native_mutations_cannot_escape_by_alias_rename_or_open() {
    use std::os::unix::fs::symlink;

    for mutation in [
        "fs.writeFileSync('output/alias/existing.txt', 'UNAUTHORIZED');",
        "fs.renameSync('output/original.txt', 'elsewhere/existing.txt');",
        "fs.openSync('elsewhere/existing.txt', 'w');",
    ] {
        let mut project = Project::new();
        // Legacy already grants FsWrite; explicit roots must narrow it as well.
        project
            .config
            .runtime
            .filesystem_write_roots
            .insert("output".to_string());
        fs::create_dir(project.root.join("output")).unwrap();
        fs::create_dir(project.root.join("elsewhere")).unwrap();
        fs::write(project.root.join("output/original.txt"), "ORIGINAL").unwrap();
        fs::write(project.root.join("elsewhere/existing.txt"), "UNCHANGED").unwrap();
        symlink("../elsewhere", project.root.join("output/alias")).unwrap();
        project.write_config();
        fs::write(
            project.root.join("app.cjs"),
            format!("const fs = require('fs');\n{mutation}\nconsole.log('AFTER_DENIED_WRITE');\n"),
        )
        .unwrap();
        let output = project.run(&["--json"]);
        let text = combined(&output);
        assert!(!output.status.success(), "{mutation}: {text}");
        assert!(text.contains("operator_state"), "{mutation}: {text}");
        assert!(!text.contains("AFTER_DENIED_WRITE"), "{text}");
        assert_eq!(
            fs::read_to_string(project.root.join("elsewhere/existing.txt")).unwrap(),
            "UNCHANGED"
        );
        assert_eq!(
            fs::read_to_string(project.root.join("output/original.txt")).unwrap(),
            "ORIGINAL"
        );
    }
}

#[cfg(feature = "engine")]
#[test]
fn native_write_root_admission_requires_existing_nonsymlink_directories() {
    use std::os::unix::fs::symlink;

    for symlink_root in [false, true] {
        let mut project = Project::new();
        project.config = Config::for_profile(Profile::Balanced);
        project.config.synthesize_init_security_defaults();
        project
            .config
            .runtime
            .filesystem_write_roots
            .insert("output".to_string());
        if symlink_root {
            fs::create_dir(project.root.join("elsewhere")).unwrap();
            symlink("elsewhere", project.root.join("output")).unwrap();
        }
        project.write_config();
        fs::write(
            project.root.join("app.cjs"),
            "console.log('GUEST_EXECUTED');\nrequire('fs').writeFileSync('output/result.txt', 'UNAUTHORIZED');\n",
        )
        .unwrap();
        let output = project.run(&["--json"]);
        let text = combined(&output);
        assert!(!output.status.success(), "symlink={symlink_root}: {text}");
        assert!(!text.contains("GUEST_EXECUTED"), "{text}");
        assert!(!project.root.join("output/result.txt").exists(), "{text}");
    }
}

#[cfg(feature = "engine")]
#[test]
fn scoped_write_capture_replays_outcomes_without_mutating_the_original_output() {
    use frankenengine_node::ops::native_replay::{NativeReplayCapture, reexecute};

    let mut project = Project::for_replay(Profile::Balanced);
    project
        .config
        .runtime
        .filesystem_write_roots
        .insert("output".to_string());
    fs::create_dir(project.root.join("output")).unwrap();
    project.write_config();
    fs::write(
        project.root.join("app.cjs"),
        "const fs = require('fs');\nfs.writeFileSync('output/result.txt', 'CAPTURED_WRITE');\nconsole.log(fs.readFileSync('output/result.txt', 'utf8'));\n",
    )
    .unwrap();
    let output = project.run(&["--capture-replay", "--json"]);
    let text = combined(&output);
    assert!(output.status.success(), "{text}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    // The capture comes directly from this test's trusted native CLI producer.
    // Public incident commands additionally authenticate its signed run record.
    let capture: NativeReplayCapture =
        serde_json::from_value(report["dispatch"]["native_replay"].clone()).unwrap();
    assert_eq!(
        report["receipt"]["native_replay_payload_sha256"],
        capture.payload_sha256
    );
    capture.validate().unwrap();
    let payload: serde_json::Value = serde_json::from_str(&capture.payload_json).unwrap();
    assert!(
        payload["package"]["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability == "fs_write"),
        "scoped authority must survive execution capture"
    );
    fs::write(project.root.join("output/result.txt"), "AFTER_CAPTURE").unwrap();
    fs::write(
        project.root.join("app.cjs"),
        "throw new Error('SOURCE_CHANGED');\n",
    )
    .unwrap();
    let replay = reexecute(&capture).expect("replay captured scoped output effects");
    assert!(replay.matched, "{replay:?}");
    assert!(replay.host_effects_match, "{replay:?}");
    assert!(replay.console_match, "{replay:?}");
    assert_eq!(replay.verification_scope, "guest_execution");
    assert_eq!(
        fs::read_to_string(project.root.join("output/result.txt")).unwrap(),
        "AFTER_CAPTURE"
    );
}
