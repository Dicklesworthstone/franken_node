#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Focused host for the production smoke planner and process sequence.
//! Python children below deliberately implement only the receipt protocol.
//! They test orchestration and containment, not native JavaScript compatibility.

#[cfg(target_os = "linux")]
use franken_migration_schema::runtime;
#[path = "../../crates/franken-node/src/migration/smoke_script.rs"]
mod smoke_script;
#[cfg(target_os = "linux")]
#[path = "../../crates/franken-node/src/migration/smoke_sequence.rs"]
mod smoke_sequence;
#[cfg(target_os = "linux")]
#[path = "../../crates/franken-node/src/migration/smoke_supervisor.rs"]
mod smoke_supervisor;
#[path = "../../crates/franken-node/src/migration/smoke_words.rs"]
mod smoke_words;

fn main() {}

#[cfg(test)]
mod planner_tests {
    use super::smoke_script;
    use serde_json::{Value, json};

    #[test]
    fn compound_npm_forwarding_reaches_only_the_last_syntactic_command() {
        let scripts = json!({
            "smoke": "node first.cjs '--first' && npm run suite -- 'outer value' '' -- '&&'",
            "suite": "node setup.cjs inner && npm run-script finish -- local",
            "finish": "bun final.ts -- base"
        });
        let plan = smoke_script::resolve(Some(&scripts), "smoke").unwrap();
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].entry_path, "first.cjs");
        assert_eq!(plan.steps[0].arguments, ["--first"]);
        assert_eq!(plan.steps[1].entry_path, "setup.cjs");
        assert_eq!(plan.steps[1].arguments, ["inner"]);
        assert_eq!(plan.steps[2].entry_path, "final.ts");
        assert_eq!(
            plan.steps[2].arguments,
            ["base", "local", "outer value", "", "--", "&&"]
        );
        assert_eq!(
            plan.steps[2].label,
            "scripts.smoke -> scripts.suite -> scripts.finish"
        );
    }

    #[test]
    fn compound_planning_preserves_quoted_operators_and_generated_operands() {
        let scripts = json!({
            "smoke": "node build.cjs 'a&&b' \"&&\" \\&\\& && node generated/app.cjs && node generated-package/"
        });
        let plan = smoke_script::resolve(Some(&scripts), "smoke").unwrap();
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].arguments, ["a&&b", "&&", "&&"]);
        assert_eq!(plan.steps[1].entry_path, "generated/app.cjs");
        assert_eq!(plan.steps[2].entry_path, "generated-package/");

        let native = json!({
            "smoke": "npm run unit -- --json ''",
            "unit": "franken-node run setup.cjs -- && franken-node run --console-only app.cjs -- inline"
        });
        let plan = smoke_script::resolve(Some(&native), "smoke").unwrap();
        assert!(plan.steps[0].arguments.is_empty());
        assert_eq!(plan.steps[1].arguments, ["inline", "--json", ""]);
    }

    #[test]
    fn compound_planning_rejects_every_unsupported_later_command_before_execution() {
        for command in [
            "node first.cjs || node second.cjs",
            "node first.cjs ; node second.cjs",
            "node first.cjs | node second.cjs",
            "node first.cjs & node second.cjs",
            "node first.cjs && echo done",
            "node first.cjs && MODE=1 node second.cjs",
            "node first.cjs && node --loader custom second.cjs",
            "node first.cjs && node second.cjs $MODE",
            "node first.cjs && node second.cjs $(touch marker)",
            "node first.cjs && node second.cjs *.json",
            "node first.cjs &&",
            "&& node first.cjs",
            "node first.cjs && && node second.cjs",
            "node first.cjs && npm run absent",
            "node first.cjs && npm run unit --if-present",
        ] {
            let scripts = json!({"smoke": command, "unit": "node unit.cjs"});
            assert!(
                smoke_script::resolve(Some(&scripts), "smoke").is_err(),
                "{command}"
            );
        }
        for scripts in [
            json!({"smoke":"node first.cjs && npm run unit", "unit":"node unit.cjs", "postunit":"node cleanup.cjs"}),
            json!({"smoke":"node first.cjs && npm run unit", "unit":"npm run smoke"}),
            json!({"smoke":"node first.cjs && npm run unit", "unit":"node unit.cjs", "preunit":false}),
        ] {
            assert!(
                smoke_script::resolve(Some(&scripts), "smoke").is_err(),
                "{scripts}"
            );
        }
    }

    #[test]
    fn compound_delegation_distinguishes_repetition_from_cycles_and_bounds_expansion() {
        let repeated = json!({
            "smoke":"npm run unit && npm run unit -- second",
            "unit":"node unit.cjs", "preunit":"", "postunit":"   "
        });
        let plan = smoke_script::resolve(Some(&repeated), "smoke").unwrap();
        assert_eq!(plan.steps.len(), 2);
        assert!(plan.steps[0].arguments.is_empty());
        assert_eq!(plan.steps[1].arguments, ["second"]);
        for count in [64, 65] {
            let command = vec!["node unit.cjs"; count].join(" && ");
            let scripts = json!({"smoke":command});
            let result = smoke_script::resolve(Some(&scripts), "smoke");
            assert_eq!(result.is_ok(), count == 64);
        }
        for depth in [16, 17] {
            let mut scripts = serde_json::Map::new();
            for index in 0..depth {
                scripts.insert(
                    format!("s{index}"),
                    json!(if index + 1 == depth {
                        "node unit.cjs".to_owned()
                    } else {
                        format!("npm run s{}", index + 1)
                    }),
                );
            }
            let result = smoke_script::resolve(Some(&Value::Object(scripts)), "s0");
            assert_eq!(result.is_ok(), depth == 16);
        }
        let excessive = json!({
            "smoke":format!("npm run unit -- {}", vec!["argument"; 1000].join(" ")),
            "unit":"node unit.cjs"
        });
        assert!(smoke_script::resolve(Some(&excessive), "smoke").is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod sequence_tests {
    use super::{runtime, smoke_sequence};
    use anyhow::Result;
    use serde_json::{Value, json};
    use std::cell::Cell;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::time::{Duration, Instant};

    // This child is a receipt-protocol fixture, never a substitute JS engine.
    const PROTOCOL_CHILD: &str = r#"
import json, pathlib, sys, time
config = json.loads(sys.argv[1])
with open('calls.jsonl', 'a', encoding='utf-8') as log:
    log.write(json.dumps({'step': config['step'], 'arguments': sys.argv[2:]}) + '\n')
for name, text in config.get('files', {}).items():
    target = pathlib.Path(name)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding='utf-8')
time.sleep(config.get('sleep', 0))
if config.get('exit'):
    print(json.dumps({'schema_version':'franken-node/run-error-cli/v1','ok':False,'error':'fixture admission denied'}))
    print('fixture diagnostic', file=sys.stderr)
    sys.exit(config['exit'])
receipt = {'schema_version':'test-only/smoke-protocol/v1','step':config['step'],'arguments':sys.argv[2:]}
receipt_path = pathlib.Path.cwd() / 'receipt.json'
if config.get('receipt') != 'missing':
    persisted = dict(receipt)
    if config.get('receipt') == 'mismatch': persisted['step'] = -1
    receipt_path.write_text(json.dumps(persisted), encoding='utf-8')
if config.get('receipt') == 'invalid-json':
    print('not a receipt')
elif config.get('receipt') == 'reported-failure':
    print(json.dumps({'success':False,'receipt':receipt,'receipt_path':str(receipt_path)}))
else:
    print(json.dumps({'success':True,'receipt':receipt,'receipt_path':str(receipt_path)}))
"#;

    struct FixtureStep {
        entry: &'static str,
        arguments: Vec<String>,
        config: Value,
    }

    fn step(index: usize, entry: &'static str) -> FixtureStep {
        FixtureStep {
            entry,
            arguments: Vec::new(),
            config: json!({"step":index}),
        }
    }

    fn prepare(root: &Path, step: &FixtureStep) -> Result<smoke_sequence::PreparedStep> {
        // The callback deliberately resolves only when the production runner
        // requests this step, so a preceding child may create its source.
        let entry_path = fs::canonicalize(root.join(step.entry))?;
        let mut command = Command::new("python3");
        command.args(["-I", "-c", PROTOCOL_CHILD]);
        command.arg(serde_json::to_string(&step.config)?);
        command.args(&step.arguments).current_dir(root);
        Ok(smoke_sequence::PreparedStep {
            command,
            entry_path,
            display: step.entry.to_owned(),
            arguments: step.arguments.clone(),
        })
    }

    fn calls(root: &Path) -> Vec<Value> {
        fs::read_to_string(root.join("calls.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn compound_sequence_resolves_generated_steps_lazily_and_verifies_each_overwritten_receipt() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("build.cjs"), "fixture build input").unwrap();
        let mut first = step(1, "build.cjs");
        first.config["files"] = json!({"generated/app.cjs":"fixture generated input"});
        let mut second = step(2, "generated/app.cjs");
        second.arguments = ["outer value", "", "--", "&&"].map(str::to_owned).to_vec();
        let steps = [first, second];
        assert!(!root.path().join(steps[1].entry).exists());
        let mut prepared = Vec::new();
        let receipts = smoke_sequence::run(
            &steps,
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(100),
            &|| Ok(()),
            |index, step| {
                prepared.push(index);
                prepare(root.path(), step)
            },
        )
        .unwrap();
        assert_eq!(prepared, [0, 1]);
        assert_eq!(receipts.len(), 2);
        assert_eq!(receipts[0].step, 1);
        assert_eq!(receipts[1].step, 2);
        assert_eq!(receipts[1].target, "generated/app.cjs");
        assert_eq!(receipts[1].arguments, steps[1].arguments);
        assert_eq!(receipts[0].exit_code, 0);
        assert_eq!(receipts[1].exit_code, 0);
        assert_eq!(receipts[0].native_receipt_sha256.len(), 64);
        assert_ne!(
            receipts[0].native_receipt_sha256,
            receipts[1].native_receipt_sha256
        );
        assert_ne!(receipts[0].stdout_sha256, receipts[1].stdout_sha256);
        let persisted: Value =
            serde_json::from_slice(&fs::read(root.path().join("receipt.json")).unwrap()).unwrap();
        assert_eq!(persisted["step"], 2);
        assert_eq!(
            calls(root.path()),
            [
                json!({"step":1,"arguments":[]}),
                json!({"step":2,"arguments":steps[1].arguments})
            ]
        );
    }

    #[test]
    fn compound_sequence_stops_before_resolving_later_steps_after_native_failure() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("first.cjs"), "fixture input").unwrap();
        let mut first = step(1, "first.cjs");
        first.config["exit"] = json!(7);
        let steps = [first, step(2, "must-not-be-resolved.cjs")];
        let prepared = Cell::new(0);
        let error = smoke_sequence::run(
            &steps,
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(100),
            &|| Ok(()),
            |_, step| {
                prepared.set(prepared.get() + 1);
                prepare(root.path(), step)
            },
        )
        .err()
        .expect("native failure must stop the sequence");
        let message = format!("{error:#}");
        assert!(message.contains("7"), "{message}");
        assert!(message.contains("fixture admission denied"), "{message}");
        assert!(message.contains("fixture diagnostic"), "{message}");
        assert_eq!(prepared.get(), 1);
        assert_eq!(calls(root.path()).len(), 1);
    }

    #[test]
    fn compound_sequence_stops_before_resolving_later_steps_after_receipt_failure() {
        for mode in ["mismatch", "missing", "invalid-json", "reported-failure"] {
            let root = tempfile::tempdir().unwrap();
            fs::write(root.path().join("first.cjs"), "fixture input").unwrap();
            let mut first = step(1, "first.cjs");
            first.config["receipt"] = json!(mode);
            let steps = [first, step(2, "must-not-be-resolved.cjs")];
            let prepared = Cell::new(0);
            let result = smoke_sequence::run(
                &steps,
                Instant::now() + Duration::from_secs(5),
                Duration::from_millis(100),
                &|| Ok(()),
                |_, step| {
                    prepared.set(prepared.get() + 1);
                    prepare(root.path(), step)
                },
            );
            assert!(result.is_err(), "{mode}");
            assert_eq!(prepared.get(), 1, "{mode}");
            assert_eq!(calls(root.path()).len(), 1, "{mode}");
        }
    }

    #[test]
    fn compound_sequence_keeps_one_deadline_across_children_and_target_preparation() {
        let root = tempfile::tempdir().unwrap();
        for name in ["first.cjs", "second.cjs"] {
            fs::write(root.path().join(name), "fixture input").unwrap();
        }
        let steps = [step(1, "first.cjs"), step(2, "second.cjs")];
        let prepared = Cell::new(0);
        let expired = smoke_sequence::run(
            &steps,
            Instant::now(),
            Duration::from_millis(100),
            &|| Ok(()),
            |_, step| {
                prepared.set(prepared.get() + 1);
                prepare(root.path(), step)
            },
        );
        assert!(expired.is_err());
        assert_eq!(prepared.get(), 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        let result = smoke_sequence::run(
            &steps,
            deadline,
            Duration::from_millis(100),
            &|| Ok(()),
            |index, step| {
                prepared.set(prepared.get() + 1);
                if index == 1 {
                    // Resolving a later target must not restart the budget or
                    // authorize launching it after the shared deadline.
                    std::thread::sleep(
                        deadline.saturating_duration_since(Instant::now())
                            + Duration::from_millis(10),
                    );
                }
                prepare(root.path(), step)
            },
        );
        assert!(result.is_err());
        assert_eq!(prepared.get(), 2);
        assert_eq!(calls(root.path()).len(), 1);
    }

    #[test]
    fn compound_sequence_shares_the_execution_deadline_between_running_children() {
        let root = tempfile::tempdir().unwrap();
        for name in ["first.cjs", "second.cjs"] {
            fs::write(root.path().join(name), "fixture input").unwrap();
        }
        let mut steps = [step(1, "first.cjs"), step(2, "second.cjs")];
        for step in &mut steps {
            // Either child fits the full budget; their combined execution does not.
            step.config["sleep"] = json!(1.8);
        }
        let prepared = Cell::new(0);
        let error = smoke_sequence::run(
            &steps,
            Instant::now() + Duration::from_secs(3),
            Duration::from_millis(100),
            &|| Ok(()),
            |_, step| {
                prepared.set(prepared.get() + 1);
                prepare(root.path(), step)
            },
        )
        .err()
        .expect("the second child must exhaust the shared execution deadline");
        let message = format!("{error:#}");
        assert!(
            message.contains("deadline") || message.contains("timed out"),
            "{message}"
        );
        assert_eq!(prepared.get(), 2);
        assert_eq!(calls(root.path()).len(), 2);
        let persisted: Value =
            serde_json::from_slice(&fs::read(root.path().join("receipt.json")).unwrap()).unwrap();
        assert_eq!(
            persisted["step"], 1,
            "the timed out child must not persist a success receipt"
        );
    }

    #[test]
    fn compound_sequence_refuses_later_escaping_aliases_and_non_file_targets() {
        for non_file in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            fs::write(root.path().join("first.cjs"), "fixture input").unwrap();
            let later = root.path().join("later.cjs");
            if non_file {
                fs::create_dir(&later).unwrap();
            } else {
                let external = outside.path().join("outside.cjs");
                fs::write(&external, "outside input").unwrap();
                std::os::unix::fs::symlink(external, &later).unwrap();
            }
            let steps = [step(1, "first.cjs"), step(2, "later.cjs")];
            let prepared = Cell::new(0);
            let result = smoke_sequence::run(
                &steps,
                Instant::now() + Duration::from_secs(5),
                Duration::from_millis(100),
                &|| Ok(()),
                |_, step| {
                    prepared.set(prepared.get() + 1);
                    prepare(root.path(), step)
                },
            );
            assert!(result.is_err(), "non_file={non_file}");
            assert_eq!(prepared.get(), 2, "non_file={non_file}");
            assert_eq!(calls(root.path()).len(), 1, "non_file={non_file}");
        }
    }

    fn safe_mode_state() -> String {
        use runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
        let mut controller = SafeModeController::with_default_config();
        controller.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-12-01T00:00:00Z",
            "trusted-test",
            Vec::new(),
        );
        serde_json::to_string(&controller).unwrap()
    }

    #[test]
    fn compound_sequence_polls_original_scope_during_a_staged_child() {
        use runtime::safe_mode::AdmittedSafeModeProject;
        let original = tempfile::tempdir().unwrap();
        let staged = tempfile::tempdir().unwrap();
        let original_scope = AdmittedSafeModeProject::capture(original.path()).unwrap();
        fs::write(staged.path().join("first.cjs"), "fixture input").unwrap();
        let mut first = step(1, "first.cjs");
        let state = original.path().join(".franken-node/safe-mode/state.json");
        first.config["files"] = json!({(state.to_str().unwrap()):safe_mode_state()});
        first.config["sleep"] = json!(2);
        let steps = [first, step(2, "must-not-be-resolved.cjs")];
        let prepared = Cell::new(0);
        let error = smoke_sequence::run(
            &steps,
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(100),
            &|| original_scope.enforce_reference_execution(),
            |_, step| {
                prepared.set(prepared.get() + 1);
                prepare(staged.path(), step)
            },
        )
        .err()
        .expect("original scope activation must cancel staged execution");
        assert!(
            format!("{error:#}").contains("active safe mode"),
            "{error:#}"
        );
        assert_eq!(prepared.get(), 1);
        assert_eq!(calls(staged.path()).len(), 1);
        assert!(!staged.path().join("receipt.json").exists());
    }

    #[test]
    fn compound_future_entry_scope_checks_restrictions_before_the_entry_exists() {
        use runtime::safe_mode::AdmittedSafeModeProject;
        let original = tempfile::tempdir().unwrap();
        let scope = AdmittedSafeModeProject::capture(original.path()).unwrap();
        let future = Path::new("generated/deep");
        scope.enforce_relative_execution_scope(future).unwrap();
        assert!(!original.path().join(future).exists());
        let state = original
            .path()
            .join("generated/.franken-node/safe-mode/state.json");
        fs::create_dir_all(state.parent().unwrap()).unwrap();
        fs::write(state, safe_mode_state()).unwrap();
        let error = scope.enforce_relative_execution_scope(future).unwrap_err();
        assert!(
            format!("{error:#}").contains("active safe mode"),
            "{error:#}"
        );
        assert!(
            scope
                .enforce_relative_execution_scope(Path::new("../outside"))
                .is_err()
        );
        assert!(
            scope
                .enforce_relative_execution_scope(original.path())
                .is_err()
        );
    }
}
