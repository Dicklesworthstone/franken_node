//! Plan a package's complete bounded smoke sequence without starting npm or
//! a shell. Forwarded words retain their already-decoded argument boundaries.

use super::smoke_words::{
    MAX_SCRIPT_TOKENS, PackageScriptShellToken, PackageScriptShellTokenKind,
    parse_migration_smoke_words, tokenize_package_script_command,
};
use serde_json::Value;

pub(super) const MAX_SMOKE_STEPS: usize = 64;
const MAX_EXPANDED_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScriptTarget {
    pub(super) label: String,
    pub(super) entry_path: String,
    pub(super) arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ScriptPlan {
    pub(super) steps: Vec<ScriptTarget>,
}

pub(super) fn resolve(scripts: Option<&Value>, initial: &str) -> Result<ScriptPlan, String> {
    let scripts = scripts
        .and_then(Value::as_object)
        .ok_or_else(|| "package scripts must be an object".to_owned())?;
    let mut planner = Planner {
        scripts,
        chain: Vec::new(),
        steps: Vec::new(),
        remaining_tokens: MAX_SCRIPT_TOKENS,
        remaining_bytes: MAX_EXPANDED_BYTES,
    };
    planner.expand(initial, Vec::new())?;
    Ok(ScriptPlan {
        steps: planner.steps,
    })
}

struct Planner<'a> {
    scripts: &'a serde_json::Map<String, Value>,
    chain: Vec<String>,
    steps: Vec<ScriptTarget>,
    remaining_tokens: usize,
    remaining_bytes: usize,
}

impl Planner<'_> {
    fn expand(
        &mut self,
        name: &str,
        forwarded: Vec<PackageScriptShellToken>,
    ) -> Result<(), String> {
        if self.chain.iter().any(|ancestor| ancestor == name) {
            return Err(format!("cyclic npm script delegation at scripts.{name}"));
        }
        if self.chain.len() == 16 {
            return Err("npm script delegation exceeds 16 scripts".into());
        }
        let command = self
            .scripts
            .get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("runtime smoke requires scripts.{name} to be a string command")
            })?;
        for hook in [format!("pre{name}"), format!("post{name}")] {
            if self
                .scripts
                .get(&hook)
                .is_some_and(|value| value.as_str().is_none_or(|text| !text.trim().is_empty()))
            {
                return Err(format!("scripts.{name} has lifecycle hook scripts.{hook}"));
            }
        }
        let forwarded_bytes = forwarded
            .iter()
            .try_fold(0_usize, |total, word| {
                total.checked_add(word.unquoted.len())
            })
            .ok_or_else(|| "expanded npm script byte limit exceeded".to_owned())?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(command.len())
            .and_then(|remaining| remaining.checked_sub(forwarded_bytes))
            .ok_or_else(|| "expanded npm script byte limit exceeded".to_owned())?;
        let tokens = tokenize_package_script_command(command)
            .ok_or_else(|| "unsupported shell syntax or token limit".to_owned())?;
        self.remaining_tokens = self
            .remaining_tokens
            .checked_sub(tokens.len())
            .and_then(|remaining| remaining.checked_sub(forwarded.len()))
            .ok_or_else(|| "expanded npm script arguments exceed the token limit".to_owned())?;
        if tokens.is_empty()
            || tokens.iter().any(|token| {
                !matches!(
                    token.kind,
                    PackageScriptShellTokenKind::Word | PackageScriptShellTokenKind::AndIf
                ) || token.expands
                    || token.unquoted.contains('\0')
            })
        {
            return Err("smoke supports only literal runtime commands joined by &&".into());
        }
        let mut segments: Vec<Vec<_>> = tokens
            .split(|token| token.kind == PackageScriptShellTokenKind::AndIf)
            .map(<[_]>::to_vec)
            .collect();
        if segments.iter().any(Vec::is_empty) {
            return Err("smoke sequence has an empty command around &&".into());
        }
        // npm appends individually escaped argv to the command text. It
        // therefore reaches only the final syntactic command, recursively.
        segments
            .last_mut()
            .expect("nonempty command")
            .extend(forwarded);
        self.chain.push(name.to_owned());
        for words in segments {
            if words[0].unquoted != "npm" {
                let (entry_path, arguments) = parse_migration_smoke_words(&words)?;
                if self.steps.len() == MAX_SMOKE_STEPS {
                    return Err("smoke sequence exceeds 64 executable steps".into());
                }
                let label = self
                    .chain
                    .iter()
                    .map(|name| format!("scripts.{name}"))
                    .collect::<Vec<_>>()
                    .join(" -> ");
                self.steps.push(ScriptTarget {
                    label,
                    entry_path,
                    arguments,
                });
                continue;
            }
            let mut arguments = words.into_iter().skip(1);
            let action = arguments
                .next()
                .ok_or("npm delegation requires a command")?;
            let target = match action.unquoted.as_str() {
                "run" | "run-script" => {
                    arguments
                        .next()
                        .ok_or("npm run requires a declared script name")?
                        .unquoted
                }
                "test" | "start" => action.unquoted,
                _ => return Err("expected npm run <declared script>, npm test or npm start".into()),
            };
            if target.is_empty()
                || target.starts_with('-')
                || !target.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.')
                })
            {
                return Err("npm delegation requires a literal local script name".into());
            }
            if arguments.next().is_some_and(|word| word.unquoted != "--") {
                return Err("npm script arguments require an explicit -- separator".into());
            }
            self.expand(&target, arguments.collect())?;
        }
        self.chain.pop();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn forwarded_words_follow_the_same_order_before_and_after_rewrite() {
        let mut scripts = json!({
            "test": "npm run verify -- 'outer arg' '' --",
            "verify": "npm run-script test:unit -- inner",
            "test:unit": "node spec.js"
        });
        let expected = ["inner", "outer arg", "", "--"];
        let baseline = resolve(Some(&scripts), "test").unwrap();
        assert_eq!(baseline.steps[0].arguments, expected);
        assert_eq!(
            baseline.steps[0].label,
            "scripts.test -> scripts.verify -> scripts.test:unit"
        );
        scripts["test:unit"] = json!("franken-node run --console-only spec.js --");
        let native = resolve(Some(&scripts), "test").unwrap();
        assert_eq!(native.steps[0].arguments, expected);
        assert_eq!(native.steps[0].entry_path, "spec.js");
    }

    #[test]
    fn declared_npm_test_and_start_preserve_sequence_and_arguments() {
        let scripts = json!({
            "verify": "npm test -- 'two words' '' && npm start -- --port 0",
            "test": "node setup.cjs && npm run suite -- unit",
            "suite": "node suite.cjs",
            "start": "node app.mjs"
        });
        let plan = resolve(Some(&scripts), "verify").unwrap();
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].entry_path, "setup.cjs");
        assert!(plan.steps[0].arguments.is_empty());
        assert_eq!(plan.steps[1].entry_path, "suite.cjs");
        assert_eq!(plan.steps[1].arguments, ["unit", "two words", ""]);
        assert_eq!(plan.steps[2].entry_path, "app.mjs");
        assert_eq!(plan.steps[2].arguments, ["--port", "0"]);
    }

    #[test]
    fn unsupported_delegations_do_not_fall_back_to_other_scripts() {
        for scripts in [
            json!({"test":"npm run unit", "unit":"npm run test"}),
            json!({"test":"npm run unit", "unit":"node app.js", "postunit":"node cleanup.js"}),
            json!({"test":"npm run unit", "unit":"node app.js && echo ignored"}),
            json!({"test":"npm run unit -- $MODE", "unit":"node app.js"}),
            json!({"test":"npm run --workspace sub unit", "unit":"node app.js"}),
            json!({"test":"npm run unit --if-present", "unit":"node app.js"}),
            json!({"test":"npm exec unit", "unit":"node app.js"}),
            json!({"test":"npm run absent", "start":"node app.js"}),
            json!({"test":"npm start"}),
            json!({"test":"npm start", "start":"npm test"}),
            json!({"test":"npm start", "start":"node app.js", "prestart":"node setup.js"}),
            json!({"test":"npm start --workspace=other", "start":"node app.js"}),
        ] {
            assert!(resolve(Some(&scripts), "test").is_err(), "{scripts}");
        }
    }
}
