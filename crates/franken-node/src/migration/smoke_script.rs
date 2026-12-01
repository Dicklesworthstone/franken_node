//! Resolve a package's explicitly declared smoke script without starting npm
//! or a shell. Forwarded words keep their already-decoded argument boundaries.

use super::{MAX_TOTAL_FINDINGS, literal_smoke_words, parse_migration_smoke_words};
use serde_json::Value;

pub(super) struct ScriptTarget {
    pub(super) label: String,
    pub(super) entry_path: String,
    pub(super) arguments: Vec<String>,
}

pub(super) fn resolve(scripts: Option<&Value>, initial: &str) -> Result<ScriptTarget, String> {
    let scripts = scripts
        .and_then(Value::as_object)
        .ok_or_else(|| "package scripts must be an object".to_owned())?;
    let mut name = initial.to_owned();
    let mut chain = Vec::new();
    let mut forwarded = Vec::new();
    loop {
        if chain.contains(&name) {
            return Err(format!("cyclic npm script delegation at scripts.{name}"));
        }
        if chain.len() == 16 {
            return Err("npm script delegation exceeds 16 scripts".into());
        }
        let command = scripts.get(&name).and_then(Value::as_str).ok_or_else(|| {
            format!("runtime smoke requires scripts.{name} to be a string command")
        })?;
        for hook in [format!("pre{name}"), format!("post{name}")] {
            if scripts
                .get(&hook)
                .is_some_and(|value| value.as_str().is_none_or(|text| !text.trim().is_empty()))
            {
                return Err(format!("scripts.{name} has lifecycle hook scripts.{hook}"));
            }
        }
        chain.push(name);
        let mut words = literal_smoke_words(command)?;
        if words.len() + forwarded.len() > MAX_TOTAL_FINDINGS {
            return Err("forwarded npm script arguments exceed the token limit".into());
        }
        words.append(&mut forwarded);
        if words[0].unquoted != "npm" {
            let (entry_path, arguments) = parse_migration_smoke_words(&words)?;
            let label = chain
                .iter()
                .map(|name| format!("scripts.{name}"))
                .collect::<Vec<_>>()
                .join(" -> ");
            return Ok(ScriptTarget {
                label,
                entry_path,
                arguments,
            });
        }

        let [_, action, target, tail @ ..] = words.as_slice() else {
            return Err("expected npm run <declared script>".into());
        };
        if !matches!(action.unquoted.as_str(), "run" | "run-script") {
            return Err("only explicit npm run or run-script delegation is supported".into());
        }
        if target.unquoted.is_empty()
            || target.unquoted.starts_with('-')
            || !target.unquoted.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'-' | b'_' | b'.')
            })
        {
            return Err("npm delegation requires a literal local script name".into());
        }
        if tail.first().is_some_and(|word| word.unquoted != "--") {
            return Err("npm script arguments require an explicit -- separator".into());
        }
        name = target.unquoted.clone();
        forwarded = words.into_iter().skip(4).collect();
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
        assert_eq!(baseline.arguments, expected);
        assert_eq!(
            baseline.label,
            "scripts.test -> scripts.verify -> scripts.test:unit"
        );
        let rewrite = super::super::classify_package_script_command("test:unit", "node spec.js", std::path::Path::new("."))
            .unwrap()
            .unwrap()
            .rewritten_command
            .unwrap();
        scripts["test:unit"] = json!(rewrite);
        let native = resolve(Some(&scripts), "test").unwrap();
        assert_eq!(native.arguments, expected);
        assert_eq!(native.entry_path, "spec.js");
    }

    #[test]
    fn unsupported_delegations_do_not_fall_back_to_other_scripts() {
        for scripts in [
            json!({"test":"npm run unit", "unit":"npm run test"}),
            json!({"test":"npm run unit", "unit":"node app.js", "postunit":"node cleanup.js"}),
            json!({"test":"npm run unit", "unit":"node app.js && node other.js"}),
            json!({"test":"npm run unit -- $MODE", "unit":"node app.js"}),
            json!({"test":"npm run --workspace sub unit", "unit":"node app.js"}),
            json!({"test":"npm run unit --if-present", "unit":"node app.js"}),
            json!({"test":"npm exec unit", "unit":"node app.js"}),
            json!({"test":"npm run absent", "start":"node app.js"}),
        ] {
            assert!(resolve(Some(&scripts), "test").is_err(), "{scripts}");
        }
    }
}
