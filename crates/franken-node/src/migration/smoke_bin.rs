//! Select an npm executable for single-entry migration smoke validation.
//! Keep the named command in the native invocation so admission binds the
//! package manifest and the exact target bytes again in the staged project.

use super::{MigrationRuntimeSmokeTarget, SmokeInvocation, is_graph_source_file, relative_display};
use crate::ops::engine_dispatcher::RunProjectPaths;
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;
use std::io::Read;
use std::path::Path;

pub(super) fn select(
    manifest: &Value,
    project_root: &Path,
    directory: &Path,
    display: &str,
) -> Result<Option<MigrationRuntimeSmokeTarget>> {
    let package_name = manifest
        .get("name")
        .and_then(Value::as_str)
        .and_then(|name| name.rsplit('/').next())
        .filter(|name| !name.is_empty());
    let (name, label) = match manifest.get("bin") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(_)) => (
            package_name.context("string bin requires a package name")?,
            "bin".to_owned(),
        ),
        Some(Value::Object(bins)) => {
            let Some((first, target)) = bins.iter().next() else {
                return Ok(None);
            };
            // npm exec prefers a shared target when all names are aliases,
            // otherwise it selects the unscoped package name. A smoke check
            // cannot guess among several unrelated commands.
            let name = if bins.values().all(|value| value == target) {
                first.as_str()
            } else {
                package_name.filter(|name| bins.contains_key(*name)).context(
                    "ambiguous package bin commands; declare a smoke script or migration test inventory",
                )?
            };
            (name, format!("bin.{name}"))
        }
        Some(_) => bail!("package bin must be a command map or string"),
    };

    let paths = RunProjectPaths::resolve_for_run(Path::new("."), directory, None, None, Some(name))
        .with_context(|| format!("cannot smoke declared {label} command {name:?}"))?;
    let entry = paths.entrypoint();
    ensure!(
        entry.starts_with(directory) && entry.starts_with(project_root),
        "bin entry must be contained in its package"
    );
    let typed = is_graph_source_file(entry);
    ensure!(
        typed || entry.extension().is_none(),
        "bin is not a JavaScript/TypeScript entry"
    );
    // Extensionless npm bins commonly start with #!/usr/bin/env node. A
    // shell/Python wrapper (or a Node shebang with runtime options) cannot be
    // represented by running the file as JavaScript. Inspect only its prefix.
    let mut prefix = Vec::new();
    paths
        .open_entrypoint()?
        .take(256)
        .read_to_end(&mut prefix)?;
    let line = prefix.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let node_shebang = matches!(
        line,
        b"#!/usr/bin/env node" | b"#!/usr/bin/node" | b"#!/usr/local/bin/node"
    );
    ensure!(
        node_shebang || (typed && !line.starts_with(b"#!")),
        "bin requires a supported Node entry or an explicit migration test inventory"
    );
    Ok(Some(MigrationRuntimeSmokeTarget {
        working_dir: directory.to_path_buf(),
        entry_path: entry.to_path_buf(),
        invocation: SmokeInvocation::PackageBin(name.to_owned()),
        guest_args: Vec::new(),
        display: format!(
            "{display}:{label} -> {}",
            relative_display(project_root, entry)
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::super::{native_migration_smoke_command, select_migration_runtime_smoke_target};
    use super::*;
    use clap::Parser;
    use serde_json::json;
    use std::fs;
    use std::process::Command;

    #[test]
    fn extensionless_bins_keep_the_declared_command_in_native_smoke() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(
            root.join("bin/tool"),
            "#!/usr/bin/env node\nconsole.log('selected');\n",
        )
        .unwrap();
        fs::write(root.join("bin/tool.js"), "throw Error('wrong suffix');").unwrap();
        fs::write(root.join("private.js"), "throw Error('private main');").unwrap();

        for (bin, expected_name) in [
            (json!("bin/tool"), "tool"),
            (json!({"a":"bin/tool.js","tool":"bin/tool"}), "tool"),
            (json!({"alias":"bin/tool","other":"bin/tool"}), "alias"),
        ] {
            fs::write(
                root.join("package.json"),
                json!({
                    "name":"@scope/tool", "bin":bin, "exports":{"./feature":"./private.js"},
                    "main":"private.js", "module":"private.js"
                })
                .to_string(),
            )
            .unwrap();
            let target = select_migration_runtime_smoke_target(root).unwrap();
            assert_eq!(
                target.entry_path,
                root.join("bin/tool").canonicalize().unwrap()
            );
            assert_eq!(
                target.invocation,
                SmokeInvocation::PackageBin(expected_name.into())
            );
            let cmd = native_migration_smoke_command(Path::new("franken-node"), &target).unwrap();
            let cli = crate::cli::Cli::try_parse_from(
                std::iter::once(cmd.get_program()).chain(cmd.get_args()),
            )
            .unwrap();
            let crate::cli::Command::Run(args) = cli.command else {
                panic!("expected run")
            };
            assert_eq!(args.app_path, Path::new("."));
            assert_eq!(args.package_bin.as_deref(), Some(expected_name));
            let observed = Command::new("node")
                .arg(&target.entry_path)
                .current_dir(root)
                .output()
                .unwrap();
            assert!(observed.status.success());
            assert_eq!(observed.stdout, b"selected\n");
        }
    }

    #[test]
    fn private_roots_and_unrepresentable_bin_commands_do_not_select_another_file() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        fs::create_dir(root.join("cli")).unwrap();
        fs::write(root.join("cli/index.js"), "console.log('wrong index');").unwrap();
        fs::write(root.join("missing.js"), "console.log('wrong suffix');").unwrap();
        fs::write(root.join("private.js"), "console.log('wrong main');").unwrap();
        fs::write(root.join("shell.js"), "#!/bin/sh\ntrue\n").unwrap();
        fs::write(
            root.join("flagged"),
            "#!/usr/bin/env -S node --require=hook\ntrue\n",
        )
        .unwrap();
        fs::write(root.join("untyped"), "true\n").unwrap();
        for bin in [
            Value::Null,
            json!("missing"),
            json!("cli"),
            json!("shell.js"),
            json!("flagged"),
            json!("untyped"),
            json!("cli/../private.js"),
            json!({"a":"private.js","b":"missing.js"}),
        ] {
            fs::write(
                root.join("package.json"),
                json!({
                    "name":"tool", "bin":bin, "exports":{"./feature":"./private.js"},
                    "main":"private.js", "module":"private.js"
                })
                .to_string(),
            )
            .unwrap();
            assert!(
                select_migration_runtime_smoke_target(root).is_err(),
                "{bin}"
            );
        }
    }
}
