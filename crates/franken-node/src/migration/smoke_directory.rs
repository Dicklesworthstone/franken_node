//! Directory operands in Node package scripts. Resolve with the same manifest,
//! file selection and containment rules as `franken-node run`, while retaining
//! the directory operand for the worker's own admission.

use super::is_graph_source_file;
use crate::ops::engine_dispatcher::RunProjectPaths;
use anyhow::{Context, Result, ensure};
use std::path::{Component, Path, PathBuf};

pub(super) fn explicit(operand: &str) -> bool {
    let path = Path::new(operand);
    !operand.is_empty()
        && !operand.starts_with('-')
        && !operand.contains(['\\', '\0'])
        && (operand == "." || operand.ends_with('/') || operand.ends_with("/."))
        && path
            .components()
            .all(|part| matches!(part, Component::CurDir | Component::Normal(_)))
}

pub(super) fn resolve(directory: &Path, operand: &str) -> Result<PathBuf> {
    ensure!(
        explicit(operand),
        "expected an explicit project-relative directory"
    );
    let root = directory.canonicalize()?;
    let mut target = root.clone();
    for part in Path::new(operand).components() {
        if let Component::Normal(name) = part {
            target.push(name);
            ensure!(
                target.symlink_metadata()?.file_type().is_dir(),
                "directory script target must use ordinary directories within its package"
            );
        }
    }

    check_siblings(&target)?;

    let paths = RunProjectPaths::resolve(Path::new(operand), &root)?;
    ensure!(
        paths.project_root() == target
            && paths.entrypoint().starts_with(&target)
            && is_graph_source_file(paths.entrypoint()),
        "directory script must select a contained JavaScript or TypeScript entrypoint"
    );
    Ok(paths.entrypoint().to_owned())
}

pub(super) fn check_siblings(target: &Path) -> Result<()> {
    // Node's CLI resolves argv[1] to an absolute path, stripping a trailing
    // slash (including '/.'). Its extension probes can win over a directory.
    // The native CLI deliberately preserves explicit directory syntax. Decline
    // ambiguity instead of validating the directory when Node loads a sibling.
    for suffix in [".js", ".json", ".node", ".ts", ".cts", ".mts"] {
        let mut candidate = target.as_os_str().to_os_string();
        candidate.push(suffix);
        match std::fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("checking Node directory-entry candidates"),
            Ok(_) => {
                anyhow::bail!("Node directory entry has an ambiguous sibling with suffix {suffix}")
            }
        }
    }

    Ok(())
}

/// A private stage does not contain files adjacent to the original project.
/// Only a rewritten command operating on the root itself needs this additional
/// check. Descendant directories and their siblings share the captured tree.
#[cfg(target_os = "linux")]
pub(super) fn changed_root_operand(plan: &super::MigrationRewriteReport) -> Result<bool> {
    let Some(edit) = plan
        .rollback_entries
        .iter()
        .find(|edit| edit.path == "package.json")
    else {
        return Ok(false);
    };
    let before: serde_json::Value = serde_json::from_str(&edit.original_content)?;
    let after: serde_json::Value = serde_json::from_str(&edit.rewritten_content)?;
    let Some(scripts) = before.get("scripts").and_then(serde_json::Value::as_object) else {
        return Ok(false);
    };
    Ok(scripts.iter().any(|(name, old)| {
        Some(old) != after.get("scripts").and_then(|scripts| scripts.get(name))
            && old
                .as_str()
                .and_then(|cmd| super::parse_migration_smoke_invocation(cmd).ok())
                .is_some_and(|(arg, _)| {
                    explicit(&arg)
                        && Path::new(&arg)
                            .components()
                            .all(|part| part == Component::CurDir)
                })
    }))
}

#[cfg(test)]
mod tests {
    use super::super::{
        SmokeInvocation, collect_package_script_rewrites, native_migration_smoke_command,
        resolve_script_entry_path, select_migration_runtime_smoke_target,
    };
    use super::*;
    use serde_json::json;
    use std::{fs, process::Command};

    #[test]
    fn migrate_node_directory_scripts_with_their_native_operand_and_guest_arguments() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("application");
        fs::create_dir_all(project.join("nested/dist")).unwrap();
        for (dir, main, message) in [
            ("", "bootstrap", "root"),
            ("nested", "dist/start", "nested"),
        ] {
            let directory = project.join(dir);
            fs::write(
                directory.join("package.json"),
                json!({"main":main}).to_string(),
            )
            .unwrap();
            fs::write(
                directory.join(format!("{main}.js")),
                format!("console.log(JSON.stringify(['{message}', ...process.argv.slice(2)]))"),
            )
            .unwrap();
            fs::write(directory.join("index.js"), "throw Error('wrong fallback')").unwrap();
        }
        for (operand, message, file) in [
            (".", "root", "bootstrap.js"),
            ("./", "root", "bootstrap.js"),
            ("./nested/", "nested", "nested/dist/start.js"),
            ("nested/.", "nested", "nested/dist/start.js"),
        ] {
            let script = format!("node {operand} --json ''");
            let manifest = json!({"main":"bootstrap","scripts":{"smoke":script}});
            fs::write(project.join("package.json"), manifest.to_string()).unwrap();
            let (plans, reviews) = collect_package_script_rewrites(&manifest, &project);
            assert!(reviews.is_empty(), "{reviews:?}");
            let rewritten = plans[0].rewritten_command.as_ref().unwrap();
            assert_eq!(
                rewritten,
                &format!("franken-node run --console-only {operand} -- --json ''")
            );
            assert_eq!(
                resolve_script_entry_path(&project, &project, operand).unwrap(),
                project.join(file).canonicalize().unwrap()
            );
            for command in [&script, rewritten] {
                let manifest = json!({"main":"bootstrap","scripts":{"smoke":command}});
                fs::write(project.join("package.json"), manifest.to_string()).unwrap();
                let target = select_migration_runtime_smoke_target(&project).unwrap();
                assert_eq!(
                    target.invocation,
                    SmokeInvocation::Directory(operand.into())
                );
                assert_eq!(
                    target.entry_path,
                    project.join(file).canonicalize().unwrap()
                );
                let native =
                    native_migration_smoke_command(Path::new("franken-node"), &target).unwrap();
                assert_eq!(
                    native.get_args().nth(1),
                    Some(std::ffi::OsStr::new(operand))
                );
                assert_eq!(target.guest_args, ["--json", ""]);
            }
            let reference = Command::new("node")
                .args([operand, "--json", ""])
                .current_dir(&project)
                .output()
                .unwrap();
            assert!(reference.status.success(), "{reference:?}");
            assert_eq!(
                String::from_utf8(reference.stdout).unwrap().trim(),
                json!([message, "--json", ""]).to_string()
            );
        }
    }

    #[test]
    fn decline_shadowed_node_directories_and_shell_dependent_operands() {
        let temp = tempfile::tempdir().unwrap();
        let project = temp.path().join("app");
        fs::create_dir_all(project.join("nested")).unwrap();
        fs::write(
            project.join("nested/index.js"),
            "throw Error('different program')",
        )
        .unwrap();
        fs::write(project.join("nested.js"), "console.log('file')").unwrap();
        fs::write(temp.path().join("app.js"), "console.log('file')").unwrap();
        for operand in [".", "./", "./nested/", "nested/."] {
            let output = Command::new("node")
                .arg(operand)
                .current_dir(&project)
                .output()
                .unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"file\n");
        }
        for command in [
            "node .",
            "node ./nested/",
            "cd nested && node .",
            "bun ./nested/",
        ] {
            let manifest = json!({"scripts":{"smoke":command}});
            fs::write(project.join("package.json"), manifest.to_string()).unwrap();
            let (plans, reviews) = collect_package_script_rewrites(&manifest, &project);
            assert!(plans.is_empty() && !reviews.is_empty(), "{command}");
            assert!(
                select_migration_runtime_smoke_target(&project).is_err(),
                "{command}"
            );
        }
    }
}
