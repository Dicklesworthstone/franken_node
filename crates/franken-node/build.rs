use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SOURCE_GIT_SHA: &str = "FRANKEN_NODE_SOURCE_GIT_SHA";
const SIBLING_REPOS: [(&str, &str, &str); 4] = [
    (
        "franken_engine",
        "FRANKEN_ENGINE_SOURCE_GIT_SHA",
        "FRANKEN_ENGINE_GIT_SHA",
    ),
    (
        "frankentui",
        "FRANKENTUI_SOURCE_GIT_SHA",
        "FRANKENTUI_GIT_SHA",
    ),
    (
        "fastapi_rust",
        "FASTAPI_RUST_SOURCE_GIT_SHA",
        "FASTAPI_RUST_GIT_SHA",
    ),
    (
        "sqlmodel_rust",
        "SQLMODEL_RUST_SOURCE_GIT_SHA",
        "SQLMODEL_RUST_GIT_SHA",
    ),
];

fn validate_git_sha(label: &str, value: &str) -> Result<(), String> {
    if value.len() != 40
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(format!("{label} must be a lowercase 40-hex Git commit SHA"));
    }
    Ok(())
}

fn git_output(repository: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(repository)
        // A caller's Git plumbing environment must not relabel this source
        // tree with the HEAD of another checkout.
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .output()
        .map_err(|error| format!("cannot inspect FrankenNode source repository: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cannot inspect FrankenNode source repository: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout)
        .map(|value| value.trim().to_owned())
        .map_err(|error| format!("FrankenNode Git metadata is not UTF-8: {error}"))
}

fn git_metadata_path(repository: &Path, name: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(git_output(repository, &["rev-parse", "--git-path", name])?);
    Ok(repository.join(path))
}

fn repository_revision(repository: &Path) -> Result<Option<String>, String> {
    // Cargo source archives and RCH inputs can be unpacked below an unrelated
    // checkout. Never discover its HEAD by walking above our workspace root.
    match std::fs::symlink_metadata(repository.join(".git")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot inspect FrankenNode .git entry: {error}")),
        Ok(_) => {}
    }
    let top = git_output(repository, &["rev-parse", "--show-toplevel"])?;
    let expected = repository
        .canonicalize()
        .map_err(|error| format!("cannot resolve FrankenNode source root: {error}"))?;
    let actual = Path::new(&top)
        .canonicalize()
        .map_err(|error| format!("cannot resolve FrankenNode Git root: {error}"))?;
    if actual != expected {
        return Err("Git metadata belongs to a different source repository".to_owned());
    }

    let revision = git_output(repository, &["rev-parse", "--verify", "HEAD^{commit}"])?;
    validate_git_sha("FrankenNode repository HEAD", &revision)?;

    // HEAD alone does not change when its symbolic branch advances. Watch the
    // actual ref too, including packed refs and Git's worktree metadata paths.
    let head = git_metadata_path(repository, "HEAD")?;
    println!("cargo:rerun-if-changed={}", head.display());
    let reference = git_output(repository, &["rev-parse", "--symbolic-full-name", "HEAD"])?;
    if reference != "HEAD" {
        let path = git_metadata_path(repository, &reference)?;
        // A packed branch can acquire a new loose ref without modifying HEAD
        // or packed-refs. Watch its existing parent until that ref appears.
        let watched = path
            .ancestors()
            .find(|ancestor| ancestor.exists())
            .ok_or("FrankenNode Git reference has no existing metadata directory")?;
        println!("cargo:rerun-if-changed={}", watched.display());
    }
    let packed_refs = git_metadata_path(repository, "packed-refs")?;
    if packed_refs.exists() {
        println!("cargo:rerun-if-changed={}", packed_refs.display());
    }
    Ok(Some(revision))
}

fn configured_c_linker_driver(target: &str) -> String {
    let target_env_key = format!(
        "CARGO_TARGET_{}_LINKER",
        target.to_ascii_uppercase().replace('-', "_")
    );
    println!("cargo:rerun-if-env-changed={target_env_key}");
    println!("cargo:rerun-if-env-changed=CC");
    env::var(&target_env_key)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| env::var("CC").ok().filter(|value| !value.trim().is_empty()))
        .unwrap_or_else(|| "cc".to_owned())
}

fn linker_supports_pack_relative_relocs(driver: &str) -> bool {
    let Ok(mut child) = Command::new(driver)
        .args([
            "-x",
            "c",
            "-",
            "-Wl,-z,pack-relative-relocs",
            "-o",
            "/dev/null",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"int main(void){return 0;}\n");
    }
    child.wait().is_ok_and(|status| status.success())
}

fn configure_linux_gnu_relr_packing() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let host = env::var("HOST").unwrap_or_default();
    let target = env::var("TARGET").unwrap_or_default();
    if target_os == "linux"
        && target_env == "gnu"
        && matches!(target_arch.as_str(), "x86_64" | "aarch64")
        && !host.is_empty()
        && host == target
    {
        let driver = configured_c_linker_driver(&target);
        if linker_supports_pack_relative_relocs(&driver) {
            // Pack R_*_RELATIVE relocations into compact DT_RELR bitmaps (~30 KB
            // vs ~1.84 MB .rela.dyn), reducing dual-process startup relocation work
            // while keeping PIE/ASLR/RELRO intact.
            println!("cargo:rustc-link-arg-bin=franken-node=-Wl,-z,pack-relative-relocs");
        }
    }
}

// Keep the training and candidate builds on the same rustflags. In particular,
// changing dependency crate hashes would invalidate the mangled symbol names.
fn configure_startup_order(repository: &Path, node: &str, engine: &str) -> Result<(), String> {
    const KEY: &str = "FRANKEN_NODE_STARTUP_ORDER";
    println!("cargo:rerun-if-env-changed={KEY}");
    let Some(name) = env::var_os(KEY) else {
        return Ok(());
    };
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
    {
        return Err(format!("{KEY} requires Linux GNU and an ELF lld linker"));
    }
    validate_git_sha("startup order node revision", node)?;
    validate_git_sha("startup order engine revision", engine)?;
    // A single workspace filename travels with the source to the build host.
    // Never splice a list of driver arguments into a -Wl, option.
    let name = name
        .to_str()
        .filter(|s| {
            s.ends_with(".order")
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        .ok_or_else(|| format!("{KEY} must name a workspace-root .order file"))?;
    let path = repository.join(name);
    let path = path
        .to_str()
        .filter(|s| !s.contains([',', '\r', '\n']))
        .ok_or_else(|| format!("invalid {KEY} path for the linker driver"))?;
    println!("cargo:rerun-if-changed={path}");
    let input = std::fs::read_to_string(path).map_err(|error| format!("{KEY}: {error}"))?;
    let mut lines = input.lines();
    let header = format!("# franken-node-startup-v1 {node} {engine}");
    if lines.next() != Some(header.as_str()) {
        return Err(format!(
            "{KEY} does not match the node and engine revisions"
        ));
    }
    let mut symbols = std::collections::HashSet::new();
    if !lines.all(|symbol| {
        (symbol.starts_with("_R") || symbol.starts_with("_ZN"))
            && symbol
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.$".contains(&b))
            && symbols.insert(symbol)
    }) {
        return Err(format!(
            "{KEY} contains an invalid or duplicate Rust symbol"
        ));
    }
    if symbols.is_empty() {
        return Err(format!("{KEY} contains no Rust symbols"));
    }
    println!("cargo:rustc-link-arg-bin=franken-node=-Wl,--symbol-ordering-file={path}");
    Ok(())
}

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed={SOURCE_GIT_SHA}");
    configure_linux_gnu_relr_packing();

    let declared = match env::var(SOURCE_GIT_SHA) {
        Ok(value) => {
            validate_git_sha(SOURCE_GIT_SHA, &value)?;
            Some(value)
        }
        Err(env::VarError::NotPresent) => None,
        Err(env::VarError::NotUnicode(_)) => {
            return Err(format!("{SOURCE_GIT_SHA} is not UTF-8"));
        }
    };
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .ok_or("CARGO_MANIFEST_DIR is required to identify FrankenNode source")?;
    let repository = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or("FrankenNode crate has no workspace root")?;
    let observed = repository_revision(repository)?;
    if let (Some(declared), Some(observed)) = (&declared, &observed)
        && declared != observed
    {
        return Err(format!(
            "{SOURCE_GIT_SHA} {declared} does not match FrankenNode repository HEAD {observed}"
        ));
    }
    let git_sha = declared
        .or(observed)
        .unwrap_or_else(|| "unknown".to_owned());

    // Validate the entire source set before emitting any identity. A failed
    // sibling check must never leave a partial set of cargo:rustc-env lines.
    let workspace_parent = repository.parent();
    let mut sibling_revisions = Vec::with_capacity(SIBLING_REPOS.len());
    for (dir_name, declared_env, out_env) in SIBLING_REPOS {
        println!("cargo:rerun-if-env-changed={declared_env}");
        let sibling_declared = match env::var(declared_env) {
            Ok(value) => {
                validate_git_sha(declared_env, &value)?;
                Some(value)
            }
            Err(env::VarError::NotPresent) => None,
            Err(env::VarError::NotUnicode(_)) => {
                return Err(format!("{declared_env} is not UTF-8"));
            }
        };
        let sibling_observed = match workspace_parent {
            Some(parent) => repository_revision(&parent.join(dir_name))?,
            None => None,
        };
        if let (Some(dec), Some(obs)) = (&sibling_declared, &sibling_observed)
            && dec != obs
        {
            return Err(format!(
                "{declared_env} {dec} does not match sibling {dir_name} HEAD {obs}"
            ));
        }
        let resolved = sibling_declared
            .or(sibling_observed)
            .unwrap_or_else(|| "unknown".to_owned());
        sibling_revisions.push((out_env, resolved));
    }

    let engine = sibling_revisions
        .iter()
        .find(|(key, _)| *key == "FRANKEN_ENGINE_GIT_SHA")
        .ok_or("missing engine revision slot")?;
    configure_startup_order(repository, &git_sha, &engine.1)?;
    println!("cargo:rustc-env=FRANKEN_NODE_GIT_SHA={git_sha}");
    for (out_env, resolved) in sibling_revisions {
        println!("cargo:rustc-env={out_env}={resolved}");
    }
    Ok(())
}
