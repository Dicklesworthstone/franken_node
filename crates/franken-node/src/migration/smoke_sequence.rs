//! Execute a preflighted native smoke plan serially under one deadline.
//! Each native receipt is verified before a later step can replace its file.

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;
use std::process::Output;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
pub(super) struct PreparedStep {
    pub(super) command: Command,
    pub(super) entry_path: PathBuf,
    pub(super) display: String,
    pub(super) arguments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepReceipt {
    pub step: usize,
    pub target: String,
    pub arguments: Vec<String>,
    pub exit_code: i32,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub native_receipt_sha256: String,
}

pub(super) fn stream_sha256(field: &[u8], bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"franken-node/migrate-validate-runtime-smoke/output-sha256/v1:");
    for part in [field, bytes] {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hex::encode(hash.finalize())
}

#[cfg(target_os = "linux")]
fn check_deadline(deadline: Instant) -> Result<()> {
    ensure!(
        Instant::now() < deadline,
        "native smoke sequence total deadline exhausted"
    );
    Ok(())
}

/// `prepare` resolves one entrypoint immediately before that step. It must
/// never run guest code. The caller has already parsed the complete plan and
/// supplies trusted native commands rooted in one private captured workspace.
#[cfg(target_os = "linux")]
pub(super) fn run<S>(
    steps: &[S],
    deadline: Instant,
    drain_timeout: Duration,
    control: &dyn Fn() -> Result<()>,
    mut prepare: impl FnMut(usize, &S) -> Result<PreparedStep>,
) -> Result<Vec<StepReceipt>> {
    use crate::runtime::safe_mode::AdmittedSafeModeScope;

    ensure!(
        !steps.is_empty() && steps.len() <= super::smoke_script::MAX_SMOKE_STEPS,
        "native smoke requires a nonempty bounded plan"
    );
    let mut receipts = Vec::new();
    let mut scopes = Vec::new();
    let mut working_dir = None;
    let mut output_bytes = 0_usize;
    for (index, step) in steps.iter().enumerate() {
        let result: Result<()> = (|| {
            check_deadline(deadline)?;
            control()?;
            let mut prepared = prepare(index, step)?;
            check_deadline(deadline)?;
            let cwd = prepared
                .command
                .get_current_dir()
                .context("native smoke command omitted working directory")?;
            ensure!(
                cwd.is_absolute() && cwd.canonicalize()?.as_path() == cwd && cwd.is_dir(),
                "native smoke working directory must remain canonical"
            );
            if let Some(expected) = &working_dir {
                ensure!(
                    expected == cwd,
                    "native smoke steps must share one working directory"
                );
            } else {
                working_dir = Some(cwd.to_owned());
            }
            ensure!(
                prepared.entry_path.starts_with(cwd),
                "native smoke entrypoint escaped its working directory"
            );
            scopes.push(AdmittedSafeModeScope::capture(&prepared.entry_path)?);
            let guarded = || {
                check_deadline(deadline)?;
                control()?;
                for scope in &scopes {
                    scope.enforce_reference_execution()?;
                }
                check_deadline(deadline)
            };
            guarded()?;
            let output = super::smoke_supervisor::run_command_guarded(
                &mut prepared.command,
                (
                    deadline.saturating_duration_since(Instant::now()),
                    drain_timeout,
                ),
                None,
                false,
                None,
                &guarded,
            )?;
            guarded()?;
            output_bytes = output_bytes
                .checked_add(output.stdout.len())
                .and_then(|bytes| bytes.checked_add(output.stderr.len()))
                .context("native smoke sequence output length overflow")?;
            ensure!(
                output_bytes <= 32 * 1024 * 1024,
                "native smoke sequence output exceeds 32 MiB"
            );
            let exit_code = output
                .status
                .code()
                .context("native runtime smoke process terminated by signal")?;
            if !output.status.success() {
                let error = serde_json::from_slice::<serde_json::Value>(&output.stdout)
                    .ok()
                    .filter(|report| {
                        report["schema_version"] == "franken-node/run-error-cli/v1"
                            && report["ok"] == false
                    })
                    .and_then(|report| report["error"].as_str().map(str::to_owned))
                    .map(|error| format!("error={error}; "))
                    .unwrap_or_default();
                let stderr: String = String::from_utf8_lossy(&output.stderr)
                    .chars()
                    .take(4096)
                    .collect();
                anyhow::bail!(
                    "native runtime `franken-node` exited with code {exit_code}; {error}stderr={}",
                    stderr.trim()
                );
            }
            let native_receipt_sha256 =
                verify_native_receipt(&output, working_dir.as_deref().unwrap())?;
            guarded()?;
            receipts.push(StepReceipt {
                step: index + 1,
                target: prepared.display,
                arguments: prepared.arguments,
                exit_code,
                stdout_sha256: stream_sha256(b"stdout", &output.stdout),
                stderr_sha256: stream_sha256(b"stderr", &output.stderr),
                native_receipt_sha256,
            });
            Ok(())
        })();
        result.with_context(|| {
            format!(
                "native smoke step {} of {} failed; later steps were not executed",
                index + 1,
                steps.len()
            )
        })?;
    }
    check_deadline(deadline)?;
    Ok(receipts)
}

pub(super) fn verify_native_receipt(output: &Output, working_dir: &Path) -> Result<String> {
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).context("franken-node smoke stdout was not JSON")?;
    ensure!(
        report.get("success").and_then(serde_json::Value::as_bool) == Some(true),
        "franken-node smoke output did not report success"
    );
    let receipt = report
        .get("receipt")
        .context("franken-node smoke output omitted receipt")?;
    let path = report
        .get("receipt_path")
        .and_then(serde_json::Value::as_str)
        .context("franken-node smoke output omitted receipt_path")?;
    let path = working_dir.join(path);
    let persisted = read_regular_json(&path, "persisted native smoke receipt")?;
    ensure!(
        &persisted == receipt,
        "franken-node smoke stdout receipt did not match persisted receipt"
    );
    let canonical = serde_json::to_vec(receipt)?;
    let decoded: serde_json::Value = serde_json::from_slice(&canonical)?;
    ensure!(
        &decoded == receipt,
        "native smoke receipt changed across JSON round-trip"
    );
    let mut hash = Sha256::new();
    hash.update(b"franken-node/migrate-validate-runtime-smoke/native-receipt/v1\0");
    hash.update((canonical.len() as u64).to_le_bytes());
    hash.update(canonical);
    Ok(hex::encode(hash.finalize()))
}

pub(super) fn read_regular_json(path: &Path, label: &str) -> Result<serde_json::Value> {
    #[cfg(target_os = "linux")]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        File::from(
            open(
                path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .with_context(|| format!("open {label}"))?,
        )
    };
    #[cfg(not(target_os = "linux"))]
    let file = File::open(path).with_context(|| format!("open {label}"))?;
    let metadata = file.metadata()?;
    const MAX_RECEIPT_BYTES: u64 = 10 * 1024 * 1024;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_RECEIPT_BYTES,
        "{label} must be a bounded regular file"
    );
    let mut bytes = Vec::new();
    file.take(MAX_RECEIPT_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_RECEIPT_BYTES,
        "{label} exceeded byte limit"
    );
    serde_json::from_slice(&bytes).with_context(|| format!("{label} was not JSON"))
}
