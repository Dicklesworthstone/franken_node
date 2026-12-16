//! Checked application: capture -> plan -> compare -> recheck -> install.
//!
//! The production entrypoint uses installed Node and the explicitly selected
//! native product, optionally requiring agreement with an explicit Bun runtime.
//! Validation is scoped to captured tests and persistent workspace changes;
//! it is not release certification, a sandbox or a globally atomic transaction.
//! Captured dependency metadata and the actual staged installation must pass
//! native admission before either comparison runtime executes. Findings remain
//! explicit review barriers, not scores that a passing test suite can outweigh.

use super::rewrite_transaction::{AppliedRewrite, Edit, RewriteTransaction};
use super::validation_suite::rewrite_candidate::{Replacement, RewriteCandidate};
use super::validation_suite::{SuiteReport, product_oracle::ProductReport};
use super::{MigrationRewriteAction, MigrationRewriteReport, MigrationValidateReport, run_rewrite};
#[cfg(test)]
use super::{MigrationValidationOptions, run_validate};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[path = "checked_commonjs.rs"]
mod checked_commonjs;

pub use super::dependency_admission;

/// Explicit primary-command opt-in. An invalid selection must not fall back to
/// the two-runtime checker. This is operator configuration, not project metadata.
pub const BUN_ENV: &str = "FRANKEN_NODE_CHECKED_REWRITE_BUN_BIN";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckedRewriteStatus {
    /// Every captured test passed, but the selected project was not modified.
    Validated,
    Applied,
    Unchanged,
    Rejected,
    Error,
}

/// Whether an autopilot run may install the candidate it measures. Both modes
/// execute captured project tests; Preview is not a static-only operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckedRewriteMode {
    Preview,
    Apply,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InstallationMode {
    Preview,
    OriginalBackup,
    GroupCommit,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CheckedRewriteReport {
    pub schema_version: String,
    pub project_path: String,
    pub status: CheckedRewriteStatus,
    pub release_certification: bool,
    pub static_validation: Option<MigrationValidateReport>,
    /// Native assessment of the same private input capture used for planning.
    /// Includes installed manifest identity, required routes and native/build
    /// markers; not registry-content authentication or compatibility proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependency_admission: Option<dependency_admission::DependencyAdmission>,
    pub rewrite: Option<MigrationRewriteReport>,
    /// Two-runtime measurements only. Never a projection of three-runtime data.
    pub validation: Option<SuiteReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_validation: Option<ProductReport>,
    /// Exact journal returned while this operation still owns the writer.
    /// This is local recovery identity, not a signature or a rollout grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction: Option<AppliedRewrite>,
    pub errors: Vec<String>,
}

impl CheckedRewriteReport {
    pub fn is_success(&self) -> bool {
        matches!(
            self.status,
            CheckedRewriteStatus::Validated
                | CheckedRewriteStatus::Applied
                | CheckedRewriteStatus::Unchanged
        )
    }
}

/// Execute only after the caller has approved both project execution and apply.
/// Opening the writer may recover a previously interrupted installation first.
/// A rejected new plan never reaches installation. Reports contain the existing
/// planner's source preimages; treat exported JSON as sensitive project data.
pub fn run(project: &Path, native_executable: &Path) -> CheckedRewriteReport {
    let bun = std::env::var_os(BUN_ENV).map(PathBuf::from);
    let archive_requested =
        std::env::var_os(super::validation_suite::native_replay::failure_capture::DIRECTORY_ENV)
            .is_some();
    run_selected(
        project,
        native_executable,
        bun.as_deref(),
        archive_requested,
    )
}

/// Explicit library entrypoint, independent of primary-command environment
/// selection. Both reference runtimes must agree before any new installation.
/// No capsule is requested by this API. The complete measurement is retained
/// in product_validation; the primary entrypoint additionally supports opt-in
/// three-runtime failure retention through FRANKEN_NODE_MIGRATION_FAILURE_DIR.
pub fn run_product(
    project: &Path,
    native_executable: &Path,
    bun_executable: &Path,
) -> CheckedRewriteReport {
    run_selected(project, native_executable, Some(bun_executable), false)
}

/// Audit, plan and compare a candidate under Node, Bun and the native product.
/// Preview never opens the writer or recovers a pending installation. Apply
/// uses the existing packed group-commit journal and returns its exact recovery
/// identity. No stage is promoted and no evidence is signed by this operation.
///
/// Callers must explicitly authorize project execution in either mode and
/// source modification in Apply mode. Disposable workspaces do not sandbox
/// external effects of the project tests.
pub fn run_autopilot(
    project: &Path,
    native_executable: &Path,
    bun_executable: &Path,
    mode: CheckedRewriteMode,
) -> CheckedRewriteReport {
    let installation = match mode {
        CheckedRewriteMode::Preview => InstallationMode::Preview,
        CheckedRewriteMode::Apply => InstallationMode::GroupCommit,
    };
    execute_with_evidence(project, installation, |candidate| {
        ensure!(
            bun_executable.is_absolute(),
            "autopilot requires an absolute trusted Bun executable path"
        );
        let report = candidate.validate_product(native_executable, bun_executable)?;
        ensure!(
            report.native_runtime.sha256 != report.node_runtime.sha256
                && report.native_runtime.sha256 != report.bun_runtime.sha256,
            "autopilot requires three distinct runtime executable hashes"
        );
        Ok(ValidationEvidence::Product(Box::new(report)))
    })
}

fn run_selected(
    project: &Path,
    native_executable: &Path,
    bun: Option<&Path>,
    archive_requested: bool,
) -> CheckedRewriteReport {
    run_with_evidence(project, |candidate| {
        if let Some(bun) = bun {
            ensure!(
                bun.is_absolute(),
                "{BUN_ENV} requires an absolute trusted Bun executable path"
            );
            let measured = if archive_requested {
                candidate.validate_product_retaining_failures(native_executable, bun)
            } else {
                candidate.validate_product(native_executable, bun)
            };
            measured.map(|report| ValidationEvidence::Product(Box::new(report)))
        } else {
            candidate
                .validate_native(native_executable)
                .map(|report| ValidationEvidence::Pair(Box::new(report)))
        }
    })
}

enum ValidationEvidence {
    Pair(Box<SuiteReport>),
    Product(Box<ProductReport>),
}

#[cfg(test)]
fn run_with_validator(
    project: &Path,
    validate: impl FnOnce(&RewriteCandidate) -> Result<SuiteReport>,
) -> CheckedRewriteReport {
    run_with_evidence(project, |candidate| {
        validate(candidate).map(|report| ValidationEvidence::Pair(Box::new(report)))
    })
}

fn run_with_evidence(
    project: &Path,
    validate: impl FnOnce(&RewriteCandidate) -> Result<ValidationEvidence>,
) -> CheckedRewriteReport {
    execute_with_evidence(project, InstallationMode::OriginalBackup, validate)
}

fn ensure_no_pending_rewrite(project: &Path) -> Result<()> {
    match std::fs::symlink_metadata(project.join(".migrate-backup/.franken-rewrite/pending.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
        Ok(_) => anyhow::bail!(
            "an unfinished rewrite requires explicit recovery; preview cannot certify the candidate or recover the installation"
        ),
    }
}

fn execute_with_evidence(
    project: &Path,
    installation: InstallationMode,
    validate: impl FnOnce(&RewriteCandidate) -> Result<ValidationEvidence>,
) -> CheckedRewriteReport {
    let mut report = CheckedRewriteReport {
        schema_version: "franken-node/checked-rewrite/v1".into(),
        project_path: project.to_string_lossy().into_owned(),
        status: CheckedRewriteStatus::Error,
        release_certification: false,
        static_validation: None,
        dependency_admission: None,
        rewrite: None,
        validation: None,
        product_validation: None,
        transaction: None,
        errors: Vec::new(),
    };
    let operation = (|| -> Result<()> {
        let project = project.canonicalize()?;
        report.project_path = project.to_string_lossy().into_owned();
        // A checked transaction plans and installs throughout this root.
        // Ordinary audit may select one nested package from a container, but
        // that narrower admission must never authorize a broader rewrite.
        ensure!(
            std::fs::symlink_metadata(project.join("package.json"))
                .is_ok_and(|metadata| metadata.file_type().is_file()),
            "checked rewrite requires a regular package.json at the selected project root; select the package directory explicitly"
        );
        // Own recovery/planning/validation/commit as one cooperative operation.
        // The lock is not inherited by the runtime processes (CLOEXEC).
        let control = crate::runtime::safe_mode::AdmittedSafeModeProject::capture(&project)?;
        let deadline = Instant::now() + Duration::from_secs(300);
        if installation == InstallationMode::Preview {
            ensure_no_pending_rewrite(&project)?;
        }
        RewriteCandidate::capture(&project, deadline)?.ensure_source_execution_allowed()?;
        let transaction = match installation {
            InstallationMode::Preview => None,
            InstallationMode::OriginalBackup => Some(RewriteTransaction::open(&project)?),
            InstallationMode::GroupCommit => {
                Some(RewriteTransaction::open_without_recovery(&project)?)
            }
        };
        // Recovery can change source inputs; capture again under the writer
        // lock rather than reusing the read-only containment preflight. Preview
        // instead retains a read-only snapshot and rechecks the complete tree.
        let mut candidate = RewriteCandidate::capture(&project, deadline)?;
        // This contains the complete captured source tree, even before any
        // runtime runs. Privacy cannot depend on a permissive caller umask.
        let temporary = tempfile::Builder::new()
            .prefix("franken-checked-rewrite-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let staged = temporary.path().join("project");
        candidate.stage_original(&staged)?;
        let mut prerequisites = super::run_validate_staged(&staged, deadline)?;
        prerequisites.project_path.clone_from(&report.project_path);
        let prerequisites_passed = prerequisites.is_pass();
        let dependency_error = prerequisites.dependency_admission_error.clone();
        let dependency_reviews = prerequisites
            .dependency_admission
            .as_ref()
            .map_or(0, |admission| admission.findings.len());
        report.dependency_admission = prerequisites.dependency_admission.clone();
        report.static_validation = Some(prerequisites);
        if !prerequisites_passed {
            report.status = CheckedRewriteStatus::Rejected;
            report.errors.push(match dependency_error {
                Some(error) => format!(
                    "dependency metadata admission failed: {error}; no runtime or new rewrite installation attempted"
                ),
                None if dependency_reviews > 0 => format!(
                    "{dependency_reviews} dependency review findings; no runtime or new rewrite installation attempted"
                ),
                None => "static prerequisites failed; no runtime or new rewrite installation attempted".into(),
            });
            return Ok(());
        }
        // Ordinary audit remains metadata-only. The internal prerequisite
        // path above inspects this exact immutable stage and preserves any
        // optional omission evidence together with installed review barriers.
        // Never replace that assessment with a free-standing metadata report.
        ensure!(
            report
                .dependency_admission
                .as_ref()
                .is_some_and(|admission| admission.installation_checked),
            "checked execution requires completed staged dependency inspection"
        );
        let mut plan = run_rewrite(&staged, false)?;
        // We do not rename .cjs files, change package type, or relink a module
        // graph. Refine legacy format-conversion proposals into literal-only
        // CommonJS candidates before any runtime sees or approves those bytes.
        checked_commonjs::refine(&mut plan, deadline)?;
        plan.project_path.clone_from(&report.project_path);
        let manual_review = plan.manual_review_items;
        report.rewrite = Some(plan);
        if manual_review != 0 {
            report.status = CheckedRewriteStatus::Rejected;
            report.errors.push(format!(
                "{manual_review} unresolved manual review items; checked apply refused"
            ));
            return Ok(());
        }
        let plan = report.rewrite.as_ref().expect("plan just stored");
        ensure!(
            plan.rewrites_planned == plan.rollback_entries.len(),
            "rewrite plan and preimage inventory disagree"
        );
        let recheck_root_operand = super::smoke_directory::changed_root_operand(plan)?;
        if recheck_root_operand {
            super::smoke_directory::check_siblings(&project)?;
        }
        let replacements: Vec<_> = plan
            .rollback_entries
            .iter()
            .map(|edit| Replacement {
                path: &edit.path,
                before: edit.original_content.as_bytes(),
                after: edit.rewritten_content.as_bytes(),
            })
            .collect();
        candidate.prepare(&replacements)?;
        // The selected executor runs ONCE against these captured inputs. Keep
        // its evidence in its original schema and use the corresponding full
        // admission check. Never rerun a pair or drop Bun to rescue a failure.
        let (admission, infrastructure_error) = match validate(&candidate)? {
            ValidationEvidence::Pair(validation) => {
                let admission = candidate.check_validation(&validation);
                let infrastructure_error = validation.verdict == "ERROR";
                report.validation = Some(*validation);
                (admission, infrastructure_error)
            }
            ValidationEvidence::Product(validation) => {
                let admission = candidate.check_product_validation(&validation);
                let infrastructure_error = validation.verdict == "ERROR";
                report.product_validation = Some(*validation);
                (admission, infrastructure_error)
            }
        };
        if let Err(error) = admission {
            report.status = if infrastructure_error {
                CheckedRewriteStatus::Error
            } else {
                CheckedRewriteStatus::Rejected
            };
            report.errors.push(format!("candidate did not pass complete process and filesystem comparison; new rewrites not installed: {error:#}"));
            return Ok(());
        }
        // Include unchanged dependencies/configuration in this check, not only
        // the edit preimages rechecked by the transaction writer itself.
        candidate.ensure_source_unchanged()?;
        if recheck_root_operand {
            super::smoke_directory::check_siblings(&project)?;
        }
        control.enforce()?;
        candidate.ensure_execution_allowed()?;
        if installation == InstallationMode::Preview {
            ensure_no_pending_rewrite(&project)?;
            report.status = CheckedRewriteStatus::Validated;
            return Ok(());
        }
        let plan = report
            .rewrite
            .as_mut()
            .expect("plan retained through validation");
        let edits: Vec<_> = plan
            .rollback_entries
            .iter()
            .map(|entry| Edit {
                path: &entry.path,
                before: entry.original_content.as_bytes(),
                after: entry.rewritten_content.as_bytes(),
            })
            .collect();
        let Some(transaction) = transaction else {
            anyhow::bail!("source installation requires the retained rewrite writer");
        };
        report.transaction = match installation {
            InstallationMode::OriginalBackup => transaction.apply_with_receipt(&edits)?,
            InstallationMode::GroupCommit => transaction.apply_group_commit_with_receipt(&edits)?,
            InstallationMode::Preview => anyhow::bail!("preview cannot install source changes"),
        };
        plan.apply_mode = true;
        plan.rewrites_applied = plan.rewrites_planned;
        for entry in &mut plan.entries {
            entry.applied = matches!(
                entry.action,
                MigrationRewriteAction::PinNodeEngine
                    | MigrationRewriteAction::RewritePackageScript
                    | MigrationRewriteAction::RewriteCommonJsRequire
                    | MigrationRewriteAction::RewriteEsmImport
            );
        }
        report.status = if plan.rewrites_applied == 0 {
            CheckedRewriteStatus::Unchanged
        } else {
            CheckedRewriteStatus::Applied
        };
        Ok(())
    })();
    if let Err(error) = operation {
        report.status = CheckedRewriteStatus::Error;
        report.errors.push(format!("{error:#}"));
    }
    report
}

pub fn render(report: &CheckedRewriteReport) -> String {
    let mut text = format!(
        "franken-node migrate rewrite --apply --verify\ntarget: {}\nstatus: {:?}\n",
        report.project_path, report.status
    );
    if let Some(dependencies) = &report.dependency_admission {
        let _ = writeln!(
            text,
            "dependency_packages={} dependency_manifests={} dependency_review_findings={}",
            dependencies.packages_scanned,
            dependencies.manifests_scanned,
            dependencies.findings.len()
        );
        let _ = writeln!(
            text,
            "dependency_installation_checked={} installed_packages={}",
            dependencies.installation_checked, dependencies.installed_packages_scanned
        );
        for finding in &dependencies.findings {
            let _ = writeln!(
                text,
                "dependency_review={} source={} package={} location={}: {}",
                finding.code,
                finding.source,
                finding.package,
                finding.package_path.as_deref().unwrap_or("<declaration>"),
                finding.detail
            );
        }
        for omitted in &dependencies.omitted_optional_dependencies {
            let _ = writeln!(
                text,
                "dependency_omitted_optional={} absent_path={} retained_findings={}",
                omitted.package_path,
                omitted.absent_path,
                omitted.findings.len()
            );
            for finding in &omitted.findings {
                let _ = writeln!(
                    text,
                    "dependency_omitted_review={} source={} package={}: {}",
                    finding.code, finding.source, finding.package, finding.detail
                );
            }
        }
        let _ = writeln!(text, "{}", dependencies.scope);
    }
    if let Some(plan) = &report.rewrite {
        let _ = writeln!(
            text,
            "rewrites_planned={} rewrites_applied={} manual_review_items={}",
            plan.rewrites_planned, plan.rewrites_applied, plan.manual_review_items
        );
    }
    if let Some(transaction) = &report.transaction {
        let _ = writeln!(
            text,
            "source_transaction={} journal_sha256={} files={}",
            transaction.transaction_id, transaction.journal_sha256, transaction.files
        );
    }
    if let Some(validation) = &report.validation {
        let _ = writeln!(
            text,
            "validation={} tests={} passed={} failed={} errored={} skipped={}",
            validation.verdict,
            validation.total_tests,
            validation.passed,
            validation.failed,
            validation.errored,
            validation.skipped
        );
    }
    if let Some(validation) = &report.product_validation {
        let _ = writeln!(
            text,
            "product_validation={} oracle={} tests={} passed={} failed={} errored={} skipped={}",
            validation.verdict,
            validation.oracle,
            validation.total_tests,
            validation.passed,
            validation.failed,
            validation.errored,
            validation.skipped
        );
        if let Some(capture) = &validation.failure_capture {
            let _ = writeln!(text, "product_failure_capture={capture:?}");
        }
    }
    for error in &report.errors {
        let _ = writeln!(text, "{error}");
    }
    let _ = writeln!(
        text,
        "Captured-test validation only; release_certification=false."
    );
    text
}

#[cfg(test)]
mod tests {
    use super::super::{
        AuditOutputFormat, MigrationCategory, MigrationSeverity, render_audit_report, run_audit,
        run_one_command_report,
    };
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;

    fn project() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{"name":"checked","type":"module","engines":{"node":">=20"}}"#,
        )
        .unwrap();
        fs::write(
            root.path().join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{}}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join("helper.mjs"),
            "import { basename } from \"path\";\nexport const value = basename('/tmp/42');\n",
        )
        .unwrap();
        fs::write(
            root.path().join("case.test.mjs"),
            "import { value } from './helper.mjs';\nconsole.log(value);\n",
        )
        .unwrap();
        root
    }
    fn omitted_optional_project() -> tempfile::TempDir {
        let root = project();
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.path().join("package.json")).unwrap()).unwrap();
        manifest["optionalDependencies"] = serde_json::json!({"fsevents":"^2"});
        fs::write(
            root.path().join("package.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            root.path().join("package-lock.json"),
            serde_json::to_vec(&serde_json::json!({
                "lockfileVersion":3,
                "packages":{
                    "":manifest,
                    "node_modules/fsevents":{
                        "version":"2.3.3","optional":true,"hasInstallScript":true,"os":["darwin"]
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        root
    }

    fn node_pair(project: &Path) -> CheckedRewriteReport {
        run_with_validator(project, RewriteCandidate::validate_node_pair)
    }
    fn source(root: &Path) -> String {
        fs::read_to_string(root.join("helper.mjs")).unwrap()
    }

    // These tests use actual Node/Node execution to isolate orchestration and
    // source recovery. They do not qualify the production native triad.
    fn pair_evidence(candidate: &RewriteCandidate) -> Result<ValidationEvidence> {
        candidate
            .validate_node_pair()
            .map(|report| ValidationEvidence::Pair(Box::new(report)))
    }

    #[test]
    fn staged_root_directory_rewrite_rechecks_original_node_siblings() {
        for shadow_before_validation in [true, false] {
            let parent = tempfile::tempdir().unwrap();
            let root = parent.path().join("app");
            let source_project = project();
            fs::rename(source_project.path(), &root).unwrap();
            let manifest = r#"{"name":"checked","type":"module","engines":{"node":">=20"},"main":"helper.mjs","scripts":{"start":"node . --flag"}}"#;
            fs::write(root.join("package.json"), manifest).unwrap();
            let sibling = root.with_extension("js");
            if shadow_before_validation {
                fs::write(&sibling, "console.log('outside');").unwrap();
            }
            let mut called = false;
            let report = run_with_evidence(&root, |candidate| {
                called = true;
                assert!(
                    !shadow_before_validation,
                    "a private stage cannot hide a sibling"
                );
                let result = pair_evidence(candidate)?;
                fs::write(&sibling, "console.log('added during validation');")?;
                Ok(result)
            });
            assert_eq!(called, !shadow_before_validation, "{report:#?}");
            assert!(
                report
                    .errors
                    .iter()
                    .any(|error| error.contains("ambiguous sibling")),
                "{report:#?}"
            );
            assert_eq!(
                fs::read_to_string(root.join("package.json")).unwrap(),
                manifest
            );
        }
    }

    #[test]
    fn checked_apply_accepts_proven_platform_omissions_and_retains_metadata_review() {
        let root = omitted_optional_project();
        let original = source(root.path());
        let lock = fs::read(root.path().join("package-lock.json")).unwrap();
        let metadata = run_audit(root.path()).unwrap();
        let original_findings = &metadata.dependency_admission.as_ref().unwrap().findings;
        assert!(
            original_findings
                .iter()
                .any(|finding| finding.code == "install_script")
        );
        assert!(
            !run_validate(
                root.path(),
                MigrationValidationOptions {
                    static_only: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .is_pass()
        );

        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert_eq!(report.validation.as_ref().unwrap().passed, 1);
        let staged = report.static_validation.as_ref().unwrap();
        let dependencies = report.dependency_admission.as_ref().unwrap();
        assert!(staged.is_pass());
        assert_eq!(staged.dependency_admission.as_ref(), Some(dependencies));
        assert!(dependencies.installation_checked && !dependencies.requires_review());
        assert_eq!(dependencies.omitted_optional_dependencies.len(), 1);
        let omitted = &dependencies.omitted_optional_dependencies[0];
        assert_eq!(omitted.package_path, "node_modules/fsevents");
        assert_eq!(&omitted.findings, original_findings);
        assert!(source(root.path()).contains("\"node:path\""));
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/helper.mjs")).unwrap(),
            original,
        );
        assert_eq!(
            fs::read(root.path().join("package-lock.json")).unwrap(),
            lock
        );
        assert!(!root.path().join("node_modules").exists());
        let text = render(&report);
        assert!(text.contains("dependency_omitted_optional=node_modules/fsevents"));
        assert!(text.contains("dependency_omitted_review=install_script"));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json["dependency_admission"]["omitted_optional_dependencies"][0]["findings"][0]["code"],
            "install_script",
        );
        assert!(
            run_audit(root.path())
                .unwrap()
                .dependency_admission
                .unwrap()
                .requires_review()
        );
        let repeated = node_pair(root.path());
        assert_eq!(
            repeated.status,
            CheckedRewriteStatus::Unchanged,
            "{repeated:#?}"
        );
    }

    #[test]
    fn optional_omission_cannot_clear_unrelated_static_or_module_review() {
        for issue in ["risky-build", "dynamic-module"] {
            let root = omitted_optional_project();
            if issue == "risky-build" {
                let mut manifest: serde_json::Value =
                    serde_json::from_slice(&fs::read(root.path().join("package.json")).unwrap())
                        .unwrap();
                manifest["scripts"] =
                    serde_json::json!({"build":"curl https://example.invalid/build"});
                fs::write(
                    root.path().join("package.json"),
                    serde_json::to_vec(&manifest).unwrap(),
                )
                .unwrap();
            } else {
                fs::write(
                    root.path().join("helper.mjs"),
                    "const specifier = 'path';\nexport const value = (await import(specifier)).basename('/tmp/42');\n",
                ).unwrap();
            }
            let original = source(root.path());
            let report = run_with_evidence(root.path(), |_| {
                panic!("unrelated review must prevent every comparison runtime")
            });
            assert_eq!(
                report.status,
                CheckedRewriteStatus::Rejected,
                "{issue}: {report:#?}"
            );
            let dependencies = report.dependency_admission.as_ref().unwrap();
            assert!(dependencies.installation_checked && !dependencies.requires_review());
            assert_eq!(dependencies.omitted_optional_dependencies.len(), 1);
            if issue == "risky-build" {
                assert!(!report.static_validation.as_ref().unwrap().is_pass());
                assert!(report.rewrite.is_none());
            } else {
                assert!(report.static_validation.as_ref().unwrap().is_pass());
                assert!(report.rewrite.as_ref().unwrap().manual_review_items > 0);
            }
            assert!(report.validation.is_none() && report.product_validation.is_none());
            assert_eq!(source(root.path()), original);
            assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
        }
    }

    #[test]
    fn native_version_mismatch_cannot_become_a_checked_optional_omission() {
        let root = omitted_optional_project();
        let original = source(root.path());
        let mut manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(root.path().join("package.json")).unwrap()).unwrap();
        manifest["optionalDependencies"] = serde_json::json!({"bcrypt":"^2"});
        fs::write(
            root.path().join("package.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(
            root.path().join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{
                "node_modules/bcrypt":{"version":"1.0.0","optional":true,"hasInstallScript":true}
            }}"#,
        )
        .unwrap();
        let report = run_with_evidence(root.path(), |_| {
            panic!("a native marker must never conceal a stale optional pin")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        let dependencies = report.dependency_admission.as_ref().unwrap();
        assert!(!dependencies.installation_checked);
        assert!(dependencies.omitted_optional_dependencies.is_empty());
        assert!(
            dependencies
                .findings
                .iter()
                .any(|finding| finding.code == "native_addon")
        );
        assert!(
            dependencies
                .findings
                .iter()
                .any(|finding| finding.code == "dependency_version_mismatch")
        );
        assert!(!report.static_validation.as_ref().unwrap().is_pass());
        assert!(
            report.rewrite.is_none()
                && report.validation.is_none()
                && report.product_validation.is_none()
        );
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn public_autopilot_reaches_runtime_selection_after_verified_optional_absence() {
        let root = omitted_optional_project();
        let executables = tempfile::tempdir().unwrap();
        let original = source(root.path());
        let report = run_autopilot(
            root.path(),
            &executables.path().join("missing-native"),
            &executables.path().join("missing-bun"),
            CheckedRewriteMode::Preview,
        );
        // Missing runtimes are still errors. This demonstrates that the public
        // command reaches runtime selection, not that a native triad passed.
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert!(report.static_validation.as_ref().unwrap().is_pass());
        assert!(
            report
                .dependency_admission
                .as_ref()
                .unwrap()
                .installation_checked
        );
        assert_eq!(
            report
                .dependency_admission
                .as_ref()
                .unwrap()
                .omitted_optional_dependencies
                .len(),
            1,
        );
        assert!(report.rewrite.is_some());
        assert!(report.validation.is_none() && report.product_validation.is_none());
        assert!(report.transaction.is_none());
        assert_eq!(source(root.path()), original);
    }

    #[test]
    fn nested_staged_omission_evidence_keeps_every_path_relative_to_the_audit_root() {
        let selected = omitted_optional_project();
        let container = tempfile::tempdir().unwrap();
        let app = container.path().join("app");
        fs::create_dir(&app).unwrap();
        for name in [
            "package.json",
            "package-lock.json",
            "helper.mjs",
            "case.test.mjs",
        ] {
            fs::write(
                app.join(name),
                fs::read(selected.path().join(name)).unwrap(),
            )
            .unwrap();
        }
        let report = super::super::run_validate_staged(
            container.path(),
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        assert!(report.is_pass(), "{report:#?}");
        let dependencies = report.dependency_admission.unwrap();
        assert!(
            dependencies
                .inputs
                .iter()
                .all(|input| input.path.starts_with("app/"))
        );
        let omitted = &dependencies.omitted_optional_dependencies[0];
        assert_eq!(omitted.package_path, "app/node_modules/fsevents");
        assert_eq!(omitted.absent_path, "app/node_modules");
        assert!(omitted.findings.iter().all(|finding| {
            finding.source.starts_with("app/")
                && finding.package_path.as_deref() == Some("app/node_modules/fsevents")
        }));
    }

    #[test]
    fn autopilot_preview_measures_candidate_without_creating_source_or_recovery_state() {
        let root = project();
        let before =
            RewriteCandidate::capture(root.path(), Instant::now() + Duration::from_secs(30))
                .unwrap();
        let original = source(root.path());
        let report = execute_with_evidence(root.path(), InstallationMode::Preview, pair_evidence);
        assert_eq!(
            report.status,
            CheckedRewriteStatus::Validated,
            "{report:#?}"
        );
        assert!(report.is_success());
        assert!(report.transaction.is_none());
        let plan = report.rewrite.as_ref().unwrap();
        assert_eq!(plan.rewrites_planned, 1);
        assert_eq!(plan.rewrites_applied, 0);
        assert!(!plan.apply_mode);
        let measured = report.validation.as_ref().unwrap();
        assert_eq!(measured.verdict, "PASS");
        assert_eq!(measured.passed, 1);
        assert_ne!(measured.input_sha256, measured.candidate_input_sha256);
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup").exists());
        assert!(!root.path().join(".franken-node").exists());
        before.ensure_source_unchanged().unwrap();
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "VALIDATED");
        assert!(json.get("transaction").is_none());
        assert!(!report.release_certification);
    }

    #[test]
    fn autopilot_preview_refuses_pending_recovery_before_running_any_test() {
        let root = project();
        let pending = root
            .path()
            .join(".migrate-backup/.franken-rewrite/pending.json");
        fs::create_dir_all(pending.parent().unwrap()).unwrap();
        let journal = b"retained unfinished journal; preview must not parse or recover it";
        fs::write(&pending, journal).unwrap();
        let original = source(root.path());
        let report = execute_with_evidence(root.path(), InstallationMode::Preview, |_| {
            panic!("an unfinished rewrite must precede runtime execution")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("unfinished rewrite"))
        );
        assert!(report.transaction.is_none() && report.validation.is_none());
        assert_eq!(fs::read(&pending).unwrap(), journal);
        assert_eq!(source(root.path()), original);
        assert!(!pending.parent().unwrap().join("lock").exists());
    }

    #[test]
    fn autopilot_preview_refuses_changes_to_the_measured_source() {
        let root = project();
        let changed = "export const value = 99;\n";
        let report = execute_with_evidence(root.path(), InstallationMode::Preview, |candidate| {
            let measured = pair_evidence(candidate)?;
            fs::write(root.path().join("helper.mjs"), changed)?;
            Ok(measured)
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("project changed"))
        );
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert_eq!(source(root.path()), changed);
        assert!(report.transaction.is_none());
        assert!(!root.path().join(".migrate-backup").exists());
    }

    #[test]
    fn autopilot_apply_returns_the_packed_transaction_that_restores_its_exact_preimage() {
        use super::super::rollback::{RollbackStatus, run_pinned};
        let root = project();
        let original = source(root.path());
        let report =
            execute_with_evidence(root.path(), InstallationMode::GroupCommit, pair_evidence);
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert!(source(root.path()).contains("node:path"));
        let transaction = report.transaction.as_ref().unwrap();
        assert_eq!(transaction.files, 1);
        assert_eq!(transaction.journal_sha256.len(), 64);
        let session = root
            .path()
            .join(".migrate-backup/.franken-rewrite")
            .join(&transaction.transaction_id);
        let journal: serde_json::Value =
            serde_json::from_slice(&fs::read(session.join("applied.json")).unwrap()).unwrap();
        assert_eq!(
            journal["schema_version"],
            super::super::rewrite_transaction::PACKED_JOURNAL_VERSION
        );
        assert!(session.join("session.pack").is_file());
        let restored = run_pinned(
            root.path(),
            &transaction.transaction_id,
            &transaction.journal_sha256,
            true,
        );
        assert_eq!(restored.status, RollbackStatus::RolledBack, "{restored:#?}");
        assert_eq!(source(root.path()), original);
        assert!(render(&report).contains(&transaction.transaction_id));
        assert_eq!(
            serde_json::from_value::<CheckedRewriteReport>(serde_json::to_value(&report).unwrap())
                .unwrap()
                .transaction,
            report.transaction
        );
    }

    #[test]
    fn autopilot_apply_refuses_incomplete_measurement_without_a_transaction() {
        let root = project();
        let original = source(root.path());
        let report =
            execute_with_evidence(root.path(), InstallationMode::GroupCommit, |candidate| {
                let mut measured = candidate.validate_node_pair()?;
                measured.cases.clear();
                Ok(ValidationEvidence::Pair(Box::new(measured)))
            });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        assert!(report.transaction.is_none());
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        let history = super::super::rollback::run(root.path(), None, false);
        assert_eq!(
            history.status,
            super::super::rollback::RollbackStatus::History
        );
        assert!(history.history.is_empty());
    }

    #[test]
    fn autopilot_unchanged_candidate_does_not_invent_a_recovery_identity() {
        let root = project();
        fs::write(
            root.path().join("helper.mjs"),
            "import { basename } from \"node:path\";\nexport const value = basename('/tmp/42');\n",
        )
        .unwrap();
        let report =
            execute_with_evidence(root.path(), InstallationMode::GroupCommit, pair_evidence);
        assert_eq!(
            report.status,
            CheckedRewriteStatus::Unchanged,
            "{report:#?}"
        );
        assert!(report.transaction.is_none());
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
    }

    fn assert_dependency_rejection(root: &Path, code: &str) {
        let original = source(root);
        let report = run_with_evidence(root, |_| {
            panic!("dependency review must precede every validation runtime")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        let admission = report.dependency_admission.as_ref().unwrap();
        let static_report = report.static_validation.as_ref().unwrap();
        assert!(!static_report.is_pass());
        assert_eq!(static_report.dependency_admission.as_ref(), Some(admission));
        assert!(
            admission
                .findings
                .iter()
                .any(|finding| finding.code == code)
        );
        assert!(report.rewrite.is_none());
        assert!(report.validation.is_none() && report.product_validation.is_none());
        assert_eq!(source(root), original);
        assert!(!root.join(".migrate-backup/helper.mjs").exists());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "REJECTED");
        assert!(
            json["dependency_admission"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["code"] == code)
        );
        let text = render(&report);
        assert!(text.contains(&format!("dependency_review={code}")));
        assert!(text.contains("no runtime or new rewrite installation attempted"));
    }

    #[test]
    fn safe_mode_nested_checked_scope_refuses_before_writer_or_validator() {
        use crate::runtime::safe_mode::{SafeModeController, SafeModeEntryReason};
        let root = project();
        let nested = root.path().join("nested");
        fs::create_dir(&nested).unwrap();
        fs::rename(
            root.path().join("case.test.mjs"),
            nested.join("case.test.mjs"),
        )
        .unwrap();
        let mut controller = SafeModeController::with_default_config();
        controller.enter_safe_mode(
            SafeModeEntryReason::ExplicitFlag,
            "2026-11-11T00:00:00Z",
            "trusted",
            Vec::new(),
        );
        let state = nested.join(".franken-node/safe-mode/state.json");
        fs::create_dir_all(state.parent().unwrap()).unwrap();
        fs::write(&state, serde_json::to_vec(&controller).unwrap()).unwrap();
        let before = source(root.path());
        let report =
            run_with_evidence(root.path(), |_| panic!("safe mode must prevent validation"));
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert!(
            report.errors.iter().any(|message| message.contains("safe")),
            "{report:#?}"
        );
        assert_eq!(source(root.path()), before);
        assert!(!root.path().join(".migrate-backup").exists());
    }

    #[test]
    fn native_dependency_admission_blocks_nested_native_addons_before_execution() {
        let root = project();
        fs::write(
            root.path().join("package-lock.json"),
            r#"{
            "lockfileVersion":3,"packages":{
                "":{},"node_modules/ordinary":{"version":"1.0.0"},
                "node_modules/ordinary/node_modules/sharp":{"version":"0.33.0","optional":true}
            }}"#,
        )
        .unwrap();
        // Optional absence is admissible only after inspection; a physically
        // present nested native package retains the original review barrier.
        for (path, manifest) in [
            (
                "node_modules/ordinary",
                r#"{"name":"ordinary","version":"1.0.0"}"#,
            ),
            (
                "node_modules/ordinary/node_modules/sharp",
                r#"{"name":"sharp","version":"0.33.0"}"#,
            ),
        ] {
            fs::create_dir_all(root.path().join(path)).unwrap();
            fs::write(root.path().join(path).join("package.json"), manifest).unwrap();
        }
        assert_dependency_rejection(root.path(), "native_addon");
    }

    #[test]
    fn native_dependency_admission_blocks_recorded_install_scripts_before_execution() {
        let root = project();
        fs::write(
            root.path().join("package-lock.json"),
            r#"{
            "lockfileVersion":3,"packages":{
                "":{},"node_modules/ordinary":{"version":"1.0.0","hasInstallScript":true}
            }}"#,
        )
        .unwrap();
        assert_dependency_rejection(root.path(), "install_script");
    }

    #[test]
    fn native_dependency_admission_blocks_unrepresented_peer_declarations() {
        let root = project();
        fs::write(
            root.path().join("package.json"),
            r#"{
            "name":"checked","type":"module","engines":{"node":">=20"},
            "peerDependencies":{"ordinary":"^1"}
        }"#,
        )
        .unwrap();
        assert_dependency_rejection(root.path(), "unresolved_declaration");
    }

    #[test]
    fn native_dependency_admission_refuses_ambiguous_json_before_execution() {
        let root = project();
        let original = source(root.path());
        fs::write(root.path().join("package-lock.json"), r#"{
            "lockfileVersion":3,"packages":{
                "node_modules/ordinary":{"version":"1","hasInstallScript":true,"hasInstallScript":false}
            }}"#).unwrap();
        let report = run_with_evidence(root.path(), |_| {
            panic!("ambiguous dependency metadata must not execute")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("duplicate dependency JSON member"))
        );
        assert!(!report.static_validation.as_ref().unwrap().is_pass());
        assert!(
            report.rewrite.is_none()
                && report.validation.is_none()
                && report.product_validation.is_none()
        );
        assert!(report.dependency_admission.is_none());
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn native_dependency_admission_is_shared_by_public_pair_and_product_entrypoints() {
        let root = project();
        fs::write(
            root.path().join("package-lock.json"),
            r#"{
            "lockfileVersion":3,"packages":{"node_modules/sharp":{"version":"0.33.0"}}}
        "#,
        )
        .unwrap();
        for report in [
            run_selected(root.path(), Path::new("/absent/native"), None, false),
            run_product(
                root.path(),
                Path::new("/absent/native"),
                Path::new("/absent/bun"),
            ),
        ] {
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            assert!(
                report
                    .dependency_admission
                    .as_ref()
                    .unwrap()
                    .requires_review()
            );
            assert!(report.rewrite.is_none());
            assert!(report.validation.is_none() && report.product_validation.is_none());
        }
    }

    #[test]
    fn checked_installed_admission_preserves_stronger_evidence_than_static_audit() {
        for (installed_manifest, code) in [
            (
                Some(r#"{"name":"ordinary","version":"1.9.0"}"#),
                Some("installed_identity_mismatch"),
            ),
            (
                Some(
                    r#"{"name":"ordinary","version":"1.2.3","scripts":{"postinstall":"never-execute-this-hook"}}"#,
                ),
                Some("install_script"),
            ),
            (None, Some("missing_installed_dependency")),
            (Some(r#"{"name":"ordinary","version":"1.2.3"}"#), None),
        ] {
            let root = project();
            fs::write(
                root.path().join("package.json"),
                r#"{"name":"checked","type":"module","engines":{"node":">=20"},"dependencies":{"ordinary":"^1"}}"#,
            )
            .unwrap();
            fs::write(
                root.path().join("package-lock.json"),
                r#"{"lockfileVersion":3,"packages":{
                    "":{"dependencies":{"ordinary":"^1"}},
                    "node_modules/ordinary":{"version":"1.2.3"}
                }}"#,
            )
            .unwrap();
            if let Some(installed_manifest) = installed_manifest {
                fs::create_dir_all(root.path().join("node_modules/ordinary")).unwrap();
                fs::write(
                    root.path().join("node_modules/ordinary/package.json"),
                    installed_manifest,
                )
                .unwrap();
                fs::write(
                    root.path().join("node_modules/ordinary/index.js"),
                    "module.exports = 42;\n",
                )
                .unwrap();
            }
            let original = source(root.path());
            let report = run_with_evidence(root.path(), |_| {
                assert!(code.is_none(), "unadmitted installation must not execute");
                anyhow::bail!("valid captured installation reached candidate validation")
            });
            let static_report = report.static_validation.as_ref().unwrap();
            assert_eq!(static_report.is_pass(), code.is_none(), "{report:#?}");
            let installed = report.dependency_admission.as_ref().unwrap();
            assert_eq!(static_report.dependency_admission.as_ref(), Some(installed));
            assert!(installed.installation_checked, "{report:#?}");
            if let Some(code) = code {
                assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
                assert!(
                    installed
                        .findings
                        .iter()
                        .any(|finding| finding.code == code)
                );
                assert!(report.rewrite.is_none());
            } else {
                assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
                assert!(report.errors.iter().any(|error| {
                    error.contains("valid captured installation reached candidate validation")
                }));
                assert!(!installed.requires_review());
                assert_eq!(installed.installed_packages_scanned, 1);
                let input = installed
                    .inputs
                    .iter()
                    .find(|input| input.path == "node_modules/ordinary/package.json")
                    .unwrap();
                let bytes = installed_manifest.unwrap().as_bytes();
                assert_eq!(input.bytes, bytes.len());
                assert_eq!(input.sha256, hex::encode(Sha256::digest(bytes)));
                assert!(report.rewrite.is_some());
            }
            assert!(report.validation.is_none() && report.product_validation.is_none());
            assert_eq!(source(root.path()), original);
            assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
        }
    }

    #[test]
    fn native_dependency_admission_keeps_exact_staged_metadata_evidence() {
        let root = project();
        let original = source(root.path());
        let lock =
            br#"{"lockfileVersion":3,"packages":{"node_modules/ordinary":{"version":"1.0.0"}}}"#;
        fs::write(root.path().join("package-lock.json"), lock).unwrap();
        let report = run_with_evidence(root.path(), |_| {
            // A clean admission reaches the selected executor, but does not
            // turn absence of a measurement into a successful installation.
            fs::write(
                root.path().join("package-lock.json"),
                "changed after capture",
            )?;
            anyhow::bail!("validator intentionally stopped after dependency admission")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        let admission = report.dependency_admission.as_ref().unwrap();
        assert!(!admission.requires_review());
        let captured = admission
            .inputs
            .iter()
            .find(|input| input.path == "package-lock.json")
            .unwrap();
        assert_eq!(captured.bytes, lock.len());
        assert_eq!(captured.sha256, hex::encode(Sha256::digest(lock)));
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn primary_audit_and_static_validate_capture_complete_npm_metadata_without_installed_modules() {
        let root = project();
        let manifest = br#"{"name":"checked","type":"module","engines":{"node":">=20"},"dependencies":{"ordinary":"^1.0.0"}}"#;
        let lock = br#"{"lockfileVersion":3,"packages":{
            "":{"dependencies":{"ordinary":"^1.0.0"}},
            "node_modules/ordinary":{"version":"1.2.0","dependencies":{"safe":"~2.0.0"}},
            "node_modules/safe":{"version":"2.0.3"}
        }}"#;
        fs::write(root.path().join("package.json"), manifest).unwrap();
        fs::write(root.path().join("package-lock.json"), lock).unwrap();
        assert!(!root.path().join("node_modules").exists());

        let audit = run_audit(root.path()).unwrap();
        let admission = audit.dependency_admission.as_ref().unwrap();
        assert_eq!(admission.packages_scanned, 2);
        assert_eq!(admission.manifests_scanned, 1);
        assert!(!admission.installation_checked);
        assert_eq!(admission.installed_packages_scanned, 0);
        assert!(admission.findings.is_empty());
        assert!(audit.dependency_admission_error.is_none());
        assert_eq!(admission.inputs.len(), 2);
        for (path, bytes) in [
            ("package.json", manifest.as_slice()),
            ("package-lock.json", lock.as_slice()),
        ] {
            let input = admission
                .inputs
                .iter()
                .find(|input| input.path == path)
                .unwrap();
            assert_eq!(input.bytes, bytes.len());
            assert_eq!(input.sha256, hex::encode(Sha256::digest(bytes)));
        }
        let validation = run_validate(
            root.path(),
            MigrationValidationOptions {
                static_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(validation.is_pass(), "{validation:#?}");
        assert_eq!(validation.dependency_admission.as_ref(), Some(admission));
        assert!(validation.test_suite.is_none());
        assert!(!root.path().join("node_modules").exists());
        assert_eq!(
            fs::read(root.path().join("package.json")).unwrap(),
            manifest
        );
        assert_eq!(
            fs::read(root.path().join("package-lock.json")).unwrap(),
            lock
        );
    }

    #[test]
    fn primary_runtime_validation_uses_installed_optional_evidence_for_smoke_and_lockstep() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("app");
        let consumer = app.join("node_modules/ordinary");
        fs::create_dir_all(&consumer).unwrap();
        let manifest = serde_json::json!({
            "name":"app","engines":{"node":">=20"},"dependencies":{"ordinary":"1.0.0"}
        });
        let ordinary = serde_json::json!({
            "name":"ordinary","version":"1.0.0","optionalDependencies":{"fsevents":"^2"}
        });
        fs::write(app.join("package.json"), manifest.to_string()).unwrap();
        fs::write(consumer.join("package.json"), ordinary.to_string()).unwrap();
        let lock = serde_json::json!({
            "lockfileVersion":3,"packages":{
                "":manifest,"node_modules/ordinary":ordinary,
                "node_modules/fsevents":{"version":"2.3.3","optional":true,"hasInstallScript":true}
            }
        });
        fs::write(app.join("package-lock.json"), lock.to_string()).unwrap();

        let static_validation = run_validate(
            root.path(),
            MigrationValidationOptions {
                static_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        let metadata = static_validation.dependency_admission.as_ref().unwrap();
        assert!(!static_validation.is_pass() && metadata.requires_review());
        assert!(!metadata.installation_checked);

        for require_lockstep_validation in [true, false] {
            let options = MigrationValidationOptions {
                require_lockstep_validation,
                ..Default::default()
            };
            let report = run_one_command_report(root.path(), options).unwrap();
            assert_eq!(report.audit.dependency_admission.as_ref(), Some(metadata));
            let validation = report.validation;
            assert!(validation.blocking_findings.is_empty(), "{validation:#?}");
            let installed = validation.dependency_admission.as_ref().unwrap();
            assert!(installed.installation_checked && !installed.requires_review());
            assert!(
                installed
                    .inputs
                    .iter()
                    .any(|input| input.path == "app/node_modules/ordinary/package.json")
            );
            assert_eq!(installed.omitted_optional_dependencies.len(), 1);
            let omitted = &installed.omitted_optional_dependencies[0];
            assert_eq!(omitted.package_path, "app/node_modules/fsevents");
            assert_eq!(omitted.findings, metadata.findings);
            // Even without a runtime binary the report identifies the reached
            // execution policy. No inventory can satisfy required lockstep.
            let expected = if require_lockstep_validation {
                "required lockstep has no captured test inventory"
            } else {
                "no runnable JavaScript/TypeScript target app entrypoint"
            };
            assert!(
                validation
                    .checks
                    .iter()
                    .any(|check| check.id == "mig-validate-005"
                        && !check.passed
                        && check.message.contains(expected)),
                "{validation:#?}"
            );
            assert!(!validation.is_pass() && !validation.lockstep_performed);
            assert!(validation.runtime_smoke.is_none() && validation.test_suite.is_none());
        }
    }

    #[test]
    fn primary_runtime_validation_keeps_required_routes_and_unrelated_static_blockers() {
        for state in ["required", "risky-build", "present"] {
            let root = omitted_optional_project();
            let manifest_path = root.path().join("package.json");
            let mut manifest: serde_json::Value =
                serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
            match state {
                "required" => {
                    let request = manifest
                        .as_object_mut()
                        .unwrap()
                        .remove("optionalDependencies")
                        .unwrap();
                    manifest["dependencies"] = request;
                }
                "risky-build" => {
                    manifest["scripts"] =
                        serde_json::json!({"build":"curl https://example.invalid/build"});
                }
                _ => fs::create_dir_all(root.path().join("node_modules/fsevents")).unwrap(),
            }
            fs::write(&manifest_path, manifest.to_string()).unwrap();
            let lock_path = root.path().join("package-lock.json");
            let mut lock: serde_json::Value =
                serde_json::from_slice(&fs::read(&lock_path).unwrap()).unwrap();
            lock["packages"][""] = manifest;
            fs::write(lock_path, lock.to_string()).unwrap();

            let validation =
                run_validate(root.path(), MigrationValidationOptions::default()).unwrap();
            assert!(
                !validation.is_pass() && !validation.blocking_findings.is_empty(),
                "{state}: {validation:#?}"
            );
            assert!(
                validation
                    .checks
                    .iter()
                    .any(|check| check.id == "mig-validate-005"
                        && check
                            .message
                            .contains("skipped because static validation checks failed")),
                "{state}: {validation:#?}"
            );
            if state == "required" {
                assert!(
                    validation
                        .dependency_admission
                        .as_ref()
                        .unwrap()
                        .findings
                        .iter()
                        .any(|finding| finding.code == "missing_installed_dependency"),
                    "{validation:#?}"
                );
            } else if state == "risky-build" {
                assert!(
                    validation
                        .checks
                        .iter()
                        .any(|check| check.id == "mig-validate-003" && !check.passed)
                );
            }
            assert!(validation.test_suite.is_none() && validation.runtime_smoke.is_none());
        }
    }

    #[test]
    fn primary_validation_blocks_transitive_risk_and_incomplete_graphs_before_smoke_or_suite() {
        let cases = [
            (
                "native_addon",
                r#"{"lockfileVersion":3,"packages":{
                "node_modules/ordinary":{"version":"1.0.0"},
                "node_modules/ordinary/node_modules/sharp":{"version":"0.33.0","optional":true}
            }}"#,
            ),
            (
                "install_script",
                r#"{"lockfileVersion":3,"packages":{
                "node_modules/ordinary":{"version":"1.0.0","hasInstallScript":true}
            }}"#,
            ),
            (
                "unresolved_transitive_dependency",
                r#"{"lockfileVersion":3,"packages":{
                "node_modules/ordinary":{"version":"1.0.0","dependencies":{"absent":"^1"}}
            }}"#,
            ),
            (
                "dependency_version_mismatch",
                r#"{"lockfileVersion":3,"packages":{
                "node_modules/ordinary":{"version":"1.0.0","dependencies":{"safe":"^3"}},
                "node_modules/safe":{"version":"2.0.0"}
            }}"#,
            ),
        ];
        for (code, lock) in cases {
            let root = project();
            if code == "native_addon" {
                let present = root.path().join("node_modules/ordinary/node_modules/sharp");
                fs::create_dir_all(present).unwrap();
            }
            let original = source(root.path());
            fs::write(root.path().join("package-lock.json"), lock).unwrap();
            let audit = run_audit(root.path()).unwrap();
            assert!(
                audit
                    .dependency_admission
                    .as_ref()
                    .unwrap()
                    .findings
                    .iter()
                    .any(|finding| finding.code == code),
                "{code}: {audit:#?}"
            );
            assert!(audit.findings.iter().any(|finding| {
                finding.category == MigrationCategory::Dependencies
                    && finding.severity == MigrationSeverity::High
                    && finding.message.contains(code)
            }));
            for static_only in [true, false] {
                let validation = run_validate(
                    root.path(),
                    MigrationValidationOptions {
                        static_only,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert!(!validation.is_pass(), "{code}: {validation:#?}");
                assert!(validation.test_suite.is_none());
                assert!(
                    validation
                        .checks
                        .iter()
                        .any(|check| check.id == "mig-validate-004" && !check.passed)
                );
                if !static_only {
                    assert!(validation.checks.iter().any(|check| {
                        check.id == "mig-validate-005"
                            && !check.passed
                            && check
                                .message
                                .contains("skipped because static validation checks failed")
                    }));
                }
                assert_eq!(validation.dependency_admission, audit.dependency_admission);
            }
            assert_eq!(source(root.path()), original);
            assert_eq!(
                fs::read_to_string(root.path().join("package-lock.json")).unwrap(),
                lock
            );
            assert!(!root.path().join(".migrate-backup").exists());
        }
    }

    #[test]
    fn primary_metadata_errors_are_diagnostic_and_never_fall_back_to_runtime_success() {
        for lock in [
            "{}",
            r#"{"lockfileVersion":3,"packages":{"node_modules/ordinary":{"version":"1.0.0","hasInstallScript":true,"hasInstallScript":false}}}"#,
            r#"{"lockfileVersion":3,"packages":{"node_modules/ordinary":{"version":"1.0.0","dependencies":[]}}}"#,
        ] {
            let root = project();
            fs::write(root.path().join("package-lock.json"), lock).unwrap();
            let audit = run_audit(root.path()).expect("invalid metadata remains an audit report");
            assert!(audit.dependency_admission.is_none());
            assert!(audit.dependency_admission_error.is_some());
            assert!(audit.findings.iter().any(|finding| {
                finding.category == MigrationCategory::Dependencies
                    && finding.severity == MigrationSeverity::High
                    && finding.message.contains("metadata could not be assessed")
            }));
            let validation =
                run_validate(root.path(), MigrationValidationOptions::default()).unwrap();
            assert!(!validation.is_pass());
            assert_eq!(
                validation.dependency_admission_error,
                audit.dependency_admission_error
            );
            assert!(validation.test_suite.is_none());
            assert!(validation.checks.iter().any(|check| {
                check.id == "mig-validate-005"
                    && !check.passed
                    && check
                        .message
                        .contains("skipped because static validation checks failed")
            }));
            assert_eq!(
                fs::read_to_string(root.path().join("package-lock.json")).unwrap(),
                lock
            );
        }
    }

    #[test]
    fn primary_audit_reports_non_npm_dependencies_as_unresolved_without_inventing_a_graph() {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("package.json"),
            r#"{
            "name":"non-npm","engines":{"node":">=20"},"dependencies":{"ordinary":"^1"}
        }"#,
        )
        .unwrap();
        let audit = run_audit(root.path()).unwrap();
        assert!(audit.summary.lockfiles.is_empty());
        let admission = audit.dependency_admission.as_ref().expect("manifest alone");
        assert_eq!(admission.packages_scanned, 0);
        assert_eq!(admission.inputs.len(), 1);
        assert!(
            admission
                .findings
                .iter()
                .any(|finding| finding.code == "unresolved_declaration")
        );
        // Adding an unreviewed lockfile changes the authority. Reporting a
        // partial npm graph would now hide that input from the operator.
        fs::write(root.path().join("yarn.lock"), "# yarn lockfile v1\n").unwrap();
        let audit = run_audit(root.path()).unwrap();
        assert_eq!(audit.summary.lockfiles, ["yarn.lock"]);
        assert!(audit.dependency_admission.is_none());
        let reason = audit
            .dependency_admission_error
            .as_deref()
            .expect("unsupported authority");
        assert!(
            reason.contains("unsupported dependency authority: yarn.lock"),
            "{reason}"
        );
        assert!(
            !run_validate(
                root.path(),
                MigrationValidationOptions {
                    static_only: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .is_pass()
        );
        assert_eq!(
            fs::read_to_string(root.path().join("yarn.lock")).unwrap(),
            "# yarn lockfile v1\n"
        );
    }

    #[test]
    fn primary_audit_preserves_nested_workspace_scope_and_refuses_independent_roots() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("app");
        fs::create_dir_all(app.join("a")).unwrap();
        fs::write(
            app.join("package.json"),
            r#"{
            "name":"outer","engines":{"node":">=20"},"workspaces":["a"]
        }"#,
        )
        .unwrap();
        fs::write(
            app.join("a/package.json"),
            r#"{"name":"a","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(
            app.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{
            "":{},"a":{"name":"a","version":"1.0.0"},
            "node_modules/a":{"resolved":"a","link":true}
        }}"#,
        )
        .unwrap();
        let audit = run_audit(root.path()).unwrap();
        let admission = audit.dependency_admission.as_ref().unwrap();
        assert_eq!(admission.manifests_scanned, 2);
        assert_eq!(admission.packages_scanned, 1);
        assert!(admission.findings.is_empty(), "{admission:#?}");
        let paths: Vec<_> = admission
            .inputs
            .iter()
            .map(|input| input.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "app/a/package.json",
                "app/package-lock.json",
                "app/package.json"
            ]
        );
        assert!(
            run_validate(
                root.path(),
                MigrationValidationOptions {
                    static_only: true,
                    ..Default::default()
                },
            )
            .unwrap()
            .is_pass()
        );

        fs::create_dir(root.path().join("other")).unwrap();
        fs::write(
            root.path().join("other/package.json"),
            r#"{"name":"other"}"#,
        )
        .unwrap();
        let ambiguous = run_audit(root.path()).unwrap();
        assert!(ambiguous.dependency_admission.is_none());
        assert!(
            ambiguous
                .dependency_admission_error
                .as_deref()
                .is_some_and(|error| error.contains("multiple independent package roots"))
        );
        let validation = run_validate(root.path(), MigrationValidationOptions::default()).unwrap();
        assert!(!validation.is_pass());
        assert!(validation.test_suite.is_none());
        assert!(validation.checks.iter().any(|check| {
            check.id == "mig-validate-005"
                && !check.passed
                && check
                    .message
                    .contains("skipped because static validation checks failed")
        }));
    }

    #[test]
    fn checked_rewrite_requires_explicit_package_root_before_opening_a_transaction() {
        let container = tempfile::tempdir().unwrap();
        let app = container.path().join("app");
        fs::create_dir(&app).unwrap();
        fs::write(
            app.join("package.json"),
            r#"{"name":"checked","type":"module","engines":{"node":">=20"}}"#,
        )
        .unwrap();
        fs::write(
            app.join("package-lock.json"),
            r#"{"lockfileVersion":3,"packages":{"":{}}}"#,
        )
        .unwrap();
        let helper =
            "import { basename } from 'path';\nexport const value = basename('/tmp/42');\n";
        fs::write(app.join("helper.mjs"), helper).unwrap();
        fs::write(
            app.join("case.test.mjs"),
            "import { value } from './helper.mjs';\nconsole.log(value);\n",
        )
        .unwrap();
        let outside = "throw new Error('outside admitted package');\n";
        fs::write(container.path().join("outside.test.mjs"), outside).unwrap();

        let rejected = run_with_evidence(container.path(), |_| {
            panic!("a nested package cannot authorize execution or rewrite of its container")
        });
        assert_eq!(
            rejected.status,
            CheckedRewriteStatus::Error,
            "{rejected:#?}"
        );
        assert!(rejected.errors.iter().any(|error| error.contains(
            "checked rewrite requires a regular package.json at the selected project root"
        )));
        assert!(rejected.static_validation.is_none() && rejected.dependency_admission.is_none());
        assert!(rejected.rewrite.is_none() && rejected.validation.is_none());
        assert!(rejected.product_validation.is_none());
        assert!(!container.path().join(".franken-node").exists());
        assert!(!container.path().join(".migrate-backup").exists());
        assert!(!app.join(".franken-node").exists());
        assert!(!app.join(".migrate-backup").exists());

        let selected = run_with_evidence(&app, |_| {
            anyhow::bail!("explicit selected package reached validation")
        });
        assert_eq!(
            selected.status,
            CheckedRewriteStatus::Error,
            "{selected:#?}"
        );
        assert!(
            selected
                .errors
                .iter()
                .any(|error| { error.contains("explicit selected package reached validation") })
        );
        assert!(selected.static_validation.as_ref().unwrap().is_pass());
        assert!(
            !selected
                .dependency_admission
                .as_ref()
                .unwrap()
                .requires_review()
        );
        assert!(selected.rewrite.is_some() && selected.validation.is_none());
        assert_eq!(source(&app), helper);
        assert_eq!(
            fs::read_to_string(container.path().join("outside.test.mjs")).unwrap(),
            outside
        );
        assert!(!app.join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn primary_dependency_evidence_reaches_text_sarif_and_the_one_command_report() {
        let root = project();
        let original = source(root.path());
        fs::write(
            root.path().join("package-lock.json"),
            r#"{
            "lockfileVersion":3,"packages":{"node_modules/sharp":{"version":"0.33.0"}}
        }"#,
        )
        .unwrap();
        let audit = run_audit(root.path()).unwrap();
        let text = render_audit_report(&audit, AuditOutputFormat::Text).unwrap();
        assert!(text.contains("npm dependencies: packages=1"));
        assert!(text.contains("npm dependency review [native_addon]"));
        assert!(text.contains("node_modules/sharp"));
        let sarif: serde_json::Value =
            serde_json::from_str(&render_audit_report(&audit, AuditOutputFormat::Sarif).unwrap())
                .unwrap();
        assert!(
            sarif["runs"][0]["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|result| result["message"]["text"]
                    .as_str()
                    .unwrap()
                    .contains("native_addon"))
        );
        let report =
            run_one_command_report(root.path(), MigrationValidationOptions::default()).unwrap();
        assert_eq!(report.executive_summary.go_no_go, "no_go");
        assert_eq!(
            report.audit.dependency_admission,
            audit.dependency_admission
        );
        assert_eq!(
            report.validation.dependency_admission,
            audit.dependency_admission
        );
        assert!(!report.validation.is_pass());
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup").exists());
    }

    fn declare_installed_dependency(root: &Path) {
        fs::write(
            root.join("package.json"),
            r#"{
            "name":"checked","type":"module","engines":{"node":">=20"},
            "dependencies":{"ordinary":"^1"}
        }"#,
        )
        .unwrap();
        fs::write(
            root.join("package-lock.json"),
            r#"{
            "lockfileVersion":3,"packages":{
                "":{},"node_modules/ordinary":{"version":"1.0.0"}
            }
        }"#,
        )
        .unwrap();
    }

    fn installed_project() -> tempfile::TempDir {
        let root = project();
        declare_installed_dependency(root.path());
        let package = root.path().join("node_modules/ordinary");
        fs::create_dir_all(&package).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{
            "name":"ordinary","version":"1.0.0","type":"module","exports":"./index.mjs"
        }"#,
        )
        .unwrap();
        fs::write(package.join("index.mjs"), "export const answer = 42;\n").unwrap();
        fs::write(root.path().join("case.test.mjs"),
            "import {value} from './helper.mjs';\nimport {answer} from 'ordinary';\nif(value !== '42' || answer !== 42) throw new Error('incorrect dependency result');\nconsole.log(answer);\n"
        ).unwrap();
        root
    }

    #[test]
    fn missing_staged_dependencies_block_pair_and_product_before_any_runtime_is_resolved() {
        let root = project();
        declare_installed_dependency(root.path());
        assert_dependency_rejection(root.path(), "missing_installed_dependency");
        for report in [
            run_selected(root.path(), Path::new("/absent/native"), None, false),
            run_product(
                root.path(),
                Path::new("/absent/native"),
                Path::new("/absent/bun"),
            ),
        ] {
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            let admission = report.dependency_admission.as_ref().unwrap();
            assert!(admission.installation_checked);
            assert_eq!(admission.installed_packages_scanned, 0);
            assert!(
                admission
                    .findings
                    .iter()
                    .any(|f| f.code == "missing_installed_dependency")
            );
            assert!(
                report.rewrite.is_none()
                    && report.validation.is_none()
                    && report.product_validation.is_none()
            );
            assert!(!root.path().join("node_modules").exists());
        }
    }

    #[test]
    fn actual_package_identity_and_undeclared_dependencies_block_checked_apply() {
        for (manifest, code) in [
            (
                r#"{"name":"different","version":"1.0.0"}"#,
                "installed_identity_mismatch",
            ),
            (
                r#"{"name":"ordinary","version":"1.9.0"}"#,
                "installed_identity_mismatch",
            ),
            (
                r#"{"name":"ordinary","version":"1.0.0","dependencies":{"hidden":"1"}}"#,
                "installed_dependency_metadata_mismatch",
            ),
        ] {
            let root = installed_project();
            fs::write(
                root.path().join("node_modules/ordinary/package.json"),
                manifest,
            )
            .unwrap();
            assert!(
                !dependency_admission::inspect(
                    root.path(),
                    Instant::now() + Duration::from_secs(15)
                )
                .unwrap()
                .requires_review()
            );
            assert_dependency_rejection(root.path(), code);
        }
    }

    #[test]
    fn installed_lifecycle_and_native_payloads_block_execution_even_when_the_lock_is_clean() {
        let root = installed_project();
        fs::write(
            root.path().join("node_modules/ordinary/package.json"),
            r#"{
            "name":"ordinary","version":"1.0.0","scripts":{"postinstall":"never execute me"}
        }"#,
        )
        .unwrap();
        assert_dependency_rejection(root.path(), "install_script");
        for marker in ["binding.gyp", "build/Release/custom.node"] {
            let root = installed_project();
            let marker = root.path().join("node_modules/ordinary").join(marker);
            fs::create_dir_all(marker.parent().unwrap()).unwrap();
            fs::write(marker, "test marker, not executable code").unwrap();
            assert_dependency_rejection(root.path(), "native_payload");
        }
    }

    #[test]
    fn application_local_unrecorded_package_shadows_cannot_enter_checked_validation() {
        let root = installed_project();
        let shadow = root.path().join("src/node_modules/ordinary");
        fs::create_dir_all(&shadow).unwrap();
        fs::write(
            shadow.join("package.json"),
            r#"{"name":"ordinary","version":"1.0.0"}"#,
        )
        .unwrap();
        fs::write(shadow.join("index.js"), "module.exports=99;\n").unwrap();
        assert_dependency_rejection(root.path(), "unrecorded_installed_package");
    }

    #[test]
    fn malformed_installed_manifest_is_an_error_not_execution_permission() {
        let root = installed_project();
        let original = source(root.path());
        fs::write(
            root.path().join("node_modules/ordinary/package.json"),
            r#"{"name":"ordinary","version":"1.0.0","version":"2.0.0"}"#,
        )
        .unwrap();
        let report = run_with_evidence(root.path(), |_| {
            panic!("ambiguous installed metadata must not execute")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        let verdict = report
            .static_validation
            .as_ref()
            .expect("staged validation");
        assert!(!verdict.is_pass());
        assert!(verdict.dependency_admission.is_none());
        assert!(
            verdict
                .dependency_admission_error
                .as_deref()
                .is_some_and(|error| {
                    error.contains("node_modules/ordinary/package.json")
                        && error.contains("duplicate dependency JSON member")
                })
        );
        assert!(
            report
                .errors
                .iter()
                .any(|e| e.contains("duplicate dependency JSON member"))
        );
        assert!(
            report.rewrite.is_none()
                && report.validation.is_none()
                && report.product_validation.is_none()
        );
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn checked_installation_executes_the_captured_dependency_and_retains_its_manifest_hash() {
        // Real Node/Node comparison exercises installation and source capture;
        // this is not a claim that the native engine passes the application.
        let root = installed_project();
        let original = source(root.path());
        let manifest_path = root.path().join("node_modules/ordinary/package.json");
        let manifest = fs::read(&manifest_path).unwrap();
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        let admission = report.dependency_admission.as_ref().unwrap();
        assert!(admission.installation_checked && !admission.requires_review());
        assert_eq!(admission.installed_packages_scanned, 1);
        let input = admission
            .inputs
            .iter()
            .find(|i| i.path == "node_modules/ordinary/package.json")
            .unwrap();
        assert_eq!(input.sha256, hex::encode(Sha256::digest(&manifest)));
        assert_eq!(fs::read(manifest_path).unwrap(), manifest);
        let measured = report.validation.as_ref().unwrap();
        assert_eq!(measured.passed, 1);
        assert_eq!(
            measured.cases[0].reference.as_ref().unwrap().stdout.sha256,
            hex::encode(Sha256::digest(b"42\n"))
        );
        assert!(source(root.path()).contains("node:path"));
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/helper.mjs")).unwrap(),
            original
        );
        assert!(
            render(&report).contains("dependency_installation_checked=true installed_packages=1")
        );
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["dependency_admission"]["installation_checked"], true);
        assert!(!report.release_certification);
    }

    #[test]
    fn installed_manifest_changes_after_measurement_cannot_authorize_installation() {
        let root = installed_project();
        let original = source(root.path());
        let manifest_path = root.path().join("node_modules/ordinary/package.json");
        let captured = fs::read(&manifest_path).unwrap();
        let report = run_with_validator(root.path(), |candidate| {
            let measured = candidate.validate_node_pair()?;
            assert_eq!(measured.verdict, "PASS");
            fs::write(&manifest_path, r#"{"name":"ordinary","version":"1.9.0"}"#)?;
            Ok(measured)
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert!(report.errors.iter().any(|e| e.contains("project changed")));
        let admission = report.dependency_admission.as_ref().unwrap();
        assert!(admission.installation_checked);
        let input = admission
            .inputs
            .iter()
            .find(|i| i.path == "node_modules/ordinary/package.json")
            .unwrap();
        assert_eq!(input.sha256, hex::encode(Sha256::digest(&captured)));
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn measured_equivalent_rewrite_is_installed_with_original_backup_and_mode() {
        let root = project();
        let original = source(root.path());
        fs::set_permissions(
            root.path().join("helper.mjs"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        assert!(source(root.path()).contains("from \"node:path\""));
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/helper.mjs")).unwrap(),
            original
        );
        assert_eq!(
            fs::metadata(root.path().join("helper.mjs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 1);
        assert_eq!(report.validation.as_ref().unwrap().passed, 1);
        assert!(report.validation.as_ref().unwrap().filesystem_comparison);
        assert!(!report.release_certification);
    }

    #[test]
    fn commonjs_candidates_keep_the_cjs_boundary_instead_of_generating_invalid_esm() {
        let root = project();
        let code = "const path = require('path');\nconsole.log(path.sep);\n";
        fs::write(root.path().join("commonjs.test.cjs"), code).unwrap();
        let original = source(root.path());
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        assert!(source(root.path()).contains("node:path"));
        assert_eq!(
            fs::read_to_string(root.path().join("commonjs.test.cjs")).unwrap(),
            "const path = require('node:path');\nconsole.log(path.sep);\n"
        );
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 2);
        assert_eq!(report.validation.as_ref().unwrap().passed, 2);
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/commonjs.test.cjs")).unwrap(),
            code
        );
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/helper.mjs")).unwrap(),
            original
        );
        let repeated = node_pair(root.path());
        assert_eq!(
            repeated.status,
            CheckedRewriteStatus::Unchanged,
            "{repeated:#?}"
        );
    }

    #[test]
    fn identical_console_output_with_different_file_effects_cannot_be_applied() {
        let root = project();
        let original = source(root.path());
        fs::write(root.path().join("case.test.mjs"),
            "import fs from 'node:fs';\nconst text = fs.readFileSync('helper.mjs','utf8');\nfs.writeFileSync('artifact',text.includes('node:path')?'changed':'original');\n").unwrap();
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        let row = &report.validation.as_ref().unwrap().cases[0];
        assert_eq!(row.reference.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(row.native.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(
            row.reference.as_ref().unwrap().stdout,
            row.native.as_ref().unwrap().stdout
        );
        assert_eq!(row.divergences, ["filesystem:workspace_delta_mismatch"]);
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert!(!root.path().join("artifact").exists());
    }

    #[test]
    fn unresolved_manual_review_blocks_runtime_execution() {
        let root = project();
        fs::write(
            root.path().join("manual.cjs"),
            "const name = 'path';\nconst value = require(name);\n",
        )
        .unwrap();
        let report = run_with_validator(root.path(), |_| {
            panic!("review must precede runtime dispatch")
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected);
        assert!(report.validation.is_none());
        assert!(report.rewrite.as_ref().unwrap().manual_review_items > 0);
    }

    #[test]
    fn risky_static_prerequisites_block_runtime_execution() {
        let root = project();
        fs::write(
            root.path().join("package.json"),
            r#"{"name":"blocked","scripts":{"postinstall":"echo blocked"}}"#,
        )
        .unwrap();
        let report = run_with_validator(root.path(), |_| panic!("static failure must not execute"));
        assert_eq!(report.status, CheckedRewriteStatus::Rejected);
        assert!(report.rewrite.is_none());
        assert!(report.validation.is_none());
    }

    #[test]
    fn missing_native_runtime_does_not_apply_the_candidate() {
        let root = project();
        let original = source(root.path());
        let report = run(root.path(), &root.path().join("absent-runtime"));
        assert_eq!(report.status, CheckedRewriteStatus::Error);
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
    }

    #[test]
    fn late_dependency_drift_blocks_a_previously_passing_candidate() {
        let root = project();
        fs::write(root.path().join("support.json"), "{}").unwrap();
        let original = source(root.path());
        let report = run_with_validator(root.path(), |candidate| {
            let measured = candidate.validate_node_pair()?;
            fs::write(root.path().join("support.json"), "{\"changed\":true}")?;
            Ok(measured)
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert!(report.errors[0].contains("project changed"));
        assert_eq!(source(root.path()), original);
        assert_eq!(
            fs::read_to_string(root.path().join("support.json")).unwrap(),
            "{\"changed\":true}"
        );
    }

    #[test]
    fn backup_conflict_after_validation_cannot_install_any_file() {
        let root = project();
        let original = source(root.path());
        fs::create_dir(root.path().join(".migrate-backup")).unwrap();
        fs::write(
            root.path().join(".migrate-backup/helper.mjs"),
            "previous unrelated backup",
        )
        .unwrap();
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert!(report.errors[0].contains("backup conflict"));
    }

    #[test]
    fn writer_lock_is_held_across_real_validation() {
        let root = project();
        let report = run_with_validator(root.path(), |candidate| {
            assert!(RewriteTransaction::open(root.path()).is_err());
            candidate.validate_node_pair()
        });
        assert!(report.is_success(), "{report:#?}");
        assert!(RewriteTransaction::open(root.path()).is_ok());
    }

    #[test]
    fn unchanged_plan_still_requires_a_complete_passing_measurement() {
        let root = project();
        let first = node_pair(root.path());
        assert_eq!(first.status, CheckedRewriteStatus::Applied, "{first:#?}");
        let second = node_pair(root.path());
        assert_eq!(
            second.status,
            CheckedRewriteStatus::Unchanged,
            "{second:#?}"
        );
        assert_eq!(second.validation.as_ref().unwrap().passed, 1);
        assert_eq!(second.rewrite.as_ref().unwrap().rewrites_applied, 0);
    }

    #[test]
    fn matching_reference_and_candidate_failures_never_authorize_apply() {
        let root = project();
        fs::write(
            root.path().join("case.test.mjs"),
            "throw new Error('reference failure');\n",
        )
        .unwrap();
        let original = source(root.path());
        let report = node_pair(root.path());
        assert_eq!(report.status, CheckedRewriteStatus::Rejected);
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert_eq!(report.validation.as_ref().unwrap().failed, 1);
    }

    #[test]
    fn empty_project_does_not_turn_into_a_smoke_approval() {
        let uninitialized = tempfile::tempdir().unwrap();
        let uninitialized_report = run_with_validator(uninitialized.path(), |_| {
            panic!("empty dir must not execute")
        });
        assert_eq!(uninitialized_report.status, CheckedRewriteStatus::Error);
        assert!(
            uninitialized_report.errors[0].contains("regular package.json"),
            "{uninitialized_report:#?}"
        );

        let no_tests = tempfile::tempdir().unwrap();
        fs::write(
            no_tests.path().join("package.json"),
            r#"{"name":"empty-suite","engines":{"node":">=20"}}"#,
        )
        .unwrap();
        fs::write(
            no_tests.path().join("package-lock.json"),
            "{\"lockfileVersion\":3,\"packages\":{\"\":{}}}\n",
        )
        .unwrap();
        fs::write(no_tests.path().join("index.js"), "console.log('app');\n").unwrap();
        let report =
            run_with_validator(no_tests.path(), |_| panic!("empty suite must not execute"));
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert!(
            report.errors[0].contains("nonempty test inventory"),
            "{report:#?}"
        );
    }

    #[test]
    fn json_and_text_keep_rejected_measurements_without_claiming_apply() {
        let root = project();
        fs::write(
            root.path().join("case.test.mjs"),
            "throw new Error('fails');\n",
        )
        .unwrap();
        let report = node_pair(root.path());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["status"], "REJECTED");
        assert_eq!(json["rewrite"]["apply_mode"], false);
        assert_eq!(json["rewrite"]["rewrites_applied"], 0);
        assert_eq!(json["validation"]["total_tests"], 1);
        assert!(json.get("product_validation").is_none());
        assert!(render(&report).contains("rewrites_applied=0"));
        let decoded: CheckedRewriteReport = serde_json::from_value(json).unwrap();
        assert!(!decoded.is_success());
    }

    #[test]
    fn inconsistent_passing_evidence_never_reaches_installation() {
        for mutate in [
            (|r: &mut SuiteReport| r.candidate_input_sha256.push('0')) as fn(&mut SuiteReport),
            |r| r.cases[0].test = "unmeasured.test.mjs".into(),
            |r| r.cases[0].native.as_mut().unwrap().stdout.sha256.push('0'),
            |r| {
                r.cases[0]
                    .native
                    .as_mut()
                    .unwrap()
                    .workspace_delta
                    .as_mut()
                    .unwrap()
                    .sha256
                    .push('0')
            },
            |r| r.filesystem_exclusions.push("**/*".into()),
        ] {
            let root = project();
            let original = source(root.path());
            let report = run_with_validator(root.path(), |candidate| {
                let mut measured = candidate.validate_node_pair()?;
                assert_eq!(measured.verdict, "PASS");
                mutate(&mut measured);
                Ok(measured)
            });
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            assert_eq!(source(root.path()), original);
            assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
            assert!(!report.rewrite.as_ref().unwrap().apply_mode);
            assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
            assert_eq!(report.validation.as_ref().unwrap().verdict, "PASS");
            assert!(report.errors[0].contains("new rewrites not installed"));
        }
    }

    fn runtime(name: &str) -> PathBuf {
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join(name))
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("real {name} is required for checked product tests"))
            .canonicalize()
            .unwrap()
    }

    fn product_measurement(candidate: &RewriteCandidate) -> Result<ValidationEvidence> {
        candidate
            .validate_node_bun_node(&runtime("bun"))
            .map(|report| ValidationEvidence::Product(Box::new(report)))
    }

    // Real Node/Bun/Node processes test the shared admission/installation path.
    // They do not claim successful native Franken execution. Negative public
    // entrypoint coverage below uses an explicitly failing native executable.
    #[test]
    fn product_equivalence_installs_once_with_full_evidence_backup_and_writer_lock() {
        let root = project();
        let outputs = tempfile::tempdir().unwrap();
        let marker = outputs.path().join("executions");
        fs::write(root.path().join("case.test.mjs"), format!(
            "import fs from 'node:fs';\nimport {{ value }} from './helper.mjs';\nfs.appendFileSync({}, (process.versions.bun ? 'bun' : 'node')+'\\n');\nconsole.log(value);\n",
            serde_json::to_string(&marker).unwrap())).unwrap();
        let original = source(root.path());
        fs::set_permissions(
            root.path().join("helper.mjs"),
            fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let report = run_with_evidence(root.path(), |candidate| {
            assert!(RewriteTransaction::open(root.path()).is_err());
            product_measurement(candidate)
        });
        assert_eq!(report.status, CheckedRewriteStatus::Applied, "{report:#?}");
        assert_eq!(fs::read_to_string(marker).unwrap(), "node\nbun\nnode\n");
        assert!(report.validation.is_none());
        let measured = report.product_validation.as_ref().unwrap();
        assert_eq!(measured.verdict, "PASS");
        assert_eq!(measured.passed, 1);
        assert!(measured.distinct_reference_binaries && measured.filesystem_comparison);
        assert_ne!(measured.input_sha256, measured.candidate_input_sha256);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 1);
        assert!(source(root.path()).contains("from \"node:path\""));
        assert_eq!(
            fs::read_to_string(root.path().join(".migrate-backup/helper.mjs")).unwrap(),
            original
        );
        assert_eq!(
            fs::metadata(root.path().join("helper.mjs"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(RewriteTransaction::open(root.path()).is_ok());
        assert!(
            render(&report).contains("product_validation=PASS oracle=L1-node-bun-franken-node")
        );
        let json = serde_json::to_value(&report).unwrap();
        assert!(json["validation"].is_null());
        assert_eq!(
            json["product_validation"]["cases"][0]["bun"]["exit_code"],
            0
        );
        let decoded: CheckedRewriteReport = serde_json::from_value(json).unwrap();
        assert!(decoded.is_success());
        assert!(!decoded.release_certification);
    }

    #[test]
    fn bun_output_or_filesystem_disagreement_cannot_be_rescued_by_node_native_agreement() {
        for code in [
            "console.log(process.versions.bun ? 'bun' : 'node');\n",
            "import fs from 'node:fs';\nfs.writeFileSync('artifact',process.versions.bun ? 'bun' : 'node');\nconsole.log('same');\n",
        ] {
            let root = project();
            fs::write(root.path().join("case.test.mjs"), code).unwrap();
            let original = source(root.path());
            let report = run_with_evidence(root.path(), product_measurement);
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            assert!(report.validation.is_none());
            let measured = report.product_validation.as_ref().unwrap();
            assert_eq!(measured.verdict, "INCONCLUSIVE");
            assert_eq!(measured.reference_divergences, 1);
            assert_eq!(measured.cases[0].node, measured.cases[0].native);
            assert_ne!(measured.cases[0].node, measured.cases[0].bun);
            assert_eq!(source(root.path()), original);
            assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
            assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
            assert!(!root.path().join("artifact").exists());
        }
    }

    #[test]
    fn inconsistent_product_pass_never_reaches_installation() {
        let root = project();
        fs::write(root.path().join("other.test.mjs"), "console.log(42);\n").unwrap();
        let original = source(root.path());
        let report = run_with_evidence(root.path(), |candidate| {
            let measured = candidate.validate_node_bun_node(&runtime("bun"))?;
            candidate.check_product_validation(&measured)?;
            for mutate in [
                (|r: &mut ProductReport| r.input_sha256.push('0')) as fn(&mut ProductReport),
                |r| r.candidate_input_sha256.push('0'),
                |r| r.schema_version = "unknown/v2".into(),
                |r| r.oracle = "node-native-only".into(),
                |r| r.scope = "stdout-only".into(),
                |r| r.filesystem_comparison = false,
                |r| r.filesystem_exclusions.push("**/*".into()),
                |r| r.distinct_reference_binaries = false,
                |r| r.bun_runtime.sha256.clone_from(&r.node_runtime.sha256),
                |r| r.release_certification = true,
                |r| r.skipped = 1,
                |r| r.failed = 1,
                |r| r.errored = 1,
                |r| r.reference_failures = 1,
                |r| r.reference_divergences = 1,
                |r| r.native_divergences = 1,
                |r| r.errors.push("identity recheck failed".into()),
                |r| {
                    r.cases.pop();
                    r.total_tests -= 1;
                    r.passed -= 1;
                },
                |r| r.cases[1] = r.cases[0].clone(),
                |r| r.cases[0].test = "unmeasured.test.mjs".into(),
                |r| r.cases[0].bun = None,
                |r| r.cases[0].bun.as_mut().unwrap().stdout.sha256 = "0".repeat(64),
                |r| r.cases[0].bun.as_mut().unwrap().stderr.bytes += 1,
                |r| r.cases[0].bun.as_mut().unwrap().workspace_delta = None,
                |r| {
                    r.cases[0]
                        .bun
                        .as_mut()
                        .unwrap()
                        .workspace_delta
                        .as_mut()
                        .unwrap()
                        .sha256 = "0".repeat(64)
                },
                |r| r.cases[0].bun.as_mut().unwrap().exit_code = Some(7),
                |r| r.cases[0].node.as_mut().unwrap().signal = Some(9),
                |r| r.cases[0].native.as_mut().unwrap().stdout.bytes += 1,
                |r| r.cases[0].errors.push("incomplete".into()),
            ] {
                let mut changed = measured.clone();
                mutate(&mut changed);
                assert!(
                    candidate.check_product_validation(&changed).is_err(),
                    "{changed:#?}"
                );
            }
            let mut changed = measured;
            changed.cases[0].bun.as_mut().unwrap().stdout.sha256 = "0".repeat(64);
            Ok(ValidationEvidence::Product(Box::new(changed)))
        });
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        assert_eq!(report.product_validation.as_ref().unwrap().verdict, "PASS");
        assert!(report.validation.is_none());
        assert_eq!(source(root.path()), original);
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
        assert!(report.errors[0].contains("unequal process or workspace"));
    }

    #[test]
    fn late_dependency_drift_blocks_a_complete_product_pass() {
        let root = project();
        fs::write(root.path().join("support.json"), "{}").unwrap();
        let original = source(root.path());
        let report = run_with_evidence(root.path(), |candidate| {
            let measured = product_measurement(candidate)?;
            fs::write(root.path().join("support.json"), "{\"changed\":true}")?;
            Ok(measured)
        });
        assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
        assert_eq!(report.product_validation.as_ref().unwrap().verdict, "PASS");
        assert!(report.errors[0].contains("project changed"));
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn public_product_entrypoint_retains_native_failure_without_installing() {
        let root = project();
        let original = source(root.path());
        let report = run_product(root.path(), Path::new("/bin/false"), &runtime("bun"));
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        let measured = report.product_validation.as_ref().unwrap();
        assert_eq!(measured.verdict, "FAIL");
        assert_eq!(measured.native_divergences, 1);
        assert_eq!(measured.cases[0].node.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(measured.cases[0].bun.as_ref().unwrap().exit_code, Some(0));
        assert_eq!(
            measured.cases[0].native.as_ref().unwrap().exit_code,
            Some(1)
        );
        assert!(report.validation.is_none());
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn selected_missing_relative_or_aliased_bun_never_downgrades_to_two_runtimes() {
        let root = project();
        let original = source(root.path());
        for bun in [
            PathBuf::from("/absent/checked-bun"),
            PathBuf::from("relative-bun"),
            runtime("node"),
        ] {
            let report = run_selected(root.path(), Path::new("/bin/false"), Some(&bun), false);
            assert_eq!(report.status, CheckedRewriteStatus::Error, "{report:#?}");
            assert!(report.product_validation.is_none() && report.validation.is_none());
            assert_eq!(source(root.path()), original);
            assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
        }
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
    }

    #[test]
    fn product_capture_selection_reaches_the_three_runtime_executor() {
        let root = project();
        let report = run_selected(
            root.path(),
            Path::new("/bin/false"),
            Some(&runtime("bun")),
            true,
        );
        assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
        assert_eq!(report.product_validation.as_ref().unwrap().verdict, "FAIL");
        assert!(report.validation.is_none());
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
    }

    #[test]
    fn product_mode_keeps_static_and_manual_review_barriers_before_execution() {
        for manual in [false, true] {
            let root = project();
            if manual {
                fs::write(
                    root.path().join("manual.cjs"),
                    "const name='path';\nconst value=require(name);\n",
                )
                .unwrap();
            } else {
                fs::write(
                    root.path().join("package.json"),
                    r#"{"scripts":{"postinstall":"echo blocked"}}"#,
                )
                .unwrap();
            }
            let report = run_with_evidence(root.path(), |_| {
                panic!("barriers must precede every runtime")
            });
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            assert!(report.product_validation.is_none() && report.validation.is_none());
        }
    }

    #[test]
    fn unchanged_product_plan_still_requires_all_three_measured_legs() {
        let root = project();
        let first = run_with_evidence(root.path(), product_measurement);
        assert_eq!(first.status, CheckedRewriteStatus::Applied, "{first:#?}");
        let second = run_with_evidence(root.path(), product_measurement);
        assert_eq!(
            second.status,
            CheckedRewriteStatus::Unchanged,
            "{second:#?}"
        );
        assert_eq!(second.rewrite.as_ref().unwrap().rewrites_applied, 0);
        let measured = second.product_validation.as_ref().unwrap();
        assert_eq!(measured.passed, 1);
        assert!(
            measured.cases[0].node.is_some()
                && measured.cases[0].bun.is_some()
                && measured.cases[0].native.is_some()
        );
        assert!(second.validation.is_none());
    }

    #[test]
    fn product_capture_environment_reaches_primary_checked_apply() {
        use super::super::validation_suite::native_replay::failure_capture::{
            DIRECTORY_ENV, FailureCapture, product,
        };
        const CHILD_ROOT: &str = "FRANKEN_PRODUCT_CAPTURE_TEST_CHILD_ROOT";
        const CHILD_REPORT: &str = "FRANKEN_PRODUCT_CAPTURE_TEST_CHILD_REPORT";
        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let report = run(Path::new(&root), Path::new("/bin/false"));
            assert_eq!(report.status, CheckedRewriteStatus::Rejected, "{report:#?}");
            fs::write(
                std::env::var_os(CHILD_REPORT).unwrap(),
                serde_json::to_vec(&report).unwrap(),
            )
            .unwrap();
            return;
        }
        let root = project();
        let out = tempfile::tempdir().unwrap();
        let original = source(root.path());
        let report_path = out.path().join("report.json");
        let marker = out.path().join("executions");
        fs::write(root.path().join("case.test.mjs"), format!(
            "import fs from 'node:fs';\nimport {{ value }} from './helper.mjs';\nfs.appendFileSync({},(process.versions.bun?'bun':'node')+'\\n');\nconsole.log(value);\n",
            serde_json::to_string(&marker).unwrap())).unwrap();
        // Configure a separate test process, never mutate the global test
        // environment. The child calls the actual primary entrypoint once.
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .arg("product_capture_environment_reaches_primary_checked_apply")
            .arg("--nocapture")
            .env(CHILD_ROOT, root.path())
            .env(CHILD_REPORT, &report_path)
            .env(BUN_ENV, runtime("bun"))
            .env(DIRECTORY_ENV, out.path());
        let output = super::super::smoke_supervisor::run_command_with_timeout(
            &mut command,
            Duration::from_secs(120),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: CheckedRewriteReport =
            serde_json::from_slice(&fs::read(report_path).unwrap()).unwrap();
        let measured = report.product_validation.as_ref().unwrap();
        let Some(FailureCapture::Saved {
            capsule_path,
            content_sha256,
        }) = &measured.failure_capture
        else {
            panic!("{report:#?}")
        };
        assert_eq!(fs::read_to_string(marker).unwrap(), "node\nbun\n");
        assert_eq!(
            product::inspect_any(capsule_path).unwrap().captured_verdict,
            "FAIL"
        );
        let exported =
            product::export_any(capsule_path, content_sha256, &out.path().join("fixture")).unwrap();
        assert!(
            fs::read_to_string(exported.destination.join("candidate/helper.mjs"))
                .unwrap()
                .contains("node:path")
        );
        assert_eq!(source(root.path()), original);
        assert!(!root.path().join(".migrate-backup/helper.mjs").exists());
        assert!(report.validation.is_none());
        assert_eq!(report.rewrite.as_ref().unwrap().rewrites_applied, 0);
    }
}
