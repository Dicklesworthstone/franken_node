//! CLI handlers for `franken-node migrate` (`audit`, `autopilot`, `rewrite`,
//! `rollback`, `validate`, `rollout`, `kit-plan`, `scan-sources`) and
//! `franken-node migrate-report`.

use anyhow::{Context, Result};
use frankenengine_node::cli::{self, MigrateCommand, MigrateKitPlanArgs, MigrateReportArgs};
use frankenengine_node::config::{self, CliOverrides};
#[cfg(feature = "engine")]
use frankenengine_node::ops;
use frankenengine_node::{ActionableError, connector, migration, supply_chain};
#[cfg(target_os = "linux")]
use serde::Serialize;
use sha2::Digest;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[cfg(test)]
use crate::test_cwd_lock;
#[cfg(target_os = "linux")]
use crate::{emit_json_or_human, fail_closed_after_json_with_code};
#[cfg(feature = "control-plane")]
use crate::{ensure_state_dir, sanitize_run_trace_segment};
use crate::{fail_closed_after_json, sync_rollout_deployment, sync_rollout_fleet};

#[cfg(feature = "control-plane")]
pub(crate) fn run_compat_preflight_report(
    project_root: &Path,
    trace_id: &str,
    requested_runtime: config::PreferredRuntime,
) -> Result<serde_json::Value> {
    use frankenengine_node::api::compat_conformance::{
        COMPAT_CONFORMANCE_SCHEMA, ConformanceConfig, DEFAULT_HARNESS_TIMEOUT_MS, FrankenLeg,
        LockstepSignal, run_first_tranche_conformance,
    };

    let state_dir = ensure_state_dir(project_root)?;
    let fixture_dir = state_dir
        .join("compat-divergence-fixtures")
        .join(sanitize_run_trace_segment(trace_id));
    let sandbox = tempfile::Builder::new()
        .prefix("franken_node_run_compat_")
        .tempdir()
        .context("failed creating run compat preflight sandbox")?;
    let franken = FrankenLeg::new(sandbox.path());
    let verdicts = run_first_tranche_conformance(
        &franken,
        &[],
        &ConformanceConfig {
            timeout_ms: DEFAULT_HARNESS_TIMEOUT_MS,
            fixture_output_dir: Some(fixture_dir.clone()),
        },
    );

    let mut total_cases = 0usize;
    let mut total_divergences = 0usize;
    let mut red_operations = Vec::new();
    let mut emitted_fixtures = Vec::new();
    let mut operations = Vec::new();

    for verdict in &verdicts {
        total_cases += verdict.cases_tested;
        total_divergences += verdict.oracle.stats.total_divergences;
        if verdict.signal == LockstepSignal::Red {
            red_operations.push(verdict.operation_id.clone());
        }
        emitted_fixtures.extend(verdict.emitted_fixtures.clone());
        operations.push(serde_json::json!({
            "operation_id": verdict.operation_id,
            "signal": verdict.signal.as_str(),
            "cases_tested": verdict.cases_tested,
            "reference_runtimes": verdict.reference_runtimes,
            "total_divergences": verdict.oracle.stats.total_divergences,
            "high_risk_divergences": verdict.oracle.stats.high_risk_count,
            "diverged_boundaries": verdict.diverged_boundaries,
            "emitted_fixtures": verdict.emitted_fixtures,
            "skipped_legs": verdict.skipped_legs,
        }));
    }

    let status = if red_operations.is_empty() {
        "green"
    } else {
        "red"
    };
    let report = serde_json::json!({
        "schema_version": "run-compat-preflight-v1.0",
        "compat_conformance_schema": COMPAT_CONFORMANCE_SCHEMA,
        "trace_id": trace_id,
        "requested_runtime": requested_runtime.to_string(),
        "status": status,
        "operation_count": operations.len(),
        "total_cases": total_cases,
        "total_divergences": total_divergences,
        "red_operations": red_operations,
        "fixture_output_dir": fixture_dir.display().to_string(),
        "emitted_fixtures": emitted_fixtures,
        "operations": operations,
    });

    if !report["red_operations"]
        .as_array()
        .is_some_and(|operations| operations.is_empty())
    {
        return Err(ActionableError::new(
            format!(
                "run compat preflight diverged for operation(s): {}",
                report["red_operations"]
            ),
            format!(
                "inspect divergence fixtures under {} and fix the compat-op implementation before rerunning",
                fixture_dir.display()
            ),
        )
        .into());
    }

    Ok(report)
}

#[cfg(not(feature = "control-plane"))]
pub(crate) fn run_compat_preflight_report(
    _project_root: &Path,
    _trace_id: &str,
    _requested_runtime: config::PreferredRuntime,
) -> Result<serde_json::Value> {
    Err(ActionableError::new(
        "run compat preflight requires the control-plane feature",
        "rebuild franken-node with --features control-plane or omit --compat-preflight",
    )
    .into())
}

pub(crate) fn write_migration_report_file(
    rendered: &str,
    out_path: &Path,
    report_label: &str,
) -> Result<PathBuf> {
    let validated_path_buf = out_path.to_path_buf();
    let safe_out_path = cli::validate_user_content_pathbuf(&validated_path_buf)
        .with_context(|| format!("invalid {report_label} output path {}", out_path.display()))?;

    if let Some(parent) = safe_out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| {
            format!(
                "failed creating output directory {} for {report_label}",
                parent.display()
            )
        })?;
    }
    std::fs::write(safe_out_path, rendered.as_bytes()).with_context(|| {
        format!(
            "failed writing {report_label} to {}",
            safe_out_path.display()
        )
    })?;
    Ok(safe_out_path.to_path_buf())
}

pub(crate) fn emit_migration_audit_report(
    rendered: &str,
    out_path: Option<&Path>,
) -> Result<Option<PathBuf>> {
    if let Some(out_path) = out_path {
        return write_migration_report_file(rendered, out_path, "migrate audit report").map(Some);
    }

    println!("{rendered}");
    Ok(None)
}

pub(crate) const MIGRATE_ERROR_CLI_SCHEMA_VERSION: &str = "franken-node/migrate-error-cli/v1";

pub(crate) fn emit_migrate_error_json(command: &str, message: &str) -> Result<()> {
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": MIGRATE_ERROR_CLI_SCHEMA_VERSION,
            "command": command,
            "ok": false,
            "error": message,
        }))?
    );
    Ok(())
}

pub(crate) fn migrate_fail(command: &str, json: bool, error: impl std::fmt::Display) -> Result<()> {
    let message = format!("{error:#}");
    if json {
        emit_migrate_error_json(command, &message)?;
        fail_closed_after_json();
    }
    anyhow::bail!("{message}")
}

#[cfg(target_os = "linux")]
#[derive(Serialize)]
pub(crate) struct MigrateAutopilotReport {
    pub(crate) schema_version: &'static str,
    pub(crate) mode: &'static str,
    pub(crate) phase: &'static str,
    pub(crate) ok: bool,
    pub(crate) release_certification: bool,
    pub(crate) checked_rewrite: migration::verified_rewrite::CheckedRewriteReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) attestation: Option<migration::report_attestation::execution::PublishedAttestation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) rollout: Option<migration::rollout::RolloutReport>,
    pub(crate) errors: Vec<String>,
}

#[cfg(target_os = "linux")]
pub(crate) struct AutopilotRolloutOptions<'a> {
    pub(crate) validation_key: &'a Path,
    pub(crate) rollout_key: &'a Path,
    pub(crate) output: &'a Path,
}

#[cfg(target_os = "linux")]
pub(crate) fn advance_autopilot_rollout(
    report: &mut MigrateAutopilotReport,
    project: &Path,
    native: &Path,
    bun: &Path,
    options: &AutopilotRolloutOptions<'_>,
) -> Result<()> {
    use migration::report_attestation::execution;
    use migration::rollout::{RolloutConfig, RolloutManager, RolloutStage};

    report.phase = "rollout-initialization";
    anyhow::ensure!(
        Path::new(&report.checked_rewrite.project_path) == project,
        "selected project identity changed during checked installation"
    );
    let transaction = report.checked_rewrite.transaction.as_ref().context(
        "no new rewrite transaction was installed; use migrate rollout explicitly for an existing migration",
    )?;
    let manager = RolloutManager::new(project, Some(&transaction.transaction_id))
        .with_signing_key(Some(options.rollout_key.to_path_buf()));
    report.rollout = Some(manager.initialize_applied_rewrite(transaction)?);

    // Installation and signed rollout initialization are captured inputs too.
    // Only a NEW measurement of this exact tree may authorize promotion.
    report.phase = "rollout-validation";
    let published = execution::run(
        &execution::Selection {
            project: project.to_path_buf(),
            migrated_project: None,
            expected_input_sha256: None,
            expected_candidate_input_sha256: None,
            attest_regression: true,
        },
        native,
        bun,
        options.validation_key,
        options.output,
        true,
    )?;
    let evidence = published.report.clone();
    let regression = published.regression_attested;
    report.attestation = Some(published);

    report.phase = "rollout-promotion";
    let config = RolloutConfig {
        lockstep_report: Some(evidence),
        ..Default::default()
    };
    match manager.promote(&config, Some(RolloutStage::Canary), None) {
        Ok(rollout) => {
            let admitted = rollout.ok;
            report.rollout = Some(rollout);
            anyhow::ensure!(
                admitted && !regression,
                "rollout did not admit a passing candidate"
            );
        }
        Err(error) => {
            // An authenticated native regression can trigger the controller's
            // pinned source restoration. Report its actual durable state,
            // while retaining the original installation receipt and failure.
            match manager.status() {
                Ok(state) => report.rollout = Some(state),
                Err(status_error) => report.errors.push(format!(
                    "could not inspect rollout state after refusal: {status_error}"
                )),
            }
            anyhow::bail!("Canary promotion refused: {error}");
        }
    }
    report.phase = "complete";
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn handle_migrate_autopilot(args: &cli::MigrateAutopilotArgs) -> Result<u8> {
    use migration::verified_rewrite::{CheckedRewriteMode, CheckedRewriteStatus};

    args.validate_intent()?;
    // Keep the selected directory identity stable across both key preflights,
    // candidate installation and post-install rollout measurement.
    let project = args
        .project_path
        .canonicalize()
        .context("resolve the selected migration project")?;
    let native = std::env::current_exe().context("resolve the native product executable")?;
    let bun = args.bun_bin.as_deref().context("missing Bun executable")?;
    let rollout_options = if args.rollout {
        let options = AutopilotRolloutOptions {
            validation_key: args
                .signing_key
                .as_deref()
                .context("missing validation signing key")?,
            rollout_key: args
                .rollout_signing_key
                .as_deref()
                .context("missing rollout signing key")?,
            output: args
                .out
                .as_deref()
                .context("missing signed report destination")?,
        };
        // Reject missing authority, wrong keys and existing/unsafe destinations
        // before running project code or opening the source transaction writer.
        migration::report_attestation::execution::preflight_current_project(
            &project,
            options.validation_key,
            options.output,
        )?;
        migration::rollout::RolloutManager::new(&project, None)
            .with_signing_key(Some(options.rollout_key.to_path_buf()))
            .preflight_signed_authority()?;
        Some(options)
    } else {
        None
    };
    let mode = if args.apply {
        CheckedRewriteMode::Apply
    } else {
        CheckedRewriteMode::Preview
    };
    let checked_rewrite = migration::verified_rewrite::run_autopilot(&project, &native, bun, mode);
    let mut code = if checked_rewrite.is_success() {
        0
    } else if checked_rewrite.status == CheckedRewriteStatus::Error {
        2
    } else {
        1
    };
    let mut report = MigrateAutopilotReport {
        schema_version: "franken-node/migration-autopilot/v1",
        mode: if args.apply { "apply" } else { "preview" },
        phase: if code == 0 {
            "complete"
        } else {
            "checked-rewrite"
        },
        ok: code == 0,
        release_certification: false,
        checked_rewrite,
        attestation: None,
        rollout: None,
        errors: Vec::new(),
    };
    if report.ok
        && let Some(options) = rollout_options
        && let Err(error) = advance_autopilot_rollout(&mut report, &project, &native, bun, &options)
    {
        report.ok = false;
        report.errors.push(format!("{error:#}"));
        code = 1;
    }
    emit_json_or_human(&report, args.json, || {
        use std::fmt::Write as _;
        let checked = &report.checked_rewrite;
        let mut text = format!(
            "franken-node migrate autopilot\ntarget: {}\nmode: {}\nrewrite status: {:?}\nphase: {}\ncompleted: {}\n",
            checked.project_path, report.mode, checked.status, report.phase, report.ok
        );
        if let Some(plan) = &checked.rewrite {
            let _ = writeln!(
                text,
                "rewrites planned: {}; installed: {}; manual review items: {}",
                plan.rewrites_planned, plan.rewrites_applied, plan.manual_review_items
            );
        }
        if let Some(validation) = &checked.product_validation {
            let _ = writeln!(
                text,
                "Node/Bun/native comparison: {}; {}/{} tests matched; filesystem effects compared: {}",
                validation.verdict,
                validation.passed,
                validation.total_tests,
                validation.filesystem_comparison
            );
        }
        if let Some(transaction) = &checked.transaction {
            let _ = writeln!(text, "rollback transaction: {}", transaction.transaction_id);
            let _ = writeln!(
                text,
                "rollback journal sha256: {}",
                transaction.journal_sha256
            );
        }
        if let Some(attestation) = &report.attestation {
            let _ = writeln!(
                text,
                "signed installed-project validation: {}",
                attestation.report.display()
            );
            let _ = writeln!(text, "installed-project verdict: {}", attestation.verdict);
        }
        if let Some(rollout) = &report.rollout {
            let _ = writeln!(text, "{}", rollout.render_human());
        }
        for error in checked.errors.iter().chain(&report.errors) {
            let _ = writeln!(text, "error: {error}");
        }
        let _ = writeln!(text, "release certification: false");
        text
    })?;
    Ok(code)
}

pub(crate) fn handle_migrate_report(args: &MigrateReportArgs) -> Result<()> {
    if args.project_path.as_os_str().is_empty() {
        return migrate_fail(
            "migrate.report",
            args.json,
            "`migrate-report` requires a project path",
        );
    }
    if args.json && args.format != "json" {
        return migrate_fail(
            "migrate.report",
            true,
            format!("--json conflicts with --format={}", args.format),
        );
    }
    let format = if args.json {
        "json".to_string()
    } else {
        args.format.clone()
    };
    let format = match migration::OneCommandMigrationReportFormat::parse(&format)
        .map_err(|err| anyhow::anyhow!(err))
    {
        Ok(format) => format,
        Err(err) => return migrate_fail("migrate.report", args.json, err),
    };
    let resolved = match config::Config::resolve_for_migration(None, CliOverrides::default())
        .context("failed resolving migration validation policy")
    {
        Ok(resolved) => resolved,
        Err(err) => return migrate_fail("migrate.report", args.json, err),
    };
    let options = migration::MigrationValidationOptions {
        static_only: args.static_only,
        require_lockstep_validation: resolved.config.migration.require_lockstep_validation
            || args.bun_bin.is_some(),
        bun_executable: args.bun_bin.as_deref(),
    };
    let report = match migration::run_one_command_report_with_npm_script_hooks(
        &args.project_path,
        options,
        args.include_npm_script_hooks,
    )
    .with_context(|| {
        format!(
            "failed building migration report for {}",
            args.project_path.display()
        )
    }) {
        Ok(report) => report,
        Err(err) => return migrate_fail("migrate.report", args.json, err),
    };
    let rendered = match migration::render_one_command_report(&report, format) {
        Ok(rendered) => rendered,
        Err(err) => return migrate_fail("migrate.report", args.json, err),
    };

    if let Some(output) = args.output.as_deref() {
        let written_path =
            match write_migration_report_file(&rendered, output, "one-command migration report") {
                Ok(path) => path,
                Err(err) => return migrate_fail("migrate.report", args.json, err),
            };
        eprintln!("migration report written: {}", written_path.display());
    } else {
        println!("{rendered}");
    }

    Ok(())
}

pub(crate) fn handle_migrate_scan_sources(json: bool) -> Result<()> {
    use std::io::Read as _;
    use supply_chain::project_scanner::{ApiUsage, load_default_registry, scan_text};

    // Descriptor-based callers have already captured the sources. Accept text
    // only, so no second traversal can follow a changed path or run a package.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Source {
        extension: String,
        text: String,
    }
    #[derive(serde::Serialize)]
    struct Inventory {
        extension: String,
        sha256: String,
        operations: Vec<ApiUsage>,
    }

    const LIMIT: u64 = 8 * 1024 * 1024;
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut input)?;
    anyhow::ensure!(input.len() as u64 <= LIMIT, "scan batch exceeds 8 MiB");
    let sources: Vec<Source> = serde_json::from_slice(&input)?;
    anyhow::ensure!(
        (1..=128).contains(&sources.len()),
        "expected 1 to 128 sources"
    );
    let registry = load_default_registry()?;
    let mut inventory = Vec::with_capacity(sources.len());
    let mut sites = 0_usize;
    for source in sources {
        anyhow::ensure!(
            matches!(
                source.extension.as_str(),
                "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
            ),
            "expected a JavaScript or TypeScript extension"
        );
        let filename = format!("source.{}", source.extension);
        let operations = scan_text(filename, &source.text, &registry);
        sites += operations.len();
        anyhow::ensure!(sites <= 65_536, "scan batch exceeds 65536 operation sites");
        inventory.push(Inventory {
            sha256: hex::encode(sha2::Sha256::digest(source.text.as_bytes())),
            extension: source.extension,
            operations,
        });
    }
    if json {
        println!(
            "{}",
            serde_json::json!({
                "schema_version": "franken-node/migrate-scan-sources/v1",
                "executed": false,
                "sources": inventory,
            })
        );
    } else {
        println!(
            "Static scan of {} sources found {sites} sites",
            inventory.len()
        );
        for (index, row) in inventory.iter().enumerate() {
            println!("Source {} ({})", index + 1, row.sha256);
            for op in &row.operations {
                let line = op.line_number.map_or_else(|| "?".into(), |n| n.to_string());
                println!("  {}.{} at line {line}", op.api_family, op.api_name);
            }
        }
    }
    Ok(())
}

pub(crate) fn handle_migrate_kit_plan(args: &MigrateKitPlanArgs) -> Result<()> {
    use supply_chain::migration_kit::{
        Archetype, CompatibilityMapping, MigrationComplexity, MigrationKitEcosystem,
        MigrationPhase, MigrationStep, MkeConfig, StepStatus,
    };

    let archetype = match args.archetype.trim().to_ascii_lowercase().as_str() {
        "express" => Archetype::Express,
        "fastify" => Archetype::Fastify,
        "koa" => Archetype::Koa,
        "nextjs" | "next" => Archetype::NextJs,
        "bun_native" | "bun-native" | "bun" => Archetype::BunNative,
        other => anyhow::bail!(
            "unsupported --archetype `{other}` (expected express, fastify, koa, nextjs, or bun_native)"
        ),
    };

    anyhow::ensure!(
        args.capsule_sha256.is_none() || args.capsule.is_some(),
        "--capsule-sha256 requires --capsule"
    );
    anyhow::ensure!(
        args.capsule.is_none() || args.capsule_sha256.is_some(),
        "--capsule requires an independent --capsule-sha256 content pin"
    );
    anyhow::ensure!(
        !args.minimize || args.capsule.is_some(),
        "--minimize requires --capsule and --capsule-sha256"
    );
    anyhow::ensure!(
        args.minimized_output.is_none() || args.minimize,
        "--minimized-output requires --minimize"
    );
    anyhow::ensure!(
        args.bun_bin.is_none() || args.minimize,
        "--bun-bin requires --minimize"
    );
    anyhow::ensure!(
        args.capsule.is_none() || args.minimize || args.project_path.is_some(),
        "--capsule without --minimize requires --project-path to inspect candidate source-fix changes"
    );
    let source = crate::audit_input_source(
        &args.evidence,
        "migrate.kit-plan",
        match (&args.project_path, &args.capsule) {
            (Some(_), Some(_)) => Some("project_path_and_failure_capsule"),
            (Some(_), None) => Some("project_path"),
            (None, Some(_)) => Some("failure_capsule"),
            (None, None) => None,
        },
    )?;

    #[cfg(not(target_os = "linux"))]
    if args.capsule.is_some() || args.minimize {
        anyhow::bail!("failure-capsule inspection and minimization require Linux");
    }

    #[cfg(target_os = "linux")]
    let (source_fix_inspection, minimization_report, minimized_capsule) = {
        let inspection = if let (Some(capsule_path), Some(capsule_pin), Some(project_path)) =
            (&args.capsule, &args.capsule_sha256, &args.project_path)
        {
            let inspected = frankenengine_node::migration::validation_suite::native_replay::failure_capture::product::source_fix::inspect(
                capsule_path,
                capsule_pin,
                project_path,
            )?;
            Some(serde_json::to_value(&inspected)?)
        } else {
            None
        };

        let (min_report, min_written) = if args.minimize {
            let capsule_path = args
                .capsule
                .as_deref()
                .context("--minimize requires --capsule")?;
            let capsule_pin = args
                .capsule_sha256
                .as_deref()
                .context("--minimize requires --capsule-sha256")?;
            let current_exe =
                std::env::current_exe().context("resolve current franken-node executable")?;
            let reducer_options = frankenengine_node::migration::validation_suite::native_replay::failure_capture::product::minimizer::Options {
                source_files: Vec::new(),
                max_executions: args.max_executions,
                seconds: args.max_seconds,
                confirmations: 2,
            };
            if let Some(bun_bin) = args.bun_bin.as_deref() {
                let minimized = frankenengine_node::migration::validation_suite::native_replay::failure_capture::product::minimizer::minimize(
                    capsule_path,
                    capsule_pin,
                    &current_exe,
                    bun_bin,
                    &reducer_options,
                )?;
                let written = args
                    .minimized_output
                    .as_deref()
                    .map(|out| minimized.write_capsule(out))
                    .transpose()?
                    .map(|summary| serde_json::to_value(&summary))
                    .transpose()?;
                (Some(serde_json::to_value(&minimized.report)?), written)
            } else {
                let minimized =
                    frankenengine_node::migration::validation_suite::native_replay::minimizer::minimize(
                        capsule_path,
                        capsule_pin,
                        &current_exe,
                        &reducer_options,
                    )?;
                let written = args
                    .minimized_output
                    .as_deref()
                    .map(|out| minimized.write_capsule(out))
                    .transpose()?
                    .map(|summary| serde_json::to_value(&summary))
                    .transpose()?;
                (Some(serde_json::to_value(&minimized.report)?), written)
            }
        } else {
            (None, None)
        };

        (inspection, min_report, min_written)
    };

    #[cfg(not(target_os = "linux"))]
    let (source_fix_inspection, minimization_report, minimized_capsule): (
        Option<serde_json::Value>,
        Option<serde_json::Value>,
        Option<serde_json::Value>,
    ) = (None, None, None);

    let mut mke = MigrationKitEcosystem::new(MkeConfig::default());
    let steps = MigrationPhase::all()
        .iter()
        .enumerate()
        .map(|(idx, &phase)| MigrationStep {
            step_id: format!("step-{}", idx + 1),
            phase,
            title: format!("{:?} gate", phase),
            description: format!("Execute {:?} for {}", phase, archetype.label()),
            dependencies: if idx == 0 {
                Vec::new()
            } else {
                vec![format!("step-{idx}")]
            },
            rollback_procedure: format!("Restore checkpoint prior to step-{}", idx + 1),
            status: StepStatus::Pending,
            estimated_duration_min: 5,
        })
        .collect::<Vec<_>>();

    let kit_id = mke
        .load_kit(
            archetype,
            CompatibilityMapping {
                archetype,
                supported_versions: vec![">=18.0.0".to_string()],
                api_coverage_pct: 96.5,
                known_incompatibilities: Vec::new(),
                migration_complexity: MigrationComplexity::Medium,
            },
            steps,
            &args.trace_id,
        )
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let plan = mke
        .generate_plan(&kit_id, &args.trace_id)
        .map_err(|err| anyhow::anyhow!("{err}"))?
        .clone();

    // The kit describes an archetype template. Its compatibility mapping is
    // never a measurement of the caller's application or an activation grant.
    let self_test = args.project_path.is_none() && args.capsule.is_none();
    let mut payload = serde_json::json!({
        "schema_version": "franken-node/migrate-kit-plan-cli/v1",
        "command": "migrate.kit-plan",
        "source": source,
        "evidence_class": match (&args.project_path, &args.capsule) {
            (Some(_), Some(_)) => "project_scan_and_capsule_analysis",
            (Some(_), None) => "project_scan",
            (None, Some(_)) => "capsule_minimization",
            (None, None) => "synthetic_self_test",
        },
        "input_source": if self_test { "archetype_probe" } else { source },
        "live_state_backed": args.project_path.is_some(),
        "kit": {
            "kit_id": plan.kit_id,
            "archetype": archetype.label(),
            "kit_version": plan.kit_version,
            "step_count": plan.steps.len(),
            "content_hash": plan.content_hash,
            "source": "archetype_template",
            "project_coverage_measured": false,
        },
        "audit_records": mke.audit_log().len(),
    });
    if let Some(inspection) = source_fix_inspection {
        payload["source_fix_inspection"] = inspection;
    }
    let minimized = minimization_report.is_some();
    if let Some(report) = minimization_report {
        payload["minimization_report"] = report;
    }
    if let Some(written) = minimized_capsule {
        payload["minimized_capsule"] = written;
    }
    let scanned_project = (args.project_path.is_some() || self_test)
        && add_migration_project_scan(args, &mut payload)?;
    let ok = if self_test {
        handle_migrate_kit_preflight_audit(args, archetype, &mut payload)?
    } else {
        // Successful inspection does not imply a project is ready to migrate.
        scanned_project || minimized
    };
    payload["ok"] = serde_json::json!(ok);
    crate::emit_audit_diagnostic(&args.evidence, &payload)?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "migrate kit-plan: source={source} ok={} kit_id={} archetype={} steps={}",
            ok,
            plan.kit_id,
            archetype.label(),
            plan.steps.len(),
        );
        if self_test {
            println!(
                "  Self-test preview completed={}",
                payload["activation_preview"]["completed"]
            );
        }
    }
    if !ok {
        if args.json {
            fail_closed_after_json();
        }
        anyhow::bail!("migrate kit-plan failed closed");
    }
    Ok(())
}

fn handle_migrate_kit_preflight_audit(
    args: &MigrateKitPlanArgs,
    archetype: supply_chain::migration_kit::Archetype,
    payload: &mut serde_json::Value,
) -> Result<bool> {
    use connector::activation_pipeline::{
        ActivationInput, DefaultExecutor, StageExecutor, activate, verify_stage_order,
    };
    use connector::device_profile::{DeviceProfile, DeviceProfileRegistry};
    use connector::error_surface::{ProductSurface, is_registered_product_prefix};

    let activation_input = ActivationInput {
        connector_id: args.connector_id.clone(),
        sandbox_config: r#"{"mode":"strict-bwrap"}"#.to_string(),
        secret_refs: vec!["secret:migration-token".to_string()],
        capabilities: vec!["cap:fs:read".to_string(), "cap:migration:plan".to_string()],
        trace_id: args.trace_id.clone(),
        timestamp: "2026-11-17T00:00:00Z".to_string(),
    };
    struct PlanPreflightStageExecutor;

    impl StageExecutor for PlanPreflightStageExecutor {
        fn create_sandbox(&self, config: &str) -> std::result::Result<(), String> {
            let parsed: serde_json::Value = serde_json::from_str(config)
                .map_err(|err| format!("invalid sandbox_config JSON: {err}"))?;
            let mode = parsed
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if mode.is_empty() {
                return Err("sandbox_config must declare a non-empty `mode`".to_string());
            }
            Ok(())
        }

        fn mount_secrets(&self, refs: &[String]) -> std::result::Result<Vec<String>, String> {
            for secret_ref in refs {
                if secret_ref.is_empty()
                    || secret_ref.contains('\0')
                    || secret_ref.contains("..")
                    || secret_ref.starts_with('/')
                    || secret_ref.contains('\\')
                {
                    return Err(format!("unsafe secret reference: {secret_ref}"));
                }
                if !secret_ref.starts_with("secret:") || secret_ref.len() <= "secret:".len() {
                    return Err(format!(
                        "secret reference must use `secret:<name>` scheme: {secret_ref}"
                    ));
                }
            }
            Ok(refs.to_vec())
        }

        fn issue_capabilities(&self, caps: &[String]) -> std::result::Result<(), String> {
            for cap in caps {
                if !cap.starts_with("cap:") || cap.len() <= "cap:".len() {
                    return Err(format!(
                        "capability must use `cap:<namespace>` scheme: {cap}"
                    ));
                }
            }
            Ok(())
        }

        fn health_check(&self) -> std::result::Result<(), String> {
            let exe = std::env::current_exe()
                .map_err(|err| format!("failed to resolve host executable: {err}"))?;
            if !exe.is_file() {
                return Err(format!("host executable is not a file: {}", exe.display()));
            }
            Ok(())
        }
    }

    let default_transcript = activate(&activation_input, &DefaultExecutor);
    let default_executor_fails_closed = !default_transcript.completed;
    let preview_transcript = activate(&activation_input, &PlanPreflightStageExecutor);
    let stage_order_valid = verify_stage_order(&preview_transcript);

    let mut device_registry = DeviceProfileRegistry::new();
    device_registry
        .register(DeviceProfile {
            device_id: "dev:linux-x86_64-runner".to_string(),
            capabilities: vec!["bwrap".to_string(), "fsqlite-wal".to_string()],
            region: "local".to_string(),
            tier: "tier-1".to_string(),
            registered_at: 1_700_000_000,
            schema_version: 1,
        })
        .map_err(|err| anyhow::anyhow!("{}", err.code()))?;
    let cli_prefix_registered = is_registered_product_prefix(ProductSurface::Migration.prefix());

    let cohort_def = frankenengine_node::connector::migration_pipeline::CohortDefinition {
        cohort_id: format!("cohort-{}-{}", archetype.label(), args.trace_id),
        selection_criteria: format!("pilot-{}", archetype.label()),
        extensions: vec![
            frankenengine_node::connector::migration_pipeline::ExtensionSpec {
                name: format!("{}-app", archetype.label()),
                source_version: "1.0.0".to_string(),
                target_version: "1.1.0".to_string(),
                dependency_complexity: 2,
                risk_tier: 1,
                evidence: frankenengine_node::connector::migration_pipeline::ExtensionEvidence {
                    api_inventory: vec!["console".to_string(), "http".to_string()],
                    dependency_edges: Vec::new(),
                    runtime_targets: vec![
                        "node".to_string(),
                        "bun".to_string(),
                        "franken-node".to_string(),
                    ],
                    compatibility_bands: std::collections::BTreeMap::from([
                        ("node".to_string(), "compatible".to_string()),
                        ("bun".to_string(), "compatible".to_string()),
                        ("franken-node".to_string(), "compatible".to_string()),
                    ]),
                    known_divergences: Vec::new(),
                    corpus_coverage_bps: 9_650,
                    required_capabilities: Vec::new(),
                    lockstep_samples: 24,
                    lockstep_failures: 0,
                    validation_samples: 24,
                    validation_failures: 0,
                    evidence_sources: std::collections::BTreeMap::from([
                        ("scanner".to_string(), true),
                        ("lockstep".to_string(), true),
                        ("validation".to_string(), true),
                        ("corpus".to_string(), true),
                    ]),
                    collected_at: chrono::Utc::now().to_rfc3339(),
                },
            },
        ],
    };
    let pipeline_state = frankenengine_node::connector::migration_pipeline::run_full_pipeline(
        &cohort_def,
    )
    .map_err(|err| {
        anyhow::anyhow!(
            "migration singularity pipeline failed: {}: {}",
            err.code,
            err.message
        )
    })?;
    let cohort_summary =
        frankenengine_node::connector::migration_pipeline::compute_cohort_summary(&pipeline_state);
    let pipeline_receipt_valid = pipeline_state
        .migration_receipt
        .as_ref()
        .is_some_and(frankenengine_node::connector::migration_pipeline::verify_receipt_signature);

    let ref_artifact =
        frankenengine_node::connector::migration_artifact::generate_reference_artifact();
    let ref_artifact_validation =
        frankenengine_node::connector::migration_artifact::validate_artifact(&ref_artifact);
    let ref_artifact_sig_ok =
        frankenengine_node::connector::migration_artifact::verify_artifact_signatures(
            &ref_artifact,
        );
    let ref_bcc =
        frankenengine_node::connector::migration_artifact::generate_reference_behavioral_conformance_certificate();
    let ref_bcc_validation =
        frankenengine_node::connector::migration_artifact::validate_behavioral_conformance_certificate(&ref_bcc);
    let ref_bcc_sig_ok =
        frankenengine_node::connector::migration_artifact::verify_behavioral_conformance_certificate_signature(&ref_bcc);
    let artifact_contract_ok = ref_artifact_validation.valid
        && ref_artifact_sig_ok
        && ref_bcc_validation.valid
        && ref_bcc_sig_ok;

    #[cfg(target_os = "linux")]
    let (tree_tx_audit, tree_tx_ok) = {
        let report = frankenengine_node::migration::rewrite_transaction::rewrite_tree_transaction::verify_tree_transaction_roundtrip()?;
        let ok_flag = report
            .get("valid")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        (report, ok_flag)
    };
    #[cfg(not(target_os = "linux"))]
    let (tree_tx_audit, tree_tx_ok) = (
        serde_json::json!({
            "supported": false,
            "valid": true,
        }),
        true,
    );

    let ok = default_executor_fails_closed
        && stage_order_valid
        && preview_transcript.completed
        && device_registry.count() == 1
        && cli_prefix_registered
        && pipeline_receipt_valid
        && artifact_contract_ok
        && tree_tx_ok;

    payload["activation_preview"] = serde_json::json!({
        "connector_id": preview_transcript.connector_id,
        "live_execution": false,
        "execution_kind": "plan_preflight_validation",
        "default_executor_fails_closed": default_executor_fails_closed,
        "completed": preview_transcript.completed,
        "stage_order_valid": stage_order_valid,
        "stage_count": preview_transcript.stages.len(),
    });
    payload["singularity_pipeline"] = serde_json::json!({
        "cohort_id": pipeline_state.cohort_id,
        "stage": pipeline_state.current_stage.label(),
        "stage_transitions": pipeline_state.stage_history.len(),
        "receipt_signature_verified": pipeline_receipt_valid,
        "success_rate": cohort_summary.success_rate,
    });
    payload["migration_artifact_contract"] = serde_json::json!({
        "artifact_schema_version": ref_artifact.schema_version,
        "artifact_valid": ref_artifact_validation.valid,
        "artifact_signatures_verified": ref_artifact_sig_ok,
        "behavioral_certificate_schema_version": ref_bcc.schema_version,
        "behavioral_certificate_valid": ref_bcc_validation.valid,
        "behavioral_certificate_signature_verified": ref_bcc_sig_ok,
    });
    payload["tree_transaction_audit"] = tree_tx_audit;
    payload["device_registry"] = serde_json::json!({
        "registered_devices": device_registry.count(),
        "cli_error_prefix_registered": cli_prefix_registered,
    });
    Ok(ok)
}

fn add_migration_project_scan(
    args: &MigrateKitPlanArgs,
    payload: &mut serde_json::Value,
) -> Result<bool> {
    let scanner_registry = supply_chain::project_scanner::load_default_registry()?;
    let project_scan = args
        .project_path
        .as_deref()
        .map(|project_dir| {
            supply_chain::project_scanner::scan_project_with_registry_at(
                project_dir,
                &scanner_registry,
                chrono::Utc::now().to_rfc3339(),
            )
        })
        .transpose()?;
    let (scanner_source, scanner_apis_detected, scanner_risk, scanner_readiness) =
        match &project_scan {
            Some(report) => (
                "project_path",
                report.summary.total_apis_detected,
                report.summary.risk_distribution.clone(),
                report.summary.migration_readiness,
            ),
            None => {
                let usages = supply_chain::project_scanner::scan_text(
                    "archetype-probe.js",
                    "const fs = require('fs'); const path = require('path'); const http = require('http'); const cfg = path.join(process.env.APP_DIR || '.', 'config.json'); fs.readFileSync(cfg, 'utf8'); http.createServer(() => {});",
                    &scanner_registry,
                );
                let mut risk = supply_chain::project_scanner::RiskDistribution::default();
                for usage in &usages {
                    risk.increment(usage.risk_level);
                }
                let readiness = supply_chain::project_scanner::compute_readiness(&risk);
                (
                    "archetype_probe",
                    u64::try_from(usages.len()).unwrap_or(u64::MAX),
                    risk,
                    readiness,
                )
            }
        };

    payload["project_scanner"] = serde_json::json!({
        "source": scanner_source,
        "registry_entries": scanner_registry.len(),
        "apis_detected": scanner_apis_detected,
        "readiness": scanner_readiness,
        "risk_distribution": scanner_risk,
    });
    if let Some(scan) = &project_scan {
        // Retain a bounded list from each category so a large set of API
        // findings cannot hide the native dependencies that also block a move.
        const FINDING_LIMIT: usize = 64;
        use supply_chain::project_scanner::MigrationReadiness;
        use supply_chain::project_scanner::RiskLevel::{Critical, High};
        let resolved = config::Config::resolve_for_migration(None, CliOverrides::default())?;
        let profile = resolved.selected_profile;
        #[cfg(feature = "engine")]
        let grants = Some(ops::engine_dispatcher::profile_capability_grants(profile));
        #[cfg(not(feature = "engine"))]
        let grants: Option<Vec<String>> = None;
        let required: BTreeSet<_> = scan
            .api_usage
            .iter()
            .filter_map(|api| api.required_capability())
            .collect();
        // A configured scope may authorize a particular path, variable or
        // process. Only native admission can check that specific operation.
        let runtime = &resolved.config.runtime;
        let (scoped, unscoped): (Vec<_>, Vec<_>) =
            required.iter().copied().partition(|&cap| match cap {
                "fs_write" => runtime.has_scoped_filesystem_writes(),
                "env_read" => !runtime.environment_allowlist.is_empty(),
                "process_spawn" => resolved.config.security.child_process_spawn.is_some(),
                _ => false,
            });
        let missing: Vec<_> = unscoped
            .iter()
            .copied()
            .filter(|&cap| grants.as_ref().is_some_and(|g| !g.iter().any(|s| s == cap)))
            .collect();
        let unresolved = scan
            .api_usage
            .iter()
            .filter(|api| api.api_family == "unresolved")
            .count();
        let readiness = match scan.summary.migration_readiness {
            MigrationReadiness::Ready
                if !missing.is_empty() || !scoped.is_empty() || grants.is_none() =>
            {
                MigrationReadiness::Partial
            }
            other => other,
        };
        let status = if grants.is_none() {
            "engine_unavailable"
        } else if !missing.is_empty() {
            "missing_grants"
        } else if !scoped.is_empty() {
            "requires_scope_check"
        } else if unresolved > 0 {
            "unresolved"
        } else {
            "no_known_denial"
        };
        payload["project_scanner"]["readiness"] = serde_json::to_value(readiness)?;
        payload["project_scanner"]["static_readiness"] = serde_json::to_value(scanner_readiness)?;
        payload["project_scanner"]["policy"] = serde_json::json!({
            "profile": profile.to_string(), "status": status, "executed": false,
            "required_capabilities": required, "missing_capabilities": missing,
            "scoped_capabilities": scoped,
            "unresolved_sites": unresolved,
        });
        payload["project_scanner"]["operations"] =
            serde_json::to_value(&scan.api_usage[..scan.api_usage.len().min(FINDING_LIMIT)])?;
        payload["project_scanner"]["omitted_operations"] =
            serde_json::json!(scan.api_usage.len().saturating_sub(FINDING_LIMIT));
        let mut affected_apis = scan
            .api_usage
            .iter()
            .filter(|api| matches!(api.risk_level, Critical | High));
        let mut native_dependencies = scan.dependencies.iter().filter(|dep| dep.has_native_addon);
        let apis: Vec<_> = affected_apis.by_ref().take(FINDING_LIMIT).collect();
        let deps: Vec<_> = native_dependencies.by_ref().take(FINDING_LIMIT).collect();
        let omitted_apis = affected_apis.count();
        let omitted_dependencies = native_dependencies.count();
        payload["project_scanner"]["findings"] = serde_json::json!({
            "high_or_critical_apis": apis,
            "native_dependencies": deps,
            "omitted_apis": omitted_apis,
            "omitted_dependencies": omitted_dependencies,
            "recommendations": scan.recommendations,
        });
        if !args.json {
            println!("Project migration readiness: {readiness:?}");
            println!(
                "  Profile {profile} ({status}), {unresolved} unresolved sites. Static scan only."
            );
            for capability in &missing {
                println!("  Missing capability: {capability}");
            }
            for capability in &scoped {
                println!("  Requires native scope check: {capability}");
            }
            for dep in deps {
                println!(
                    "  Native dependency: {} {}",
                    dep.name,
                    dep.version.as_deref().unwrap_or("")
                );
            }
            for api in apis {
                let location = match api.line_number {
                    Some(line) => format!("{}:{line}", api.source_file),
                    None => api.source_file.clone(),
                };
                println!(
                    "  {:?}: {}.{} in {location}",
                    api.risk_level, api.api_family, api.api_name
                );
            }
            if omitted_apis > 0 || omitted_dependencies > 0 {
                println!(
                    "  Additional findings omitted: {} APIs, {} dependencies",
                    omitted_apis, omitted_dependencies
                );
            }
        }
    }
    Ok(project_scan.is_some())
}

pub(crate) fn dispatch_migrate_command(sub: MigrateCommand) -> Result<()> {
    match sub {
        MigrateCommand::Audit(args) => {
            let json = args.format == "json";
            if args.project_path.as_os_str().is_empty() {
                return migrate_fail(
                    "migrate.audit",
                    json,
                    "`migrate audit` requires a project path",
                );
            }
            let format = match migration::AuditOutputFormat::parse(&args.format)
                .map_err(|err| anyhow::anyhow!(err))
            {
                Ok(format) => format,
                Err(err) => return migrate_fail("migrate.audit", json, err),
            };
            let report = match migration::run_audit(&args.project_path).with_context(|| {
                format!(
                    "failed running migration audit for {}",
                    args.project_path.display()
                )
            }) {
                Ok(report) => report,
                Err(err) => return migrate_fail("migrate.audit", json, err),
            };
            let rendered = match migration::render_audit_report(&report, format) {
                Ok(rendered) => rendered,
                Err(err) => return migrate_fail("migrate.audit", json, err),
            };

            match emit_migration_audit_report(&rendered, args.out.as_deref()) {
                Ok(Some(out_path)) => {
                    eprintln!("migration audit report written: {}", out_path.display());
                }
                Ok(None) => {}
                Err(err) => return migrate_fail("migrate.audit", json, err),
            }
        }
        MigrateCommand::Autopilot(args) => {
            #[cfg(target_os = "linux")]
            {
                let code = match handle_migrate_autopilot(&args) {
                    Ok(code) => code,
                    Err(error) => return migrate_fail("migrate.autopilot", args.json, error),
                };
                if code != 0 {
                    fail_closed_after_json_with_code(i32::from(code));
                }
            }
            #[cfg(not(target_os = "linux"))]
            return migrate_fail(
                "migrate.autopilot",
                args.json,
                "checked migration autopilot currently requires Linux",
            );
        }
        MigrateCommand::Rewrite(args) => {
            if args.project_path.as_os_str().is_empty() {
                return migrate_fail(
                    "migrate.rewrite",
                    args.json,
                    "`migrate rewrite` requires a project path",
                );
            }
            if args.verify {
                #[cfg(target_os = "linux")]
                {
                    let executable = match std::env::current_exe() {
                        Ok(path) => path,
                        Err(err) => return migrate_fail("migrate.rewrite", args.json, err),
                    };
                    let report = migration::verified_rewrite::run(&args.project_path, &executable);
                    if let Err(err) = emit_json_or_human(&report, args.json, || {
                        migration::verified_rewrite::render(&report)
                    }) {
                        return migrate_fail("migrate.rewrite", args.json, err);
                    }
                    if !report.is_success() {
                        // The full checked report has already been emitted;
                        // keep both JSON and human failures to one payload.
                        let code = if report.status
                            == migration::verified_rewrite::CheckedRewriteStatus::Error
                        {
                            2
                        } else {
                            1
                        };
                        fail_closed_after_json_with_code(code);
                    }
                    return Ok(());
                }
                #[cfg(not(target_os = "linux"))]
                return migrate_fail(
                    "migrate.rewrite",
                    args.json,
                    "--verify currently requires Linux",
                );
            }
            let report =
                match migration::run_rewrite(&args.project_path, args.apply).with_context(|| {
                    format!(
                        "failed running migration rewrite for {}",
                        args.project_path.display()
                    )
                }) {
                    Ok(report) => report,
                    Err(err) => return migrate_fail("migrate.rewrite", args.json, err),
                };
            if args.json {
                let rendered = match serde_json::to_string_pretty(&report).with_context(|| {
                    format!(
                        "failed serializing migration rewrite JSON for {}",
                        args.project_path.display()
                    )
                }) {
                    Ok(rendered) => rendered,
                    Err(err) => return migrate_fail("migrate.rewrite", args.json, err),
                };
                println!("{rendered}");
            } else {
                print!("{}", migration::render_rewrite_report(&report));
            }

            if let Some(out_path) = args.emit_rollback.as_deref() {
                let rollback_plan = migration::build_rollback_plan(&report);
                let rollback_json =
                    match serde_json::to_string_pretty(&rollback_plan).with_context(|| {
                        format!(
                            "failed serializing migration rollback plan for {}",
                            args.project_path.display()
                        )
                    }) {
                        Ok(json) => json,
                        Err(err) => {
                            if args.json {
                                fail_closed_after_json();
                            }
                            return migrate_fail("migrate.rewrite", false, err);
                        }
                    };
                match write_migration_report_file(
                    &rollback_json,
                    out_path,
                    "migration rollback artifact",
                ) {
                    Ok(written_path) => {
                        eprintln!(
                            "migration rollback artifact written: {}",
                            written_path.display()
                        );
                    }
                    Err(err) => {
                        if args.json {
                            fail_closed_after_json();
                        }
                        return Err(err);
                    }
                }
            }
        }
        MigrateCommand::Rollback(args) => {
            if args.project_path.as_os_str().is_empty() {
                return migrate_fail(
                    "migrate.rollback",
                    args.json,
                    "`migrate rollback` requires a project path",
                );
            }
            #[cfg(target_os = "linux")]
            {
                let report = match (args.transaction.as_deref(), args.journal_sha256.as_deref()) {
                    (Some(id), Some(pin)) => {
                        migration::rollback::run_pinned(&args.project_path, id, pin, args.apply)
                    }
                    (None, Some(_)) => {
                        return migrate_fail(
                            "migrate.rollback",
                            args.json,
                            "a journal pin requires --transaction",
                        );
                    }
                    (id, None) => migration::rollback::run(&args.project_path, id, args.apply),
                };
                if let Err(err) =
                    emit_json_or_human(&report, args.json, || migration::rollback::render(&report))
                {
                    return migrate_fail("migrate.rollback", args.json, err);
                }
                let code = report.exit_code();
                if code != 0 {
                    // A single complete report is already printed. Do not
                    // append a second human or JSON error payload.
                    fail_closed_after_json_with_code(i32::from(code));
                }
            }
            #[cfg(not(target_os = "linux"))]
            return migrate_fail(
                "migrate.rollback",
                args.json,
                "native rewrite rollback currently requires Linux",
            );
        }
        MigrateCommand::Validate(args) => {
            if args.project_path.as_os_str().is_empty() {
                return migrate_fail(
                    "migrate.validate",
                    args.json,
                    "`migrate validate` requires a project path",
                );
            }
            if args.json && args.format != "text" && args.format != "json" {
                return migrate_fail(
                    "migrate.validate",
                    true,
                    format!("--json conflicts with --format={}", args.format),
                );
            }
            let format = if args.json {
                "json".to_string()
            } else {
                args.format.clone()
            };
            let format = match migration::ValidateOutputFormat::parse(&format)
                .map_err(|err| anyhow::anyhow!(err))
            {
                Ok(format) => format,
                Err(err) => return migrate_fail("migrate.validate", args.json, err),
            };
            if args.attest {
                let json = matches!(format, migration::ValidateOutputFormat::Json);
                #[cfg(not(target_os = "linux"))]
                return migrate_fail(
                    "migrate.validate",
                    json,
                    "attested project validation is supported on Linux only",
                );
                #[cfg(target_os = "linux")]
                {
                    use migration::report_attestation::execution;
                    let (Some(bun), Some(key), Some(out)) = (
                        args.bun_bin.as_deref(),
                        args.signing_key.as_deref(),
                        args.out.as_deref(),
                    ) else {
                        return migrate_fail(
                            "migrate.validate",
                            json,
                            "--attest requires --bun-bin, --signing-key and --out",
                        );
                    };
                    let native = match std::env::current_exe() {
                        Ok(native) => native,
                        Err(error) => return migrate_fail("migrate.validate", json, error),
                    };
                    let selection = execution::Selection {
                        project: args.project_path.clone(),
                        migrated_project: args.migrated_project.clone(),
                        expected_input_sha256: args.expected_input_sha256.clone(),
                        expected_candidate_input_sha256: args
                            .expected_candidate_input_sha256
                            .clone(),
                        attest_regression: args.attest_regression,
                    };
                    let published =
                        match execution::run(&selection, &native, bun, key, out, args.execute) {
                            Ok(published) => published,
                            Err(error) => return migrate_fail("migrate.validate", json, error),
                        };
                    if json {
                        let rendered = match serde_json::to_string_pretty(&published) {
                            Ok(rendered) => rendered,
                            Err(error) => return migrate_fail("migrate.validate", true, error),
                        };
                        println!("{rendered}");
                    } else {
                        println!("franken-node migrate validate --attest");
                        println!("verdict: {}", published.verdict);
                        println!("captured tests: {}", published.total_tests);
                        println!("signed report: {}", published.report.display());
                        println!("candidate input: {}", published.candidate_input_sha256);
                        println!("release certification: false");
                    }
                    if published.regression_attested {
                        if json {
                            fail_closed_after_json();
                        }
                        anyhow::bail!(
                            "native regression attested; validation remains FAIL; signed evidence was published"
                        );
                    }
                    return Ok(());
                }
            }
            let resolved =
                match config::Config::resolve_for_migration(None, CliOverrides::default()) {
                    Ok(resolved) => resolved,
                    Err(error) => {
                        return migrate_fail(
                            "migrate.validate",
                            matches!(format, migration::ValidateOutputFormat::Json),
                            format!("failed resolving migration validation policy: {error}"),
                        );
                    }
                };
            let options = migration::MigrationValidationOptions {
                static_only: args.static_only,
                require_lockstep_validation: resolved.config.migration.require_lockstep_validation
                    || args.bun_bin.is_some(),
                bun_executable: args.bun_bin.as_deref(),
            };
            let report = match migration::run_validate_with_npm_script_hooks(
                &args.project_path,
                options,
                args.include_npm_script_hooks,
            )
            .with_context(|| {
                format!(
                    "failed running migration validate for {}",
                    args.project_path.display()
                )
            }) {
                Ok(report) => report,
                Err(err) => {
                    return migrate_fail(
                        "migrate.validate",
                        matches!(format, migration::ValidateOutputFormat::Json),
                        err,
                    );
                }
            };
            match format {
                migration::ValidateOutputFormat::Json => {
                    let rendered = match serde_json::to_string_pretty(&report) {
                        Ok(rendered) => rendered,
                        Err(err) => {
                            return migrate_fail("migrate.validate", true, err);
                        }
                    };
                    println!("{rendered}");
                }
                migration::ValidateOutputFormat::Text => {
                    println!("{}", migration::render_validate_report(&report));
                }
            }
            if !report.is_pass() {
                if args.json || matches!(format, migration::ValidateOutputFormat::Json) {
                    fail_closed_after_json();
                }
                anyhow::bail!(
                    "migration validation failed for {}",
                    args.project_path.display()
                );
            }
        }

        MigrateCommand::Rollout(args) => {
            if args.project_path.as_os_str().is_empty() {
                return migrate_fail(
                    "migrate.rollout",
                    args.json,
                    "`migrate rollout` requires a project path",
                );
            }
            if let Err(error) = args.validate_intent() {
                return migrate_fail("migrate.rollout", args.json, error);
            }

            let manager = migration::rollout::RolloutManager::new(
                &args.project_path,
                args.migration_id.as_deref(),
            )
            .with_signing_key(args.signing_key.clone());

            let config = migration::rollout::RolloutConfig {
                auto_rollback_on_failure: !args.no_auto_rollback,
                force: args.force,
                lockstep_report: args.lockstep_report.clone(),
                ..Default::default()
            };

            let target_stage = args.stage.map(Into::into);

            let report = if args.cancel {
                manager.rollback("operator cancelled migration rollout")
            } else {
                match args.action {
                    cli::MigrateRolloutAction::Status => {
                        manager.status().map_err(|e| e.to_string())
                    }
                    cli::MigrateRolloutAction::Rollback => {
                        manager.rollback("operator requested rollout rollback")
                    }
                    cli::MigrateRolloutAction::Promote => {
                        manager.promote(&config, target_stage, args.ramp_pct)
                    }
                }
            };

            let mut report = match report {
                Ok(rep) => rep,
                Err(err) => return migrate_fail("migrate.rollout", args.json, err),
            };

            if let Err(err) = sync_rollout_deployment(&args, &manager, &mut report) {
                return migrate_fail("migrate.rollout", args.json, err);
            }
            if let Err(err) = sync_rollout_fleet(&args, &manager, &mut report) {
                return migrate_fail("migrate.rollout", args.json, err);
            }

            if args.structured_logs_jsonl {
                eprintln!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "event_code": if args.cancel {
                            "MIGRATE_ROLLOUT_CANCELLED"
                        } else if report.rollback_triggered {
                            "MIGRATE_ROLLOUT_ROLLED_BACK"
                        } else {
                            "MIGRATE_ROLLOUT_STAGE_OBSERVED"
                        },
                        "migration_id": report.migration_id,
                        "stage": report.stage,
                        "status": report.status,
                        "ramp_pct": report.ramp_pct,
                        "lockstep_verified": report.lockstep_verified,
                        "confidence_delta_summary": report.confidence_delta_summary,
                        "fleet_sync": report.fleet_sync,
                        "deployment_sync": report.deployment_sync,
                    }))
                    .unwrap_or_default()
                );
            }

            if args.json {
                let rendered = match serde_json::to_string_pretty(&report) {
                    Ok(r) => r,
                    Err(err) => return migrate_fail("migrate.rollout", true, err),
                };
                println!("{rendered}");
            } else {
                println!("{}", report.render_human());
            }

            if !report.ok {
                if args.json {
                    fail_closed_after_json();
                }
                anyhow::bail!("migration rollout failed: {}", report.message);
            }
        }

        MigrateCommand::KitPlan(args) => {
            if let Err(err) = handle_migrate_kit_plan(&args) {
                return migrate_fail("migrate.kit-plan", args.json, err);
            }
        }
        MigrateCommand::ScanSources { json } => {
            if let Err(err) = handle_migrate_scan_sources(json) {
                return migrate_fail("migrate.scan-sources", json, err);
            }
        }
    }
    Ok(())
}

pub(crate) fn dispatch_migrate_report_command(args: MigrateReportArgs) -> Result<()> {
    if let Err(err) = handle_migrate_report(&args) {
        return migrate_fail("migrate.report", args.json, err);
    }
    Ok(())
}

#[cfg(test)]
mod migrate_audit_output_tests {
    use super::*;

    #[test]
    fn emit_migration_audit_report_writes_to_requested_path() {
        let _lock = test_cwd_lock()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let temp = tempfile::tempdir().expect("tempdir");
        let previous_cwd = std::env::current_dir().expect("cwd");
        let relative_path = PathBuf::from("reports/migration/audit.txt");
        let rendered = "migration-audit-report\nstatus: ok\n";

        std::env::set_current_dir(temp.path()).expect("set cwd");
        let write_result = emit_migration_audit_report(rendered, Some(&relative_path));
        let restore_result = std::env::set_current_dir(&previous_cwd);

        let written = write_result.expect("written");
        restore_result.expect("restore cwd");
        assert_eq!(written, Some(relative_path.clone()));
        assert_eq!(
            std::fs::read_to_string(temp.path().join(&relative_path)).expect("read output"),
            rendered
        );
    }
}
