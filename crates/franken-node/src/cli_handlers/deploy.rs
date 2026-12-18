//! CLI handlers for `franken-node deploy` (`install`, `activate`, `policy`, `status`,
//! `reconcile`, `supersede`, `run`, `supervise`).

use anyhow::{Context, Result};
use chrono::Utc;
use std::path::{Path, PathBuf};

use crate::control_plane::fleet_transport::FleetTransport as _;
#[cfg(any(unix, feature = "engine"))]
use crate::ops;
use crate::{
    ActionableError, active_fleet_quarantines, cli, control_plane, current_binary_sha256,
    current_unix_secs, fail_closed_after_json_with_code, load_ed25519_signing_material_from_path,
    load_receipt_signing_material, migration, named_cli_fail, open_fleet_transport,
    parse_verifying_key_from_blob, runtime, supply_chain,
};
#[cfg(unix)]
use crate::{config, run_operator_protected_paths};

// -- deploy (bd-reality-20260923-26n9r.22) --

pub(crate) const DEPLOY_CLI_SCHEMA_VERSION: &str = "franken-node/deploy-cli/v1";
pub(crate) const DEPLOY_RUN_CLI_SCHEMA_VERSION: &str = "franken-node/deploy-run-cli/v1";
pub(crate) const DEPLOY_SUPERVISE_CLI_SCHEMA_VERSION: &str = "franken-node/deploy-supervise-cli/v1";

/// Bind deployment readiness to the actual executable bytes, including the
/// linked engine and build features. A product Git revision alone cannot
/// identify those inputs. Historical revision-only admissions remain readable
/// but cannot authorize execution under this stronger identity.
pub(crate) fn deploy_engine_compatibility() -> Result<String> {
    let binary_sha256 = current_binary_sha256().context(
        "cannot authenticate this deployment executable; no release may be admitted, activated or run",
    )?;
    Ok(format!(
        "franken-node/{}+{}/{binary_sha256}",
        env!("CARGO_PKG_VERSION"),
        option_env!("FRANKEN_NODE_GIT_SHA").unwrap_or("unknown")
    ))
}

/// The deployment root is the operator project the command runs in; its
/// receipt signing key is the deployment authority.
pub(crate) fn deploy_context(
    name: &str,
) -> Result<(
    runtime::deployment::DeploymentStore,
    runtime::deployment::DeploymentAuthority,
)> {
    let root = std::env::current_dir()
        .and_then(|dir| dir.canonicalize())
        .context("failed resolving the deployment root")?;
    let store = runtime::deployment::DeploymentStore::open(&root, name)?;
    let material = load_receipt_signing_material(None)?.ok_or_else(|| {
        ActionableError::new(
            "deployments are signed by the deployment root's receipt signing key, and none is configured (security.decision_receipt_signing_key_path)",
            "franken-node init --profile balanced --out-dir .",
        )
    })?;
    Ok((
        store,
        runtime::deployment::DeploymentAuthority::new(material.signing_key),
    ))
}

pub(crate) fn deploy_context_for_project(
    project_path: &Path,
    name: &str,
) -> Result<(
    runtime::deployment::DeploymentStore,
    runtime::deployment::DeploymentAuthority,
)> {
    let root = project_path.canonicalize().with_context(|| {
        format!(
            "failed resolving project deployment root {}",
            project_path.display()
        )
    })?;
    let store = runtime::deployment::DeploymentStore::open(&root, name)?;
    let project_default_key = root.join(".franken-node/keys/receipt-signing.key");
    let material = if project_default_key.is_file() {
        Some(load_ed25519_signing_material_from_path(
            &project_default_key,
            "receipt signing key",
            "project",
        )?)
    } else {
        load_receipt_signing_material(None)?
    }
    .ok_or_else(|| {
        ActionableError::new(
            "deployments are signed by the project's receipt signing key, and none is configured",
            "franken-node init --profile balanced --out-dir .",
        )
    })?;
    Ok((
        store,
        runtime::deployment::DeploymentAuthority::new(material.signing_key),
    ))
}

pub(crate) fn sync_rollout_deployment(
    args: &cli::MigrateRolloutArgs,
    manager: &migration::rollout::RolloutManager,
    report: &mut migration::rollout::RolloutReport,
) -> Result<()> {
    let Some(deployment_name) = args
        .deployment
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    else {
        return Ok(());
    };
    if args.action == cli::MigrateRolloutAction::Status {
        return Ok(());
    }
    let operator_id = args
        .operator_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow::anyhow!("`migrate rollout --deployment` requires --operator-id"))?;

    let (store, authority) = deploy_context_for_project(&args.project_path, deployment_name)?;
    let lock = store.lock()?;
    let now_secs = current_unix_secs();

    if args.action == cli::MigrateRolloutAction::Promote
        && report.stage == migration::rollout::RolloutStage::Default
        && !report.rollback_triggered
    {
        let sync_res: Result<runtime::deployment::ActivationRecord> = (|| {
            let release_id = args
                .release
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "promoting rollout to `default` with `--deployment {deployment_name}` requires `--release <ID>`"
                    )
                })?;
            let release = store.release(&authority, release_id)?;
            verify_deploy_release(&release)
                .with_context(|| format!("release `{release_id}` cannot be activated"))?;
            store.activate(
                &lock,
                &authority,
                release_id,
                runtime::deployment::ActivationReason::Operator,
                Some(operator_id),
                None,
                now_secs,
            )
        })();
        match sync_res {
            Ok(activation) => {
                report.deployment_sync = Some(migration::rollout::RolloutDeploymentSync {
                    deployment: store.name().to_string(),
                    action: "activated".to_string(),
                    active_release_id: activation.release_id,
                    activation_sequence: activation.sequence,
                });
            }
            Err(err) => {
                let _ = manager.rollback(&format!(
                    "deployment `{deployment_name}` activation refused: {err:#}"
                ));
                return Err(err);
            }
        }
    } else if (args.action == cli::MigrateRolloutAction::Rollback || report.rollback_triggered)
        && let Some(active) = store.active(&authority)?
    {
        let selection = store.select_known_good(
            &authority,
            &active.release_id,
            now_secs,
            &verify_deploy_release,
        )?;
        let target = selection.selected.ok_or_else(|| {
            anyhow::anyhow!(
                "deployment `{deployment_name}` has no verified known-good release to roll back from `{}` ({} candidate(s) refused)",
                active.release_id,
                selection.refusals.len()
            )
        })?;
        let activation = store.activate(
            &lock,
            &authority,
            &target.release_id,
            runtime::deployment::ActivationReason::Operator,
            Some(operator_id),
            None,
            now_secs,
        )?;
        report.deployment_sync = Some(migration::rollout::RolloutDeploymentSync {
            deployment: store.name().to_string(),
            action: "rolled_back_to_known_good".to_string(),
            active_release_id: activation.release_id,
            activation_sequence: activation.sequence,
        });
    }
    Ok(())
}

pub(crate) fn sync_rollout_fleet(
    args: &cli::MigrateRolloutArgs,
    manager: &migration::rollout::RolloutManager,
    report: &mut migration::rollout::RolloutReport,
) -> Result<()> {
    use control_plane::fleet_transport::{FleetAction, FleetActionRecord, FleetTargetKind};

    let Some(zone_id) = args
        .fleet_zone
        .as_deref()
        .map(str::trim)
        .filter(|zone| !zone.is_empty())
    else {
        return Ok(());
    };

    let (_, _state_dir, mut transport) = open_fleet_transport(&args.project_path)?;
    let transport_kind = transport.kind().label().to_string();
    let incident_id = format!("inc-rollout-{}", report.migration_id);

    let actions = transport
        .list_actions()
        .map_err(|err| anyhow::anyhow!("failed reading durable fleet actions: {err}"))?;
    let active_quarantines = active_fleet_quarantines(&actions, zone_id);
    let current_qv = actions
        .iter()
        .filter_map(|rec| match &rec.action {
            FleetAction::Quarantine {
                quarantine_version, ..
            } => Some(*quarantine_version),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    let incident_quarantined = active_quarantines
        .iter()
        .any(|((_, inc), list)| *inc == incident_id.as_str() && !list.is_empty());

    if args.action == cli::MigrateRolloutAction::Status {
        report.fleet_sync = Some(migration::rollout::RolloutFleetSync {
            zone_id: zone_id.to_string(),
            transport_kind,
            action: if incident_quarantined {
                "quarantined_in_fleet".to_string()
            } else {
                "observed_clear".to_string()
            },
            action_id: None,
            quarantine_version: current_qv,
        });
        return Ok(());
    }

    if args.cancel
        || args.action == cli::MigrateRolloutAction::Rollback
        || report.rollback_triggered
    {
        let next_qv = current_qv.saturating_add(1);
        let action_id = format!(
            "fleet-rollout-quarantine-{}-v{next_qv}",
            report.migration_id
        );
        let target_digest = report
            .validation_confidence
            .as_ref()
            .map(|vc| vc.candidate_input_sha256.clone())
            .or_else(|| {
                report
                    .source_rollback
                    .as_ref()
                    .map(|sr| sr.journal_sha256.clone())
            })
            .unwrap_or_else(|| {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(report.migration_id.as_bytes()))
            });
        let record = FleetActionRecord {
            action_id: action_id.clone(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: zone_id.to_string(),
                incident_id,
                target_id: format!("sha256:{target_digest}"),
                target_kind: FleetTargetKind::Artifact,
                reason: if args.cancel {
                    format!(
                        "operator cancelled migration rollout {}",
                        report.migration_id
                    )
                } else {
                    format!(
                        "migration rollout {} rolled back: {}",
                        report.migration_id, report.message
                    )
                },
                quarantine_version: next_qv,
            },
        };
        transport.publish_action(&record).map_err(|err| {
            anyhow::anyhow!("failed publishing rollout quarantine to fleet: {err}")
        })?;
        report.fleet_sync = Some(migration::rollout::RolloutFleetSync {
            zone_id: zone_id.to_string(),
            transport_kind,
            action: if args.cancel {
                "cancelled_and_quarantined".to_string()
            } else {
                "quarantined_on_rollback".to_string()
            },
            action_id: Some(action_id),
            quarantine_version: next_qv,
        });
        return Ok(());
    }

    if incident_quarantined && report.stage != migration::rollout::RolloutStage::Default {
        let reason = format!(
            "durable fleet store has an active quarantine `{incident_id}` in zone `{zone_id}`; refusing stage promotion"
        );
        let _ = manager.rollback(&reason);
        anyhow::bail!("{reason}");
    }

    if report.stage == migration::rollout::RolloutStage::Default {
        let action_id = format!(
            "fleet-rollout-release-{}-{}",
            report.migration_id,
            Utc::now().timestamp_millis()
        );
        let record = FleetActionRecord {
            action_id: action_id.clone(),
            emitted_at: Utc::now(),
            action: FleetAction::Release {
                zone_id: zone_id.to_string(),
                incident_id,
                reason: Some(format!(
                    "migration rollout {} promoted to default",
                    report.migration_id
                )),
            },
        };
        transport
            .publish_action(&record)
            .map_err(|err| anyhow::anyhow!("failed publishing rollout release to fleet: {err}"))?;
        report.fleet_sync = Some(migration::rollout::RolloutFleetSync {
            zone_id: zone_id.to_string(),
            transport_kind,
            action: "released_on_default_promotion".to_string(),
            action_id: Some(action_id),
            quarantine_version: current_qv,
        });
    } else {
        report.fleet_sync = Some(migration::rollout::RolloutFleetSync {
            zone_id: zone_id.to_string(),
            transport_kind,
            action: format!("verified_clear_at_{}", report.stage),
            action_id: None,
            quarantine_version: current_qv,
        });
    }
    Ok(())
}

pub(crate) fn deploy_require<'a>(
    value: Option<&'a str>,
    flag: &str,
    command: &str,
) -> Result<&'a str> {
    value
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("`deploy {command}` requires {flag}"))
}

pub(crate) fn deploy_publisher_key(
    path: &Path,
    release_dir: &Path,
) -> Result<(PathBuf, ed25519_dalek::VerifyingKey)> {
    use supply_chain::registry_artifact::{absolute_artifact_path, read_artifact_file};
    let path = absolute_artifact_path(path)?;
    anyhow::ensure!(
        !path.starts_with(release_dir),
        "publisher public key must be retained outside the release directory"
    );
    let bytes = read_artifact_file(&path, 64 * 1024)
        .with_context(|| format!("failed reading publisher public key {}", path.display()))?;
    let key = parse_verifying_key_from_blob(&bytes)
        .context("publisher public key is not a supported Ed25519 verification key")?;
    Ok((path, key))
}

/// Everything a release must still satisfy before it is activated or run:
/// its directory and config bytes, the identical publisher approval, its
/// signed source policy, the release's current authenticated trust admission
/// (dependency cards and publisher/artifact revocations), and this build.
pub(crate) fn verify_deploy_release(release: &runtime::deployment::ReleaseRecord) -> Result<()> {
    verified_deploy_launch_operand(release).map(|_| ())
}

/// Read-only source checks shared by doctor and launch admission. Keep the
/// containment scopes alive through the later trust and compatibility checks.
#[cfg(unix)]
struct InspectedDeploySource {
    directory: PathBuf,
    release_config: config::ResolvedConfig,
    containment_permit: runtime::safe_mode::GuestExecutionPermit,
    capsule_permit: Option<runtime::safe_mode::GuestExecutionPermit>,
    launch_from_release_root: bool,
}

#[cfg(unix)]
impl InspectedDeploySource {
    fn read(release: &runtime::deployment::ReleaseRecord) -> Result<Self> {
        use supply_chain::module_resolution_graph::file_resolution::{
            SymlinkPolicy,
            source_graph::{GraphOptions, capture},
        };
        use supply_chain::registry_artifact::PublisherSourceGraphApproval;
        let directory = release.release_dir.canonicalize().with_context(|| {
            format!(
                "release directory {} is absent",
                release.release_dir.display()
            )
        })?;
        anyhow::ensure!(
            directory == release.release_dir && directory.is_dir(),
            "release directory {} moved or is no longer a directory",
            release.release_dir.display()
        );
        // Refuse installation, activation, reconciliation, and known-good
        // rollback selection when the release directory (or any ancestor
        // workspace) is in active or malformed operator safe mode.
        let containment_permit = match release.source_policy {
            runtime::deployment::ReleaseSourcePolicy::Live => {
                runtime::safe_mode::ContainmentGate::acquire_deploy_release(
                    &directory,
                    &directory.join(&release.entrypoint),
                    None,
                )
            }
            runtime::deployment::ReleaseSourcePolicy::Capsule => {
                runtime::safe_mode::ContainmentGate::acquire_project(&directory)
            }
        }
        .context("release fails operator safe-mode containment")?;
        // Hash and parse the same bounded buffer. Deployment policy comes
        // only from the admitted file and its profile block, never from the
        // supervisor's ambient FRANKEN_NODE_* overrides.
        let release_config = config::Config::resolve_pinned(
            &directory.join("franken_node.toml"),
            &release.config_sha256,
        )
        .context("release config does not match its admission")?;
        let (_, key) = deploy_publisher_key(&release.publisher_public_key_path, &directory)?;
        let (observed, published) =
            PublisherSourceGraphApproval::load_source_graph(&release.registry_manifest, &key)
                .context("publisher approval no longer verifies")?;
        anyhow::ensure!(
            observed == release.approval,
            "publisher approval changed after admission"
        );
        // Select the same source closure as the admitted child: these options
        // come only from the exact release config (including its profile), not
        // supervisor environment or defaults that could select another branch.
        // The publisher's approval must independently permit that selection.
        let runtime = &release_config.config.runtime;
        let contained_symlinks = runtime.frozen_module_symlinks == Some(true);
        release.approval.validate_run(
            &release.entrypoint,
            true,
            contained_symlinks,
            &runtime.module_conditions,
            runtime.frozen_module_graph_hash.as_deref(),
        )?;
        release
            .approval
            .enforce_attenuated_capability_envelope(&release_config.config)
            .context("release fails capability envelope attenuation")?;
        let captured = match release.source_policy {
            runtime::deployment::ReleaseSourcePolicy::Live => capture(
                &directory,
                &published.report().entrypoint,
                GraphOptions {
                    symlink_policy: if contained_symlinks {
                        SymlinkPolicy::Contained
                    } else {
                        SymlinkPolicy::Reject
                    },
                    additional_conditions: runtime.module_conditions.clone(),
                    script_entry: runtime.script_entry,
                    ..GraphOptions::default()
                },
            )
            .context("release source graph is unreadable")?,
            runtime::deployment::ReleaseSourcePolicy::Capsule => published,
        };
        let graph = captured.report().input_hash.clone();
        anyhow::ensure!(
            graph == release.approval.graph_input_hash(),
            "release source graph changed after admission ({graph} != {})",
            release.approval.graph_input_hash()
        );
        let directory_entry = captured.admitted_entrypoint() != captured.report().entrypoint;
        let launch_from_release_root = directory_entry
            || release.source_policy == runtime::deployment::ReleaseSourcePolicy::Capsule;
        // Source origins are safe-mode scopes even after their files retire.
        // Derive both origins only from the authenticated, replayed capsule;
        // a replacement live symlink cannot select another containment scope.
        let capsule_permit = if launch_from_release_root {
            let permit = runtime::safe_mode::ContainmentGate::acquire_deploy_capsule(
                &directory,
                Path::new(captured.admitted_entrypoint()),
                Path::new(&captured.report().resolved_entrypoint.path),
                None,
            )
            .context("release capsule fails operator safe-mode containment")?;
            Some(if directory_entry {
                permit
                    .with_capsule_directory(Path::new(&captured.report().entrypoint))
                    .context("release package directory fails operator safe-mode containment")?
            } else {
                permit
            })
        } else {
            None
        };
        let protected_paths =
            run_operator_protected_paths(&release_config, &directory, &directory)?;
        let operator_requirements =
            ops::engine_dispatcher::RunTrustRequirements::new(&[], &[], false)?
                .with_operator_protected_paths(protected_paths)?;
        for probe in &captured.report().probes {
            operator_requirements.verify_operator_module_path(&directory, &probe.path)?;
        }
        Ok(Self {
            directory,
            release_config,
            containment_permit,
            capsule_permit,
            launch_from_release_root,
        })
    }

    fn recheck_containment(&self) -> Result<()> {
        self.containment_permit.recheck()?;
        if let Some(permit) = &self.capsule_permit {
            permit.recheck()?;
        }
        Ok(())
    }
}

/// Inspect signed source selection without opening a writable trust registry.
/// This deliberately returns no launch operand or execution authority.
pub(crate) fn check_recovery_approval(release: &runtime::deployment::ReleaseRecord) -> Result<()> {
    #[cfg(not(unix))]
    {
        let _ = release;
        anyhow::bail!("deployment release verification requires Unix");
    }
    #[cfg(unix)]
    InspectedDeploySource::read(release)?.recheck_containment()
}

pub(crate) fn verified_deploy_launch_operand(
    release: &runtime::deployment::ReleaseRecord,
) -> Result<&str> {
    #[cfg(not(unix))]
    {
        let _ = release;
        anyhow::bail!("deployment release verification requires Unix");
    }
    #[cfg(unix)]
    {
        let source = InspectedDeploySource::read(release)?;
        // Use the same runtime dependency capture and authenticated registry
        // as the release's own `run`, including aliases and transitive packages.
        // Healthy history cannot authorize a dependency revoked since that
        // run, or an untracked dependency under the release's strict policy.
        // Capsule package identities are independently merged by the approval;
        // absent live metadata cannot remove their current trust requirements.
        let dependencies =
            supply_chain::trust_card::CapturedDependencyTrust::capture(&source.directory)
                .context("release dependency graph is unreadable")?;
        let requirements = ops::engine_dispatcher::RunTrustRequirements::new(&[], &[], false)?
            .with_dependency_capture(dependencies)?
            .with_registry_artifact_approval(release.approval.clone())?;
        ops::engine_dispatcher::validate_execution_trust(
            &source.directory,
            &source.release_config.config,
            &requirements,
            current_unix_secs(),
        )
        .context("release fails its current trust admission")?;
        let current = deploy_engine_compatibility()?;
        anyhow::ensure!(
            release.engine_compatibility == current,
            "release was admitted under {} but this build is {current}; re-admit it with `deploy install`",
            release.engine_compatibility
        );
        source.recheck_containment()?;
        // Launch from the same release root used by the publisher. Passing a
        // nested selected file instead could choose a different package root.
        Ok(if source.launch_from_release_root {
            "."
        } else {
            release.entrypoint.as_str()
        })
    }
}

pub(crate) fn handle_deploy_install(args: &cli::DeployInstallArgs) -> Result<serde_json::Value> {
    use runtime::deployment::ReleaseSourcePolicy;
    use supply_chain::registry_artifact::PublisherSourceGraphApproval;
    let source_policy = match args.source_policy.as_str() {
        "live" => ReleaseSourcePolicy::Live,
        "capsule" => ReleaseSourcePolicy::Capsule,
        other => anyhow::bail!("--source-policy `{other}` must be `live` or `capsule`"),
    };
    let release_dir = args
        .release_dir
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`deploy install` requires --release-dir"))?;
    let entrypoint = deploy_require(args.entrypoint.as_deref(), "--entrypoint", "install")?;
    let manifest = args
        .registry_artifact
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`deploy install` requires --registry-artifact"))?;
    let key_path = args
        .publisher_public_key
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("`deploy install` requires --publisher-public-key"))?;
    let (store, authority) = deploy_context(&args.name)?;
    let release_dir = release_dir
        .canonicalize()
        .with_context(|| format!("release directory {} is absent", release_dir.display()))?;
    anyhow::ensure!(release_dir.is_dir(), "--release-dir must be a directory");
    anyhow::ensure!(
        !store.root().starts_with(&release_dir),
        "the deployment root's state must live outside the release directory"
    );
    let config_sha256 = runtime::deployment::file_sha256(&release_dir.join("franken_node.toml"))
        .context("a release is a project: its franken_node.toml is required")?;
    let (key_path, key) = deploy_publisher_key(key_path, &release_dir)?;
    let manifest = supply_chain::registry_artifact::absolute_artifact_path(manifest)?;
    #[cfg(unix)]
    let (approval, entrypoint) = {
        let (approval, graph) = PublisherSourceGraphApproval::load_source_graph(&manifest, &key)?;
        // A release records the concrete signed executable. Accept the exact
        // directory operand whose captured selection produced it as well.
        anyhow::ensure!(
            entrypoint == graph.report().entrypoint || entrypoint == graph.admitted_entrypoint(),
            "release entrypoint does not match publisher-approved source capsule"
        );
        (approval, graph.admitted_entrypoint().to_owned())
    };
    #[cfg(not(unix))]
    let approval = PublisherSourceGraphApproval::load(&manifest, &key)?;
    let release_id = args
        .release_id
        .clone()
        .unwrap_or_else(|| approval.identity().version.clone());
    let release = runtime::deployment::ReleaseRecord {
        schema_version: runtime::deployment::RELEASE_SCHEMA.to_string(),
        deployment: store.name().to_string(),
        release_id,
        release_dir,
        entrypoint: entrypoint.to_string(),
        source_policy,
        config_sha256,
        registry_manifest: manifest,
        publisher_public_key_path: key_path,
        approval,
        engine_compatibility: deploy_engine_compatibility()?,
        installed_at_epoch_secs: current_unix_secs(),
    };
    verify_deploy_release(&release)?;
    let lock = store.lock()?;
    let created = store.install_release(&lock, &authority, release.clone())?;
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.install",
        "ok": true,
        "deployment": store.name(),
        "created": created,
        "release": release,
    }))
}

pub(crate) fn handle_deploy_activate(args: &cli::DeployActivateArgs) -> Result<serde_json::Value> {
    let release_id = deploy_require(args.release.as_deref(), "--release", "activate")?;
    let operator_id = deploy_require(args.operator_id.as_deref(), "--operator-id", "activate")?;
    let (store, authority) = deploy_context(&args.name)?;
    let lock = store.lock()?;
    let release = store.release(&authority, release_id)?;
    verify_deploy_release(&release)
        .with_context(|| format!("release `{release_id}` cannot be activated"))?;
    let activation = store.activate(
        &lock,
        &authority,
        release_id,
        runtime::deployment::ActivationReason::Operator,
        Some(operator_id),
        None,
        current_unix_secs(),
    )?;
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.activate",
        "ok": true,
        "deployment": store.name(),
        "activation": activation,
    }))
}

pub(crate) fn handle_deploy_policy(args: &cli::DeployPolicyArgs) -> Result<serde_json::Value> {
    use runtime::deployment::{CrashLoopAction, DeploymentPolicy, POLICY_SCHEMA, RestartPolicy};
    let on_crash_loop =
        match deploy_require(args.on_crash_loop.as_deref(), "--on-crash-loop", "policy")? {
            "contain" => CrashLoopAction::Contain,
            "rollback" => CrashLoopAction::Rollback,
            other => anyhow::bail!("--on-crash-loop `{other}` must be `contain` or `rollback`"),
        };
    let restart = match args.restart.as_str() {
        "operator" => RestartPolicy::Operator,
        "automatic" => RestartPolicy::Automatic,
        other => anyhow::bail!("--restart `{other}` must be `operator` or `automatic`"),
    };
    let operator_id = deploy_require(args.operator_id.as_deref(), "--operator-id", "policy")?;
    let (store, authority) = deploy_context(&args.name)?;
    let lock = store.lock()?;
    let policy = DeploymentPolicy {
        schema_version: POLICY_SCHEMA.to_string(),
        deployment: store.name().to_string(),
        on_crash_loop,
        restart,
        operator_id: operator_id.to_string(),
        set_at_epoch_secs: current_unix_secs(),
    };
    store.set_policy(&lock, &authority, policy.clone())?;
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.policy",
        "ok": true,
        "deployment": store.name(),
        "policy": policy,
    }))
}

pub(crate) fn handle_deploy_status(args: &cli::DeployStatusArgs) -> Result<serde_json::Value> {
    let (store, authority) = deploy_context(&args.name)?;
    let _lock = store.lock()?;
    let status = store.activation_status(&authority)?;
    let activations = status.activations;
    let mut releases = Vec::new();
    for release_id in store.release_ids()? {
        let release = store.release(&authority, &release_id)?;
        let health = store.health(&authority, &release_id)?;
        releases.push(serde_json::json!({
            "release_id": release.release_id,
            "release_dir": release.release_dir,
            "entrypoint": release.entrypoint,
            "source_policy": release.source_policy,
            "artifact": release.approval.identity(),
            "graph_input_hash": release.approval.graph_input_hash(),
            "engine_compatibility": release.engine_compatibility,
            "healthy_runs": health.healthy_runs(),
            "last_healthy_at_epoch_secs": health.last_healthy_at(),
            "crash_looped": health.crash_looped(),
        }));
    }
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.status",
        "ok": true,
        "deployment": store.name(),
        "active": activations.last(),
        "policy": store.policy(&authority)?,
        "releases": releases,
        "activations": activations,
        "pending_activation": status.pending,
        "superseded_activations": status.superseded,
        "recoveries": store.recoveries(&authority)?,
    }))
}

pub(crate) fn handle_deploy_reconcile(
    args: &cli::DeployReconcileArgs,
) -> Result<serde_json::Value> {
    let operator_id = deploy_require(args.operator_id.as_deref(), "--operator-id", "reconcile")?;
    anyhow::ensure!(
        operator_id.len() <= 512,
        "operator id must be at most 512 bytes"
    );
    let (store, authority) = deploy_context(&args.name)?;
    let lock = store.lock()?;
    let activation = store.reconcile_pending(
        &lock,
        &authority,
        args.expected_pending_digest.as_deref(),
        current_unix_secs(),
        &verify_deploy_release,
    )?;
    let stage = activation.as_ref().and_then(|record| {
        record
            .recovery_sequence
            .map(|_| frankenengine_node::security::copilot_engine::RecoveryStage::PointerCommitted)
    });
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.reconcile",
        "ok": true,
        "deployment": store.name(),
        "operator_id": operator_id,
        "expected_pending_digest": args.expected_pending_digest,
        "recovery_stage": stage,
        "reconciled": activation.is_some(),
        "activation": activation,
        "workload_started": false,
    }))
}

pub(crate) fn handle_deploy_supersede(
    args: &cli::DeploySupersedeArgs,
) -> Result<serde_json::Value> {
    let expected_pending_digest = deploy_require(
        args.expected_pending_digest.as_deref(),
        "--expected-pending-digest",
        "supersede",
    )?;
    let release_id = deploy_require(args.release.as_deref(), "--release", "supersede")?;
    let operator_id = deploy_require(args.operator_id.as_deref(), "--operator-id", "supersede")?;
    let reason = deploy_require(args.reason.as_deref(), "--reason", "supersede")?;
    let (store, authority) = deploy_context(&args.name)?;
    let lock = store.lock()?;
    let outcome = store.supersede_pending(
        &lock,
        &authority,
        expected_pending_digest,
        release_id,
        operator_id,
        reason,
        current_unix_secs(),
        &verify_deploy_release,
    )?;
    Ok(serde_json::json!({
        "schema_version": DEPLOY_CLI_SCHEMA_VERSION,
        "command": "deploy.supersede",
        "ok": true,
        "deployment": store.name(),
        "operator_id": operator_id,
        "reason": reason,
        "activation": outcome.activation,
        "already_committed": outcome.already_committed,
        "superseded_transaction_digest": outcome.superseded_transaction_digest,
        "workload_started": false,
    }))
}

/// Releases may live outside the operator project. Its safe-mode scope must
/// still gate both the initial execution and an automatic recovery restart.
/// The held lock is a real file inside that scope, so the canonical scope
/// walker does not need to infer the operator root from a release path.
pub(crate) fn enforce_deploy_safe_mode(store: &runtime::deployment::DeploymentStore) -> Result<()> {
    runtime::safe_mode::enforce_run_safe_mode(&store.root().join("deployment.lock"))
        .context("deployment operator scope does not permit a new workload")
}

/// One supervised `run` of a release, executed by this same binary so the
/// release passes the complete native admission path (publisher approval,
/// frozen source graph pin, trust registry, safe-mode scopes).
pub(crate) struct DeployChildRun {
    pub(crate) exit_code: i32,
    pub(crate) report: serde_json::Value,
    pub(crate) native_observation: Option<DeployNativeObservation>,
    pub(crate) authentication_error: Option<String>,
    pub(crate) crash_threshold: u32,
    pub(crate) crash_window_secs: u64,
    pub(crate) safe_mode_state_path: PathBuf,
}

pub(crate) struct DeployReleaseChild {
    pub(crate) child: std::process::Child,
    pub(crate) session_nonce: String,
    pub(crate) operator_project: PathBuf,
    pub(crate) crash_threshold: u32,
    pub(crate) crash_window_secs: u64,
    pub(crate) safe_mode_state_path: PathBuf,
}

pub(crate) type DeployNativeOutcome = runtime::deployment::NativeRunOutcome;

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct DeployNativeObservation {
    pub(crate) session_nonce: String,
    pub(crate) entrypoint: String,
    pub(crate) observed_at_epoch_secs: u64,
    pub(crate) outcome: DeployNativeOutcome,
    pub(crate) no_admitted_host_effects: bool,
    /// Canonical inventory accounting of final effects and descendant cleanup,
    /// independent of guest exit status, stdout, or panic classification.
    pub(crate) terminal_native_outcome: bool,
    /// A cooperative stop with a validated, nonfailed final ledger and
    /// authenticated descendant cleanup, never inferred from process reap.
    pub(crate) activation_retirement_safe: bool,
}

impl DeployChildRun {
    pub(crate) fn authentication_report(&self) -> serde_json::Value {
        serde_json::json!({
            "source": "protected_native_session_admission_and_outcome_receipts",
            "verified": self.native_observation.is_some(),
            "observation": self.native_observation,
            "error": self.authentication_error,
        })
    }
}

pub(crate) fn spawn_deploy_release_child(
    store: &runtime::deployment::DeploymentStore,
    authority: &runtime::deployment::DeploymentAuthority,
    release: &runtime::deployment::ReleaseRecord,
    app_args: &[String],
    activation_restriction: Option<&runtime::deployment::ActivationRestriction>,
) -> Result<DeployReleaseChild> {
    // Recheck signed health under the caller's deployment lock at the final
    // spawn boundary. Clearing local safe mode cannot authorize another launch
    // after a retained crash loop or an indeterminate native host effect.
    store.enforce_release_execution_health(authority, &release.release_id)?;
    // All launch and restart paths revalidate live selection under the deployment lock.
    let launch_operand = verified_deploy_launch_operand(release).with_context(|| {
        format!(
            "release `{}` failed verification before spawn",
            release.release_id
        )
    })?;
    // Bind the complete approval, including its publisher and authority
    // envelope, rather than accepting a newly signed replacement at the same
    // manifest path. The child checks this after authenticating what it loads.
    let approval_sha256 = release.approval.admission_sha256()?;
    let safe_mode_state_path = release
        .release_dir
        .join(".franken-node/safe-mode/state.json");
    let crash_policy = runtime::safe_mode::read_persisted_safe_mode(&safe_mode_state_path)?
        .map(|controller| controller.config().clone())
        .unwrap_or_default();
    anyhow::ensure!(
        crash_policy.crash_loop_threshold > 0
            && crash_policy.crash_loop_threshold
                <= runtime::deployment::MAX_DEPLOYMENT_CRASH_THRESHOLD
            && crash_policy.crash_loop_window_secs > 0
            && crash_policy.crash_loop_window_secs <= 86_400,
        "deployment crash-window policy exceeds its retained history or native detector bounds"
    );
    let session_nonce = uuid::Uuid::now_v7().to_string();
    #[cfg(target_os = "linux")]
    let executable = PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let executable =
        std::env::current_exe().context("failed locating the franken-node executable")?;
    let mut command = std::process::Command::new(executable);
    command
        .current_dir(&release.release_dir)
        .arg("run")
        // A directory target admits the capsule's logical entrypoint without
        // requiring an on-disk source file. The signed approval still binds
        // the requested and resolved origins and every module's bytes.
        .arg(launch_operand)
        .args([
            "--config",
            "franken_node.toml",
            "--runtime",
            "franken-engine",
            "--frozen-modules",
            "--json",
            "--registry-artifact",
        ])
        .arg(&release.registry_manifest)
        .arg("--publisher-public-key")
        .arg(&release.publisher_public_key_path)
        .arg("--admitted-config-sha256")
        .arg(&release.config_sha256)
        .arg("--admitted-approval-sha256")
        .arg(approval_sha256)
        .arg("--admitted-operator-scope")
        .arg(store.root().join("deployment.lock"))
        .arg("--admitted-operator-project")
        .arg(store.project_root())
        .arg("--admitted-native-session-nonce")
        .arg(&session_nonce);
    if let Some(restriction) = activation_restriction {
        let encoded = serde_json::to_string(restriction)
            .context("failed serializing the admitted deployment activation")?;
        anyhow::ensure!(
            encoded.len() <= cli::MAX_ADMITTED_DEPLOYMENT_ACTIVATION_BYTES,
            "admitted deployment activation exceeds the child handoff limit"
        );
        command.arg("--admitted-deployment-activation").arg(encoded);
    }
    // Preserve the ordinary guest environment, but do not let deployment
    // supervisor control variables reconfigure a release or select another
    // engine binary. Runtime policy is resolved from the committed bytes.
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|name| {
            name.starts_with("FRANKEN_NODE_") || name.starts_with("FRANKEN_ENGINE_")
        }) {
            command.env_remove(key);
        }
    }
    if !app_args.is_empty() {
        command.arg("--").args(app_args);
    }
    let child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .context("failed starting the supervised release run")?;
    Ok(DeployReleaseChild {
        child,
        session_nonce,
        operator_project: store.project_root().to_path_buf(),
        crash_threshold: crash_policy.crash_loop_threshold,
        crash_window_secs: crash_policy.crash_loop_window_secs,
        safe_mode_state_path,
    })
}

pub(crate) fn deploy_child_report(stdout: &[u8], release_id: &str) -> serde_json::Value {
    serde_json::from_slice(stdout).unwrap_or_else(|error| {
        // A broken child report must not prevent authentication and retention
        // of the independently signed native outcome for the parent-issued nonce.
        serde_json::json!({
            "schema_version": "franken-node/deployment-child-report-error/v1",
            "success": false,
            "error": format!(
                "supervised run of release `{release_id}` did not emit a JSON report: {error}"
            ),
        })
    })
}

pub(crate) fn finish_deploy_release_child(
    child: DeployReleaseChild,
    release: &runtime::deployment::ReleaseRecord,
) -> Result<DeployChildRun> {
    let output = child
        .child
        .wait_with_output()
        .context("failed waiting for the supervised release run")?;
    let report = deploy_child_report(&output.stdout, &release.release_id);
    let authenticated = authenticate_deploy_native_observation(
        &child.session_nonce,
        release,
        &child.operator_project,
    );
    let (native_observation, authentication_error) = match authenticated {
        Ok(observation) => (Some(observation), None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    Ok(DeployChildRun {
        exit_code: output.status.code().unwrap_or(1),
        report,
        native_observation,
        authentication_error,
        crash_threshold: child.crash_threshold,
        crash_window_secs: child.crash_window_secs,
        safe_mode_state_path: child.safe_mode_state_path,
    })
}

pub(crate) fn authenticate_deploy_native_observation(
    nonce: &str,
    release: &runtime::deployment::ReleaseRecord,
    operator_project: &Path,
) -> Result<DeployNativeObservation> {
    #[cfg(not(feature = "engine"))]
    {
        let _ = (nonce, release, operator_project);
        anyhow::bail!("authenticated deployment outcomes require the native engine build");
    }
    #[cfg(feature = "engine")]
    {
        use ops::native_session_inventory::{
            NativeSessionEffectObservation, NativeSessionOutcomeKind,
            authenticate_local_native_session_outcome, native_session_outcome_is_terminal,
        };
        let record = authenticate_local_native_session_outcome(
            nonce,
            &release.release_dir,
            &release.release_dir.join(&release.entrypoint),
            operator_project,
        )?;
        let outcome = record
            .outcome
            .context("authenticated deployment outcome is absent")?;
        let observed_at_epoch_secs = u64::try_from(outcome.observed_at.timestamp())
            .context("authenticated deployment observation predates the Unix epoch")?;
        anyhow::ensure!(
            observed_at_epoch_secs <= current_unix_secs(),
            "authenticated deployment observation is future-dated"
        );
        let terminal_native_outcome = native_session_outcome_is_terminal(
            record.admission.process_spawn_authority_granted,
            &outcome,
        );
        Ok(DeployNativeObservation {
            session_nonce: record.admission.session_nonce,
            entrypoint: record.admission.entrypoint.to_string_lossy().into_owned(),
            observed_at_epoch_secs,
            outcome: match outcome.kind {
                NativeSessionOutcomeKind::Completed => DeployNativeOutcome::Completed,
                NativeSessionOutcomeKind::ExecutionFailed => DeployNativeOutcome::ExecutionFailed,
                NativeSessionOutcomeKind::ControlStopped => DeployNativeOutcome::ControlStopped,
                NativeSessionOutcomeKind::Interrupted => DeployNativeOutcome::Interrupted,
                NativeSessionOutcomeKind::TelemetryFailed => DeployNativeOutcome::TelemetryFailed,
                NativeSessionOutcomeKind::Panicked => DeployNativeOutcome::Panicked,
                NativeSessionOutcomeKind::SupervisionIncomplete => {
                    DeployNativeOutcome::SupervisionIncomplete
                }
            },
            no_admitted_host_effects: terminal_native_outcome
                && matches!(
                    outcome.effects,
                    NativeSessionEffectObservation::NoAdmittedHostEffects
                ),
            terminal_native_outcome,
            activation_retirement_safe: deploy_control_stop_is_followable(
                record.admission.process_spawn_authority_granted,
                &outcome,
            ),
        })
    }
}

#[cfg(feature = "engine")]
pub(crate) fn deploy_control_stop_is_followable(
    process_spawn_authority_granted: Option<bool>,
    outcome: &ops::native_session_inventory::NativeSessionOutcome,
) -> bool {
    use ops::native_session_inventory::{
        NativeSessionOutcomeKind, native_session_outcome_is_terminal,
    };
    // The caller has authenticated both the admission and outcome. A reaped
    // worker alone says nothing about an interrupted provider or descendants.
    outcome.kind == NativeSessionOutcomeKind::ControlStopped
        && native_session_outcome_is_terminal(process_spawn_authority_granted, outcome)
}

/// How the supervisor reads one child run.
pub(crate) enum DeployRunVerdict {
    Healthy { receipt_id: String },
    ActivationInterrupted,
    ActivationRetired { receipt_id: String },
    NativePanic(runtime::deployment::NativePanicEvidence),
    CrashLoop(runtime::deployment::CrashLoopEvidence),
    Crashed,
    Failed,
}

pub(crate) fn classify_deploy_run(run: &DeployChildRun) -> DeployRunVerdict {
    let report = &run.report;
    let reported_nonce = report["session_nonce"].as_str().or_else(|| {
        report["dispatch"]["runtime_evidence_identity_capture"]["session_nonce"].as_str()
    });
    if run.exit_code != 0
        && (report["control_trigger"]["kind"] == "activation_interrupted"
            || (report["outcome"] == "activation_interrupted" && report["admission_only"] == true))
    {
        // This reports invalidation of a restrictive admission, not proof of a
        // successfully activated replacement or a completed external effect.
        if let Some(observation) = &run.native_observation
            && reported_nonce == Some(observation.session_nonce.as_str())
            && report["control_trigger"]["kind"] == "activation_interrupted"
            && report["admission_only"] != true
            && observation.outcome == DeployNativeOutcome::ControlStopped
            && observation.terminal_native_outcome
            && observation.activation_retirement_safe
        {
            return DeployRunVerdict::ActivationRetired {
                receipt_id: format!("native-session:{}", observation.session_nonce),
            };
        }
        return DeployRunVerdict::ActivationInterrupted;
    }
    let Some(observation) = &run.native_observation else {
        return DeployRunVerdict::Failed;
    };
    if reported_nonce != Some(observation.session_nonce.as_str()) {
        return DeployRunVerdict::Failed;
    }
    match observation.outcome {
        DeployNativeOutcome::Completed
            if observation.terminal_native_outcome
                && run.exit_code == 0
                && report["success"] == true =>
        {
            DeployRunVerdict::Healthy {
                // The signed native outcome supplies this identity. Child
                // stdout cannot manufacture a healthy receipt or reuse one.
                receipt_id: format!("native-session:{}", observation.session_nonce),
            }
        }
        DeployNativeOutcome::Panicked
            if run.exit_code != 0
                && report["schema_version"] == "franken-node/run-error-cli/v1"
                && report["outcome"] == "native_engine_panic" =>
        {
            DeployRunVerdict::NativePanic(runtime::deployment::NativePanicEvidence {
                session_nonce: observation.session_nonce.clone(),
                entrypoint: observation.entrypoint.clone(),
                observed_at_epoch_secs: observation.observed_at_epoch_secs,
                no_admitted_host_effects: observation.no_admitted_host_effects,
            })
        }
        _ => DeployRunVerdict::Failed,
    }
}

pub(crate) fn classify_and_record_deploy_run(
    store: &runtime::deployment::DeploymentStore,
    authority: &runtime::deployment::DeploymentAuthority,
    release: &runtime::deployment::ReleaseRecord,
    run: &DeployChildRun,
) -> Result<DeployRunVerdict> {
    // Preserve the independently authenticated obligation even when child stdout
    // is absent, malformed, names another nonce, or claims a successful run.
    // Ordinary pre-admission refusals have no authenticated native observation
    // and cannot manufacture either this mark or a panic.
    if let Some(observation) = &run.native_observation
        && !observation.terminal_native_outcome
    {
        let lock = store.lock()?;
        store.record_health(
            &lock,
            authority,
            &release.release_id,
            runtime::deployment::HealthEvent::NativeEffectsIndeterminate {
                evidence: runtime::deployment::NativeEffectsIndeterminateEvidence {
                    session_nonce: observation.session_nonce.clone(),
                    entrypoint: observation.entrypoint.clone(),
                    observed_at_epoch_secs: observation.observed_at_epoch_secs,
                    outcome: observation.outcome,
                },
            },
        )?;
    }
    let verdict = classify_deploy_run(run);
    let DeployRunVerdict::NativePanic(evidence) = verdict else {
        return Ok(verdict);
    };
    let lock = store.lock()?;
    let health = store.record_health(
        &lock,
        authority,
        &release.release_id,
        runtime::deployment::HealthEvent::NativePanic {
            evidence: evidence.clone(),
        },
    )?;
    // Retired local observations and tracking failures remain refusals. These
    // unsigned fields cannot supply any panic to the signed window below;
    // they only preserve the existing detector's additional containment gate.
    let local = &run.report["crash_loop"];
    if local["counted"] != true
        || !local["tracking_failure"].is_null()
        || local["safe_mode_active"] != true
        || local["session_nonce"].as_str() != Some(evidence.session_nonce.as_str())
        || local["threshold"].as_u64() != Some(u64::from(run.crash_threshold))
        || local["window_secs"].as_u64() != Some(run.crash_window_secs)
        || !local["crashes_in_window"]
            .as_u64()
            .is_some_and(|count| count >= u64::from(run.crash_threshold))
    {
        return Ok(DeployRunVerdict::Crashed);
    }
    let crash = health.native_crash_loop_evidence(
        &evidence.session_nonce,
        run.crash_threshold,
        run.crash_window_secs,
        &run.safe_mode_state_path,
    )?;
    let Some(crash) = crash else {
        return Ok(DeployRunVerdict::Crashed);
    };
    // A threshold is authenticated history; containment remains the existing
    // local operator gate. Missing or failed detector persistence never grants
    // recovery permission or manufactures an active safe-mode controller.
    anyhow::ensure!(
        runtime::safe_mode::read_persisted_safe_mode(&run.safe_mode_state_path)?
            .is_some_and(|controller| controller.is_active()),
        "authenticated deployment crash threshold lacks retained safe-mode containment"
    );
    Ok(DeployRunVerdict::CrashLoop(crash))
}

pub(crate) fn deploy_guest_stdout(report: &serde_json::Value) -> Option<&str> {
    report["dispatch"]["captured_output"]["stdout"].as_str()
}

/// Run the active release once; on a validated crash loop, recover per the
/// signed policy. Returns the report and the process exit code.
pub(crate) fn handle_deploy_run(args: &cli::DeployRunArgs) -> Result<(serde_json::Value, i32)> {
    use runtime::deployment::{CrashLoopAction, HealthEvent, RecoveryOutcome, RestartPolicy};
    let (store, authority) = deploy_context(&args.name)?;
    // Serialize admission and spawn with operator transitions. Release the
    // lock before waiting, so a running workload cannot block containment.
    let (activation, release, child) = {
        let lock = store.lock()?;
        let activation = store.active(&authority)?.ok_or_else(|| {
            ActionableError::new(
                format!("deployment `{}` has no active release", store.name()),
                "franken-node deploy activate <name> --release <id> --operator-id <operator>",
            )
        })?;
        let release = store.release(&authority, &activation.release_id)?;
        enforce_deploy_safe_mode(&store)?;
        let restriction = args
            .retire_on_activation
            .then(|| store.capture_activation_restriction(&lock, &authority, &activation))
            .transpose()?;
        let child = spawn_deploy_release_child(
            &store,
            &authority,
            &release,
            &args.app_args,
            restriction.as_ref(),
        )?;
        (activation, release, child)
    };
    let run = finish_deploy_release_child(child, &release)?;
    let verdict = classify_and_record_deploy_run(&store, &authority, &release, &run)?;
    let mut report = serde_json::json!({
        "schema_version": DEPLOY_RUN_CLI_SCHEMA_VERSION,
        "command": "deploy.run",
        "deployment": store.name(),
        "release_id": release.release_id,
        "activation_sequence": activation.sequence,
        "retire_on_activation": args.retire_on_activation,
        "observation_authentication": run.authentication_report(),
        "run": run.report,
    });
    let (phase, exit_code) = match verdict {
        DeployRunVerdict::Healthy { receipt_id } => {
            let lock = store.lock()?;
            store.record_health(
                &lock,
                &authority,
                &release.release_id,
                HealthEvent::HealthyRun {
                    receipt_id,
                    observed_at_epoch_secs: current_unix_secs(),
                },
            )?;
            ("healthy", 0)
        }
        DeployRunVerdict::ActivationInterrupted | DeployRunVerdict::ActivationRetired { .. } => {
            ("activation_interrupted", run.exit_code.max(1))
        }
        DeployRunVerdict::Failed => ("failed", run.exit_code.max(1)),
        DeployRunVerdict::Crashed | DeployRunVerdict::NativePanic(_) => {
            ("crashed", run.exit_code.max(1))
        }
        DeployRunVerdict::CrashLoop(evidence) => {
            let recovery = {
                let lock = store.lock()?;
                // A concurrent operator activation cannot erase the failed
                // release's crash history or make it eligible as known-good.
                store.record_health(
                    &lock,
                    &authority,
                    &release.release_id,
                    HealthEvent::CrashLoop {
                        evidence: evidence.clone(),
                    },
                )?;
                let current = store.active(&authority)?;
                if current.as_ref().map(|active| active.sequence) != Some(activation.sequence) {
                    report["phase"] = serde_json::json!("contained_activation_changed");
                    report["ok"] = serde_json::json!(false);
                    report["recovery_error"] = serde_json::json!(
                        "activation changed during the failed run; crash health retained without replacing the operator's activation"
                    );
                    return Ok((report, run.exit_code.max(1)));
                }
                let policy = store.policy(&authority)?;
                store.recover_from_crash_loop(
                    &lock,
                    &authority,
                    &release.release_id,
                    evidence,
                    &policy,
                    current_unix_secs(),
                    &verify_deploy_release,
                )?
            };
            report["recovery"] = serde_json::to_value(&recovery)?;
            match (
                recovery.outcome,
                recovery.restart,
                &recovery.selected_release_id,
            ) {
                (RecoveryOutcome::RolledBack, RestartPolicy::Automatic, Some(selected)) => {
                    let restart = (|| -> Result<_> {
                        let lock = store.lock()?;
                        let current = store.active(&authority)?;
                        anyhow::ensure!(
                            current.as_ref().is_some_and(|active| {
                                Some(active.sequence) == recovery.activation_sequence
                                    && active.release_id == *selected
                                    && active.recovery_sequence == Some(recovery.sequence)
                            }),
                            "activation changed before the recovery restart"
                        );
                        let policy = store.policy(&authority)?;
                        anyhow::ensure!(
                            policy.on_crash_loop == CrashLoopAction::Rollback
                                && policy.restart == RestartPolicy::Automatic,
                            "current deployment policy no longer authorizes an automatic restart"
                        );
                        enforce_deploy_safe_mode(&store)?;
                        let selected = store.release(&authority, selected)?;
                        store.enforce_release_execution_health(&authority, &selected.release_id)?;
                        let current = current
                            .as_ref()
                            .context("recovery restart lost its active release")?;
                        let restriction = args
                            .retire_on_activation
                            .then(|| {
                                store.capture_activation_restriction(&lock, &authority, current)
                            })
                            .transpose()?;
                        let child = spawn_deploy_release_child(
                            &store,
                            &authority,
                            &selected,
                            &args.app_args,
                            restriction.as_ref(),
                        )?;
                        Ok((selected, current.sequence, child))
                    })();
                    let (selected, resumed_activation_sequence, child) = match restart {
                        Ok(admitted) => admitted,
                        Err(error) => {
                            report["phase"] = serde_json::json!("restart_refused");
                            report["ok"] = serde_json::json!(false);
                            report["restart_error"] = serde_json::json!(format!("{error:#}"));
                            return Ok((report, run.exit_code.max(1)));
                        }
                    };
                    let resumed = finish_deploy_release_child(child, &selected)?;
                    let resumed_verdict =
                        classify_and_record_deploy_run(&store, &authority, &selected, &resumed)?;
                    let (resume_phase, resume_code) = match resumed_verdict {
                        DeployRunVerdict::Healthy { receipt_id } => {
                            let lock = store.lock()?;
                            store.record_health(
                                &lock,
                                &authority,
                                &selected.release_id,
                                HealthEvent::HealthyRun {
                                    receipt_id,
                                    observed_at_epoch_secs: current_unix_secs(),
                                },
                            )?;
                            ("resumed_healthy", 0)
                        }
                        DeployRunVerdict::ActivationInterrupted
                        | DeployRunVerdict::ActivationRetired { .. } => {
                            ("activation_interrupted", resumed.exit_code.max(1))
                        }
                        DeployRunVerdict::CrashLoop(evidence) => {
                            let lock = store.lock()?;
                            store.record_health(
                                &lock,
                                &authority,
                                &selected.release_id,
                                HealthEvent::CrashLoop { evidence },
                            )?;
                            // A recovery grants one restart, never a cascade.
                            ("resume_failed", resumed.exit_code.max(1))
                        }
                        _ => ("resume_failed", resumed.exit_code.max(1)),
                    };
                    report["resumed"] = serde_json::json!({
                        "release_id": selected.release_id,
                        "activation_sequence": resumed_activation_sequence,
                        "observation_authentication": resumed.authentication_report(),
                        "run": resumed.report,
                    });
                    (resume_phase, resume_code)
                }
                (RecoveryOutcome::RolledBack, _, _) => ("rolled_back", run.exit_code.max(1)),
                (RecoveryOutcome::ContainedNoKnownGood, _, _) => {
                    ("contained_no_known_good", run.exit_code.max(1))
                }
                (RecoveryOutcome::ContainedEffectsIndeterminate, _, _) => {
                    ("contained_effects_indeterminate", run.exit_code.max(1))
                }
                (RecoveryOutcome::Contained, _, _) => ("contained", run.exit_code.max(1)),
            }
        }
    };
    report["phase"] = serde_json::json!(phase);
    report["ok"] = serde_json::json!(exit_code == 0);
    Ok((report, exit_code))
}

pub(crate) type DeploySuperviseAttemptFn<'a> = dyn FnMut(
        &runtime::deployment::ActivationRecord,
        &runtime::deployment::ReleaseRecord,
    ) -> Result<(DeployRunVerdict, i32, serde_json::Value)>
    + 'a;

pub(crate) fn deploy_rollback_refusal_phase(
    store: &runtime::deployment::DeploymentStore,
    authority: &runtime::deployment::DeploymentAuthority,
    expected: &runtime::deployment::ActivationRecord,
) -> &'static str {
    let active = (|| -> Result<_> {
        let _lock = store.lock()?;
        store.active(authority)
    })();
    if active.is_ok_and(|current| current.as_ref() != Some(expected)) {
        "post_rollback_activation_changed"
    } else {
        // An unreadable or pending activation is a refusal, not proof that a
        // different committed activation exists.
        "post_rollback_restart_refused"
    }
}

fn verify_probe_pin(
    store: &runtime::deployment::DeploymentStore,
    lock: &runtime::deployment::DeploymentLock,
    authority: &runtime::deployment::DeploymentAuthority,
    digest: &str,
) -> Result<(
    runtime::deployment::ActivationRecord,
    runtime::deployment::RecoveryRecord,
)> {
    let rollback = store.committed_rollback(lock, authority, digest)?;
    enforce_deploy_safe_mode(store)?;
    let alternate = store
        .project_root()
        .join(".franken-node/state/safe-mode/state.json");
    anyhow::ensure!(
        !runtime::safe_mode::read_persisted_safe_mode(&alternate)?
            .is_some_and(|controller| controller.is_active()),
        "rollback probe blocked by operator safe mode"
    );
    anyhow::ensure!(
        super::fleet::recovery_fleet_clear(store.project_root()) == Some(true),
        "rollback probe requires a clear local fleet hold observation"
    );
    Ok(rollback)
}

pub(crate) fn supervise_deploy_runs_with(
    store: &runtime::deployment::DeploymentStore,
    authority: &runtime::deployment::DeploymentAuthority,
    args: &cli::DeploySuperviseArgs,
    verify_release: &dyn Fn(&runtime::deployment::ReleaseRecord) -> Result<()>,
    execute_attempt: &mut DeploySuperviseAttemptFn<'_>,
) -> Result<(serde_json::Value, i32)> {
    use runtime::crash_loop_detector::{
        CrashEvent, CrashLoopConfig, CrashLoopDetector, EProcessConfig, EProcessHealthMonitor,
        EProcessState, KnownGoodPin,
    };
    use runtime::deployment::{CrashLoopAction, HealthEvent, RecoveryOutcome, RestartPolicy};

    anyhow::ensure!(
        args.max_runs >= 1 && args.max_runs <= 256,
        "`deploy supervise --max-runs` must be in 1..=256"
    );
    anyhow::ensure!(
        args.post_rollback_probes >= 1 && args.post_rollback_probes <= args.max_runs,
        "`deploy supervise --post-rollback-probes` must be in 1..=--max-runs"
    );
    anyhow::ensure!(
        args.cooldown_ms <= 60_000,
        "`deploy supervise --cooldown-ms` must be at most 60000"
    );
    let e_process_cfg = EProcessConfig {
        alpha: args.e_process_alpha,
        min_healthy_probes: args.post_rollback_probes,
        ..EProcessConfig::default_post_rollback(args.post_rollback_probes)
    };
    e_process_cfg
        .validate()
        .map_err(|err| anyhow::anyhow!("invalid e-process configuration: {err}"))?;

    let cooldown_secs = args.cooldown_ms.div_ceil(1_000);
    let mut detector = CrashLoopDetector::new(CrashLoopConfig {
        max_crashes: 3,
        window_secs: 300,
        cooldown_secs,
    });
    let mut crash_events: Vec<CrashEvent> = Vec::new();
    let mut attempts: Vec<serde_json::Value> = Vec::new();
    let mut recovery_json: Option<serde_json::Value> = None;
    let mut detector_decision_json: Option<serde_json::Value> = None;
    let mut e_process_monitor: Option<EProcessHealthMonitor> = None;
    let mut recovery_activation_pin: Option<runtime::deployment::ActivationRecord> = None;
    let mut follow_activation_from: Option<runtime::deployment::ActivationRecord> = None;
    let mut continuation_error: Option<String> = None;
    let mut final_phase = "max_runs_completed";
    let mut final_exit_code = 0_i32;
    let mut last_release_id = String::new();

    // Explicit recovery after a separate reconciliation. Past health is
    // evidence for selecting the target, never a sample in this new monitor.
    if let Some(digest) = args.probe_rollback.as_deref() {
        anyhow::ensure!(
            !args.follow_activation,
            "rollback probes cannot follow another activation"
        );
        let lock = store.lock()?;
        let (pin, recovery) = verify_probe_pin(store, &lock, authority, digest)?;
        e_process_monitor = Some(
            EProcessHealthMonitor::new(pin.release_id.clone(), e_process_cfg)
                .map_err(|err| anyhow::anyhow!(err))?,
        );
        recovery_activation_pin = Some(pin);
        recovery_json = Some(serde_json::to_value(recovery)?);
    }

    for run_index in 0..args.max_runs {
        if run_index > 0 && args.cooldown_ms > 0 {
            std::thread::sleep(std::time::Duration::from_millis(args.cooldown_ms));
        }
        let admission = (|| -> Result<_> {
            let _lock = store.lock()?;
            let activation = store.active(authority)?.ok_or_else(|| {
                ActionableError::new(
                    format!("deployment `{}` has no active release", store.name()),
                    "franken-node deploy activate <name> --release <id> --operator-id <operator>",
                )
            })?;
            if let Some(previous) = &follow_activation_from {
                anyhow::ensure!(
                    activation.sequence > previous.sequence,
                    "activation following requires a newer committed activation than {}",
                    previous.sequence
                );
            }
            let release = store.release(authority, &activation.release_id)?;
            store.enforce_release_execution_health(authority, &release.release_id)?;
            enforce_deploy_safe_mode(store)?;
            verify_release(&release).with_context(|| {
                format!(
                    "active release `{}` failed verification and was not started",
                    release.release_id
                )
            })?;
            Ok((activation, release))
        })();
        let (activation, release) = match admission {
            Ok(admitted) => admitted,
            Err(error) if follow_activation_from.is_some() => {
                final_phase = "activation_follow_refused";
                final_exit_code = 1;
                continuation_error = Some(format!("{error:#}"));
                break;
            }
            Err(error) if recovery_activation_pin.is_some() => {
                final_phase = deploy_rollback_refusal_phase(
                    store,
                    authority,
                    recovery_activation_pin.as_ref().expect("recovery pin"),
                );
                final_exit_code = 1;
                continuation_error = Some(format!("{error:#}"));
                break;
            }
            Err(error) => return Err(error),
        };
        if recovery_activation_pin
            .as_ref()
            .is_some_and(|pin| pin != &activation)
        {
            final_phase = "post_rollback_activation_changed";
            final_exit_code = 1;
            continuation_error = Some(
                "operator activation changed before the next rollback probe; no new run was started"
                    .to_owned(),
            );
            break;
        }
        last_release_id = release.release_id.clone();

        let execution = execute_attempt(&activation, &release);
        if follow_activation_from.is_some()
            && let Some(previous_attempt) = attempts.last_mut()
        {
            previous_attempt["successor_attempt"] = serde_json::json!({
                "attempt": run_index + 1,
                "release_id": release.release_id,
                "activation_sequence": activation.sequence,
            });
        }
        let (verdict, child_exit_code, child_report) = match execution {
            Ok(observed) => observed,
            Err(error) if follow_activation_from.is_some() => {
                final_phase = "activation_follow_refused";
                final_exit_code = 1;
                let detail =
                    format!("successor attempt could not be completed or authenticated: {error:#}");
                if let Some(previous_attempt) = attempts.last_mut() {
                    previous_attempt["successor_attempt"]["supervision_error"] =
                        serde_json::json!(detail);
                }
                continuation_error = Some(detail);
                break;
            }
            Err(error) if recovery_activation_pin.is_some() => {
                final_phase = deploy_rollback_refusal_phase(
                    store,
                    authority,
                    recovery_activation_pin.as_ref().expect("recovery pin"),
                );
                final_exit_code = 1;
                continuation_error = Some(format!(
                    "rollback probe could not be completed or authenticated: {error:#}"
                ));
                break;
            }
            Err(error) => return Err(error),
        };
        follow_activation_from = None;
        let now_secs = current_unix_secs();
        let now_rfc3339 = Utc::now().to_rfc3339();

        match verdict {
            DeployRunVerdict::Healthy { receipt_id } => {
                let e_obs = {
                    let lock = store.lock()?;
                    if let Some(pin) = &recovery_activation_pin
                        && store.active(authority)?.as_ref() != Some(pin)
                    {
                        attempts.push(serde_json::json!({
                            "attempt": run_index + 1,
                            "release_id": release.release_id,
                            "activation_sequence": activation.sequence,
                            "verdict": "post_rollback_activation_changed",
                            "receipt_id": receipt_id,
                            "exit_code": child_exit_code,
                            "run": child_report,
                        }));
                        final_phase = "post_rollback_activation_changed";
                        final_exit_code = 1;
                        continuation_error = Some(
                            "operator activation changed during the rollback probe; its result was not counted toward certification"
                                .to_owned(),
                        );
                        break;
                    }
                    // A replayed receipt is idempotent in the store, but it
                    // cannot earn another sample in the sequential test.
                    let check_sample = || -> Result<()> {
                        if let Some(digest) = args.probe_rollback.as_deref() {
                            verify_probe_pin(store, &lock, authority, digest)?;
                        } else {
                            let policy = store.policy(authority)?;
                            anyhow::ensure!(
                                policy.on_crash_loop == CrashLoopAction::Rollback
                                    && policy.restart == RestartPolicy::Automatic,
                                "automatic restart policy changed during the rollback probe"
                            );
                            store
                                .enforce_release_execution_health(authority, &release.release_id)?;
                            enforce_deploy_safe_mode(store)?;
                        }
                        runtime::safe_mode::enforce_project_safe_mode(&release.release_dir)?;
                        let health = store.health(authority, &release.release_id)?;
                        anyhow::ensure!(
                            !health.events.iter().any(|event| matches!(
                                event, HealthEvent::HealthyRun { receipt_id: seen, .. } if seen == &receipt_id
                            )),
                            "rollback probe reused an earlier health receipt"
                        );
                        Ok(())
                    };
                    if recovery_activation_pin.is_some()
                        && let Err(error) = check_sample()
                    {
                        attempts.push(serde_json::json!({
                            "attempt": run_index + 1,
                            "release_id": release.release_id,
                            "activation_sequence": activation.sequence,
                            "verdict": "post_rollback_verification_refused",
                            "receipt_id": receipt_id,
                            "exit_code": child_exit_code,
                            "run": child_report,
                        }));
                        final_phase = "post_rollback_verification_refused";
                        final_exit_code = 1;
                        continuation_error = Some(format!("{error:#}"));
                        break;
                    }
                    store.record_health(
                        &lock,
                        authority,
                        &release.release_id,
                        HealthEvent::HealthyRun {
                            receipt_id: receipt_id.clone(),
                            observed_at_epoch_secs: now_secs,
                        },
                    )?;
                    e_process_monitor
                        .as_mut()
                        .map(|monitor| monitor.observe_run(false))
                };
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "healthy",
                    "receipt_id": receipt_id,
                    "exit_code": 0,
                    "e_process": e_obs,
                    "run": child_report,
                }));
                if let Some(obs) = e_obs
                    && obs.state == EProcessState::SustainedHealthCertified
                {
                    final_phase = "rolled_back_sustained_healthy";
                    final_exit_code = 0;
                    break;
                }
                final_phase = if e_process_monitor.is_some() {
                    "post_rollback_observing"
                } else {
                    "healthy"
                };
                final_exit_code = 0;
            }
            DeployRunVerdict::Crashed | DeployRunVerdict::NativePanic(_) => {
                let ev = CrashEvent {
                    connector_id: release.release_id.clone(),
                    timestamp: now_rfc3339,
                    reason: "supervised_native_crash".to_string(),
                };
                let window_count = detector.record_crash(&ev, now_secs);
                crash_events.push(ev);
                let e_obs = e_process_monitor
                    .as_mut()
                    .map(|monitor| monitor.observe_run(true));
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "crashed_microreboot_pending",
                    "crashes_in_detector_window": window_count,
                    "exit_code": child_exit_code.max(1),
                    "e_process": e_obs,
                    "run": child_report,
                }));
                if let Some(obs) = e_obs
                    && obs.state == EProcessState::DegradedRejected
                {
                    final_phase = "post_rollback_degraded_rejected";
                    final_exit_code = child_exit_code.max(1);
                    break;
                }
                final_phase = "crashed";
                final_exit_code = child_exit_code.max(1);
            }
            DeployRunVerdict::CrashLoop(evidence) => {
                while detector.crashes_in_window_for(&release.release_id, now_secs) < 3 {
                    let ev = CrashEvent {
                        connector_id: release.release_id.clone(),
                        timestamp: now_rfc3339.clone(),
                        reason: "supervised_crash_loop_threshold".to_string(),
                    };
                    detector.record_crash(&ev, now_secs);
                    crash_events.push(ev);
                }
                if let Some(monitor) = e_process_monitor.as_mut() {
                    // This branch ends the probe without starting a second
                    // recovery. Retain the crash mark just as on a normal run.
                    let lock = store.lock()?;
                    store.record_health(
                        &lock,
                        authority,
                        &release.release_id,
                        HealthEvent::CrashLoop { evidence },
                    )?;
                    let obs = monitor.observe_run(true);
                    attempts.push(serde_json::json!({
                        "attempt": run_index + 1,
                        "release_id": release.release_id,
                        "activation_sequence": activation.sequence,
                        "verdict": "post_rollback_crash_loop",
                        "exit_code": child_exit_code.max(1),
                        "e_process": obs,
                        "run": child_report,
                    }));
                    final_phase = "post_rollback_degraded_rejected";
                    final_exit_code = child_exit_code.max(1);
                    break;
                }

                let (recovery, known_good_pin) = {
                    let lock = store.lock()?;
                    store.record_health(
                        &lock,
                        authority,
                        &release.release_id,
                        HealthEvent::CrashLoop {
                            evidence: evidence.clone(),
                        },
                    )?;
                    let current = store.active(authority)?;
                    if current.as_ref().map(|active| active.sequence) != Some(activation.sequence) {
                        final_phase = "contained_activation_changed";
                        final_exit_code = child_exit_code.max(1);
                        break;
                    }
                    let selection = store.select_known_good(
                        authority,
                        &release.release_id,
                        now_secs,
                        verify_release,
                    )?;
                    let pin = selection.selected.as_ref().map(|candidate| KnownGoodPin {
                        connector_id: release.release_id.clone(),
                        version: candidate.release_id.clone(),
                        pin_hash: candidate.config_sha256.clone(),
                        trusted: true,
                    });
                    let policy = store.policy(authority)?;
                    let recovery = store.recover_from_crash_loop(
                        &lock,
                        authority,
                        &release.release_id,
                        evidence,
                        &policy,
                        now_secs,
                        verify_release,
                    )?;
                    (recovery, pin)
                };

                let trace_id = format!("deploy-supervise:{}:{}", store.name(), recovery.sequence);
                let det_eval = detector.evaluate(
                    &release.release_id,
                    &crash_events,
                    known_good_pin.as_ref(),
                    now_secs,
                    &trace_id,
                    &now_rfc3339,
                );
                detector_decision_json = Some(match det_eval {
                    Ok(decision) => serde_json::json!({
                        "triggered": decision.triggered,
                        "crash_count": decision.crash_count,
                        "rollback_allowed": decision.rollback_allowed,
                        "target_version": decision.rollback_target.map(|p| p.version),
                        "reason": decision.reason,
                    }),
                    Err(err) => serde_json::json!({
                        "triggered": true,
                        "rollback_allowed": false,
                        "error_code": err.code(),
                        "reason": err.to_string(),
                    }),
                });
                recovery_json = Some(serde_json::to_value(&recovery)?);
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "crash_loop_recovery_evaluated",
                    "recovery_outcome": recovery.outcome,
                    "selected_release_id": recovery.selected_release_id,
                    "exit_code": child_exit_code.max(1),
                    "run": child_report,
                }));

                match (
                    recovery.outcome,
                    recovery.restart,
                    &recovery.selected_release_id,
                ) {
                    (RecoveryOutcome::RolledBack, RestartPolicy::Automatic, Some(selected)) => {
                        let policy = store.policy(authority)?;
                        if policy.on_crash_loop != CrashLoopAction::Rollback
                            || policy.restart != RestartPolicy::Automatic
                        {
                            final_phase = "restart_refused";
                            final_exit_code = child_exit_code.max(1);
                            break;
                        }
                        {
                            let _lock = store.lock()?;
                            let current = store.active(authority)?;
                            if !current.as_ref().is_some_and(|active| {
                                Some(active.sequence) == recovery.activation_sequence
                                    && active.release_id == *selected
                                    && active.recovery_sequence == Some(recovery.sequence)
                            }) {
                                final_phase = "post_rollback_activation_changed";
                                final_exit_code = 1;
                                continuation_error = Some(
                                    "operator activation changed before rollback supervision began"
                                        .to_owned(),
                                );
                                break;
                            }
                            recovery_activation_pin = current;
                        }
                        e_process_monitor = Some(
                            EProcessHealthMonitor::new(selected.clone(), e_process_cfg)
                                .map_err(|err| anyhow::anyhow!(err))?,
                        );
                        crash_events.clear();
                        final_phase = "post_rollback_observing";
                        final_exit_code = child_exit_code.max(1);
                    }
                    (RecoveryOutcome::RolledBack, _, _) => {
                        final_phase = "rolled_back";
                        final_exit_code = child_exit_code.max(1);
                        break;
                    }
                    (RecoveryOutcome::ContainedNoKnownGood, _, _) => {
                        final_phase = "contained_no_known_good";
                        final_exit_code = child_exit_code.max(1);
                        break;
                    }
                    (RecoveryOutcome::ContainedEffectsIndeterminate, _, _) => {
                        final_phase = "contained_effects_indeterminate";
                        final_exit_code = child_exit_code.max(1);
                        break;
                    }
                    (RecoveryOutcome::Contained, _, _) => {
                        final_phase = "contained";
                        final_exit_code = child_exit_code.max(1);
                        break;
                    }
                }
            }
            DeployRunVerdict::ActivationRetired { receipt_id } => {
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "activation_retired",
                    "retirement_receipt_id": receipt_id,
                    "exit_code": child_exit_code.max(1),
                    "run": child_report,
                }));
                final_exit_code = child_exit_code.max(1);
                if !args.follow_activation {
                    final_phase = "activation_interrupted";
                    break;
                }
                if recovery_activation_pin.is_some() {
                    final_phase = "post_rollback_activation_changed";
                    continuation_error = Some(
                        "activation retirement interrupted the pinned rollback observation; start a new supervision invocation for the operator's replacement"
                            .to_owned(),
                    );
                    break;
                }
                if run_index + 1 == args.max_runs {
                    final_phase = "activation_follow_budget_exhausted";
                    break;
                }
                follow_activation_from = Some(activation);
                final_phase = "activation_follow_pending";
            }
            DeployRunVerdict::ActivationInterrupted => {
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "activation_interrupted",
                    "exit_code": child_exit_code.max(1),
                    "run": child_report,
                }));
                final_phase = if args.follow_activation {
                    continuation_error = Some(
                        "retirement lacks an authenticated cooperative stop, complete nonfailed effect ledger, or proven descendant cleanup; replacement was not started"
                            .to_owned(),
                    );
                    "activation_follow_refused"
                } else {
                    "activation_interrupted"
                };
                final_exit_code = child_exit_code.max(1);
                break;
            }
            DeployRunVerdict::Failed => {
                attempts.push(serde_json::json!({
                    "attempt": run_index + 1,
                    "release_id": release.release_id,
                    "activation_sequence": activation.sequence,
                    "verdict": "failed",
                    "exit_code": child_exit_code.max(1),
                    "run": child_report,
                }));
                final_phase = "failed";
                final_exit_code = child_exit_code.max(1);
                break;
            }
        }
    }

    if final_phase == "post_rollback_observing" {
        // Ran out of `--max-runs` before reaching sustained post-rollback certification.
        final_exit_code = 1;
    }

    let e_process_summary = e_process_monitor
        .as_ref()
        .map(EProcessHealthMonitor::snapshot);
    let restored = recovery_activation_pin.as_ref().filter(|pin| {
        final_exit_code == 0
            && final_phase == "rolled_back_sustained_healthy"
            && e_process_summary.as_ref().is_some_and(|observed| {
                observed.state == EProcessState::SustainedHealthCertified
                    && observed.release_id == pin.release_id
            })
    });
    let report = serde_json::json!({
        "schema_version": DEPLOY_SUPERVISE_CLI_SCHEMA_VERSION,
        "command": "deploy.supervise",
        "deployment": store.name(),
        "release_id": last_release_id,
        "phase": final_phase,
        "ok": final_exit_code == 0,
        "max_runs": args.max_runs,
        "retire_on_activation": args.retire_on_activation || args.follow_activation || args.probe_rollback.is_some(),
        "probe_rollback": args.probe_rollback,
        "restored_activation": restored,
        "recovery_stage": restored.map(|_| frankenengine_node::security::copilot_engine::RecoveryStage::Restored),
        "follow_activation": args.follow_activation,
        "continuation_error": continuation_error,
        "post_rollback_probes": args.post_rollback_probes,
        "attempts_executed": attempts.len(),
        "attempts": attempts,
        "crash_loop_detector": detector_decision_json,
        "recovery": recovery_json,
        "e_process_monitor": e_process_summary,
    });
    Ok((report, final_exit_code))
}

pub(crate) fn handle_deploy_supervise(
    args: &cli::DeploySuperviseArgs,
) -> Result<(serde_json::Value, i32)> {
    let (store, authority) = deploy_context(&args.name)?;
    supervise_deploy_runs_with(
        &store,
        &authority,
        args,
        &verify_deploy_release,
        &mut |activation, release| {
            let child = {
                let lock = store.lock()?;
                anyhow::ensure!(
                    store.active(&authority)?.as_ref() == Some(activation),
                    "deployment activation changed before the supervised child spawn"
                );
                if let Some(digest) = args.probe_rollback.as_deref() {
                    verify_probe_pin(&store, &lock, &authority, digest)?;
                }
                let restriction = (args.retire_on_activation
                    || args.follow_activation
                    || args.probe_rollback.is_some())
                .then(|| store.capture_activation_restriction(&lock, &authority, activation))
                .transpose()?;
                spawn_deploy_release_child(
                    &store,
                    &authority,
                    release,
                    &args.app_args,
                    restriction.as_ref(),
                )?
            };
            let run = finish_deploy_release_child(child, release)?;
            let verdict = classify_and_record_deploy_run(&store, &authority, release, &run)?;
            let authentication = run.authentication_report();
            let mut report = run.report;
            report["observation_authentication"] = authentication;
            Ok((verdict, run.exit_code, report))
        },
    )
}

pub(crate) fn render_deploy_human(report: &serde_json::Value) -> String {
    let command = report["command"].as_str().unwrap_or("deploy");
    let deployment = report["deployment"].as_str().unwrap_or("");
    match command {
        "deploy.install" => format!(
            "deployment {deployment}: release {} admitted ({}) graph={}",
            report["release"]["release_id"].as_str().unwrap_or(""),
            if report["created"] == true {
                "new"
            } else {
                "already admitted"
            },
            report["release"]["approval"]["graph_input_hash"]
                .as_str()
                .unwrap_or("")
        ),
        "deploy.activate" => format!(
            "deployment {deployment}: release {} active (activation #{})",
            report["activation"]["release_id"].as_str().unwrap_or(""),
            report["activation"]["sequence"]
        ),
        "deploy.policy" => format!(
            "deployment {deployment}: on crash loop {}, restart {}",
            report["policy"]["on_crash_loop"].as_str().unwrap_or(""),
            report["policy"]["restart"].as_str().unwrap_or("")
        ),
        "deploy.reconcile" => format!(
            "deployment {deployment}: {}; no workload started",
            if report["reconciled"] == true {
                format!(
                    "reconciled activation #{} for release {}",
                    report["activation"]["sequence"],
                    report["activation"]["release_id"].as_str().unwrap_or("")
                )
            } else {
                "no pending activation".to_string()
            }
        ),
        "deploy.supersede" => format!(
            "deployment {deployment}: {} activation #{} for release {}; superseded transaction {}; no workload started",
            if report["already_committed"] == true {
                "replacement already committed as"
            } else {
                "committed replacement"
            },
            report["activation"]["sequence"],
            report["activation"]["release_id"].as_str().unwrap_or(""),
            report["superseded_transaction_digest"]
                .as_str()
                .unwrap_or("")
        ),
        "deploy.supervise" => format!(
            "deployment {deployment}: supervised {} run(s), release {} -> {}",
            report["attempts_executed"],
            report["release_id"].as_str().unwrap_or(""),
            report["phase"].as_str().unwrap_or("")
        ),
        "deploy.status" => {
            let mut lines = vec![format!(
                "deployment {deployment}: active release {} (on crash loop {})",
                report["active"]["release_id"].as_str().unwrap_or("none"),
                report["policy"]["on_crash_loop"]
                    .as_str()
                    .unwrap_or("contain")
            )];
            if let Some(pending) = report
                .get("pending_activation")
                .filter(|value| !value.is_null())
            {
                lines.push(format!(
                    "  pending activation #{} for release {} (transaction={}). Use deploy reconcile --operator-id <operator> --expected-pending-digest {} -- {deployment} to bind completion to this intent or deploy supersede to select a replacement",
                    pending["activation"]["sequence"],
                    pending["activation"]["release_id"].as_str().unwrap_or(""),
                    pending["transaction_digest"].as_str().unwrap_or(""),
                    pending["transaction_digest"].as_str().unwrap_or("")
                ));
            }
            for superseded in report["superseded_activations"]
                .as_array()
                .into_iter()
                .flatten()
            {
                lines.push(format!(
                    "  superseded attempt #{} for release {}; replacement attempt #{}",
                    superseded["activation"]["sequence"],
                    superseded["activation"]["release_id"]
                        .as_str()
                        .unwrap_or(""),
                    superseded["superseded_by_sequence"]
                ));
            }
            for release in report["releases"].as_array().into_iter().flatten() {
                lines.push(format!(
                    "  release {} healthy_runs={} crash_looped={}",
                    release["release_id"].as_str().unwrap_or(""),
                    release["healthy_runs"],
                    release["crash_looped"]
                ));
            }
            for recovery in report["recoveries"].as_array().into_iter().flatten() {
                lines.push(format!(
                    "  recovery #{}: {} crash-looped -> {} {}",
                    recovery["sequence"],
                    recovery["failed_release_id"].as_str().unwrap_or(""),
                    recovery["outcome"].as_str().unwrap_or(""),
                    recovery["selected_release_id"].as_str().unwrap_or("")
                ));
            }
            lines.join("\n")
        }
        _ => {
            let mut lines = Vec::new();
            for run in [&report["run"], &report["resumed"]["run"]] {
                if let Some(stdout) = deploy_guest_stdout(run) {
                    lines.push(stdout.trim_end().to_string());
                }
            }
            lines.push(format!(
                "deployment {deployment}: release {} -> {}{}",
                report["release_id"].as_str().unwrap_or(""),
                report["phase"].as_str().unwrap_or(""),
                report["resumed"]["release_id"]
                    .as_str()
                    .map(|selected| format!(" (now running {selected})"))
                    .unwrap_or_default()
            ));
            lines.retain(|line| !line.is_empty());
            lines.join("\n")
        }
    }
}

pub(crate) fn handle_deploy_command(command: cli::DeployCommand) -> Result<()> {
    let (json, schema, name, outcome) = match &command {
        cli::DeployCommand::Install(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.install",
            handle_deploy_install(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Activate(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.activate",
            handle_deploy_activate(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Policy(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.policy",
            handle_deploy_policy(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Status(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.status",
            handle_deploy_status(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Reconcile(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.reconcile",
            handle_deploy_reconcile(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Supersede(args) => (
            args.json,
            DEPLOY_CLI_SCHEMA_VERSION,
            "deploy.supersede",
            handle_deploy_supersede(args).map(|report| (report, 0)),
        ),
        cli::DeployCommand::Run(args) => (
            args.json,
            DEPLOY_RUN_CLI_SCHEMA_VERSION,
            "deploy.run",
            handle_deploy_run(args),
        ),
        cli::DeployCommand::Supervise(args) => (
            args.json,
            DEPLOY_SUPERVISE_CLI_SCHEMA_VERSION,
            "deploy.supervise",
            handle_deploy_supervise(args),
        ),
    };
    let (report, exit_code) = match outcome {
        Ok(outcome) => outcome,
        Err(error) => return named_cli_fail(schema, name, json, error),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", render_deploy_human(&report));
    }
    if exit_code != 0 {
        fail_closed_after_json_with_code(exit_code);
    }
    Ok(())
}
