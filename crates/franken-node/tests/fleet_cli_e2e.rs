use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use assert_cmd::cargo::CommandCargoExt;
use chrono::{TimeDelta, Utc};
#[cfg(feature = "asupersync-transport")]
use frankenengine_node::control_plane::fleet_transport::{
    AsupersyncFleetNetwork, AsupersyncFleetTransport, wait_until_fleet_converged_or_timeout,
};
use frankenengine_node::control_plane::fleet_transport::{
    FleetAction, FleetActionRecord, FleetPolicyArtifact, FleetRuntimePolicy, FleetTargetKind,
    FleetTransport, NativeSessionDrainCheckpoint, NodeHealth, NodeStatus,
    activate_fleet_policy_snapshot, canonical_fleet_convergence_receipt_payload,
    enforce_active_fleet_policy, fleet_application_checkpoint, fleet_convergence_receipt_verdict,
    fleet_policy_snapshot, load_active_fleet_policy,
};
use frankenengine_node::supply_chain::trust_card::{
    QuarantineSource, SnapshotSourceContext, TrustCardInput, TrustCardMutation, TrustCardRegistry,
};
use insta::{assert_json_snapshot, assert_snapshot};
use sha2::{Digest, Sha256};
use tempfile::tempdir;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn franken_node_command() -> Command {
    Command::cargo_bin("franken-node").expect("franken-node binary")
}

fn fail_test(message: String) -> ! {
    std::panic::panic_any(message)
}

fn fail_command(action: &str, args: &[&str], err: std::io::Error) -> ! {
    fail_test(format!("{action} `{}`: {err}", args.join(" ")))
}

fn test_clock_now() -> Instant {
    Instant::now()
}

fn run_cli(args: &[&str]) -> Output {
    let fleet_state = tempdir().expect("tempdir");
    run_cli_with_fleet_state(args, &fleet_state.path().join("fleet-state"))
}

fn run_cli_with_fleet_state(args: &[&str], fleet_state_dir: &std::path::Path) -> Output {
    run_cli_in_dir_with_fleet_state(&repo_root(), args, fleet_state_dir)
}

fn runtime_state_home_for_fleet(
    current_dir: &std::path::Path,
    fleet_state_dir: &std::path::Path,
) -> PathBuf {
    // Keep protected state outside guest projects and alive for spawned agents.
    // Release/restart scenarios can cross test threads, so key the shared roots
    // by their unique fleet store rather than the repository or current thread.
    static ROOTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::BTreeMap<PathBuf, tempfile::TempDir>>,
    > = std::sync::OnceLock::new();
    let key = std::path::absolute(fleet_state_dir).expect("absolute fleet state path");
    let project = current_dir.canonicalize().expect("guest project path");
    let mut roots = ROOTS
        .get_or_init(|| std::sync::Mutex::new(std::collections::BTreeMap::new()))
        .lock()
        .expect("fleet runtime state roots");
    let home = roots
        .entry(key)
        .or_insert_with(|| {
            tempfile::tempdir_in(project.parent().expect("guest project parent"))
                .expect("external protected runtime state")
        })
        .path()
        .to_path_buf();
    assert!(
        !home.starts_with(&project),
        "protected runtime state must remain outside the guest project"
    );
    home
}

fn run_cli_in_dir_with_fleet_state(
    current_dir: &std::path::Path,
    args: &[&str],
    fleet_state_dir: &std::path::Path,
) -> Output {
    run_cli_in_dir_with_fleet_state_and_env(current_dir, args, fleet_state_dir, &[])
}

fn run_cli_in_dir_with_fleet_state_and_env(
    current_dir: &std::path::Path,
    args: &[&str],
    fleet_state_dir: &std::path::Path,
    extra_env: &[(&str, &str)],
) -> Output {
    let mut command = franken_node_command();
    command
        .current_dir(current_dir)
        .args(args)
        .env("FRANKEN_NODE_FLEET_STATE_DIR", fleet_state_dir)
        .env(
            "XDG_STATE_HOME",
            runtime_state_home_for_fleet(current_dir, fleet_state_dir),
        )
        .env_remove("FRANKEN_NODE_PROFILE")
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .envs(extra_env.iter().copied())
        .output()
        .unwrap_or_else(|err| fail_command("failed running", args, err))
}

fn run_cli_in_dir_with_env(
    current_dir: &std::path::Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> Output {
    let mut command = franken_node_command();
    command
        .current_dir(current_dir)
        .args(args)
        .env_remove("FRANKEN_NODE_PROFILE")
        .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
        .envs(extra_env.iter().copied())
        .output()
        .unwrap_or_else(|err| fail_command("failed running", args, err))
}

fn spawn_cli_in_dir_with_fleet_state(
    current_dir: &std::path::Path,
    args: &[&str],
    fleet_state_dir: &std::path::Path,
) -> Child {
    let mut command = franken_node_command();
    command
        .current_dir(current_dir)
        .args(args)
        .env("FRANKEN_NODE_FLEET_STATE_DIR", fleet_state_dir)
        .env(
            "XDG_STATE_HOME",
            runtime_state_home_for_fleet(current_dir, fleet_state_dir),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| fail_command("failed spawning", args, err))
}

#[cfg(feature = "engine")]
fn assert_completed_empty_native_drain(
    poll: &serde_json::Value,
    zone_id: &str,
    project_root: &std::path::Path,
    fleet_state_dir: &std::path::Path,
) {
    let drain: NativeSessionDrainCheckpoint =
        serde_json::from_value(poll["native_session_drain"].clone())
            .expect("complete native drain checkpoint");
    let attestation = drain
        .supervisor_attestation
        .as_ref()
        .expect("empty native drain retains its supervisor attestation");
    // Trust the independently retained supervisor root, never the key identity
    // embedded in the observation being verified.
    let root_path = runtime_state_home_for_fleet(project_root, fleet_state_dir)
        .join("franken-node/runtime-evidence/keys/product-root.key");
    let root_seed: [u8; 32] = std::fs::read(root_path)
        .expect("protected supervisor root")
        .try_into()
        .expect("32-byte supervisor root");
    let trusted_root = ed25519_dalek::SigningKey::from_bytes(&root_seed).verifying_key();
    attestation
        .verify(
            &drain,
            poll["node_id"].as_str().expect("agent node identity"),
            zone_id,
            &trusted_root,
        )
        .expect("empty drain signature binds the exact accounting and supervisor");
    let checkpoint = fleet_application_checkpoint(&[], zone_id).expect("empty action checkpoint");
    assert_eq!(
        poll["native_session_drain"],
        serde_json::json!({
            "applied_actions": checkpoint,
            "session_set_sha256": "c08b564628e366dbce9517c06ee043f37a9e14cc7c70b1a8925e1d063ce5c14a",
            "admitted_sessions": 0,
            "terminal_sessions": 0,
            "pending_sessions": 0,
            "indeterminate_sessions": 0,
            "fence_held": false,
            "supervisor_attestation": attestation,
        }),
        "empty native drain must remain bound to the exact zone action checkpoint"
    );
}

fn seed_durable_transport(
    fleet_state_dir: &std::path::Path,
) -> frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport {
    let mut transport =
        frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport::new(
            fleet_state_dir,
        )
        .expect("open durable fleet transport");
    transport
        .initialize()
        .expect("initialize durable fleet transport");
    transport
}

fn executable_policy_action(
    id: &str,
    zone: &str,
    revision: u64,
    max_instructions: u64,
) -> FleetActionRecord {
    FleetActionRecord {
        action_id: id.to_string(),
        emitted_at: Utc::now(),
        action: FleetAction::PolicyUpdate {
            zone_id: zone.to_string(),
            policy_version: format!("revision-{revision}"),
            changed_fields: vec!["max_instructions".to_string()],
            artifact: Some(
                FleetPolicyArtifact::new(
                    revision,
                    FleetRuntimePolicy {
                        max_instructions: Some(max_instructions),
                        ..FleetRuntimePolicy::default()
                    },
                )
                .expect("valid restrictive policy"),
            ),
        },
    }
}

#[test]
fn fleet_policy_artifacts_reject_unknown_fields_zero_limits_and_content_tampering() {
    for raw in [
        r#"{"max_instructions": 1, "runtime_binary": "/tmp/untrusted"}"#,
        r#"{"minimum_profile": "permissive"}"#,
        r#"{"max_instructions": 1, "quarantine_on_high_risk": true}"#,
    ] {
        assert!(serde_json::from_str::<FleetRuntimePolicy>(raw).is_err());
    }
    for raw in [
        "{}",
        r#"{"minimum_profile":"legacy-risky"}"#,
        r#"{"max_instructions":0}"#,
        r#"{"max_parse_source_bytes":0}"#,
        r#"{"max_parse_tokens":18446744073709551615}"#,
    ] {
        let policy: FleetRuntimePolicy = serde_json::from_str(raw).expect("typed input");
        assert!(
            FleetPolicyArtifact::new(1, policy).is_err(),
            "accepted {raw}"
        );
    }
    let mut artifact = FleetPolicyArtifact::new(
        2,
        FleetRuntimePolicy {
            max_instructions: Some(500),
            ..FleetRuntimePolicy::default()
        },
    )
    .expect("valid artifact");
    artifact.policy.max_instructions = Some(501);
    assert!(artifact.validate().is_err());
    assert!(
        FleetPolicyArtifact::new(
            0,
            FleetRuntimePolicy {
                max_instructions: Some(1),
                ..FleetRuntimePolicy::default()
            }
        )
        .is_err()
    );
}

#[test]
#[cfg(unix)]
fn fleet_policy_composes_global_zone_and_stronger_local_runtime_constraints() {
    use frankenengine_node::config::{Config, NetworkAllowlistEntry, Profile, SsrfEnforcementMode};
    let project = tempdir().expect("project");
    let global = executable_policy_action("global-ceiling", "all", 10, 5_000);
    let mut scoped = executable_policy_action("zone-ceiling", "east", 2, 2_000);
    if let FleetAction::PolicyUpdate { artifact, .. } = &mut scoped.action {
        *artifact = Some(
            FleetPolicyArtifact::new(
                2,
                FleetRuntimePolicy {
                    minimum_profile: Some(Profile::Balanced),
                    max_instructions: Some(2_000),
                    max_parse_source_bytes: Some(300_000),
                    max_parse_tokens: Some(20_000),
                    block_private_network: true,
                },
            )
            .expect("scoped policy"),
        );
    }
    let unrelated = executable_policy_action("west-policy", "west", 100, 1);
    let active =
        activate_fleet_policy_snapshot(project.path(), &[global, scoped, unrelated], "east")
            .expect("activate")
            .expect("active policy");
    assert_eq!(active.policies.len(), 2);
    assert_eq!(active.policies["all"].revision, 10);
    assert_eq!(active.policies["east"].revision, 2);
    let mut config = Config::for_profile(Profile::Balanced);
    config.runtime.max_instructions = Some(1_000);
    config.runtime.max_parse_tokens = Some(10_000);
    config.trust.quarantine_on_high_risk = false;
    config.security.network_policy.ssrf_enforcement = SsrfEnforcementMode::None;
    config.security.network_policy.ssrf_protection_enabled = false;
    config.security.network_policy.block_cloud_metadata = false;
    config.security.network_policy.allowlist = vec![NetworkAllowlistEntry {
        host: "169.254.169.254".to_string(),
        port: None,
        reason: "old local exception".to_string(),
    }];
    let child_process = config.security.child_process_spawn.clone();
    let keys = config.security.authorized_api_keys.clone();
    assert_eq!(
        enforce_active_fleet_policy(project.path(), &mut config, Profile::Balanced)
            .expect("enforce"),
        Some(active)
    );
    assert_eq!(config.runtime.max_instructions, Some(1_000));
    assert_eq!(config.runtime.max_parse_source_bytes, Some(300_000));
    assert_eq!(config.runtime.max_parse_tokens, Some(10_000));
    assert!(
        !config.trust.quarantine_on_high_risk,
        "fleet runtime budgets must not rewrite local post-run quarantine policy"
    );
    assert_eq!(
        config.security.network_policy.ssrf_enforcement,
        SsrfEnforcementMode::Block
    );
    assert!(config.security.network_policy.ssrf_protection_enabled);
    assert!(config.security.network_policy.block_cloud_metadata);
    assert!(config.security.network_policy.allowlist.is_empty());
    assert_eq!(config.security.child_process_spawn, child_process);
    assert_eq!(config.security.authorized_api_keys, keys);
    let mut strict = Config::for_profile(Profile::Strict);
    enforce_active_fleet_policy(project.path(), &mut strict, Profile::Strict)
        .expect("strict floor");
    assert_eq!(
        strict.runtime.max_parse_source_bytes,
        Some(256_000),
        "policy must retain the stronger implicit profile parser ceiling"
    );
    let mut legacy = Config::for_profile(Profile::LegacyRisky);
    let original = legacy.clone();
    assert!(
        enforce_active_fleet_policy(project.path(), &mut legacy, Profile::LegacyRisky).is_err()
    );
    assert_eq!(
        legacy, original,
        "failed admission must not leave a partially modified config"
    );
    assert!(enforce_active_fleet_policy(project.path(), &mut legacy, Profile::Strict).is_err());
}

#[test]
#[cfg(unix)]
fn fleet_policy_revision_order_survives_restart_clock_skew_and_lost_history() {
    let project = tempdir().expect("project");
    let old = executable_policy_action("revision-one", "east", 1, 5_000);
    let mut current = executable_policy_action("revision-two", "east", 2, 1_000);
    current.emitted_at = old.emitted_at - TimeDelta::days(100);
    let active =
        activate_fleet_policy_snapshot(project.path(), &[old.clone(), current.clone()], "east")
            .expect("clock-independent activation")
            .expect("active");
    assert_eq!(active.policies["east"].revision, 2);
    assert_eq!(
        load_active_fleet_policy(project.path()).expect("restart load"),
        Some(active.clone())
    );
    let reversed =
        activate_fleet_policy_snapshot(project.path(), &[current.clone(), old.clone()], "east")
            .expect("delivery order independent")
            .expect("active");
    assert_eq!(reversed, active);
    assert!(activate_fleet_policy_snapshot(project.path(), &[old], "east").is_err());
    assert!(activate_fleet_policy_snapshot(project.path(), &[], "east").is_err());
    assert!(activate_fleet_policy_snapshot(project.path(), &[current], "west").is_err());
    assert_eq!(
        load_active_fleet_policy(project.path()).expect("restrictions retained"),
        Some(active)
    );
}

#[test]
fn fleet_policy_conflict_rollback_and_weakening_are_rejected_by_durable_publication() {
    let state = tempdir().expect("state");
    let mut transport = seed_durable_transport(state.path());
    let old = executable_policy_action("old", "east", 1, 5_000);
    let current = executable_policy_action("current", "east", 3, 1_000);
    transport.publish_action(&old).expect("first policy");
    transport
        .publish_action(&current)
        .expect("stricter revision");
    transport
        .publish_action(&old)
        .expect("exact historical retry remains idempotent");
    for record in [
        executable_policy_action("conflicting-revision", "east", 3, 999),
        executable_policy_action("rollback", "east", 2, 500),
        executable_policy_action("weakening", "east", 4, 1_001),
    ] {
        assert!(
            transport.publish_action(&record).is_err(),
            "admitted {}",
            record.action_id
        );
    }
    let conflicting = executable_policy_action("conflict-in-snapshot", "east", 3, 999);
    assert!(fleet_policy_snapshot(&[old, current.clone(), conflicting], "east").is_err());
    assert_eq!(
        transport
            .list_actions()
            .expect("unchanged action log")
            .len(),
        2
    );
    let mut separate_process = seed_durable_transport(state.path());
    assert!(
        separate_process
            .publish_action(&executable_policy_action(
                "restarted-rollback",
                "east",
                2,
                500
            ))
            .is_err()
    );
    assert_eq!(
        separate_process
            .list_actions()
            .expect("durable restrictions")
            .len(),
        2
    );
}

#[test]
#[cfg(unix)]
fn fleet_policy_incomplete_activation_blocks_admission_and_repairs_idempotently() {
    use frankenengine_node::config::{Config, Profile};
    let project = tempdir().expect("project");
    let old = executable_policy_action("old-policy", "east", 1, 5_000);
    let current = executable_policy_action("new-policy", "east", 2, 1_000);
    activate_fleet_policy_snapshot(project.path(), std::slice::from_ref(&old), "east")
        .expect("first activation");
    let old_bytes = std::fs::read(project.path().join(".franken-node/state/fleet-policy.json"))
        .expect("old bytes");
    let actions = [old, current];
    activate_fleet_policy_snapshot(project.path(), &actions, "east").expect("next activation");
    let path = project.path().join(".franken-node/state/fleet-policy.json");
    // Model a crash after the required high-water mark was committed but before
    // the active document replaced its predecessor. Both documents remain real.
    std::fs::write(&path, old_bytes).expect("incomplete active document");
    assert!(load_active_fleet_policy(project.path()).is_err());
    let mut config = Config::for_profile(Profile::Balanced);
    assert!(enforce_active_fleet_policy(project.path(), &mut config, Profile::Balanced).is_err());
    let repaired = activate_fleet_policy_snapshot(project.path(), &actions, "east")
        .expect("idempotent repair")
        .expect("active");
    assert_eq!(repaired.policies["east"].revision, 2);
    std::fs::rename(&path, path.with_extension("retained-for-recovery.json"))
        .expect("simulate lost active path without deleting recovery material");
    assert!(load_active_fleet_policy(project.path()).is_err());
    activate_fleet_policy_snapshot(project.path(), &actions, "east")
        .expect("repair missing active file");
    std::fs::write(&path, b"{broken-json").expect("corrupt active payload");
    assert!(load_active_fleet_policy(project.path()).is_err());
    assert!(enforce_active_fleet_policy(project.path(), &mut config, Profile::Balanced).is_err());
}

#[test]
#[cfg(unix)]
fn fleet_policy_lost_documents_preserve_enrollment_and_refuse_unverifiable_recovery() {
    let project = tempdir().expect("project");
    let policy = executable_policy_action("high-water", "east", 9, 100);
    activate_fleet_policy_snapshot(project.path(), std::slice::from_ref(&policy), "east")
        .expect("enroll and activate");
    for name in ["fleet-policy-required.json", "fleet-policy.json"] {
        let path = project.path().join(".franken-node/state").join(name);
        std::fs::rename(&path, path.with_extension("recovery-copy.json"))
            .expect("retain recovery material while simulating missing documents");
    }
    assert!(load_active_fleet_policy(project.path()).is_err());
    assert!(activate_fleet_policy_snapshot(project.path(), &[], "east").is_err());
    let rollback = executable_policy_action("unverified-rollback", "east", 1, 10_000);
    assert!(activate_fleet_policy_snapshot(project.path(), &[rollback], "east").is_err());
    assert!(
        activate_fleet_policy_snapshot(project.path(), &[policy], "east").is_err(),
        "without either durable document the previous policy cannot be proven"
    );
    assert!(
        project
            .path()
            .join(".franken-node/state/fleet-policy.lock")
            .is_file()
    );
}

#[test]
fn fleet_policy_concurrent_publishers_cannot_commit_conflicting_revisions() {
    use std::sync::{Arc, Barrier};
    let directory = tempdir().expect("state");
    seed_durable_transport(directory.path());
    let barrier = Arc::new(Barrier::new(3));
    let mut workers = Vec::new();
    for (id, ceiling) in [("concurrent-a", 1_000), ("concurrent-b", 2_000)] {
        let path = directory.path().to_path_buf();
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            let mut transport = seed_durable_transport(&path);
            let action = executable_policy_action(id, "east", 1, ceiling);
            barrier.wait();
            transport.publish_action(&action)
        }));
    }
    barrier.wait();
    let outcomes: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("publisher"))
        .collect();
    assert_eq!(
        outcomes.iter().filter(|result| result.is_ok()).count(),
        1,
        "{outcomes:?}"
    );
    let transport = seed_durable_transport(directory.path());
    let actions = transport.list_actions().expect("durable winner");
    assert_eq!(actions.len(), 1);
    assert!(
        fleet_policy_snapshot(&actions, "east")
            .expect("unambiguous policy")
            .is_some()
    );
}

#[test]
#[cfg(unix)]
fn fleet_policy_activation_rejects_symlinked_authority_and_state_files() {
    use std::os::unix::fs::symlink;
    let project = tempdir().expect("project");
    let outside = tempdir().expect("outside");
    symlink(outside.path(), project.path().join(".franken-node")).expect("metadata symlink");
    let actions = [executable_policy_action("containment", "east", 1, 1_000)];
    assert!(activate_fleet_policy_snapshot(project.path(), &actions, "east").is_err());
    assert!(!outside.path().join("state").exists());
    let safe = tempdir().expect("safe project");
    activate_fleet_policy_snapshot(safe.path(), &actions, "east").expect("safe activation");
    let active = safe.path().join(".franken-node/state/fleet-policy.json");
    let saved = outside.path().join("saved-active.json");
    std::fs::rename(&active, &saved).expect("retain active file externally");
    symlink(&saved, &active).expect("linked active file");
    assert!(load_active_fleet_policy(safe.path()).is_err());
    assert!(activate_fleet_policy_snapshot(safe.path(), &actions, "east").is_err());
}

#[test]
#[cfg(unix)]
fn fleet_policy_cli_publishes_activates_and_blocks_weaker_run_profiles() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"managed-project","main":"app.js"}"#,
    )
    .expect("package");
    std::fs::write(
        project.path().join("app.js"),
        "console.log('FLEET_POLICY_BYPASSED');",
    )
    .expect("guest");
    std::fs::write(
        project.path().join("policy.json"),
        r#"{"minimum_profile":"strict","max_instructions":1000,"block_private_network":true}"#,
    )
    .expect("policy file");
    let state = project.path().join("coordinator");
    let publish_args = [
        "fleet",
        "policy",
        "publish",
        "--zone",
        "east",
        "--revision",
        "1",
        "--file",
        "policy.json",
        "--json",
    ];
    let publication = run_cli_in_dir_with_fleet_state(project.path(), &publish_args, &state);
    assert!(
        publication.status.success(),
        "{}",
        String::from_utf8_lossy(&publication.stderr)
    );
    let published = json_stdout(&publication, "policy publish");
    assert_eq!(published["published"], true);
    assert_eq!(published["activated"], false);
    assert_eq!(published["enforcement_scope"], "new_run_admission");
    assert!(
        load_active_fleet_policy(project.path())
            .expect("not yet activated")
            .is_none()
    );
    let retry = run_cli_in_dir_with_fleet_state(project.path(), &publish_args, &state);
    assert!(retry.status.success());
    assert_eq!(
        json_stdout(&retry, "idempotent publication")["already_published"],
        true
    );
    let poll = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "managed",
            "--zone",
            "east",
            "--once",
            "--json",
        ],
        &state,
    );
    assert!(
        poll.status.success(),
        "{}",
        String::from_utf8_lossy(&poll.stderr)
    );
    assert_eq!(json_stdout(&poll, "policy agent")["node_health"], "healthy");
    let transport = seed_durable_transport(&state);
    let actions = transport.list_actions().expect("published policy");
    assert_eq!(actions.len(), 1);
    let nodes = transport
        .list_node_statuses()
        .expect("application heartbeat");
    assert_eq!(
        nodes[0].applied_actions,
        Some(fleet_application_checkpoint(&actions, "east").expect("checkpoint"))
    );
    let status = run_cli_in_dir_with_fleet_state(
        project.path(),
        &["fleet", "policy", "status", "--json"],
        &state,
    );
    assert!(status.status.success());
    let status = json_stdout(&status, "active policy status");
    assert_eq!(status["activated"], true);
    assert_eq!(status["policy"]["policies"]["east"]["revision"], 1);
    for profile in ["balanced", "legacy-risky"] {
        let run = run_cli_in_dir_with_fleet_state(
            project.path(),
            &["run", "app.js", "--policy", profile, "--json"],
            &state,
        );
        assert!(!run.status.success());
        let failure = json_stdout(&run, "policy admission refusal");
        assert_eq!(failure["schema_version"], "franken-node/run-error-cli/v1");
        let text = String::from_utf8_lossy(&run.stdout);
        assert!(
            text.contains("activated fleet policy requires profile `strict`"),
            "{text}"
        );
        assert!(!text.contains("FLEET_POLICY_BYPASSED"));
    }
}

#[test]
#[cfg(unix)]
fn fleet_policy_project_authority_preserves_boundaries_and_rechecks_late_enrollment() {
    use frankenengine_node::config::{Config, Profile};
    use frankenengine_node::ops::engine_dispatcher::{
        RunProjectPaths, enforce_execution_fleet_policy,
    };
    use std::path::Path;

    let project = tempdir().expect("project");
    let root = project.path().canonicalize().expect("canonical project");
    let source = root.join("src");
    std::fs::create_dir(&source).expect("nested source directory");
    std::fs::write(root.join("package.json"), r#"{"main":"src/index.js"}"#)
        .expect("project marker");
    std::fs::write(source.join("index.js"), "console.log('nested');").expect("entrypoint");
    let outside = tempdir().expect("independent invocation directory");
    std::os::unix::fs::symlink(&source, outside.path().join("linked"))
        .expect("explicit directory alias");

    let absolute = RunProjectPaths::resolve(&source.join("index.js"), &root)
        .expect("unenrolled absolute file keeps narrow authority");
    assert_eq!(absolute.project_root(), source);
    let relative = RunProjectPaths::resolve(Path::new("src/index.js"), &root)
        .expect("relative file selects containing project marker");
    assert_eq!(relative.project_root(), root);
    let directory = RunProjectPaths::resolve(Path::new("src"), &root)
        .expect("explicit directory keeps narrow authority");
    assert_eq!(directory.project_root(), source);
    let linked = RunProjectPaths::resolve(Path::new("linked"), outside.path())
        .expect("explicit directory alias selects its canonical narrow authority");
    assert_eq!(linked.project_root(), source);

    let actions = [executable_policy_action(
        "late-ancestor-policy",
        "east",
        1,
        1000,
    )];
    activate_fleet_policy_snapshot(&root, &actions, "east")
        .expect("enroll after selecting the original execution authority");

    let mut config = Config {
        profile: Profile::Balanced,
        ..Config::default()
    };
    let original = serde_json::to_value(&config).expect("original config");
    let error = enforce_execution_fleet_policy(absolute.project_root(), &mut config, None)
        .expect_err("worker admission must notice newly enrolled parent authority")
        .to_string();
    assert!(error.contains("inside fleet-managed project"), "{error}");
    assert_eq!(serde_json::to_value(&config).expect("config"), original);
    for (target, invocation) in [
        (source.join("index.js"), root.clone()),
        (PathBuf::from("src"), root.clone()),
        (PathBuf::from("index.js"), source.clone()),
        (PathBuf::from("linked"), outside.path().to_path_buf()),
    ] {
        let error = RunProjectPaths::resolve(&target, &invocation)
            .expect_err("narrower authority cannot hide canonical ancestor enrollment")
            .to_string();
        assert!(error.contains("inside fleet-managed project"), "{error}");
        assert!(
            error.contains("select the enrolled project directory"),
            "{error}"
        );
    }
    let relative_after = RunProjectPaths::resolve(Path::new("src/index.js"), &root)
        .expect("relative path still selects the enrolled authority");
    assert_eq!(relative_after, relative);
    let admitted = enforce_execution_fleet_policy(relative_after.project_root(), &mut config, None)
        .expect("selected enrolled project admits with effective policy");
    assert!(admitted.is_some());
    assert_eq!(config.runtime.max_instructions, Some(1000));

    activate_fleet_policy_snapshot(
        &source,
        &[executable_policy_action(
            "nested-own-policy",
            "east",
            1,
            500,
        )],
        "east",
    )
    .expect("independently persisted nested policy");
    let error = enforce_execution_fleet_policy(&source, &mut config, None)
        .expect_err("a nested root's own valid enrollment cannot hide the enclosing one")
        .to_string();
    assert!(error.contains("inside fleet-managed project"), "{error}");

    std::fs::write(
        outside.path().join("index.js"),
        "console.log('independent');",
    )
    .expect("unrelated entrypoint");
    let independent = RunProjectPaths::resolve(Path::new("index.js"), outside.path())
        .expect("unrelated project remains unmanaged");
    assert_eq!(
        independent.project_root(),
        outside.path().canonicalize().unwrap()
    );
}

#[test]
#[cfg(unix)]
fn fleet_policy_cli_refuses_nested_directory_and_package_marker_authority() {
    let project = tempdir().expect("project");
    let source = project.path().join("src");
    std::fs::create_dir(&source).expect("nested source directory");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::write(
        project.path().join("package.json"),
        r#"{"name":"managed-project","main":"src/index.js"}"#,
    )
    .expect("project manifest");
    std::fs::write(
        source.join("index.js"),
        "console.log('FLEET_POLICY_BYPASSED');",
    )
    .expect("guest");
    std::fs::write(
        project.path().join("policy.json"),
        r#"{"minimum_profile":"strict"}"#,
    )
    .expect("policy");
    let state = project.path().join("coordinator");
    for args in [
        vec![
            "fleet",
            "policy",
            "publish",
            "--zone",
            "east",
            "--revision",
            "1",
            "--file",
            "policy.json",
            "--json",
        ],
        vec![
            "fleet",
            "agent",
            "--node-id",
            "nested-managed",
            "--zone",
            "east",
            "--once",
            "--json",
        ],
    ] {
        let output = run_cli_in_dir_with_fleet_state(project.path(), &args, &state);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    for target in [".", "src/index.js"] {
        let output = run_cli_in_dir_with_fleet_state(
            project.path(),
            &["run", target, "--policy", "balanced", "--json"],
            &state,
        );
        assert!(!output.status.success());
        let report = json_stdout(&output, "enrolled root profile refusal");
        assert!(
            report["error"]
                .as_str()
                .unwrap()
                .contains("activated fleet policy requires profile `strict`")
        );
    }
    let nested_directory = run_cli_in_dir_with_fleet_state(
        project.path(),
        &["run", "src", "--policy", "balanced", "--json"],
        &state,
    );
    assert!(!nested_directory.status.success());
    let report = json_stdout(&nested_directory, "nested directory authority refusal");
    assert!(
        report["error"]
            .as_str()
            .unwrap()
            .contains("inside fleet-managed project")
    );

    std::fs::write(
        source.join("package.json"),
        r#"{"name":"nested-package","main":"index.js"}"#,
    )
    .expect("nearer package marker");
    write_fail_closed_cli_config_for_fixture_trust_cards(&source);
    for (invocation, target) in [
        (project.path(), "src/index.js"),
        (source.as_path(), "index.js"),
    ] {
        let output = run_cli_in_dir_with_fleet_state(
            invocation,
            &["run", target, "--policy", "balanced", "--json"],
            &state,
        );
        assert!(!output.status.success());
        let report = json_stdout(&output, "nested marker authority refusal");
        assert_eq!(report["schema_version"], "franken-node/run-error-cli/v1");
        let error = report["error"]
            .as_str()
            .expect("actionable authority error");
        assert!(error.contains("inside fleet-managed project"), "{error}");
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Native engine required"));
    }
}

#[test]
#[cfg(unix)]
fn fleet_policy_ancestor_orphaned_documents_and_dangling_state_links_fail_closed() {
    use frankenengine_node::config::{Config, Profile};
    use frankenengine_node::ops::engine_dispatcher::RunProjectPaths;
    use std::path::Path;

    for artifact in [
        "fleet-policy.lock",
        "fleet-policy-required.json",
        "fleet-policy.json",
    ] {
        let project = tempdir().expect("project");
        let source = project.path().join("src");
        let state = project.path().join(".franken-node/state");
        std::fs::create_dir(&source).expect("nested source");
        std::fs::create_dir_all(&state).expect("enrollment directory");
        std::fs::write(source.join("index.js"), "console.log('guarded');").expect("entrypoint");
        std::fs::write(state.join(artifact), "{}").expect("orphaned enrollment artifact");
        let error = RunProjectPaths::resolve(Path::new("src"), project.path())
            .expect_err("incomplete ancestor enrollment cannot disappear from admission")
            .to_string();
        assert!(
            error.contains("cannot exclude fleet policy enrollment at ancestor"),
            "{artifact}: {error}"
        );
        assert!(
            enforce_active_fleet_policy(&source, &mut Config::default(), Profile::Balanced)
                .is_err()
        );
    }
    for component in [".franken-node", ".franken-node/state"] {
        let project = tempdir().expect("project");
        let source = project.path().join("src");
        std::fs::create_dir(&source).expect("nested source");
        std::fs::write(source.join("index.js"), "console.log('guarded');").expect("entrypoint");
        if component.ends_with("/state") {
            std::fs::create_dir(project.path().join(".franken-node")).expect("metadata directory");
        }
        std::os::unix::fs::symlink(
            project.path().join("missing-state"),
            project.path().join(component),
        )
        .expect("dangling metadata directory alias");
        let error = RunProjectPaths::resolve(Path::new("src"), project.path())
            .expect_err("dangling metadata directories cannot prove absent enrollment")
            .to_string();
        assert!(
            error.contains("cannot exclude fleet policy enrollment at ancestor"),
            "{component}: {error}"
        );
    }
}

#[test]
fn fleet_policy_cli_rejects_bad_input_without_publishing_an_action() {
    let project = tempdir().expect("project");
    let state = project.path().join("coordinator");
    for (index, input) in [
        "{}",
        r#"{"max_instructions":0}"#,
        r#"{"max_instructions":1,"child_process_spawn":true}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("policy-{index}.json");
        std::fs::write(project.path().join(&file), input).expect("input");
        let result = run_cli_in_dir_with_fleet_state(
            project.path(),
            &[
                "fleet",
                "policy",
                "publish",
                "--zone",
                "east",
                "--revision",
                "1",
                "--file",
                &file,
                "--json",
            ],
            &state,
        );
        assert!(!result.status.success(), "accepted {input}");
        assert_eq!(
            json_stdout(&result, "invalid policy")["schema_version"],
            "franken-node/fleet-error-cli/v1"
        );
    }
    assert!(
        seed_durable_transport(&state)
            .list_actions()
            .expect("empty log")
            .is_empty()
    );
}

fn seed_transport(
    fleet_state_dir: &std::path::Path,
) -> frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport {
    seed_durable_transport(fleet_state_dir)
}

/// A real agent first applies the quarantine and then applies the release once
/// the operator publishes it. This replaces vacuous zero-node success fixtures.
fn run_release_agent(
    project_root: &std::path::Path,
    fleet_state_dir: &std::path::Path,
    agent_zone: &str,
    release_zone: &str,
    incident: &str,
) -> std::thread::JoinHandle<()> {
    let first = run_cli_in_dir_with_fleet_state(
        project_root,
        &[
            "fleet",
            "agent",
            "--node-id",
            "release-agent",
            "--zone",
            agent_zone,
            "--once",
            "--json",
        ],
        fleet_state_dir,
    );
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        json_stdout(&first, "initial release agent")["node_health"],
        "healthy"
    );
    let project_root = project_root.to_path_buf();
    let fleet_state_dir = fleet_state_dir.to_path_buf();
    let agent_zone = agent_zone.to_string();
    let release_zone = release_zone.to_string();
    let incident = incident.to_string();
    std::thread::spawn(move || {
        let observer = seed_durable_transport(&fleet_state_dir);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if observer.list_actions().is_ok_and(|actions| {
                actions.iter().any(|record| {
                    matches!(&record.action, FleetAction::Release { zone_id, incident_id, .. }
                    if zone_id == &release_zone && incident_id == &incident)
                })
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "operator never published the expected release"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let applied = run_cli_in_dir_with_fleet_state(
            &project_root,
            &[
                "fleet",
                "agent",
                "--node-id",
                "release-agent",
                "--zone",
                &agent_zone,
                "--once",
                "--json",
            ],
            &fleet_state_dir,
        );
        assert!(
            applied.status.success(),
            "{}",
            String::from_utf8_lossy(&applied.stderr)
        );
        assert_eq!(
            json_stdout(&applied, "release agent application")["node_health"],
            "healthy"
        );
    })
}

fn write_test_signing_key(
    root: &std::path::Path,
    file_name: &str,
    seed_byte: u8,
) -> (PathBuf, ed25519_dalek::SigningKey) {
    let path = root.join(file_name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("signing key parent");
    }
    let seed = [seed_byte; 32];
    std::fs::write(&path, hex::encode(seed)).expect("write signing key seed");
    (path, ed25519_dalek::SigningKey::from_bytes(&seed))
}

fn write_fixture_registry_to(root: &std::path::Path) {
    let registry = frankenengine_node::supply_chain::trust_card::fixture_registry(1_000)
        .expect("fixture registry");
    let registry_path = root.join(".franken-node/state/trust-card-registry.v1.json");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist trust registry");
}

fn write_profile_routing_config(root: &std::path::Path) {
    std::fs::write(
        root.join("franken_node.toml"),
        r#"
profile = "balanced"

[profiles.strict.fleet]
node_id = "strict-profile-node"
poll_interval_seconds = 3
convergence_timeout_seconds = 11

[profiles.balanced.fleet]
node_id = "balanced-profile-node"
poll_interval_seconds = 5
convergence_timeout_seconds = 22

[profiles."legacy-risky".fleet]
node_id = "legacy-profile-node"
poll_interval_seconds = 7
convergence_timeout_seconds = 33
"#,
    )
    .expect("write profile routing config");
}

/// Config that satisfies the fail-closed `trust.registry_signing_key` and
/// `security.authorized_api_keys` boundaries. Matches `Config::default()`
/// (`balanced`) plus the two required security fields.
fn write_fail_closed_cli_config(root: &std::path::Path) {
    std::fs::write(
        root.join("franken_node.toml"),
        concat!(
            "profile = \"balanced\"\n",
            "\n",
            "[trust]\n",
            "registry_signing_key = \"x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c=\"\n",
            "\n",
            "[security]\n",
            "authorized_api_keys = [\"test-api-key\"]\n",
        ),
    )
    .expect("write fail-closed cli config");
}

/// Same fail-closed fields, but the registry HMAC matches `fixture_registry`
/// (`DEFAULT_REGISTRY_KEY` = `franken-node-trust-card-registry-key-v1`).
fn write_fail_closed_cli_config_for_fixture_trust_cards(root: &std::path::Path) {
    std::fs::write(
        root.join("franken_node.toml"),
        concat!(
            "profile = \"balanced\"\n",
            "\n",
            "[trust]\n",
            "registry_signing_key = \"ZnJhbmtlbi1ub2RlLXRydXN0LWNhcmQtcmVnaXN0cnkta2V5LXYx\"\n",
            "\n",
            "[security]\n",
            "authorized_api_keys = [\"test-api-key\"]\n",
        ),
    )
    .expect("write fixture-matching fail-closed cli config");
}

fn seed_fleet_quarantine(
    transport: &mut frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
    zone_id: &str,
    incident_id: &str,
    quarantine_version: u64,
) {
    transport
        .publish_action(&FleetActionRecord {
            action_id: format!("fleet-op-{incident_id}"),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: zone_id.to_string(),
                incident_id: incident_id.to_string(),
                target_id: format!("sha256:{incident_id}"),
                target_kind: FleetTargetKind::Artifact,
                reason: "e2e contract quarantine".to_string(),
                quarantine_version,
            },
        })
        .expect("publish quarantine");
}

/// Seed realistic multi-node fleet with 5+ nodes across geographic zones
fn seed_realistic_multi_zone_fleet(
    transport: &mut frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
    base_time: chrono::DateTime<Utc>,
) {
    let _zones = [
        "us-east-1-production",
        "eu-west-1-production",
        "ap-southeast-1-production",
        "us-west-2-staging",
        "eu-central-1-staging",
    ];

    // Production nodes - healthy, up to date
    let prod_nodes = [
        (
            "web-prod-us-east-1a",
            "us-east-1-production",
            0,
            NodeHealth::Healthy,
        ),
        (
            "web-prod-us-east-1b",
            "us-east-1-production",
            0,
            NodeHealth::Healthy,
        ),
        (
            "api-prod-eu-west-1a",
            "eu-west-1-production",
            0,
            NodeHealth::Healthy,
        ),
        (
            "worker-prod-ap-southeast-1a",
            "ap-southeast-1-production",
            0,
            NodeHealth::Healthy,
        ),
        (
            "cache-prod-ap-southeast-1b",
            "ap-southeast-1-production",
            120,
            NodeHealth::Degraded,
        ), // slightly behind
    ];

    // Staging nodes - mixed states, some stale
    let staging_nodes = [
        (
            "web-staging-us-west-2a",
            "us-west-2-staging",
            1800,
            NodeHealth::Degraded,
        ), // 30min stale
        (
            "api-staging-eu-central-1a",
            "eu-central-1-staging",
            3600,
            NodeHealth::Stale,
        ), // 1hr stale
        (
            "worker-staging-us-west-2b",
            "us-west-2-staging",
            0,
            NodeHealth::Healthy,
        ),
    ];

    for (node_id, zone_id, stale_seconds, health) in prod_nodes.iter().chain(staging_nodes.iter()) {
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: zone_id.to_string(),
                node_id: node_id.to_string(),
                last_seen: base_time - TimeDelta::seconds(*stale_seconds),
                quarantine_version: 3, // Current baseline
                health: *health,
                applied_actions: None,
                native_session_drain: None,
            })
            .expect("upsert node status");
    }
}

/// Seed realistic security quarantine scenarios with actual vulnerability reasons
fn seed_realistic_security_quarantine(
    transport: &mut frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
    incident_id: &str,
    quarantine_version: u64,
    base_time: chrono::DateTime<Utc>,
) {
    let realistic_incidents = [
        (
            "CVE-2024-45678-openssl",
            "artifact",
            "Critical OpenSSL vulnerability CVE-2024-45678 detected in runtime dependencies",
        ),
        (
            "MALWARE-2024-0234-npm",
            "artifact",
            "Suspicious npm package 'evil-package' v1.2.3 flagged by security scanner",
        ),
        (
            "COMPLIANCE-SOC2-2024-Q1",
            "zone",
            "SOC2 compliance violation: unauthorized access patterns detected",
        ),
        (
            "PCI-DSS-BREACH-2024-03",
            "zone",
            "PCI-DSS compliance breach: credit card data exposure risk",
        ),
        (
            "INSIDER-THREAT-2024-007",
            "artifact",
            "Insider threat detection: anomalous code injection patterns",
        ),
        (
            "SUPPLY-CHAIN-2024-015",
            "artifact",
            "Supply chain compromise: tampered build artifacts detected",
        ),
    ];

    let (target_suffix, target_kind_str, reason) = realistic_incidents
        [incident_id.chars().map(|c| c as usize).sum::<usize>() % realistic_incidents.len()];

    let target_kind = match target_kind_str {
        "artifact" => FleetTargetKind::Artifact,
        "zone" => FleetTargetKind::Extension,
        _ => FleetTargetKind::Artifact,
    };

    transport
        .publish_action(&FleetActionRecord {
            action_id: format!("security-response-{incident_id}"),
            emitted_at: base_time - TimeDelta::minutes(15), // Quarantine issued 15min ago
            action: FleetAction::Quarantine {
                zone_id: "us-east-1-production".to_string(),
                incident_id: incident_id.to_string(),
                target_id: format!("sha256:security-{target_suffix}"),
                target_kind,
                reason: reason.to_string(),
                quarantine_version,
            },
        })
        .expect("publish security quarantine");
}

/// Seed partial reconcile scenario with mixed node states
fn seed_partial_reconcile_scenario(
    transport: &mut frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
    base_time: chrono::DateTime<Utc>,
) {
    // Some nodes reconciled to v4, others still on v2/v3
    let mixed_reconcile_nodes = [
        (
            "web-prod-reconciled-1",
            "us-east-1-production",
            4,
            0,
            NodeHealth::Healthy,
        ),
        (
            "web-prod-reconciled-2",
            "us-east-1-production",
            4,
            60,
            NodeHealth::Healthy,
        ),
        (
            "api-prod-partial-1",
            "us-east-1-production",
            3,
            300,
            NodeHealth::Degraded,
        ), // Stuck on v3
        (
            "api-prod-partial-2",
            "us-east-1-production",
            2,
            900,
            NodeHealth::Stale,
        ), // Still on v2
        (
            "worker-prod-failed",
            "us-east-1-production",
            1,
            1800,
            NodeHealth::Stale,
        ), // Failed reconcile
    ];

    for (node_id, zone_id, quarantine_version, stale_seconds, health) in mixed_reconcile_nodes {
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: zone_id.to_string(),
                node_id: node_id.to_string(),
                last_seen: base_time - TimeDelta::seconds(stale_seconds),
                quarantine_version,
                health,
                applied_actions: None,
                native_session_drain: None,
            })
            .expect("upsert mixed reconcile node");
    }
}

/// Seed partial release scenario where only some incidents are released
fn seed_partial_release_scenario(
    transport: &mut frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
    base_time: chrono::DateTime<Utc>,
) {
    // Multiple overlapping incidents - some resolved, others still active
    let incidents = [
        (
            "CVE-2024-45678-resolved",
            5,
            Some(base_time - TimeDelta::hours(2)),
        ), // Released 2hrs ago
        ("MALWARE-2024-0234-active", 6, None), // Still active
        (
            "COMPLIANCE-SOC2-resolved",
            5,
            Some(base_time - TimeDelta::minutes(30)),
        ), // Released 30min ago
        ("PCI-DSS-BREACH-active", 7, None),    // Still active
    ];

    for (incident_id, quarantine_version, release_time) in incidents {
        // Publish initial quarantine
        transport
            .publish_action(&FleetActionRecord {
                action_id: format!("incident-{incident_id}"),
                emitted_at: base_time - TimeDelta::hours(6), // All incidents started 6hrs ago
                action: FleetAction::Quarantine {
                    zone_id: "us-east-1-production".to_string(),
                    incident_id: incident_id.to_string(),
                    target_id: format!("sha256:incident-{incident_id}"),
                    target_kind: FleetTargetKind::Artifact,
                    reason: format!("Security incident: {incident_id}"),
                    quarantine_version,
                },
            })
            .expect("publish incident quarantine");

        // Publish release if resolved
        if let Some(release_time) = release_time {
            transport
                .publish_action(&FleetActionRecord {
                    action_id: format!("release-{incident_id}"),
                    emitted_at: release_time,
                    action: FleetAction::Release {
                        zone_id: "us-east-1-production".to_string(),
                        incident_id: incident_id.to_string(),
                        reason: Some("automated release from realistic fleet seed".to_string()),
                    },
                })
                .expect("publish incident release");
        }
    }
}

fn assert_convergence_receipt_signature_round_trips(
    receipt: &serde_json::Value,
    expected_fleet_key: &ed25519_dalek::SigningKey,
) {
    let signature = &receipt["signature"];
    assert_eq!(signature["algorithm"], "ed25519");
    assert_eq!(signature["key_source"], "env");
    assert_eq!(signature["signing_identity"], "fleet-control-plane");
    assert_eq!(signature["trust_scope"], "fleet_convergence");
    assert_ne!(signature["key_source"], "local");
    assert_eq!(
        signature["public_key_hex"],
        hex::encode(expected_fleet_key.verifying_key().to_bytes())
    );
    assert_eq!(
        signature["key_id"],
        frankenengine_node::supply_chain::artifact_signing::KeyId::from_verifying_key(
            &expected_fleet_key.verifying_key()
        )
        .to_string()
    );

    let mut signed_payload = receipt.clone();
    signed_payload
        .as_object_mut()
        .expect("convergence receipt object")
        .remove("signature")
        .expect("signature field");
    let canonical_payload = canonical_fleet_convergence_receipt_payload(&signed_payload)
        .expect("canonical convergence receipt payload");

    let mut hasher = Sha256::new();
    hasher.update(b"fleet_convergence_receipt_payload_v1:");
    hasher.update(
        u64::try_from(canonical_payload.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    hasher.update(&canonical_payload);
    assert_eq!(
        signature["signed_payload_sha256"]
            .as_str()
            .expect("signed payload hash"),
        hex::encode(hasher.finalize())
    );

    let public_key_bytes: [u8; 32] = hex::decode(
        signature["public_key_hex"]
            .as_str()
            .expect("public key hex"),
    )
    .expect("decode public key")
    .try_into()
    .expect("public key length");
    let signature_bytes = hex::decode(signature["signature_hex"].as_str().expect("signature hex"))
        .expect("decode signature");
    let verifying_key =
        ed25519_dalek::VerifyingKey::from_bytes(&public_key_bytes).expect("verifying key");

    frankenengine_verifier_sdk::bundle::verify_ed25519_signature(
        &verifying_key,
        &canonical_payload,
        &signature_bytes,
    )
    .expect("verifier SDK should accept convergence receipt signature");
}

fn canonicalize_fleet_reconcile_snapshot(
    mut payload: serde_json::Value,
    fleet_state_dir: &std::path::Path,
) -> serde_json::Value {
    let fleet_state_prefix = format!("{}/", fleet_state_dir.display());
    let repo_root_prefix = format!("{}/", repo_root().display());

    fn scrub(value: &mut serde_json::Value, fleet_state_prefix: &str, repo_root_prefix: &str) {
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    scrub(item, fleet_state_prefix, repo_root_prefix);
                }
            }
            serde_json::Value::Object(map) => {
                for (key, nested) in map {
                    match key.as_str() {
                        "operation_id" => {
                            *nested = serde_json::Value::String("[operation-id]".to_string());
                        }
                        "receipt_id" => {
                            *nested = serde_json::Value::String("[receipt-id]".to_string());
                        }
                        "signature_hex" => {
                            *nested = serde_json::Value::String("[signature-hex]".to_string());
                        }
                        "signed_payload_sha256" => {
                            *nested =
                                serde_json::Value::String("[signed-payload-sha256]".to_string());
                        }
                        "actions_sha256" => {
                            *nested = serde_json::Value::String("[actions-sha256]".to_string());
                        }
                        "drain_id"
                        | "project_root_sha256"
                        | "product_root_key_id"
                        | "checkpoint_sha256" => {
                            *nested =
                                serde_json::Value::String(format!("[{}]", key.replace('_', "-")));
                        }
                        "payload_hash" => {
                            *nested = serde_json::Value::String("[payload-hash]".to_string());
                        }
                        "token_id" => {
                            *nested = serde_json::Value::String("[token-id]".to_string());
                        }
                        "signature" if nested.is_string() => {
                            *nested = serde_json::Value::String("[signature]".to_string());
                        }
                        "elapsed_ms" => {
                            *nested = serde_json::Value::from(0);
                        }
                        "issued_at_epoch_secs"
                        | "expires_at_epoch_secs"
                        | "timestamp_epoch_secs" => {
                            *nested = serde_json::Value::from(0);
                        }
                        "action_id" => {
                            if let Some(action_id) = nested.as_str()
                                && (action_id.starts_with("fleet-op-release-")
                                    || action_id.starts_with("fleet-op-reconcile-republish-"))
                            {
                                *nested = serde_json::Value::String("[action-id]".to_string());
                            }
                        }
                        "timestamp" | "signed_at" | "emitted_at" | "recorded_at" | "issued_at"
                        | "completed_at" | "last_seen" | "as_of" | "poll_timestamp"
                        | "observed_at" => {
                            *nested = serde_json::Value::String(format!("[{key}]"));
                        }
                        "state_dir" => {
                            if let Some(path) = nested.as_str() {
                                *nested = serde_json::Value::String(
                                    path.strip_prefix(fleet_state_prefix)
                                        .map(|suffix| format!("[fleet-state]/{suffix}"))
                                        .unwrap_or_else(|| "[fleet-state]".to_string()),
                                );
                            }
                        }
                        _ => scrub(nested, fleet_state_prefix, repo_root_prefix),
                    }
                }
            }
            serde_json::Value::String(text) => {
                if let Some(path) = text.strip_prefix(fleet_state_prefix) {
                    *value = serde_json::Value::String(format!("[fleet-state]/{path}"));
                } else if let Some(path) = text.strip_prefix(repo_root_prefix) {
                    *value = serde_json::Value::String(format!("[repo-root]/{path}"));
                }
            }
            _ => {}
        }
    }

    scrub(&mut payload, &fleet_state_prefix, &repo_root_prefix);
    payload
}

fn canonicalize_fleet_human_snapshot(stdout: &str) -> String {
    stdout
        .lines()
        .map(|line| {
            if line.starts_with("fleet action: type=release operation_id=fleet-op-release-") {
                "fleet action: type=release operation_id=[operation-id]".to_string()
            } else if line.starts_with("  receipt_id=rcpt-fleet-op-release-") {
                let suffix = line
                    .split_once(" issuer=")
                    .map(|(_, suffix)| suffix)
                    .unwrap_or("cli-fleet-operator zone=[zone]");
                format!("  receipt_id=[receipt-id] issuer={suffix}")
            } else if line.starts_with("  convergence_receipt_elapsed_ms=") {
                let timed_out = line
                    .split_once(" timed_out=")
                    .map(|(_, suffix)| suffix)
                    .unwrap_or("false");
                format!("  convergence_receipt_elapsed_ms=[elapsed-ms] timed_out={timed_out}")
            } else {
                line.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn json_stdout(output: &Output, label: &str) -> serde_json::Value {
    match serde_json::from_slice(&output.stdout) {
        Ok(value) => value,
        Err(err) => {
            panic!(
                "{label} stdout must be JSON: {err}\n{}",
                String::from_utf8_lossy(&output.stdout)
            );
        }
    }
}

fn jsonl_stdout(output: &Output, label: &str) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines = stdout
        .lines()
        .enumerate()
        .map(|(index, line)| match serde_json::from_str(line) {
            Ok(value) => value,
            Err(err) => {
                panic!("{label} line {index} must be JSON: {err}\n{line}");
            }
        })
        .collect::<Vec<serde_json::Value>>();
    serde_json::Value::Array(lines)
}

struct MaintenanceCliFixture {
    project: tempfile::TempDir,
    fleet_state_dir: PathBuf,
    config_home: PathBuf,
    signing_key_path: PathBuf,
    signing_key: ed25519_dalek::SigningKey,
}

impl MaintenanceCliFixture {
    fn new() -> Self {
        Self::with_profile("balanced")
    }

    fn with_profile(profile: &str) -> Self {
        let project = tempdir().expect("maintenance project");
        let fleet_state_dir = project.path().join("fleet-state");
        let state_home = runtime_state_home_for_fleet(project.path(), &fleet_state_dir);
        let (signing_key_path, signing_key) =
            write_test_signing_key(&state_home, "maintenance-fleet.key", 83);
        let fixture = Self {
            project,
            fleet_state_dir,
            config_home: state_home.join("config"),
            signing_key_path,
            signing_key,
        };
        fixture.success(&["init", "--profile", profile, "--out-dir", ".", "--json"]);
        std::fs::write(
            fixture.project.path().join("app.cjs"),
            "console.log('MAINTENANCE_NATIVE_ADMISSION');\n",
        )
        .expect("native admission fixture");
        fixture
    }

    fn run(&self, args: &[&str], timeout_seconds: &str) -> Output {
        self.run_in_dir(self.project.path(), args, timeout_seconds)
    }

    fn run_in_dir(
        &self,
        current_dir: &std::path::Path,
        args: &[&str],
        timeout_seconds: &str,
    ) -> Output {
        run_cli_in_dir_with_fleet_state_and_env(
            current_dir,
            args,
            &self.fleet_state_dir,
            &[
                ("XDG_CONFIG_HOME", self.config_home.to_str().unwrap()),
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    self.signing_key_path.to_str().unwrap(),
                ),
                (
                    "FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS",
                    timeout_seconds,
                ),
            ],
        )
    }

    fn success(&self, args: &[&str]) -> serde_json::Value {
        let output = self.run(args, "30");
        assert!(
            output.status.success(),
            "{} failed: {}\n{}",
            args.join(" "),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        json_stdout(&output, "maintenance CLI")
    }

    #[cfg(all(feature = "engine", target_os = "linux"))]
    fn run_bounded(&self, args: &[&str], timeout: Duration) -> Output {
        use std::io::{Read, Seek};

        fn process_start(pid: u32) -> Option<String> {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            stat.rsplit_once(") ")?
                .1
                .split_whitespace()
                .nth(19)
                .map(str::to_string)
        }

        struct ProductChild(Child, Option<(u32, String)>);
        impl Drop for ProductChild {
            fn drop(&mut self) {
                if let Some((pid, start)) = &self.1
                    && process_start(*pid).as_deref() == Some(start.as_str())
                    && let Ok(raw) = i32::try_from(*pid)
                    && let Some(pid) = rustix::process::Pid::from_raw(raw)
                {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
                let _ = self.0.kill();
                let deadline = Instant::now() + Duration::from_secs(2);
                while matches!(self.0.try_wait(), Ok(None)) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }

        // Regular files keep an orphan's inherited output handles from making
        // EOF collection defeat the independent test-side process deadline.
        let mut stdout = tempfile::tempfile().expect("bounded CLI stdout");
        let mut stderr = tempfile::tempfile().expect("bounded CLI stderr");
        let mut command = franken_node_command();
        command
            .current_dir(self.project.path())
            .args(args)
            .env("FRANKEN_NODE_FLEET_STATE_DIR", &self.fleet_state_dir)
            .env(
                "XDG_STATE_HOME",
                runtime_state_home_for_fleet(self.project.path(), &self.fleet_state_dir),
            )
            .env("XDG_CONFIG_HOME", &self.config_home)
            .env(
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                &self.signing_key_path,
            )
            .env("FRANKEN_ENGINE_TIMEOUT_SECS", "120")
            .env("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "30")
            .env_remove("FRANKEN_NODE_PROFILE")
            .stdin(Stdio::null())
            .stdout(stdout.try_clone().unwrap())
            .stderr(stderr.try_clone().unwrap());
        let mut child = ProductChild(command.spawn().expect("spawn bounded CLI"), None);
        let deadline = Instant::now() + timeout;
        let status = loop {
            if child.1.is_none()
                && let Ok(children) = std::fs::read_to_string(format!(
                    "/proc/{}/task/{}/children",
                    child.0.id(),
                    child.0.id()
                ))
            {
                child.1 = children.split_whitespace().find_map(|pid| {
                    let pid = pid.parse::<u32>().ok()?;
                    process_start(pid).map(|start| (pid, start))
                });
            }
            if let Some(status) = child.0.try_wait().expect("poll bounded CLI") {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "CLI exceeded independent {timeout:?} deadline: {args:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        };
        if let Some((pid, start)) = &child.1 {
            assert_ne!(
                process_start(*pid).as_deref(),
                Some(start.as_str()),
                "CLI completed before reaping its native worker"
            );
        }
        stdout.rewind().unwrap();
        stderr.rewind().unwrap();
        let mut output = Output {
            status,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        stdout.read_to_end(&mut output.stdout).unwrap();
        stderr.read_to_end(&mut output.stderr).unwrap();
        output
    }

    #[cfg(all(feature = "engine", target_os = "linux"))]
    fn success_bounded(&self, args: &[&str]) -> serde_json::Value {
        let output = self.run_bounded(args, Duration::from_secs(30));
        assert!(
            output.status.success(),
            "{args:?} failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        json_stdout(&output, "bounded maintenance CLI")
    }

    fn actions(&self) -> Vec<FleetActionRecord> {
        seed_durable_transport(&self.fleet_state_dir)
            .list_actions()
            .expect("retained maintenance actions")
    }

    #[cfg(all(feature = "engine", unix))]
    fn restart_agent(&self, health: &str, fence_held: bool, population: u64) {
        let poll = self.success(&[
            "fleet",
            "agent",
            "--node-id",
            "maintenance-node",
            "--zone",
            "east",
            "--fallback-file-transport",
            "--once",
            "--json",
        ]);
        assert_eq!(poll["node_health"], health);
        let drain = &poll["native_session_drain"];
        assert_eq!(drain["fence_held"], fence_held);
        assert_eq!(drain["admitted_sessions"], population);
        assert_eq!(drain["terminal_sessions"], population);
        assert_eq!(drain["pending_sessions"], 0);
        assert_eq!(drain["indeterminate_sessions"], 0);
        assert_eq!(
            drain["applied_actions"],
            serde_json::to_value(fleet_application_checkpoint(&self.actions(), "east").unwrap())
                .unwrap()
        );
    }

    #[cfg(all(feature = "engine", unix))]
    fn assert_native_admission(&self, allowed: bool) {
        self.assert_native_admission_in_dir(
            self.project.path(),
            std::path::Path::new("app.cjs"),
            allowed,
        );
    }

    #[cfg(all(feature = "engine", unix))]
    fn assert_native_admission_in_dir(
        &self,
        current_dir: &std::path::Path,
        entrypoint: &std::path::Path,
        allowed: bool,
    ) {
        let local_config = current_dir.join("franken_node.toml");
        if current_dir != self.project.path() && !local_config.exists() {
            std::fs::copy(self.project.path().join("franken_node.toml"), &local_config)
                .expect("mirror fixture config for relative --config path");
        }
        let output = self.run_in_dir(
            current_dir,
            &[
                "run",
                entrypoint.to_str().unwrap(),
                "--config",
                "franken_node.toml",
                "--runtime",
                "franken-engine",
                "--json",
            ],
            "30",
        );
        assert_eq!(
            output.status.success(),
            allowed,
            "native admission: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report = json_stdout(&output, "native maintenance admission");
        if allowed {
            assert_eq!(
                report["dispatch"]["captured_output"]["stdout"],
                "MAINTENANCE_NATIVE_ADMISSION\n"
            );
        } else {
            assert_eq!(report["schema_version"], "franken-node/run-error-cli/v1");
            assert!(
                report["error"]
                    .as_str()
                    .unwrap()
                    .contains("native-session admission is fenced"),
                "{report}"
            );
        }
    }
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_parent_hold_counts_nested_workers_and_fences_every_entry_form_until_resume() {
    let fixture = MaintenanceCliFixture::new();
    let project = fixture.project.path();
    let nested = project.join("nested");
    std::fs::create_dir(&nested).expect("nested native project");
    std::fs::copy(
        project.join("franken_node.toml"),
        nested.join("franken_node.toml"),
    )
    .expect("nested native project config");
    let entrypoint = nested.join("app.cjs");
    std::fs::write(
        &entrypoint,
        "console.log('MAINTENANCE_NATIVE_ADMISSION');\n",
    )
    .expect("nested native entrypoint");

    // Both forms select the nested project as the native admission root.
    // Keep their completed obligations so the parent must account for them.
    fixture.assert_native_admission_in_dir(project, std::path::Path::new("nested/app.cjs"), true);
    fixture.assert_native_admission_in_dir(&nested, std::path::Path::new("app.cjs"), true);
    let retained = fixture.success(&[
        "fleet",
        "sessions",
        "--project",
        nested.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(retained["terminal_sessions"], 2, "{retained}");
    let records = retained["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    for record in records {
        assert_eq!(
            record["admission"]["project_root"],
            serde_json::json!(nested.canonicalize().unwrap())
        );
        assert_eq!(record["outcome"]["kind"], "completed");
        assert_eq!(record["outcome"]["process"], "worker_reaped");
    }

    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "parent project maintenance",
        "--id",
        "parent-maintenance",
        "--json",
    ]);
    fixture.restart_agent("maintenance", true, 2);
    fixture.assert_native_admission_in_dir(project, std::path::Path::new("nested/app.cjs"), false);
    fixture.assert_native_admission_in_dir(&nested, std::path::Path::new("app.cjs"), false);
    // Neither restarting the agent nor rejected nested entrypoints may erase
    // or enlarge the parent's retained census or silently release its hold.
    fixture.restart_agent("maintenance", true, 2);

    fixture.success(&["fleet", "resume", "--hold", "parent-maintenance", "--json"]);
    fixture.restart_agent("healthy", false, 2);
    fixture.assert_native_admission_in_dir(project, std::path::Path::new("nested/app.cjs"), true);
    fixture.assert_native_admission_in_dir(&nested, std::path::Path::new("app.cjs"), true);
}

#[test]
#[cfg(all(feature = "engine", target_os = "linux"))]
fn fleet_parent_hold_stops_a_running_nested_native_worker_and_retains_its_effect() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;

    let fixture = MaintenanceCliFixture::with_profile("legacy-risky");
    let project = fixture.project.path();
    let nested = project.join("nested");
    std::fs::create_dir(&nested).expect("nested live native project");
    let listener = TcpListener::bind("127.0.0.1:0").expect("live native HTTP sink");
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let entrypoint = nested.join("app.cjs");
    std::fs::write(
        &entrypoint,
        format!(
            "require('http').get('http://{address}/', (res) => {{\n\
               require('fs').writeFileSync('after.marker', res.body);\n\
             }});\n"
        ),
    )
    .unwrap();
    let config_path = project.join("franken_node.toml");
    let mut config: frankenengine_node::config::Config =
        toml::from_str(&std::fs::read_to_string(&config_path).unwrap()).unwrap();
    config.security.network_policy.allowlist.push(
        frankenengine_node::config::NetworkAllowlistEntry {
            host: "127.0.0.1".to_string(),
            port: Some(address.port()),
            reason: "live ancestor hold regression HTTP sink".to_string(),
        },
    );
    std::fs::write(&config_path, config.to_toml().unwrap()).unwrap();
    std::fs::copy(&config_path, nested.join("franken_node.toml"))
        .expect("nested native project config");

    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (output, control_elapsed, first_drain) = std::thread::scope(|threads| {
        let fixture = &fixture;
        let operator = threads.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(connection) => break connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            Instant::now() < deadline,
                            "nested native worker did not reach the real HTTP boundary"
                        );
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("native HTTP sink accept failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
            fixture.success_bounded(&[
                "fleet",
                "hold",
                "--zone",
                "east",
                "--reason",
                "stop nested native work",
                "--id",
                "live-parent-maintenance",
                "--json",
            ]);
            let control_started = Instant::now();
            let poll = fixture.success_bounded(&[
                "fleet",
                "agent",
                "--node-id",
                "maintenance-node",
                "--zone",
                "east",
                "--fallback-file-transport",
                "--once",
                "--json",
            ]);
            let drain = poll["native_session_drain"].clone();
            assert_eq!(drain["fence_held"], true, "{poll}");
            assert_eq!(drain["admitted_sessions"], 1, "{poll}");
            assert_eq!(drain["terminal_sessions"], 0, "{poll}");
            assert_eq!(
                drain["pending_sessions"].as_u64().unwrap()
                    + drain["indeterminate_sessions"].as_u64().unwrap(),
                1,
                "the ancestor must retain the actual in-flight native obligation"
            );
            // Withhold the real reply until the CLI completes. The timeout
            // bounds a broken observer without leaving a blocked test worker.
            let _ = release_rx.recv_timeout(Duration::from_secs(20));
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ntoo-late",
            );
            (control_started, drain)
        });
        let output = fixture.run_bounded(
            &[
                "run",
                "nested/app.cjs",
                "--config",
                "franken_node.toml",
                "--policy",
                "legacy-risky",
                "--runtime",
                "franken-engine",
                "--json",
            ],
            Duration::from_secs(60),
        );
        let finished = Instant::now();
        let _ = release_tx.send(());
        let (control_started, drain) = operator.join().expect("ancestor fleet operator");
        (output, finished.duration_since(control_started), drain)
    });
    assert!(
        control_elapsed < Duration::from_secs(15),
        "ancestor hold exceeded its independent control deadline: {control_elapsed:?}"
    );
    assert!(!output.status.success(), "{output:?}");
    let evidence = json_stdout(&output, "live ancestor native containment");
    assert_eq!(
        evidence["schema_version"],
        "franken-node/native-effect-interruption-evidence/v1"
    );
    assert_eq!(evidence["terminal_state"], "control_indeterminate");
    assert_eq!(evidence["control_trigger"]["kind"], "fleet_drain");
    assert!(!nested.join("after.marker").exists());

    let retained = fixture.success_bounded(&[
        "fleet",
        "sessions",
        "--project",
        project.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(retained["records"].as_array().unwrap().len(), 1);
    assert_eq!(retained["unknown_effect_sessions"], 1);
    let record = &retained["records"][0];
    assert_eq!(
        record["admission"]["project_root"],
        serde_json::json!(nested.canonicalize().unwrap())
    );
    assert_eq!(
        record["admission"]["session_nonce"],
        evidence["session_nonce"]
    );
    assert_eq!(record["outcome"]["kind"], "control_stopped");
    assert_eq!(record["outcome"]["process"], "worker_reaped");
    let restarted = fixture.success_bounded(&[
        "fleet",
        "agent",
        "--node-id",
        "maintenance-node",
        "--zone",
        "east",
        "--fallback-file-transport",
        "--once",
        "--json",
    ]);
    let drain = &restarted["native_session_drain"];
    assert_eq!(
        drain["session_set_sha256"],
        first_drain["session_set_sha256"]
    );
    assert_eq!(drain["fence_held"], true);
    assert_eq!(drain["admitted_sessions"], 1);
    assert_eq!(drain["terminal_sessions"], 0);
    assert_eq!(drain["pending_sessions"], 0);
    assert_eq!(drain["indeterminate_sessions"], 1);
}

#[test]
#[cfg(all(feature = "engine", target_os = "linux"))]
fn fleet_hold_blocks_migration_and_lockstep_references_until_explicit_resume() {
    let fixture = MaintenanceCliFixture::new();
    let project = fixture.project.path();
    let outside = tempdir().expect("reference sentinel outside captured source");
    let sentinel = outside.path().join("reference-ran");
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"held-reference-project","version":"1.0.0","engines":{"node":">=20"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{}}}"#,
    )
    .unwrap();
    std::fs::create_dir_all(project.join("nested")).unwrap();
    let test = project.join("nested/held.test.cjs");
    std::fs::write(
        &test,
        format!(
            "require('fs').writeFileSync({},'executed');\n",
            serde_json::to_string(&sentinel).unwrap(),
        ),
    )
    .unwrap();
    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "reference maintenance",
        "--id",
        "reference-maintenance",
        "--json",
    ]);
    fixture.restart_agent("maintenance", true, 0);
    for args in [
        vec!["migrate", "validate", ".", "--json"],
        vec![
            "verify",
            "lockstep",
            "nested/held.test.cjs",
            "--runtimes",
            "node,bun",
            "--json",
        ],
    ] {
        let output = fixture.run(&args, "30");
        assert!(
            !output.status.success(),
            "held reference execution was admitted: {output:?}"
        );
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            combined.contains("native-session admission is fenced"),
            "{combined}"
        );
        assert!(
            !sentinel.exists(),
            "reference guest executed while its ancestor was held"
        );
    }
    // Source inspection remains available while execution is fenced.
    let inspected = fixture.run(
        &["migrate", "validate", ".", "--static-only", "--json"],
        "30",
    );
    assert!(inspected.status.success(), "{inspected:?}");
    assert!(!sentinel.exists());

    fixture.success(&[
        "fleet",
        "resume",
        "--hold",
        "reference-maintenance",
        "--json",
    ]);
    fixture.restart_agent("healthy", false, 0);
    std::fs::write(&test, "console.log(42);\n").unwrap();
    let resumed = fixture.success(&["migrate", "validate", ".", "--json"]);
    let suite = &resumed["test_suite"];
    assert_eq!(suite["verdict"], "PASS", "{resumed}");
    assert_eq!(suite["passed"], 1);
    assert_eq!(suite["skipped"], 0);
    assert_eq!(suite["cases"][0]["reference"]["exit_code"], 0);
    assert_eq!(suite["cases"][0]["native"]["exit_code"], 0);
}

#[test]
#[cfg(all(feature = "engine", target_os = "linux"))]
fn fleet_hold_stops_a_running_migration_reference_before_native_dispatch() {
    let fixture = MaintenanceCliFixture::new();
    let project = fixture.project.path();
    let outside = tempdir().expect("reference rendezvous");
    let ready = outside.path().join("reference-ready");
    std::fs::write(
        project.join("package.json"),
        r#"{"name":"late-held-reference","version":"1.0.0","engines":{"node":">=20"}}"#,
    )
    .unwrap();
    std::fs::write(
        project.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{}}}"#,
    )
    .unwrap();
    std::fs::create_dir_all(project.join("nested")).unwrap();
    std::fs::write(
        project.join("nested/held.test.cjs"),
        format!(
            "require('fs').writeFileSync({}, String(process.pid));setInterval(()=>{{}},1000);\n",
            serde_json::to_string(&ready).unwrap(),
        ),
    )
    .unwrap();
    let (output, reference_pid) = std::thread::scope(|threads| {
        let operator = threads.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(20);
            let pid = loop {
                if let Ok(raw) = std::fs::read_to_string(&ready)
                    && let Ok(pid) = raw.parse::<u32>()
                {
                    break pid;
                }
                assert!(
                    Instant::now() < deadline,
                    "real Node reference never reached the supervised boundary"
                );
                std::thread::sleep(Duration::from_millis(5));
            };
            fixture.success(&[
                "fleet",
                "hold",
                "--zone",
                "east",
                "--reason",
                "late reference maintenance",
                "--id",
                "late-reference-hold",
                "--json",
            ]);
            fixture.restart_agent("maintenance", true, 0);
            pid
        });
        // The production suite bounds each runtime leg and owns its process group.
        let output = fixture.run(&["migrate", "validate", ".", "--json"], "30");
        (output, operator.join().expect("fleet operator"))
    });
    assert!(
        !output.status.success(),
        "running reference survived maintenance hold"
    );
    let report = json_stdout(&output, "live fleet reference containment");
    assert_eq!(report["status"], "fail", "{report}");
    let suite = &report["test_suite"];
    assert_eq!(suite["verdict"], "ERROR", "{report}");
    assert_eq!(suite["errored"], 1, "{report}");
    assert_eq!(suite["skipped"], 0, "{report}");
    assert!(
        suite["cases"][0]["native"].is_null(),
        "native leg must not start: {report}"
    );
    assert!(
        suite["cases"][0]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| {
                error
                    .as_str()
                    .is_some_and(|message| message.contains("native-session admission is fenced"))
            }),
        "{report}"
    );
    assert!(
        !std::path::Path::new("/proc")
            .join(reference_pid.to_string())
            .exists(),
        "reference leader was not reaped",
    );
}

#[test]
#[cfg(feature = "fleet-control-plane-server")]
fn live_http_guarded_policy_requires_enrolled_fresh_hold_and_retains_original_retry() {
    use ed25519_dalek::Signer as _;
    use frankenengine_node::control_plane::fleet_http_server::{
        FLEET_NODE_CREDENTIALS_SCHEMA, FleetControlPlaneService, FleetHttpEventSink,
        FleetHttpServerConfig, FleetHttpServerControl, FleetNodeCredentials,
        serve_fleet_control_plane,
    };
    use frankenengine_node::control_plane::fleet_transport::{
        FleetGuardedPolicyObservationScope, FleetPolicyMaintenanceGuard,
        GuardedFleetPolicyPublication, NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA,
        NativeSessionDrainAttestation, fleet_action_log_checkpoint,
    };
    use frankenengine_node::control_plane::fleet_transport_http::HttpFleetTransport;
    use std::sync::{Arc, mpsc};

    struct StopOnDrop(Arc<FleetHttpServerControl>);
    impl Drop for StopOnDrop {
        fn drop(&mut self) {
            self.0.request_shutdown();
        }
    }

    let directory = tempdir().expect("guarded HTTP coordinator");
    let operator_token = "guard-operator-0123456789abcdef0123456789abcdef";
    let node_token = "guard-node-0123456789abcdef0123456789abcdef";
    let supervisor = ed25519_dalek::SigningKey::from_bytes(&[47; 32]);
    let credentials = directory.path().join("node-credentials.json");
    std::fs::write(
        &credentials,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": FLEET_NODE_CREDENTIALS_SCHEMA,
            "nodes": [{
                "zone_id": "east", "node_id": "guarded-node",
                "token_sha256": hex::encode(Sha256::digest(node_token.as_bytes())),
                "supervisor_public_key_hex": hex::encode(supervisor.verifying_key().as_bytes())
            }]
        }))
        .unwrap(),
    )
    .expect("node enrollment");
    let start = |enrolled: bool| {
        let service =
            FleetControlPlaneService::open(directory.path().to_path_buf(), operator_token)
                .expect("open guarded coordinator");
        let service = if enrolled {
            service
                .with_node_credentials(FleetNodeCredentials::load(&credentials).unwrap())
                .unwrap()
        } else {
            service
        };
        let control = FleetHttpServerControl::new();
        let stop = StopOnDrop(Arc::clone(&control));
        let (ready, bound) = mpsc::channel();
        let events: FleetHttpEventSink = Arc::new(move |event| {
            if let Some(address) = &event.bound_addr {
                let _ = ready.send(address.clone());
            }
        });
        let server = std::thread::spawn(move || {
            serve_fleet_control_plane(
                Arc::new(service),
                &FleetHttpServerConfig {
                    bind: "127.0.0.1:0".into(),
                    max_requests: None,
                },
                control,
                events,
            )
        });
        let address = bound
            .recv_timeout(Duration::from_secs(10))
            .expect("HTTP listener ready");
        (format!("http://{address}"), stop, server)
    };
    let client = |url: &str, token: &str| {
        HttpFleetTransport::new(url, token, Duration::from_secs(5)).expect("guarded HTTP client")
    };
    let hold = FleetActionRecord {
        action_id: "http-policy-hold".into(),
        emitted_at: Utc::now(),
        action: FleetAction::NativeSessionHold {
            zone_id: "east".into(),
            reason: "policy update".into(),
        },
    };
    let checkpoint = fleet_application_checkpoint(std::slice::from_ref(&hold), "east").unwrap();
    let mut population = Sha256::new();
    population.update(b"franken-node/local-native-drain-population/v1\0");
    population.update(0_u64.to_be_bytes());
    // This test exercises authenticated HTTP observations. Actual native
    // worker draining and admission are exercised by the companion CLI tests.
    let mut node = NodeStatus {
        zone_id: "east".into(),
        node_id: "guarded-node".into(),
        last_seen: Utc::now(),
        quarantine_version: 0,
        health: NodeHealth::Maintenance,
        applied_actions: Some(checkpoint.clone()),
        native_session_drain: Some(NativeSessionDrainCheckpoint {
            applied_actions: checkpoint,
            session_set_sha256: hex::encode(population.finalize()),
            admitted_sessions: 0,
            terminal_sessions: 0,
            pending_sessions: 0,
            indeterminate_sessions: 0,
            fence_held: true,
            supervisor_attestation: None,
        }),
    };
    let mut request = GuardedFleetPolicyPublication {
        action: executable_policy_action("guarded-http-policy", "east", 1, 1000),
        guard: FleetPolicyMaintenanceGuard {
            certified_epoch: None,
            hold_action_id: hold.action_id.clone(),
            expected_action_log: fleet_action_log_checkpoint(std::slice::from_ref(&hold)).unwrap(),
            required_nodes: [("east".to_string(), "guarded-node".to_string())].into(),
            stale_after: Duration::from_secs(30),
        },
    };

    let (url, stop, server) = start(false);
    let mut operator = client(&url, operator_token);
    operator.initialize().unwrap();
    operator.publish_action(&hold).unwrap();
    operator.upsert_node_status(&node).unwrap();
    let refused = operator
        .publish_policy_with_maintenance_guard(&request)
        .expect_err("shared bearer observations cannot establish enrolled-node authority")
        .to_string();
    assert!(
        refused.contains("HTTP 409") && refused.contains("FLEET_HTTP_NODE_ENROLLMENT_REQUIRED"),
        "{refused}"
    );
    assert_eq!(
        operator.list_actions().unwrap(),
        std::slice::from_ref(&hold)
    );
    stop.0.request_shutdown();
    assert!(server.join().unwrap().unwrap() > 0);

    let (url, stop, server) = start(true);
    let mut operator = client(&url, operator_token);
    let mut agent = client(&url, node_token);
    operator.initialize().unwrap();
    agent.initialize().unwrap();
    let reopened = operator.read_shared_state().unwrap();
    assert!(
        reopened
            .nodes
            .iter()
            .all(|node| node.native_session_drain.is_none())
    );
    let refused = operator
        .publish_policy_with_maintenance_guard(&request)
        .expect_err("an old shared-bearer checkpoint cannot become a fresh enrolled observation")
        .to_string();
    assert!(
        refused.contains("HTTP 409") && refused.contains("FLEET_HTTP_STALE_STATE"),
        "{refused}"
    );
    assert!(
        agent
            .publish_policy_with_maintenance_guard(&request)
            .unwrap_err()
            .to_string()
            .contains("HTTP 403"),
        "enrolled nodes cannot publish operator policy actions"
    );
    let refused = agent
        .upsert_node_status(&node)
        .expect_err("node bearer cannot replace supervisor evidence with invented counts")
        .to_string();
    assert!(refused.contains("HTTP 422"), "{refused}");
    let drain = node.native_session_drain.as_mut().unwrap();
    let mut attestation = NativeSessionDrainAttestation {
        schema_version: NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA.into(),
        node_id: "guarded-node".into(),
        zone_id: "east".into(),
        drain_id: uuid::Uuid::now_v7().to_string(),
        generation: 1,
        project_root_sha256: hex::encode(Sha256::digest(b"guarded-test-project")),
        observed_at: Utc::now(),
        product_root_key_id: format!(
            "ed25519:{}",
            hex::encode(supervisor.verifying_key().as_bytes())
        ),
        checkpoint_sha256: drain.observation_sha256().unwrap(),
        signature_hex: String::new(),
    };
    attestation.signature_hex = hex::encode(
        supervisor
            .sign(&attestation.signing_payload().unwrap())
            .to_bytes(),
    );
    drain.supervisor_attestation = Some(attestation);
    agent.upsert_node_status(&node).unwrap();
    let unrelated = FleetActionRecord {
        action_id: "west-append-before-guard".into(),
        emitted_at: Utc::now(),
        action: FleetAction::Release {
            zone_id: "west".into(),
            incident_id: "west-retired-incident".into(),
            reason: None,
        },
    };
    operator.publish_action(&unrelated).unwrap();
    let refused = operator
        .publish_policy_with_maintenance_guard(&request)
        .expect_err("the full action log changed even though the east node checkpoint did not")
        .to_string();
    assert!(
        refused.contains("HTTP 409") && refused.contains("FLEET_HTTP_STALE_STATE"),
        "{refused}"
    );
    let state = operator.read_shared_state().unwrap();
    assert_eq!(state.actions.len(), 2);
    request.guard.expected_action_log = fleet_action_log_checkpoint(&state.actions).unwrap();
    let admitted = operator
        .publish_policy_with_maintenance_guard(&request)
        .unwrap();
    admitted.validate().unwrap();
    assert_eq!(admitted.action, request.action);
    assert_eq!(
        admitted.observation_scope,
        FleetGuardedPolicyObservationScope::EnrolledNodeObservations
    );
    assert!(!admitted.already_published);
    assert!(!admitted.fleet_quiescence_certified);
    assert!(admitted.evidence.complete);
    assert!(!admitted.evidence.admission_resumed);
    assert_eq!(admitted.evidence.nodes.len(), 1);
    assert_eq!(admitted.guard.expected_action_log.action_count, 2);
    operator
        .publish_action(&FleetActionRecord {
            action_id: "http-policy-resume".into(),
            emitted_at: Utc::now(),
            action: FleetAction::NativeSessionResume {
                zone_id: "east".into(),
                hold_action_id: hold.action_id.clone(),
                reason: None,
            },
        })
        .unwrap();
    let mut expected_retry = admitted.clone();
    expected_retry.already_published = true;
    assert_eq!(
        operator
            .publish_policy_with_maintenance_guard(&request)
            .unwrap(),
        expected_retry
    );
    assert_eq!(operator.list_actions().unwrap().len(), 4);
    let mut different_owner = request.clone();
    different_owner.guard.hold_action_id = "another-owner".into();
    assert!(
        operator
            .publish_policy_with_maintenance_guard(&different_owner)
            .is_err()
    );
    stop.0.request_shutdown();
    assert!(server.join().unwrap().unwrap() > 0);

    // Restart clears live checkpoint authority, but must not erase the
    // evidence atomically admitted with the already-published policy.
    let (url, stop, server) = start(true);
    let mut operator = client(&url, operator_token);
    operator.initialize().unwrap();
    assert!(
        operator
            .read_shared_state()
            .unwrap()
            .nodes
            .iter()
            .all(|node| node.native_session_drain.is_none())
    );
    assert_eq!(
        operator
            .publish_policy_with_maintenance_guard(&request)
            .unwrap(),
        expected_retry
    );
    assert_eq!(operator.list_actions().unwrap().len(), 4);
    stop.0.request_shutdown();
    assert!(server.join().unwrap().unwrap() > 0);
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_maintenance_owners_survive_agent_restarts_until_each_explicit_resume() {
    let fixture = MaintenanceCliFixture::new();
    // Retain an actual completed worker obligation before closing admission.
    fixture.assert_native_admission(true);
    // An empty action snapshot does not begin a drain population.
    fixture.restart_agent("healthy", false, 0);

    let published = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "operator A maintenance",
        "--id",
        "maintenance-a",
        "--json",
    ]);
    assert_eq!(
        published["schema_version"],
        "franken-node/fleet-maintenance-cli/v1"
    );
    assert_eq!(published["receipt"]["outcome"], "published");
    assert_eq!(published["receipt"]["publication_created"], true);
    assert_eq!(published["receipt"]["wait_requested"], false);
    assert_eq!(published["receipt"]["evidence"]["complete"], false);
    assert_convergence_receipt_signature_round_trips(&published["receipt"], &fixture.signing_key);

    fixture.restart_agent("maintenance", true, 1);
    fixture.assert_native_admission(false);
    let held = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "operator A maintenance",
        "--id",
        "maintenance-a",
        "--wait",
        "--json",
    ]);
    assert_eq!(held["receipt"]["publication_created"], false);
    assert_eq!(
        held["receipt"]["published_action"],
        published["receipt"]["published_action"]
    );
    assert_eq!(held["receipt"]["outcome"], "held");
    assert_eq!(held["receipt"]["evidence"]["complete"], true);
    assert_eq!(held["receipt"]["evidence"]["admission_resumed"], false);
    assert_eq!(held["receipt"]["fleet_quiescence_certified"], false);
    assert_eq!(
        held["receipt"]["evidence"]["nodes"][0]["active_hold_ids"],
        serde_json::json!(["maintenance-a"])
    );
    assert_convergence_receipt_signature_round_trips(&held["receipt"], &fixture.signing_key);
    assert_eq!(fixture.actions().len(), 1);
    // A fresh agent process must restore the durable owner instead of opening
    // admission just because every retained worker is already terminal.
    fixture.restart_agent("maintenance", true, 1);
    fixture.assert_native_admission(false);

    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "operator B maintenance",
        "--id",
        "maintenance-b",
        "--json",
    ]);
    fixture.restart_agent("maintenance", true, 1);
    let two_owners = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "operator B maintenance",
        "--id",
        "maintenance-b",
        "--wait",
        "--json",
    ]);
    assert_eq!(
        two_owners["receipt"]["evidence"]["nodes"][0]["active_hold_ids"],
        serde_json::json!(["maintenance-a", "maintenance-b"])
    );
    assert_eq!(fixture.actions().len(), 2);

    let resumed_a = fixture.success(&[
        "fleet",
        "resume",
        "--hold",
        "maintenance-a",
        "--reason",
        "operator A finished",
        "--json",
    ]);
    assert_eq!(resumed_a["receipt"]["publication_created"], true);
    fixture.restart_agent("maintenance", true, 1);
    let still_held = fixture.success(&[
        "fleet",
        "resume",
        "--hold",
        "maintenance-a",
        "--reason",
        "operator A finished",
        "--wait",
        "--json",
    ]);
    assert_eq!(still_held["receipt"]["publication_created"], false);
    assert_eq!(
        still_held["receipt"]["published_action"],
        resumed_a["receipt"]["published_action"]
    );
    assert_eq!(
        still_held["receipt"]["outcome"],
        "owner_resumed_admission_still_held"
    );
    assert_eq!(still_held["receipt"]["evidence"]["complete"], true);
    assert_eq!(
        still_held["receipt"]["evidence"]["admission_resumed"],
        false
    );
    assert_eq!(
        still_held["receipt"]["evidence"]["nodes"][0]["active_hold_ids"],
        serde_json::json!(["maintenance-b"])
    );
    assert_convergence_receipt_signature_round_trips(&still_held["receipt"], &fixture.signing_key);
    fixture.assert_native_admission(false);
    assert_eq!(fixture.actions().len(), 3);

    fixture.success(&["fleet", "resume", "--hold", "maintenance-b", "--json"]);
    fixture.restart_agent("healthy", false, 1);
    let resumed = fixture.success(&[
        "fleet",
        "resume",
        "--hold",
        "maintenance-b",
        "--wait",
        "--json",
    ]);
    assert_eq!(resumed["receipt"]["publication_created"], false);
    assert_eq!(resumed["receipt"]["outcome"], "admission_resumed");
    assert_eq!(resumed["receipt"]["evidence"]["complete"], true);
    assert_eq!(resumed["receipt"]["evidence"]["admission_resumed"], true);
    assert_eq!(
        resumed["receipt"]["evidence"]["nodes"][0]["active_hold_ids"],
        serde_json::json!([])
    );
    assert_eq!(
        resumed["receipt"]["evidence"]["fleet_quiescence_certified"],
        false
    );
    assert_convergence_receipt_signature_round_trips(&resumed["receipt"], &fixture.signing_key);
    assert_eq!(fixture.actions().len(), 4);
    fixture.assert_native_admission(true);
}

#[test]
fn fleet_maintenance_publication_retries_reject_unknown_or_changed_owners() {
    let fixture = MaintenanceCliFixture::new();
    let original = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "scheduled work",
        "--id",
        "retry-owner",
        "--json",
    ]);
    let retry = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "scheduled work",
        "--id",
        "retry-owner",
        "--json",
    ]);
    assert_eq!(retry["receipt"]["publication_created"], false);
    assert_eq!(
        retry["receipt"]["published_action"],
        original["receipt"]["published_action"]
    );
    assert_convergence_receipt_signature_round_trips(&retry["receipt"], &fixture.signing_key);
    assert_eq!(fixture.actions().len(), 1);
    for args in [
        vec![
            "fleet",
            "hold",
            "--zone",
            "west",
            "--reason",
            "scheduled work",
            "--id",
            "retry-owner",
            "--json",
        ],
        vec![
            "fleet",
            "hold",
            "--zone",
            "east",
            "--reason",
            "changed work",
            "--id",
            "retry-owner",
            "--json",
        ],
        vec!["fleet", "resume", "--hold", "unknown-owner", "--json"],
    ] {
        let output = fixture.run(&args, "30");
        assert!(
            !output.status.success(),
            "accepted changed or unknown owner"
        );
        let failure = json_stdout(&output, "maintenance retry refusal");
        assert_eq!(failure["schema_version"], "franken-node/fleet-error-cli/v1");
        assert_eq!(failure["ok"], false);
        assert!(failure.get("receipt").is_none());
        assert_eq!(fixture.actions().len(), 1);
    }

    let resumed = fixture.success(&[
        "fleet",
        "resume",
        "--hold",
        "retry-owner",
        "--reason",
        "work finished",
        "--json",
    ]);
    let resumed_retry = fixture.success(&["fleet", "resume", "--hold", "retry-owner", "--json"]);
    assert_eq!(resumed_retry["receipt"]["publication_created"], false);
    assert_eq!(
        resumed_retry["receipt"]["published_action"],
        resumed["receipt"]["published_action"]
    );
    assert_convergence_receipt_signature_round_trips(
        &resumed_retry["receipt"],
        &fixture.signing_key,
    );
    for args in [
        vec![
            "fleet",
            "hold",
            "--zone",
            "east",
            "--reason",
            "scheduled work",
            "--id",
            "retry-owner",
            "--json",
        ],
        vec![
            "fleet",
            "resume",
            "--hold",
            "retry-owner",
            "--reason",
            "different completion",
            "--json",
        ],
    ] {
        let output = fixture.run(&args, "30");
        assert!(
            !output.status.success(),
            "accepted a retired or changed owner"
        );
        assert_eq!(
            json_stdout(&output, "retired maintenance owner")["schema_version"],
            "franken-node/fleet-error-cli/v1"
        );
        assert_eq!(fixture.actions().len(), 2);
    }
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_maintenance_timeout_retains_owner_across_late_agent_restarts() {
    let fixture = MaintenanceCliFixture::new();
    let output = fixture.run(
        &[
            "fleet",
            "hold",
            "--zone",
            "east",
            "--reason",
            "waiting for agent",
            "--id",
            "timed-owner",
            "--wait",
            "--json",
        ],
        "1",
    );
    assert!(
        !output.status.success(),
        "an unseen node cannot acknowledge a hold"
    );
    let timed_out = json_stdout(&output, "retained maintenance timeout");
    assert_eq!(
        timed_out["schema_version"],
        "franken-node/fleet-maintenance-cli/v1"
    );
    assert_eq!(timed_out["ok"], false);
    assert_eq!(timed_out["receipt"]["publication_created"], true);
    assert_eq!(timed_out["receipt"]["timed_out"], true);
    assert_eq!(timed_out["receipt"]["outcome"], "published_timed_out");
    assert_eq!(timed_out["receipt"]["evidence"]["complete"], false);
    assert_eq!(timed_out["receipt"]["evidence"]["admission_resumed"], false);
    assert_convergence_receipt_signature_round_trips(&timed_out["receipt"], &fixture.signing_key);
    let retained = fixture.actions();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].action_id, "timed-owner");
    assert!(matches!(
        retained[0].action,
        FleetAction::NativeSessionHold { .. }
    ));

    fixture.restart_agent("maintenance", true, 0);
    fixture.assert_native_admission(false);
    let completed = fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "waiting for agent",
        "--id",
        "timed-owner",
        "--wait",
        "--json",
    ]);
    assert_eq!(completed["receipt"]["publication_created"], false);
    assert_eq!(completed["receipt"]["outcome"], "held");
    assert_eq!(fixture.actions(), retained);
    fixture.restart_agent("maintenance", true, 0);
    fixture.assert_native_admission(false);
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_guarded_policy_publication_keeps_admission_closed_until_applied_and_resumed() {
    use frankenengine_node::control_plane::fleet_transport::{
        FleetGuardedPolicyObservationScope, FleetGuardedPolicyReceipt,
    };

    let fixture = MaintenanceCliFixture::new();
    fixture.assert_native_admission(true);
    std::fs::write(
        fixture.project.path().join("policy.json"),
        r#"{"minimum_profile":"strict","max_instructions":1000,"block_private_network":true}"#,
    )
    .expect("guarded policy input");
    let publish = [
        "fleet",
        "policy",
        "publish",
        "--zone",
        "east",
        "--revision",
        "1",
        "--file",
        "policy.json",
        "--hold",
        "policy-maintenance",
        "--json",
    ];
    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "guarded policy update",
        "--id",
        "policy-maintenance",
        "--json",
    ]);
    let premature = fixture.run(&publish, "30");
    assert!(
        !premature.status.success(),
        "publication requires an applied held population"
    );
    assert_eq!(
        json_stdout(&premature, "unacknowledged policy hold")["schema_version"],
        "franken-node/fleet-error-cli/v1"
    );
    assert_eq!(fixture.actions().len(), 1);
    fixture.restart_agent("maintenance", true, 1);
    fixture.assert_native_admission(false);

    let published = fixture.success(&publish);
    assert_eq!(
        published["schema_version"],
        "franken-node/fleet-policy-publish-cli/v2"
    );
    assert_eq!(published["published"], true);
    assert_eq!(published["already_published"], false);
    assert_eq!(published["activated"], false);
    let admitted: FleetGuardedPolicyReceipt =
        serde_json::from_value(published["guarded_publication"].clone())
            .expect("typed guarded publication receipt");
    admitted.validate().expect("consistent admitted evidence");
    assert_eq!(
        admitted.observation_scope,
        FleetGuardedPolicyObservationScope::LocalSupervisorObservations
    );
    assert!(!admitted.already_published);
    assert!(!admitted.fleet_quiescence_certified);
    assert_eq!(admitted.guard.hold_action_id, "policy-maintenance");
    assert_eq!(admitted.guard.expected_action_log.action_count, 1);
    assert!(admitted.evidence.complete);
    assert!(!admitted.evidence.admission_resumed);
    assert_eq!(admitted.evidence.nodes.len(), 1);
    assert_eq!(
        admitted.evidence.nodes[0].active_hold_ids,
        ["policy-maintenance"]
    );
    assert_eq!(
        admitted.evidence.nodes[0]
            .native_session_drain
            .as_ref()
            .unwrap()
            .terminal_sessions,
        1
    );
    assert_eq!(
        published["action"],
        serde_json::to_value(&admitted.action).unwrap()
    );
    assert_eq!(fixture.actions().len(), 2);
    assert!(
        load_active_fleet_policy(fixture.project.path())
            .unwrap()
            .is_none()
    );
    // The lost-response retry must survive the new action making the node's
    // old checkpoint stale. It returns the original accepted observation.
    let assert_original_retry = || {
        let retried = fixture.success(&publish);
        assert_eq!(retried["already_published"], true);
        let receipt: FleetGuardedPolicyReceipt =
            serde_json::from_value(retried["guarded_publication"].clone()).unwrap();
        let mut expected = admitted.clone();
        expected.already_published = true;
        assert_eq!(receipt, expected);
    };
    assert_original_retry();
    fixture.assert_native_admission(false);

    fixture.restart_agent("maintenance", true, 1);
    let active = load_active_fleet_policy(fixture.project.path())
        .unwrap()
        .unwrap();
    assert_eq!(active.policies["east"].revision, 1);
    assert_eq!(
        active.policies["east"].policy.minimum_profile,
        Some(frankenengine_node::config::Profile::Strict)
    );
    let strict_run = [
        "run",
        "app.cjs",
        "--config",
        "franken_node.toml",
        "--runtime",
        "franken-engine",
        "--policy",
        "strict",
        "--json",
    ];
    let held = fixture.run(&strict_run, "30");
    assert!(
        !held.status.success(),
        "policy activation must not resume admission"
    );
    assert!(
        json_stdout(&held, "policy applied while held")["error"]
            .as_str()
            .unwrap()
            .contains("native-session admission is fenced")
    );
    fixture.success(&["fleet", "resume", "--hold", "policy-maintenance", "--json"]);
    fixture.restart_agent("healthy", false, 1);
    let resumed = fixture.success(&strict_run);
    assert_eq!(
        resumed["dispatch"]["captured_output"]["stdout"],
        "MAINTENANCE_NATIVE_ADMISSION\n"
    );
    let weaker = fixture.run(&["run", "app.cjs", "--policy", "balanced", "--json"], "30");
    assert!(
        !weaker.status.success(),
        "resumption must retain the applied policy"
    );
    assert!(
        json_stdout(&weaker, "applied policy after resume")["error"]
            .as_str()
            .unwrap()
            .contains("activated fleet policy requires profile `strict`")
    );
    // Even after explicit resume and new work, retry is historical evidence
    // of the original atomic publication, never a new current-readiness claim.
    assert_original_retry();
    assert_eq!(fixture.actions().len(), 3);
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_guarded_policy_refuses_to_retroactively_certify_unguarded_publication() {
    let fixture = MaintenanceCliFixture::new();
    std::fs::write(
        fixture.project.path().join("policy.json"),
        r#"{"max_instructions":1000}"#,
    )
    .expect("unguarded policy input");
    let publish = [
        "fleet",
        "policy",
        "publish",
        "--zone",
        "east",
        "--revision",
        "1",
        "--file",
        "policy.json",
        "--json",
    ];
    let original = fixture.success(&publish);
    assert!(original.get("guarded_publication").is_none());
    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--reason",
        "later maintenance",
        "--id",
        "later-owner",
        "--json",
    ]);
    fixture.restart_agent("maintenance", true, 0);
    let before = fixture.actions();
    let mut guarded = publish.to_vec();
    guarded.extend(["--hold", "later-owner"]);
    let refused = fixture.run(&guarded, "30");
    assert!(
        !refused.status.success(),
        "a later hold cannot attest an earlier publication"
    );
    let refused = json_stdout(&refused, "retroactive policy evidence refused");
    assert_eq!(refused["schema_version"], "franken-node/fleet-error-cli/v1");
    assert!(refused.get("guarded_publication").is_none());
    assert_eq!(fixture.actions(), before);
    fixture.assert_native_admission(false);
    let retry = fixture.success(&publish);
    assert_eq!(retry["already_published"], true);
    assert_eq!(retry["action"], original["action"]);
    assert!(retry.get("guarded_publication").is_none());
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_sessions_retains_native_completion_across_cli_restarts_and_project_filters() {
    let workspace = tempdir().expect("native project");
    let other_project = tempdir().expect("different project");
    let state_home = tempdir().expect("operator state outside guest source");
    let config_home = state_home.path().join("config");
    let state_home_arg = state_home.path().to_str().unwrap();
    let env = [
        ("XDG_STATE_HOME", state_home_arg),
        ("XDG_CONFIG_HOME", config_home.to_str().unwrap()),
    ];
    let inspect = |project: Option<&std::path::Path>| {
        let mut args = vec!["fleet", "sessions", "--json"];
        if let Some(project) = project {
            args.extend(["--project", project.to_str().unwrap()]);
        }
        let output = run_cli_in_dir_with_env(workspace.path(), &args, &env);
        assert!(
            output.status.success(),
            "inventory: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let before = inspect(None);
    assert_eq!(before["scope"], "local_supervisor_observation");
    assert_eq!(before["quiescence_certified"], false);
    assert_eq!(before["store_present"], false);
    assert_eq!(before["total_stored_sessions"], 0);
    assert_eq!(before["records"], serde_json::json!([]));
    assert!(!state_home.path().join("franken-node").exists());

    let initialized = run_cli_in_dir_with_env(
        workspace.path(),
        &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
        &env,
    );
    assert!(
        initialized.status.success(),
        "init: {}\n{}",
        String::from_utf8_lossy(&initialized.stdout),
        String::from_utf8_lossy(&initialized.stderr)
    );
    std::fs::write(
        workspace.path().join("app.cjs"),
        "console.log('DURABLE_NATIVE_SESSION_COMPLETED');\n",
    )
    .unwrap();
    let executed = run_cli_in_dir_with_env(
        workspace.path(),
        &[
            "run",
            "app.cjs",
            "--config",
            "franken_node.toml",
            "--runtime",
            "franken-engine",
            "--json",
        ],
        &env,
    );
    assert!(
        executed.status.success(),
        "native run: {}\n{}",
        String::from_utf8_lossy(&executed.stdout),
        String::from_utf8_lossy(&executed.stderr)
    );
    let execution: serde_json::Value = serde_json::from_slice(&executed.stdout).unwrap();
    assert_eq!(
        execution["dispatch"]["captured_output"]["stdout"],
        "DURABLE_NATIVE_SESSION_COMPLETED\n"
    );
    let observed = inspect(Some(workspace.path()));
    assert_eq!(observed["total_stored_sessions"], 1);
    assert_eq!(observed["pending_sessions"], 0);
    assert_eq!(observed["terminal_sessions"], 1);
    assert_eq!(observed["quiescence_certified"], false);
    assert_eq!(
        observed["untracked_identity_captures"],
        serde_json::json!([])
    );
    let record = &observed["records"][0];
    assert_eq!(record["outcome"]["kind"], "completed");
    assert_eq!(record["outcome"]["process"], "worker_reaped");
    assert_eq!(
        record["admission"]["project_root"],
        serde_json::json!(workspace.path().canonicalize().unwrap())
    );
    assert_eq!(
        record["admission"]["session_nonce"],
        execution["dispatch"]["runtime_evidence_identity_capture"]["session_nonce"]
    );
    let reopened = inspect(None);
    assert_eq!(reopened["records"][0], *record);
    let unrelated = inspect(Some(other_project.path()));
    assert_eq!(unrelated["total_stored_sessions"], 1);
    assert_eq!(unrelated["records"], serde_json::json!([]));
    assert_eq!(unrelated["terminal_sessions"], 0);
    assert_eq!(unrelated["quiescence_certified"], false);
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_sessions_refuses_corrupt_storage_without_reporting_an_empty_population() {
    use std::os::unix::fs::PermissionsExt;
    let workspace = tempdir().unwrap();
    let state_home = tempdir().unwrap();
    let config_home = state_home.path().join("config");
    let env = [
        ("XDG_STATE_HOME", state_home.path().to_str().unwrap()),
        ("XDG_CONFIG_HOME", config_home.to_str().unwrap()),
    ];
    let initialized = run_cli_in_dir_with_env(
        workspace.path(),
        &["init", "--profile", "balanced", "--out-dir", ".", "--json"],
        &env,
    );
    assert!(initialized.status.success());
    // Resolve the exact supported location from the public read-only report,
    // rather than hard-code a second copy of the evidence directory layout.
    let fresh = run_cli_in_dir_with_env(workspace.path(), &["fleet", "sessions", "--json"], &env);
    assert!(fresh.status.success());
    let fresh: serde_json::Value = serde_json::from_slice(&fresh.stdout).unwrap();
    let database = PathBuf::from(fresh["database_path"].as_str().unwrap());
    let protected = database.parent().unwrap();
    std::fs::create_dir_all(protected).unwrap();
    std::fs::set_permissions(protected, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(
        protected.parent().unwrap(),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::write(&database, b"not a valid durable session database").unwrap();
    std::fs::set_permissions(&database, std::fs::Permissions::from_mode(0o600)).unwrap();
    let refused = run_cli_in_dir_with_env(workspace.path(), &["fleet", "sessions", "--json"], &env);
    assert!(!refused.status.success());
    let error: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(error["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(error["command"], "fleet.sessions");
    assert_eq!(error["ok"], false);
    assert!(error.get("records").is_none());
}

#[test]
fn fleet_status_reports_zone_state() {
    let output = run_cli(&["fleet", "status", "--zone", "zone-1", "--verbose"]);
    assert!(
        output.status.success(),
        "fleet status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fleet status: zone=zone-1"));
    assert!(stdout.contains("activated=false"));
    assert!(stdout.contains("pending_convergences=0"));
    assert!(stdout.contains("healthy_nodes=0/0"));
}

#[test]
fn fleet_reconcile_executes_and_reports_operation() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, _) = write_test_signing_key(fleet_state.path(), "keys/fleet.key", 11);
    let signing_key_path = signing_key_path.display().to_string();

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    assert!(
        output.status.success(),
        "fleet reconcile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("fleet action: type=reconcile"));
    assert!(stdout.contains("success=true"));
    assert!(stdout.contains("event_code=FLEET-005"));
}

#[test]
fn fleet_reconcile_rejects_local_state_dir_self_attestation_key() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_test_signing_key(&fleet_state_dir, "fleet-signing.ed25519", 12);

    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
    );

    assert!(
        !output.status.success(),
        "fleet reconcile should reject local self-attestation key"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile --json error");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.reconcile");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("configured fleet-level signing key")
            && error.contains("self-attestation")
            && error.contains("is not trusted"),
        "self-attestation --json must name the key failure: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: configured fleet-level signing key"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_release_nonexistent_incident_reports_error() {
    let output = run_cli(&["fleet", "release", "--incident", "inc-demo-123"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("incident `inc-demo-123` not found") || !output.status.success(),
        "fleet release should fail for nonexistent incident, stderr: {stderr}",
    );
}

#[test]
fn fleet_release_json_fails_closed_when_incident_missing() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &["fleet", "release", "--incident", "inc-demo-123", "--json"],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet release --json should fail for a missing incident"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet release --json missing incident");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.release");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("incident `inc-demo-123` not found"),
        "missing-incident --json must name the incident: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: incident `inc-demo-123` not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_describe_json_fails_closed_when_node_missing() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &["fleet", "describe", "node-missing", "--json"],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet describe --json should fail for a missing node"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet describe --json missing node");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.describe");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("node `node-missing` not found"),
        "missing-node --json must name the node: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: node `node-missing` not found"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_certify_quiescence_json_refuses_invalid_requests_and_local_transport() {
    let workspace = tempdir().expect("certification CLI workspace");
    let fleet_state_dir = workspace.path().join("must-not-create-local-store");
    let transport_error = if cfg!(feature = "http-client") {
        "requires a configured HTTP coordinator"
    } else {
        "requires the `http-client` feature"
    };
    let cases = [
        (vec![], "requires nonempty --initiator and --reason"),
        (
            vec!["--initiator", "operator"],
            "requires nonempty --initiator and --reason",
        ),
        (
            vec!["--initiator", "operator", "--reason", "  "],
            "requires nonempty --initiator and --reason",
        ),
        (
            vec![
                "--initiator",
                "operator",
                "--reason",
                "maintenance",
                "--trace-id",
                " ",
            ],
            "requires a nonempty --trace-id",
        ),
        (
            vec![
                "--initiator",
                "operator",
                "--reason",
                "maintenance",
                "--stale-after-secs",
                "0",
            ],
            "requires a positive --stale-after-secs",
        ),
        (
            vec!["--initiator", "operator", "--reason", "maintenance"],
            transport_error,
        ),
    ];
    for (arguments, expected_error) in cases {
        let output = franken_node_command()
            .current_dir(workspace.path())
            .args(["fleet", "certify-quiescence", "--json"])
            .args(arguments)
            .env("FRANKEN_NODE_FLEET_STATE_DIR", &fleet_state_dir)
            .env_remove("FRANKEN_NODE_PROFILE")
            .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL")
            .env_remove("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH")
            .output()
            .expect("certification CLI refusal");
        assert!(
            !output.status.success(),
            "unsupported certification succeeded"
        );
        let report = json_stdout(&output, "certification refusal");
        assert_eq!(report["schema_version"], "franken-node/fleet-error-cli/v1");
        assert_eq!(report["command"], "fleet.certify-quiescence");
        assert_eq!(report["ok"], false);
        assert_eq!(report["transport"], "file");
        assert_eq!(report["live_control_plane"], false);
        assert!(
            report["error"].as_str().unwrap().contains(expected_error),
            "{report}"
        );
        assert!(report.get("certificate").is_none());
        assert!(
            !fleet_state_dir.exists(),
            "certification must not create or fall back to a local fleet store"
        );
    }
}

#[test]
fn fleet_describe_json_fails_closed_when_node_id_argument_missing() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &["fleet", "describe", "--json"],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet describe --json should fail when the node id is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("fleet describe --json missing node id must be JSON, not a clap usage dump");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.describe");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("node id"),
        "missing node id --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `fleet describe` requires a node id"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_status_uses_transport_shared_state_counts_realistic_multi_node() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    // Seed realistic multi-zone fleet with 8 nodes across 5 zones
    seed_realistic_multi_zone_fleet(&mut transport, now);

    // Add a realistic security incident affecting production
    seed_realistic_security_quarantine(&mut transport, "CVE-2024-45678-critical", 4, now);

    let output = run_cli_with_fleet_state(
        &[
            "fleet",
            "status",
            "--zone",
            "us-east-1-production",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet status --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet status json");
    assert_eq!(payload["status"]["zone_id"], "us-east-1-production");
    assert_eq!(payload["status"]["active_quarantines"], 1);
    // With realistic multi-node fleet, we expect 2 healthy production nodes
    assert_eq!(payload["status"]["healthy_nodes"], 2);
    assert_eq!(payload["status"]["total_nodes"], 2);
    // Test realistic convergence behavior across multiple nodes
    if payload["status"]["pending_convergences"].is_array()
        && !payload["status"]["pending_convergences"]
            .as_array()
            .unwrap()
            .is_empty()
    {
        // Convergence percentage depends on node reconciliation status
        let progress = payload["status"]["pending_convergences"][0]["progress_pct"]
            .as_u64()
            .unwrap();
        assert!(
            progress <= 100,
            "Progress percentage should be valid: {progress}"
        );
    }
}

#[test]
fn fleet_release_publishes_release_action_to_transport() {
    let fleet_state = tempdir().expect("tempdir");
    write_fail_closed_cli_config_for_fixture_trust_cards(fleet_state.path());
    write_fixture_registry_to(fleet_state.path());
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 23);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-release".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-1".to_string(),
                incident_id: "inc-release-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "release verification".to_string(),
                quarantine_version: 7,
            },
        })
        .expect("publish quarantine");

    let agent = run_release_agent(
        fleet_state.path(),
        &fleet_state_dir,
        "zone-1",
        "zone-1",
        "inc-release-1",
    );

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "release", "--incident", "inc-release-1", "--json"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    agent.join().expect("real release agent");
    assert!(
        output.status.success(),
        "fleet release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet release json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/fleet-action-cli/v1"
    );
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    assert_eq!(payload["activated_source"], "file_transport_not_live");
    assert_eq!(payload["status"]["activated"], false);
    assert_eq!(payload["action"]["action_type"], "release");
    assert_eq!(payload["action"]["event_code"], "FLEET-004");
    assert_eq!(payload["action"]["convergence"]["phase"], "Converged");
    assert_eq!(payload["convergence_receipt"]["event_code"], "FLEET-004");
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);

    let actions = transport.list_actions().expect("list actions");
    assert!(matches!(
        &actions.last().expect("release action").action,
        FleetAction::Release {
            zone_id,
            incident_id,
            reason: Some(reason),
        } if zone_id == "zone-1"
            && incident_id == "inc-release-1"
            && reason == "manual release via fleet CLI"
    ));

    // bd-reality-20260923-26n9r.15: the release decision is recorded in the
    // evidence ledger beside the fleet state, signed with the receipt key,
    // and never in the command's working directory (here the repo root).
    let ledger =
        frankenengine_node::observability::evidence_ledger_durable::DurableEvidenceLedger::open(
            fleet_state.path(),
        )
        .expect("open evidence ledger beside the fleet state");
    let entries = ledger.entries_json().expect("read evidence ledger");
    assert_eq!(entries.len(), 1, "{entries:?}");
    let entry: frankenengine_node::observability::evidence_ledger::EvidenceEntry =
        serde_json::from_str(&entries[0]).expect("evidence entry");
    assert_eq!(entry.payload["action"], "fleet_release");
    assert_eq!(entry.payload["incident_id"], "inc-release-1");
    frankenengine_node::observability::evidence_ledger::verify_evidence_entry(
        &entry,
        &signing_key.verifying_key(),
    )
    .expect("entry is signed with the fleet receipt key");
    assert!(
        !repo_root()
            .join(".franken-node/state/evidence-ledger.db")
            .exists(),
        "fleet release must not write a ledger into the working directory"
    );
}

#[test]
fn fleet_release_fails_on_convergence_timeout() {
    let fleet_state = tempdir().expect("tempdir");
    write_fail_closed_cli_config(fleet_state.path());
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, _) = write_test_signing_key(fleet_state.path(), "keys/fleet.key", 24);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-release-timeout".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-release-timeout".to_string(),
                incident_id: "inc-release-timeout".to_string(),
                target_id: "sha256:release-timeout".to_string(),
                target_kind: FleetTargetKind::Artifact,
                reason: "release timeout verification".to_string(),
                quarantine_version: 8,
            },
        })
        .expect("publish quarantine");
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-release-timeout".to_string(),
            node_id: "node-before-release".to_string(),
            last_seen: now - TimeDelta::seconds(60),
            quarantine_version: 8,
            health: NodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("write pre-release node heartbeat");

    let output = run_cli_in_dir_with_fleet_state_and_env(
        fleet_state.path(),
        &[
            "fleet",
            "release",
            "--incident",
            "inc-release-timeout",
            "--json",
        ],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );

    assert!(
        !output.status.success(),
        "fleet release should fail closed on convergence timeout"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet release --json timeout error");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.release");
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("fleet release convergence timed out"),
        "timeout --json must name the convergence failure: {payload}"
    );
    assert_ne!(
        payload["schema_version"], "franken-node/fleet-action-cli/v1",
        "timeout path must not emit a success receipt: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: fleet release convergence timed out"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_reconcile_handles_realistic_partial_reconcile_across_multi_node_fleet() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, _signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 21);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    // Seed realistic partial reconcile scenario with mixed node states
    seed_partial_reconcile_scenario(&mut transport, now);

    // Add a realistic security incident that triggered the partial reconcile
    seed_realistic_security_quarantine(&mut transport, "SUPPLY-CHAIN-2024-015-reconcile", 5, now);

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );
    // Fail-closed contract: reconcile with a 1s budget over permanently
    // lagging nodes must time out and exit non-zero instead of emitting a
    // success report with a non_converged receipt.
    assert!(
        !output.status.success(),
        "fleet reconcile --json must fail closed when convergence times out; stderr={} stdout={}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile error json");
    assert_eq!(payload["command"], "fleet.reconcile");
    assert!(
        payload["error"]
            .as_str()
            .expect("error text")
            .contains("fleet reconcile convergence timed out after 1s"),
        "timeout error must name the deadline: {payload}"
    );

    // The republish still happened before the timeout: exactly two records
    // (seeded quarantine + reconcile republish) must be present.
    let actions = transport.list_actions().expect("list actions");
    assert_eq!(actions.len(), 2);
    assert!(matches!(
        &actions.last().expect("republished action").action,
        FleetAction::Quarantine {
            zone_id,
            incident_id,
            quarantine_version,
            ..
        } if zone_id == "us-east-1-production"
            && incident_id == "SUPPLY-CHAIN-2024-015-reconcile"
            && *quarantine_version == 5
    ));
}

#[test]
fn fleet_reconcile_waits_for_delayed_node_convergence_receipt() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 22);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();
    let delay = Duration::from_millis(350);

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-delayed-reconcile".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-delayed".to_string(),
                incident_id: "inc-delayed-reconcile".to_string(),
                target_id: "sha256:delayed-reconcile".to_string(),
                target_kind: FleetTargetKind::Artifact,
                reason: "delayed reconcile verification".to_string(),
                quarantine_version: 9,
            },
        })
        .expect("publish quarantine");
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-delayed".to_string(),
            node_id: "node-converged".to_string(),
            last_seen: now,
            quarantine_version: 9,
            health: NodeHealth::Healthy,
            native_session_drain: None,
            applied_actions: Some(
                fleet_application_checkpoint(
                    &transport.list_actions().expect("actions"),
                    "zone-delayed",
                )
                .expect("checkpoint"),
            ),
        })
        .expect("write converged node");
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-delayed".to_string(),
            node_id: "node-delayed".to_string(),
            last_seen: now - TimeDelta::seconds(600),
            quarantine_version: 1,
            health: NodeHealth::Degraded,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("write delayed stale node");

    let updater_state_dir = fleet_state_dir.clone();
    // bd-c6qum: the agent keeps ONE connection for its whole life and treats
    // transient fsqlite contention as retryable, mirroring a real per-process
    // fleet agent; under parallel test load the previous 25ms open-per-poll
    // loop both generated conflicts and missed the CLI's convergence window.
    let updater_started_at = std::time::Instant::now();
    let updater = std::thread::spawn(move || {
        // fsqlite connections are !Send; own the transport inside the thread.
        let mut delayed_agent = seed_durable_transport(&updater_state_dir);
        let deadline = test_clock_now() + Duration::from_secs(20);
        loop {
            match delayed_agent.list_actions() {
                Ok(actions) => {
                    if actions.iter().any(|record| {
                        record
                            .action_id
                            .starts_with("fleet-op-reconcile-republish-")
                            && matches!(
                                &record.action,
                                FleetAction::Quarantine {
                                    incident_id,
                                    zone_id,
                                    ..
                                } if incident_id == "inc-delayed-reconcile"
                                    && zone_id == "zone-delayed"
                            )
                    }) {
                        std::thread::sleep(delay);
                        for node_id in ["node-delayed", "node-converged"] {
                            delayed_agent
                                .upsert_node_status(&NodeStatus {
                                    zone_id: "zone-delayed".to_string(),
                                    node_id: node_id.to_string(),
                                    last_seen: Utc::now(),
                                    quarantine_version: 9,
                                    health: NodeHealth::Healthy,
                                    native_session_drain: None,
                                    applied_actions: Some(
                                        fleet_application_checkpoint(&actions, "zone-delayed")
                                            .expect("checkpoint"),
                                    ),
                                })
                                .expect("write delayed node convergence");
                        }
                        return;
                    }
                }
                Err(_) if test_clock_now() < deadline => {}
                Err(err) => panic!("agent list actions kept failing: {err}"),
            }

            assert!(
                test_clock_now() < deadline,
                "fleet reconcile never republished delayed quarantine"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "12"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );
    updater
        .join()
        .expect("delayed convergence updater should finish");
    // bd-upjim: the receipt's elapsed_ms measures only the CLI's post-startup
    // wait loop, so on a fast host the simulated agent's whole 350ms delay can
    // elapse before the loop starts and elapsed_ms < delay is CORRECT
    // behavior. Assert the delay on the updater's own timeline instead: it
    // sleeps `delay` after seeing the republish, so its wall time must be at
    // least that long regardless of CLI speed.
    let updater_elapsed = updater_started_at.elapsed();
    assert!(
        updater_elapsed >= delay,
        "delayed agent must spend >= {delay:?} before writing convergence; took {updater_elapsed:?}"
    );
    assert!(
        output.status.success(),
        "fleet reconcile --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile json");
    assert_eq!(payload["action"]["action_type"], "reconcile");
    assert_eq!(payload["action"]["event_code"], "FLEET-005");
    assert_eq!(payload["convergence_receipt"]["timed_out"], false);
    assert_eq!(payload["convergence_receipt"]["verdict"], "converged");
    assert_eq!(
        payload["convergence_receipt"]["convergence"]["phase"],
        "Converged"
    );
    assert!(
        payload["convergence_receipt"]["elapsed_ms"]
            .as_u64()
            .is_some(),
        "convergence receipt must carry an elapsed_ms: {payload}"
    );
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);
}

#[test]
fn fleet_reconcile_receipt_default_timeout_overrun_is_non_converged() {
    assert_eq!(
        fleet_convergence_receipt_verdict(false, 120_001, 120, true),
        "non_converged"
    );
}

#[cfg(feature = "asupersync-transport")]
#[test]
fn asupersync_fleet_transport_converges_simulated_two_node_mode() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("runtime");
    let network = AsupersyncFleetNetwork::new();
    let mut coordinator = AsupersyncFleetTransport::with_cx(
        runtime.request_cx_with_budget(asupersync::Budget::INFINITE),
        "coordinator",
        network.clone(),
    );
    let mut node_a = AsupersyncFleetTransport::with_cx(
        runtime.request_cx_with_budget(asupersync::Budget::INFINITE),
        "node-a",
        network.clone(),
    );
    let mut node_b = AsupersyncFleetTransport::with_cx(
        runtime.request_cx_with_budget(asupersync::Budget::INFINITE),
        "node-b",
        network.clone(),
    );

    coordinator.initialize().expect("initialize coordinator");
    node_a.initialize().expect("initialize node-a");
    node_b.initialize().expect("initialize node-b");

    coordinator
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-asupersync-quarantine".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "zone-asupersync".to_string(),
                incident_id: "inc-asupersync".to_string(),
                target_id: "sha256:asupersync".to_string(),
                target_kind: FleetTargetKind::Artifact,
                reason: "simulated asupersync two-node convergence".to_string(),
                quarantine_version: 7,
            },
        })
        .expect("publish asupersync quarantine");

    node_a
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-asupersync".to_string(),
            node_id: "node-a".to_string(),
            last_seen: Utc::now(),
            quarantine_version: 7,
            health: NodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("node-a status");
    node_b
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-asupersync".to_string(),
            node_id: "node-b".to_string(),
            last_seen: Utc::now(),
            quarantine_version: 7,
            health: NodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("node-b status");

    let outcome = wait_until_fleet_converged_or_timeout(Duration::from_secs(1), || {
        let state = coordinator.read_shared_state()?;
        let converged_nodes = state
            .nodes
            .iter()
            .filter(|node| {
                node.zone_id == "zone-asupersync"
                    && node.quarantine_version == 7
                    && node.health == NodeHealth::Healthy
            })
            .count();
        Ok(converged_nodes == 2)
    })
    .expect("wait for asupersync convergence");

    assert!(!outcome.timed_out, "asupersync transport should converge");
    assert_eq!(
        coordinator.read_shared_state().expect("state").nodes.len(),
        2
    );
    assert!(
        network
            .control_events()
            .expect("control events")
            .iter()
            .any(|event| event.operation == "publish_action"),
        "asupersync control-lane should record publish operation"
    );
}

#[test]
fn fleet_status_json_includes_full_shared_state() {
    let output = run_cli(&["fleet", "status", "--json"]);
    assert!(
        output.status.success(),
        "fleet status --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet status json");
    assert_eq!(payload["status"]["zone_id"], "all");
    assert_eq!(
        payload["schema_version"],
        "franken-node/fleet-status-cli/v1"
    );
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    assert_eq!(payload["activated_source"], "file_transport_not_live");
    assert_eq!(payload["status"]["activated"], false);
    assert_eq!(
        payload["state"]["schema_version"],
        "franken-node/fleet-transport-state/v2"
    );
    assert!(payload["state"]["actions"].is_array());
    assert!(payload["state"]["nodes"].is_array());
}

#[cfg(feature = "fleet-control-plane-server")]
mod agent_reconnect_http {
    use super::*;
    use frankenengine_node::control_plane::fleet_http_server::{
        FleetControlPlaneService, FleetHttpRequest,
    };
    #[cfg(feature = "engine")]
    use frankenengine_node::control_plane::fleet_transport_http::FLEET_HTTP_HEALTH_PATH;
    use frankenengine_node::control_plane::fleet_transport_http::{
        FLEET_HTTP_ACTIONS_PATH, FLEET_HTTP_NODES_PATH,
    };
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex, atomic::AtomicBool, atomic::Ordering};

    const TOKEN: &str = "reconnect-operator-0123456789abcdef0123456789";

    #[derive(Clone, Copy)]
    enum Fault {
        #[cfg(feature = "engine")]
        StartupAndLostHeartbeat,
        NodeStatus(u16),
        TruncatedRefusal(u16),
        MalformedActions,
        InvalidHeartbeatAcknowledgement,
        HeartbeatUnavailable,
    }

    /// A socket fault injector in front of the real coordinator/store. Only
    /// transport failures are synthesized; successful actions, reconciliation
    /// and acknowledgements use the production service and durable state.
    struct Coordinator {
        url: String,
        stop: Arc<AtomicBool>,
        requests: Arc<Mutex<Vec<(String, String)>>>,
        heartbeats: Arc<Mutex<Vec<NodeStatus>>>,
        server: Option<std::thread::JoinHandle<()>>,
    }

    impl Coordinator {
        fn start(state_dir: &std::path::Path, fault: Fault) -> Self {
            let service = FleetControlPlaneService::open(state_dir.to_path_buf(), TOKEN)
                .expect("real coordinator store");
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let stop = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let heartbeats = Arc::new(Mutex::new(Vec::new()));
            let server_stop = Arc::clone(&stop);
            let server_requests = Arc::clone(&requests);
            let server_heartbeats = Arc::clone(&heartbeats);
            let server = std::thread::spawn(move || {
                #[cfg(feature = "engine")]
                let mut startup_failed = false;
                #[cfg(feature = "engine")]
                let mut heartbeat_lost = false;
                while !server_stop.load(Ordering::SeqCst) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(accepted) => accepted,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                            continue;
                        }
                        Err(error) => panic!("accept coordinator fixture request: {error}"),
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut reader = std::io::BufReader::new(&mut stream);
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let mut request_line = line.split_whitespace();
                    let method = request_line.next().unwrap().to_owned();
                    let path = request_line.next().unwrap().to_owned();
                    let mut authorization = None;
                    let mut content_length = 0;
                    let mut header_bytes = line.len();
                    loop {
                        line.clear();
                        assert!(reader.read_line(&mut line).unwrap() > 0);
                        header_bytes += line.len();
                        assert!(header_bytes <= 64 * 1024);
                        if line == "\r\n" {
                            break;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            if name.eq_ignore_ascii_case("authorization") {
                                authorization = Some(value.trim().to_owned());
                            } else if name.eq_ignore_ascii_case("content-length") {
                                content_length = value.trim().parse::<usize>().unwrap();
                            }
                        }
                    }
                    assert!(content_length <= 64 * 1024);
                    let mut body = vec![0; content_length];
                    reader.read_exact(&mut body).unwrap();
                    drop(reader);
                    server_requests
                        .lock()
                        .unwrap()
                        .push((method.clone(), path.clone()));
                    let mut response = service.handle(FleetHttpRequest {
                        method: &method,
                        path: &path,
                        authorization: authorization.as_deref(),
                        body: &body,
                    });
                    if method == "POST" && path == FLEET_HTTP_NODES_PATH {
                        assert_eq!(response.status, 200, "real heartbeat application");
                        server_heartbeats
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap());
                    }
                    match fault {
                        #[cfg(feature = "engine")]
                        Fault::StartupAndLostHeartbeat
                            if path == FLEET_HTTP_HEALTH_PATH && !startup_failed =>
                        {
                            startup_failed = true;
                            response.status = 503;
                            response.body = b"temporary coordinator restart".to_vec();
                        }
                        #[cfg(feature = "engine")]
                        Fault::StartupAndLostHeartbeat
                            if method == "POST"
                                && path == FLEET_HTTP_NODES_PATH
                                && !heartbeat_lost =>
                        {
                            heartbeat_lost = true;
                            let hold = FleetActionRecord {
                                action_id: "reconnect-operator-hold".into(),
                                emitted_at: Utc::now(),
                                action: FleetAction::NativeSessionHold {
                                    zone_id: "east".into(),
                                    reason: "published during lost acknowledgement".into(),
                                },
                            };
                            let accepted = service.handle(FleetHttpRequest {
                                method: "POST",
                                path: FLEET_HTTP_ACTIONS_PATH,
                                authorization: Some(&format!("Bearer {TOKEN}")),
                                body: &serde_json::to_vec(&hold).unwrap(),
                            });
                            assert_eq!(accepted.status, 201, "publish concurrent real hold");
                            // The heartbeat committed, but no response reaches
                            // the agent. Its next attempt must re-read actions.
                            continue;
                        }
                        Fault::NodeStatus(status) | Fault::TruncatedRefusal(status)
                            if method == "GET" && path == FLEET_HTTP_NODES_PATH =>
                        {
                            response.status = status;
                            response.body = b"injected coordinator refusal".to_vec();
                        }
                        Fault::MalformedActions if path == FLEET_HTTP_ACTIONS_PATH => {
                            response.body = b"{malformed coordinator state".to_vec();
                        }
                        Fault::InvalidHeartbeatAcknowledgement
                            if method == "POST" && path == FLEET_HTTP_NODES_PATH =>
                        {
                            response.body = serde_json::to_vec(&serde_json::json!({
                                "schema_version": "franken-node/fleet-http-api/v2",
                                "accepted": "east/another-node"
                            }))
                            .unwrap();
                        }
                        Fault::HeartbeatUnavailable
                            if method == "POST" && path == FLEET_HTTP_NODES_PATH =>
                        {
                            response.status = 503;
                            response.body = b"heartbeat response unavailable".to_vec();
                        }
                        _ => {}
                    }
                    let content_length = response.body.len()
                        + if matches!(fault, Fault::TruncatedRefusal(_))
                            && method == "GET"
                            && path == FLEET_HTTP_NODES_PATH
                        {
                            64
                        } else {
                            0
                        };
                    write!(stream, "HTTP/1.1 {} Fixture\r\nContent-Type: application/json\r\nContent-Length: {content_length}\r\nConnection: close\r\n\r\n", response.status).unwrap();
                    stream.write_all(&response.body).unwrap();
                }
            });
            Self {
                url,
                stop,
                requests,
                heartbeats,
                server: Some(server),
            }
        }

        fn run_agent(&self, project: &std::path::Path, timeout: u64) -> Output {
            let token_path = project.join("coordinator.token");
            std::fs::write(&token_path, TOKEN).unwrap();
            let fleet_state = project.join("agent-state");
            let mut child = franken_node_command()
                .current_dir(project)
                .args([
                    "fleet",
                    "agent",
                    "--node-id",
                    "reconnect-node",
                    "--zone",
                    "east",
                    "--once",
                    "--json",
                ])
                .env("FRANKEN_NODE_FLEET_STATE_DIR", &fleet_state)
                .env(
                    "XDG_STATE_HOME",
                    runtime_state_home_for_fleet(project, &fleet_state),
                )
                .env_remove("FRANKEN_NODE_PROFILE")
                .env_remove("FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH")
                .env("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL", &self.url)
                .env("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH", &token_path)
                .env(
                    "FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS",
                    timeout.to_string(),
                )
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn bounded fleet agent fixture");
            // An independent harness deadline catches a renewed retry budget
            // without leaving a stuck subprocess or hanging the test suite.
            let deadline = Instant::now() + Duration::from_secs(timeout + 10);
            loop {
                if child.try_wait().unwrap().is_some() {
                    return child.wait_with_output().unwrap();
                }
                if Instant::now() >= deadline {
                    child
                        .kill()
                        .expect("stop fleet agent exceeding fixture deadline");
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "fleet agent exceeded independent fixture deadline: {}{}",
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    impl Drop for Coordinator {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(server) = self.server.take() {
                server.join().expect("coordinator socket fixture");
            }
        }
    }

    #[test]
    #[cfg(feature = "engine")]
    fn fleet_agent_reconnects_and_reconciles_new_hold_after_lost_heartbeat() {
        let project = tempdir().unwrap();
        let state = tempdir().unwrap();
        let coordinator = Coordinator::start(state.path(), Fault::StartupAndLostHeartbeat);
        let output = coordinator.run_agent(project.path(), 20);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let poll = json_stdout(&output, "reconnected agent");
        assert_eq!(
            poll["cycle"], 1,
            "failed attempts are not acknowledged polls"
        );
        assert_eq!(poll["node_health"], "maintenance");
        assert_eq!(poll["native_session_drain"]["fence_held"], true);
        assert_eq!(
            poll["native_session_drain"]["applied_actions"]["action_count"],
            1
        );
        let heartbeats = coordinator.heartbeats.lock().unwrap();
        assert_eq!(heartbeats.len(), 2);
        assert_eq!(
            heartbeats[0].applied_actions.as_ref().unwrap().action_count,
            0
        );
        assert_eq!(
            heartbeats[1].applied_actions.as_ref().unwrap().action_count,
            1
        );
        assert_eq!(heartbeats[1].health, NodeHealth::Maintenance);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("FLEET_AGENT_RECONNECT_WAIT"), "{stderr}");
        assert!(stderr.contains("FLEET_AGENT_RECONNECTED"), "{stderr}");
        let requests = coordinator.requests.lock().unwrap();
        let heartbeats: Vec<_> = requests
            .iter()
            .enumerate()
            .filter(|(_, (method, path))| method == "POST" && path == FLEET_HTTP_NODES_PATH)
            .map(|(index, _)| index)
            .collect();
        assert!(
            requests[heartbeats[0] + 1..heartbeats[1]]
                .iter()
                .any(|(method, path)| method == "GET" && path == FLEET_HTTP_ACTIONS_PATH)
        );
    }

    #[test]
    fn fleet_agent_does_not_reconnect_after_permanent_refusals_or_invalid_evidence() {
        for fault in [
            Fault::NodeStatus(401),
            Fault::NodeStatus(403),
            Fault::NodeStatus(409),
            Fault::TruncatedRefusal(401),
            Fault::TruncatedRefusal(403),
            Fault::MalformedActions,
            Fault::InvalidHeartbeatAcknowledgement,
        ] {
            let project = tempdir().unwrap();
            let state = tempdir().unwrap();
            let coordinator = Coordinator::start(state.path(), fault);
            let output = coordinator.run_agent(project.path(), 20);
            assert!(!output.status.success());
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!stderr.contains("FLEET_AGENT_RECONNECT_WAIT"), "{stderr}");
            assert!(!stderr.contains("FLEET_AGENT_RECONNECTED"), "{stderr}");
            assert!(coordinator.heartbeats.lock().unwrap().len() <= 1);
            let requests = coordinator.requests.lock().unwrap();
            let (method, path, expected_error) = match fault {
                Fault::NodeStatus(status) | Fault::TruncatedRefusal(status) => {
                    ("GET", FLEET_HTTP_NODES_PATH, format!("HTTP {status}"))
                }
                Fault::MalformedActions => {
                    ("GET", FLEET_HTTP_ACTIONS_PATH, "malformed body".to_owned())
                }
                Fault::InvalidHeartbeatAcknowledgement => {
                    ("POST", FLEET_HTTP_NODES_PATH, "another-node".to_owned())
                }
                _ => unreachable!("fatal-refusal fixtures only"),
            };
            assert_eq!(
                requests
                    .iter()
                    .filter(|(observed_method, observed_path)| observed_method == method
                        && observed_path == path)
                    .count(),
                1,
                "fixture must reach its intended fault exactly once"
            );
            let combined = format!("{}{}", String::from_utf8_lossy(&output.stdout), stderr);
            assert!(combined.contains(&expected_error), "{combined}");
        }
    }

    #[test]
    fn fleet_agent_bounds_reconnects_even_when_action_reads_keep_succeeding() {
        for fault in [Fault::NodeStatus(503), Fault::HeartbeatUnavailable] {
            let project = tempdir().unwrap();
            let state = tempdir().unwrap();
            let coordinator = Coordinator::start(state.path(), fault);
            let started = Instant::now();
            let output = coordinator.run_agent(project.path(), 1);
            assert!(!output.status.success());
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "reconnect budget was renewed"
            );
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                combined.contains("reconnect budget") || combined.contains("operation deadline"),
                "{combined}"
            );
            let requests = coordinator.requests.lock().unwrap();
            assert!(requests.len() <= 20, "unbounded retry storm");
            let fault_method = match fault {
                Fault::NodeStatus(_) => "GET",
                Fault::HeartbeatUnavailable => "POST",
                _ => unreachable!("temporary-unavailability fixtures only"),
            };
            assert!(
                requests
                    .iter()
                    .any(|(method, path)| method == fault_method && path == FLEET_HTTP_NODES_PATH),
                "fixture must reach the failing request"
            );
        }
    }
}

#[test]
fn fleet_agent_runs_poll_cycles_and_exits_on_max_cycles() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    seed_transport(&fleet_state_dir);

    let output = run_cli_with_fleet_state(
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-node-1",
            "--zone",
            "zone-1",
            "--poll-interval-secs",
            "1",
            "--max-cycles",
            "2",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected 2 JSON poll results for max_cycles=2"
    );

    let poll1: serde_json::Value = serde_json::from_str(lines[0]).expect("poll result 1 json");
    assert_eq!(poll1["cycle"], 1);
    assert_eq!(poll1["node_id"], "agent-node-1");
    assert_eq!(poll1["zone_id"], "zone-1");
    assert_eq!(poll1["node_health"], "healthy");

    let poll2: serde_json::Value = serde_json::from_str(lines[1]).expect("poll result 2 json");
    assert_eq!(poll2["cycle"], 2);
}

#[test]
fn fleet_agent_processes_quarantine_actions_and_updates_heartbeat() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());
    let now = Utc::now();

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-agent".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-agent".to_string(),
                incident_id: "inc-agent-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "agent test quarantine".to_string(),
                quarantine_version: 10,
            },
        })
        .expect("publish quarantine");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-node-2",
            "--zone",
            "zone-agent",
            "--poll-interval-secs",
            "1",
            "--max-cycles",
            "1",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let poll: serde_json::Value = serde_json::from_str(stdout.trim()).expect("poll result json");
    assert_eq!(poll["actions_processed"], 1);
    assert_eq!(poll["quarantine_version"], 10);
    assert_eq!(poll["last_action_id"], "fleet-op-quarantine-agent");

    // Verify heartbeat was written
    let nodes = transport.list_node_statuses().expect("list nodes");
    let agent_node = nodes
        .iter()
        .find(|n| n.node_id == "agent-node-2")
        .expect("agent node status");
    assert_eq!(agent_node.zone_id, "zone-agent");
    assert_eq!(agent_node.quarantine_version, 10);
    assert_eq!(agent_node.health, NodeHealth::Healthy);
}

#[test]
fn fleet_agent_once_processes_pending_actions_and_exits() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    seed_transport(&fleet_state_dir);

    let args = [
        "fleet",
        "agent",
        "--node-id",
        "agent-node-once",
        "--zone",
        "zone-1",
        "--once",
        "--json",
    ];
    let output = run_cli_with_fleet_state(&args, &fleet_state_dir);
    assert!(
        output.status.success(),
        "fleet agent --once failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 1, "expected exactly one poll result");
    let poll: serde_json::Value = serde_json::from_str(lines[0]).expect("poll result");
    assert_eq!(poll["cycle"], 1);
    assert_eq!(poll["node_id"], "agent-node-once");
    #[cfg(feature = "engine")]
    {
        assert_completed_empty_native_drain(&poll, "zone-1", &repo_root(), &fleet_state_dir);
        let nodes = seed_durable_transport(&fleet_state_dir)
            .list_node_statuses()
            .expect("persisted agent heartbeat");
        let node = nodes
            .iter()
            .find(|node| node.node_id == "agent-node-once")
            .expect("agent node");
        let drain = node.native_session_drain.as_ref().expect("persisted drain");
        assert!(drain.is_complete());
        assert_eq!(node.applied_actions.as_ref(), Some(&drain.applied_actions));
        assert_eq!(
            serde_json::to_value(drain).expect("drain JSON"),
            poll["native_session_drain"]
        );

        let restarted = run_cli_with_fleet_state(&args, &fleet_state_dir);
        assert!(
            restarted.status.success(),
            "restarted fleet agent --once failed: {}",
            String::from_utf8_lossy(&restarted.stderr)
        );
        let restarted_poll = json_stdout(&restarted, "restarted fleet agent once");
        assert_completed_empty_native_drain(
            &restarted_poll,
            "zone-1",
            &repo_root(),
            &fleet_state_dir,
        );
        assert_eq!(
            restarted_poll["native_session_drain"], poll["native_session_drain"],
            "reopening an unchanged empty drain preserves its complete signed observation"
        );
    }
    #[cfg(not(feature = "engine"))]
    assert!(poll.get("native_session_drain").is_none());
}

#[test]
fn fleet_agent_applies_quarantine_actions_to_local_registry() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-local".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "zone-local".to_string(),
                incident_id: "inc-local-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "local quarantine".to_string(),
                quarantine_version: 7,
            },
        })
        .expect("publish quarantine");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-local-1",
            "--zone",
            "zone-local",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load");
    let card = registry
        .read(
            "npm:@acme/auth-guard",
            2_000,
            "trace-test-fleet-agent-quarantine",
        )
        .expect("read")
        .expect("trust card");
    assert!(card.active_quarantine, "card should be quarantined");
}

#[test]
fn fleet_agent_release_actions_clear_local_quarantine_state() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());

    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load");
    registry
        .set_quarantine_source(
            "npm:@acme/auth-guard",
            QuarantineSource::Fleet {
                zone_id: "zone-release".to_string(),
                incident_id: "inc-release-1".to_string(),
            },
            true,
            2_001,
            "trace-test-fleet-pre-release",
        )
        .expect("quarantine card");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist registry");

    let emitted_at = Utc::now();
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-release-source".to_string(),
            emitted_at,
            action: FleetAction::Quarantine {
                zone_id: "zone-release".to_string(),
                incident_id: "inc-release-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "source quarantine".to_string(),
                quarantine_version: 11,
            },
        })
        .expect("publish quarantine");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-release-local".to_string(),
            emitted_at,
            action: FleetAction::Release {
                zone_id: "zone-release".to_string(),
                incident_id: "inc-release-1".to_string(),
                reason: Some("operator cleared incident".to_string()),
            },
        })
        .expect("publish release");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-release-1",
            "--zone",
            "zone-release",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload");
    let card = registry
        .read(
            "npm:@acme/auth-guard",
            2_100,
            "trace-test-fleet-agent-release",
        )
        .expect("read")
        .expect("trust card");
    assert!(
        !card.active_quarantine,
        "release action should clear quarantine"
    );
}

#[test]
fn fleet_agent_release_actions_clear_global_quarantine_state() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());

    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("load");
    registry
        .set_quarantine_source(
            "npm:@acme/auth-guard",
            QuarantineSource::Fleet {
                zone_id: "all".to_string(),
                incident_id: "inc-global-release-1".to_string(),
            },
            true,
            2_001,
            "trace-test-fleet-pre-global-release",
        )
        .expect("quarantine card");
    registry
        .persist_authoritative_state(&registry_path)
        .expect("persist registry");

    let emitted_at = Utc::now();
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-global-release-source".to_string(),
            emitted_at,
            action: FleetAction::Quarantine {
                zone_id: "all".to_string(),
                incident_id: "inc-global-release-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "global source quarantine".to_string(),
                quarantine_version: 13,
            },
        })
        .expect("publish global quarantine");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-release-global".to_string(),
            emitted_at,
            action: FleetAction::Release {
                zone_id: "all".to_string(),
                incident_id: "inc-global-release-1".to_string(),
                reason: Some("operator cleared global incident".to_string()),
            },
        })
        .expect("publish global release");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-global-release-1",
            "--zone",
            "zone-global",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload");
    let card = registry
        .read(
            "npm:@acme/auth-guard",
            2_100,
            "trace-test-fleet-agent-global-release",
        )
        .expect("read")
        .expect("trust card");
    assert!(
        !card.active_quarantine,
        "global release should clear quarantine for zone-local agents"
    );
}

#[test]
fn fleet_agent_release_preserves_quarantine_when_another_incident_is_still_active() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());

    let emitted_at = Utc::now();
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-overlap-1".to_string(),
            emitted_at,
            action: FleetAction::Quarantine {
                zone_id: "zone-overlap".to_string(),
                incident_id: "inc-overlap-1".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "first quarantine".to_string(),
                quarantine_version: 20,
            },
        })
        .expect("publish first quarantine");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-overlap-2".to_string(),
            emitted_at: emitted_at + TimeDelta::seconds(1),
            action: FleetAction::Quarantine {
                zone_id: "zone-overlap".to_string(),
                incident_id: "inc-overlap-2".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "second quarantine".to_string(),
                quarantine_version: 21,
            },
        })
        .expect("publish second quarantine");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-release-overlap-1".to_string(),
            emitted_at: emitted_at + TimeDelta::seconds(2),
            action: FleetAction::Release {
                zone_id: "zone-overlap".to_string(),
                incident_id: "inc-overlap-1".to_string(),
                reason: Some("operator cleared first incident".to_string()),
            },
        })
        .expect("publish release");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-overlap-1",
            "--zone",
            "zone-overlap",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload");
    let card = registry
        .read(
            "npm:@acme/auth-guard",
            2_100,
            "trace-test-fleet-agent-overlap-release",
        )
        .expect("read")
        .expect("trust card");
    assert!(
        card.active_quarantine,
        "release should not clear quarantine while another active incident still targets the extension"
    );
}

#[test]
fn fleet_agent_release_actions_clear_local_quarantine_state_across_poll_cycles() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    std::fs::create_dir_all(project.path().join(".franken-node/state")).expect("state dir");
    write_fixture_registry_to(project.path());

    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-cross-cycle".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "zone-release-cross-cycle".to_string(),
                incident_id: "inc-release-cross-cycle".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "cross-cycle source quarantine".to_string(),
                quarantine_version: 12,
            },
        })
        .expect("publish quarantine");

    let project_root = project.path().to_path_buf();
    let release_fleet_state_dir = fleet_state_dir.clone();
    let release_publisher = std::thread::spawn(move || {
        let registry_path = project_root.join(".franken-node/state/trust-card-registry.v1.json");
        let deadline = test_clock_now() + Duration::from_secs(20);
        loop {
            match TrustCardRegistry::load_authoritative_state(
                &registry_path,
                60,
                3_000,
                SnapshotSourceContext::TrustedFile,
            ) {
                Ok(mut registry) => {
                    let card = registry
                        .read(
                            "npm:@acme/auth-guard",
                            3_000,
                            "trace-test-fleet-agent-release-cross-cycle",
                        )
                        .expect("read")
                        .expect("trust card");
                    if card.active_quarantine {
                        break;
                    }
                }
                Err(err) if test_clock_now() < deadline => {
                    // Retry transient legacy-pair import window while the agent is mid-write.
                    let _ = err;
                }
                Err(err) => panic!("load registry: {err:?}"),
            }
            assert!(
                test_clock_now() < deadline,
                "fleet agent never applied quarantine before release publish"
            );
            std::thread::sleep(Duration::from_millis(50));
        }

        let mut release_transport = seed_durable_transport(&release_fleet_state_dir);
        release_transport
            .publish_action(&FleetActionRecord {
                action_id: "fleet-op-release-cross-cycle".to_string(),
                emitted_at: Utc::now(),
                action: FleetAction::Release {
                    zone_id: "zone-release-cross-cycle".to_string(),
                    incident_id: "inc-release-cross-cycle".to_string(),
                    reason: Some("operator cleared incident after first poll".to_string()),
                },
            })
            .expect("publish release");
    });

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-release-cross-cycle",
            "--zone",
            "zone-release-cross-cycle",
            "--poll-interval-secs",
            "3",
            "--max-cycles",
            "2",
            "--json",
        ],
        &fleet_state_dir,
    );
    release_publisher
        .join()
        .expect("cross-cycle release publisher should succeed");
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        3_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload");
    let card = registry
        .read(
            "npm:@acme/auth-guard",
            3_100,
            "trace-test-fleet-agent-release-cross-cycle-final",
        )
        .expect("read")
        .expect("trust card");
    assert!(
        !card.active_quarantine,
        "release from a later poll cycle should clear quarantine; agent stdout:\n{}\nagent stderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn fleet_agent_applies_later_deliveries_despite_lower_ids_and_issuer_clock_skew() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(fleet_state.path());
    write_fixture_registry_to(fleet_state.path());
    let first_timestamp = Utc::now();
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-zz-first".to_string(),
            emitted_at: first_timestamp,
            action: FleetAction::Quarantine {
                zone_id: "zone-ordering".to_string(),
                incident_id: "inc-order-first".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "first incident".to_string(),
                quarantine_version: 100,
            },
        })
        .expect("publish first quarantine");

    let publisher_state_dir = fleet_state_dir.clone();
    let publisher = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut transport = seed_durable_transport(&publisher_state_dir);
            let nodes = transport.list_node_statuses().expect("list node statuses");
            if nodes
                .iter()
                .any(|node| node.zone_id == "zone-ordering" && node.node_id == "agent-ordering-1")
            {
                transport
                    .publish_action(&FleetActionRecord {
                        action_id: "fleet-op-aa-second".to_string(),
                        emitted_at: first_timestamp - TimeDelta::hours(1),
                        action: FleetAction::Quarantine {
                            zone_id: "zone-ordering".to_string(),
                            incident_id: "inc-order-second".to_string(),
                            target_id: "npm:@acme/auth-guard".to_string(),
                            target_kind: FleetTargetKind::Extension,
                            reason: "new incident from a slow issuer clock".to_string(),
                            quarantine_version: 1,
                        },
                    })
                    .expect("publish second quarantine");
                return;
            }
            assert!(
                Instant::now() < deadline,
                "fleet agent never completed first poll before second publish"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    });

    let output = run_cli_in_dir_with_fleet_state(
        fleet_state.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-ordering-1",
            "--zone",
            "zone-ordering",
            "--poll-interval-secs",
            "3",
            "--max-cycles",
            "2",
            "--json",
        ],
        &fleet_state_dir,
    );
    publisher
        .join()
        .expect("ordering publisher thread should succeed");
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "expected two poll cycles");

    let first: serde_json::Value = serde_json::from_str(lines[0]).expect("first poll result");
    assert_eq!(first["actions_processed"], 1);
    assert_eq!(first["last_action_id"], "fleet-op-zz-first");

    let second: serde_json::Value = serde_json::from_str(lines[1]).expect("second poll result");
    assert_eq!(second["actions_processed"], 1);
    assert_eq!(second["last_action_id"], "fleet-op-aa-second");
    assert_eq!(second["node_health"], "healthy");
    let nodes = transport.list_node_statuses().expect("nodes");
    let node = nodes
        .iter()
        .find(|node| node.node_id == "agent-ordering-1")
        .expect("agent");
    assert_eq!(
        node.quarantine_version, 100,
        "a larger unrelated counter is not evidence"
    );
    assert_eq!(
        node.applied_actions,
        Some(
            fleet_application_checkpoint(
                &transport.list_actions().expect("actions"),
                "zone-ordering"
            )
            .expect("checkpoint")
        )
    );
}

#[test]
fn fleet_agent_clock_skew_cannot_retire_requarantine_or_preserve_a_released_owner() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    write_fixture_registry_to(project.path());
    let fleet_state_dir = project.path().join("fleet-state");
    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let emitted_at = Utc::now();
    let mut expected_history = Vec::new();
    // Every poll uses a new real agent process. Lower action IDs and older
    // issuer timestamps must not override the coordinator's commit sequence.
    let steps: [(&str, &str, bool, i64, &[&str]); 6] = [
        ("z-original", "reopened", true, 0, &["reopened"]),
        (
            "y-independent",
            "independent",
            true,
            1,
            &["independent", "reopened"],
        ),
        ("x-release", "reopened", false, 2, &["independent"]),
        (
            "b-requarantine",
            "reopened",
            true,
            -3_600,
            &["independent", "reopened"],
        ),
        ("a-release", "reopened", false, -7_200, &["independent"]),
        ("0-final-release", "independent", false, -10_800, &[]),
    ];
    for (index, (id, incident, quarantine, offset, expected_incidents)) in
        steps.into_iter().enumerate()
    {
        let record = FleetActionRecord {
            action_id: id.to_string(),
            emitted_at: emitted_at + TimeDelta::seconds(offset),
            action: if quarantine {
                FleetAction::Quarantine {
                    zone_id: "zone-ordering".to_string(),
                    incident_id: incident.to_string(),
                    target_id: "npm:@acme/auth-guard".to_string(),
                    target_kind: FleetTargetKind::Extension,
                    reason: "clock-skew containment regression".to_string(),
                    quarantine_version: u64::try_from(index + 1).expect("bounded step"),
                }
            } else {
                FleetAction::Release {
                    zone_id: "zone-ordering".to_string(),
                    incident_id: incident.to_string(),
                    reason: Some("release only this incident owner".to_string()),
                }
            },
        };
        {
            let mut publisher = seed_durable_transport(&fleet_state_dir);
            publisher.publish_action(&record).expect("publish step");
            if index == 3 {
                // Retrying the earlier release after re-quarantine must not
                // move that immutable record to the end of the history.
                publisher
                    .publish_action(&expected_history[2])
                    .expect("retry historical release");
            }
        }
        expected_history.push(record);
        let output = run_cli_in_dir_with_fleet_state(
            project.path(),
            &[
                "fleet",
                "agent",
                "--node-id",
                "agent-ordering",
                "--zone",
                "zone-ordering",
                "--once",
                "--json",
            ],
            &fleet_state_dir,
        );
        assert!(
            output.status.success(),
            "agent step {id} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let poll = json_stdout(&output, "clock-skew agent");
        assert_eq!(poll["node_health"], "healthy", "step {id}");
        assert_eq!(poll["last_action_id"], id, "step {id}");

        let mut registry = TrustCardRegistry::load_authoritative_state(
            &registry_path,
            60,
            2_100,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("reload authoritative trust registry");
        let card = registry
            .read("npm:@acme/auth-guard", 2_100, "clock-skew-ownership")
            .expect("read card")
            .expect("tracked extension");
        let expected_sources = expected_incidents
            .iter()
            .map(|incident| QuarantineSource::Fleet {
                zone_id: "zone-ordering".to_string(),
                incident_id: (*incident).to_string(),
            })
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            card.effective_quarantine_sources(),
            expected_sources,
            "step {id}"
        );
        assert_eq!(
            card.active_quarantine,
            !expected_incidents.is_empty(),
            "step {id}"
        );

        let observer = seed_durable_transport(&fleet_state_dir);
        let state = observer
            .read_shared_state()
            .expect("authoritative snapshot");
        assert_eq!(state.actions, expected_history, "step {id}");
        let node = state
            .nodes
            .iter()
            .find(|node| node.node_id == "agent-ordering")
            .expect("agent heartbeat");
        assert_eq!(
            node.applied_actions,
            Some(
                fleet_application_checkpoint(&expected_history, "zone-ordering")
                    .expect("ordered application checkpoint")
            ),
            "step {id}"
        );
        let status_output = run_cli_in_dir_with_fleet_state(
            project.path(),
            &["fleet", "status", "--zone", "zone-ordering", "--json"],
            &fleet_state_dir,
        );
        assert!(status_output.status.success(), "status step {id}");
        let status = json_stdout(&status_output, "clock-skew status");
        assert_eq!(
            status["status"]["active_quarantines"],
            expected_incidents.len(),
            "status and local containment must agree at step {id}"
        );
    }
}

#[test]
fn fleet_agent_retries_missing_targets_in_the_same_process_before_acknowledging() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_durable_transport(&fleet_state_dir);
    transport
        .publish_action(&FleetActionRecord {
            action_id: "quarantine-before-install".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "all".to_string(),
                incident_id: "inc-before-install".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "contain before the extension reaches this node".to_string(),
                quarantine_version: 1,
            },
        })
        .expect("publish pending quarantine");

    let install_root = project.path().to_path_buf();
    let install_fleet = fleet_state_dir.clone();
    let installer = std::thread::spawn(move || {
        let observer = seed_durable_transport(&install_fleet);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let nodes = observer.list_node_statuses().expect("pending heartbeat");
            if let Some(node) = nodes.iter().find(|node| node.node_id == "pending-agent") {
                assert_eq!(node.health, NodeHealth::Degraded);
                assert!(
                    node.applied_actions.is_none(),
                    "observation alone is not application"
                );
                break;
            }
            assert!(
                Instant::now() < deadline,
                "agent never reported the pending target"
            );
            std::thread::sleep(Duration::from_millis(30));
        }

        // Add the target through the real durable registry API, preserving the
        // empty registry's authenticated predecessor instead of replacing it.
        let registry_path = install_root.join(".franken-node/state/trust-card-registry.v1.json");
        let mut registry = TrustCardRegistry::load_authoritative_state(
            &registry_path,
            60,
            3_000,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("load empty registry");
        let mut fixtures = frankenengine_node::supply_chain::trust_card::fixture_registry(3_000)
            .expect("fixture source");
        let card = fixtures
            .read("npm:@acme/auth-guard", 3_000, "fleet-late-install")
            .expect("read fixture")
            .expect("fixture card");
        registry
            .create(
                TrustCardInput {
                    extension: card.extension,
                    publisher: card.publisher,
                    certification_level: card.certification_level,
                    capability_declarations: card.capability_declarations,
                    behavioral_profile: card.behavioral_profile,
                    revocation_status: card.revocation_status,
                    provenance_summary: card.provenance_summary,
                    reputation_score_basis_points: card.reputation_score_basis_points,
                    reputation_trend: card.reputation_trend,
                    active_quarantine: false,
                    dependency_trust_summary: card.dependency_trust_summary,
                    last_verified_timestamp: card.last_verified_timestamp,
                    user_facing_risk_assessment: card.user_facing_risk_assessment,
                    evidence_refs: card
                        .derivation_evidence
                        .expect("fixture evidence")
                        .evidence_refs,
                },
                3_000,
                "fleet-late-install",
            )
            .expect("install trust card");
        registry
            .persist_authoritative_state(&registry_path)
            .expect("persist installed target");
    });

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "pending-agent",
            "--zone",
            "zone-pending",
            "--poll-interval-secs",
            "3",
            "--max-cycles",
            "3",
            "--json",
        ],
        &fleet_state_dir,
    );
    installer.join().expect("target installer");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let polls: Vec<serde_json::Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).expect("poll"))
        .collect();
    assert_eq!(polls.len(), 3);
    assert_eq!(polls[0]["node_health"], "degraded");
    assert_eq!(polls[2]["node_health"], "healthy");
    let nodes = transport.list_node_statuses().expect("final heartbeat");
    let node = nodes
        .iter()
        .find(|node| node.node_id == "pending-agent")
        .expect("agent");
    assert_eq!(
        node.applied_actions,
        Some(
            fleet_application_checkpoint(
                &transport.list_actions().expect("actions"),
                "zone-pending"
            )
            .expect("checkpoint")
        )
    );
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &project
            .path()
            .join(".franken-node/state/trust-card-registry.v1.json"),
        60,
        3_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload target");
    let card = registry
        .read("npm:@acme/auth-guard", 3_100, "fleet-retry-final")
        .expect("read target")
        .expect("target");
    assert!(card.active_quarantine);
    assert_eq!(
        card.trust_card_version, 2,
        "later polls reconcile without rewriting an unchanged restriction"
    );
}

#[test]
fn fleet_agent_cannot_acknowledge_logging_only_policy_updates_or_old_heartbeats() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    write_fixture_registry_to(project.path());
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_durable_transport(&fleet_state_dir);
    let now = Utc::now();
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-policy".to_string(),
            node_id: "policy-agent".to_string(),
            last_seen: now,
            quarantine_version: u64::MAX,
            health: NodeHealth::Healthy,
            native_session_drain: None,
            applied_actions: Some(
                fleet_application_checkpoint(&[], "zone-policy").expect("empty checkpoint"),
            ),
        })
        .expect("old healthy heartbeat");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "policy-needs-content".to_string(),
            emitted_at: now - TimeDelta::seconds(2),
            action: FleetAction::PolicyUpdate {
                zone_id: "all".to_string(),
                policy_version: "not-an-executable-policy".to_string(),
                changed_fields: vec!["security.policy".to_string()],
                artifact: None,
            },
        })
        .expect("publish unsupported policy");
    transport
        .publish_action(&FleetActionRecord {
            action_id: "quarantine-after-unsupported-policy".to_string(),
            emitted_at: now - TimeDelta::seconds(1),
            action: FleetAction::Quarantine {
                zone_id: "zone-policy".to_string(),
                incident_id: "inc-policy-boundary".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "containment proceeds despite an unsupported independent action"
                    .to_string(),
                quarantine_version: 1,
            },
        })
        .expect("publish quarantine");
    let status = run_cli_in_dir_with_fleet_state(
        project.path(),
        &["fleet", "status", "--zone", "zone-policy", "--json"],
        &fleet_state_dir,
    );
    assert!(status.status.success());
    let status = json_stdout(&status, "status before application");
    assert_eq!(
        status["active_incidents"][0]["convergence"]["converged_nodes"],
        0
    );

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "policy-agent",
            "--zone",
            "zone-policy",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let poll = json_stdout(&output, "unsupported policy poll");
    assert_eq!(poll["node_health"], "degraded");
    let nodes = transport
        .list_node_statuses()
        .expect("failed application heartbeat");
    let node = nodes
        .iter()
        .find(|node| node.node_id == "policy-agent")
        .expect("agent");
    assert!(
        node.applied_actions.is_none(),
        "a failed poll must clear its previous application checkpoint"
    );
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &project
            .path()
            .join(".franken-node/state/trust-card-registry.v1.json"),
        60,
        3_100,
        SnapshotSourceContext::TrustedFile,
    )
    .expect("reload registry");
    assert!(
        registry
            .read(
                "npm:@acme/auth-guard",
                3_100,
                "fleet-policy-independent-containment"
            )
            .expect("read target")
            .expect("target")
            .active_quarantine
    );
}

#[test]
#[cfg(feature = "control-plane")]
fn fleet_reconcile_requires_application_for_policy_only_and_revoke_only_snapshots() {
    use frankenengine_node::api::fleet_quarantine::{RevocationScope, RevocationSeverity};

    let actions = [
        FleetAction::PolicyUpdate {
            zone_id: "all".to_string(),
            policy_version: "missing-executable-policy".to_string(),
            changed_fields: vec!["security.policy".to_string()],
            artifact: None,
        },
        FleetAction::Revoke {
            extension_id: "npm:@acme/not-installed".to_string(),
            scope: RevocationScope {
                zone_id: "east".to_string(),
                tenant_id: None,
                severity: RevocationSeverity::Mandatory,
                reason: "mandatory containment awaiting local target".to_string(),
            },
        },
    ];
    for (index, action) in actions.into_iter().enumerate() {
        let project = tempdir().expect("project");
        write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
        write_fixture_registry_to(project.path());
        let fleet_state_dir = project.path().join("fleet-state");
        let mut transport = seed_durable_transport(&fleet_state_dir);
        transport
            .publish_action(&FleetActionRecord {
                action_id: format!("unapplied-only-action-{index}"),
                emitted_at: Utc::now(),
                action,
            })
            .expect("publish unapplied action");
        let agent = run_cli_in_dir_with_fleet_state(
            project.path(),
            &[
                "fleet",
                "agent",
                "--node-id",
                "unapplied-agent",
                "--zone",
                "east",
                "--once",
                "--json",
            ],
            &fleet_state_dir,
        );
        assert!(
            agent.status.success(),
            "{}",
            String::from_utf8_lossy(&agent.stderr)
        );
        assert_eq!(
            json_stdout(&agent, "unapplied action poll")["node_health"],
            "degraded"
        );
        assert!(
            transport.list_node_statuses().expect("failed heartbeat")[0]
                .applied_actions
                .is_none()
        );

        let status = run_cli_in_dir_with_fleet_state(
            project.path(),
            &["fleet", "status", "--json"],
            &fleet_state_dir,
        );
        assert!(status.status.success());
        let status = json_stdout(&status, "non-quarantine application status");
        assert!(
            status["active_incidents"]
                .as_array()
                .expect("incidents")
                .is_empty()
        );
        assert_eq!(status["status"]["active_quarantines"], 0);
        let rollup = &status["status"]["pending_convergences"][0];
        assert_eq!(rollup["converged_nodes"], 0);
        assert_eq!(rollup["total_nodes"], 1);
        assert_eq!(rollup["phase"], "Propagating");

        let (key_path, _) = write_test_signing_key(project.path(), "keys/fleet.key", 63);
        let key_path = key_path.display().to_string();
        let reconcile = run_cli_in_dir_with_fleet_state_and_env(
            project.path(),
            &["fleet", "reconcile", "--json"],
            &fleet_state_dir,
            &[
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    key_path.as_str(),
                ),
                ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
            ],
        );
        assert!(
            !reconcile.status.success(),
            "unapplied non-quarantine action cannot converge"
        );
        let error = json_stdout(&reconcile, "unapplied snapshot reconcile");
        assert!(
            error["error"]
                .as_str()
                .expect("error")
                .contains("convergence timed out")
        );
        assert!(
            error.get("convergence_receipt").is_none(),
            "no signed success receipt"
        );
        assert_eq!(transport.list_actions().expect("retained intent").len(), 1);
    }
}

#[test]
fn fleet_reconcile_native_drain_requires_observations_and_signs_exact_populations() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    write_fixture_registry_to(project.path());
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_durable_transport(&fleet_state_dir);
    transport
        .publish_action(&FleetActionRecord {
            action_id: "native-drain-release".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Release {
                zone_id: "east".to_string(),
                incident_id: "retired-native-drain-incident".to_string(),
                reason: None,
            },
        })
        .expect("retained action");
    let checkpoint =
        fleet_application_checkpoint(&transport.list_actions().expect("actions"), "east")
            .expect("exact action checkpoint");
    for node_id in ["east-a", "east-b"] {
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: "east".to_string(),
                node_id: node_id.to_string(),
                last_seen: Utc::now(),
                quarantine_version: 0,
                health: NodeHealth::Healthy,
                applied_actions: Some(checkpoint.clone()),
                native_session_drain: None,
            })
            .expect("legacy application acknowledgement");
    }
    let (key_path, key) = write_test_signing_key(project.path(), "keys/fleet.key", 65);
    let key_path = key_path.display().to_string();
    let reconcile = |require_native_drain: bool, timeout: &str| {
        let args = if require_native_drain {
            vec!["fleet", "reconcile", "--require-native-drain", "--json"]
        } else {
            vec!["fleet", "reconcile", "--json"]
        };
        run_cli_in_dir_with_fleet_state_and_env(
            project.path(),
            &args,
            &fleet_state_dir,
            &[
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    key_path.as_str(),
                ),
                ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", timeout),
            ],
        )
    };

    let ordinary = reconcile(false, "30");
    assert!(ordinary.status.success(), "{ordinary:?}");
    let ordinary = json_stdout(&ordinary, "ordinary application convergence");
    assert_eq!(
        ordinary["convergence_receipt"]["schema_version"],
        "franken-node/fleet-convergence-receipt/v1"
    );
    assert!(
        ordinary["convergence_receipt"]
            .get("native_session_drain")
            .is_none()
    );
    assert_convergence_receipt_signature_round_trips(&ordinary["convergence_receipt"], &key);

    let missing = reconcile(true, "1");
    assert!(
        !missing.status.success(),
        "legacy acknowledgements cannot drain sessions"
    );
    let missing = json_stdout(&missing, "missing native drain");
    assert!(
        missing["error"]
            .as_str()
            .expect("native drain refusal")
            .contains("fresh completed native-session drain observations are required")
    );
    assert!(missing.get("convergence_receipt").is_none());

    // These file-transport heartbeats are claimed local observations. The
    // receipt must preserve their exact populations without certifying remote
    // quiescence or upgrading the file store's authentication boundary.
    for indeterminate in [false, true] {
        for (index, node_id) in ["east-a", "east-b"].into_iter().enumerate() {
            let blocked = index == 1;
            transport
                .upsert_node_status(&NodeStatus {
                    zone_id: "east".to_string(),
                    node_id: node_id.to_string(),
                    last_seen: Utc::now(),
                    quarantine_version: 0,
                    health: if blocked {
                        NodeHealth::Degraded
                    } else {
                        NodeHealth::Healthy
                    },
                    applied_actions: (!blocked).then(|| checkpoint.clone()),
                    native_session_drain: Some(NativeSessionDrainCheckpoint {
                        applied_actions: checkpoint.clone(),
                        session_set_sha256: if blocked {
                            "b".repeat(64)
                        } else {
                            "a".repeat(64)
                        },
                        admitted_sessions: 2,
                        terminal_sessions: if blocked { 1 } else { 2 },
                        pending_sessions: u64::from(blocked && !indeterminate),
                        indeterminate_sessions: u64::from(blocked && indeterminate),
                        fence_held: blocked,
                        supervisor_attestation: None,
                    }),
                })
                .expect("well-formed incomplete population");
        }
        let blocked = reconcile(true, "1");
        assert!(
            !blocked.status.success(),
            "unresolved native population converged"
        );
        let blocked = json_stdout(&blocked, "unresolved native drain");
        assert!(blocked.get("convergence_receipt").is_none());
    }

    for (index, node_id) in ["east-a", "east-b"].into_iter().enumerate() {
        let population = 2 + index as u64;
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: "east".to_string(),
                node_id: node_id.to_string(),
                last_seen: Utc::now(),
                quarantine_version: 0,
                health: NodeHealth::Healthy,
                applied_actions: Some(checkpoint.clone()),
                native_session_drain: Some(NativeSessionDrainCheckpoint {
                    applied_actions: checkpoint.clone(),
                    session_set_sha256: if index == 0 {
                        "a".repeat(64)
                    } else {
                        "b".repeat(64)
                    },
                    admitted_sessions: population,
                    terminal_sessions: population,
                    pending_sessions: 0,
                    indeterminate_sessions: 0,
                    fence_held: false,
                    supervisor_attestation: None,
                }),
            })
            .expect("fresh completed population");
    }
    let complete = reconcile(true, "30");
    assert!(complete.status.success(), "{complete:?}");
    let complete = json_stdout(&complete, "completed native drain");
    let receipt = &complete["convergence_receipt"];
    assert_eq!(
        receipt["schema_version"],
        "franken-node/fleet-convergence-receipt/v2"
    );
    assert_eq!(receipt["verdict"], "converged");
    let evidence = &receipt["native_session_drain"];
    assert_eq!(evidence["scope"], "local_supervisor_drain_observations");
    assert_eq!(evidence["transport"], "file");
    assert_eq!(evidence["state_dir"], fleet_state_dir.display().to_string());
    assert!(evidence.get("control_plane_url").is_none());
    assert_eq!(evidence["complete"], true);
    assert_eq!(evidence["fleet_quiescence_certified"], false);
    assert_eq!(evidence["action_count"], 1);
    assert_eq!(
        evidence["stale_after"],
        serde_json::json!({"secs": 30, "nanos": 0})
    );
    assert_eq!(evidence["uncovered_zones"], serde_json::json!([]));
    let nodes = evidence["nodes"]
        .as_array()
        .expect("retained node evidence");
    assert_eq!(nodes.len(), 2);
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(
            node["node_id"],
            if index == 0 { "east-a" } else { "east-b" }
        );
        assert_eq!(node["zone_id"], "east");
        assert_eq!(node["ready"], true);
        assert_eq!(node["reason"], "ready");
        assert_eq!(
            node["expected_actions"],
            serde_json::to_value(&checkpoint).expect("checkpoint JSON")
        );
        assert_eq!(
            node["native_session_drain"]["admitted_sessions"],
            2 + index as u64
        );
        assert_eq!(
            node["native_session_drain"]["terminal_sessions"],
            2 + index as u64
        );
        assert_eq!(
            node["native_session_drain"]["session_set_sha256"],
            if index == 0 {
                "a".repeat(64)
            } else {
                "b".repeat(64)
            }
        );
    }
    assert_convergence_receipt_signature_round_trips(receipt, &key);

    let signature = hex::decode(
        receipt["signature"]["signature_hex"]
            .as_str()
            .expect("signature"),
    )
    .expect("signature bytes");
    for tamper_population in [true, false] {
        let mut tampered = receipt.clone();
        tampered
            .as_object_mut()
            .expect("receipt")
            .remove("signature");
        if tamper_population {
            tampered["native_session_drain"]["nodes"][0]["native_session_drain"]["session_set_sha256"] =
                serde_json::json!("c".repeat(64));
        } else {
            tampered["native_session_drain"]["state_dir"] =
                serde_json::json!("/different/fleet-store");
        }
        let canonical = canonical_fleet_convergence_receipt_payload(&tampered)
            .expect("canonical tampered receipt");
        assert!(
            frankenengine_verifier_sdk::bundle::verify_ed25519_signature(
                &key.verifying_key(),
                &canonical,
                &signature,
            )
            .is_err(),
            "changing a signed population or its store must invalidate the receipt"
        );
    }
}

#[test]
fn fleet_reconcile_requires_target_zone_coverage_and_counts_relevant_nodes_once() {
    for include_global in [false, true] {
        let project = tempdir().expect("project");
        write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
        write_fixture_registry_to(project.path());
        let fleet_state_dir = project.path().join("fleet-state");
        let mut transport = seed_durable_transport(&fleet_state_dir);
        for zone in if include_global {
            vec!["east", "all"]
        } else {
            vec!["east"]
        } {
            transport
                .publish_action(&FleetActionRecord {
                    action_id: format!("release-only-{zone}"),
                    emitted_at: Utc::now(),
                    action: FleetAction::Release {
                        zone_id: zone.to_string(),
                        incident_id: format!("retired-{zone}"),
                        reason: None,
                    },
                })
                .expect("retained release history");
        }
        let actions = transport.list_actions().expect("actions");
        transport
            .upsert_node_status(&NodeStatus {
                zone_id: "west".to_string(),
                node_id: "west-agent".to_string(),
                last_seen: Utc::now(),
                quarantine_version: u64::MAX,
                health: NodeHealth::Healthy,
                native_session_drain: None,
                applied_actions: Some(
                    fleet_application_checkpoint(&actions, "west").expect("west checkpoint"),
                ),
            })
            .expect("west heartbeat without east coverage");
        let status = run_cli_in_dir_with_fleet_state(
            project.path(),
            &["fleet", "status", "--json"],
            &fleet_state_dir,
        );
        assert!(status.status.success());
        let status = json_stdout(&status, "missing target zone status");
        let rollup = &status["status"]["pending_convergences"][0];
        assert_eq!(rollup["phase"], "Pending");
        assert_eq!(rollup["progress_pct"], 0);
        assert_eq!(rollup["total_nodes"], if include_global { 1 } else { 0 });

        let (key_path, key) = write_test_signing_key(project.path(), "keys/fleet.key", 64);
        let key_path = key_path.display().to_string();
        let missing = run_cli_in_dir_with_fleet_state_and_env(
            project.path(),
            &["fleet", "reconcile", "--json"],
            &fleet_state_dir,
            &[
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    key_path.as_str(),
                ),
                ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
            ],
        );
        assert!(
            !missing.status.success(),
            "west cannot acknowledge east's action scope"
        );
        assert!(
            json_stdout(&missing, "missing zone reconcile")["error"]
                .as_str()
                .expect("error")
                .contains("convergence timed out")
        );

        for zone in if include_global {
            vec!["east", "west"]
        } else {
            vec!["east"]
        } {
            let node_id = format!("{zone}-agent");
            let agent_dir = project.path().join(format!("agent-{zone}"));
            std::fs::create_dir_all(&agent_dir).expect("agent zone workspace");
            write_fail_closed_cli_config_for_fixture_trust_cards(&agent_dir);
            write_fixture_registry_to(&agent_dir);
            let agent = run_cli_in_dir_with_fleet_state(
                &agent_dir,
                &[
                    "fleet",
                    "agent",
                    "--node-id",
                    &node_id,
                    "--zone",
                    zone,
                    "--once",
                    "--json",
                ],
                &fleet_state_dir,
            );
            assert!(
                agent.status.success(),
                "stdout={} stderr={}",
                String::from_utf8_lossy(&agent.stdout),
                String::from_utf8_lossy(&agent.stderr)
            );
            assert_eq!(
                json_stdout(&agent, "release-only application")["node_health"],
                "healthy"
            );
        }
        if !include_global {
            transport
                .upsert_node_status(&NodeStatus {
                    zone_id: "west".to_string(),
                    node_id: "west-agent".to_string(),
                    last_seen: Utc::now(),
                    quarantine_version: 0,
                    health: NodeHealth::Degraded,
                    applied_actions: None,
                    native_session_drain: None,
                })
                .expect("unrelated degraded node");
        }
        let complete = run_cli_in_dir_with_fleet_state_and_env(
            project.path(),
            &["fleet", "reconcile", "--json"],
            &fleet_state_dir,
            &[
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    key_path.as_str(),
                ),
                ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "5"),
            ],
        );
        assert!(
            complete.status.success(),
            "{}",
            String::from_utf8_lossy(&complete.stderr)
        );
        let payload = json_stdout(&complete, "applied release-only reconcile");
        let rollup = &payload["action"]["convergence"];
        let expected_nodes = if include_global { 2 } else { 1 };
        assert_eq!(rollup["converged_nodes"], expected_nodes);
        assert_eq!(rollup["total_nodes"], expected_nodes);
        assert_eq!(rollup["phase"], "Converged");
        assert_eq!(rollup, &payload["convergence_receipt"]["convergence"]);
        assert_eq!(rollup, &payload["status"]["pending_convergences"][0]);
        assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &key);

        #[cfg(feature = "engine")]
        {
            let native = run_cli_in_dir_with_fleet_state_and_env(
                project.path(),
                &["fleet", "reconcile", "--require-native-drain", "--json"],
                &fleet_state_dir,
                &[
                    (
                        "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                        key_path.as_str(),
                    ),
                    ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "30"),
                ],
            );
            assert!(native.status.success(), "{native:?}");
            let native = json_stdout(&native, "real agent native-drain reconciliation");
            let receipt = &native["convergence_receipt"];
            assert_eq!(
                receipt["schema_version"],
                "franken-node/fleet-convergence-receipt/v2"
            );
            let evidence = &receipt["native_session_drain"];
            assert_eq!(evidence["complete"], true);
            assert_eq!(evidence["fleet_quiescence_certified"], false);
            assert_eq!(
                evidence["nodes"].as_array().expect("nodes").len(),
                expected_nodes
            );
            for node in evidence["nodes"].as_array().expect("nodes") {
                assert_eq!(node["native_session_drain"]["admitted_sessions"], 0);
                assert_eq!(node["native_session_drain"]["pending_sessions"], 0);
                assert_eq!(node["native_session_drain"]["indeterminate_sessions"], 0);
                assert_eq!(node["native_session_drain"]["fence_held"], false);
            }
            assert_convergence_receipt_signature_round_trips(receipt, &key);
        }
    }
}

#[test]
fn fleet_release_requires_zone_for_ambiguous_incidents_and_preserves_other_zones() {
    let project = tempdir().expect("project");
    write_fail_closed_cli_config(project.path());
    let fleet_state_dir = project.path().join("fleet-state");
    let mut transport = seed_durable_transport(&fleet_state_dir);
    let now = Utc::now();
    for zone in ["east", "west"] {
        transport
            .publish_action(&FleetActionRecord {
                action_id: format!("zone-quarantine-{zone}"),
                emitted_at: now,
                action: FleetAction::Quarantine {
                    zone_id: zone.to_string(),
                    incident_id: "shared-incident-id".to_string(),
                    target_id: "npm:@acme/auth-guard".to_string(),
                    target_kind: FleetTargetKind::Extension,
                    reason: "separate zone incident".to_string(),
                    quarantine_version: 1,
                },
            })
            .expect("publish scoped incident");
    }
    let ambiguous = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "release",
            "--incident",
            "shared-incident-id",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(!ambiguous.status.success());
    assert!(
        json_stdout(&ambiguous, "ambiguous release")["error"]
            .as_str()
            .expect("error")
            .contains("--zone")
    );
    assert_eq!(
        transport
            .list_actions()
            .expect("no ambiguous publication")
            .len(),
        2
    );

    let (key_path, _) = write_test_signing_key(project.path(), "keys/zone-release.key", 61);
    let key_path = key_path.display().to_string();
    let selected = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &[
            "fleet",
            "release",
            "--incident",
            "shared-incident-id",
            "--zone",
            "east",
            "--json",
        ],
        &fleet_state_dir,
        &[
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                key_path.as_str(),
            ),
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
        ],
    );
    assert!(
        !selected.status.success(),
        "no registered agents cannot establish convergence"
    );
    assert!(
        json_stdout(&selected, "pending scoped release")["error"]
            .as_str()
            .expect("error")
            .contains("convergence timed out")
    );
    let actions = transport.list_actions().expect("selected publication");
    assert_eq!(actions.len(), 3);
    assert!(
        matches!(&actions[2].action, FleetAction::Release { zone_id, incident_id, .. }
        if zone_id == "east" && incident_id == "shared-incident-id")
    );
    let status = run_cli_in_dir_with_fleet_state(
        project.path(),
        &["fleet", "status", "--json"],
        &fleet_state_dir,
    );
    assert!(status.status.success());
    let status = json_stdout(&status, "remaining west incident");
    let active = status["active_incidents"].as_array().expect("incidents");
    assert_eq!(
        active.len(),
        1,
        "east's release must not retire west's incident"
    );
    assert_eq!(active[0]["zone_id"], "west");
    assert_eq!(active[0]["convergence"]["phase"], "Pending");
}

#[test]
fn fleet_release_preserves_same_id_containment_in_independent_global_and_local_scopes() {
    for (released_zone, remaining_zone) in [("east", "all"), ("all", "east")] {
        let project = tempdir().expect("project");
        write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
        write_fixture_registry_to(project.path());
        let fleet_state_dir = project.path().join("fleet-state");
        let mut transport = seed_durable_transport(&fleet_state_dir);
        for zone in ["all", "east"] {
            transport
                .publish_action(&FleetActionRecord {
                    action_id: format!("overlap-quarantine-{zone}"),
                    emitted_at: Utc::now(),
                    action: FleetAction::Quarantine {
                        zone_id: zone.to_string(),
                        incident_id: "shared-scope-id".to_string(),
                        target_id: "npm:@acme/auth-guard".to_string(),
                        target_kind: FleetTargetKind::Extension,
                        reason: "independently scoped containment".to_string(),
                        quarantine_version: 1,
                    },
                })
                .expect("publish scoped quarantine");
        }
        let (signing_key_path, _) = write_test_signing_key(project.path(), "keys/fleet.key", 62);
        let signing_key_path = signing_key_path.display().to_string();
        let agent = run_release_agent(
            project.path(),
            &fleet_state_dir,
            "east",
            released_zone,
            "shared-scope-id",
        );
        let output = run_cli_in_dir_with_fleet_state_and_env(
            project.path(),
            &[
                "fleet",
                "release",
                "--incident",
                "shared-scope-id",
                "--zone",
                released_zone,
                "--json",
            ],
            &fleet_state_dir,
            &[
                (
                    "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                    signing_key_path.as_str(),
                ),
                ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "5"),
            ],
        );
        agent.join().expect("scoped release agent");
        assert!(
            output.status.success(),
            "release {released_zone}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let payload = json_stdout(&output, "independent scope release");
        assert_eq!(payload["action"]["convergence"]["converged_nodes"], 1);
        let active = payload["active_incidents"]
            .as_array()
            .expect("active incidents");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0]["zone_id"], remaining_zone);
        assert_eq!(active[0]["incident_id"], "shared-scope-id");
        assert_eq!(active[0]["convergence"]["phase"], "Converged");
        let node = transport
            .list_node_statuses()
            .expect("agent checkpoint")
            .remove(0);
        assert_eq!(
            node.applied_actions,
            Some(
                fleet_application_checkpoint(
                    &transport.list_actions().expect("retained actions"),
                    "east",
                )
                .expect("complete scope checkpoint")
            )
        );
        let mut registry = TrustCardRegistry::load_authoritative_state(
            &project
                .path()
                .join(".franken-node/state/trust-card-registry.v1.json"),
            60,
            3_100,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("reload registry");
        let card = registry
            .read("npm:@acme/auth-guard", 3_100, "scope-release-replay")
            .expect("read target")
            .expect("target card");
        assert!(
            card.active_quarantine,
            "release {released_zone} must preserve {remaining_zone}"
        );
        assert_eq!(
            card.trust_card_version, 4,
            "the signed history records two independent owners and one source release"
        );
        assert_eq!(
            card.quarantine_sources,
            std::collections::BTreeSet::from([QuarantineSource::Fleet {
                zone_id: remaining_zone.to_string(),
                incident_id: "shared-scope-id".to_string(),
            }])
        );
        let replay = run_cli_in_dir_with_fleet_state(
            project.path(),
            &[
                "fleet",
                "agent",
                "--node-id",
                "release-agent",
                "--zone",
                "east",
                "--once",
                "--json",
            ],
            &fleet_state_dir,
        );
        assert!(replay.status.success());
        let mut replayed = TrustCardRegistry::load_authoritative_state(
            &project
                .path()
                .join(".franken-node/state/trust-card-registry.v1.json"),
            60,
            3_101,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("reload replayed registry");
        assert_eq!(
            replayed
                .read("npm:@acme/auth-guard", 3_102, "verify-replay")
                .unwrap()
                .unwrap()
                .card_hash,
            card.card_hash,
            "replay must not rewrite an unchanged ownership decision"
        );
    }
}

#[test]
fn fleet_release_preserves_local_quarantine_created_before_or_after_fleet_application() {
    for local_first in [true, false] {
        let project = tempdir().expect("project");
        let fleet_state = project.path().join("fleet-state");
        let mut transport = seed_transport(&fleet_state);
        write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
        write_fixture_registry_to(project.path());
        let registry_path = project
            .path()
            .join(".franken-node/state/trust-card-registry.v1.json");
        let add_local = || {
            let mut registry = TrustCardRegistry::load_authoritative_state(
                &registry_path,
                60,
                2_000,
                SnapshotSourceContext::TrustedFile,
            )
            .expect("load local registry");
            registry
                .update(
                    "npm:@acme/auth-guard",
                    TrustCardMutation {
                        certification_level: None,
                        revocation_status: None,
                        active_quarantine: Some(true),
                        reputation_score_basis_points: None,
                        reputation_trend: None,
                        user_facing_risk_assessment: None,
                        last_verified_timestamp: None,
                        evidence_refs: None,
                    },
                    2_001,
                    "local-operator",
                )
                .expect("local containment");
            registry
                .persist_authoritative_state(&registry_path)
                .expect("persist local decision");
        };
        if local_first {
            add_local();
        }
        let emitted_at = Utc::now();
        transport
            .publish_action(&FleetActionRecord {
                action_id: "fleet-owner-quarantine".to_string(),
                emitted_at,
                action: FleetAction::Quarantine {
                    zone_id: "east".to_string(),
                    incident_id: "supply-chain-incident".to_string(),
                    target_id: "npm:@acme/auth-guard".to_string(),
                    target_kind: FleetTargetKind::Extension,
                    reason: "confirmed containment".to_string(),
                    quarantine_version: 1,
                },
            })
            .expect("publish quarantine");
        let agent_args = [
            "fleet",
            "agent",
            "--node-id",
            "owner-node",
            "--zone",
            "east",
            "--once",
            "--json",
        ];
        let first = run_cli_in_dir_with_fleet_state(project.path(), &agent_args, &fleet_state);
        assert!(
            first.status.success(),
            "{}",
            String::from_utf8_lossy(&first.stderr)
        );
        if !local_first {
            add_local();
        }
        transport
            .publish_action(&FleetActionRecord {
                action_id: "fleet-owner-release".to_string(),
                emitted_at: emitted_at + TimeDelta::seconds(1),
                action: FleetAction::Release {
                    zone_id: "east".to_string(),
                    incident_id: "supply-chain-incident".to_string(),
                    reason: Some("fleet investigation completed".to_string()),
                },
            })
            .expect("publish release");
        // Separate process: the release must use persisted signed ownership.
        let second = run_cli_in_dir_with_fleet_state(project.path(), &agent_args, &fleet_state);
        assert!(
            second.status.success(),
            "{}",
            String::from_utf8_lossy(&second.stderr)
        );
        let mut registry = TrustCardRegistry::load_authoritative_state(
            &registry_path,
            60,
            2_010,
            SnapshotSourceContext::TrustedFile,
        )
        .expect("reload final state");
        let card = registry
            .read("npm:@acme/auth-guard", 2_011, "verify")
            .unwrap()
            .unwrap();
        assert!(
            card.active_quarantine,
            "local decision lost (local_first={local_first})"
        );
        assert_eq!(
            card.quarantine_sources,
            std::collections::BTreeSet::from([QuarantineSource::Local])
        );
        let nodes = transport.list_node_statuses().expect("list nodes");
        let node = nodes
            .iter()
            .find(|node| node.node_id == "owner-node")
            .expect("heartbeat");
        assert_eq!(node.health, NodeHealth::Healthy);
        assert!(
            node.applied_actions.is_some(),
            "independent local quarantine does not prevent fleet application acknowledgement"
        );
    }
}

#[test]
fn fleet_release_uses_signed_ownership_when_original_target_action_is_no_longer_retained() {
    let project = tempdir().expect("project");
    let fleet_state = project.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());
    write_fixture_registry_to(project.path());
    let registry_path = project
        .path()
        .join(".franken-node/state/trust-card-registry.v1.json");
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_000,
        SnapshotSourceContext::TrustedFile,
    )
    .unwrap();
    registry
        .set_quarantine_source(
            "npm:@acme/auth-guard",
            QuarantineSource::Fleet {
                zone_id: "east".to_string(),
                incident_id: "compacted-incident".to_string(),
            },
            true,
            2_001,
            "prior-application",
        )
        .unwrap();
    registry
        .persist_authoritative_state(&registry_path)
        .unwrap();
    transport
        .publish_action(&FleetActionRecord {
            action_id: "release-without-original-target".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Release {
                zone_id: "east".to_string(),
                incident_id: "compacted-incident".to_string(),
                reason: Some("completed remediation".to_string()),
            },
        })
        .unwrap();
    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "recovered-node",
            "--zone",
            "east",
            "--once",
            "--json",
        ],
        &fleet_state,
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut registry = TrustCardRegistry::load_authoritative_state(
        &registry_path,
        60,
        2_002,
        SnapshotSourceContext::TrustedFile,
    )
    .unwrap();
    let card = registry
        .read("npm:@acme/auth-guard", 2_003, "verify")
        .unwrap()
        .unwrap();
    assert!(!card.active_quarantine);
    assert!(card.quarantine_sources.is_empty());
}

#[test]
fn fleet_agent_uses_config_defaults_for_node_id_and_poll_interval() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    std::fs::write(
        project.path().join("franken_node.toml"),
        "profile = \"balanced\"\n\n[trust]\nregistry_signing_key = \"ZnJhbmtlbi1ub2RlLXRydXN0LWNhcmQtcmVnaXN0cnkta2V5LXYx\"\n\n[security]\nauthorized_api_keys = [\"test-api-key\"]\n\n[fleet]\nnode_id = \"config-node-1\"\npoll_interval_seconds = 9\n",
    )
    .expect("write config");

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--zone",
            "zone-config",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let poll: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet agent json output");
    assert_eq!(poll["schema_version"], "franken-node/fleet-agent-cli/v1");
    assert_eq!(poll["transport"], "file");
    assert_eq!(poll["live_control_plane"], false);
    assert_eq!(poll["node_id"], "config-node-1");
    assert_eq!(poll["configured_poll_interval_secs"], 9);
}

#[cfg(unix)]
#[test]
fn fleet_agent_handles_sigterm_gracefully() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_fail_closed_cli_config_for_fixture_trust_cards(project.path());

    let mut child = spawn_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-signal-1",
            "--zone",
            "zone-signal",
            "--poll-interval-secs",
            "30",
        ],
        &fleet_state_dir,
    );
    let readiness_deadline = Instant::now() + Duration::from_secs(15);
    let agent_status = loop {
        let readiness_transport = seed_durable_transport(&fleet_state_dir);
        if let Some(status) = readiness_transport
            .list_node_statuses()
            .expect("list readiness node statuses")
            .into_iter()
            .find(|node| node.node_id == "agent-signal-1")
        {
            break status;
        }
        let early_exit = child.try_wait().expect("poll child status");
        assert!(
            early_exit.is_none(),
            "fleet agent exited before readiness marker: {early_exit:?}"
        );
        assert!(
            Instant::now() < readiness_deadline,
            "fleet agent did not write readiness heartbeat before SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(agent_status.health, NodeHealth::Healthy);
    let signal_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("send sigterm");
    assert!(signal_status.success(), "kill -TERM should succeed");

    let started = Instant::now();
    let output = child.wait_with_output().expect("wait for child");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "agent should exit quickly after SIGTERM"
    );
    assert!(
        output.status.success(),
        "fleet agent should exit successfully after SIGTERM: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("shutdown requested"),
        "expected graceful shutdown log, got: {stderr}"
    );
}

#[test]
fn fleet_agent_rejects_invalid_node_id() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    seed_transport(&fleet_state_dir);

    let output = run_cli_with_fleet_state(
        &[
            "fleet",
            "agent",
            "--node-id",
            "",
            "--zone",
            "zone-1",
            "--poll-interval-secs",
            "1",
            "--max-cycles",
            "1",
        ],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet agent should fail with empty node_id"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid node_id"),
        "expected invalid node_id error, got: {stderr}"
    );
}

#[test]
fn fleet_agent_json_fails_closed_when_zone_missing() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    seed_transport(&fleet_state_dir);

    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &[
            "fleet",
            "agent",
            "--json",
            "--node-id",
            "node-7",
            "--max-cycles",
            "1",
        ],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet agent --json should fail when --zone is omitted"
    );
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("fleet agent --json missing --zone must be JSON, not a clap usage dump");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.agent");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--zone"),
        "missing --zone --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `fleet agent` requires --zone"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_agent_json_rejects_invalid_node_id_without_human_error() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let fleet_state_dir = workspace.path().join("fleet-state");
    seed_transport(&fleet_state_dir);

    let output = run_cli_in_dir_with_fleet_state(
        workspace.path(),
        &[
            "fleet",
            "agent",
            "--json",
            "--node-id",
            "",
            "--zone",
            "zone-1",
            "--poll-interval-secs",
            "1",
            "--max-cycles",
            "1",
        ],
        &fleet_state_dir,
    );
    assert!(
        !output.status.success(),
        "fleet agent --json should fail with empty node_id"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet agent --json invalid node_id");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.agent");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("invalid node_id"),
        "invalid node_id --json must name the rejected id: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Error: invalid node_id"),
        "--json must not append a second human Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_agent_routes_balanced_profile_from_config_file() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_profile_routing_config(project.path());

    let output = run_cli_in_dir_with_fleet_state(
        project.path(),
        &[
            "fleet",
            "agent",
            "--zone",
            "zone-profile",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet agent json output");
    assert_eq!(payload["node_id"], "balanced-profile-node");
    assert_eq!(payload["zone_id"], "zone-profile");
    assert_eq!(payload["configured_poll_interval_secs"], 5);
}

#[test]
fn fleet_agent_routes_strict_profile_from_env_override() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_profile_routing_config(project.path());

    let output = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &[
            "fleet",
            "agent",
            "--zone",
            "zone-profile",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
        &[("FRANKEN_NODE_PROFILE", "strict")],
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet agent json output");
    assert_eq!(payload["node_id"], "strict-profile-node");
    assert_eq!(payload["zone_id"], "zone-profile");
    assert_eq!(payload["configured_poll_interval_secs"], 3);
}

#[test]
fn fleet_agent_routes_legacy_risky_profile_from_env_override() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_profile_routing_config(project.path());

    let output = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &[
            "fleet",
            "agent",
            "--zone",
            "zone-profile",
            "--once",
            "--json",
        ],
        &fleet_state_dir,
        &[("FRANKEN_NODE_PROFILE", "legacy-risky")],
    );
    assert!(
        output.status.success(),
        "fleet agent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet agent json output");
    assert_eq!(payload["node_id"], "legacy-profile-node");
    assert_eq!(payload["zone_id"], "zone-profile");
    assert_eq!(payload["configured_poll_interval_secs"], 7);
}

#[test]
fn fleet_status_json_output_shape_is_stable() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    seed_fleet_quarantine(&mut transport, "zone-json", "inc-json-shape", 2);

    let output = run_cli_with_fleet_state(
        &["fleet", "status", "--zone", "zone-json", "--json"],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet status --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet status json");
    assert!(payload["status"].is_object());
    assert!(payload["state"].is_object());
    assert!(payload["state_dir"].is_string());
    assert!(payload["stale_nodes"].is_array());
    assert!(payload["active_incidents"].is_array());
    assert!(payload["convergence_timeout_seconds"].is_u64());
    assert_eq!(
        payload["schema_version"],
        "franken-node/fleet-status-cli/v1"
    );
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    assert_eq!(payload["activated_source"], "file_transport_not_live");
    assert_eq!(payload["status"]["activated"], false);
    assert_eq!(payload["status"]["zone_id"], "zone-json");
    assert_eq!(payload["status"]["active_quarantines"], 1);
}

#[test]
fn fleet_status_human_output_shape_is_stable() {
    let output = run_cli(&["fleet", "status", "--zone", "zone-human", "--verbose"]);
    assert!(
        output.status.success(),
        "fleet status failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines = stdout.lines().collect::<Vec<_>>();
    assert_eq!(lines[0], "fleet status: zone=zone-human");
    assert_eq!(
        lines[1],
        "  transport=file live_control_plane=false activated_source=file_transport_not_live"
    );
    assert_eq!(lines[2], "  activated=false");
    assert_eq!(lines[3], "  quarantines=0 revocations=0");
    assert_eq!(lines[4], "  healthy_nodes=0/0");
    assert_eq!(lines[5], "  pending_convergences=0");
}

#[test]
fn fleet_describe_json_reports_node_state_and_zone_context() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();
    seed_fleet_quarantine(&mut transport, "zone-describe", "inc-describe", 3);
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-describe".to_string(),
            node_id: "node-describe".to_string(),
            last_seen: now,
            quarantine_version: 3,
            health: NodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("write described node");

    let output = run_cli_with_fleet_state(
        &["fleet", "describe", "node-describe", "--json"],
        &fleet_state_dir,
    );
    assert!(
        output.status.success(),
        "fleet describe --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet describe json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/fleet-describe-cli/v1"
    );
    assert_eq!(payload["transport"], "file");
    assert_eq!(payload["live_control_plane"], false);
    assert_eq!(payload["activated_source"], "file_transport_not_live");
    assert_eq!(payload["zone_status"]["activated"], false);
    assert_eq!(payload["node"]["node_id"], "node-describe");
    assert_eq!(payload["node"]["zone_id"], "zone-describe");
    assert_eq!(payload["node"]["health"], "healthy");
    assert_eq!(payload["stale"], false);
    assert_eq!(payload["zone_status"]["zone_id"], "zone-describe");
    assert_eq!(payload["zone_status"]["active_quarantines"], 1);
    assert_eq!(
        payload["zone_active_incidents"][0]["incident_id"],
        "inc-describe"
    );
}

#[test]
fn ops_health_check_json_reports_local_state_and_build_metadata() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let evidence_path = workspace
        .path()
        .join(".franken-node/state/incidents/INC-OPS-001/evidence.v1.json");
    std::fs::create_dir_all(
        evidence_path
            .parent()
            .expect("incident evidence path should have parent"),
    )
    .expect("create incident evidence directory");
    std::fs::write(&evidence_path, "{\"schema_version\":\"fixture\"}\n")
        .expect("write incident evidence");

    let expected_flush_timestamp = chrono::DateTime::<Utc>::from(
        std::fs::metadata(&evidence_path)
            .expect("incident evidence metadata")
            .modified()
            .expect("incident evidence mtime"),
    )
    .to_rfc3339();

    let output = run_cli_in_dir_with_env(workspace.path(), &["ops", "health-check", "--json"], &[]);
    assert!(
        output.status.success(),
        "ops health-check --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("ops health-check json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/ops-health-check-cli/v1"
    );
    assert_eq!(payload["command"], "ops.health-check");
    assert!(payload["uptime_seconds"].as_u64().is_some());
    assert_eq!(payload["uptime_source"], "this_cli_process");
    assert_eq!(payload["active_session_count"], 0);
    assert_eq!(payload["session_count_source"], "persisted_session_files");
    assert_eq!(
        payload["last_successful_evidence_ledger_flush_timestamp"],
        expected_flush_timestamp
    );
    assert_eq!(payload["build_version"], env!("CARGO_PKG_VERSION"));
    assert_ne!(payload["git_sha"], "unknown");
    assert_eq!(payload["pass"], true);
    assert_eq!(
        payload["pass_source"],
        "compiled_git_sha_and_local_ledger_file"
    );
}

#[test]
fn ops_health_check_json_counts_persisted_sessions_under_workspace_root() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());
    let sessions = workspace.path().join(".franken-node/state/sessions");
    std::fs::create_dir_all(&sessions).expect("create sessions dir");
    std::fs::write(sessions.join("sess-1"), "ok").expect("write session file");
    std::fs::write(sessions.join("sess-2"), "ok").expect("write session file");

    let output = run_cli_in_dir_with_env(workspace.path(), &["ops", "health-check", "--json"], &[]);
    assert!(
        output.status.success(),
        "ops health-check --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("ops health-check json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/ops-health-check-cli/v1"
    );
    assert_eq!(payload["command"], "ops.health-check");
    assert_eq!(payload["active_session_count"], 2);
    assert_eq!(payload["session_count_source"], "persisted_session_files");
}

#[test]
fn ops_metrics_json_emits_health_snapshot_instead_of_prometheus_text() {
    let workspace = tempdir().expect("tempdir");
    write_fail_closed_cli_config(workspace.path());

    let prometheus = run_cli_in_dir_with_env(workspace.path(), &["ops", "metrics"], &[]);
    assert!(
        prometheus.status.success(),
        "ops metrics failed: {}",
        String::from_utf8_lossy(&prometheus.stderr)
    );
    let prometheus_stdout = String::from_utf8_lossy(&prometheus.stdout);
    assert!(
        prometheus_stdout.contains("franken_node_process_uptime_seconds"),
        "default ops metrics must be Prometheus text: {prometheus_stdout}"
    );

    let output = run_cli_in_dir_with_env(workspace.path(), &["ops", "metrics", "--json"], &[]);
    assert!(
        output.status.success(),
        "ops metrics --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("# TYPE"),
        "ops metrics --json must not emit Prometheus text: {stdout}"
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("ops metrics --json");
    assert_eq!(payload["schema_version"], "franken-node/ops-metrics-cli/v1");
    assert_eq!(payload["command"], "ops.metrics");
    assert_eq!(
        payload["health"]["schema_version"],
        "franken-node/ops-health-check-cli/v1"
    );
    assert_eq!(
        payload["health"]["session_count_source"],
        "persisted_session_files"
    );
    assert_eq!(
        payload["health"]["build_version"],
        env!("CARGO_PKG_VERSION")
    );
    assert!(payload["health"]["uptime_seconds"].as_u64().is_some());
    assert!(payload["incident_evidence_files"].as_u64().is_some());
}

#[test]
fn ops_config_audit_json_reports_active_state_and_profile_diffs() {
    let workspace = tempdir().expect("tempdir");
    std::fs::write(
        workspace.path().join("franken_node.toml"),
        r#"
profile = "balanced"

[trust]
quarantine_on_high_risk = false
# bd-ymbjw: full `Config::resolve` is fail-closed and demands the registry
# signing key (and authorized API keys) even for `ops config-audit`; the
# auditor runs against a complete configuration like any other command.
registry_signing_key = "x8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8c="

[security]
authorized_api_keys = ["test-api-key"]

[fleet]
convergence_timeout_seconds = 180

[observability]
namespace = "ops-audit-balanced"

[profiles.strict.trust]
quarantine_on_high_risk = true

[profiles.strict.replay]
persist_high_severity = true

[profiles.strict.observability]
namespace = "ops-audit-strict"

[profiles.legacy-risky.fleet]
convergence_timeout_seconds = 360
"#,
    )
    .expect("write config fixture");

    let output = run_cli_in_dir_with_env(
        workspace.path(),
        &[
            "ops",
            "config-audit",
            "--config",
            "franken_node.toml",
            "--json",
        ],
        &[],
    );
    assert!(
        output.status.success(),
        "ops config-audit --json failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("ops config-audit json");
    assert_eq!(
        payload["schema_version"],
        "franken-node/ops-config-audit-cli/v1"
    );
    assert_eq!(payload["command"], "ops config-audit");
    assert_eq!(payload["selected_profile"], "balanced");
    assert_eq!(
        payload["active_state"]["trust"]["quarantine_on_high_risk"],
        false
    );
    assert_eq!(
        payload["active_state"]["fleet"]["convergence_timeout_seconds"],
        180
    );
    assert_eq!(
        payload["active_state"]["observability"]["namespace"],
        "ops-audit-balanced"
    );

    let impacts = payload["dependency_impact"]["triggered_by"]
        .as_array()
        .expect("triggered_by array");
    assert!(
        impacts.iter().any(|impact| impact["field"] == "profile"),
        "expected profile merge decision to be surfaced"
    );

    let profile_diffs = payload["dependency_impact"]["profile_diffs"]
        .as_array()
        .expect("profile_diffs array");
    let strict = profile_diffs
        .iter()
        .find(|diff| diff["profile"] == "strict")
        .expect("strict profile diff");
    let strict_changes = strict["changes"].as_array().expect("strict changes");
    assert!(
        strict_changes.iter().any(|change| {
            change["domain"] == "trust"
                && change["field"] == "quarantine_on_high_risk"
                && change["candidate"] == "true"
        }),
        "expected strict trust override to appear in diff"
    );
    assert!(
        strict_changes.iter().any(|change| {
            change["domain"] == "observability"
                && change["field"] == "namespace"
                && change["candidate"] == "ops-audit-strict"
        }),
        "expected strict observability override to appear in diff"
    );

    let legacy = profile_diffs
        .iter()
        .find(|diff| diff["profile"] == "legacy-risky")
        .expect("legacy-risky profile diff");
    let legacy_changes = legacy["changes"].as_array().expect("legacy changes");
    assert!(
        legacy_changes.iter().any(|change| {
            change["domain"] == "fleet"
                && change["field"] == "convergence_timeout_seconds"
                && change["candidate"] == "360"
        }),
        "expected legacy fleet override to appear in diff"
    );
}

#[test]
fn ops_rotate_key_command_is_not_exposed_until_real_rotation_exists() {
    let workspace = tempdir().expect("tempdir");

    let output = run_cli_in_dir_with_env(
        workspace.path(),
        &[
            "ops",
            "rotate-key",
            "--new-key",
            "candidate.ed25519",
            "--json",
        ],
        &[],
    );

    assert_eq!(
        output.status.code(),
        Some(2),
        "removed rotate-key subcommand should fail at CLI parsing\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).is_empty(),
        "removed rotate-key command must not emit preview JSON: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("rotate-key") && stderr.contains("unrecognized subcommand"),
        "stderr should reject the removed rotate-key subcommand before any preview behavior: {stderr}"
    );
    assert!(
        !stderr.contains("preview_only") && !stderr.contains("non_remediating_preview"),
        "removed rotate-key command must not advertise the old preview contract: {stderr}"
    );
}

#[test]
fn fleet_release_human_output_shape_is_stable() {
    let fleet_state = tempdir().expect("tempdir");
    write_fail_closed_cli_config_for_fixture_trust_cards(fleet_state.path());
    write_fixture_registry_to(fleet_state.path());
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, _) = write_test_signing_key(fleet_state.path(), "keys/fleet.key", 32);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-inc-release-human".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "zone-release-human".to_string(),
                incident_id: "inc-release-human".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "e2e contract quarantine".to_string(),
                quarantine_version: 4,
            },
        })
        .expect("publish quarantine");
    let agent = run_release_agent(
        fleet_state.path(),
        &fleet_state_dir,
        "zone-release-human",
        "zone-release-human",
        "inc-release-human",
    );

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "release", "--incident", "inc-release-human"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    agent.join().expect("real release agent");
    assert!(
        output.status.success(),
        "fleet release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines = stdout.lines().collect::<Vec<_>>();
    assert!(lines[0].starts_with("fleet action: type=release operation_id=fleet-op-release-"));
    assert_eq!(lines[1], "  success=true");
    assert_eq!(lines[2], "  event_code=FLEET-004");
    assert!(lines[3].starts_with("  receipt_id=rcpt-fleet-op-release-"));
    assert!(lines[3].contains(" issuer=cli-fleet-operator zone=zone-release-human"));
    assert_eq!(
        lines[4],
        "  convergence=1/1 (100%) phase=Converged eta_seconds=Some(0)"
    );
    assert_eq!(
        lines[5],
        "  transport=file live_control_plane=false activated_source=file_transport_not_live"
    );
    assert!(lines[6].starts_with("  convergence_receipt_elapsed_ms="));
    assert!(lines[6].ends_with(" timed_out=false"));

    #[cfg(feature = "engine")]
    assert_snapshot!(
        "fleet_release_human",
        canonicalize_fleet_human_snapshot(&stdout)
    );
    #[cfg(not(feature = "engine"))]
    {
        let (_, expected) = include_str!("snapshots/fleet_cli_e2e__fleet_release_human.snap")
            .split_once("\n---\n")
            .expect("release human snapshot metadata boundary");
        let expected_no_engine = expected
            .lines()
            .filter(|line| !line.starts_with("  local_native_drain "))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            canonicalize_fleet_human_snapshot(&stdout).trim_end(),
            expected_no_engine.trim_end(),
            "engine-free fleet release human output"
        );
    }
}

#[test]
fn fleet_reconcile_json_output_shape_is_stable() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 31);
    let signing_key_path = signing_key_path.display().to_string();

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    assert!(
        output.status.success(),
        "fleet reconcile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile json");
    assert_eq!(payload["action"]["action_type"], "reconcile");
    assert_eq!(payload["action"]["success"], true);
    assert_eq!(payload["action"]["event_code"], "FLEET-005");
    assert!(
        payload["action"]["operation_id"]
            .as_str()
            .expect("operation id")
            .starts_with("fleet-op-reconcile-")
    );
    assert_eq!(payload["action"]["receipt"]["issuer"], "cli-fleet-operator");
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);
    assert_eq!(payload["status"]["zone_id"], "all");
    assert!(payload["state"]["actions"].is_array());
}

#[test]
fn fleet_reconcile_json_matches_snapshot() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 31);
    let signing_key_path = signing_key_path.display().to_string();

    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    assert!(
        output.status.success(),
        "fleet reconcile failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile json");
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);
    assert_json_snapshot!(
        "fleet_reconcile_json",
        canonicalize_fleet_reconcile_snapshot(payload, &fleet_state_dir)
    );
}

#[test]
fn fleet_reconcile_without_signing_key_fails_closed_and_mints_nothing() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");

    // Fail-closed contract (947f37d90): a missing fleet signing key refuses
    // the command; it is never silently minted on first run.
    let key_dir = fleet_state.path().join(".franken-node/keys");
    let key_path = key_dir.join("receipt-signing.key");
    assert!(
        !key_path.exists(),
        "signing key should not exist before the run"
    );

    // Run fleet reconcile WITHOUT any signing key configured; it must refuse
    // with an actionable error instead of minting one.
    let output = run_cli_in_dir_with_fleet_state(
        fleet_state.path(),
        &["fleet", "reconcile"],
        &fleet_state_dir,
    );

    assert_eq!(
        output.status.code(),
        Some(1),
        "missing signing key must fail closed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !key_path.exists(),
        "fleet reconcile must not implicitly mint a signing key"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("requires a configured fleet-level signing key"),
        "refusal should name the missing fleet signing key, got: {stderr}"
    );

    // Positive control: with an operator-configured key the same command
    // succeeds, and the default key path is still never written.
    let (signing_key_path, _) = write_test_signing_key(fleet_state.path(), "keys/fleet.key", 31);
    let signing_key_path = signing_key_path.display().to_string();
    let output = run_cli_in_dir_with_fleet_state_and_env(
        fleet_state.path(),
        &["fleet", "reconcile"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    assert!(
        output.status.success(),
        "fleet reconcile with configured key failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !key_path.exists(),
        "success path must still not write the default key path"
    );
}

#[test]
fn fleet_cli_json_output_matrix_matches_snapshots() {
    let status_state = tempdir().expect("status tempdir");
    write_fail_closed_cli_config(status_state.path());
    let status_state_dir = status_state.path().join("fleet-state");
    let mut status_transport = seed_transport(&status_state_dir);
    let now = Utc::now();
    status_transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-golden-status".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-golden-status".to_string(),
                incident_id: "inc-golden-status".to_string(),
                target_id: "sha256:golden-status".to_string(),
                target_kind: FleetTargetKind::Artifact,
                reason: "golden status quarantine".to_string(),
                quarantine_version: 3,
            },
        })
        .expect("publish status quarantine");
    status_transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-golden-status".to_string(),
            node_id: "node-golden-fresh".to_string(),
            last_seen: now,
            quarantine_version: 3,
            health: NodeHealth::Healthy,
            native_session_drain: None,
            applied_actions: Some(
                fleet_application_checkpoint(
                    &status_transport.list_actions().expect("actions"),
                    "zone-golden-status",
                )
                .expect("checkpoint"),
            ),
        })
        .expect("write fresh status node");
    status_transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-golden-status".to_string(),
            node_id: "node-golden-stale".to_string(),
            last_seen: now - TimeDelta::seconds(600),
            quarantine_version: 1,
            health: NodeHealth::Degraded,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("write stale status node");

    let status_zone_output = run_cli_in_dir_with_fleet_state(
        status_state.path(),
        &["fleet", "status", "--zone", "zone-golden-status", "--json"],
        &status_state_dir,
    );
    assert!(
        status_zone_output.status.success(),
        "fleet status zone failed: {}",
        String::from_utf8_lossy(&status_zone_output.stderr)
    );
    let status_all_output = run_cli_in_dir_with_fleet_state(
        status_state.path(),
        &["fleet", "status", "--json"],
        &status_state_dir,
    );
    assert!(
        status_all_output.status.success(),
        "fleet status all failed: {}",
        String::from_utf8_lossy(&status_all_output.stderr)
    );

    let reconcile_state = tempdir().expect("reconcile tempdir");
    write_fail_closed_cli_config(reconcile_state.path());
    let reconcile_state_dir = reconcile_state.path().join("fleet-state");
    let (reconcile_signing_key_path, reconcile_signing_key) =
        write_test_signing_key(reconcile_state.path(), "keys/fleet.key", 43);
    let reconcile_signing_key_path = reconcile_signing_key_path.display().to_string();
    let reconcile_output = run_cli_in_dir_with_fleet_state_and_env(
        reconcile_state.path(),
        &["fleet", "reconcile", "--json"],
        &reconcile_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            reconcile_signing_key_path.as_str(),
        )],
    );
    assert!(
        reconcile_output.status.success(),
        "fleet reconcile json failed: {}",
        String::from_utf8_lossy(&reconcile_output.stderr)
    );
    let reconcile_json = json_stdout(&reconcile_output, "fleet reconcile");
    assert_convergence_receipt_signature_round_trips(
        &reconcile_json["convergence_receipt"],
        &reconcile_signing_key,
    );

    let release_state = tempdir().expect("release tempdir");
    write_fail_closed_cli_config_for_fixture_trust_cards(release_state.path());
    write_fixture_registry_to(release_state.path());
    let release_state_dir = release_state.path().join("fleet-state");
    let (release_signing_key_path, release_signing_key) =
        write_test_signing_key(release_state.path(), "keys/fleet.key", 41);
    let release_signing_key_path = release_signing_key_path.display().to_string();
    let mut release_transport = seed_transport(&release_state_dir);
    release_transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-inc-golden-release".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "zone-golden-release".to_string(),
                incident_id: "inc-golden-release".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "e2e contract quarantine".to_string(),
                quarantine_version: 5,
            },
        })
        .expect("publish quarantine");
    let release_agent = run_release_agent(
        release_state.path(),
        &release_state_dir,
        "zone-golden-release",
        "zone-golden-release",
        "inc-golden-release",
    );
    let release_output = run_cli_in_dir_with_fleet_state_and_env(
        release_state.path(),
        &[
            "fleet",
            "release",
            "--incident",
            "inc-golden-release",
            "--json",
        ],
        &release_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            release_signing_key_path.as_str(),
        )],
    );
    release_agent.join().expect("real golden release agent");
    assert!(
        release_output.status.success(),
        "fleet release json failed: {}",
        String::from_utf8_lossy(&release_output.stderr)
    );
    let release_json = json_stdout(&release_output, "fleet release");
    assert_convergence_receipt_signature_round_trips(
        &release_json["convergence_receipt"],
        &release_signing_key,
    );

    let timeout_state = tempdir().expect("timeout tempdir");
    write_fail_closed_cli_config(timeout_state.path());
    let timeout_state_dir = timeout_state.path().join("fleet-state");
    let (timeout_signing_key_path, _timeout_signing_key) =
        write_test_signing_key(timeout_state.path(), "keys/fleet.key", 42);
    let timeout_signing_key_path = timeout_signing_key_path.display().to_string();
    let mut timeout_transport = seed_transport(&timeout_state_dir);
    seed_fleet_quarantine(
        &mut timeout_transport,
        "zone-golden-timeout",
        "inc-golden-timeout",
        6,
    );
    timeout_transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-golden-timeout".to_string(),
            node_id: "node-golden-timeout".to_string(),
            last_seen: Utc::now() - TimeDelta::seconds(600),
            quarantine_version: 1,
            health: NodeHealth::Degraded,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("write timeout node");
    let timeout_output = run_cli_in_dir_with_fleet_state_and_env(
        timeout_state.path(),
        &["fleet", "reconcile", "--json"],
        &timeout_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "1"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                timeout_signing_key_path.as_str(),
            ),
        ],
    );
    assert!(
        !timeout_output.status.success(),
        "fleet reconcile must fail closed when convergence times out; stdout={}",
        String::from_utf8_lossy(&timeout_output.stdout)
    );
    let timeout_stdout = String::from_utf8_lossy(&timeout_output.stdout);
    assert!(
        timeout_stdout.contains("convergence timed out after 1s"),
        "timeout stdout must name the deadline: {timeout_stdout}"
    );

    let agent_state = tempdir().expect("agent tempdir");
    write_fail_closed_cli_config(agent_state.path());
    let agent_state_dir = agent_state.path().join("fleet-state");
    seed_transport(&agent_state_dir);
    let agent_output = run_cli_in_dir_with_fleet_state(
        agent_state.path(),
        &[
            "fleet",
            "agent",
            "--node-id",
            "agent-golden-once",
            "--zone",
            "zone-golden-agent",
            "--once",
            "--json",
        ],
        &agent_state_dir,
    );
    assert!(
        agent_output.status.success(),
        "fleet agent once json failed: {}",
        String::from_utf8_lossy(&agent_output.stderr)
    );
    let agent_polls = jsonl_stdout(&agent_output, "fleet agent once");
    #[cfg(feature = "engine")]
    assert_completed_empty_native_drain(
        &agent_polls[0],
        "zone-golden-agent",
        agent_state.path(),
        &agent_state_dir,
    );
    #[cfg(not(feature = "engine"))]
    assert!(agent_polls[0].get("native_session_drain").is_none());

    let trust_card_workspace = tempdir().expect("trust-card tempdir");
    write_fail_closed_cli_config_for_fixture_trust_cards(trust_card_workspace.path());
    write_fixture_registry_to(trust_card_workspace.path());
    let trust_card_output = run_cli_in_dir_with_env(
        trust_card_workspace.path(),
        &["trust-card", "export", "npm:@acme/auth-guard", "--json"],
        &[],
    );
    assert!(
        trust_card_output.status.success(),
        "trust-card export json failed: {}",
        String::from_utf8_lossy(&trust_card_output.stderr)
    );
    let trust_card_verify_output = run_cli_in_dir_with_env(
        trust_card_workspace.path(),
        &["trust-card", "show", "npm:@acme/auth-guard", "--json"],
        &[],
    );
    assert!(
        trust_card_verify_output.status.success(),
        "trust-card show json failed: {}",
        String::from_utf8_lossy(&trust_card_verify_output.stderr)
    );

    let remotecap_workspace = tempdir().expect("remotecap tempdir");
    // Issuance is gated on a recorded revocation frontier: bootstrap through
    // `init` (fail-closed config + empty registry) and a clean forced sync.
    for bootstrap in [
        &["init", "--profile", "balanced", "--out-dir", "."][..],
        &["trust", "sync", "--force"][..],
    ] {
        let output = run_cli_in_dir_with_env(remotecap_workspace.path(), bootstrap, &[]);
        assert!(
            output.status.success(),
            "remotecap workspace bootstrap `{}` failed: {}",
            bootstrap.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let remotecap_issue_output = run_cli_in_dir_with_env(
        remotecap_workspace.path(),
        &[
            "remotecap",
            "issue",
            "--scope",
            "network_egress",
            "--endpoint",
            "https://api.example.com",
            "--ttl",
            "1h",
            "--operator-approved",
            "--trace-id",
            "trace-golden-remotecap-issue",
            "--json",
        ],
        &[("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-golden-key")],
    );
    assert!(
        remotecap_issue_output.status.success(),
        "remotecap issue json failed: {}",
        String::from_utf8_lossy(&remotecap_issue_output.stderr)
    );
    let remotecap_issue_json = json_stdout(&remotecap_issue_output, "remotecap issue");
    let remotecap_token_path = remotecap_workspace.path().join("capability.json");
    std::fs::write(
        &remotecap_token_path,
        serde_json::to_vec_pretty(&remotecap_issue_json["token"])
            .expect("serialize remotecap token"),
    )
    .expect("write remotecap token");
    let remotecap_token_arg = remotecap_token_path.display().to_string();
    let remotecap_verify_output = run_cli_in_dir_with_env(
        remotecap_workspace.path(),
        &[
            "remotecap",
            "verify",
            "--token-file",
            remotecap_token_arg.as_str(),
            "--operation",
            "network_egress",
            "--endpoint",
            "https://api.example.com/v1/status",
            "--trace-id",
            "trace-golden-remotecap-verify",
            "--json",
        ],
        &[("FRANKEN_NODE_REMOTECAP_KEY", "remotecap-cli-golden-key")],
    );
    assert!(
        remotecap_verify_output.status.success(),
        "remotecap verify json failed: {}",
        String::from_utf8_lossy(&remotecap_verify_output.stderr)
    );

    let matrix = serde_json::json!({
        "status_zone": canonicalize_fleet_reconcile_snapshot(
            json_stdout(&status_zone_output, "fleet status zone"),
            &status_state_dir,
        ),
        "status_all": canonicalize_fleet_reconcile_snapshot(
            json_stdout(&status_all_output, "fleet status all"),
            &status_state_dir,
        ),
        "reconcile": canonicalize_fleet_reconcile_snapshot(reconcile_json, &reconcile_state_dir),
        "release": canonicalize_fleet_reconcile_snapshot(release_json, &release_state_dir),
        "reconcile_timeout": serde_json::json!({
            "ok": false,
            "reason": "convergence_timed_out",
        }),
        "agent_once": canonicalize_fleet_reconcile_snapshot(
            agent_polls,
            &agent_state_dir,
        ),
        "trust_card_export": json_stdout(&trust_card_output, "trust-card export"),
        "trust_card_show_verified": json_stdout(
            &trust_card_verify_output,
            "trust-card show verified",
        ),
        "remotecap_verify": canonicalize_fleet_reconcile_snapshot(
            json_stdout(&remotecap_verify_output, "remotecap verify"),
            remotecap_workspace.path(),
        ),
    });

    assert_json_snapshot!("fleet_status_json", &matrix["status_all"]);
    assert_json_snapshot!("fleet_reconcile_matrix_json", &matrix["reconcile"]);
    assert_json_snapshot!(
        "trust_card_verify_json",
        &matrix["trust_card_show_verified"]
    );
    assert_json_snapshot!("remotecap_verify_json", &matrix["remotecap_verify"]);
    #[cfg(feature = "engine")]
    assert_json_snapshot!("fleet_cli_json_output_matrix", matrix);
    #[cfg(not(feature = "engine"))]
    {
        // Keep the same full golden contract in engine-free builds, whose
        // agent intentionally cannot report native supervisor observations.
        let (_, body) = include_str!("snapshots/fleet_cli_e2e__fleet_cli_json_output_matrix.snap")
            .split_once("\n---\n")
            .expect("matrix snapshot metadata boundary");
        let mut expected: serde_json::Value =
            serde_json::from_str(body).expect("matrix snapshot JSON");
        assert!(
            expected["release"]["shared_state"]["nodes"][0]
                .as_object_mut()
                .expect("golden release node")
                .remove("native_session_drain")
                .is_some()
        );
        assert!(
            expected["agent_once"][0]
                .as_object_mut()
                .expect("golden agent poll")
                .remove("native_session_drain")
                .is_some()
        );
        assert_eq!(matrix, expected, "engine-free fleet CLI matrix");
    }
}

#[test]
fn fleet_release_json_fails_closed_when_incident_argument_missing() {
    let output = run_cli(&["fleet", "release", "--json"]);

    assert_eq!(output.status.code(), Some(1));
    let payload: serde_json::Value = serde_json::from_slice(&output.stdout)
        .expect("fleet release --json missing --incident must be JSON, not a clap usage dump");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.release");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("--incident"),
        "missing --incident --json must name the handler requirement: {payload}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("error: the following required arguments were not provided")
            && !stderr.contains("Error: `fleet release` requires --incident"),
        "--json must not append a human clap/Error line after the JSON report: {stderr}"
    );
}

#[test]
fn fleet_invalid_profile_env_exits_with_config_error_code() {
    let project = tempdir().expect("tempdir");
    let fleet_state_dir = project.path().join("fleet-state");
    seed_transport(&fleet_state_dir);
    write_profile_routing_config(project.path());

    let output = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &["fleet", "status", "--json"],
        &fleet_state_dir,
        &[("FRANKEN_NODE_PROFILE", "experimental")],
    );

    assert_eq!(output.status.code(), Some(1));
    // bd-ymbjw: `--json` failures use the documented JSON-error contract —
    // the schema-versioned envelope goes to stdout and stderr stays free of
    // human clap/error text (same convention as
    // `verify_release_json_fails_closed_when_release_path_missing`).
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet status --json error envelope");
    assert_eq!(payload["schema_version"], "franken-node/fleet-error-cli/v1");
    assert_eq!(payload["command"], "fleet.status");
    assert_eq!(payload["ok"], false);
    let error = payload["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("FRANKEN_NODE_PROFILE=`experimental`"),
        "invalid profile error should name env value, got: {error}"
    );
    assert!(
        error.contains("expected strict, balanced, or legacy-risky"),
        "invalid profile error should include valid profile set, got: {error}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.trim().is_empty(),
        "--json failure must not append a human error line on stderr: {stderr}"
    );
}

#[test]
fn fleet_agent_invalid_node_id_exits_with_application_error_code() {
    let output = run_cli(&[
        "fleet",
        "agent",
        "--node-id",
        "",
        "--zone",
        "zone-1",
        "--poll-interval-secs",
        "1",
        "--max-cycles",
        "1",
    ]);

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid node_id"),
        "expected invalid node_id error, got: {stderr}"
    );
}

// Structured E2E Test Logging Infrastructure (Perfect E2E Pattern)
use serde_json::json;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct TestPhaseLog {
    phase: String,
    event: String,
    timestamp: String,
    duration_ms: Option<u64>,
    data: serde_json::Value,
}

#[derive(Debug)]
pub struct TestLogger {
    suite_name: String,
    test_name: String,
    start_time: Instant,
    phase_start: Option<Instant>,
    logs: Vec<TestPhaseLog>,
}

impl TestLogger {
    pub fn new(suite_name: &str, test_name: &str) -> Self {
        let logger = Self {
            suite_name: suite_name.to_string(),
            test_name: test_name.to_string(),
            start_time: Instant::now(),
            phase_start: None,
            logs: Vec::new(),
        };
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": suite_name,
                "test": test_name,
                "event": "test_start",
                "data": {}
            }))
            .unwrap()
        );
        logger
    }

    pub fn phase(&mut self, phase: &str) {
        if let Some(previous_start) = self.phase_start {
            let duration_ms = previous_start.elapsed().as_millis() as u64;
            eprintln!(
                "{}",
                serde_json::to_string(&json!({
                    "ts": chrono::Utc::now().to_rfc3339(),
                    "suite": self.suite_name,
                    "test": self.test_name,
                    "event": "phase_end",
                    "data": {"duration_ms": duration_ms}
                }))
                .unwrap()
            );
        }

        self.phase_start = Some(Instant::now());
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": self.suite_name,
                "test": self.test_name,
                "phase": phase,
                "event": "phase_start",
                "data": {}
            }))
            .unwrap()
        );
    }

    pub fn transport_snapshot(
        &self,
        transport: &frankenengine_node::control_plane::fleet_transport_durable::DurableFleetTransport,
        label: &str,
    ) {
        let actions = transport.list_actions().unwrap_or_default();
        let node_statuses = transport.list_node_statuses().unwrap_or_default();

        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": self.suite_name,
                "test": self.test_name,
                "event": "transport_snapshot",
                "data": {
                    "label": label,
                    "action_count": actions.len(),
                    "node_count": node_statuses.len(),
                    "latest_action_id": actions.last().map(|a| &a.action_id),
                    "latest_action_type": actions.last().map(|a| match &a.action {
                        FleetAction::Quarantine { .. } => "quarantine",
                        FleetAction::Release { .. } => "release",
                        FleetAction::NativeSessionHold { .. } => "native_session_hold",
                        FleetAction::NativeSessionResume { .. } => "native_session_resume",
                        FleetAction::PolicyUpdate { .. } => "policy_update",
                        FleetAction::Revoke { .. } => "revoke",
                    }),
                    "node_ids": node_statuses.iter().map(|n| &n.node_id).collect::<Vec<_>>()
                }
            }))
            .unwrap()
        );
    }

    pub fn assertion(
        &self,
        field: &str,
        expected: &serde_json::Value,
        actual: &serde_json::Value,
    ) -> bool {
        let matches = expected == actual;
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": self.suite_name,
                "test": self.test_name,
                "event": "assertion",
                "data": {
                    "field": field,
                    "expected": expected,
                    "actual": actual,
                    "match": matches
                }
            }))
            .unwrap()
        );
        matches
    }

    pub fn test_end(&self, result: &str) {
        let duration_ms = self.start_time.elapsed().as_millis() as u64;
        eprintln!(
            "{}",
            serde_json::to_string(&json!({
                "ts": chrono::Utc::now().to_rfc3339(),
                "suite": self.suite_name,
                "test": self.test_name,
                "event": "test_end",
                "data": {
                    "result": result,
                    "duration_ms": duration_ms,
                    "log_count": self.logs.len()
                }
            }))
            .unwrap()
        );
    }
}

#[test]
fn fleet_release_with_structured_logging_and_real_pipeline() {
    let mut log = TestLogger::new("fleet-cli-e2e", "release_with_structured_logging");

    log.phase("setup");
    let fleet_state = tempdir().expect("tempdir");
    write_fail_closed_cli_config_for_fixture_trust_cards(fleet_state.path());
    write_fixture_registry_to(fleet_state.path());
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 25);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    // Setup: Publish initial quarantine action
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-structured".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-structured".to_string(),
                incident_id: "inc-structured".to_string(),
                target_id: "npm:@acme/auth-guard".to_string(),
                target_kind: FleetTargetKind::Extension,
                reason: "structured logging test".to_string(),
                quarantine_version: 8,
            },
        })
        .expect("publish setup quarantine");

    log.transport_snapshot(&transport, "after_setup_quarantine");
    let agent = run_release_agent(
        fleet_state.path(),
        &fleet_state_dir,
        "zone-structured",
        "zone-structured",
        "inc-structured",
    );

    log.phase("act");
    let start_act = Instant::now();
    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "release", "--incident", "inc-structured", "--json"],
        &fleet_state_dir,
        &[(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            signing_key_path.as_str(),
        )],
    );
    let act_duration = start_act.elapsed().as_millis() as u64;
    agent.join().expect("real structured release agent");

    eprintln!(
        "{}",
        serde_json::to_string(&json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "fleet-cli-e2e",
            "test": "release_with_structured_logging",
            "event": "cli_execution_complete",
            "data": {
                "exit_code": output.status.code(),
                "duration_ms": act_duration,
                "stdout_size": output.stdout.len(),
                "stderr_size": output.stderr.len()
            }
        }))
        .unwrap()
    );

    log.phase("assert");

    // Assert CLI success
    assert!(
        output.status.success(),
        "fleet release failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // Parse and validate JSON response with structured logging
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet release json");

    log.assertion(
        "action_type",
        &json!("release"),
        &payload["action"]["action_type"],
    );
    log.assertion(
        "event_code",
        &json!("FLEET-004"),
        &payload["action"]["event_code"],
    );
    log.assertion(
        "convergence_phase",
        &json!("Converged"),
        &payload["action"]["convergence"]["phase"],
    );
    log.assertion(
        "receipt_event_code",
        &json!("FLEET-004"),
        &payload["convergence_receipt"]["event_code"],
    );

    // Verify signature round-trip
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);

    log.transport_snapshot(&transport, "after_release_execution");

    // Verify transport state changes
    let actions = transport.list_actions().expect("list actions");
    let release_action = actions.last().expect("release action");

    log.assertion("release_action_exists", &json!(true), &json!(true));
    match &release_action.action {
        FleetAction::Release {
            zone_id,
            incident_id,
            reason: Some(reason),
        } => {
            log.assertion(
                "release_zone_id",
                &json!("zone-structured"),
                &json!(zone_id),
            );
            log.assertion(
                "release_incident_id",
                &json!("inc-structured"),
                &json!(incident_id),
            );
            log.assertion(
                "release_reason",
                &json!("manual release via fleet CLI"),
                &json!(reason),
            );
        }
        _ => fail_test(format!(
            "Expected release action, got: {:?}",
            release_action.action
        )),
    }

    log.phase("teardown");
    log.transport_snapshot(&transport, "final_state");

    log.test_end("pass");
}

#[test]
fn fleet_release_handles_realistic_partial_release_scenarios_across_multi_incident_fleet() {
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, _signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 42);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    // Seed realistic partial release scenario with multiple overlapping incidents
    seed_partial_release_scenario(&mut transport, now);

    // Seed realistic multi-zone fleet to test release propagation
    seed_realistic_multi_zone_fleet(&mut transport, now);
    // Release convergence requires a checkpoint of the exact snapshot containing
    // the release; a fresh heartbeat by itself is insufficient. Simulate the agent on
    // the two healthy us-east-1-production nodes applying the action, exactly
    // like fleet_reconcile_waits_for_delayed_node_convergence_receipt does.
    // The agent keeps ONE connection and treats transient fsqlite contention
    // (busy / snapshot conflict) as retryable until its deadline, mirroring
    // how a real fleet agent absorbs concurrent operator traffic.
    let updater_state_dir = fleet_state_dir.clone();
    let updater = std::thread::spawn(move || {
        // fsqlite connections are !Send; the agent owns its transport inside
        // the thread, mirroring a real per-process fleet agent.
        let mut agent_transport = seed_durable_transport(&updater_state_dir);
        let deadline = test_clock_now() + Duration::from_secs(15);
        loop {
            let applied = agent_transport.list_actions().map(|records| {
                records.iter().any(|record| {
                    record.action_id.starts_with("fleet-op-release-")
                        && matches!(
                            &record.action,
                            FleetAction::Release { incident_id, zone_id, .. }
                                if incident_id == "MALWARE-2024-0234-active"
                                    && zone_id == "us-east-1-production"
                        )
                })
            });
            match applied {
                Ok(true) => break,
                Ok(false) => {}
                Err(err) if test_clock_now() < deadline => {
                    let _ = err;
                }
                Err(err) => panic!("agent list actions kept failing: {err}"),
            }
            if test_clock_now() >= deadline {
                panic!("fleet release never published the active incident release");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        for node_id in ["web-prod-us-east-1a", "web-prod-us-east-1b"] {
            agent_transport
                .upsert_node_status(&NodeStatus {
                    zone_id: "us-east-1-production".to_string(),
                    node_id: node_id.to_string(),
                    last_seen: Utc::now(),
                    quarantine_version: 6,
                    health: NodeHealth::Healthy,
                    native_session_drain: None,
                    applied_actions: Some(
                        fleet_application_checkpoint(
                            &agent_transport.list_actions().expect("actions"),
                            "us-east-1-production",
                        )
                        .expect("checkpoint"),
                    ),
                })
                .expect("agent node check-in");
        }
    });
    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &[
            "fleet",
            "release",
            "--incident",
            "CVE-2024-45678-resolved",
            "--json",
        ],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "12"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );

    assert!(
        !output.status.success(),
        "fleet release --json must fail closed for already-resolved incident: stderr={} stdout={}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    // Fail-closed contract: releasing an incident that is not currently
    // quarantined (already released 2h ago in the seed) errors instead of
    // silently succeeding.
    let payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet release error json");
    assert!(
        payload["error"]
            .as_str()
            .expect("error text")
            .contains("not found"),
        "expected not-found error for already-resolved incident: {payload}"
    );

    // Now test attempting to release an active incident (should succeed but with different behavior)
    let output_active = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &[
            "fleet",
            "release",
            "--incident",
            "MALWARE-2024-0234-active",
            "--json",
        ],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "12"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );
    assert!(
        output_active.status.success(),
        "fleet release --json failed for active incident: stderr={} stdout={}",
        String::from_utf8_lossy(&output_active.stderr),
        String::from_utf8_lossy(&output_active.stdout)
    );

    let payload_active: serde_json::Value =
        serde_json::from_slice(&output_active.stdout).expect("fleet release active json");

    assert_eq!(payload_active["action"]["action_type"], "release");
    // bd-ymbjw: FleetCliActionReport.action carries no incident_id field; the
    // released incident is identified in the signed receipt's decision payload.
    assert_eq!(
        payload_active["action"]["receipt"]["decision_payload"]["incident_id"],
        "MALWARE-2024-0234-active"
    );
    updater
        .join()
        .expect("release convergence updater should finish");

    // Verify transport state shows realistic partial release scenario
    let actions = transport.list_actions().expect("list actions");
    let release_actions: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a.action, FleetAction::Release { .. }))
        .collect();

    // Should have original releases plus the two new ones we just issued
    assert!(
        release_actions.len() >= 3,
        "Expected at least 3 release actions, found: {}",
        release_actions.len()
    );

    // Verify we have a mix of resolved and active incidents
    let quarantine_actions: Vec<_> = actions
        .iter()
        .filter(|a| matches!(a.action, FleetAction::Quarantine { .. }))
        .collect();

    assert!(
        quarantine_actions.len() >= 4,
        "Expected at least 4 quarantine actions from partial release scenario, found: {}",
        quarantine_actions.len()
    );
}

#[test]
fn fleet_reconcile_with_complete_transport_verification() {
    let mut log = TestLogger::new("fleet-cli-e2e", "reconcile_with_transport_verification");

    log.phase("setup");
    let fleet_state = tempdir().expect("tempdir");
    let fleet_state_dir = fleet_state.path().join("fleet-state");
    let (signing_key_path, signing_key) =
        write_test_signing_key(fleet_state.path(), "keys/fleet.key", 26);
    let signing_key_path = signing_key_path.display().to_string();
    let mut transport = seed_transport(&fleet_state_dir);
    let now = Utc::now();

    // PHASE: Initial state verification (empty transport)
    log.transport_snapshot(&transport, "initial_empty_state");
    let initial_actions = transport.list_actions().expect("list initial actions");
    let initial_nodes = transport.list_node_statuses().expect("list initial nodes");
    log.assertion(
        "initial_action_count",
        &json!(0),
        &json!(initial_actions.len()),
    );
    log.assertion("initial_node_count", &json!(0), &json!(initial_nodes.len()));

    // PHASE: Setup quarantine (pre-reconcile state)
    transport
        .publish_action(&FleetActionRecord {
            action_id: "fleet-op-quarantine-pre-reconcile".to_string(),
            emitted_at: now,
            action: FleetAction::Quarantine {
                zone_id: "zone-reconcile-verify".to_string(),
                incident_id: "inc-reconcile-verify".to_string(),
                target_id: "sha256:reconcile-verify".to_string(),
                target_kind: FleetTargetKind::Artifact,
                reason: "reconcile transport verification test".to_string(),
                quarantine_version: 9,
            },
        })
        .expect("publish pre-reconcile quarantine");

    // Add stale node status (should trigger reconcile republish)
    transport
        .upsert_node_status(&NodeStatus {
            zone_id: "zone-reconcile-verify".to_string(),
            node_id: "node-stale-verify".to_string(),
            last_seen: now - TimeDelta::seconds(300), // 5 minutes stale
            quarantine_version: 8,                    // Behind by 1 version
            health: NodeHealth::Healthy,
            applied_actions: None,
            native_session_drain: None,
        })
        .expect("upsert stale node");

    log.transport_snapshot(&transport, "after_setup_quarantine_and_stale_node");

    // PHASE: bd-ymbjw fail-closed contract — with the only zone node stale and
    // nothing applying the action, reconcile must NOT report success. It must
    // republish the active quarantine for the stale node and then time out
    // with a structured JSON error envelope (README: reconcile "times out
    // fail-closed", same as `fleet release`).
    log.phase("act_fail_closed");
    let output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "2"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );
    assert!(
        !output.status.success(),
        "fleet reconcile must fail closed while the only zone node is stale"
    );
    let error_payload: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("fleet reconcile error json");
    assert_eq!(
        error_payload["schema_version"],
        "franken-node/fleet-error-cli/v1"
    );
    assert_eq!(error_payload["command"], "fleet.reconcile");
    assert_eq!(error_payload["ok"], false);
    let error_text = error_payload["error"].as_str().unwrap_or_default();
    assert!(
        error_text.contains("convergence timed out"),
        "timeout error must name the convergence timeout: {error_payload}"
    );

    log.phase("assert_republish");
    // CRITICAL: Transport state verification BETWEEN phases
    log.transport_snapshot(&transport, "after_fail_closed_reconcile");
    let post_reconcile_actions = transport
        .list_actions()
        .expect("list post-reconcile actions");
    let post_reconcile_nodes = transport
        .list_node_statuses()
        .expect("list post-reconcile nodes");
    log.assertion(
        "post_reconcile_action_count",
        &json!(2),
        &json!(post_reconcile_actions.len()),
    );
    assert_eq!(
        post_reconcile_actions.len(),
        2,
        "reconcile should republish the active quarantine for stale nodes before failing closed"
    );
    log.assertion(
        "post_reconcile_node_count",
        &json!(1),
        &json!(post_reconcile_nodes.len()),
    );
    assert_eq!(
        post_reconcile_nodes.len(),
        1,
        "reconcile should preserve the stale node status for convergence accounting"
    );
    let republished_quarantine = post_reconcile_actions
        .iter()
        .find(|action| action.action_id != "fleet-op-quarantine-pre-reconcile")
        .expect("reconcile republished quarantine action");
    assert!(
        republished_quarantine
            .action_id
            .starts_with("fleet-op-reconcile-republish-"),
        "unexpected reconcile action id: {}",
        republished_quarantine.action_id
    );
    match &republished_quarantine.action {
        FleetAction::Quarantine {
            zone_id,
            incident_id,
            target_id,
            target_kind,
            reason,
            quarantine_version,
        } => {
            log.assertion(
                "reconcile_republish_zone",
                &json!("zone-reconcile-verify"),
                &json!(zone_id),
            );
            log.assertion(
                "reconcile_republish_incident",
                &json!("inc-reconcile-verify"),
                &json!(incident_id),
            );
            log.assertion(
                "reconcile_republish_target",
                &json!("sha256:reconcile-verify"),
                &json!(target_id),
            );
            log.assertion(
                "reconcile_republish_kind",
                &json!("artifact"),
                &json!(format!("{target_kind:?}").to_lowercase()),
            );
            log.assertion(
                "reconcile_republish_reason",
                &json!("reconcile transport verification test"),
                &json!(reason),
            );
            log.assertion(
                "reconcile_republish_version",
                &json!(9),
                &json!(quarantine_version),
            );
            assert_eq!(zone_id.as_str(), "zone-reconcile-verify");
            assert_eq!(incident_id.as_str(), "inc-reconcile-verify");
            assert_eq!(target_id.as_str(), "sha256:reconcile-verify");
            assert_eq!(*target_kind, FleetTargetKind::Artifact);
            assert_eq!(reason.as_str(), "reconcile transport verification test");
            assert_eq!(*quarantine_version, 9);
        }
        other => fail_test(format!(
            "expected reconcile to republish quarantine action, got: {other:?}"
        )),
    }

    // PHASE: recovery — an agent applies the republished action and checks in;
    // a second reconcile now converges and emits the signed receipt.
    log.phase("act_recovery");
    let recover_state_dir = fleet_state_dir.clone();
    let recovery = std::thread::spawn(move || {
        // The republished action already exists from the fail-closed pass;
        // give the second reconcile a moment to start its wait loop, then
        // simulate the node applying it and checking in.
        std::thread::sleep(Duration::from_millis(300));
        let mut agent_transport = seed_durable_transport(&recover_state_dir);
        agent_transport
            .upsert_node_status(&NodeStatus {
                zone_id: "zone-reconcile-verify".to_string(),
                node_id: "node-stale-verify".to_string(),
                last_seen: Utc::now(),
                quarantine_version: 9,
                health: NodeHealth::Healthy,
                native_session_drain: None,
                applied_actions: Some(
                    fleet_application_checkpoint(
                        &agent_transport.list_actions().expect("actions"),
                        "zone-reconcile-verify",
                    )
                    .expect("checkpoint"),
                ),
            })
            .expect("agent applies republished quarantine");
    });
    let start_reconcile = test_clock_now();
    let recovered_output = run_cli_in_dir_with_fleet_state_and_env(
        &repo_root(),
        &["fleet", "reconcile", "--json"],
        &fleet_state_dir,
        &[
            ("FRANKEN_NODE_FLEET_CONVERGENCE_TIMEOUT_SECONDS", "12"),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                signing_key_path.as_str(),
            ),
        ],
    );
    let reconcile_duration = start_reconcile.elapsed().as_millis() as u64;
    eprintln!(
        "{}",
        serde_json::to_string(&json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "suite": "fleet-cli-e2e",
            "test": "reconcile_with_transport_verification",
            "event": "recovery_reconcile_complete",
            "data": {
                "exit_code": recovered_output.status.code(),
                "duration_ms": reconcile_duration,
                "stdout_size": recovered_output.stdout.len(),
                "stderr_size": recovered_output.stderr.len()
            }
        }))
        .unwrap()
    );
    recovery.join().expect("recovery agent should finish");
    assert!(
        recovered_output.status.success(),
        "fleet reconcile after node recovery failed: {} {}",
        String::from_utf8_lossy(&recovered_output.stderr),
        String::from_utf8_lossy(&recovered_output.stdout)
    );

    let payload: serde_json::Value =
        serde_json::from_slice(&recovered_output.stdout).expect("fleet reconcile json");
    log.assertion(
        "reconcile_action_type",
        &json!("reconcile"),
        &payload["action"]["action_type"],
    );
    log.assertion(
        "reconcile_event_code",
        &json!("FLEET-005"),
        &payload["action"]["event_code"],
    );
    assert_eq!(payload["action"]["action_type"], "reconcile");
    assert_eq!(payload["action"]["event_code"], "FLEET-005");
    assert_eq!(payload["convergence_receipt"]["timed_out"], false);
    assert_eq!(payload["convergence_receipt"]["verdict"], "converged");
    assert_eq!(
        payload["convergence_receipt"]["convergence"]["phase"],
        "Converged"
    );

    // Verify signature round-trip
    assert_convergence_receipt_signature_round_trips(&payload["convergence_receipt"], &signing_key);

    log.phase("teardown");
    log.transport_snapshot(&transport, "final_state_after_reconcile");
    log.test_end("pass");
}

#[test]
fn fleet_http_epoch_barrier_certifies_quiescence_across_enrolled_supervisors_and_aborts_on_fault() {
    use std::sync::Arc;

    use ed25519_dalek::{Signer, SigningKey};
    use frankenengine_node::control_plane::fleet_http_server::{
        FLEET_HTTP_LISTENING, FleetControlPlaneService, FleetHttpServerConfig,
        FleetHttpServerControl, FleetNodeCredentials, serve_fleet_control_plane,
    };
    use frankenengine_node::control_plane::fleet_transport::{
        FLEET_EPOCH_BARRIER_CERTIFIED_DRAIN_SCOPE, FleetEpochCommitSigner,
        NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA, NativeSessionDrainAttestation,
        NativeSessionDrainCheckpoint, SeqlockControlPage, fleet_application_checkpoint,
    };
    use frankenengine_node::control_plane::fleet_transport_http::{
        FleetHttpEpochBarrierRequest, HttpFleetTransport,
    };
    use sha2::{Digest, Sha256};

    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("coordinator-state");
    let operator_token = "op-token-0123456789abcdef0123456789abcdef";
    let node_a_token = "node-a-token-0123456789abcdef0123456789ab";
    let node_b_token = "node-b-token-0123456789abcdef0123456789ab";
    let sup_a = SigningKey::from_bytes(&[0x31; 32]);
    let sup_b = SigningKey::from_bytes(&[0x42; 32]);

    let creds_json = serde_json::to_vec(&serde_json::json!({
        "schema_version": "franken-node/fleet-node-credentials/v1",
        "nodes": [
            {
                "zone_id": "east",
                "node_id": "node-a",
                "token_sha256": hex::encode(Sha256::digest(node_a_token.as_bytes())),
                "supervisor_public_key_hex": hex::encode(sup_a.verifying_key().as_bytes()),
            },
            {
                "zone_id": "east",
                "node_id": "node-b",
                "token_sha256": hex::encode(Sha256::digest(node_b_token.as_bytes())),
                "supervisor_public_key_hex": hex::encode(sup_b.verifying_key().as_bytes()),
            }
        ]
    }))
    .expect("credentials json");
    let creds = FleetNodeCredentials::from_json(&creds_json).expect("valid enrolled credentials");
    let service = Arc::new(
        FleetControlPlaneService::open(state_dir.clone(), operator_token)
            .expect("open service")
            .with_node_credentials(creds)
            .expect("attach enrolled node credentials")
            .with_epoch_commit_signer(
                FleetEpochCommitSigner::new("coordinator-cli", SigningKey::from_bytes(&[0x53; 32]))
                    .expect("coordinator signing identity"),
            )
            .expect("attach independent coordinator signer"),
    );
    let control = FleetHttpServerControl::new();
    let server_control = Arc::clone(&control);
    let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
    let server = std::thread::spawn(move || {
        serve_fleet_control_plane(
            service,
            &FleetHttpServerConfig {
                bind: "127.0.0.1:0".to_string(),
                max_requests: None,
            },
            server_control,
            Arc::new(move |ev| {
                if ev.event_code == FLEET_HTTP_LISTENING
                    && let Some(addr) = &ev.bound_addr
                {
                    let _ = addr_tx.send(addr.clone());
                }
            }),
        )
    });
    let bound = addr_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("server listening");
    let base_url = format!("http://{bound}");
    let operator_token_path = dir.path().join("operator.token");
    let node_token_path = dir.path().join("node.token");
    std::fs::write(&operator_token_path, operator_token).expect("operator token file");
    std::fs::write(&node_token_path, node_a_token).expect("node token file");
    let run_cli = |token_path: &std::path::Path, args: &[&str]| {
        franken_node_command()
            .current_dir(dir.path())
            .args(args)
            .env("FRANKEN_NODE_FLEET_CONTROL_PLANE_URL", &base_url)
            .env("FRANKEN_NODE_FLEET_CONTROL_PLANE_TOKEN_PATH", token_path)
            .env_remove("FRANKEN_NODE_PROFILE")
            .env_remove("FRANKEN_NODE_FLEET_STATE_DIR")
            .output()
            .expect("run fleet CLI")
    };
    let certify_cli = |token_path: &std::path::Path, trace_id: &str| {
        run_cli(
            token_path,
            &[
                "fleet",
                "certify-quiescence",
                "--id",
                trace_id,
                "--initiator",
                "cli-maintenance-operator",
                "--reason",
                "certify the held native population",
                "--trace-id",
                trace_id,
                "--stale-after-secs",
                "900",
                "--json",
            ],
        )
    };
    let assert_cli_refusal = |output: Output, expected: &str| {
        assert!(!output.status.success());
        let report = json_stdout(&output, "live certification CLI refusal");
        assert_eq!(report["schema_version"], "franken-node/fleet-error-cli/v1");
        assert_eq!(report["command"], "fleet.certify-quiescence");
        assert_eq!(report["ok"], false);
        assert_eq!(report["transport"], "http");
        assert_eq!(report["live_control_plane"], false);
        assert!(
            report["error"].as_str().unwrap().contains(expected),
            "{report}"
        );
        assert!(report.get("certificate").is_none());
    };

    let mut operator = HttpFleetTransport::new(&base_url, operator_token, Duration::from_secs(5))
        .expect("operator");
    let mut agent_a =
        HttpFleetTransport::new(&base_url, node_a_token, Duration::from_secs(5)).expect("agent a");
    let mut agent_b =
        HttpFleetTransport::new(&base_url, node_b_token, Duration::from_secs(5)).expect("agent b");
    operator.initialize().expect("operator init");

    let quarantine = FleetActionRecord {
        action_id: "quarantine-epoch-drill".to_string(),
        emitted_at: Utc::now(),
        action: FleetAction::Quarantine {
            zone_id: "east".to_string(),
            incident_id: "inc-epoch-1".to_string(),
            target_id: "npm:@acme/compromised".to_string(),
            target_kind: FleetTargetKind::Extension,
            quarantine_version: 5,
            reason: "contain compromised extension".to_string(),
        },
    };
    operator
        .publish_action(&quarantine)
        .expect("publish quarantine");
    let hold = FleetActionRecord {
        action_id: "hold-epoch-drill".to_string(),
        emitted_at: Utc::now(),
        action: FleetAction::NativeSessionHold {
            zone_id: "east".to_string(),
            reason: "close admissions while certifying the enrolled population".to_string(),
        },
    };
    operator.publish_action(&hold).expect("publish hold");
    let actions = operator.list_actions().expect("actions");
    let expected = fleet_application_checkpoint(&actions, "east").expect("checkpoint");

    // Fault cut 1: missing node-b drain must abort the epoch barrier (HTTP 409).
    let make_heartbeat = |node_id: &str, key: &SigningKey, generation: u64, fence_held: bool| {
        let now = Utc::now();
        let mut drain = NativeSessionDrainCheckpoint {
            applied_actions: expected.clone(),
            session_set_sha256: format!("{generation:02x}").repeat(32),
            admitted_sessions: 3,
            terminal_sessions: 3,
            pending_sessions: 0,
            indeterminate_sessions: 0,
            fence_held,
            supervisor_attestation: None,
        };
        let mut attestation = NativeSessionDrainAttestation {
            schema_version: NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA.to_string(),
            node_id: node_id.to_string(),
            zone_id: "east".to_string(),
            drain_id: uuid::Uuid::now_v7().to_string(),
            generation,
            project_root_sha256: hex::encode(Sha256::digest(node_id.as_bytes())),
            observed_at: now,
            product_root_key_id: format!("ed25519:{}", hex::encode(key.verifying_key().as_bytes())),
            checkpoint_sha256: drain.observation_sha256().expect("checkpoint sha256"),
            signature_hex: String::new(),
        };
        attestation.signature_hex = hex::encode(
            key.sign(&attestation.signing_payload().expect("payload"))
                .to_bytes(),
        );
        drain.supervisor_attestation = Some(attestation);
        NodeStatus {
            zone_id: "east".to_string(),
            node_id: node_id.to_string(),
            last_seen: now,
            quarantine_version: 5,
            health: if fence_held {
                NodeHealth::Maintenance
            } else {
                NodeHealth::Healthy
            },
            applied_actions: Some(expected.clone()),
            native_session_drain: Some(drain),
        }
    };

    agent_a
        .upsert_node_status(&make_heartbeat("node-a", &sup_a, 1, true))
        .expect("node-a heartbeat");
    let missing_err = operator
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "quarantine-epoch-advance".to_string(),
            trace_id: "trace-http-missing".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: None,
            expected_action_log: None,
        })
        .expect_err("missing node-b must abort epoch barrier")
        .to_string();
    assert!(missing_err.contains("HTTP 409"), "{missing_err}");
    assert_cli_refusal(
        certify_cli(&operator_token_path, "trace-cli-missing"),
        "HTTP 409",
    );
    assert_cli_refusal(
        certify_cli(&node_token_path, "trace-cli-node-authority"),
        "HTTP 403",
    );

    // A signed completed observation with admissions reopened cannot certify
    // the current population even while its action snapshot still contains the hold.
    agent_b
        .upsert_node_status(&make_heartbeat("node-b", &sup_b, 1, false))
        .expect("node-b released-fence heartbeat");
    let unfenced_err = operator
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "quarantine-epoch-advance".to_string(),
            trace_id: "trace-http-unfenced".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: None,
            expected_action_log: None,
        })
        .expect_err("a released admission fence must not certify quiescence")
        .to_string();
    assert!(unfenced_err.contains("HTTP 409"), "{unfenced_err}");
    assert_cli_refusal(
        certify_cli(&operator_token_path, "trace-cli-unfenced"),
        "HTTP 409",
    );

    // Both supervisors now attest terminal populations under retained fences.
    agent_b
        .upsert_node_status(&make_heartbeat("node-b", &sup_b, 2, true))
        .expect("node-b held heartbeat");
    let certified = operator
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "quarantine-epoch-advance".to_string(),
            trace_id: "trace-http-commit".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: None,
            expected_action_log: None,
        })
        .expect("both enrolled supervisors attested terminal drains");
    assert!(certified.evidence.fleet_quiescence_certified);
    assert_eq!(
        certified.evidence.scope,
        FLEET_EPOCH_BARRIER_CERTIFIED_DRAIN_SCOPE
    );
    assert!(certified.certificate.fleet_quiescence_certified);
    assert_eq!(certified.certificate.pre_epoch, 0);
    assert_eq!(certified.certificate.committed_epoch, 1);
    assert_eq!(certified.certificate.participants.len(), 2);
    for participant in &certified.certificate.participants {
        assert_eq!(participant.active_hold_ids, [hold.action_id.as_str()]);
    }

    // The installed command must reach the authenticated mutation and retain
    // the full validated certificate, rather than reporting a local hold as
    // distributed quiescence. Each new operation advances exactly one epoch;
    // retrying its stable ID recovers the original committed observation.
    let output = certify_cli(&operator_token_path, "trace-cli-certified");
    assert!(
        output.status.success(),
        "certification CLI failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let report = json_stdout(&output, "live certification CLI success");
    assert_eq!(
        report["schema_version"],
        "franken-node/fleet-quiescence-cli/v2"
    );
    assert_eq!(report["command"], "fleet.certify-quiescence");
    assert_eq!(report["ok"], true);
    assert_eq!(report["transport"], "http");
    assert_eq!(report["live_control_plane"], true);
    assert_eq!(report["control_plane_url"], base_url);
    assert_eq!(report["certificate"]["pre_epoch"], 1);
    assert_eq!(report["certificate"]["committed_epoch"], 2);
    assert_eq!(report["certificate"]["trace_id"], "trace-cli-certified");
    assert_eq!(report["certificate"]["operation_id"], "trace-cli-certified");
    assert_eq!(report["already_committed"], false);
    assert!(report["commit_proof"].is_object());
    assert_eq!(
        report["certificate"]["initiator"],
        "cli-maintenance-operator"
    );
    assert_eq!(
        report["certificate"]["reason"],
        "certify the held native population"
    );
    assert_eq!(report["certificate"]["fleet_quiescence_certified"], true);
    assert_eq!(
        report["certificate"]["participants"],
        serde_json::to_value(&certified.certificate.participants).unwrap(),
    );
    assert_eq!(
        report["evidence"]["scope"],
        FLEET_EPOCH_BARRIER_CERTIFIED_DRAIN_SCOPE
    );
    assert_eq!(report["evidence"]["complete"], true);
    assert_eq!(report["evidence"]["fleet_quiescence_certified"], true);
    assert_eq!(report["evidence"]["stale_after"]["secs"], 300);
    assert_eq!(report["evidence"]["nodes"].as_array().unwrap().len(), 2);
    assert_eq!(
        operator.list_actions().unwrap(),
        actions,
        "certification must retain the holds"
    );

    let retried_output = certify_cli(&operator_token_path, "trace-cli-certified");
    assert!(
        retried_output.status.success(),
        "CLI retry failed: {} {}",
        String::from_utf8_lossy(&retried_output.stdout),
        String::from_utf8_lossy(&retried_output.stderr),
    );
    let retried = json_stdout(&retried_output, "live certification CLI exact retry");
    assert_eq!(retried["already_committed"], true);
    assert_eq!(retried["certificate"], report["certificate"]);
    assert_eq!(retried["evidence"], report["evidence"]);
    assert_eq!(retried["commit_proof"], report["commit_proof"]);

    let seqlock = SeqlockControlPage::read_shared_page(&state_dir.join("seqlock.page"))
        .expect("seqlock page persisted on epoch commit");
    assert_eq!(seqlock.control_epoch, 2);
    assert_eq!(seqlock.quarantine_version, 5);
    assert_eq!(seqlock.active_hold_count, 1);
    assert_eq!(seqlock.action_count, 2);

    // Replaying the still-valid held observations after a coordinator-visible
    // resume must not advance the epoch or silently certify a later admission.
    operator
        .publish_action(&FleetActionRecord {
            action_id: "resume-epoch-drill".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::NativeSessionResume {
                zone_id: "east".to_string(),
                hold_action_id: hold.action_id,
                reason: Some("explicitly reopen admissions".to_string()),
            },
        })
        .expect("publish resume");
    let exported = run_cli(
        &operator_token_path,
        &[
            "fleet",
            "export-epoch",
            "--id",
            "trace-cli-certified",
            "--json",
        ],
    );
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stdout)
    );
    let exported = json_stdout(&exported, "read-only CLI history after admission resume");
    assert_eq!(exported["command"], "fleet.export-epoch");
    assert_eq!(exported["schema_version"], report["schema_version"]);
    assert_eq!(exported["already_committed"], true);
    assert_eq!(exported["commit_proof"], report["commit_proof"]);
    assert_eq!(exported["certificate"], report["certificate"]);
    assert_eq!(exported["evidence"], report["evidence"]);

    let historical_output = certify_cli(&operator_token_path, "trace-cli-certified");
    assert!(
        historical_output.status.success(),
        "historical CLI receipt must remain recoverable: {} {}",
        String::from_utf8_lossy(&historical_output.stdout),
        String::from_utf8_lossy(&historical_output.stderr),
    );
    let historical = json_stdout(&historical_output, "CLI history after admission resume");
    assert_eq!(historical["already_committed"], true);
    assert_eq!(historical["certificate"], report["certificate"]);
    assert_eq!(historical["evidence"], report["evidence"]);
    let resumed_err = operator
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "reject resumed hold".to_string(),
            trace_id: "trace-http-resumed".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: None,
            expected_action_log: None,
        })
        .expect_err("a resumed hold must invalidate the old held observation")
        .to_string();
    assert!(resumed_err.contains("HTTP 409"), "{resumed_err}");
    assert_cli_refusal(
        certify_cli(&operator_token_path, "trace-cli-resumed"),
        "HTTP 409",
    );
    assert_eq!(
        SeqlockControlPage::read_shared_page(&state_dir.join("seqlock.page"))
            .expect("last committed epoch page")
            .control_epoch,
        2
    );

    control.request_shutdown();
    assert!(server.join().expect("server thread").expect("server exit") > 0);
}

#[test]
fn fleet_http_epoch_barrier_survives_coordinator_restart_and_refuses_stale_or_indeterminate_drains()
{
    use std::{io::Write as _, net::TcpStream, sync::Arc};

    use ed25519_dalek::{Signer, SigningKey};
    use frankenengine_node::control_plane::fleet_http_server::{
        FLEET_HTTP_LISTENING, FleetControlPlaneService, FleetHttpServerConfig,
        FleetHttpServerControl, FleetNodeCredentials, serve_fleet_control_plane,
    };
    use frankenengine_node::control_plane::fleet_transport::{
        FLEET_EPOCH_BARRIER_CERTIFIED_DRAIN_SCOPE, FleetEpochCommitSigner,
        NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA, NativeSessionDrainAttestation,
        NativeSessionDrainCheckpoint, SeqlockControlPage, fleet_action_log_checkpoint,
        fleet_application_checkpoint,
    };
    use frankenengine_node::control_plane::fleet_transport_durable::count_active_quarantine_actions;
    use frankenengine_node::control_plane::fleet_transport_http::{
        FleetHttpEpochBarrierRequest, HttpFleetTransport,
    };
    use sha2::{Digest, Sha256};

    let dir = tempdir().expect("tempdir");
    let state_dir = dir.path().join("coordinator-restart-state");
    let operator_token = "op-restart-token-0123456789abcdef0123456789";
    let node_a_token = "node-a-restart-token-0123456789abcdef012345";
    let node_b_token = "node-b-restart-token-0123456789abcdef012345";
    let sup_a = SigningKey::from_bytes(&[0x51; 32]);
    let sup_b = SigningKey::from_bytes(&[0x62; 32]);
    let coordinator_key = SigningKey::from_bytes(&[0x73; 32]);

    let make_creds = || {
        let creds_json = serde_json::to_vec(&serde_json::json!({
            "schema_version": "franken-node/fleet-node-credentials/v1",
            "nodes": [
                {
                    "zone_id": "east",
                    "node_id": "node-a",
                    "token_sha256": hex::encode(Sha256::digest(node_a_token.as_bytes())),
                    "supervisor_public_key_hex": hex::encode(sup_a.verifying_key().as_bytes()),
                },
                {
                    "zone_id": "east",
                    "node_id": "node-b",
                    "token_sha256": hex::encode(Sha256::digest(node_b_token.as_bytes())),
                    "supervisor_public_key_hex": hex::encode(sup_b.verifying_key().as_bytes()),
                }
            ]
        }))
        .expect("credentials json");
        FleetNodeCredentials::from_json(&creds_json).expect("valid enrolled credentials")
    };

    let spawn_coordinator = |state_dir: PathBuf| {
        let service = Arc::new(
            FleetControlPlaneService::open(state_dir, operator_token)
                .expect("open service")
                .with_node_credentials(make_creds())
                .expect("attach enrolled node credentials")
                .with_epoch_commit_signer(
                    FleetEpochCommitSigner::new("coordinator-restart", coordinator_key.clone())
                        .expect("coordinator signing identity"),
                )
                .expect("attach independent coordinator signer"),
        );
        let service_for_server = Arc::clone(&service);
        let control = FleetHttpServerControl::new();
        let server_control = Arc::clone(&control);
        let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
        let server = std::thread::spawn(move || {
            serve_fleet_control_plane(
                service_for_server,
                &FleetHttpServerConfig {
                    bind: "127.0.0.1:0".to_string(),
                    max_requests: None,
                },
                server_control,
                Arc::new(move |ev| {
                    if ev.event_code == FLEET_HTTP_LISTENING
                        && let Some(addr) = &ev.bound_addr
                    {
                        let _ = addr_tx.send(addr.clone());
                    }
                }),
            )
        });
        let bound = addr_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("server listening");
        (service, control, server, format!("http://{bound}"))
    };

    let make_heartbeat = |node_id: &str,
                          key: &SigningKey,
                          expected: &frankenengine_node::control_plane::fleet_transport::FleetApplicationCheckpoint,
                          generation: u64,
                          admitted_sessions: u64,
                          indeterminate_sessions: u64,
                          quarantine_version: u64| {
        let now = Utc::now();
        let terminal_sessions = admitted_sessions.saturating_sub(indeterminate_sessions);
        let mut drain = NativeSessionDrainCheckpoint {
            applied_actions: expected.clone(),
            session_set_sha256: hex::encode(Sha256::digest(
                format!("{node_id}:{generation}:{admitted_sessions}:{indeterminate_sessions}")
                    .as_bytes(),
            )),
            admitted_sessions,
            terminal_sessions,
            pending_sessions: 0,
            indeterminate_sessions,
            fence_held: true,
            supervisor_attestation: None,
        };
        let mut attestation = NativeSessionDrainAttestation {
            schema_version: NATIVE_SESSION_DRAIN_ATTESTATION_SCHEMA.to_string(),
            node_id: node_id.to_string(),
            zone_id: "east".to_string(),
            drain_id: uuid::Uuid::now_v7().to_string(),
            generation,
            project_root_sha256: hex::encode(Sha256::digest(node_id.as_bytes())),
            observed_at: now,
            product_root_key_id: format!("ed25519:{}", hex::encode(key.verifying_key().as_bytes())),
            checkpoint_sha256: drain.observation_sha256().expect("checkpoint sha256"),
            signature_hex: String::new(),
        };
        attestation.signature_hex = hex::encode(
            key.sign(&attestation.signing_payload().expect("payload"))
                .to_bytes(),
        );
        drain.supervisor_attestation = Some(attestation);
        NodeStatus {
            zone_id: "east".to_string(),
            node_id: node_id.to_string(),
            last_seen: now,
            quarantine_version,
            health: if indeterminate_sessions > 0 {
                NodeHealth::Degraded
            } else {
                NodeHealth::Maintenance
            },
            applied_actions: (indeterminate_sessions == 0).then(|| expected.clone()),
            native_session_drain: Some(drain),
        }
    };

    // --- Coordinator Incarnation 1: commit epoch 0 -> 1 ---
    let (service_1, control_1, server_1, base_url_1) = spawn_coordinator(state_dir.clone());
    assert_eq!(service_1.seqlock_page().read_safepoint().control_epoch, 0);

    let mut operator_1 =
        HttpFleetTransport::new(&base_url_1, operator_token, Duration::from_secs(5))
            .expect("operator 1");
    let mut agent_a_1 = HttpFleetTransport::new(&base_url_1, node_a_token, Duration::from_secs(5))
        .expect("agent a 1");
    let mut agent_b_1 = HttpFleetTransport::new(&base_url_1, node_b_token, Duration::from_secs(5))
        .expect("agent b 1");
    operator_1.initialize().expect("operator init");

    operator_1
        .publish_action(&FleetActionRecord {
            action_id: "quarantine-owner-1".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "east".to_string(),
                incident_id: "inc-restart-1".to_string(),
                target_id: "npm:@acme/compromised".to_string(),
                target_kind: FleetTargetKind::Extension,
                quarantine_version: 7,
                reason: "primary quarantine owner".to_string(),
            },
        })
        .expect("publish quarantine 1");
    operator_1
        .publish_action(&FleetActionRecord {
            action_id: "quarantine-owner-2".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Quarantine {
                zone_id: "east".to_string(),
                incident_id: "inc-restart-2".to_string(),
                target_id: "npm:@acme/compromised".to_string(),
                target_kind: FleetTargetKind::Extension,
                quarantine_version: 8,
                reason: "secondary quarantine owner".to_string(),
            },
        })
        .expect("publish quarantine 2");
    operator_1
        .publish_action(&FleetActionRecord {
            action_id: "hold-restart-1".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::NativeSessionHold {
                zone_id: "east".to_string(),
                reason: "fence admissions during epoch 1 transition".to_string(),
            },
        })
        .expect("publish hold 1");

    let actions_1 = operator_1.list_actions().expect("actions 1");
    let expected_1 = fleet_application_checkpoint(&actions_1, "east").expect("checkpoint 1");
    agent_a_1
        .upsert_node_status(&make_heartbeat("node-a", &sup_a, &expected_1, 1, 2, 0, 8))
        .expect("node-a heartbeat 1");
    agent_b_1
        .upsert_node_status(&make_heartbeat("node-b", &sup_b, &expected_1, 1, 4, 0, 8))
        .expect("node-b heartbeat 1");

    let request_1 = FleetHttpEpochBarrierRequest {
        initiator: "ops-root".to_string(),
        reason: "epoch-1-commit".to_string(),
        trace_id: "trace-restart-epoch-1".to_string(),
        stale_after: Duration::from_secs(301),
        operation_id: Some("epoch-restart-operation-1".to_string()),
        expected_action_log: Some(fleet_action_log_checkpoint(&actions_1).expect("full log 1")),
    };
    // Send a real HTTP mutation and lose its response at the caller. Observe
    // only the coordinator's commit cache; no response is read from this socket.
    let body = serde_json::to_vec(&request_1).expect("first request body");
    let mut lost_response = TcpStream::connect(
        base_url_1
            .strip_prefix("http://")
            .expect("loopback coordinator"),
    )
    .expect("connect lost-response request");
    lost_response
        .set_write_timeout(Some(Duration::from_secs(5)))
        .expect("bound lost-response request write");
    write!(
        lost_response,
        "POST /v2/fleet/epoch-barrier HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {operator_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len(),
    )
    .expect("send lost-response request headers");
    lost_response
        .write_all(&body)
        .expect("send lost-response body");
    let commit_deadline = Instant::now() + Duration::from_secs(5);
    while service_1.seqlock_page().read_safepoint().control_epoch != 1 {
        assert!(
            Instant::now() < commit_deadline,
            "coordinator did not commit the request whose response was lost",
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(lost_response);

    // Export is read-only and supplies the independent comparison oracle. It
    // does not renew the original observations or execute another barrier.
    let cert_1 = operator_1
        .export_epoch_commit(1)
        .expect("export original commit");
    assert_eq!(cert_1.certificate.pre_epoch, 0);
    assert_eq!(cert_1.certificate.committed_epoch, 1);
    assert_eq!(
        cert_1.certificate.operation_id.as_deref(),
        Some("epoch-restart-operation-1"),
    );
    cert_1
        .commit_proof
        .as_ref()
        .expect("independent commit proof")
        .verify_with_coordinator(
            &cert_1.evidence,
            &cert_1.certificate,
            "coordinator-restart",
            &coordinator_key.verifying_key(),
        )
        .expect("authenticate committed certificate against the enrolled coordinator");
    assert_eq!(service_1.seqlock_page().read_safepoint().control_epoch, 1);

    // Shut down Coordinator Incarnation 1 and corrupt its derived seqlock cache
    // to prove Incarnation 2 rehydrates authority strictly from durable SQLite.
    control_1.request_shutdown();
    assert!(server_1.join().expect("server 1").expect("server 1 exit") > 0);
    drop(service_1);
    std::fs::write(state_dir.join("seqlock.page"), b"corrupt-cache")
        .expect("corrupt derived seqlock file before restart");

    // --- Coordinator Incarnation 2: restart over durable SQLite state ---
    let (service_2, control_2, server_2, base_url_2) = spawn_coordinator(state_dir.clone());
    let recovered_safepoint = service_2.seqlock_page().read_safepoint();
    assert_eq!(
        recovered_safepoint.control_epoch, 1,
        "restarted coordinator must rehydrate control_epoch=1 from durable SQLite"
    );
    assert_eq!(recovered_safepoint.quarantine_version, 8);
    assert_eq!(recovered_safepoint.active_hold_count, 1);
    assert_eq!(recovered_safepoint.action_count, 3);
    assert_eq!(
        SeqlockControlPage::read_shared_page(&state_dir.join("seqlock.page"))
            .expect("rewritten shared seqlock page on restart")
            .control_epoch,
        1
    );

    let mut operator_2 =
        HttpFleetTransport::new(&base_url_2, operator_token, Duration::from_secs(5))
            .expect("operator 2");
    let mut agent_a_2 = HttpFleetTransport::new(&base_url_2, node_a_token, Duration::from_secs(5))
        .expect("agent a 2");
    let mut agent_b_2 = HttpFleetTransport::new(&base_url_2, node_b_token, Duration::from_secs(5))
        .expect("agent b 2");

    // An exact retry recovers the old signed commit before any node has
    // authenticated to this coordinator incarnation. It must not require a
    // second barrier or substitute fresh evidence for the response we lost.
    let recovered_1 = operator_2
        .certify_epoch_barrier(&request_1)
        .expect("recover lost committed response after coordinator restart");
    assert!(recovered_1.already_committed);
    assert_eq!(recovered_1.certificate, cert_1.certificate);
    assert_eq!(recovered_1.evidence, cert_1.evidence);
    assert_eq!(recovered_1.commit_proof, cert_1.commit_proof);
    assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 1);

    // The operation ID owns the exact original request, including a freshness
    // window that clamps to the same 300-second policy limit and whether the
    // caller supplied a checkpoint. A convenient conflicting retry cannot
    // acquire the first request's durable receipt.
    for field in 0..7 {
        let mut conflict = request_1.clone();
        match field {
            0 => conflict.initiator.push_str("-other"),
            1 => conflict.reason.push_str("-other"),
            2 => conflict.trace_id.push_str("-other"),
            3 => conflict.stale_after = Duration::from_secs(302),
            4 => conflict.expected_action_log = None,
            5 => {
                conflict
                    .expected_action_log
                    .as_mut()
                    .unwrap()
                    .actions_sha256 = "ff".repeat(32);
            }
            6 => {
                conflict.expected_action_log.as_mut().unwrap().action_count += 1;
            }
            _ => unreachable!(),
        }
        let error = operator_2
            .certify_epoch_barrier(&conflict)
            .expect_err("conflicting reuse must not recover the original commit")
            .to_string();
        assert!(error.contains("HTTP 409"), "field={field}: {error}");
        assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 1);
    }

    // Fault cut A: a different operation must evaluate current authority.
    // Retained pre-restart heartbeats cannot certify epoch 1 -> 2 before
    // enrolled agents re-authenticate to the new coordinator incarnation.
    let mut fresh_after_restart = request_1.clone();
    fresh_after_restart.operation_id = Some("epoch-new-operation-after-restart".to_string());
    let unauthenticated_restart_err = operator_2
        .certify_epoch_barrier(&fresh_after_restart)
        .expect_err("retained pre-restart heartbeats must not certify a post-restart barrier")
        .to_string();
    assert!(
        unauthenticated_restart_err.contains("HTTP 409"),
        "{unauthenticated_restart_err}"
    );

    // Fault cut B: releasing incident 1 must NOT discard incident 2's quarantine on the same target.
    operator_2
        .publish_action(&FleetActionRecord {
            action_id: "release-owner-1".to_string(),
            emitted_at: Utc::now(),
            action: FleetAction::Release {
                zone_id: "east".to_string(),
                incident_id: "inc-restart-1".to_string(),
                reason: Some("resolved primary incident only".to_string()),
            },
        })
        .expect("release incident 1");
    let actions_after_partial_release = operator_2.list_actions().expect("actions 2");
    assert_eq!(
        count_active_quarantine_actions(&state_dir).expect("durable active quarantine count"),
        1,
        "releasing one quarantine incident must preserve overlapping second quarantine owner in durable SQLite"
    );
    let mut active_owners = std::collections::BTreeMap::<String, (String, String)>::new();
    for record in &actions_after_partial_release {
        match &record.action {
            FleetAction::Quarantine {
                zone_id,
                incident_id,
                target_id,
                ..
            } => {
                active_owners.insert(incident_id.clone(), (zone_id.clone(), target_id.clone()));
            }
            FleetAction::Release { incident_id, .. } => {
                active_owners.remove(incident_id);
            }
            _ => {}
        }
    }
    assert_eq!(
        active_owners.get("inc-restart-2"),
        Some(&("east".to_string(), "npm:@acme/compromised".to_string())),
        "releasing inc-restart-1 must leave inc-restart-2 active on npm:@acme/compromised"
    );
    assert!(!active_owners.contains_key("inc-restart-1"));

    // Fault cut C: unknown pre-crash obligation (`indeterminate_sessions > 0`) on node-a
    // prevents certified quiescence and keeps committed epoch at 1.
    let expected_2 =
        fleet_application_checkpoint(&actions_after_partial_release, "east").expect("checkpoint 2");
    agent_a_2
        .upsert_node_status(&make_heartbeat("node-a", &sup_a, &expected_2, 2, 3, 1, 8))
        .expect("node-a indeterminate heartbeat");
    agent_b_2
        .upsert_node_status(&make_heartbeat("node-b", &sup_b, &expected_2, 2, 4, 0, 8))
        .expect("node-b clean heartbeat");
    let indeterminate_err = operator_2
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "reject-indeterminate-obligation".to_string(),
            trace_id: "trace-restart-indeterminate".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: Some("epoch-indeterminate-operation".to_string()),
            expected_action_log: Some(
                fleet_action_log_checkpoint(&actions_after_partial_release).unwrap(),
            ),
        })
        .expect_err("unknown pre-crash obligation must block certified quiescence")
        .to_string();
    assert!(
        indeterminate_err.contains("HTTP 409"),
        "{indeterminate_err}"
    );
    assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 1);

    // Recovery still returns only the old population after the action log
    // changes and a later admission becomes indeterminate. The new operation
    // above remains refused; replaying an old receipt does not certify it.
    let historical = operator_2
        .certify_epoch_barrier(&request_1)
        .expect("retain exact historical commit despite new indeterminate population");
    assert!(historical.already_committed);
    assert_eq!(historical.certificate, cert_1.certificate);
    assert_eq!(historical.evidence, cert_1.evidence);
    assert_eq!(historical.commit_proof, cert_1.commit_proof);
    assert_eq!(historical.certificate.participants[0].admitted_sessions, 2);
    assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 1);

    // Once node-a resolves its obligation under the held fence and signs generation 3,
    // Coordinator Incarnation 2 advances monotonically from recovered epoch 1 -> 2.
    agent_a_2
        .upsert_node_status(&make_heartbeat("node-a", &sup_a, &expected_2, 3, 3, 0, 8))
        .expect("node-a resolved heartbeat");
    let mut stale_checkpoint = request_1.clone();
    stale_checkpoint.operation_id = Some("epoch-stale-checkpoint-operation".to_string());
    let error = operator_2
        .certify_epoch_barrier(&stale_checkpoint)
        .expect_err("a new operation must reject the obsolete reviewed action snapshot")
        .to_string();
    assert!(error.contains("HTTP 409"), "{error}");
    assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 1);
    let cert_2 = operator_2
        .certify_epoch_barrier(&FleetHttpEpochBarrierRequest {
            initiator: "ops-root".to_string(),
            reason: "post-restart-epoch-2-commit".to_string(),
            trace_id: "trace-restart-epoch-2".to_string(),
            stale_after: Duration::from_secs(30),
            operation_id: Some("epoch-restart-operation-2".to_string()),
            expected_action_log: Some(
                fleet_action_log_checkpoint(&actions_after_partial_release).unwrap(),
            ),
        })
        .expect("commit epoch 2 after restart and obligation resolution");
    assert!(!cert_2.already_committed);
    assert!(cert_2.evidence.fleet_quiescence_certified);
    assert_eq!(
        cert_2.evidence.scope,
        FLEET_EPOCH_BARRIER_CERTIFIED_DRAIN_SCOPE
    );
    assert_eq!(
        cert_2.certificate.pre_epoch, 1,
        "coordinator restart must continue from durable epoch 1 rather than resetting to 0"
    );
    assert_eq!(cert_2.certificate.committed_epoch, 2);
    assert_eq!(service_2.seqlock_page().read_safepoint().control_epoch, 2);
    assert_eq!(
        SeqlockControlPage::read_shared_page(&state_dir.join("seqlock.page"))
            .expect("epoch 2 shared seqlock page")
            .control_epoch,
        2
    );

    // Recovering epoch 1 after epoch 2 must not republish epoch 1's stale
    // seqlock cache or acquire a third epoch, even though the receipt is valid.
    let cache_before_retry = std::fs::read(state_dir.join("seqlock.page")).unwrap();
    let historical_again = operator_2
        .certify_epoch_barrier(&request_1)
        .expect("old operation remains recoverable after a later commit");
    assert!(historical_again.already_committed);
    assert_eq!(historical_again.certificate, cert_1.certificate);
    assert_eq!(historical_again.evidence, cert_1.evidence);
    assert_eq!(historical_again.commit_proof, cert_1.commit_proof);
    let current = service_2.seqlock_page().read_safepoint();
    assert_eq!(current.control_epoch, 2);
    assert_eq!(current.quarantine_version, 8);
    assert_eq!(current.active_hold_count, 1);
    assert_eq!(current.action_count, 4);
    assert_eq!(
        std::fs::read(state_dir.join("seqlock.page")).unwrap(),
        cache_before_retry,
        "historical receipt recovery must not rewrite the derived control cache",
    );
    use frankenengine_node::control_plane::fleet_transport::FleetEpochCommitLookup;
    let by_id = operator_2
        .find_epoch_commit(&FleetEpochCommitLookup::OperationId(
            "epoch-restart-operation-1".to_owned(),
        ))
        .expect("recover the lost epoch number by ID without resubmitting a barrier");
    assert_eq!(by_id.certificate, cert_1.certificate);
    assert_eq!(by_id.commit_proof, cert_1.commit_proof);
    assert_eq!(by_id.evidence, cert_1.evidence);
    assert!(by_id.already_committed);
    let missing = operator_2
        .find_epoch_commit(&FleetEpochCommitLookup::OperationId(
            "uncommitted-operation".to_owned(),
        ))
        .expect_err("a read cannot create an uncommitted operation");
    assert!(missing.to_string().contains("HTTP 404"), "{missing}");
    assert_eq!(
        std::fs::read(state_dir.join("seqlock.page")).unwrap(),
        cache_before_retry
    );
    assert!(operator_2.export_epoch_commit(3).is_err());
    assert_eq!(
        operator_2.list_actions().unwrap(),
        actions_after_partial_release,
        "certification retries must not change holds or action history",
    );

    control_2.request_shutdown();
    assert!(server_2.join().expect("server 2").expect("server 2 exit") > 0);
}

fn assert_rollout_receipt_signature(report: &serde_json::Value, key: &ed25519_dalek::SigningKey) {
    let receipt = &report["receipt"];
    let canonical = canonical_fleet_convergence_receipt_payload(&receipt["payload"]).unwrap();
    let signature = ed25519_dalek::Signature::from_slice(
        &hex::decode(receipt["signature"]["signature_hex"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    key.verifying_key()
        .verify_strict(&canonical, &signature)
        .unwrap();
    assert_eq!(
        receipt["signature"]["public_key_hex"],
        hex::encode(key.verifying_key().to_bytes())
    );
}

#[test]
fn fleet_policy_rollout_refuses_missing_signer_before_hold_and_emits_one_signed_timeout_report() {
    let project = tempdir().expect("rollout project");
    let fleet_dir = project.path().join("fleet-state");
    let config_home = project.path().join("isolated-config");
    std::fs::write(
        project.path().join("policy.json"),
        r#"{"block_private_network":true}"#,
    )
    .unwrap();
    let args = [
        "fleet",
        "policy",
        "rollout",
        "--id",
        "cli-rollout-42",
        "--zone",
        "east",
        "--file",
        "policy.json",
        "--revision",
        "1",
        "--timeout-seconds",
        "1",
        "--poll-interval-ms",
        "10",
        "--json",
    ];
    let missing = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &args,
        &fleet_dir,
        &[("XDG_CONFIG_HOME", config_home.to_str().unwrap())],
    );
    assert!(!missing.status.success());
    let refusal = json_stdout(&missing, "missing rollout signer");
    assert_eq!(refusal["schema_version"], "franken-node/fleet-error-cli/v1");
    assert!(
        refusal["error"]
            .as_str()
            .unwrap()
            .contains("configured fleet-level signing key")
    );
    assert!(
        !fleet_dir.exists(),
        "no transport or hold may be created before signer resolution"
    );
    assert!(
        !project
            .path()
            .join(".franken-node/keys/receipt-signing.key")
            .exists()
    );

    let (key_path, key) = write_test_signing_key(project.path(), "keys/rollout.key", 97);
    let timeout = run_cli_in_dir_with_fleet_state_and_env(
        project.path(),
        &args,
        &fleet_dir,
        &[
            ("XDG_CONFIG_HOME", config_home.to_str().unwrap()),
            (
                "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
                key_path.to_str().unwrap(),
            ),
        ],
    );
    assert!(!timeout.status.success());
    // Parsing the entire stdout also rejects a second error envelope.
    let report = json_stdout(&timeout, "signed rollout timeout");
    assert_eq!(
        report["schema_version"],
        "franken-node/fleet-policy-rollout-cli/v1"
    );
    assert_eq!(report["ok"], false);
    let rollout = &report["receipt"]["payload"]["rollout"];
    assert_eq!(rollout["phase"], "holding");
    assert_eq!(rollout["timed_out"], true);
    assert!(rollout["guarded_resume"].is_null());
    assert_rollout_receipt_signature(&report, &key);
    let actions = seed_durable_transport(&fleet_dir).list_actions().unwrap();
    assert_eq!(actions.len(), 1);
    assert!(matches!(
        &actions[0].action,
        FleetAction::NativeSessionHold { .. }
    ));
    assert_eq!(
        actions[0].action_id,
        rollout["hold_action_id"].as_str().unwrap()
    );
}

#[test]
#[cfg(all(feature = "engine", feature = "external-commands", unix))]
fn fleet_policy_rollout_sigint_preserves_hold_and_emits_one_signed_cancellation_report() {
    struct RolloutChild(Option<Child>);
    impl Drop for RolloutChild {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let project = tempdir().expect("interruptible rollout project");
    let fleet_dir = project.path().join("fleet-state");
    let config_home = project.path().join("isolated-config");
    std::fs::write(
        project.path().join("policy.json"),
        r#"{"block_private_network":true}"#,
    )
    .unwrap();
    let (key_path, key) = write_test_signing_key(project.path(), "keys/rollout.key", 101);
    let observer = seed_durable_transport(&fleet_dir);
    let mut command = franken_node_command();
    command
        .current_dir(project.path())
        .args([
            "fleet",
            "policy",
            "rollout",
            "--id",
            "interrupted-rollout-42",
            "--zone",
            "east",
            "--file",
            "policy.json",
            "--revision",
            "1",
            "--timeout-seconds",
            "30",
            "--poll-interval-ms",
            "5000",
            "--json",
        ])
        .env("FRANKEN_NODE_FLEET_STATE_DIR", &fleet_dir)
        .env(
            "XDG_STATE_HOME",
            runtime_state_home_for_fleet(project.path(), &fleet_dir),
        )
        .env("XDG_CONFIG_HOME", &config_home)
        .env_remove("FRANKEN_NODE_PROFILE")
        .env(
            "FRANKEN_NODE_SECURITY_DECISION_RECEIPT_SIGNING_KEY_PATH",
            &key_path,
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = RolloutChild(Some(command.spawn().expect("spawn rollout")));
    let ready_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if observer
            .list_actions()
            .unwrap()
            .iter()
            .any(|action| matches!(&action.action, FleetAction::NativeSessionHold { .. }))
        {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "rollout did not publish its hold"
        );
        assert!(
            child.0.as_mut().unwrap().try_wait().unwrap().is_none(),
            "rollout exited before hold"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The signal handler is installed before publication. An active five-second
    // poll must observe cancellation without waiting for that poll to finish.
    let pid = i32::try_from(child.0.as_ref().unwrap().id()).unwrap();
    let pid = rustix::process::Pid::from_raw(pid).expect("positive owned child pid");
    rustix::process::kill_process(pid, rustix::process::Signal::INT).expect("interrupt rollout");
    let cancellation_deadline = Instant::now() + Duration::from_secs(3);
    while child.0.as_mut().unwrap().try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < cancellation_deadline,
            "rollout ignored cancellation during poll"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(
        output.status.code().is_some(),
        "must exit with a signed result, not by SIGINT"
    );
    let report = json_stdout(&output, "signed rollout cancellation");
    assert_eq!(
        report["schema_version"],
        "franken-node/fleet-policy-rollout-cli/v1"
    );
    assert_eq!(report["ok"], false);
    let rollout = &report["receipt"]["payload"]["rollout"];
    assert_eq!(rollout["cancelled"], true);
    assert_eq!(rollout["timed_out"], false);
    assert_eq!(rollout["completed"], false);
    assert_eq!(rollout["phase"], "holding");
    assert!(rollout["guarded_publication"].is_null());
    assert!(rollout["guarded_resume"].is_null());
    assert!(rollout["pending_mutation"].is_null());
    assert_rollout_receipt_signature(&report, &key);
    let actions = observer.list_actions().unwrap();
    assert_eq!(
        actions.len(),
        1,
        "cancellation cannot publish or resume policy"
    );
    assert_eq!(
        actions[0].action_id,
        rollout["hold_action_id"].as_str().unwrap()
    );
    assert_eq!(
        frankenengine_node::control_plane::fleet_transport::fleet_native_session_holds(
            &actions, "east"
        )
        .unwrap(),
        std::collections::BTreeSet::from([actions[0].action_id.clone()]),
    );
}

#[test]
#[cfg(all(feature = "engine", unix))]
fn fleet_policy_rollout_cli_waits_for_real_agent_and_preserves_another_owner() {
    let fixture = MaintenanceCliFixture::new();
    std::fs::write(
        fixture.project.path().join("policy.json"),
        r#"{"block_private_network":true}"#,
    )
    .unwrap();
    fixture.success(&[
        "fleet",
        "hold",
        "--zone",
        "east",
        "--id",
        "independent-maintenance",
        "--reason",
        "independent operator",
        "--json",
    ]);
    fixture.restart_agent("maintenance", true, 0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let output = std::thread::scope(|scope| {
        let agent = scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(35);
            while !stop.load(std::sync::atomic::Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "rollout agent test deadline elapsed"
                );
                fixture.success(&[
                    "fleet",
                    "agent",
                    "--node-id",
                    "maintenance-node",
                    "--zone",
                    "east",
                    "--fallback-file-transport",
                    "--once",
                    "--json",
                ]);
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let output = fixture.run(
            &[
                "fleet",
                "policy",
                "rollout",
                "--id",
                "native-rollout-42",
                "--zone",
                "east",
                "--file",
                "policy.json",
                "--revision",
                "1",
                "--timeout-seconds",
                "30",
                "--poll-interval-ms",
                "20",
                "--json",
            ],
            "30",
        );
        stop.store(true, std::sync::atomic::Ordering::Release);
        agent.join().expect("native rollout agent");
        output
    });
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = json_stdout(&output, "real-agent policy rollout");
    assert_eq!(report["ok"], true);
    let rollout = &report["receipt"]["payload"]["rollout"];
    assert_eq!(rollout["phase"], "complete");
    assert_eq!(rollout["evidence"]["complete"], true);
    assert_eq!(rollout["evidence"]["admission_resumed"], false);
    assert_eq!(rollout["fleet_quiescence_certified"], false);
    assert_rollout_receipt_signature(&report, &fixture.signing_key);
    let holds = frankenengine_node::control_plane::fleet_transport::fleet_native_session_holds(
        &fixture.actions(),
        "east",
    )
    .unwrap();
    assert_eq!(
        holds,
        std::collections::BTreeSet::from(["independent-maintenance".to_owned()])
    );
    assert_eq!(
        load_active_fleet_policy(fixture.project.path())
            .unwrap()
            .unwrap()
            .policies["east"]
            .revision,
        1
    );
    fixture.assert_native_admission(false);
}
