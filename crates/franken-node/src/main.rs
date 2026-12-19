#![forbid(unsafe_code)]
#![cfg(any(not(test), franken_node_inline_tests))]

#[cfg(feature = "host-allocator")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

pub use frankenengine_node::{ActionableError, bounded_read, bounded_read_to_string, lock_utils};

/// Maximum file size limits to prevent DoS via parser bombs.
pub(crate) const MAX_EVIDENCE_INPUT_BYTES: u64 = 10 << 20; // 10 MiB for evidence input files
pub(crate) const MAX_CAPTURED_INCIDENT_BYTES: u64 = 64 << 20; // Match replay evidence's 64 MiB limit
pub(crate) const MAX_MANIFEST_FILE_BYTES: u64 = 5 << 20; // 5 MiB for manifest files
pub(crate) const MAX_POLICY_FILE_BYTES: u64 = 2 << 20; // 2 MiB for policy files
#[cfg(test)]
pub(crate) const MAX_LOCKFILE_BYTES: u64 = 1 << 20; // 1 MiB for lockfiles
pub(crate) const MAX_GENERAL_FILE_BYTES: u64 = 10 << 20; // 10 MiB for general CLI input files
pub(crate) const MAX_SIGNING_KEY_BYTES: u64 = 64 << 10; // 64 KiB for signing keys
pub(crate) const MAX_RUNTIME_AUTHORITY_BYTES: u64 = 64 << 10; // Bounded publisher policy JSON

pub(crate) fn push_bounded<T>(items: &mut Vec<T>, item: T, cap: usize) {
    if cap == 0 {
        items.clear();
        return;
    }
    if items.len() >= cap {
        let overflow = items.len().saturating_sub(cap).saturating_add(1);
        items.drain(0..overflow.min(items.len()));
    }
    items.push(item);
}

// Single-compilation library imports: `api`, `cli`, `observability`, `policy`,
// `security`, and `runtime::resource_governor` are all compiled once in
// `frankenengine_node` (`lib.rs`) and re-used directly here with zero path-attribute
// re-includes in `main.rs`. Under `control-plane`, `frankenengine_node::api` is
// used; without `control-plane`, `frankenengine_node::cli_api` exposes the 5
// minimal CLI API modules once in the library crate (preserving
// `scripts/check_api_test_support_migration.py`).
#[cfg(feature = "control-plane")]
pub use frankenengine_node::api;
#[cfg(not(feature = "control-plane"))]
pub use frankenengine_node::cli_api as api;
#[cfg(test)]
pub use frankenengine_node::testing;
pub use frankenengine_node::{
    capacity_defaults, cli, config, connector, control_plane, extensions, migration, observability,
    ops, policy, runtime, security, supply_chain, tools, vef,
};

pub(crate) use anyhow::Result;
pub(crate) use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
pub(crate) use frankenengine_node::{
    cli::Command,
    config::CliOverrides,
    ops::engine_dispatcher::RunProjectPaths,
    policy::decision_engine::DecisionReason,
    supply_chain::{
        category_shift::render_benchmark_summary_json,
        extension_registry::{
            AdmissionKernel, ExtensionSignature, ExtensionStatus, RegistrationRequest,
            SignedExtension, SignedExtensionRegistry, VersionEntry,
            canonical_registration_manifest_bytes,
            canonical_registration_manifest_bytes_with_authority,
        },
        registry_artifact::{
            ArtifactRuntimeAuthority, LocalRegistryArtifactManifest, PublisherSourceGraphApproval,
            registry_publish_provenance_signature_payload,
        },
    },
    tools::{
        benchmark_suite::{
            BenchmarkEvidenceMode, SuiteConfig as BenchmarkSuiteConfig,
            render_human_summary as benchmark_suite_render_human_summary,
            run_default_suite_with_config_and_mode as benchmark_suite_run_default_suite_with_config_and_mode,
            to_canonical_json as benchmark_suite_to_json,
        },
        replay_bundle::read_bundle_from_path_with_trusted_keys,
    },
};

mod cli_handlers;
mod trust_observe_cli;
pub(crate) use cli_handlers::*;

fn main() -> Result<()> {
    // bd-wwjxn: the private native-session worker must be selected before
    // Clap parses public commands. It receives a bounded, versioned request on
    // stdin and never recursively re-enters `run` dispatch.
    if ops::engine_dispatcher::EngineDispatcher::maybe_run_internal_native_session_worker()? {
        return Ok(());
    }
    if ops::native_replay::maybe_run_internal_native_replay_worker().map_err(anyhow::Error::msg)? {
        return Ok(());
    }

    let cli = parse_cli();

    match cli.command {
        Command::Init(args) => dispatch_init_command(args)?,
        Command::Run(args) => dispatch_run_command(args)?,
        Command::Runtime(sub) => dispatch_runtime_command(sub)?,
        Command::Deploy(sub) => handle_deploy_command(sub)?,
        Command::SafeMode(sub) => dispatch_safe_mode_command(sub)?,
        Command::Proofs(sub) => dispatch_proofs_command(sub)?,
        Command::Migrate(sub) => dispatch_migrate_command(sub)?,
        Command::MigrateReport(args) => dispatch_migrate_report_command(args)?,
        Command::Verify(sub) => dispatch_verify_command(sub)?,
        Command::Trust(sub) => dispatch_trust_command(sub)?,
        Command::Remotecap(sub) => dispatch_remotecap_command(sub)?,
        Command::TrustCard(sub) => dispatch_trust_card_command(sub)?,
        Command::Fleet(sub) => dispatch_fleet_command(sub)?,
        Command::Ltv(sub) => dispatch_ltv_command(sub)?,
        Command::Incident(sub) => dispatch_incident_command(sub)?,
        Command::Ops(sub) => dispatch_ops_command(sub)?,
        Command::Registry(sub) => dispatch_registry_command(sub)?,
        Command::Bench(sub) => dispatch_bench_command(sub)?,
        Command::Debug(debug_command) => dispatch_debug_command(debug_command)?,
        Command::Doctor(args) => dispatch_doctor_command(args)?,
    }

    Ok(())
}
