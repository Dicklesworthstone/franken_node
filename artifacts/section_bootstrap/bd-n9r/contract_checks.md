# bd-n9r Config Resolution Contract Checks

[Log](config_resolution_log.jsonl) · [Checks](contract_checks.json) · [Snapshot](resolved_config_snapshot.json)

| Check | Pass | Detail |
|---|---|---|
| exists_config.rs | true | crates/franken-node/src/config.rs |
| exists_cli.rs | true | crates/franken-node/src/cli.rs |
| exists_main.rs | true | crates/franken-node/src/main.rs |
| exists_init.rs | true | crates/franken-node/src/cli_handlers/init.rs |
| exists_doctor.rs | true | crates/franken-node/src/cli_handlers/doctor.rs |
| exists_franken_node.profile_examples.toml | true | config/franken_node.profile_examples.toml |
| exists_bootstrap_config_contract.md | true | docs/specs/bootstrap_config_contract.md |
| resolver_entrypoint | true | Config::resolve |
| env_override_layer | true | env layer |
| merge_decision_struct | true | MergeDecision |
| merge_stage_enum | true | MergeStage |
| precedence_doc_string | true | resolver precedence |
| contract_precedence_doc | true | contract precedence |
| main_init_uses_resolver | true | init resolves configuration before bootstrap |
| main_doctor_uses_resolver | true | doctor resolves the environment for diagnostics |
| main_doctor_outputs_decisions | true | doctor merge tracing |
| cli_init_config_option | true | InitArgs --config |
| cli_doctor_config_option | true | count=5 |
| cli_profile_options | true | count=3 |
| example_profile_present | true | balanced |
| example_profiles_table | true | profiles table |
| example_profiles_strict | true | profiles.strict |
| example_profiles_balanced | true | profiles.balanced |
| example_profiles_legacy | true | profiles.legacy-risky |
| live_init_report | true | init --no-state --json |
| live_profile_precedence | true | default, file, environment, CLI |
| live_value_compatibility_mode | true | compatibility.mode |
| live_value_compatibility_emit_divergence_receipts | true | compatibility.emit_divergence_receipts |
| live_value_compatibility_default_receipt_ttl_secs | true | compatibility.default_receipt_ttl_secs |
| live_value_migration_autofix | true | migration.autofix |
| live_value_migration_require_lockstep_validation | true | migration.require_lockstep_validation |
| live_value_trust_risky_requires_fresh_revocation | true | trust.risky_requires_fresh_revocation |
| live_value_trust_dangerous_requires_fresh_revocation | true | trust.dangerous_requires_fresh_revocation |
| live_value_trust_quarantine_on_high_risk | true | trust.quarantine_on_high_risk |
| live_value_replay_persist_high_severity | true | replay.persist_high_severity |
| live_value_replay_bundle_version | true | replay.bundle_version |
| live_value_replay_max_replay_capsule_freshness_secs | true | replay.max_replay_capsule_freshness_secs |
| live_value_registry_require_signatures | true | registry.require_signatures |
| live_value_registry_require_provenance | true | registry.require_provenance |
| live_value_registry_minimum_assurance_level | true | registry.minimum_assurance_level |
| live_value_registry_builder_identity | true | registry.builder_identity |
| live_value_fleet_state_dir | true | fleet.state_dir |
| live_value_fleet_convergence_timeout_seconds | true | fleet.convergence_timeout_seconds |
| live_value_observability_namespace | true | observability.namespace |
| live_value_observability_emit_structured_audit_events | true | observability.emit_structured_audit_events |
| live_value_remote_idempotency_ttl_secs | true | remote.idempotency_ttl_secs |
| live_value_security_max_degraded_duration_secs | true | security.max_degraded_duration_secs |
| live_override_order | true | registry.minimum_assurance_level |
| snapshot_written | true | resolved_config_snapshot.json |
| snapshot_sha256 | true | f7525556d177f0645361db180df7733813efb79d20e40cd00e7160f1623ed751 |

Verdict: **PASS** (50/50)
