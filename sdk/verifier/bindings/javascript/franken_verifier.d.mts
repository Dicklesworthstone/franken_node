export type EvidenceFormat = "incident-bundle" | "native-session-forensics" | "native-session-cold-archive" | "native-session-archive-proof" | "native-session-drain-archive" | "capsule" | "signed-bundle" | "signed-session" | "resolution-receipt" | "vef-service-proof" | "publisher-source" | "publisher-source-trust" | "counterfactual-receipt" | "counterfactual-incident" | "counterfactual-promotion" | "ltv-evidence" | "fleet-quiescence-observations" | "fleet-epoch-commit";
export interface VerifierOptions {
  /** Trusted SDK executable, installed separately; never supplied by evidence. */
  verifier: string;
  format?: Exclude<EvidenceFormat, "fleet-quiescence-observations" | "fleet-epoch-commit" | "counterfactual-incident" | "counterfactual-promotion" | "vef-service-proof">;
  /** Independent original receipt authority, only for incident verification formats. Missing proof fails. */
  trustedRunPublicKeyHex?: string;
  /** Independent exact workflow policy file; signed-session only. Does not establish freshness or re-execute steps. */
  trustedSessionPolicyPath?: string;
  /** Independent product root; requires original-run trust and portable session evidence. */
  trustedRuntimePublicKeyHex?: string;
  /** Independent revocation authority; required only for publisher-source-trust. */
  trustedRevocationPublicKeyHex?: string;
  /** Optional independent provenance authority; requires a matching signed chain. */
  trustedProvenancePublicKeyHex?: string;
  /** Required trust evaluation time: four-digit RFC3339 year, non-leap seconds, <=9 fraction digits. */
  evaluationTime?: string;
  /** Required freshness window: canonical positive decimal u64 string, never a rounded number. */
  maxRevocationAgeSecs?: string;
  /** Caller-pinned exact signed manifest hash: sha256: plus 64 lowercase hex digits. Publisher-source formats only. */
  expectedManifestSha256?: string;
  /** Optional raw source-capsule SHA-256, not transport artifact_sha256 or capsule_digest. Requires expectedManifestSha256. */
  expectedSourceArtifactSha256?: string;
  /** Optional authenticated graph commitment. Requires expectedManifestSha256; does not reconstruct the graph. */
  expectedGraphInputHash?: string;
  /** Independently retained canonical_hash of the approved resolution receipt (sha256: plus 64 lowercase hex digits). Resolution-receipt only; not the transport or graph hash. Does not establish freshness or authorize execution. */
  expectedResolutionHash?: string;
  /** Bounded regular SourceGraphReport file for incident-bundle, native-session-forensics or publisher-source formats. Binds caller-read bytes and authenticated sources without upgrading proof scope or reconstructing resolver semantics. */
  graphReport?: string;
  /** One-based incident-bundle or native-session-forensics cursor. Returns at most 32 authenticated events/calls after verifying all evidence. Native pages expose request commitments and return markers, never success or replay certification; an absent journal is unavailable. */
  timelineFrom?: number;
  /** Independently retained native admission nonce for native-session-forensics, native-session-cold-archive or native-session-archive-proof. Requires expectedAdmissionSha256. */
  expectedSessionNonce?: string;
  /** Original receipt's domain-separated admission commitment: 64 lowercase hex digits, without sha256:. Requires expectedSessionNonce. Does not prove outcome freshness. */
  expectedAdmissionSha256?: string;
  /** Independently retained ordered population root: 64 lowercase hex digits, without sha256:. Cold archives and archive proofs only; does not pin metadata or establish freshness. */
  expectedArchiveRootSha256?: string;
  /** Optional exact raw archive SHA-256: 64 lowercase hex digits. Native-session-drain-archive only; does not establish current quiescence, complete history or latest-generation retention. */
  expectedDrainArchiveSha256?: string;
  /** Required detached signature for signed-bundle, publisher-source formats, and counterfactual-receipt. */
  signatureHex?: string;
  timeoutMs?: number;
}
/** One VEF receipt window pinned to the caller's original request. */
export interface VefServiceProofOptions {
  /** Trusted SDK executable, installed separately from the evidence. */
  verifier: string;
  format: "vef-service-proof";
  /** Independently retained sha256: input commitment; never read from the candidate. */
  expectedInputCommitment: string;
  timeoutMs?: number;
}
/** Authenticated receipt inclusions; no policy, execution or freshness proof. */
export interface VefServiceProofFacts {
  input_commitment_hash: string;
  merkle_root: string;
  policy_hash: string;
  chain_head_hash: string;
  signer_public_key_hex: string;
  receipt_count: number;
  /** Exact canonical decimal u64 values; never rounded to JavaScript numbers. */
  receipt_start_index: string;
  receipt_end_index: string;
  generated_at_millis: string;
  signature_verified: true;
  receipt_inclusions_verified: true;
  expected_input_matched: true;
  policy_compliance_verified: false;
  execution_verified: false;
  freshness_verified: false;
}
/** A signed counterfactual tied to one independently authenticated incident. */
export interface CounterfactualIncidentOptions extends Omit<VerifierOptions, "format" | "signatureHex" | "timelineFrom"> {
  format: "counterfactual-incident";
  /** Independent exporter authority for the nested baseline bundle, not the receipt signer. */
  trustedIncidentPublicKeyHex: string;
  /** Caller-pinned raw lowercase 64-digit hash, never inferred from the candidate. */
  expectedBaselineIntegrityHash: string;
  /** Detached counterfactual receipt signature, checked with trustedPublicKeyHex. */
  signatureHex: string;
}
/** Existing product promotion contracts bound to an independently authenticated incident. */
export interface CounterfactualPromotionOptions extends Omit<CounterfactualIncidentOptions, "format" | "signatureHex"> {
  format: "counterfactual-promotion";
  /** Signatures are embedded in the product report; trustedPublicKeyHex is the operator key. */
  signatureHex?: never;
}
export interface FleetQuiescenceOptions {
  /** Trusted SDK executable, installed separately from the evidence. */
  verifier: string;
  format: "fleet-quiescence-observations";
  /** Independently provisioned regular JSON file: enrolled keys, expected population/action context and evaluation time. */
  trustedFleetPolicy: string;
  timeoutMs?: number;
}
export interface FleetEpochCommitOptions {
  /** Trusted SDK executable, installed separately from the evidence. */
  verifier: string;
  format: "fleet-epoch-commit";
  /** Independently provisioned enrolled keys, complete population, expected action context and evaluation time. */
  trustedFleetPolicy: string;
  /** Independently enrolled coordinator identity; never learned from the candidate. */
  trustedCoordinatorId: string;
  /** Independent Ed25519 coordinator key, separate from HTTP bearer tokens and supervisor roots. */
  trustedCoordinatorPublicKeyHex: string;
  timeoutMs?: number;
}
/** Verified local supervisor observations; the coordinator commit remains unauthenticated. */
export interface FleetQuiescenceFacts {
  schema_version: "franken-verifier/fleet-quiescence-observations/v1";
  evidence_sha256: string;
  trust_policy_sha256: string;
  trusted_policy_input_sha256: string;
  evaluation_time: string;
  observed_at: string;
  participant_count: number;
  /** Exact decimal u64, never rounded to a JavaScript number. */
  admitted_sessions: string;
  terminal_sessions: string;
  supervisor_signatures_verified: true;
  expected_population_complete: true;
  expected_action_context_matched: true;
  epoch_commit_authenticated: false;
  current_quiescence_proven: false;
}
/** Authenticated retained coordinator commit and local observations, evaluated historically. */
export interface FleetEpochCommitFacts extends Omit<FleetQuiescenceFacts, "schema_version" | "epoch_commit_authenticated"> {
  schema_version: "franken-verifier/fleet-epoch-commit/v1";
  epoch_commit_authenticated: true;
  coordinator_id: string;
  coordinator_key_id: string;
  /** Exact decimal u64, never rounded to a JavaScript number. */
  committed_epoch: string;
  transition_id: string;
  /** SHA-256 of the canonical, independently authenticated commit statement. */
  statement_sha256: string;
  /** Stable identity and exact request commitment, present together for retryable operations. */
  operation_id?: string;
  operation_request_sha256?: string;
}
export interface NativeCaptureMetadata {
  payload_sha256: string;
  payload_bytes: number;
  captured_terminal_state: "completed" | "uncaught_exception" | "engine_failure";
  host_io_exchange_count: number;
}
export interface IncidentTimelineEffect {
  effect_kind: "fs_read" | "fs_write" | "net_connect" | "http_request" | "spawn" | "module_resolve" | "random_read" | "env_read";
  outcome: "allowed" | "denied" | "failed";
  receipt_hash: string;
  chain_hash: string;
}
export interface IncidentTimelinePage {
  first_sequence: number;
  next_sequence: number | null;
  events: Array<{
    sequence_number: number;
    causal_parent: number | null;
    timestamp: string;
    event_type: "state_change" | "policy_eval" | "external_signal" | "operator_action";
    effect: IncidentTimelineEffect | null;
  }>;
}
export interface IncidentFacts {
  /** Present only when timelineFrom was requested. */
  timeline_page?: IncidentTimelinePage;
  bundle_id: string;
  incident_id: string;
  created_at: string;
  policy_version: string;
  event_count: number;
  integrity_hash: string;
  decision_sequence_hash: string;
  signer_public_key_hex: string;
  signing_identity: string;
  native_capture: NativeCaptureMetadata | null;
  /** Present only when a requested report matches this incident's authenticated native capture. */
  graph_report?: SourceGraphCommitment;
}
/** Authenticated original receipt-authority statement, not guest execution. */
export interface RunOriginMetadata {
  receipt_id: string;
  receipt_hash: string;
  signer_public_key_hex: string;
  record_sha256: string;
}
export interface RunIncidentFacts extends IncidentFacts {
  run_origin: RunOriginMetadata;
}
/** Original engine ledger attribution; not guest execution or cleanup. */
export interface RuntimeOriginMetadata {
  session_nonce: string;
  product_root_key_id: string;
  producer_id: string;
  evidence_key_id: string;
  /** Canonical decimal u64 string; never rounded to a JS number. */
  signed_epoch: string;
}
export interface RuntimeIncidentFacts extends RunIncidentFacts {
  runtime_origin: RuntimeOriginMetadata;
}
export interface NativeSessionEffectJournalFacts {
  schema_version: "franken-node/native-effect-journal-record/v1";
  scope: "host_io_provider_calls";
  session_nonce: string;
  product_root_key_id: string;
  admission_sha256: string;
  record_count: number;
  event_count: number;
  admitted_provider_calls: number;
  returned_provider_calls: number;
  indeterminate_provider_calls: number;
  head_record_sha256: string;
  trailing_partial_record: boolean;
  replay_certified: false;
  quiescence_certified: false;
  historical_completeness: false;
}
/** Authenticated compaction observations; original receipts and execution are not certified. */
export interface NativeSessionColdArchiveFacts {
  schema_version: "franken-node/native-session-cold-archive/v1" | "franken-node/native-session-cold-archive/v2";
  scope: "authenticated_archived_supervisor_observations";
  archive_sha256: string;
  signer_public_key_hex: string;
  product_root_key_id: string;
  archived_at: string;
  session_count: number;
  source_bound_sessions: number;
  /** Original product-root-signed identities matched to admissions; zero for v1. */
  identity_captures_verified: number;
  merkle_root_sha256: string;
  /** Present only when both original admission pins match a verified archive entry. */
  matched_session?: { session_nonce: string; admission_sha256: string; leaf_sha256: string };
  original_receipt_signatures_verified: false;
  replay_certified: false;
  quiescence_certified: false;
  historical_completeness: false;
}
/** One archived session's membership; the undisclosed population is not verified. */
export interface NativeSessionArchiveProofFacts {
  schema_version: "franken-node/native-session-archive-proof/v1";
  scope: "authenticated_archived_session_membership";
  proof_sha256: string;
  archive_schema_version: "franken-node/native-session-cold-archive/v1" | "franken-node/native-session-cold-archive/v2";
  signer_public_key_hex: string;
  product_root_key_id: string;
  archived_at: string;
  archive_session_count: number;
  leaf_index: number;
  merkle_root_sha256: string;
  matched_session: { session_nonce: string; admission_sha256: string; leaf_sha256: string };
  identity_capture_verified: boolean;
  source_bound: boolean;
  archive_population_verified: false;
  original_receipt_signatures_verified: false;
  replay_certified: false;
  quiescence_certified: false;
  historical_completeness: false;
}
/** Original signed released-drain observations, without a current fleet or complete-history claim. */
export interface NativeSessionDrainArchiveFacts {
  schema_version: "franken-verifier/native-session-drain-archive/v1";
  scope: "authenticated_historical_released_drains";
  archive_sha256: string;
  signer_public_key_hex: string;
  product_root_key_id: string;
  archived_at: string;
  drain_count: number;
  project_count: number;
  original_census_signatures_verified: true;
  original_terminal_signatures_verified: true;
  current_quiescence_proven: false;
  historical_completeness: false;
  latest_generation_retention_proven: false;
}
/** A provider return marker does not establish success, commitment or rollback. */
export interface NativeSessionTimelineCall {
  /** One-based display cursor. */
  sequence_number: number;
  /** Original zero-based provider sequence, bounded to 0..1023. */
  provider_sequence: number;
  /** Unknown/private kinds are withheld; their exact UTF-8 commitment remains below. */
  effect_kind: "fs_read" | "fs_write" | "fs_meta" | "network_send" | "network_recv"
    | "network_request" | "random_read" | "env_read" | null;
  effect_kind_sha256: string;
  request_hash: string;
  /** An indeterminate call may not have entered the provider. */
  state: "provider_returned" | "interrupted_indeterminate";
}
export interface NativeSessionTimelinePage {
  scope: "authenticated_host_io_provider_calls";
  first_sequence: number;
  next_sequence: number | null;
  total_calls: number;
  /** Binds the page to the retained prefix, not the latest history of a worker. */
  journal_head_sha256: string;
  events: NativeSessionTimelineCall[];
}
export type NativeSessionForensicsFacts = {
  scope: "authenticated_supervisor_observations";
  session_nonce: string;
  product_root_key_id: string;
  admission_sha256: string;
  project_root: string;
  entrypoint: string;
  /** Exact decimal u64, never a rounded JavaScript number. */
  security_epoch: string;
  admitted_at: string;
  /** Present only for an explicitly requested page from an authenticated journal. */
  timeline_page?: NativeSessionTimelinePage;
  replay_certified: false;
  quiescence_certified: false;
  historical_completeness: false;
} & (
  { schema_version: "franken-node/native-session-forensics/v1"; durable_journal: null; source_capsule?: never; graph_report?: never }
  | { schema_version: "franken-node/native-session-forensics/v2"; durable_journal: NativeSessionEffectJournalFacts; source_capsule?: never; graph_report?: never }
  | {
    schema_version: "franken-node/native-session-forensics/v3";
    durable_journal: NativeSessionEffectJournalFacts | null;
    /** Authenticated original content; does not certify replay or recompute the graph. */
    source_capsule: PublisherSourceCapsule;
    /** Requested witness bound to the signed pre-entry capsule, not resolver or execution certification. */
    graph_report?: SourceGraphCommitment;
  }
) & (
  {
    outcome_kind: "pending";
    observed_at: null;
    process_observation: null;
    effect_observation: null;
    containment_empty_observed: null;
    completed_provider_calls: null;
    indeterminate_provider_calls: null;
    final_ledger_effect_count: null;
    failed_effect_count: null;
    journal_complete: null;
  } | {
    outcome_kind: "completed" | "execution_failed" | "control_stopped" | "interrupted"
      | "telemetry_failed" | "panicked" | "supervision_incomplete";
    observed_at: string;
    process_observation: "not_spawned" | "worker_reaped" | "unproven";
    effect_observation: "not_started" | "no_admitted_host_effects" | "final_ledger_observed"
      | "interrupted" | "unknown";
    containment_empty_observed: boolean;
    completed_provider_calls: number | null;
    indeterminate_provider_calls: number | null;
    final_ledger_effect_count: number | null;
    failed_effect_count: number | null;
    journal_complete: boolean | null;
  }
);
export interface CapsuleFacts {
  capsule_id: string;
  expected_hash: string;
  actual_hash: string;
  signer_public_key_hex: string;
}
export interface SignedBundleFacts {
  bundle_id: string;
  incident_id: string;
  event_count: number;
  integrity_hash: string;
  signer_public_key_hex: string;
}
/** Authenticated resolver decision; no grant of execution or package authority. */
export type ResolutionReceiptFacts = {
  receipt_id: string;
  crypto_suite: "ed25519-v1";
  module_graph_hash: string;
  package_name: string;
  requested_range: string;
  policy_profile: "strict" | "balanced" | "legacy_risky";
  capability_budget_mode: "advisory" | "enforced";
  rejected_alternative_count: number;
  canonical_hash: string;
  signer_key_id: string;
  signer_public_key_hex: string;
} & ({ decision: "admit"; selected_version: string } | { decision: "reject"; selected_version: null });
/** Publisher-signed ceilings; these are not grants of runtime authority. */
export interface PublisherRuntimeAuthority {
  schema_version: "franken-node/artifact-runtime-authority/v1";
  policy_revision: string;
  allowed_capabilities: Array<"builtin" | "console" | "env_read" | "fs_read" | "fs_write" | "heap_allocate"
    | "module_load" | "network_egress" | "process_spawn" | "random_read" | "timer" | "vm_dispatch">;
  allow_process_shape: boolean;
  /** All numeric ceilings are exact positive decimal strings, including u32 fields. */
  max_instructions: string;
  max_registers: string;
  max_call_depth: string;
  max_heap_objects: string;
  max_total_memory_bytes: string;
  max_console_entries: string;
  max_parse_source_bytes: string;
  max_parse_tokens: string;
  max_parse_recursion_depth: string;
  /** Optional signed host restrictions. Omission preserves legacy authority. */
  host_io?: PublisherHostIoAuthority;
}
/** Exact publisher restrictions, not proof of execution or a grant of authority. */
export interface PublisherHostIoAuthority {
  /** Exact lowercase socket endpoints; [] denies every network endpoint. */
  host_ports?: string[];
  /** Exact environment names; [] denies every environment read. */
  env_keys?: string[];
  /** Exact nonnegative decimal strings; "0" denies every guest provider call
   * in the native run. process_spawn counts launches and process control calls;
   * supervisor-owned cleanup does not consume this budget. */
  max_calls_per_epoch: Partial<Record<"fs_read" | "fs_write" | "network_egress" | "random_read" | "env_read" | "process_spawn", string>>;
}
/** Authenticated capsule content metadata; paths and source bytes are not returned. */
export interface PublisherSourceCapsule {
  schema_version: "franken-node/module-source-capsule/v1";
  graph_input_hash: string;
  /** The standalone SDK does not reconstruct the module graph. */
  graph_hash_recomputed: false;
  capsule_bytes: number;
  payload_bytes: number;
  input_count: number;
  file_count: number;
  metadata_file_count: number;
  directory_count: number;
  missing_count: number;
  symlink_count: number;
  symlink_policy: "reject" | "contained";
  /** Null means the producer selected its native default conditions. */
  condition_count: number | null;
  additional_condition_count: number;
}
/** Independently rehashed report commitment and captured inputs, not parser/resolver reconstruction. */
export interface SourceGraphCommitment {
  schema_version: "franken-verifier/source-graph-commitment/v1";
  graph_input_hash: string;
  graph_hash_recomputed: true;
  graph_semantics_reconstructed: false;
  capsule_digest: string;
  /** Raw SHA-256 of the supplied report file, without a sha256: prefix. */
  report_sha256: string;
  observation_count: number;
  module_count: number;
  resolution_target_count: number;
  edge_count: number;
  diagnostic_count: number;
  /** Authenticated producer claim, not an independently reconstructed conclusion. */
  declared_fully_resolved: boolean;
}
/** Publisher authentication, not provenance, revocation, graph reconstruction or execution. */
export type PublisherSourceFacts = {
  package_name: string;
  publisher_id: string;
  version: string;
  manifest_sha256: string;
  artifact_sha256: string;
  capsule_digest: string;
  signer_key_id: string;
  signer_public_key_hex: string;
  capsule: PublisherSourceCapsule;
  /** Present when the SDK verified a separately supplied graph-report witness. */
  graph_report?: SourceGraphCommitment;
} & (
  { registration_schema: "franken-node/extension-registration-manifest/v1"; runtime_authority: null }
  | { registration_schema: "franken-node/extension-registration-manifest/v2"; runtime_authority: PublisherRuntimeAuthority }
);
/** Independently authenticated revocation freshness and optional provenance; no execution grant. */
export type PublisherSourceTrustFacts = {
  source: PublisherSourceFacts;
  revocation_list_sha256: string;
  revocation_authority_public_key_hex: string;
  revocation_issued_at: string;
  /** Same exact instant requested by the caller, normalized by the Rust verifier. */
  revocation_evaluated_at: string;
  max_revocation_age_secs: string;
} & (
  { provenance_chain_sha256: null; provenance_authority_public_key_hex: null; provenance_link_count: null }
  | { provenance_chain_sha256: string; provenance_authority_public_key_hex: string; provenance_link_count: number }
);
export interface CounterfactualReceiptFacts {
  baseline_integrity_hash: string;
  mode: "single" | "sweep";
  result_count: number;
  signer_public_key_hex: string;
}
/** Authenticated receipt and matching baseline; no independent guest execution claim. */
export type CounterfactualIncidentFacts = CounterfactualReceiptFacts & {
  counterfactual_output_sha256: string;
  guest_execution_verified: false;
} & (
  { baseline_scope: "authenticated_recorded_incident"; baseline: IncidentFacts }
  | { baseline_scope: "authenticated_run_incident"; baseline: RunIncidentFacts }
  | { baseline_scope: "authenticated_runtime_incident"; baseline: RuntimeIncidentFacts }
);
/** Authenticated historical operator contracts; no guest replay or current rollout grant. */
export type CounterfactualPromotionFacts = CounterfactualIncidentFacts & {
  operator_id: string;
  report_sha256: string;
  /** Domain-bound digest: sha256: plus lowercase hexadecimal. */
  counterfactual_digest: string;
  promotion_contract_digest: string;
  mitigation_id: string;
  executor: "synthetic" | "production";
  /** Exact positive signed i64 decimal, never rounded to a JavaScript number. */
  expected_loss_delta: string;
  /** Exact signed i64 epoch milliseconds, including pre-epoch timestamps. */
  valid_from_epoch_ms: string;
  valid_until_epoch_ms: string;
  rollout_authorized: false;
};
export interface LtvEvidenceFacts {
  artifact_id: string;
  artifact_hash: string;
  crypto_suite: string;
  as_of_unix_seconds: string;
  claimed_at_unix_seconds: string;
  witness_group_id: string;
  witness_policy_id: string;
  /** SHA-256 of the exact root-signed witness authority and crypto-suite policy bytes. */
  trust_policy_sha256: string;
  reattestation_count: number;
  hybrid_survived_algo_death: boolean;
  signer_public_key_hex: string;
}
/** Authenticated recorded decisions, without re-executing the session's steps. */
export interface SignedSessionFacts {
  /** SHA-256 of the exact independent policy file bytes, present only when a policy was supplied and matched. */
  trusted_session_policy_sha256?: string;
  session_id: string;
  verifier_identity: string;
  created_at: string;
  /** Signature authentication may succeed even when this is fail or inconclusive. */
  final_verdict: "pass" | "fail" | "inconclusive";
  step_count: number;
  transcript_hash: string;
  signer_public_key_hex: string;
}
export type Verification = {
  schema_version: "franken-verifier-cli/v1";
  verdict: "verified";
  artifact_sha256: string;
} & (
  { format: "incident-bundle"; scope: "authenticated_recorded_incident"; facts: IncidentFacts }
  | { format: "incident-bundle"; scope: "authenticated_run_incident"; facts: RunIncidentFacts }
  | { format: "incident-bundle"; scope: "authenticated_runtime_incident"; facts: RuntimeIncidentFacts }
  | { format: "native-session-forensics"; scope: "authenticated_supervisor_observations"; facts: NativeSessionForensicsFacts }
  | { format: "native-session-cold-archive"; scope: "authenticated_archived_supervisor_observations"; facts: NativeSessionColdArchiveFacts }
  | { format: "native-session-archive-proof"; scope: "authenticated_archived_session_membership"; facts: NativeSessionArchiveProofFacts }
  | { format: "native-session-drain-archive"; scope: "authenticated_historical_released_drains"; facts: NativeSessionDrainArchiveFacts }
  | { format: "fleet-quiescence-observations"; scope: "authenticated_fleet_supervisor_observations"; facts: FleetQuiescenceFacts }
  | { format: "fleet-epoch-commit"; scope: "authenticated_fleet_epoch_commit"; facts: FleetEpochCommitFacts }
  | { format: "capsule"; scope: "authenticated_capsule_content"; facts: CapsuleFacts }
  | { format: "signed-bundle"; scope: "authenticated_sdk_replay_bundle"; facts: SignedBundleFacts }
  | { format: "signed-session"; scope: "authenticated_verification_session"; facts: SignedSessionFacts }
  | { format: "resolution-receipt"; scope: "authenticated_resolution_decision"; facts: ResolutionReceiptFacts }
  | { format: "vef-service-proof"; scope: "authenticated_vef_receipt_window"; facts: VefServiceProofFacts }
  | { format: "publisher-source"; scope: "authenticated_publisher_source_content"; facts: PublisherSourceFacts }
  | { format: "publisher-source-trust"; scope: "authenticated_publisher_source_trust"; facts: PublisherSourceTrustFacts }
  | { format: "counterfactual-receipt"; scope: "authenticated_counterfactual_receipt"; facts: CounterfactualReceiptFacts }
  | { format: "counterfactual-incident"; scope: "authenticated_counterfactual_incident"; facts: CounterfactualIncidentFacts }
  | { format: "counterfactual-promotion"; scope: "authenticated_counterfactual_promotion"; facts: CounterfactualPromotionFacts }
  | { format: "ltv-evidence"; scope: "authenticated_ltv_anteriority"; facts: LtvEvidenceFacts }
);
export class VerifierError extends Error {
  readonly code: string;
  readonly exitCode: number | null;
  readonly stderr: Uint8Array;
  constructor(code: string, message: string, options?: { exitCode?: number | null; stderr?: Uint8Array });
}
export const PROTOCOL: "franken-verifier-cli/v1";
export const MAX_INPUT_BYTES: number;
/** Native-session transport limit; other formats retain MAX_INPUT_BYTES. */
export const MAX_NATIVE_SESSION_INPUT_BYTES: number;
export const MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES: number;
export const MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES: number;
export const MAX_NATIVE_SESSION_DRAIN_ARCHIVE_BYTES: number;
export const MAX_FLEET_QUIESCENCE_INPUT_BYTES: number;
export const MAX_FLEET_QUIESCENCE_POLICY_BYTES: number;
export const MAX_SIGNED_SESSION_POLICY_BYTES: number;
export const MAX_SOURCE_GRAPH_REPORT_BYTES: number;
export const MAX_VEF_SERVICE_PROOF_BYTES: number;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: string, options: VerifierOptions): Promise<Verification>;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: string, options: VefServiceProofOptions): Promise<Extract<Verification, { format: "vef-service-proof" }>>;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: string, options: CounterfactualIncidentOptions): Promise<Verification>;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: string, options: CounterfactualPromotionOptions): Promise<Verification>;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: null, options: FleetQuiescenceOptions): Promise<Verification>;
export function verifyArtifact(data: Uint8Array, trustedPublicKeyHex: null, options: FleetEpochCommitOptions): Promise<Verification>;
