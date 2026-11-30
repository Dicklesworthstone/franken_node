import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { verifyArtifact, VerifierError } from "./franken_verifier.mjs";
import type { Verification, EvidenceFormat, PublisherSourceTrustFacts, NativeSessionForensicsFacts, NativeSessionColdArchiveFacts, NativeSessionArchiveProofFacts, NativeSessionDrainArchiveFacts, SignedSessionFacts, LtvEvidenceFacts, FleetQuiescenceFacts, FleetEpochCommitFacts, CounterfactualPromotionFacts, SourceGraphCommitment } from "./franken_verifier.mjs";

type KeyCase = { name: string; input_hex: string; anchor: string; format: Exclude<EvidenceFormat, "fleet-quiescence-observations" | "fleet-epoch-commit">;
  signature_hex?: string; run_anchor?: string; runtime_anchor?: string; event_count?: number;
  incident_anchor?: string; expected_baseline_integrity_hash?: string;
  promotion_expected?: Partial<CounterfactualPromotionFacts>;
  revocation_anchor?: string; provenance_anchor?: string | null; evaluation_time?: string;
  max_revocation_age_secs?: string; publisher_trust_facts?: PublisherSourceTrustFacts;
  expected_manifest_sha256?: string; expected_source_artifact_sha256?: string; expected_graph_input_hash?: string;
  expected_resolution_hash?: string; decision?: "admit" | "reject";
  expected_session_nonce?: string; expected_admission_sha256?: string; graph_report_path?: string;
  expected_archive_root_sha256?: string; archive_facts?: NativeSessionColdArchiveFacts;
  archive_proof_facts?: NativeSessionArchiveProofFacts;
  expected_drain_archive_sha256?: string; drain_archive_facts?: NativeSessionDrainArchiveFacts;
  incident_graph_report?: SourceGraphCommitment;
  native_facts?: NativeSessionForensicsFacts;
  timeline_from?: number;
  session_facts?: SignedSessionFacts;
  ltv_facts?: LtvEvidenceFacts;
  expected: string; artifact_sha256: string };
type FleetCase = { name: string; input_hex: string; anchor: null; format: "fleet-quiescence-observations";
  fleet_policy_path: string; fleet_facts?: FleetQuiescenceFacts; expected: string; artifact_sha256: string };
type EpochCase = { name: string; input_hex: string; anchor: null; format: "fleet-epoch-commit";
  fleet_policy_path: string; coordinator_id: string; coordinator_key_hex: string;
  epoch_facts?: FleetEpochCommitFacts; expected: string; artifact_sha256: string };
const allCases: Array<KeyCase | FleetCase | EpochCase> =
  JSON.parse(readFileSync("vectors.json", "utf8"));
const cases = allCases.filter((item): item is KeyCase => item.format !== "fleet-quiescence-observations" && item.format !== "fleet-epoch-commit");
const positive = cases.find((item) => item.name === "genuine_cli_incident")!;
const result: Verification = await verifyArtifact(Buffer.from(positive.input_hex, "hex"), positive.anchor,
  { verifier: resolve("verifier"), format: "incident-bundle" });
if (result.format !== "incident-bundle" || result.facts.event_count !== 3
    || result.scope !== "authenticated_recorded_incident"
    || result.artifact_sha256 !== positive.artifact_sha256) throw new Error("TypeScript consumer mismatch");
try {
  await verifyArtifact(Buffer.from(positive.input_hex, "hex"),
    cases.find((item) => item.name === "foreign_anchor")!.anchor,
    { verifier: resolve("verifier") });
  throw new Error("foreign anchor accepted");
} catch (error: unknown) {
  if (!(error instanceof VerifierError) || error.code !== "SIGNER_UNTRUSTED") throw error;
}
const completion = cases.find((item) => item.name === "capture_metadata_completed")!;
const recorded = await verifyArtifact(Buffer.from(completion.input_hex, "hex"), completion.anchor,
  { verifier: resolve("verifier"), format: "incident-bundle" });
if (recorded.format !== "incident-bundle" || recorded.scope !== "authenticated_recorded_incident"
    || recorded.facts.native_capture?.captured_terminal_state !== "completed") {
  throw new Error("TypeScript native completion metadata mismatch");
}
const invalidWitnesses = ["capture_ir4_missing_witness", "capture_ir4_wrong_outcome", "capture_ir4_work_mismatch"];
for (const name of invalidWitnesses) {
  const candidate = cases.find((item) => item.name === name)!;
  await assert.rejects(verifyArtifact(Buffer.from(candidate.input_hex, "hex"), candidate.anchor,
    { verifier: resolve("verifier"), format: "incident-bundle" }),
    (error: unknown) => error instanceof VerifierError && error.code === "EVIDENCE_INVALID", name);
}
const lastEvent = await verifyArtifact(Buffer.from(positive.input_hex, "hex"), positive.anchor,
  { verifier: resolve("verifier"), format: "incident-bundle", timelineFrom: 3 });
if (lastEvent.format !== "incident-bundle" || lastEvent.facts.timeline_page?.next_sequence !== null
    || lastEvent.facts.timeline_page.events.length !== 1
    || lastEvent.facts.timeline_page.events[0].sequence_number !== 3) throw new Error("incident timeline tail mismatch");
const original = cases.find((item) => item.name === "producer_signed_run_origin")!;
const strong: Verification = await verifyArtifact(Buffer.from(original.input_hex, "hex"), original.anchor,
  { verifier: resolve("verifier"), trustedRunPublicKeyHex: original.run_anchor });
if (strong.scope !== "authenticated_run_incident" || strong.format !== "incident-bundle"
    || strong.facts.run_origin.signer_public_key_hex !== original.run_anchor
    || strong.facts.event_count !== original.event_count) throw new Error("TypeScript original-run scope mismatch");
const missingOrigin = cases.find((item) => item.name === "original_run_proof_required")!;
try {
  await verifyArtifact(Buffer.from(missingOrigin.input_hex, "hex"), missingOrigin.anchor,
    { verifier: resolve("verifier"), trustedRunPublicKeyHex: missingOrigin.run_anchor });
  throw new Error("missing original-run proof accepted");
} catch (error: unknown) {
  if (!(error instanceof VerifierError) || error.code !== "RUN_ORIGIN_MISSING") throw error;
}
const runtime = cases.find((item) => item.name === "independently_signed_runtime_origin")!;
const runtimeVerified: Verification = await verifyArtifact(Buffer.from(runtime.input_hex, "hex"), runtime.anchor,
  { verifier: resolve("verifier"), trustedRunPublicKeyHex: runtime.run_anchor, trustedRuntimePublicKeyHex: runtime.runtime_anchor });
if (runtimeVerified.scope !== "authenticated_runtime_incident"
    || runtimeVerified.facts.runtime_origin.product_root_key_id !== `ed25519:${runtime.runtime_anchor}`
    || runtimeVerified.facts.runtime_origin.signed_epoch !== "18446744073709551615") throw new Error("TypeScript runtime-origin mismatch");
for (const name of ["resolution_signed_admission", "resolution_signed_rejection"]) {
  const receipt = cases.find((item) => item.name === name)!;
  const verified = await verifyArtifact(Buffer.from(receipt.input_hex, "hex"), receipt.anchor,
    { verifier: resolve("verifier"), format: "resolution-receipt" });
  if (verified.format !== "resolution-receipt" || verified.scope !== "authenticated_resolution_decision"
      || !verified.facts.module_graph_hash.startsWith("sha256:")) throw new Error("TypeScript resolution scope mismatch");
  if (name === "resolution_signed_admission"
      ? verified.facts.decision !== "admit" || verified.facts.selected_version !== "1.2.3"
      : verified.facts.decision !== "reject" || verified.facts.selected_version !== null) throw new Error("TypeScript resolution decision mismatch");
}
let graphPositive = 0;
let graphNegative = 0;
let incidentGraphPositive = 0;
let incidentGraphNegative = 0;
for (const source of cases.filter((item) => item.graph_report_path !== undefined && item.format !== "native-session-forensics")) {
  if (source.format !== "incident-bundle" && source.format !== "publisher-source" && source.format !== "publisher-source-trust") {
    throw new Error("graph witness matrix has an unsupported format");
  }
  try {
    const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor, {
      verifier: resolve("verifier"), format: source.format, signatureHex: source.signature_hex,
      trustedRunPublicKeyHex: source.run_anchor, trustedRuntimePublicKeyHex: source.runtime_anchor,
      trustedRevocationPublicKeyHex: source.revocation_anchor,
      trustedProvenancePublicKeyHex: source.provenance_anchor ?? undefined,
      evaluationTime: source.evaluation_time, maxRevocationAgeSecs: source.max_revocation_age_secs,
      expectedManifestSha256: source.expected_manifest_sha256,
      expectedSourceArtifactSha256: source.expected_source_artifact_sha256,
      expectedGraphInputHash: source.expected_graph_input_hash,
      graphReport: source.graph_report_path,
    });
    if (source.expected !== "verified"
        || (verified.format !== "incident-bundle" && verified.format !== "publisher-source" && verified.format !== "publisher-source-trust")) {
      throw new Error("TypeScript graph witness scope mismatch: " + source.name);
    }
    const facts = verified.format === "publisher-source-trust" ? verified.facts.source : verified.facts;
    const graph = facts.graph_report;
    if (graph === undefined) throw new Error("requested graph commitment is missing");
    const recomputed: true = graph.graph_hash_recomputed;
    const semantics: false = graph.graph_semantics_reconstructed;
    assert.equal(recomputed, true);
    assert.equal(semantics, false);
    assert.equal(graph.report_sha256, createHash("sha256").update(readFileSync(source.graph_report_path!)).digest("hex"));
    if (verified.format === "incident-bundle") {
      assert.deepEqual(graph, source.incident_graph_report);
      assert.notEqual(verified.facts.native_capture, null);
      assert.equal(verified.scope, source.runtime_anchor !== undefined ? "authenticated_runtime_incident"
        : source.run_anchor !== undefined ? "authenticated_run_incident" : "authenticated_recorded_incident");
      if (verified.scope === "authenticated_runtime_incident") {
        const epoch: string = verified.facts.runtime_origin.signed_epoch;
        assert.equal(epoch, "18446744073709551615");
      }
      incidentGraphPositive += 1;
    } else {
      const publisher = verified.format === "publisher-source-trust" ? verified.facts.source : verified.facts;
      assert.equal(graph.graph_input_hash, publisher.capsule.graph_input_hash);
      assert.equal(graph.capsule_digest, publisher.capsule_digest);
      assert.equal(graph.observation_count, publisher.capsule.input_count);
      assert.equal(publisher.capsule.graph_hash_recomputed, false);
      graphPositive += 1;
    }
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError) || error.code !== source.expected) throw error;
    if (source.format === "incident-bundle") incidentGraphNegative += 1;
    else graphNegative += 1;
  }
}
assert(graphPositive === 3 && graphNegative === 10, "graph witness acceptance/refusal matrix must execute");
assert(incidentGraphPositive === 5 && incidentGraphNegative === 12, "incident graph and authority matrix must execute");
for (const name of ["publisher_source_v1_fixture_2", "publisher_source_v2_fixture_2"]) {
  const source = cases.find((item) => item.name === name)!;
  const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor,
    { verifier: resolve("verifier"), format: "publisher-source", signatureHex: source.signature_hex });
  if (verified.format !== "publisher-source" || verified.scope !== "authenticated_publisher_source_content"
      || verified.facts.capsule.graph_hash_recomputed !== false || verified.facts.capsule.symlink_count !== 1
      || !verified.facts.artifact_sha256.startsWith("sha256:")) throw new Error("TypeScript publisher source mismatch");
  if (verified.facts.registration_schema === "franken-node/extension-registration-manifest/v1") {
    const absent: null = verified.facts.runtime_authority;
    if (absent !== null) throw new Error("TypeScript v1 source grants authority");
  } else if (verified.facts.runtime_authority.max_instructions !== "18446744073709551615"
      || verified.facts.runtime_authority.max_total_memory_bytes !== "18446744073709551615"
      || verified.facts.runtime_authority.max_heap_objects !== "4294967295") {
    throw new Error("TypeScript publisher ceilings lost precision");
  }
}
for (const name of ["publisher_source_scoped_host_authority", "publisher_source_explicit_empty_host_scopes",
  "publisher_source_unspecified_host_scopes", "publisher_source_process_quota_maximum", "publisher_source_process_quota_zero"]) {
  const source = cases.find((item) => item.name === name)!;
  const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor,
    { verifier: resolve("verifier"), format: "publisher-source", signatureHex: source.signature_hex });
  if (verified.format !== "publisher-source"
      || verified.facts.registration_schema !== "franken-node/extension-registration-manifest/v2") {
    throw new Error("TypeScript scoped publisher source required");
  }
  const host = verified.facts.runtime_authority.host_io;
  if (host === undefined) throw new Error("TypeScript publisher host restrictions lost");
  if (name === "publisher_source_scoped_host_authority") {
    const maximum: string | undefined = host.max_calls_per_epoch.network_egress;
    assert.equal(maximum, "18446744073709551615");
    assert.equal(host.max_calls_per_epoch.fs_read, "0");
    assert.deepEqual(host.host_ports, ["[2001:db8::1]:443", "api.example.test:443"]);
  } else if (name === "publisher_source_explicit_empty_host_scopes") {
    assert.deepEqual(host, { host_ports: [], env_keys: [], max_calls_per_epoch: {} });
  } else if (name === "publisher_source_unspecified_host_scopes") {
    assert.deepEqual(host, { max_calls_per_epoch: { fs_read: "0" } });
  } else {
    const processCalls: string | undefined = host.max_calls_per_epoch.process_spawn;
    assert.equal(processCalls, name.endsWith("_zero") ? "0" : "18446744073709551615");
    assert.equal(Object.keys(host.max_calls_per_epoch).length, 6);
  }
}
const cfSweep = cases.find((item) => item.name === "counterfactual_signed_sweep")!;
const cfVerified = await verifyArtifact(Buffer.from(cfSweep.input_hex, "hex"), cfSweep.anchor,
  { verifier: resolve("verifier"), format: "counterfactual-receipt", signatureHex: cfSweep.signature_hex });
if (cfVerified.format !== "counterfactual-receipt"
    || cfVerified.scope !== "authenticated_counterfactual_receipt"
    || cfVerified.facts.mode !== "sweep"
    || cfVerified.facts.result_count !== 2) {
  throw new Error("TypeScript counterfactual receipt mismatch");
}
let cfIncidentPositive = 0;
let cfIncidentNegative = 0;
for (const source of cases.filter((item) => item.format === "counterfactual-incident")) {
  try {
    const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor, {
      verifier: resolve("verifier"), format: "counterfactual-incident", signatureHex: source.signature_hex!,
      trustedIncidentPublicKeyHex: source.incident_anchor!,
      expectedBaselineIntegrityHash: source.expected_baseline_integrity_hash!,
      trustedRunPublicKeyHex: source.run_anchor, trustedRuntimePublicKeyHex: source.runtime_anchor,
    });
    if (source.expected !== "verified" || verified.format !== "counterfactual-incident"
        || verified.scope !== "authenticated_counterfactual_incident") {
      throw new Error("TypeScript counterfactual incident mismatch: " + source.name);
    }
    const executed: false = verified.facts.guest_execution_verified;
    assert.equal(executed, false);
    assert.equal(verified.facts.baseline_integrity_hash, source.expected_baseline_integrity_hash);
    assert.equal(verified.facts.baseline.signer_public_key_hex, source.incident_anchor);
    if (verified.facts.baseline_scope === "authenticated_runtime_incident") {
      const epoch: string = verified.facts.baseline.runtime_origin.signed_epoch;
      assert.equal(epoch, "18446744073709551615");
      assert.equal(verified.facts.baseline.run_origin.signer_public_key_hex, source.run_anchor);
    } else if (verified.facts.baseline_scope === "authenticated_run_incident") {
      assert.equal(verified.facts.baseline.run_origin.signer_public_key_hex, source.run_anchor);
    }
    cfIncidentPositive += 1;
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== source.expected) throw error;
    cfIncidentNegative += 1;
  }
}
assert(cfIncidentPositive >= 5 && cfIncidentNegative >= 20, "counterfactual incident matrix missing");
let promotionPositive = 0;
let promotionNegative = 0;
for (const source of cases.filter((item) => item.format === "counterfactual-promotion")) {
  try {
    const data = Buffer.from(source.input_hex, "hex");
    const verified = await verifyArtifact(data, source.anchor, {
      verifier: resolve("verifier"), format: "counterfactual-promotion",
      trustedIncidentPublicKeyHex: source.incident_anchor!,
      expectedBaselineIntegrityHash: source.expected_baseline_integrity_hash!,
      trustedRunPublicKeyHex: source.run_anchor, trustedRuntimePublicKeyHex: source.runtime_anchor,
    });
    if (source.expected !== "verified" || verified.format !== "counterfactual-promotion"
        || verified.scope !== "authenticated_counterfactual_promotion") {
      throw new Error("TypeScript promotion contracts mismatch: " + source.name);
    }
    const facts = verified.facts;
    for (const [key, expected] of Object.entries(source.promotion_expected ?? {})) {
      assert.deepEqual(facts[key as keyof typeof facts], expected, source.name + ": " + key);
    }
    const executed: false = facts.guest_execution_verified;
    const authorized: false = facts.rollout_authorized;
    const delta: string = facts.expected_loss_delta;
    const from: string = facts.valid_from_epoch_ms;
    const until: string = facts.valid_until_epoch_ms;
    const executor: "synthetic" | "production" = facts.executor;
    assert.equal(executed, false);
    assert.equal(authorized, false);
    assert(["synthetic", "production"].includes(executor));
    assert(BigInt(delta) > 0n && BigInt(until) > BigInt(from));
    assert.equal(facts.baseline_integrity_hash, source.expected_baseline_integrity_hash);
    assert.equal(facts.baseline.integrity_hash, source.expected_baseline_integrity_hash);
    assert.equal(facts.signer_public_key_hex, source.anchor.toLowerCase());
    assert.equal(facts.baseline.signer_public_key_hex, source.incident_anchor!.toLowerCase());
    const report = Buffer.from(JSON.parse(data.toString("utf8")).report_base64, "base64");
    assert.equal(facts.report_sha256, createHash("sha256").update(report).digest("hex"));
    if (facts.baseline_scope === "authenticated_runtime_incident") {
      const epoch: string = facts.baseline.runtime_origin.signed_epoch;
      assert.equal(epoch, "18446744073709551615");
      assert.equal(facts.baseline.run_origin.signer_public_key_hex, source.run_anchor);
      assert.equal(facts.baseline.runtime_origin.product_root_key_id, `ed25519:${source.runtime_anchor}`);
    } else if (facts.baseline_scope === "authenticated_run_incident") {
      assert.equal(facts.baseline.run_origin.signer_public_key_hex, source.run_anchor);
    }
    promotionPositive += 1;
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== source.expected) throw error;
    promotionNegative += 1;
  }
}
assert(promotionPositive >= 5 && promotionNegative >= 20, "counterfactual promotion matrix missing");
let resolutionPinPositive = 0;
let resolutionPinNegative = 0;
for (const source of cases.filter((item) => item.expected_resolution_hash !== undefined)) {
  try {
    const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor, {
      verifier: resolve("verifier"), format: "resolution-receipt",
      expectedResolutionHash: source.expected_resolution_hash,
    });
    if (source.expected !== "verified" || verified.format !== "resolution-receipt") {
      throw new Error("TypeScript expected resolution mismatch: " + source.name);
    }
    assert.equal(verified.facts.canonical_hash, source.expected_resolution_hash);
    assert.equal(verified.facts.decision, source.decision);
    resolutionPinPositive += 1;
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== source.expected) throw error;
    resolutionPinNegative += 1;
  }
}
assert.equal(resolutionPinPositive, 2, "approved admission and rejection must both be checked");
assert(resolutionPinNegative >= 12, "resolution substitution and malformed-pin matrix missing");
let identityPositive = 0;
let identityNegative = 0;
for (const source of cases.filter((item) => item.format === "publisher-source" && item.expected_manifest_sha256 !== undefined)) {
  try {
    const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor, {
      verifier: resolve("verifier"), format: "publisher-source", signatureHex: source.signature_hex,
      expectedManifestSha256: source.expected_manifest_sha256,
      expectedSourceArtifactSha256: source.expected_source_artifact_sha256,
      expectedGraphInputHash: source.expected_graph_input_hash,
      graphReport: source.graph_report_path,
    });
    if (source.expected !== "verified" || verified.format !== "publisher-source") {
      throw new Error("TypeScript expected publisher release mismatch: " + source.name);
    }
    assert.equal(verified.facts.manifest_sha256, source.expected_manifest_sha256);
    const reconstructed: false = verified.facts.capsule.graph_hash_recomputed;
    assert.equal(reconstructed, false);
    identityPositive += 1;
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== source.expected) throw error;
    identityNegative += 1;
  }
}
if (identityPositive === 0 || identityNegative === 0) throw new Error("publisher identity matrix is missing");
let trustPositive = 0;
let trustNegative = 0;
for (const source of cases.filter((item) => item.format === "publisher-source-trust")) {
  try {
    const verified = await verifyArtifact(Buffer.from(source.input_hex, "hex"), source.anchor, {
      verifier: resolve("verifier"), format: "publisher-source-trust", signatureHex: source.signature_hex,
      trustedRevocationPublicKeyHex: source.revocation_anchor,
      trustedProvenancePublicKeyHex: source.provenance_anchor ?? undefined,
      evaluationTime: source.evaluation_time, maxRevocationAgeSecs: source.max_revocation_age_secs,
      expectedManifestSha256: source.expected_manifest_sha256,
      expectedSourceArtifactSha256: source.expected_source_artifact_sha256,
      expectedGraphInputHash: source.expected_graph_input_hash,
      graphReport: source.graph_report_path,
    });
    if (source.expected !== "verified" || verified.format !== "publisher-source-trust"
        || verified.scope !== "authenticated_publisher_source_trust") {
      throw new Error("TypeScript publisher trust scope mismatch: " + source.name);
    }
    assert.deepEqual(verified.facts, source.publisher_trust_facts, source.name);
    const exactWindow: string = verified.facts.max_revocation_age_secs;
    if (exactWindow !== source.max_revocation_age_secs
        || verified.facts.source.capsule.graph_hash_recomputed !== false) {
      throw new Error("TypeScript publisher trust precision mismatch: " + source.name);
    }
    trustPositive += 1;
  } catch (error: unknown) {
    if (source.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== source.expected) throw error;
    trustNegative += 1;
  }
}
if (trustPositive === 0 || trustNegative === 0) throw new Error("publisher trust matrix is missing");
let nativePositive = 0;
let nativeNegative = 0;
let nativeGraphPositive = 0;
let nativeGraphNegative = 0;
for (const observation of cases.filter((item) => item.format === "native-session-forensics")) {
  try {
    const verified = await verifyArtifact(Buffer.from(observation.input_hex, "hex"), observation.anchor,
      { verifier: resolve("verifier"), format: "native-session-forensics",
        graphReport: observation.graph_report_path,
        timelineFrom: observation.timeline_from,
        expectedSessionNonce: observation.expected_session_nonce,
        expectedAdmissionSha256: observation.expected_admission_sha256 });
    if (observation.expected !== "verified" || verified.format !== "native-session-forensics"
        || verified.scope !== "authenticated_supervisor_observations") throw new Error("native-session scope mismatch");
    assert.deepEqual(verified.facts, observation.native_facts, observation.name);
    if (observation.timeline_from !== undefined) {
      const page = verified.facts.timeline_page;
      assert(page !== undefined);
      const first: number = page.first_sequence;
      const next: number | null = page.next_sequence;
      const scope: "authenticated_host_io_provider_calls" = page.scope;
      assert.equal(first, observation.timeline_from);
      assert.equal(scope, "authenticated_host_io_provider_calls");
      assert(page.events.length <= 32);
      assert.equal(next, observation.native_facts?.timeline_page?.next_sequence);
      for (const event of page.events) {
        const state: "provider_returned" | "interrupted_indeterminate" = event.state;
        const providerSequence: number = event.provider_sequence;
        const kind: string | null = event.effect_kind;
        const kindHash: string = event.effect_kind_sha256;
        assert(["provider_returned", "interrupted_indeterminate"].includes(state));
        assert.equal(providerSequence + 1, event.sequence_number);
        assert.equal(typeof kindHash, "string");
        assert(kind === null || !kind.includes("PRIVATE-"));
      }
    } else {
      assert.equal(verified.facts.timeline_page, undefined);
    }
    const epoch: string = verified.facts.security_epoch;
    const replay: false = verified.facts.replay_certified;
    const cleanup: false = verified.facts.quiescence_certified;
    const history: false = verified.facts.historical_completeness;
    if (epoch.length === 0 || replay || cleanup || history) throw new Error("forensic claim exceeds its scope");
    if (verified.facts.outcome_kind === "pending") {
      const unknown: null = verified.facts.completed_provider_calls;
      const observed: null = verified.facts.observed_at;
      assert.equal(unknown, null);
      assert.equal(observed, null);
    }
    if (verified.facts.schema_version === "franken-node/native-session-forensics/v2") {
      const retained: number = verified.facts.durable_journal.record_count;
      const complete: false = verified.facts.durable_journal.historical_completeness;
      if (retained < 1 || complete) throw new Error("invalid retained prefix");
    } else if (verified.facts.schema_version === "franken-node/native-session-forensics/v1") {
      const absent: null = verified.facts.durable_journal;
      assert.equal(absent, null);
      const noSource: undefined = verified.facts.source_capsule;
      assert.equal(noSource, undefined);
    } else {
      const source = verified.facts.source_capsule;
      const reconstructed: false = source.graph_hash_recomputed;
      const inputCount: number = source.input_count;
      assert.equal(reconstructed, false);
      assert(inputCount > 0);
      if (observation.graph_report_path !== undefined) {
        const graph = verified.facts.graph_report;
        assert(graph !== undefined);
        const rehashed: true = graph.graph_hash_recomputed;
        const semantics: false = graph.graph_semantics_reconstructed;
        assert.equal(rehashed, true);
        assert.equal(semantics, false);
        assert.equal(graph.graph_input_hash, source.graph_input_hash);
        assert.equal(graph.observation_count, inputCount);
      } else {
        assert.equal(verified.facts.graph_report, undefined);
      }
      if (verified.facts.durable_journal !== null) {
        const retained: number = verified.facts.durable_journal.record_count;
        assert(retained > 0);
      }
    }
    nativePositive += 1;
    if (observation.graph_report_path !== undefined) nativeGraphPositive += 1;
  } catch (error: unknown) {
    if (observation.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== observation.expected) throw error;
    nativeNegative += 1;
    if (observation.graph_report_path !== undefined) nativeGraphNegative += 1;
  }
}
if (nativePositive === 0 || nativeNegative === 0) throw new Error("native-session matrix is missing");
assert.deepEqual([nativeGraphPositive, nativeGraphNegative], [6, 14],
  "all accepted and rejected native graph witnesses must execute");
let archivePositive = 0;
let archiveNegative = 0;
for (const archive of cases.filter((item) => item.format === "native-session-cold-archive")) {
  try {
    const verified = await verifyArtifact(Buffer.from(archive.input_hex, "hex"), archive.anchor, {
      verifier: resolve("verifier"), format: "native-session-cold-archive",
      expectedArchiveRootSha256: archive.expected_archive_root_sha256,
      expectedSessionNonce: archive.expected_session_nonce, expectedAdmissionSha256: archive.expected_admission_sha256,
    });
    if (archive.expected !== "verified" || verified.format !== "native-session-cold-archive"
        || verified.scope !== "authenticated_archived_supervisor_observations") throw new Error("archive scope mismatch");
    const facts: NativeSessionColdArchiveFacts = verified.facts;
    assert.deepEqual(facts, archive.archive_facts, archive.name);
    if (archive.expected_session_nonce !== undefined) {
      assert.equal(facts.matched_session?.session_nonce, archive.expected_session_nonce);
      assert.equal(facts.matched_session?.admission_sha256, archive.expected_admission_sha256);
    }
    assert.equal(facts.archive_sha256, archive.artifact_sha256);
    const originals: false = facts.original_receipt_signatures_verified;
    const replay: false = facts.replay_certified;
    const cleanup: false = facts.quiescence_certified;
    const history: false = facts.historical_completeness;
    assert.equal(originals || replay || cleanup || history, false);
    const population: number = facts.session_count;
    const sourceBound: number = facts.source_bound_sessions;
    const identities: number = facts.identity_captures_verified;
    assert(population >= 1 && population <= 16_384 && sourceBound >= 0 && sourceBound <= population);
    assert.equal(identities, facts.schema_version === "franken-node/native-session-cold-archive/v2" ? population : 0);
    if (archive.expected_archive_root_sha256 !== undefined) {
      assert.equal(facts.merkle_root_sha256, archive.expected_archive_root_sha256);
    }
    assert.equal(JSON.stringify(facts).includes("PRIVATE-"), false);
    archivePositive += 1;
  } catch (error: unknown) {
    if (archive.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== archive.expected) throw error;
    archiveNegative += 1;
  }
}
// Includes both archive versions and four original-admission pin cases
// (two verified matches and two identity mismatches).
assert.deepEqual([archivePositive, archiveNegative], [11, 24],
  "archive population and authority matrix must execute");
let archiveProofPositive = 0;
let archiveProofNegative = 0;
for (const proof of cases.filter((item) => item.format === "native-session-archive-proof")) {
  try {
    const verified = await verifyArtifact(Buffer.from(proof.input_hex, "hex"), proof.anchor, {
      verifier: resolve("verifier"), format: "native-session-archive-proof",
      expectedArchiveRootSha256: proof.expected_archive_root_sha256,
      expectedSessionNonce: proof.expected_session_nonce, expectedAdmissionSha256: proof.expected_admission_sha256,
    });
    if (proof.expected !== "verified" || verified.format !== "native-session-archive-proof"
        || verified.scope !== "authenticated_archived_session_membership") throw new Error("archive membership scope mismatch");
    const facts: NativeSessionArchiveProofFacts = verified.facts;
    assert.deepEqual(facts, proof.archive_proof_facts, proof.name);
    assert.equal(facts.proof_sha256, proof.artifact_sha256);
    const population: false = facts.archive_population_verified;
    const originals: false = facts.original_receipt_signatures_verified;
    const replay: false = facts.replay_certified;
    const quiescence: false = facts.quiescence_certified;
    const history: false = facts.historical_completeness;
    assert.equal(population || originals || replay || quiescence || history, false);
    if (proof.expected_session_nonce !== undefined) {
      assert.equal(facts.matched_session.session_nonce, proof.expected_session_nonce);
      assert.equal(facts.matched_session.admission_sha256, proof.expected_admission_sha256);
    }
    archiveProofPositive += 1;
  } catch (error: unknown) {
    if (proof.expected === "verified" || !(error instanceof VerifierError) || error.code !== proof.expected) throw error;
    archiveProofNegative += 1;
  }
}
assert.deepEqual([archiveProofPositive, archiveProofNegative], [5, 11],
  "independent archive membership, authority, tampering and identity pin matrix must execute");
let drainArchivePositive = 0;
let drainArchiveNegative = 0;
for (const archive of cases.filter((item) => item.format === "native-session-drain-archive")) {
  try {
    const verified = await verifyArtifact(Buffer.from(archive.input_hex, "hex"), archive.anchor, {
      verifier: resolve("verifier"), format: "native-session-drain-archive",
      expectedDrainArchiveSha256: archive.expected_drain_archive_sha256,
    });
    if (archive.expected !== "verified" || verified.format !== "native-session-drain-archive"
        || verified.scope !== "authenticated_historical_released_drains") throw new Error("historical drain scope mismatch");
    const facts: NativeSessionDrainArchiveFacts = verified.facts;
    assert.deepEqual(facts, archive.drain_archive_facts, archive.name);
    assert.equal(facts.archive_sha256, archive.artifact_sha256);
    const census: true = facts.original_census_signatures_verified;
    const terminal: true = facts.original_terminal_signatures_verified;
    const live: false = facts.current_quiescence_proven;
    const complete: false = facts.historical_completeness;
    const retained: false = facts.latest_generation_retention_proven;
    assert.equal(census && terminal, true);
    assert.equal(live || complete || retained, false);
    assert(facts.drain_count >= 1 && facts.drain_count <= 16_384);
    assert(facts.project_count >= 1 && facts.project_count <= facts.drain_count);
    assert.equal(JSON.stringify(facts).includes("PRIVATE-"), false);
    drainArchivePositive += 1;
  } catch (error: unknown) {
    if (archive.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== archive.expected) throw error;
    assert.equal(error.message.includes("PRIVATE-"), false);
    drainArchiveNegative += 1;
  }
}
assert.deepEqual([drainArchivePositive, drainArchiveNegative], [5, 15],
  "original census/terminal signatures, raw archive pins and historical limits must execute");
let sessionPositive = 0;
let sessionNegative = 0;
const sessionVerdicts = new Set<string>();
for (const session of cases.filter((item) => item.format === "signed-session")) {
  try {
    const verified = await verifyArtifact(Buffer.from(session.input_hex, "hex"), session.anchor,
      { verifier: resolve("verifier"), format: "signed-session" });
    if (session.expected !== "verified" || verified.format !== "signed-session"
        || verified.scope !== "authenticated_verification_session") {
      throw new Error("signed-session scope mismatch: " + session.name);
    }
    assert.deepEqual(verified.facts, session.session_facts, session.name);
    const decision: "pass" | "fail" | "inconclusive" = verified.facts.final_verdict;
    const steps: number = verified.facts.step_count;
    assert.equal(steps === 0, decision === "inconclusive");
    sessionVerdicts.add(decision);
    sessionPositive += 1;
  } catch (error: unknown) {
    if (session.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== session.expected) throw error;
    sessionNegative += 1;
  }
}
assert.deepEqual([...sessionVerdicts].sort(), ["fail", "inconclusive", "pass"]);
if (sessionNegative === 0) throw new Error("signed-session negative matrix is missing");
let ltvPositive = 0, ltvNegative = 0;
for (const candidate of cases.filter((item) => item.format === "ltv-evidence")) {
  try {
    const verified = await verifyArtifact(Buffer.from(candidate.input_hex, "hex"), candidate.anchor,
      { verifier: resolve("verifier"), format: "ltv-evidence" });
    if (candidate.expected !== "verified" || verified.format !== "ltv-evidence"
        || verified.scope !== "authenticated_ltv_anteriority") throw new Error("LTV policy scope mismatch");
    const policyHash: string = verified.facts.trust_policy_sha256;
    assert.equal(policyHash, candidate.ltv_facts!.trust_policy_sha256);
    assert.deepEqual(verified.facts, candidate.ltv_facts, candidate.name);
    ltvPositive += 1;
  } catch (error: unknown) {
    if (candidate.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== candidate.expected) throw error;
    ltvNegative += 1;
  }
}
assert(ltvPositive >= 4 && ltvNegative >= 16, "LTV authority policy controls must execute");
let fleetPositive = 0;
let fleetNegative = 0;
for (const candidate of allCases.filter((item): item is FleetCase => item.format === "fleet-quiescence-observations")) {
  try {
    const verified = await verifyArtifact(Buffer.from(candidate.input_hex, "hex"), candidate.anchor, {
      verifier: resolve("verifier"), format: "fleet-quiescence-observations",
      trustedFleetPolicy: candidate.fleet_policy_path,
    });
    if (candidate.expected !== "verified" || verified.format !== "fleet-quiescence-observations"
        || verified.scope !== "authenticated_fleet_supervisor_observations") throw new Error("fleet observation scope mismatch");
    assert.equal(verified.artifact_sha256, candidate.artifact_sha256);
    assert.deepEqual(verified.facts, candidate.fleet_facts, candidate.name);
    const admitted: string = verified.facts.admitted_sessions;
    const terminal: string = verified.facts.terminal_sessions;
    const committed: false = verified.facts.epoch_commit_authenticated;
    const current: false = verified.facts.current_quiescence_proven;
    if (admitted !== terminal || committed || current) throw new Error("fleet observation claim exceeds its scope");
    fleetPositive += 1;
  } catch (error: unknown) {
    if (candidate.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== candidate.expected) throw error;
    fleetNegative += 1;
  }
}
assert(fleetPositive >= 5 && fleetNegative >= 25, "fleet authority and observation controls must execute");
let epochPositive = 0;
let epochNegative = 0;
for (const candidate of allCases.filter((item): item is EpochCase => item.format === "fleet-epoch-commit")) {
  try {
    const verified = await verifyArtifact(Buffer.from(candidate.input_hex, "hex"), candidate.anchor, {
      verifier: resolve("verifier"), format: "fleet-epoch-commit", trustedFleetPolicy: candidate.fleet_policy_path,
      trustedCoordinatorId: candidate.coordinator_id, trustedCoordinatorPublicKeyHex: candidate.coordinator_key_hex,
    });
    if (candidate.expected !== "verified" || verified.format !== "fleet-epoch-commit"
        || verified.scope !== "authenticated_fleet_epoch_commit") throw new Error("fleet epoch commit scope mismatch");
    assert.equal(verified.artifact_sha256, candidate.artifact_sha256);
    assert.deepEqual(verified.facts, candidate.epoch_facts, candidate.name);
    const epoch: string = verified.facts.committed_epoch;
    const committed: true = verified.facts.epoch_commit_authenticated;
    const current: false = verified.facts.current_quiescence_proven;
    if (epoch !== candidate.epoch_facts!.committed_epoch || !committed || current) throw new Error("fleet epoch claim exceeds its scope");
    epochPositive += 1;
  } catch (error: unknown) {
    if (candidate.expected === "verified" || !(error instanceof VerifierError)
        || error.code !== candidate.expected) throw error;
    epochNegative += 1;
  }
}
assert(epochPositive >= 6 && epochNegative >= 30, "independent epoch commit and authority controls must execute");
console.log(JSON.stringify({ consumer: "typescript", positive: 9 + graphPositive + incidentGraphPositive + trustPositive + nativePositive + archivePositive + archiveProofPositive + drainArchivePositive + sessionPositive + identityPositive + ltvPositive + fleetPositive + epochPositive,
  negative: 2 + invalidWitnesses.length + graphNegative + incidentGraphNegative + trustNegative + nativeNegative + archiveNegative + archiveProofNegative + drainArchiveNegative + sessionNegative + identityNegative + ltvNegative + fleetNegative + epochNegative, publisher_trust_cases: trustPositive + trustNegative,
  publisher_identity_cases: identityPositive + identityNegative,
  publisher_graph_cases: graphPositive + graphNegative,
  incident_graph_cases: incidentGraphPositive + incidentGraphNegative,
  native_session_cases: nativePositive + nativeNegative, signed_session_cases: sessionPositive + sessionNegative,
  completed_witness_cases: 1 + invalidWitnesses.length,
  cold_archive_cases: archivePositive + archiveNegative,
  archive_proof_cases: archiveProofPositive + archiveProofNegative,
  drain_archive_cases: drainArchivePositive + drainArchiveNegative,
  ltv_policy_cases: ltvPositive + ltvNegative,
  fleet_observation_cases: fleetPositive + fleetNegative,
  fleet_epoch_commit_cases: epochPositive + epochNegative,
  passed: true }));
