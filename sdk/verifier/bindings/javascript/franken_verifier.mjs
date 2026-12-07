/** Offline verifier API backed by the separately trusted independent Rust SDK. */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { open, stat } from "node:fs/promises";
import { constants as fsConstants } from "node:fs";

export const PROTOCOL = "franken-verifier-cli/v1";
export const MAX_INPUT_BYTES = 64 * 1024 * 1024;
export const MAX_NATIVE_SESSION_INPUT_BYTES = 96 * 1024 * 1024;
export const MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES = 64 * 1024 * 1024;
export const MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES = MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES;
export const MAX_NATIVE_SESSION_DRAIN_ARCHIVE_BYTES = 16 * 1024 * 1024;
export const MAX_FLEET_QUIESCENCE_INPUT_BYTES = 8 * 1024 * 1024;
export const MAX_FLEET_QUIESCENCE_POLICY_BYTES = 1024 * 1024;
export const MAX_SIGNED_SESSION_POLICY_BYTES = 256 * 1024;
export const MAX_SOURCE_GRAPH_REPORT_BYTES = 32 * 1024 * 1024;
export const MAX_VEF_SERVICE_PROOF_BYTES = 8 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024 + 1;
const SCOPES = Object.freeze({
  "incident-bundle": "authenticated_recorded_incident",
  "native-session-forensics": "authenticated_supervisor_observations",
  "native-session-cold-archive": "authenticated_archived_supervisor_observations",
  "native-session-archive-proof": "authenticated_archived_session_membership",
  "native-session-drain-archive": "authenticated_historical_released_drains",
  capsule: "authenticated_capsule_content",
  "signed-bundle": "authenticated_sdk_replay_bundle",
  "signed-session": "authenticated_verification_session",
  "resolution-receipt": "authenticated_resolution_decision",
  "vef-service-proof": "authenticated_vef_receipt_window",
  "publisher-source": "authenticated_publisher_source_content",
  "publisher-source-trust": "authenticated_publisher_source_trust",
  "counterfactual-receipt": "authenticated_counterfactual_receipt",
  "counterfactual-incident": "authenticated_counterfactual_incident",
  "counterfactual-promotion": "authenticated_counterfactual_promotion",
  "ltv-evidence": "authenticated_ltv_anteriority",
  "fleet-quiescence-observations": "authenticated_fleet_supervisor_observations",
  "fleet-epoch-commit": "authenticated_fleet_epoch_commit",
});

export class VerifierError extends Error {
  constructor(code, message, { exitCode = null, stderr = Buffer.alloc(0) } = {}) {
    super(message);
    this.name = "VerifierError";
    this.code = code;
    this.exitCode = exitCode;
    this.stderr = stderr;
  }
}

const hex = (value, length) => typeof value === "string" && value.length === length && new RegExp(`^[0-9a-fA-F]{${length}}$`, "u").test(value);
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const keys = (value, expected) => object(value) && Object.keys(value).length === expected.length && expected.every((key) => Object.hasOwn(value, key));
const count = (value) => Number.isSafeInteger(value) && value >= 0;
const boundedText = (value) => typeof value === "string" && value.trim().length > 0
  && Buffer.byteLength(value, "utf8") <= 4096 && Buffer.from(value, "utf8").toString("utf8") === value;

function runOriginValid(origin, anchor) {
  return keys(origin, ["receipt_id", "receipt_hash", "signer_public_key_hex", "record_sha256"])
    && typeof origin.receipt_id === "string" && /^[A-Za-z0-9_-]{1,128}$/u.test(origin.receipt_id)
    && typeof origin.receipt_hash === "string" && /^sha256:[0-9a-f]{64}$/u.test(origin.receipt_hash)
    && origin.signer_public_key_hex === anchor
    && typeof origin.record_sha256 === "string" && /^[0-9a-f]{64}$/u.test(origin.record_sha256);
}

function runtimeOriginValid(origin, anchor) {
  return keys(origin, ["session_nonce", "product_root_key_id", "producer_id", "evidence_key_id", "signed_epoch"])
    && typeof origin.session_nonce === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(origin.session_nonce)
    && origin.product_root_key_id === `ed25519:${anchor}`
    && typeof origin.producer_id === "string" && origin.producer_id.length > 0 && origin.producer_id.length <= 512
    && typeof origin.evidence_key_id === "string" && /^ed25519:[0-9a-f]{64}$/u.test(origin.evidence_key_id)
    && typeof origin.signed_epoch === "string" && /^(0|[1-9][0-9]{0,19})$/u.test(origin.signed_epoch)
    && BigInt(origin.signed_epoch) <= 18_446_744_073_709_551_615n;
}

const publisherText = (value, limit) => boundedText(value) && value === value.trim()
  && Buffer.byteLength(value, "utf8") <= limit && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
const digest = (value) => typeof value === "string" && value.length === 71 && /^sha256:[0-9a-f]{64}$/u.test(value);
const decimalLimit = (value, limit) => typeof value === "string" && value === value.trim() && /^[1-9][0-9]{0,19}$/u.test(value)
  && BigInt(value) <= limit;
const signedI64Decimal = (value) => typeof value === "string" && value === value.trim()
  && /^(0|-?[1-9][0-9]{0,18})$/u.test(value)
  && BigInt(value) >= -9_223_372_036_854_775_808n && BigInt(value) <= 9_223_372_036_854_775_807n;

// Four-digit RFC3339 years, non-leap seconds, and exact nanosecond precision.
function instantNs(value) {
  if (typeof value !== "string" || value.length > 35) return null;
  const match = /^([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?([Zz]|[+-][0-9]{2}:[0-9]{2})$/u.exec(value);
  if (match === null || match[0] !== value) return null;
  const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const months = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (month < 1 || month > 12 || day < 1 || day > months[month - 1]
      || hour >= 24 || minute >= 60 || second >= 60) return null;
  const zone = match[8];
  let offset = 0;
  if (zone !== "Z" && zone !== "z") {
    const offsetHour = Number(zone.slice(1, 3));
    const offsetMinute = Number(zone.slice(4, 6));
    if (offsetHour >= 24 || offsetMinute >= 60) return null;
    offset = (offsetHour * 60 + offsetMinute) * 60 * (zone[0] === "-" ? -1 : 1);
  }
  // Every integral second in the supported year range is safely representable;
  // fractions and freshness arithmetic use BigInt exclusively.
  const daysBeforeYear = (y) => 365 * y + Math.floor((y + 3) / 4)
    - Math.floor((y + 99) / 100) + Math.floor((y + 399) / 400);
  const days = daysBeforeYear(year) - daysBeforeYear(1970)
    + months.slice(0, month - 1).reduce((sum, daysInMonth) => sum + daysInMonth, 0) + day - 1;
  const seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset;
  return BigInt(seconds) * 1_000_000_000n + BigInt((match[7] ?? "").padEnd(9, "0"));
}

function publisherSourceTrustValid(facts, anchor, revocationAnchor, provenanceAnchor, evaluationTime, maxAge,
  graphReportRequested = false) {
  if (!keys(facts, ["source", "revocation_list_sha256", "revocation_authority_public_key_hex",
    "revocation_issued_at", "revocation_evaluated_at", "max_revocation_age_secs",
    "provenance_chain_sha256", "provenance_authority_public_key_hex", "provenance_link_count"])) return false;
  const evaluated = instantNs(facts.revocation_evaluated_at);
  const issued = instantNs(facts.revocation_issued_at);
  if (revocationAnchor === undefined || evaluated === null || issued === null
      || evaluated !== instantNs(evaluationTime)
      || !decimalLimit(maxAge, 18_446_744_073_709_551_615n)
      || facts.max_revocation_age_secs !== maxAge
      || evaluated < issued || evaluated - issued >= BigInt(maxAge) * 1_000_000_000n
      || !digest(facts.revocation_list_sha256)
      || facts.revocation_authority_public_key_hex !== revocationAnchor
      || !factsValid(facts.source, "publisher-source", anchor,
        undefined, undefined, undefined, undefined, undefined, undefined, undefined, undefined,
        graphReportRequested)) return false;
  if (provenanceAnchor === undefined) {
    return facts.provenance_chain_sha256 === null && facts.provenance_authority_public_key_hex === null
      && facts.provenance_link_count === null;
  }
  return digest(facts.provenance_chain_sha256)
    && facts.provenance_authority_public_key_hex === provenanceAnchor
    && count(facts.provenance_link_count) && facts.provenance_link_count >= 1
    && facts.provenance_link_count <= 256;
}

const PUBLISHER_CAPABILITIES = ["builtin", "console", "env_read", "fs_read", "fs_write", "heap_allocate",
  "module_load", "network_egress", "process_spawn", "random_read", "timer", "vm_dispatch"];
const PUBLISHER_LIMITS = Object.freeze({
  max_instructions: 18_446_744_073_709_551_615n, max_registers: 65_536n,
  max_call_depth: 10_000n, max_heap_objects: 4_294_967_295n,
  max_total_memory_bytes: 18_446_744_073_709_551_615n, max_console_entries: 4_294_967_295n,
  max_parse_source_bytes: 2_097_152n, max_parse_tokens: 131_072n, max_parse_recursion_depth: 384n,
});

function publisherEndpointValid(value) {
  if (typeof value !== "string" || value.length === 0 || value.length > 256
      || /[^\u0021-\u007e]/u.test(value) || /[*?#@/]/u.test(value)) return false;
  let host;
  let port;
  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    const address = value.slice(1, end);
    if (end < 0 || address.includes("%") || isIP(address) !== 6 || value[end + 1] !== ":") return false;
    host = `[${address.toLowerCase()}]`;
    port = value.slice(end + 2);
  } else {
    const separator = value.lastIndexOf(":");
    host = value.slice(0, separator).toLowerCase();
    port = value.slice(separator + 1);
    if (separator < 1 || host.includes(":")) return false;
  }
  return /^[1-9][0-9]{0,4}$/u.test(port) && Number(port) <= 65535 && value === `${host}:${port}`;
}

function publisherHostAuthorityValid(host, capabilities, maxInstructions) {
  if (!object(host) || !keys(host, ["max_calls_per_epoch",
    ...["host_ports", "env_keys"].filter((name) => Object.hasOwn(host, name))])) return false;
  for (const [name, capability, valid] of [["host_ports", "network_egress", publisherEndpointValid],
    ["env_keys", "env_read", (value) => typeof value === "string" && value === value.trim()
      && /^[A-Za-z0-9_]{1,128}$/u.test(value)]]) {
    if (Object.hasOwn(host, name) && (!capabilities.includes(capability)
        || !Array.isArray(host[name]) || host[name].length > 128
        || !host[name].every((value, index, values) => valid(value) && (index === 0 || values[index - 1] < value)))) return false;
  }
  const quotas = host.max_calls_per_epoch;
  return object(quotas) && Object.keys(quotas).length <= 6
    && Object.entries(quotas).every(([capability, limit]) =>
      ["fs_read", "fs_write", "network_egress", "random_read", "env_read", "process_spawn"].includes(capability)
      && capabilities.includes(capability) && typeof limit === "string" && limit === limit.trim()
      && /^(0|[1-9][0-9]{0,19})$/u.test(limit) && BigInt(limit) <= BigInt(maxInstructions));
}

function publisherAuthorityValid(authority) {
  return object(authority)
    && keys(authority, ["schema_version", "policy_revision", "allowed_capabilities", "allow_process_shape", ...Object.keys(PUBLISHER_LIMITS),
      ...(Object.hasOwn(authority, "host_io") ? ["host_io"] : [])])
    && authority.schema_version === "franken-node/artifact-runtime-authority/v1"
    && publisherText(authority.policy_revision, 128)
    && typeof authority.allow_process_shape === "boolean"
    && Array.isArray(authority.allowed_capabilities)
    && authority.allowed_capabilities.length <= PUBLISHER_CAPABILITIES.length
    && new Set(authority.allowed_capabilities).size === authority.allowed_capabilities.length
    && authority.allowed_capabilities.every((value) => PUBLISHER_CAPABILITIES.includes(value))
    && ["console", "heap_allocate", "vm_dispatch"].every((value) => authority.allowed_capabilities.includes(value))
    && Object.entries(PUBLISHER_LIMITS).every(([name, limit]) => decimalLimit(authority[name], limit))
    && (!Object.hasOwn(authority, "host_io")
      || publisherHostAuthorityValid(authority.host_io, authority.allowed_capabilities, authority.max_instructions));
}

function sourceCapsuleValid(summary, capsuleLimit, payloadLimit) {
  const counts = ["file_count", "metadata_file_count", "directory_count", "missing_count", "symlink_count"];
  return keys(summary, ["schema_version", "graph_input_hash", "graph_hash_recomputed", "capsule_bytes", "payload_bytes",
      "input_count", ...counts, "symlink_policy", "condition_count", "additional_condition_count"])
    && summary.schema_version === "franken-node/module-source-capsule/v1"
    && digest(summary.graph_input_hash) && summary.graph_hash_recomputed === false
    && count(summary.capsule_bytes) && summary.capsule_bytes >= 12 && summary.capsule_bytes <= capsuleLimit
    && count(summary.payload_bytes) && summary.payload_bytes <= Math.min(payloadLimit, summary.capsule_bytes - 12)
    && count(summary.input_count) && summary.input_count > 0 && summary.input_count <= 1024
    && counts.every((name) => count(summary[name]) && summary[name] <= summary.input_count)
    && counts.reduce((total, name) => total + summary[name], 0) === summary.input_count
    && ["reject", "contained"].includes(summary.symlink_policy)
    && (summary.symlink_policy === "contained" || summary.symlink_count === 0)
    && (summary.condition_count === null || count(summary.condition_count) && summary.condition_count <= 64)
    && count(summary.additional_condition_count) && summary.additional_condition_count <= 62
    && (summary.condition_count === null || summary.condition_count + summary.additional_condition_count <= 64);
}

function sourceGraphCommitmentValid(report, source) {
  return keys(report, ["schema_version", "graph_input_hash", "graph_hash_recomputed",
    "graph_semantics_reconstructed", "capsule_digest", "report_sha256", "observation_count",
    "module_count", "resolution_target_count", "edge_count", "diagnostic_count", "declared_fully_resolved"])
    && report.schema_version === "franken-verifier/source-graph-commitment/v1"
    && report.graph_hash_recomputed === true && report.graph_semantics_reconstructed === false
    && digest(report.graph_input_hash) && digest(report.capsule_digest)
    && typeof report.report_sha256 === "string" && report.report_sha256.length === 64
    && /^[0-9a-f]{64}$/u.test(report.report_sha256)
    && count(report.observation_count) && report.observation_count >= 1 && report.observation_count <= 1024
    && count(report.module_count) && report.module_count >= 1 && report.module_count <= 256
    && count(report.resolution_target_count) && report.resolution_target_count <= 256
    && count(report.edge_count) && report.edge_count <= 4096
    && count(report.diagnostic_count) && report.diagnostic_count <= 4096
    && typeof report.declared_fully_resolved === "boolean"
    && (!report.declared_fully_resolved || report.diagnostic_count === 0)
    && (source === undefined || report.graph_input_hash === source.capsule.graph_input_hash
      && report.capsule_digest === source.capsule_digest
      && report.observation_count === source.capsule.input_count);
}

function incidentGraphMatches(facts, bytes) {
  try {
    // Parse without re-encoding numbers or raw payload text. Both layers must
    // reject duplicate decoded member names, including escaped equivalents.
    const envelope = sessionPolicyJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    const capture = envelope.initial_state_snapshot.native_replay;
    const raw = capture.payload_json;
    if (typeof raw !== "string" || Buffer.from(raw, "utf8").toString("utf8") !== raw) return false;
    const payloadBytes = Buffer.from(raw, "utf8");
    if (payloadBytes.length === 0 || payloadBytes.length > 4 * 1024 * 1024) return false;
    const payload = sessionPolicyJson(raw);
    const sources = payload.module_sources;
    const native = facts.native_capture;
    return keys(sources, ["capsule_base64", "capsule_digest", "graph_input_hash"])
      && typeof sources.capsule_base64 === "string"
      && facts.graph_report.capsule_digest === sources.capsule_digest
      && facts.graph_report.graph_input_hash === sources.graph_input_hash
      && object(native) && native.payload_sha256 === capture.payload_sha256
      && native.payload_sha256 === createHash("sha256").update(payloadBytes).digest("hex")
      && native.payload_bytes === payloadBytes.length
      && native.captured_terminal_state === payload.expected.terminal_state
      && Array.isArray(payload.host_effect_transcript)
      && native.host_io_exchange_count === payload.host_effect_transcript.length;
  } catch {
    return false;
  }
}

function nativeSessionGraphMatches(facts, bytes) {
  try {
    // Keep the exact signed admission spelling, including lossless u64 text.
    // The Rust verifier authenticates it; this check prevents a response from
    // substituting a different source commitment or native admission.
    const envelope = sessionPolicyJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    const raw = envelope.admission_json;
    if (envelope.schema_version !== "franken-node/native-session-forensics/v3"
        || typeof envelope.source_capsule_base64 !== "string"
        || typeof raw !== "string" || Buffer.from(raw, "utf8").toString("utf8") !== raw) return false;
    const admissionBytes = Buffer.from(raw, "utf8");
    if (admissionBytes.length === 0 || admissionBytes.length > 4 * 1024 * 1024) return false;
    const admission = sessionPolicyJson(raw);
    const source = admission.source_capsule;
    const receipt = envelope.admission_receipt;
    const length = Buffer.alloc(8);
    length.writeBigUInt64BE(BigInt(admissionBytes.length));
    const admissionHash = createHash("sha256").update("franken-node/native-session-admission/v1\0")
      .update(length).update(admissionBytes).digest("hex");
    return keys(source, ["capsule_digest", "graph_input_hash", "capsule_bytes"])
      && object(receipt) && receipt.schema_version === "franken-node/native-session-admission-receipt/v1"
      && ["session_nonce", "product_root_key_id"].every((field) =>
        receipt[field] === facts[field] && admission[field] === facts[field])
      && receipt.admission_sha256 === admissionHash && facts.admission_sha256 === admissionHash
      && facts.graph_report.capsule_digest === source.capsule_digest
      && facts.graph_report.graph_input_hash === source.graph_input_hash
      && facts.source_capsule.capsule_bytes === source.capsule_bytes;
  } catch {
    return false;
  }
}

async function readGraphReportDigest(path) {
  let file;
  try {
    const flags = fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0)
      | (fsConstants.O_CLOEXEC ?? 0) | (fsConstants.O_NOCTTY ?? 0);
    file = await open(path, flags);
    const metadata = await file.stat();
    if (!metadata.isFile()) throw new VerifierError("GRAPH_REPORT_IO", "graph report must be a regular file");
    if (metadata.size > MAX_SOURCE_GRAPH_REPORT_BYTES) {
      throw new VerifierError("INPUT_TOO_LARGE", "source graph report exceeds its byte bound");
    }
    const hash = createHash("sha256");
    const buffer = Buffer.alloc(64 * 1024);
    let total = 0;
    while (true) {
      const { bytesRead } = await file.read(buffer, 0, Math.min(buffer.length, MAX_SOURCE_GRAPH_REPORT_BYTES + 1 - total), null);
      if (bytesRead === 0) break;
      total += bytesRead;
      if (total > MAX_SOURCE_GRAPH_REPORT_BYTES) {
        throw new VerifierError("INPUT_TOO_LARGE", "source graph report exceeds its byte bound");
      }
      hash.update(buffer.subarray(0, bytesRead));
    }
    return hash.digest("hex");
  } catch (error) {
    if (error instanceof VerifierError) throw error;
    throw new VerifierError("GRAPH_REPORT_IO", "cannot read a bounded regular source graph report");
  } finally {
    await file?.close().catch(() => {});
  }
}

function publisherSourceValid(facts, anchor) {
  return publisherText(facts.package_name, 256) && publisherText(facts.publisher_id, 256)
    && publisherText(facts.version, 128) && /^[0-9]+\.[0-9]+\.[0-9]+$/u.test(facts.version)
    && ["manifest_sha256", "artifact_sha256", "capsule_digest"].every((name) => digest(facts[name]))
    && facts.signer_key_id === createHash("sha256").update("artifact_signing_keyid_v1:")
      .update(Buffer.from([32, 0, 0, 0, 0, 0, 0, 0])).update(Buffer.from(anchor, "hex")).digest("hex").slice(0, 16)
    && (facts.registration_schema === "franken-node/extension-registration-manifest/v1" && facts.runtime_authority === null
      || facts.registration_schema === "franken-node/extension-registration-manifest/v2" && publisherAuthorityValid(facts.runtime_authority))
    && sourceCapsuleValid(facts.capsule, 5 * 1024 * 1024, 5 * 1024 * 1024 - 12)
    && (!Object.hasOwn(facts, "graph_report") || sourceGraphCommitmentValid(facts.graph_report, facts));
}

// These are authenticated supervisor observations, never a replay or cleanup
// certificate. Validate the CLI's typed relationships without reading evidence.
function nativePathParts(value) {
  if (typeof value !== "string" || value.length === 0 || value.includes("\0")
      || Buffer.from(value, "utf8").toString("utf8") !== value) return null;
  const windows = /^[a-zA-Z]:[/\\]/u.test(value);
  const unc = value.startsWith("\\\\");
  if (!value.startsWith("/") && !windows && !unc) return null;
  const parts = value.split(windows || unc ? /[/\\]/u : "/");
  while (parts.length > 1 && parts.at(-1) === "") parts.pop();
  return parts.some((part) => part === "." || part === "..") ? null : parts;
}

function nativeJournalValid(journal, facts) {
  if (!keys(journal, ["schema_version", "scope", "session_nonce", "product_root_key_id",
    "admission_sha256", "record_count", "event_count", "admitted_provider_calls",
    "returned_provider_calls", "indeterminate_provider_calls", "head_record_sha256",
    "trailing_partial_record", "replay_certified", "quiescence_certified", "historical_completeness"])
      || journal.schema_version !== "franken-node/native-effect-journal-record/v1"
      || journal.scope !== "host_io_provider_calls"
      || ["session_nonce", "product_root_key_id", "admission_sha256"].some((key) => journal[key] !== facts[key])
      || ["replay_certified", "quiescence_certified", "historical_completeness"].some((key) => journal[key] !== false)
      || typeof journal.trailing_partial_record !== "boolean"
      || typeof journal.head_record_sha256 !== "string" || journal.head_record_sha256.length !== 64
      || !/^[0-9a-f]+$/u.test(journal.head_record_sha256)
      || ["record_count", "event_count", "admitted_provider_calls", "returned_provider_calls",
        "indeterminate_provider_calls"].some((key) => !count(journal[key]))) return false;
  return journal.record_count >= 1 && journal.record_count <= 2049
    && journal.event_count === journal.record_count - 1
    && journal.event_count === journal.admitted_provider_calls + journal.returned_provider_calls
    && journal.admitted_provider_calls <= 1024
    && journal.returned_provider_calls <= journal.admitted_provider_calls
    && journal.indeterminate_provider_calls === journal.admitted_provider_calls - journal.returned_provider_calls
    && journal.indeterminate_provider_calls <= 1;
}

function nativeDrainArchiveValid(facts, anchor) {
  return keys(facts, ["schema_version", "scope", "archive_sha256", "signer_public_key_hex", "product_root_key_id",
    "archived_at", "drain_count", "project_count", "original_census_signatures_verified",
    "original_terminal_signatures_verified", "current_quiescence_proven", "historical_completeness",
    "latest_generation_retention_proven"])
    && facts.schema_version === "franken-verifier/native-session-drain-archive/v1"
    && facts.scope === "authenticated_historical_released_drains"
    && facts.signer_public_key_hex === anchor && facts.product_root_key_id === `ed25519:${anchor}`
    && typeof facts.archive_sha256 === "string" && facts.archive_sha256.length === 64
    && /^[0-9a-f]{64}$/u.test(facts.archive_sha256)
    && instantNs(facts.archived_at) !== null
    && count(facts.drain_count) && facts.drain_count >= 1 && facts.drain_count <= 16_384
    && count(facts.project_count) && facts.project_count >= 1 && facts.project_count <= facts.drain_count
    && facts.original_census_signatures_verified === true
    && facts.original_terminal_signatures_verified === true
    && facts.current_quiescence_proven === false
    && facts.historical_completeness === false
    && facts.latest_generation_retention_proven === false;
}

function nativeArchiveValid(facts, anchor, admissionRequested) {
  return keys(facts, ["schema_version", "scope", "archive_sha256", "signer_public_key_hex", "product_root_key_id",
    "archived_at", "session_count", "source_bound_sessions", "identity_captures_verified", "merkle_root_sha256",
    "original_receipt_signatures_verified", "replay_certified", "quiescence_certified", "historical_completeness",
    ...(admissionRequested ? ["matched_session"] : [])])
    && (!admissionRequested || (keys(facts.matched_session, ["session_nonce", "admission_sha256", "leaf_sha256"])
      && typeof facts.matched_session.leaf_sha256 === "string"
      && facts.matched_session.leaf_sha256.length === 64 && /^[0-9a-f]{64}$/u.test(facts.matched_session.leaf_sha256)))
    && ["franken-node/native-session-cold-archive/v1", "franken-node/native-session-cold-archive/v2"]
      .includes(facts.schema_version)
    && facts.scope === "authenticated_archived_supervisor_observations"
    && facts.signer_public_key_hex === anchor && facts.product_root_key_id === `ed25519:${anchor}`
    && ["archive_sha256", "merkle_root_sha256"].every((key) => typeof facts[key] === "string"
      && facts[key].length === 64 && /^[0-9a-f]{64}$/u.test(facts[key]))
    && instantNs(facts.archived_at) !== null
    && count(facts.session_count) && facts.session_count >= 1 && facts.session_count <= 16_384
    && count(facts.source_bound_sessions) && facts.source_bound_sessions <= facts.session_count
    && count(facts.identity_captures_verified)
    && facts.identity_captures_verified === (facts.schema_version === "franken-node/native-session-cold-archive/v2"
      ? facts.session_count : 0)
    && ["original_receipt_signatures_verified", "replay_certified", "quiescence_certified",
      "historical_completeness"].every((key) => facts[key] === false);
}

function nativeArchiveProofValid(facts, anchor) {
  return keys(facts, ["schema_version", "scope", "proof_sha256", "archive_schema_version",
    "signer_public_key_hex", "product_root_key_id", "archived_at", "archive_session_count",
    "leaf_index", "merkle_root_sha256", "matched_session", "identity_capture_verified", "source_bound",
    "archive_population_verified", "original_receipt_signatures_verified", "replay_certified",
    "quiescence_certified", "historical_completeness"])
    && facts.schema_version === "franken-node/native-session-archive-proof/v1"
    && facts.scope === "authenticated_archived_session_membership"
    && ["franken-node/native-session-cold-archive/v1", "franken-node/native-session-cold-archive/v2"]
      .includes(facts.archive_schema_version)
    && facts.signer_public_key_hex === anchor && facts.product_root_key_id === `ed25519:${anchor}`
    && ["proof_sha256", "merkle_root_sha256"].every((key) => typeof facts[key] === "string"
      && facts[key].length === 64 && /^[0-9a-f]{64}$/u.test(facts[key]))
    && instantNs(facts.archived_at) !== null
    && count(facts.archive_session_count) && facts.archive_session_count >= 1 && facts.archive_session_count <= 16_384
    && count(facts.leaf_index) && facts.leaf_index < facts.archive_session_count
    && keys(facts.matched_session, ["session_nonce", "admission_sha256", "leaf_sha256"])
    && typeof facts.matched_session.session_nonce === "string"
    && facts.matched_session.session_nonce.length === 36
    && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(facts.matched_session.session_nonce)
    && facts.matched_session.session_nonce !== "00000000-0000-0000-0000-000000000000"
    && ["admission_sha256", "leaf_sha256"].every((key) => typeof facts.matched_session[key] === "string"
      && facts.matched_session[key].length === 64 && /^[0-9a-f]{64}$/u.test(facts.matched_session[key]))
    && facts.identity_capture_verified === (facts.archive_schema_version === "franken-node/native-session-cold-archive/v2")
    && typeof facts.source_bound === "boolean"
    && ["archive_population_verified", "original_receipt_signatures_verified", "replay_certified",
      "quiescence_certified", "historical_completeness"].every((key) => facts[key] === false);
}

function nativeSessionValid(facts, anchor, graphReportRequested = false, timelineRequested = false) {
  const sourceBacked = object(facts) && facts.schema_version === "franken-node/native-session-forensics/v3";
  if (!keys(facts, ["schema_version", "scope", "session_nonce", "product_root_key_id", "admission_sha256",
    "project_root", "entrypoint", "security_epoch", "admitted_at", "observed_at", "outcome_kind",
    "process_observation", "effect_observation", "containment_empty_observed", "completed_provider_calls",
    "indeterminate_provider_calls", "final_ledger_effect_count", "failed_effect_count", "journal_complete",
    "durable_journal", "replay_certified", "quiescence_certified", "historical_completeness",
    ...(sourceBacked ? ["source_capsule"] : []), ...(graphReportRequested ? ["graph_report"] : []),
    ...(timelineRequested ? ["timeline_page"] : [])])
      || !["franken-node/native-session-forensics/v1", "franken-node/native-session-forensics/v2",
        "franken-node/native-session-forensics/v3"].includes(facts.schema_version)
      || facts.scope !== "authenticated_supervisor_observations"
      || facts.product_root_key_id !== "ed25519:" + anchor
      || typeof facts.session_nonce !== "string" || facts.session_nonce.length !== 36
      || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(facts.session_nonce)
      || facts.session_nonce === "00000000-0000-0000-0000-000000000000"
      || typeof facts.admission_sha256 !== "string" || facts.admission_sha256.length !== 64
      || !/^[0-9a-f]+$/u.test(facts.admission_sha256)
      || typeof facts.security_epoch !== "string" || facts.security_epoch.length > 20
      || !/^(0|[1-9][0-9]*)$/u.test(facts.security_epoch)
      || BigInt(facts.security_epoch).toString() !== facts.security_epoch
      || BigInt(facts.security_epoch) > 18_446_744_073_709_551_615n
      || instantNs(facts.admitted_at) === null
      || ["replay_certified", "quiescence_certified", "historical_completeness"].some((key) => facts[key] !== false)) return false;
  const project = nativePathParts(facts.project_root), entry = nativePathParts(facts.entrypoint);
  if (project === null || entry === null || entry.length <= project.length
      || project.some((part, index) => part !== entry[index])) return false;
  if (sourceBacked && !sourceCapsuleValid(facts.source_capsule, 40 * 1024 * 1024 + 12, 32 * 1024 * 1024)) return false;
  if (graphReportRequested && (!sourceBacked || !sourceGraphCommitmentValid(facts.graph_report)
      || facts.graph_report.graph_input_hash !== facts.source_capsule.graph_input_hash
      || facts.graph_report.observation_count !== facts.source_capsule.input_count)) return false;
  const journal = facts.durable_journal;
  if (facts.schema_version === "franken-node/native-session-forensics/v1") {
    if (journal !== null) return false;
  } else if ((journal !== null || !sourceBacked) && !nativeJournalValid(journal, facts)) return false;
  const outcomeFields = ["observed_at", "process_observation", "effect_observation", "containment_empty_observed",
    "completed_provider_calls", "indeterminate_provider_calls", "final_ledger_effect_count",
    "failed_effect_count", "journal_complete"];
  if (facts.outcome_kind === "pending") return outcomeFields.every((key) => facts[key] === null);
  if (!["completed", "execution_failed", "control_stopped", "interrupted", "telemetry_failed",
    "panicked", "supervision_incomplete"].includes(facts.outcome_kind)
      || instantNs(facts.observed_at) === null
      || !["not_spawned", "worker_reaped", "unproven"].includes(facts.process_observation)
      || !["not_started", "no_admitted_host_effects", "final_ledger_observed", "interrupted", "unknown"].includes(facts.effect_observation)
      || typeof facts.containment_empty_observed !== "boolean") return false;
  if (facts.process_observation === "not_spawned") {
    if (facts.outcome_kind !== "supervision_incomplete" || facts.effect_observation !== "not_started"
        || facts.containment_empty_observed !== false) return false;
  } else if (facts.effect_observation === "not_started") return false;
  if (["completed", "execution_failed", "control_stopped", "telemetry_failed", "panicked"].includes(facts.outcome_kind)
      && facts.process_observation !== "worker_reaped") return false;
  if (facts.outcome_kind === "control_stopped" && facts.effect_observation !== "final_ledger_observed") return false;
  if ((facts.outcome_kind === "interrupted") !== (facts.effect_observation === "interrupted")) return false;
  const completed = facts.completed_provider_calls, indeterminate = facts.indeterminate_provider_calls;
  const finalCount = facts.final_ledger_effect_count, failedCount = facts.failed_effect_count;
  if (facts.effect_observation === "final_ledger_observed") {
    if (!["completed", "execution_failed", "control_stopped"].includes(facts.outcome_kind)
        || !count(finalCount) || !count(failedCount) || failedCount > finalCount
        || completed !== null || indeterminate !== null || facts.journal_complete !== null) return false;
  } else {
    if (finalCount !== null || failedCount !== null) return false;
    if (facts.effect_observation === "interrupted") {
      if (!count(completed) || !count(indeterminate) || indeterminate > 1
          || completed * 2 + indeterminate > 2048 || typeof facts.journal_complete !== "boolean") return false;
    } else if (facts.effect_observation === "no_admitted_host_effects") {
      if (facts.outcome_kind !== "panicked" || completed !== 0 || indeterminate !== 0
          || ![null, true].includes(facts.journal_complete)) return false;
    } else if (facts.outcome_kind === "panicked" && completed !== null) {
      if (!count(completed) || completed > 1024 || indeterminate !== 0 || facts.journal_complete !== true) return false;
    } else if (completed !== null || indeterminate !== null || facts.journal_complete !== null) return false;
  }
  if (journal !== null) {
    if (["not_started", "no_admitted_host_effects"].includes(facts.effect_observation)
        && journal.admitted_provider_calls !== 0) return false;
    // An incomplete outcome may precede a later durable append; retain both
    // observations. Only a complete WAL constrains the retained prefix counts.
    if (facts.journal_complete === true && completed !== null
        && (journal.admitted_provider_calls > completed + indeterminate
          || journal.returned_provider_calls > completed)) return false;
  }
  return true;
}

function ltvPolicyMatches(facts, bytes) {
  try {
    // Hash the exact root-signed policy bytes, without re-encoding the policy
    // or rounding the evidence's u64 timestamps through JavaScript numbers.
    const envelope = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    const encoded = envelope.witness_anchor_base64;
    if (typeof encoded !== "string" || encoded.length > Math.ceil(65536 / 3) * 4) return false;
    const policy = Buffer.from(encoded, "base64");
    return policy.length > 0 && policy.length <= 65536 && policy.toString("base64") === encoded
      && facts.trust_policy_sha256 === createHash("sha256").update(policy).digest("hex");
  } catch {
    return false;
  }
}

// JSON.parse accepts duplicate object members. The source is already valid
// JSON; this bounded token walk rejects duplicate decoded keys at every depth,
// including escaped-equivalent spellings, without reserializing policy bytes.
function sessionPolicyJson(source) {
  const policy = JSON.parse(source);
  const stack = [];
  for (let index = 0; index < source.length; index++) {
    const character = source[index];
    if (character === '"') {
      const start = index;
      for (index++; index < source.length; index++) {
        if (source[index] === "\\") index++;
        else if (source[index] === '"') break;
      }
      let colon = index + 1;
      while (/[ \t\r\n]/u.test(source[colon] ?? "")) colon++;
      if (source[colon] === ":") {
        const names = stack.at(-1);
        const name = JSON.parse(source.slice(start, index + 1));
        if (!(names instanceof Set) || names.has(name)) throw new Error("ambiguous policy");
        names.add(name);
      }
    } else if (character === "{") {
      stack.push(new Set());
    } else if (character === "[") {
      stack.push(null);
    } else if (character === "}" || character === "]") {
      stack.pop();
    }
  }
  return policy;
}

async function readSessionPolicy(path) {
  let file;
  try {
    if (typeof path !== "string" || path.length === 0 || path.includes("\0")) {
      throw new VerifierError("SESSION_POLICY_IO", "cannot read the trusted session policy file");
    }
    const flags = fsConstants.O_RDONLY | (fsConstants.O_NONBLOCK ?? 0)
      | (fsConstants.O_CLOEXEC ?? 0) | (fsConstants.O_NOCTTY ?? 0);
    file = await open(path, flags);
    const metadata = await file.stat();
    if (!metadata.isFile()) throw new VerifierError("SESSION_POLICY_IO", "session policy must be a regular file");
    if (metadata.size > MAX_SIGNED_SESSION_POLICY_BYTES) {
      throw new VerifierError("SESSION_POLICY_TOO_LARGE", "trusted session policy exceeds its byte bound");
    }
    const buffer = Buffer.alloc(MAX_SIGNED_SESSION_POLICY_BYTES + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > MAX_SIGNED_SESSION_POLICY_BYTES) {
      throw new VerifierError("SESSION_POLICY_TOO_LARGE", "trusted session policy exceeds its byte bound");
    }
    const bytes = buffer.subarray(0, offset);
    let policy;
    try {
      // Preserve a BOM so JSON.parse refuses it as the Rust parser does.
      policy = sessionPolicyJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    } catch {
      throw new VerifierError("SESSION_POLICY_INVALID", "trusted session policy contains invalid or ambiguous JSON");
    }
    if (!keys(policy, ["schema_version", "session_id", "verifier_identity", "steps"])
        || policy.schema_version !== "franken-verifier/signed-session-policy/v1"
        || typeof policy.session_id !== "string" || policy.session_id.trim() !== policy.session_id
        || !/^[A-Za-z0-9._-]{1,255}$/u.test(policy.session_id)
        || typeof policy.verifier_identity !== "string" || policy.verifier_identity.trim() !== policy.verifier_identity
        || !/^verifier:\/\/[A-Za-z0-9._-]{1,255}$/u.test(policy.verifier_identity)
        || !Array.isArray(policy.steps) || policy.steps.length > 1024
        || policy.steps.some((step) => !keys(step, ["operation", "artifact_binding_hash", "verdict"])
          || !["claim", "migration_artifact", "trust_state", "long_term_validation", "workflow", "workflow_execution"].includes(step.operation)
          || !hex(step.artifact_binding_hash, 64) || step.artifact_binding_hash !== step.artifact_binding_hash.toLowerCase()
          || !["pass", "fail", "inconclusive"].includes(step.verdict))) {
      throw new VerifierError("SESSION_POLICY_INVALID", "trusted session policy has an invalid contract");
    }
    return { path, bytes, policy };
  } catch (error) {
    if (error instanceof VerifierError) throw error;
    throw new VerifierError("SESSION_POLICY_IO", "cannot read the trusted session policy file");
  } finally {
    if (file !== undefined) {
      try { await file.close(); }
      catch { throw new VerifierError("SESSION_POLICY_IO", "cannot close the trusted session policy file"); }
    }
  }
}

function sessionPolicyFactsValid(facts, anchor, input) {
  if (!object(facts)
      || facts.trusted_session_policy_sha256 !== createHash("sha256").update(input.bytes).digest("hex")) return false;
  const sessionFacts = { ...facts };
  delete sessionFacts.trusted_session_policy_sha256;
  if (!factsValid(sessionFacts, "signed-session", anchor, undefined, undefined)) return false;
  const { policy } = input;
  const verdict = policy.steps.length === 0 ? "inconclusive"
    : policy.steps.every((step) => step.verdict === "pass") ? "pass" : "fail";
  return facts.session_id === policy.session_id
    && facts.verifier_identity === policy.verifier_identity
    && facts.step_count === policy.steps.length
    && facts.final_verdict === verdict;
}

async function readFleetPolicy(path) {
  let file;
  try {
    if (typeof path !== "string" || path.length === 0 || path.includes("\0") || !(await stat(path)).isFile()) {
      throw new Error("invalid policy file");
    }
    file = await open(path, "r");
    if (!(await file.stat()).isFile()) throw new Error("invalid policy file");
    const buffer = Buffer.alloc(MAX_FLEET_QUIESCENCE_POLICY_BYTES + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset === 0 || offset > MAX_FLEET_QUIESCENCE_POLICY_BYTES) throw new Error("invalid policy length");
    const bytes = buffer.subarray(0, offset);
    let source, policy;
    try {
      source = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      policy = JSON.parse(source);
    } catch {
      throw new VerifierError("FLEET_JSON_INVALID", "trusted fleet policy contains invalid or ambiguous JSON");
    }
    if (!object(policy)) throw new Error("invalid policy object");
    // Retain the top-level integer token before JSON.parse's number rounding.
    // The document is already valid JSON, so this bounded scan only needs to
    // distinguish nesting and quoted strings, including escaped property names.
    let expectedPreEpoch;
    let depth = 0;
    for (let index = 0; index < source.length; index++) {
      const character = source[index];
      if (character === '"') {
        const start = index;
        for (index++; index < source.length; index++) {
          if (source[index] === "\\") index++;
          else if (source[index] === '"') break;
        }
        if (depth !== 1) continue;
        let colon = index + 1;
        while (/[ \t\r\n]/u.test(source[colon] ?? "")) colon++;
        if (source[colon] !== ":" || JSON.parse(source.slice(start, index + 1)) !== "expected_pre_epoch") continue;
        if (expectedPreEpoch !== undefined) {
          throw new VerifierError("FLEET_JSON_INVALID", "trusted fleet policy contains ambiguous JSON");
        }
        let numberStart = colon + 1;
        while (/[ \t\r\n]/u.test(source[numberStart] ?? "")) numberStart++;
        let numberEnd = numberStart;
        while (/[0-9]/u.test(source[numberEnd] ?? "")) numberEnd++;
        const token = source.slice(numberStart, numberEnd);
        let delimiter = numberEnd;
        while (/[ \t\r\n]/u.test(source[delimiter] ?? "")) delimiter++;
        if (!/^(0|[1-9][0-9]{0,19})$/u.test(token) || ![",", "}"].includes(source[delimiter])) {
          throw new Error("invalid policy epoch");
        }
        expectedPreEpoch = BigInt(token);
        if (expectedPreEpoch >= 18_446_744_073_709_551_615n) throw new Error("invalid policy epoch");
      } else if (character === "{" || character === "[") {
        depth++;
      } else if (character === "}" || character === "]") {
        depth--;
      }
    }
    if (expectedPreEpoch === undefined) throw new Error("missing policy epoch");
    // Never reserialize policy input: exact u64 numbers must reach the Rust
    // verifier unchanged, and its duplicate-field parser remains authoritative.
    return { path, bytes, policy, expectedPreEpoch };
  } catch (error) {
    if (error instanceof VerifierError) throw error;
    throw new VerifierError("FLEET_POLICY_INVALID", "cannot read a bounded trusted fleet policy");
  } finally {
    if (file !== undefined) await file.close();
  }
}

function fleetFactsValid(facts, trusted, bytes, coordinator) {
  const fields = ["schema_version", "evidence_sha256", "trust_policy_sha256", "trusted_policy_input_sha256",
    "evaluation_time", "observed_at", "participant_count", "admitted_sessions", "terminal_sessions",
    "supervisor_signatures_verified", "expected_population_complete", "expected_action_context_matched",
    "epoch_commit_authenticated", "current_quiescence_proven"];
  if (coordinator !== undefined) {
    fields.push("coordinator_id", "coordinator_key_id", "committed_epoch", "transition_id", "statement_sha256");
    if (facts !== null && typeof facts === "object"
        && ("operation_id" in facts || "operation_request_sha256" in facts)) {
      fields.push("operation_id", "operation_request_sha256");
      if (typeof facts.operation_id !== "string" || facts.operation_id.length < 1
          || facts.operation_id.length > 128 || facts.operation_id === "." || facts.operation_id.includes("..")
          || !/^[A-Za-z0-9._-]+$/u.test(facts.operation_id)
          || typeof facts.operation_request_sha256 !== "string"
          || !/^[0-9a-f]{64}$/u.test(facts.operation_request_sha256)) return false;
    }
  }
  if (!keys(facts, fields)) return false;
  const evaluated = instantNs(facts.evaluation_time), observed = instantNs(facts.observed_at);
  const { policy } = trusted;
  if (coordinator !== undefined && (facts.coordinator_id !== coordinator.id
      || facts.coordinator_key_id !== `ed25519:${coordinator.key}`
      || !decimalLimit(facts.committed_epoch, 18_446_744_073_709_551_615n)
      || BigInt(facts.committed_epoch) !== trusted.expectedPreEpoch + 1n
      || !boundedText(facts.transition_id) || /[\u0000-\u001f\u007f-\u009f]/u.test(facts.transition_id)
      || typeof facts.statement_sha256 !== "string" || !/^[0-9a-f]{64}$/u.test(facts.statement_sha256))) return false;
  return facts.schema_version === (coordinator !== undefined ? "franken-verifier/fleet-epoch-commit/v1"
    : "franken-verifier/fleet-quiescence-observations/v1")
    && facts.evidence_sha256 === createHash("sha256").update(bytes).digest("hex")
    && facts.trusted_policy_input_sha256 === createHash("sha256").update(trusted.bytes).digest("hex")
    && typeof facts.trust_policy_sha256 === "string" && /^[0-9a-f]{64}$/u.test(facts.trust_policy_sha256)
    && evaluated !== null && observed !== null && evaluated === instantNs(policy.evaluation_time)
    && Number.isInteger(policy.max_observation_age_secs) && policy.max_observation_age_secs >= 1
    && policy.max_observation_age_secs <= 300 && evaluated >= observed
    && evaluated - observed < BigInt(policy.max_observation_age_secs) * 1_000_000_000n
    && Array.isArray(policy.participants) && policy.participants.length > 0 && policy.participants.length <= 1024
    && count(facts.participant_count) && facts.participant_count === policy.participants.length
    && typeof facts.admitted_sessions === "string" && /^(0|[1-9][0-9]{0,19})$/u.test(facts.admitted_sessions)
    && BigInt(facts.admitted_sessions) <= 18_446_744_073_709_551_615n
    && facts.terminal_sessions === facts.admitted_sessions
    && facts.supervisor_signatures_verified === true && facts.expected_population_complete === true
    && facts.expected_action_context_matched === true && facts.epoch_commit_authenticated === (coordinator !== undefined)
    && facts.current_quiescence_proven === false;
}

// Match exactly the bounded public projection of the authenticated input bytes.
function nativeTimelineMatches(facts, first, bytes) {
  // The trusted SDK authenticates every signature first. Check that the child
  // returned exactly the requested public projection of these original bytes.
  try {
    const page = facts.timeline_page;
    const summary = facts.durable_journal;
    if (!object(summary) || !keys(page, ["scope", "first_sequence", "next_sequence",
      "total_calls", "journal_head_sha256", "events"])
        || page.scope !== "authenticated_host_io_provider_calls" || page.first_sequence !== first
        || !count(page.total_calls) || page.total_calls > 1024
        || page.total_calls !== summary.admitted_provider_calls || first > Math.max(1, page.total_calls)
        || page.journal_head_sha256 !== summary.head_record_sha256) return false;
    const input = sessionPolicyJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    const journal = input.journal_jsonl;
    if (typeof journal !== "string" || Buffer.byteLength(journal, "utf8") > 4 * 1024 * 1024) return false;
    const fragments = journal.split("\n");
    const suffix = fragments.pop();
    if (fragments.length < 1 || fragments.length > 2049
        || fragments.length !== summary.record_count || fragments.length - 1 !== summary.event_count
        || (suffix.length > 0) !== summary.trailing_partial_record
        || Buffer.byteLength(suffix, "utf8") > 4096) return false;
    const calls = [];
    let head = "0".repeat(64), pending = null;
    const publicKinds = new Set(["fs_read", "fs_write", "fs_meta", "network_send", "network_recv",
      "network_request", "random_read", "env_read"]);
    for (const [index, line] of fragments.entries()) {
      const raw = Buffer.from(line, "utf8");
      if (raw.length > 4096) return false;
      const record = sessionPolicyJson(line);
      const payload = sessionPolicyJson(record.payload_json);
      if (payload.schema_version !== "franken-node/native-effect-journal-record/v1"
          || payload.event_index !== index || payload.previous_record_sha256 !== head
          || ["session_nonce", "product_root_key_id", "admission_sha256"].some((key) =>
            payload[key] !== facts[key])) return false;
      const event = payload.event;
      if (index === 0) {
        if (!keys(event, ["kind", "scope", "event_cap", "byte_cap"]) || event.kind !== "header"
            || event.scope !== "host_io_provider_calls" || event.event_cap !== 2048
            || event.byte_cap !== 4194304) return false;
      } else if (event.kind === "admitted") {
        if (pending !== null || calls.length >= 1024 || event.sequence !== calls.length
            || typeof event.effect_kind !== "string"
            || !digest(event.request_hash)) return false;
        pending = calls.length;
        calls.push({
          sequence_number: calls.length + 1, provider_sequence: event.sequence,
          effect_kind: publicKinds.has(event.effect_kind) ? event.effect_kind : null,
          effect_kind_sha256: createHash("sha256").update(event.effect_kind, "utf8").digest("hex"),
          request_hash: event.request_hash, state: "interrupted_indeterminate",
        });
      } else if (event.kind === "provider_returned") {
        if (pending === null || event.sequence !== pending) return false;
        calls[pending].state = "provider_returned";
        pending = null;
      } else return false;
      const length = Buffer.alloc(8);
      length.writeBigUInt64BE(BigInt(raw.length));
      head = createHash("sha256").update("franken-node/native-effect-journal-record/v1\0")
        .update(length).update(raw).digest("hex");
    }
    if (head !== page.journal_head_sha256 || calls.length !== page.total_calls
        || summary.returned_provider_calls !== calls.length - Number(pending !== null)
        || summary.indeterminate_provider_calls !== Number(pending !== null)) return false;
    const rows = calls.slice(first - 1, first - 1 + 32);
    const next = first + rows.length <= calls.length ? first + rows.length : null;
    return page.next_sequence === next && Array.isArray(page.events) && page.events.length === rows.length
      && rows.every((source, index) => keys(page.events[index], Object.keys(source))
        && Object.keys(source).every((key) => page.events[index][key] === source[key]));
  } catch {
    return false;
  }
}

function timelineMatches(page, first, total, bytes) {
  try {
    const { timeline } = sessionPolicyJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
    if (!Array.isArray(timeline) || timeline.length !== total || first > Math.max(1, total)) return false;
    const rows = timeline.slice(first - 1, first - 1 + 32);
    const next = first + rows.length <= total ? first + rows.length : null;
    if (!keys(page, ["first_sequence", "next_sequence", "events"])
        || page.first_sequence !== first || page.next_sequence !== next
        || !Array.isArray(page.events) || page.events.length !== rows.length) return false;
    return rows.every((source, i) => {
      const row = page.events[i];
      if (!keys(row, ["sequence_number", "causal_parent", "timestamp", "event_type", "effect"])
          || row.sequence_number !== first + i || row.sequence_number !== source.sequence_number
          || !["state_change", "policy_eval", "external_signal", "operator_action"].includes(row.event_type)
          || typeof row.timestamp !== "string"
          || (row.causal_parent !== null && (!Number.isSafeInteger(row.causal_parent)
            || row.causal_parent < 1 || row.causal_parent >= row.sequence_number))
          || row.causal_parent !== source.causal_parent || row.timestamp !== source.timestamp
          || row.event_type !== source.event_type) return false;
      const entry = source.payload?.effect_receipt_chain_entry;
      if (entry === undefined) return row.effect === null;
      return keys(row.effect, ["effect_kind", "outcome", "receipt_hash", "chain_hash"])
        && ["fs_read", "fs_write", "net_connect", "http_request", "spawn", "module_resolve", "random_read", "env_read"].includes(row.effect.effect_kind)
        && ["allowed", "denied", "failed"].includes(row.effect.outcome)
        && digest(row.effect.receipt_hash) && digest(row.effect.chain_hash)
        && row.effect.effect_kind === entry.receipt.effect_kind
        && row.effect.outcome === entry.receipt.policy_outcome.outcome
        && row.effect.receipt_hash === entry.receipt_hash && row.effect.chain_hash === entry.chain_hash;
    });
  } catch {
    return false;
  }
}

function vefServiceProofValid(facts, anchor) {
  return keys(facts, ["input_commitment_hash", "merkle_root", "policy_hash", "chain_head_hash",
    "signer_public_key_hex", "receipt_count", "receipt_start_index", "receipt_end_index",
    "generated_at_millis", "signature_verified", "receipt_inclusions_verified",
    "expected_input_matched", "policy_compliance_verified", "execution_verified", "freshness_verified"])
    && facts.signer_public_key_hex === anchor
    && ["input_commitment_hash", "merkle_root"].every((key) => digest(facts[key]))
    && ["policy_hash", "chain_head_hash"].every((key) => typeof facts[key] === "string"
      && facts[key].length === 71 && /^sha256:[0-9a-fA-F]{64}$/u.test(facts[key]))
    && count(facts.receipt_count) && facts.receipt_count >= 1 && facts.receipt_count <= 4096
    && ["receipt_start_index", "receipt_end_index", "generated_at_millis"].every((key) =>
      typeof facts[key] === "string" && facts[key] === facts[key].trim()
      && /^(0|[1-9][0-9]{0,19})$/u.test(facts[key]) && BigInt(facts[key]) <= 18_446_744_073_709_551_615n)
    && BigInt(facts.receipt_end_index) - BigInt(facts.receipt_start_index) + 1n === BigInt(facts.receipt_count)
    && facts.signature_verified === true && facts.receipt_inclusions_verified === true
    && facts.expected_input_matched === true && facts.policy_compliance_verified === false
    && facts.execution_verified === false && facts.freshness_verified === false;
}

function factsValid(facts, format, anchor, runAnchor, runtimeAnchor,
  revocationAnchor, provenanceAnchor, evaluationTime, maxAge, incidentAnchor, expectedBaseline,
  graphReportRequested = false, archiveAdmissionRequested = false, timelineRequested = false) {
  if (format === "vef-service-proof") return vefServiceProofValid(facts, anchor);
  if (format === "native-session-forensics") return nativeSessionValid(facts, anchor, graphReportRequested, timelineRequested);
  if (format === "native-session-cold-archive") return nativeArchiveValid(facts, anchor, archiveAdmissionRequested);
  if (format === "native-session-archive-proof") return nativeArchiveProofValid(facts, anchor);
  if (format === "native-session-drain-archive") return nativeDrainArchiveValid(facts, anchor);
  if (format === "publisher-source-trust") {
    return publisherSourceTrustValid(facts, anchor, revocationAnchor, provenanceAnchor, evaluationTime, maxAge,
      graphReportRequested);
  }
  if (format === "counterfactual-promotion") {
    const baselineScope = runtimeAnchor !== undefined ? "authenticated_runtime_incident"
      : runAnchor !== undefined ? "authenticated_run_incident" : "authenticated_recorded_incident";
    return keys(facts, ["baseline_integrity_hash", "signer_public_key_hex", "operator_id",
      "report_sha256", "counterfactual_digest", "counterfactual_output_sha256",
      "promotion_contract_digest", "mitigation_id", "executor", "mode", "result_count",
      "expected_loss_delta", "valid_from_epoch_ms", "valid_until_epoch_ms",
      "baseline_scope", "baseline", "guest_execution_verified", "rollout_authorized"])
      && facts.signer_public_key_hex === anchor
      && typeof expectedBaseline === "string" && facts.baseline_integrity_hash === expectedBaseline
      && ["report_sha256", "counterfactual_output_sha256"].every((key) =>
        typeof facts[key] === "string" && facts[key].length === 64 && /^[0-9a-f]{64}$/u.test(facts[key]))
      && ["counterfactual_digest", "promotion_contract_digest"].every((key) => digest(facts[key]))
      && ["operator_id", "mitigation_id"].every((key) => publisherText(facts[key], 4096))
      && ["synthetic", "production"].includes(facts.executor)
      && ["single", "sweep"].includes(facts.mode)
      && count(facts.result_count) && facts.result_count >= 1 && facts.result_count <= 20
      && (facts.mode === "sweep" || facts.result_count === 1)
      && ["expected_loss_delta", "valid_from_epoch_ms", "valid_until_epoch_ms"].every((key) => signedI64Decimal(facts[key]))
      && BigInt(facts.expected_loss_delta) > 0n
      && BigInt(facts.valid_until_epoch_ms) > BigInt(facts.valid_from_epoch_ms)
      && facts.baseline_scope === baselineScope && facts.guest_execution_verified === false
      && facts.rollout_authorized === false && typeof incidentAnchor === "string"
      && factsValid(facts.baseline, "incident-bundle", incidentAnchor, runAnchor, runtimeAnchor)
      && facts.baseline.integrity_hash === expectedBaseline;
  }
  if (format === "counterfactual-incident") {
    const baselineScope = runtimeAnchor !== undefined ? "authenticated_runtime_incident"
      : runAnchor !== undefined ? "authenticated_run_incident" : "authenticated_recorded_incident";
    return keys(facts, ["baseline_integrity_hash", "counterfactual_output_sha256", "signer_public_key_hex",
      "mode", "result_count", "baseline_scope", "baseline", "guest_execution_verified"])
      && facts.signer_public_key_hex === anchor
      && typeof expectedBaseline === "string" && facts.baseline_integrity_hash === expectedBaseline
      && typeof facts.counterfactual_output_sha256 === "string" && facts.counterfactual_output_sha256.length === 64
      && /^[0-9a-f]{64}$/u.test(facts.counterfactual_output_sha256)
      && ["single", "sweep"].includes(facts.mode)
      && count(facts.result_count) && facts.result_count >= 1 && facts.result_count <= 20
      && (facts.mode === "sweep" || facts.result_count === 1)
      && facts.baseline_scope === baselineScope && facts.guest_execution_verified === false
      && typeof incidentAnchor === "string"
      && factsValid(facts.baseline, "incident-bundle", incidentAnchor, runAnchor, runtimeAnchor)
      && facts.baseline.integrity_hash === expectedBaseline;
  }
  const expected = {
    "incident-bundle": ["bundle_id", "incident_id", "created_at", "policy_version", "event_count", "integrity_hash", "decision_sequence_hash", "signer_public_key_hex", "signing_identity", "native_capture"],
    capsule: ["capsule_id", "expected_hash", "actual_hash", "signer_public_key_hex"],
    "signed-bundle": ["bundle_id", "incident_id", "event_count", "integrity_hash", "signer_public_key_hex"],
    "signed-session": ["session_id", "verifier_identity", "created_at", "final_verdict", "step_count", "transcript_hash", "signer_public_key_hex"],
    "resolution-receipt": ["receipt_id", "crypto_suite", "module_graph_hash", "package_name", "requested_range", "policy_profile", "capability_budget_mode", "decision", "selected_version", "rejected_alternative_count", "canonical_hash", "signer_key_id", "signer_public_key_hex"],
    "publisher-source": ["registration_schema", "package_name", "publisher_id", "version", "manifest_sha256", "artifact_sha256", "capsule_digest", "signer_key_id", "signer_public_key_hex", "runtime_authority", "capsule"],
    "counterfactual-receipt": ["baseline_integrity_hash", "mode", "result_count", "signer_public_key_hex"],
    "ltv-evidence": ["artifact_id", "artifact_hash", "crypto_suite", "as_of_unix_seconds", "claimed_at_unix_seconds", "witness_group_id", "witness_policy_id", "trust_policy_sha256", "reattestation_count", "hybrid_survived_algo_death", "signer_public_key_hex"],
  }[format];
  if (["incident-bundle", "publisher-source"].includes(format) && graphReportRequested) expected.push("graph_report");
  if (timelineRequested) expected.push("timeline_page");
  if (runAnchor !== undefined) expected.push("run_origin");
  if (runtimeAnchor !== undefined) expected.push("runtime_origin");
  if (!keys(facts, expected) || facts.signer_public_key_hex !== anchor) return false;
  if (format === "publisher-source") return publisherSourceValid(facts, anchor);
  if (format === "signed-session") {
    return publisherText(facts.session_id, 255) && /^[A-Za-z0-9._-]{1,255}$/u.test(facts.session_id)
      && publisherText(facts.verifier_identity, 266) && /^verifier:\/\/[A-Za-z0-9._-]{1,255}$/u.test(facts.verifier_identity)
      && instantNs(facts.created_at) !== null
      && ["pass", "fail", "inconclusive"].includes(facts.final_verdict)
      && count(facts.step_count) && facts.step_count <= 1024
      && (facts.step_count === 0) === (facts.final_verdict === "inconclusive")
      && hex(facts.transcript_hash, 64) && facts.transcript_hash === facts.transcript_hash.toLowerCase();
  }
  if (format === "counterfactual-receipt") {
    return typeof facts.baseline_integrity_hash === "string" && /^[0-9a-f]{64}$/u.test(facts.baseline_integrity_hash)
      && ["single", "sweep"].includes(facts.mode)
      && count(facts.result_count) && facts.result_count >= 1 && facts.result_count <= 1024
      && (facts.mode === "sweep" || facts.result_count === 1);
  }
  if (format === "ltv-evidence") {
    const hashBody = typeof facts.artifact_hash === "string" && facts.artifact_hash.startsWith("sha256:")
      ? facts.artifact_hash.slice(7) : facts.artifact_hash;
    return publisherText(facts.artifact_id, 256)
      && typeof hashBody === "string" && /^[0-9a-f]{64}$/u.test(hashBody)
      && publisherText(facts.crypto_suite, 128)
      && ["as_of_unix_seconds", "claimed_at_unix_seconds"].every((k) => typeof facts[k] === "string"
        && /^(0|[1-9][0-9]{0,19})$/u.test(facts[k]) && BigInt(facts[k]) <= 18_446_744_073_709_551_615n)
      && publisherText(facts.witness_group_id, 256) && publisherText(facts.witness_policy_id, 256)
      && typeof facts.trust_policy_sha256 === "string" && /^[0-9a-f]{64}$/u.test(facts.trust_policy_sha256)
      && count(facts.reattestation_count) && facts.reattestation_count <= 64
      && typeof facts.hybrid_survived_algo_death === "boolean";
  }
  if (format === "resolution-receipt") {
    return ["receipt_id", "package_name", "requested_range"].every((key) => boundedText(facts[key]))
      && ["module_graph_hash", "canonical_hash", "signer_key_id"].every((key) => typeof facts[key] === "string" && /^sha256:[0-9a-f]{64}$/u.test(facts[key]))
      && facts.signer_key_id === `sha256:${createHash("sha256").update("franken-node/resolution-receipt/signer-key-id/v1:").update(Buffer.from(anchor, "hex")).digest("hex")}`
      && facts.crypto_suite === "ed25519-v1"
      && ["strict", "balanced", "legacy_risky"].includes(facts.policy_profile)
      && ["advisory", "enforced"].includes(facts.capability_budget_mode)
      && count(facts.rejected_alternative_count) && facts.rejected_alternative_count <= 1024
      && (facts.decision === "reject" && facts.selected_version === null
        || facts.decision === "admit" && boundedText(facts.selected_version));
  }
  for (const [key, value] of Object.entries(facts)) {
    if (key === "event_count") {
      if (!count(value)) return false;
    } else if (key === "timeline_page") {
      continue; // Checked against the exact input bytes after the response shape.
    } else if (key === "run_origin") {
      if (!runOriginValid(value, runAnchor)) return false;
    } else if (key === "runtime_origin") {
      if (!runtimeOriginValid(value, runtimeAnchor)) return false;
    } else if (key === "graph_report") {
      if (!sourceGraphCommitmentValid(value) || facts.native_capture === null) return false;
    } else if (key === "native_capture") {
      if (value !== null && (!keys(value, ["payload_sha256", "payload_bytes", "captured_terminal_state", "host_io_exchange_count"])
          || !hex(value.payload_sha256, 64) || !["completed", "uncaught_exception", "engine_failure"].includes(value.captured_terminal_state)
          || !count(value.payload_bytes) || value.payload_bytes > MAX_INPUT_BYTES
          || !count(value.host_io_exchange_count) || value.host_io_exchange_count > MAX_INPUT_BYTES)) return false;
    } else if (typeof value !== "string" || value.length === 0) return false;
  }
  return true;
}

/**
 * Authenticate original bytes; never executes a captured guest or discovers its own anchor.
 * An explicit trustedRunPublicKeyHex requires the original receipt-authority
 * signature and matching run data. Missing proof or downgraded scope fails.
 * trustedRuntimePublicKeyHex additionally requires the original product-root
 * and session signatures; it does not establish guest execution or cleanup.
 * graphReport accepts a bounded regular SourceGraphReport file for incident,
 * native-session-forensics and publisher-source formats. Its returned digest
 * must match the caller-read bytes. Graph and capsule identities bind to the
 * exact native capture or signed pre-entry admission, including caller pins.
 * This preserves origin scope and never establishes parser/resolver semantics.
 * Counterfactual incidents require an independent incident exporter key and
 * caller-pinned raw lowercase baseline integrity hash. The primary key and
 * detached signature authenticate the receipt. Optional run/runtime keys
 * strengthen only the nested baseline origin, never certify guest execution.
 * Counterfactual promotions authenticate the product report's embedded operator
 * signatures with the primary key and the same independent baseline authorities.
 * They accept no detached signature and grant no current rollout authority.
 * Loss deltas and validity-window milliseconds remain exact signed i64 strings.
 * Native-session forensics authenticates retained supervisor observations; a pending
 * outcome stays pending, and durable journal prefixes never certify complete history.
 * Version 3 also authenticates retained source capsule content without replaying it.
 * Its security_epoch is an exact decimal u64 string, including zero.
 * Native identity pins must be supplied together from independent caller records:
 * a lowercase session UUID and the receipt's raw domain-framed admission digest.
 * They identify the requested admission without proving its newest outcome.
 * Publisher-source trust requires an independent revocation authority, an explicit
 * RFC3339 time (four-digit year, non-leap seconds, at most nine fraction digits),
 * and an exact positive decimal u64 freshness window. Optional provenance trust
 * requires a matching signed chain. Nanosecond comparisons never use Date.
 * Publisher identity pins come from caller policy. The exact manifest pin is
 * required when supplemental raw source-artifact or graph commitments are used;
 * none is inferred from the candidate. A graph pin does not reconstruct a graph.
 * Native-session cold archives require the independently enrolled product root
 * as the primary key. They authenticate compaction-time observations, without
 * original receipt signatures, replay, quiescence, or historical completeness.
 * expectedArchiveRootSha256 optionally pins the ordered session population to
 * an independently retained lowercase 64-digit SHA-256, without a prefix. It
 * does not fix archive metadata or prove freshness; archive_sha256 identifies
 * the exact supplied bytes.
 * Supply expectedSessionNonce and expectedAdmissionSha256 together to require
 * one original admission in the archive. matched_session identifies its verified leaf.
 * native-session-drain-archive authenticates retained released drains and their
 * original census and terminal signatures. It does not establish current
 * quiescence, complete history or retention of the latest generation. Optional
 * expectedDrainArchiveSha256 pins its exact raw bytes with 64 lowercase hex digits.
 * Fleet observations require a null single-key anchor and trustedFleetPolicy,
 * a separately provisioned file with enrolled roots, population, action context
 * and evaluation time. They do not certify an epoch commit or current quiescence.
 * fleet-epoch-commit also requires independently enrolled trustedCoordinatorId
 * and trustedCoordinatorPublicKeyHex. It authenticates the retained commit and
 * local observations at the policy evaluation time, without proving current
 * quiescence or a complete history.
 */
export async function verifyArtifact(data, trustedPublicKeyHex, options) {
  const { verifier, format = "incident-bundle", trustedRunPublicKeyHex, trustedRuntimePublicKeyHex,
    trustedIncidentPublicKeyHex, expectedBaselineIntegrityHash,
    trustedFleetPolicy, trustedSessionPolicyPath, trustedCoordinatorId, trustedCoordinatorPublicKeyHex,
    trustedRevocationPublicKeyHex, trustedProvenancePublicKeyHex, evaluationTime, maxRevocationAgeSecs,
    expectedManifestSha256, expectedSourceArtifactSha256, expectedGraphInputHash, graphReport,
    expectedSessionNonce, expectedAdmissionSha256, expectedArchiveRootSha256, expectedDrainArchiveSha256,
    expectedResolutionHash, expectedInputCommitment, timelineFrom,
    signatureHex, timeoutMs = 10_000 } = options ?? {};
  if (!(data instanceof Uint8Array)) throw new VerifierError("INPUT_INVALID", "data must contain the original bytes");
  if (typeof format !== "string" || !Object.hasOwn(SCOPES, format)) throw new VerifierError("UNSUPPORTED_FORMAT", "unsupported evidence format");
  if (timelineFrom !== undefined && (!["incident-bundle", "native-session-forensics"].includes(format)
      || !Number.isSafeInteger(timelineFrom) || timelineFrom < 1)) {
    throw new VerifierError("INPUT_INVALID", "timelineFrom requires an incident bundle or native session and a positive safe integer");
  }
  const inputLimit = format === "native-session-forensics" ? MAX_NATIVE_SESSION_INPUT_BYTES
    : format === "native-session-cold-archive" ? MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES
    : format === "native-session-archive-proof" ? MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES
    : format === "native-session-drain-archive" ? MAX_NATIVE_SESSION_DRAIN_ARCHIVE_BYTES
    : format === "vef-service-proof" ? MAX_VEF_SERVICE_PROOF_BYTES
    : ["fleet-quiescence-observations", "fleet-epoch-commit"].includes(format) ? MAX_FLEET_QUIESCENCE_INPUT_BYTES : MAX_INPUT_BYTES;
  if (data.byteLength > inputLimit) throw new VerifierError("INPUT_TOO_LARGE", `evidence exceeds ${inputLimit / (1024 * 1024)} MiB`);
  // Retain the invocation's bytes before policy I/O yields to the caller,
  // which may reuse or mutate its original Uint8Array in the meantime.
  const bytes = Buffer.from(data);
  let sessionPolicy;
  if (trustedSessionPolicyPath !== undefined) {
    if (format !== "signed-session") throw new VerifierError("INPUT_INVALID", "session policy applies only to signed-session");
    sessionPolicy = await readSessionPolicy(trustedSessionPolicyPath);
  }
  let fleetPolicy;
  let coordinator;
  if (format === "fleet-epoch-commit") {
    if (typeof trustedCoordinatorId !== "string" || !/^[a-zA-Z0-9._-]{1,128}$/u.test(trustedCoordinatorId)
        || trustedCoordinatorId === "." || trustedCoordinatorId.includes("..")
        || !hex(trustedCoordinatorPublicKeyHex, 64)) {
      throw new VerifierError("FLEET_COORDINATOR_TRUST_INVALID", "an independently enrolled coordinator ID and public key are required");
    }
    coordinator = { id: trustedCoordinatorId, key: trustedCoordinatorPublicKeyHex.toLowerCase() };
  } else if (trustedCoordinatorId !== undefined || trustedCoordinatorPublicKeyHex !== undefined) {
    throw new VerifierError("INPUT_INVALID", "coordinator trust applies only to fleet-epoch-commit");
  }
  if (["fleet-quiescence-observations", "fleet-epoch-commit"].includes(format)) {
    if (trustedPublicKeyHex !== null || trustedFleetPolicy === undefined) {
      throw new VerifierError("FLEET_POLICY_INVALID", "fleet verification requires a separate enrolled policy and no single-key anchor");
    }
    fleetPolicy = await readFleetPolicy(trustedFleetPolicy);
  } else {
    if (trustedFleetPolicy !== undefined) throw new VerifierError("INPUT_INVALID", "fleet policy applies only to fleet verification formats");
    if (!hex(trustedPublicKeyHex, 64)) throw new VerifierError("ANCHOR_INVALID", "expected a 32-byte hexadecimal public key");
  }
  if (["counterfactual-incident", "counterfactual-promotion"].includes(format)) {
    if (!hex(trustedIncidentPublicKeyHex, 64)) throw new VerifierError("INCIDENT_ANCHOR_INVALID", "an independent incident exporter public key is required");
    if (typeof expectedBaselineIntegrityHash !== "string" || expectedBaselineIntegrityHash.length !== 64
        || !/^[0-9a-f]{64}$/u.test(expectedBaselineIntegrityHash)) {
      throw new VerifierError("EXPECTED_BASELINE_INVALID", "an exact lowercase baseline integrity hash is required");
    }
  } else if (trustedIncidentPublicKeyHex !== undefined || expectedBaselineIntegrityHash !== undefined) {
    throw new VerifierError("INPUT_INVALID", "incident exporter trust and baseline pins require a composed counterfactual format");
  }
  if (trustedRunPublicKeyHex !== undefined) {
    if (!["incident-bundle", "counterfactual-incident", "counterfactual-promotion"].includes(format)) throw new VerifierError("INPUT_INVALID", "original-run trust requires an incident verification format");
    if (!hex(trustedRunPublicKeyHex, 64)) throw new VerifierError("RUN_ANCHOR_INVALID", "expected a 32-byte hexadecimal run public key");
  }
  if (trustedRuntimePublicKeyHex !== undefined) {
    if (!["incident-bundle", "counterfactual-incident", "counterfactual-promotion"].includes(format) || trustedRunPublicKeyHex === undefined) throw new VerifierError("INPUT_INVALID", "runtime trust requires incident verification and original-run trust");
    if (!hex(trustedRuntimePublicKeyHex, 64)) throw new VerifierError("RUNTIME_ANCHOR_INVALID", "expected a 32-byte hexadecimal product-root public key");
  }
  const publisherTrustOptions = [trustedRevocationPublicKeyHex, trustedProvenancePublicKeyHex,
    evaluationTime, maxRevocationAgeSecs];
  if (format === "publisher-source-trust") {
    if (!hex(trustedRevocationPublicKeyHex, 64)) throw new VerifierError("REVOCATION_ANCHOR_INVALID", "an independent revocation public key is required");
    if (trustedProvenancePublicKeyHex !== undefined && !hex(trustedProvenancePublicKeyHex, 64)) throw new VerifierError("PROVENANCE_ANCHOR_INVALID", "expected a 32-byte hexadecimal provenance public key");
    if (instantNs(evaluationTime) === null) throw new VerifierError("EVALUATION_TIME_INVALID", "a precise RFC3339 evaluation time is required");
    if (!decimalLimit(maxRevocationAgeSecs, 18_446_744_073_709_551_615n)) throw new VerifierError("REVOCATION_FRESHNESS_POLICY_INVALID", "freshness must be a positive decimal u64 string");
  } else if (publisherTrustOptions.some((value) => value !== undefined)) {
    throw new VerifierError("INPUT_INVALID", "publisher trust options require publisher-source-trust");
  }
  if (graphReport !== undefined) {
    if (!["incident-bundle", "native-session-forensics", "publisher-source", "publisher-source-trust"].includes(format)) {
      throw new VerifierError("INPUT_INVALID", "graph reports require an incident, native-session-forensics or publisher-source format");
    }
    if (typeof graphReport !== "string" || graphReport.length === 0 || graphReport.includes("\0")
        || Buffer.from(graphReport, "utf8").toString("utf8") !== graphReport) {
      throw new VerifierError("GRAPH_REPORT_INVALID", "graphReport must be a report file path");
    }
  }
  const expectedIdentity = [expectedManifestSha256, expectedSourceArtifactSha256, expectedGraphInputHash];
  if ((format === "vef-service-proof" && !digest(expectedInputCommitment))
      || (format !== "vef-service-proof" && expectedInputCommitment !== undefined)) {
    throw new VerifierError("VEF_EXPECTED_COMMITMENT_INVALID", "vef-service-proof requires an independently retained canonical SHA-256 input commitment");
  }
  if (expectedResolutionHash !== undefined
      && (format !== "resolution-receipt" || !digest(expectedResolutionHash))) {
    throw new VerifierError("EXPECTED_RESOLUTION_IDENTITY_INVALID", "a resolution decision pin requires resolution-receipt and a canonical SHA-256 receipt commitment");
  }
  if (expectedIdentity.some((value) => value !== undefined)
      && (!["publisher-source", "publisher-source-trust"].includes(format)
          || !digest(expectedManifestSha256)
          || expectedIdentity.some((value) => value !== undefined && !digest(value)))) {
    throw new VerifierError("EXPECTED_IDENTITY_INVALID", "publisher identity pins require an exact manifest SHA-256 and canonical optional source commitments");
  }
  if (expectedSessionNonce !== undefined || expectedAdmissionSha256 !== undefined) {
    if (!["native-session-forensics", "native-session-cold-archive", "native-session-archive-proof"].includes(format)
        || typeof expectedSessionNonce !== "string" || expectedSessionNonce.length !== 36
        || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(expectedSessionNonce)
        || expectedSessionNonce === "00000000-0000-0000-0000-000000000000"
        || typeof expectedAdmissionSha256 !== "string" || expectedAdmissionSha256.length !== 64
        || !/^[0-9a-f]+$/u.test(expectedAdmissionSha256)) {
      throw new VerifierError("EXPECTED_NATIVE_IDENTITY_INVALID", "native-session identity pins require a canonical session nonce and admission SHA-256");
    }
  }
  if (expectedArchiveRootSha256 !== undefined
      && (!["native-session-cold-archive", "native-session-archive-proof"].includes(format) || typeof expectedArchiveRootSha256 !== "string"
        || expectedArchiveRootSha256.length !== 64 || !/^[0-9a-f]{64}$/u.test(expectedArchiveRootSha256))) {
    throw new VerifierError("EXPECTED_ARCHIVE_ROOT_INVALID", "an archive root pin requires native-session-cold-archive or native-session-archive-proof and a lowercase SHA-256");
  }
  if (expectedDrainArchiveSha256 !== undefined
      && (format !== "native-session-drain-archive" || typeof expectedDrainArchiveSha256 !== "string"
        || expectedDrainArchiveSha256.length !== 64 || !/^[0-9a-f]{64}$/u.test(expectedDrainArchiveSha256))) {
    throw new VerifierError("EXPECTED_DRAIN_ARCHIVE_DIGEST_INVALID", "a drain archive pin requires native-session-drain-archive and a lowercase SHA-256");
  }
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > 120_000) throw new VerifierError("TIMEOUT_INVALID", "timeoutMs must be finite and in (0, 120000]");
  if (typeof verifier !== "string" || verifier.length === 0 || verifier.includes("\0")) throw new VerifierError("EXECUTABLE_INVALID", "verifier must be a trusted executable path");
  const anchor = trustedPublicKeyHex?.toLowerCase();
  const incidentAnchor = trustedIncidentPublicKeyHex?.toLowerCase();
  const runAnchor = trustedRunPublicKeyHex?.toLowerCase();
  const runtimeAnchor = trustedRuntimePublicKeyHex?.toLowerCase();
  const revocationAnchor = trustedRevocationPublicKeyHex?.toLowerCase();
  const provenanceAnchor = trustedProvenancePublicKeyHex?.toLowerCase();
  const scope = ["counterfactual-incident", "counterfactual-promotion"].includes(format) ? SCOPES[format]
    : runtimeAnchor !== undefined ? "authenticated_runtime_incident" : runAnchor === undefined ? SCOPES[format] : "authenticated_run_incident";
  const args = ["verify", "--format", format];
  if (fleetPolicy !== undefined) args.push("--trusted-fleet-policy", fleetPolicy.path);
  else args.push("--trusted-key-hex", anchor);
  if (sessionPolicy !== undefined) args.push("--trusted-session-policy", sessionPolicy.path);
  if (coordinator !== undefined) args.push("--trusted-coordinator-id", coordinator.id, "--trusted-coordinator-key-hex", coordinator.key);
  if (incidentAnchor !== undefined) args.push("--trusted-incident-key-hex", incidentAnchor,
    "--expected-baseline-integrity-hash", expectedBaselineIntegrityHash);
  if (runAnchor !== undefined) args.push("--trusted-run-key-hex", runAnchor);
  if (runtimeAnchor !== undefined) args.push("--trusted-runtime-key-hex", runtimeAnchor);
  if (revocationAnchor !== undefined) args.push("--trusted-revocation-key-hex", revocationAnchor,
    "--evaluation-time", evaluationTime, "--max-revocation-age-secs", maxRevocationAgeSecs);
  if (provenanceAnchor !== undefined) args.push("--trusted-provenance-key-hex", provenanceAnchor);
  if (expectedManifestSha256 !== undefined) args.push("--expected-manifest-sha256", expectedManifestSha256);
  if (expectedSourceArtifactSha256 !== undefined) args.push("--expected-source-artifact-sha256", expectedSourceArtifactSha256);
  if (expectedGraphInputHash !== undefined) args.push("--expected-graph-input-hash", expectedGraphInputHash);
  if (timelineFrom !== undefined) args.push("--timeline-from", String(timelineFrom));
  if (expectedResolutionHash !== undefined) args.push("--expected-resolution-hash", expectedResolutionHash);
  if (expectedInputCommitment !== undefined) args.push("--expected-input-commitment", expectedInputCommitment);
  if (graphReport !== undefined) args.push("--graph-report", graphReport);
  if (expectedSessionNonce !== undefined) args.push("--expected-session-nonce", expectedSessionNonce,
    "--expected-admission-sha256", expectedAdmissionSha256);
  if (expectedArchiveRootSha256 !== undefined) args.push("--expected-archive-root-sha256", expectedArchiveRootSha256);
  if (expectedDrainArchiveSha256 !== undefined) args.push("--expected-drain-archive-sha256", expectedDrainArchiveSha256);
  if (["signed-bundle", "publisher-source", "publisher-source-trust", "counterfactual-receipt", "counterfactual-incident"].includes(format)) {
    if (!hex(signatureHex, 128)) throw new VerifierError("SIGNATURE_MALFORMED", "a detached 64-byte signature is required");
    args.push("--signature-hex", signatureHex);
  } else if (signatureHex !== undefined) throw new VerifierError("INPUT_INVALID", "this format does not accept a detached signature");
  // Snapshot the witness before the child opens its path; a replacement or an
  // invented response digest cannot satisfy this invocation's request.
  const graphReportDigest = graphReport === undefined ? undefined : await readGraphReportDigest(graphReport);
  return new Promise((resolve, reject) => {
    const child = execFile(verifier, args, {
      encoding: "buffer", shell: false, timeout: Math.ceil(timeoutMs),
      killSignal: "SIGKILL", maxBuffer: MAX_RESPONSE_BYTES, windowsHide: true,
    }, (error, stdout, stderr) => {
      if (error?.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER") return reject(new VerifierError("PROTOCOL_INVALID", "verifier response exceeds its size bound"));
      if (error?.killed) return reject(new VerifierError("PROCESS_TIMEOUT", "verifier exceeded its execution timeout"));
      if (error && typeof error.code !== "number") return reject(new VerifierError("PROCESS_UNAVAILABLE", "cannot execute the trusted verifier"));
      let result;
      try {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(stdout).trim();
        result = JSON.parse(text);
        // Protocol responses are compact JSON from Rust. Re-encoding also
        // refuses duplicate members/alternate spellings without parsing artifact bytes.
        if (JSON.stringify(result) !== text) throw new Error("noncanonical response");
      } catch {
        return reject(new VerifierError("PROTOCOL_INVALID", "verifier returned invalid JSON"));
      }
      if (!object(result) || result.schema_version !== PROTOCOL) return reject(new VerifierError("PROTOCOL_INVALID", "unsupported verifier response schema"));
      const exitCode = error?.code ?? 0;
      if (result.verdict === "rejected") {
        if (![1, 2].includes(exitCode) || !keys(result, ["schema_version", "verdict", "error"])
            || !keys(result.error, ["code", "message"]) || typeof result.error.code !== "string" || !result.error.code
            || typeof result.error.message !== "string") return reject(new VerifierError("PROTOCOL_INVALID", "inconsistent rejection response"));
        return reject(new VerifierError(result.error.code, result.error.message, { exitCode, stderr }));
      }
      if (exitCode !== 0 || !keys(result, ["schema_version", "verdict", "format", "scope", "artifact_sha256", "facts"])
          || result.verdict !== "verified" || result.format !== format || result.scope !== scope
          || result.artifact_sha256 !== createHash("sha256").update(bytes).digest("hex")
          || !(fleetPolicy !== undefined ? fleetFactsValid(result.facts, fleetPolicy, bytes, coordinator)
            : sessionPolicy !== undefined ? sessionPolicyFactsValid(result.facts, anchor, sessionPolicy)
            : factsValid(result.facts, format, anchor, runAnchor, runtimeAnchor,
              revocationAnchor, provenanceAnchor, evaluationTime, maxRevocationAgeSecs,
              incidentAnchor, expectedBaselineIntegrityHash, graphReport !== undefined, expectedSessionNonce !== undefined, timelineFrom !== undefined))
          || (timelineFrom !== undefined && !(format === "native-session-forensics"
            ? nativeTimelineMatches(result.facts, timelineFrom, bytes)
            : timelineMatches(result.facts.timeline_page, timelineFrom, result.facts.event_count, bytes)))
          || (format === "ltv-evidence" && !ltvPolicyMatches(result.facts, bytes))) {
        return reject(new VerifierError("PROTOCOL_INVALID", "verification response does not match the request"));
      }
      if (graphReport !== undefined) {
        const source = format === "publisher-source-trust" ? result.facts.source : result.facts;
        if (source.graph_report.report_sha256 !== graphReportDigest
            || (format === "incident-bundle" && !incidentGraphMatches(source, bytes))
            || (format === "native-session-forensics" && !nativeSessionGraphMatches(source, bytes))) {
          return reject(new VerifierError("PROTOCOL_INVALID", "graph commitment does not match the requested inputs"));
        }
      }
      if (expectedManifestSha256 !== undefined) {
        const source = format === "publisher-source-trust" ? result.facts.source : result.facts;
        if (source.manifest_sha256 !== expectedManifestSha256
            || (expectedSourceArtifactSha256 !== undefined && source.artifact_sha256 !== expectedSourceArtifactSha256)
            || (expectedGraphInputHash !== undefined && source.capsule.graph_input_hash !== expectedGraphInputHash)) {
          return reject(new VerifierError("EXPECTED_IDENTITY_MISMATCH", "authenticated publisher source does not match the expected identity"));
        }
      }
      if (expectedResolutionHash !== undefined && result.facts.canonical_hash !== expectedResolutionHash) {
        return reject(new VerifierError("EXPECTED_RESOLUTION_IDENTITY_MISMATCH", "authenticated resolution receipt does not match the expected decision"));
      }
      if (expectedInputCommitment !== undefined && result.facts.input_commitment_hash !== expectedInputCommitment) {
        return reject(new VerifierError("VEF_COMMITMENT_MISMATCH", "authenticated VEF window does not match the expected input"));
      }
      if (["native-session-cold-archive", "native-session-drain-archive"].includes(format)) {
        if (result.facts.archive_sha256 !== result.artifact_sha256) {
          return reject(new VerifierError("PROTOCOL_INVALID", "archive facts do not match the supplied bytes"));
        }
      }
      if (format === "native-session-drain-archive" && expectedDrainArchiveSha256 !== undefined
          && result.facts.archive_sha256 !== expectedDrainArchiveSha256) {
        return reject(new VerifierError("DRAIN_ARCHIVE_EXPECTED_DIGEST_MISMATCH", "authenticated drain archive does not match the expected bytes"));
      }
      if (format === "native-session-archive-proof" && result.facts.proof_sha256 !== result.artifact_sha256) {
        return reject(new VerifierError("PROTOCOL_INVALID", "archive proof facts do not match the supplied bytes"));
      }
      if (["native-session-cold-archive", "native-session-archive-proof"].includes(format)) {
        if (expectedArchiveRootSha256 !== undefined && result.facts.merkle_root_sha256 !== expectedArchiveRootSha256) {
          return reject(new VerifierError("EXPECTED_ARCHIVE_ROOT_MISMATCH", "authenticated native archive does not match the expected root"));
        }
      }
      if (expectedSessionNonce !== undefined) {
        const admission = ["native-session-cold-archive", "native-session-archive-proof"].includes(format)
          ? result.facts.matched_session : result.facts;
        if (admission.session_nonce !== expectedSessionNonce || admission.admission_sha256 !== expectedAdmissionSha256) {
          return reject(new VerifierError("EXPECTED_NATIVE_IDENTITY_MISMATCH", "authenticated native-session evidence does not match the expected admission"));
        }
      }
      resolve(result);
    });
    // Early argument/schema refusal may close stdin before a large input is
    // written. The exit/result handler still determines the typed outcome.
    child.stdin.on("error", () => {});
    child.stdin.end(bytes);
  });
}
