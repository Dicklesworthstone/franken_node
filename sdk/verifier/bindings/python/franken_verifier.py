"""Offline verifier API. Requires a trusted, separately installed franken-verifier.

Artifact bytes are sent unchanged to the independent Rust SDK. This module
does not load the product/engine, discover trust anchors from evidence, or
execute a captured guest. Only Python's standard library is required.
"""

from __future__ import annotations

import base64
import errno
import hashlib
import ipaddress
import json
import math
import os
import queue
import re
import signal
import stat
import subprocess
import threading
import time
from typing import Any, Literal, TypedDict

PROTOCOL = "franken-verifier-cli/v1"
MAX_INPUT_BYTES = 64 * 1024 * 1024
MAX_NATIVE_SESSION_INPUT_BYTES = 96 * 1024 * 1024
MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES = MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES
MAX_NATIVE_SESSION_DRAIN_ARCHIVE_BYTES = 16 * 1024 * 1024
MAX_FLEET_QUIESCENCE_INPUT_BYTES = 8 * 1024 * 1024
MAX_FLEET_QUIESCENCE_POLICY_BYTES = 1024 * 1024
MAX_SIGNED_SESSION_POLICY_BYTES = 256 * 1024
MAX_SOURCE_GRAPH_REPORT_BYTES = 32 * 1024 * 1024
MAX_VEF_SERVICE_PROOF_BYTES = 8 * 1024 * 1024
MAX_RESPONSE_BYTES = 64 * 1024 + 1
EvidenceFormat = Literal[
    "incident-bundle", "native-session-forensics", "native-session-cold-archive", "native-session-archive-proof", "native-session-drain-archive", "capsule", "signed-bundle", "signed-session", "resolution-receipt",
    "vef-service-proof", "publisher-source", "publisher-source-trust", "counterfactual-receipt", "counterfactual-incident",
    "counterfactual-promotion", "ltv-evidence",
    "fleet-quiescence-observations", "fleet-epoch-commit",
]
_SCOPES = {
    "incident-bundle": "authenticated_recorded_incident",
    "native-session-forensics": "authenticated_supervisor_observations",
    "native-session-cold-archive": "authenticated_archived_supervisor_observations",
    "native-session-archive-proof": "authenticated_archived_session_membership",
    "native-session-drain-archive": "authenticated_historical_released_drains",
    "capsule": "authenticated_capsule_content",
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
}


class Verification(TypedDict):
    schema_version: str
    verdict: Literal["verified"]
    format: EvidenceFormat
    scope: Literal["authenticated_recorded_incident", "authenticated_run_incident",
                   "authenticated_runtime_incident", "authenticated_supervisor_observations",
                   "authenticated_archived_supervisor_observations",
                   "authenticated_archived_session_membership",
                   "authenticated_historical_released_drains",
                   "authenticated_capsule_content", "authenticated_sdk_replay_bundle",
                   "authenticated_verification_session",
                   "authenticated_resolution_decision", "authenticated_vef_receipt_window",
                   "authenticated_publisher_source_content",
                   "authenticated_publisher_source_trust",
                   "authenticated_counterfactual_receipt", "authenticated_counterfactual_incident",
                   "authenticated_counterfactual_promotion",
                   "authenticated_ltv_anteriority",
                   "authenticated_fleet_supervisor_observations", "authenticated_fleet_epoch_commit"]
    artifact_sha256: str
    facts: dict[str, Any]


class _SignedSessionPolicyBinding(TypedDict, total=False):
    trusted_session_policy_sha256: str


class SignedSessionFacts(_SignedSessionPolicyBinding):
    """Authentic recorded decisions; a verified signature does not imply pass."""

    session_id: str
    verifier_identity: str
    created_at: str
    final_verdict: Literal["pass", "fail", "inconclusive"]
    step_count: int
    transcript_hash: str
    signer_public_key_hex: str


class VefServiceProofFacts(TypedDict):
    """Authenticated pinned receipt hashes; no policy, execution or freshness proof."""

    input_commitment_hash: str
    merkle_root: str
    policy_hash: str
    chain_head_hash: str
    signer_public_key_hex: str
    receipt_count: int
    receipt_start_index: str
    receipt_end_index: str
    generated_at_millis: str
    signature_verified: Literal[True]
    receipt_inclusions_verified: Literal[True]
    expected_input_matched: Literal[True]
    policy_compliance_verified: Literal[False]
    execution_verified: Literal[False]
    freshness_verified: Literal[False]


class FleetQuiescenceFacts(TypedDict):
    """Authenticated held local populations, not a signed coordinator commit."""

    schema_version: str
    evidence_sha256: str
    trust_policy_sha256: str
    trusted_policy_input_sha256: str
    evaluation_time: str
    observed_at: str
    participant_count: int
    admitted_sessions: str
    terminal_sessions: str
    supervisor_signatures_verified: Literal[True]
    expected_population_complete: Literal[True]
    expected_action_context_matched: Literal[True]
    epoch_commit_authenticated: Literal[False]
    current_quiescence_proven: Literal[False]


class _FleetEpochOperationFacts(TypedDict, total=False):
    operation_id: str
    operation_request_sha256: str


class FleetEpochCommitFacts(_FleetEpochOperationFacts):
    """Authenticated historical coordinator commit and enrolled observations."""

    schema_version: Literal["franken-verifier/fleet-epoch-commit/v1"]
    evidence_sha256: str
    trust_policy_sha256: str
    trusted_policy_input_sha256: str
    evaluation_time: str
    observed_at: str
    participant_count: int
    admitted_sessions: str
    terminal_sessions: str
    supervisor_signatures_verified: Literal[True]
    expected_population_complete: Literal[True]
    expected_action_context_matched: Literal[True]
    epoch_commit_authenticated: Literal[True]
    current_quiescence_proven: Literal[False]
    coordinator_id: str
    coordinator_key_id: str
    committed_epoch: str
    transition_id: str
    statement_sha256: str


class RunOriginMetadata(TypedDict):
    """Original receipt-authority statement; not an engine execution verdict."""

    receipt_id: str
    receipt_hash: str
    signer_public_key_hex: str
    record_sha256: str


class RuntimeOriginMetadata(TypedDict):
    """Product-root and session authenticated ledger; not execution or cleanup."""

    session_nonce: str
    product_root_key_id: str
    producer_id: str
    evidence_key_id: str
    signed_epoch: str


class NativeCaptureMetadata(TypedDict):
    payload_sha256: str
    payload_bytes: int
    captured_terminal_state: Literal["completed", "uncaught_exception", "engine_failure"]
    host_io_exchange_count: int


class SourceGraphCommitment(TypedDict):
    """Recomputed commitment and source bindings, without resolver execution."""

    schema_version: Literal["franken-verifier/source-graph-commitment/v1"]
    graph_input_hash: str
    graph_hash_recomputed: Literal[True]
    graph_semantics_reconstructed: Literal[False]
    capsule_digest: str
    report_sha256: str
    observation_count: int
    module_count: int
    resolution_target_count: int
    edge_count: int
    diagnostic_count: int
    declared_fully_resolved: bool


class IncidentTimelineEffect(TypedDict):
    effect_kind: Literal["fs_read", "fs_write", "net_connect", "http_request", "spawn", "module_resolve", "random_read", "env_read"]
    outcome: Literal["allowed", "denied", "failed"]
    receipt_hash: str
    chain_hash: str


class IncidentTimelineEvent(TypedDict):
    sequence_number: int
    timestamp: str
    event_type: Literal["state_change", "policy_eval", "external_signal", "operator_action"]
    causal_parent: int | None
    effect: IncidentTimelineEffect | None


class IncidentTimelinePage(TypedDict):
    first_sequence: int
    next_sequence: int | None
    events: list[IncidentTimelineEvent]


class _OptionalIncidentFacts(TypedDict, total=False):
    timeline_page: IncidentTimelinePage
    graph_report: SourceGraphCommitment


class IncidentFacts(_OptionalIncidentFacts):
    bundle_id: str
    incident_id: str
    created_at: str
    policy_version: str
    event_count: int
    integrity_hash: str
    decision_sequence_hash: str
    signer_public_key_hex: str
    signing_identity: str
    native_capture: NativeCaptureMetadata | None


class RunIncidentFacts(IncidentFacts):
    run_origin: RunOriginMetadata


class RuntimeIncidentFacts(RunIncidentFacts):
    runtime_origin: RuntimeOriginMetadata


class CounterfactualIncidentFacts(TypedDict):
    """Signed counterfactual bound to an independently authenticated baseline."""

    baseline_integrity_hash: str
    counterfactual_output_sha256: str
    signer_public_key_hex: str
    mode: Literal["single", "sweep"]
    result_count: int
    baseline_scope: Literal["authenticated_recorded_incident", "authenticated_run_incident",
                            "authenticated_runtime_incident"]
    baseline: IncidentFacts | RunIncidentFacts | RuntimeIncidentFacts
    guest_execution_verified: Literal[False]


class CounterfactualPromotionFacts(CounterfactualIncidentFacts):
    """Authenticated existing promotion contracts; no current rollout authority."""

    operator_id: str
    report_sha256: str
    counterfactual_digest: str
    promotion_contract_digest: str
    mitigation_id: str
    executor: Literal["synthetic", "production"]
    expected_loss_delta: str
    valid_from_epoch_ms: str
    valid_until_epoch_ms: str
    rollout_authorized: Literal[False]


class NativeSessionEffectJournalFacts(TypedDict):
    """Authenticated retained prefix, with no historical-completeness claim."""

    schema_version: Literal["franken-node/native-effect-journal-record/v1"]
    scope: Literal["host_io_provider_calls"]
    session_nonce: str
    product_root_key_id: str
    admission_sha256: str
    record_count: int
    event_count: int
    admitted_provider_calls: int
    returned_provider_calls: int
    indeterminate_provider_calls: int
    head_record_sha256: str
    trailing_partial_record: bool
    replay_certified: Literal[False]
    quiescence_certified: Literal[False]
    historical_completeness: Literal[False]


class SourceCapsuleSummary(TypedDict):
    """Authenticated captured content; no module-graph reconstruction claim."""

    schema_version: Literal["franken-node/module-source-capsule/v1"]
    graph_input_hash: str
    graph_hash_recomputed: Literal[False]
    capsule_bytes: int
    payload_bytes: int
    input_count: int
    file_count: int
    metadata_file_count: int
    directory_count: int
    missing_count: int
    symlink_count: int
    symlink_policy: Literal["reject", "contained"]
    condition_count: int | None
    additional_condition_count: int


class NativeSessionTimelineCall(TypedDict):
    """Signed provider-call metadata; a return marker does not establish success."""

    sequence_number: int
    provider_sequence: int
    effect_kind: Literal["fs_read", "fs_write", "fs_meta", "network_send",
                         "network_recv", "network_request", "random_read", "env_read"] | None
    effect_kind_sha256: str
    request_hash: str
    state: Literal["provider_returned", "interrupted_indeterminate"]


class NativeSessionTimelinePage(TypedDict):
    scope: Literal["authenticated_host_io_provider_calls"]
    first_sequence: int
    next_sequence: int | None
    total_calls: int
    journal_head_sha256: str
    events: list[NativeSessionTimelineCall]


class _NativeSessionSourceFacts(TypedDict, total=False):
    # Required by v3 and absent from v1/v2; checked before returning a result.
    source_capsule: SourceCapsuleSummary
    # Present only for a requested witness over an authenticated v3 capsule.
    graph_report: SourceGraphCommitment
    # Explicitly requested signed journal metadata, at most 32 provider calls.
    timeline_page: NativeSessionTimelinePage


class ArchivedAdmission(TypedDict):
    session_nonce: str
    admission_sha256: str
    leaf_sha256: str


class _ArchiveAdmissionBinding(TypedDict, total=False):
    matched_session: ArchivedAdmission


class NativeSessionColdArchiveFacts(_ArchiveAdmissionBinding):
    """Product-root-authenticated compaction observations, not original receipts."""

    schema_version: Literal["franken-node/native-session-cold-archive/v1",
                            "franken-node/native-session-cold-archive/v2"]
    scope: Literal["authenticated_archived_supervisor_observations"]
    archive_sha256: str
    signer_public_key_hex: str
    product_root_key_id: str
    archived_at: str
    session_count: int
    source_bound_sessions: int
    identity_captures_verified: int
    merkle_root_sha256: str
    original_receipt_signatures_verified: Literal[False]
    replay_certified: Literal[False]
    quiescence_certified: Literal[False]
    historical_completeness: Literal[False]


class NativeSessionArchiveProofFacts(TypedDict):
    """One archived session's membership; the undisclosed population is not verified."""

    schema_version: Literal["franken-node/native-session-archive-proof/v1"]
    scope: Literal["authenticated_archived_session_membership"]
    proof_sha256: str
    archive_schema_version: Literal["franken-node/native-session-cold-archive/v1",
                                    "franken-node/native-session-cold-archive/v2"]
    signer_public_key_hex: str
    product_root_key_id: str
    archived_at: str
    archive_session_count: int
    leaf_index: int
    merkle_root_sha256: str
    matched_session: ArchivedAdmission
    identity_capture_verified: bool
    source_bound: bool
    archive_population_verified: Literal[False]
    original_receipt_signatures_verified: Literal[False]
    replay_certified: Literal[False]
    quiescence_certified: Literal[False]
    historical_completeness: Literal[False]


class NativeSessionDrainArchiveFacts(TypedDict):
    """Original signed released-drain observations, without a current fleet claim."""

    schema_version: Literal["franken-verifier/native-session-drain-archive/v1"]
    scope: Literal["authenticated_historical_released_drains"]
    archive_sha256: str
    signer_public_key_hex: str
    product_root_key_id: str
    archived_at: str
    drain_count: int
    project_count: int
    original_census_signatures_verified: Literal[True]
    original_terminal_signatures_verified: Literal[True]
    current_quiescence_proven: Literal[False]
    historical_completeness: Literal[False]
    latest_generation_retention_proven: Literal[False]


class NativeSessionForensicsFacts(_NativeSessionSourceFacts):
    """Supervisor observations; unknown outcome fields remain None."""

    schema_version: Literal["franken-node/native-session-forensics/v1",
                            "franken-node/native-session-forensics/v2",
                            "franken-node/native-session-forensics/v3"]
    scope: Literal["authenticated_supervisor_observations"]
    session_nonce: str
    product_root_key_id: str
    admission_sha256: str
    project_root: str
    entrypoint: str
    security_epoch: str
    admitted_at: str
    observed_at: str | None
    outcome_kind: Literal["pending", "completed", "execution_failed", "control_stopped",
                          "interrupted", "telemetry_failed", "panicked", "supervision_incomplete"]
    process_observation: Literal["not_spawned", "worker_reaped", "unproven"] | None
    effect_observation: Literal["not_started", "no_admitted_host_effects",
                                "final_ledger_observed", "interrupted", "unknown"] | None
    containment_empty_observed: bool | None
    completed_provider_calls: int | None
    indeterminate_provider_calls: int | None
    final_ledger_effect_count: int | None
    failed_effect_count: int | None
    journal_complete: bool | None
    durable_journal: NativeSessionEffectJournalFacts | None
    replay_certified: Literal[False]
    quiescence_certified: Literal[False]
    historical_completeness: Literal[False]


class VerifierError(Exception):
    """Typed verification, input, process or protocol rejection; never success."""

    def __init__(self, code: str, message: str, *, exit_code: int | None = None,
                 stderr: bytes = b"") -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.stderr = stderr


def _run_bounded(args: list[str], data: bytes, timeout: float) -> subprocess.CompletedProcess[bytes]:
    """Bound both pipes while feeding stdin, using one execution deadline.

    Reader threads are needed because Windows selectors cannot monitor pipes.
    Unbuffered streams avoid buffered-I/O locks during exceptional cleanup;
    each reader retains at most MAX_RESPONSE_BYTES + 1 bytes. On POSIX an owned
    process group also prevents inherited pipes from holding cleanup open.
    """
    deadline = time.monotonic() + timeout
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, bufsize=0, shell=False,
                               start_new_session=os.name == "posix")
    stopped = threading.Event()
    finished: queue.Queue[tuple[str, bytes | None, OSError | str | None]] = queue.Queue(maxsize=3)
    workers: list[threading.Thread] = []

    def read_pipe(name: str, stream: Any) -> None:
        captured = bytearray()
        try:
            while not stopped.is_set():
                block = stream.read(min(16 * 1024, MAX_RESPONSE_BYTES + 1 - len(captured)))
                if not block:
                    break
                captured.extend(block)
                if len(captured) > MAX_RESPONSE_BYTES:
                    finished.put((name, None, "overflow"))
                    return
            finished.put((name, bytes(captured), None))
        except (OSError, ValueError) as error:
            # A concurrently closed unbuffered stream may raise ValueError.
            failure = error if isinstance(error, OSError) else OSError("verifier output pipe closed")
            finished.put((name, None, failure))
        finally:
            stream.close()

    def write_input() -> None:
        error = None
        try:
            view = memoryview(data)
            offset = 0
            while offset < len(view) and not stopped.is_set():
                written = process.stdin.write(view[offset:offset + 16 * 1024])
                if not written:
                    raise OSError("verifier input pipe made no progress")
                offset += written
        except BrokenPipeError:
            # An early CLI rejection may close stdin before consuming input.
            # Its exit status and bounded response remain authoritative.
            pass
        except OSError as caught:
            # Windows can report EINVAL when a child closes its read handle;
            # subprocess communication treats this like BrokenPipeError.
            if os.name != "nt" or caught.errno != errno.EINVAL:
                error = caught
        except ValueError:
            if not stopped.is_set():
                error = OSError("verifier input pipe closed")
        finally:
            process.stdin.close()
            finished.put(("stdin", None, error))

    failed = True
    try:
        for target, arguments in ((read_pipe, ("stdout", process.stdout)),
                                  (read_pipe, ("stderr", process.stderr)),
                                  (write_input, ())):
            worker = threading.Thread(target=target, args=arguments, daemon=True,
                                      name="franken-verifier-pipe")
            worker.start()
            workers.append(worker)
        output: dict[str, bytes] = {}
        for _ in workers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise queue.Empty
            name, captured, error = finished.get(timeout=remaining)
            if error == "overflow":
                raise VerifierError("PROTOCOL_INVALID", "verifier response exceeds its size bound")
            if isinstance(error, OSError):
                raise error
            if captured is not None:
                output[name] = captured
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise queue.Empty
        returncode = process.wait(timeout=remaining)
        failed = False
        return subprocess.CompletedProcess(args, returncode, output["stdout"], output["stderr"])
    except (queue.Empty, subprocess.TimeoutExpired) as error:
        raise VerifierError("PROCESS_TIMEOUT", "verifier exceeded its execution timeout") from error
    finally:
        stopped.set()
        cleanup_deadline = time.monotonic() + 1
        if failed:
            try:
                if os.name == "posix":
                    os.killpg(process.pid, signal.SIGKILL)
                elif process.poll() is None:
                    process.kill()
            except ProcessLookupError:
                pass
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()
            try:
                process.wait(timeout=max(0, cleanup_deadline - time.monotonic()))
            except subprocess.TimeoutExpired as error:
                raise VerifierError("PROCESS_UNAVAILABLE", "cannot confirm verifier termination") from error
        for worker in workers:
            worker.join(timeout=max(0, cleanup_deadline - time.monotonic()))
        if any(worker.is_alive() for worker in workers):
            raise VerifierError("PROCESS_UNAVAILABLE", "cannot confirm verifier pipe cleanup")


def _object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate response member")
        result[key] = value
    return result


def _hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-fA-F]{{{length}}}", value) is not None


def _bounded_text(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        return len(value.encode("utf-8")) <= 4096
    except UnicodeEncodeError:
        return False


def _signed_i64_decimal(value: Any) -> bool:
    return (isinstance(value, str)
            and re.fullmatch(r"0|-?[1-9][0-9]{0,18}", value) is not None
            and -(2**63) <= int(value) <= 2**63 - 1)


def _run_origin_valid(origin: Any, anchor: str) -> bool:
    return (
        isinstance(origin, dict)
        and set(origin) == {"receipt_id", "receipt_hash", "signer_public_key_hex", "record_sha256"}
        and isinstance(origin["receipt_id"], str)
        and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", origin["receipt_id"]) is not None
        and isinstance(origin["receipt_hash"], str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", origin["receipt_hash"]) is not None
        and origin["signer_public_key_hex"] == anchor
        and isinstance(origin["record_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", origin["record_sha256"]) is not None
    )


def _runtime_origin_valid(origin: Any, anchor: str) -> bool:
    return (
        isinstance(origin, dict)
        and set(origin) == {"session_nonce", "product_root_key_id", "producer_id", "evidence_key_id", "signed_epoch"}
        and isinstance(origin["session_nonce"], str)
        and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", origin["session_nonce"]) is not None
        and origin["product_root_key_id"] == f"ed25519:{anchor}"
        and isinstance(origin["producer_id"], str) and 0 < len(origin["producer_id"]) <= 512
        and isinstance(origin["evidence_key_id"], str)
        and re.fullmatch(r"ed25519:[0-9a-f]{64}", origin["evidence_key_id"]) is not None
        and isinstance(origin["signed_epoch"], str)
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", origin["signed_epoch"]) is not None
        and int(origin["signed_epoch"]) <= 2**64 - 1
    )


_PUBLISHER_CAPABILITIES = {
    "builtin", "console", "env_read", "fs_read", "fs_write", "heap_allocate",
    "module_load", "network_egress", "process_spawn", "random_read", "timer", "vm_dispatch",
}
_PUBLISHER_LIMITS = {
    "max_instructions": 2**64 - 1, "max_registers": 65536, "max_call_depth": 10000,
    "max_heap_objects": 2**32 - 1, "max_total_memory_bytes": 2**64 - 1,
    "max_console_entries": 2**32 - 1, "max_parse_source_bytes": 2097152,
    "max_parse_tokens": 131072, "max_parse_recursion_depth": 384,
}


def _publisher_text(value: Any, limit: int) -> bool:
    return (_bounded_text(value) and value == value.strip()
            and len(value.encode("utf-8")) <= limit
            and re.search(r"[\x00-\x1f\x7f-\x9f]", value) is None)


def _digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None


def _decimal_limit(value: Any, limit: int) -> bool:
    return (isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,19}", value) is not None
            and int(value) <= limit)


def _instant_ns(value: Any) -> int | None:
    """Parse four-digit RFC3339 years and non-leap seconds without rounding."""
    if not isinstance(value, str) or len(value) > 35:
        return None
    match = re.fullmatch(
        r"([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt]([0-9]{2}):([0-9]{2}):([0-9]{2})"
        r"(?:\.([0-9]{1,9}))?([Zz]|[+-][0-9]{2}:[0-9]{2})", value,
    )
    if match is None:
        return None
    year, month, day, hour, minute, second = map(int, match.group(1, 2, 3, 4, 5, 6))
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    months = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    if not (1 <= month <= 12 and 1 <= day <= months[month - 1]
            and hour < 24 and minute < 60 and second < 60):
        return None
    zone = match.group(8)
    offset = 0
    if zone not in ("Z", "z"):
        offset_hour, offset_minute = int(zone[1:3]), int(zone[4:6])
        if offset_hour >= 24 or offset_minute >= 60:
            return None
        offset = (offset_hour * 60 + offset_minute) * 60
        if zone[0] == "-":
            offset = -offset
    # Count Gregorian leap years from year zero; supports the whole RFC range.
    def days_before_year(y: int) -> int:
        return 365 * y + (y + 3) // 4 - (y + 99) // 100 + (y + 399) // 400
    days = days_before_year(year) - days_before_year(1970) + sum(months[:month - 1]) + day - 1
    seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset
    return seconds * 1_000_000_000 + int((match.group(7) or "").ljust(9, "0"))


def _publisher_source_trust_valid(
    facts: Any, anchor: str, revocation_anchor: str | None, provenance_anchor: str | None,
    evaluation_time: str | None, max_age: str | None, graph_report_requested: bool = False,
) -> bool:
    if not isinstance(facts, dict) or set(facts) != {
        "source", "revocation_list_sha256", "revocation_authority_public_key_hex",
        "revocation_issued_at", "revocation_evaluated_at", "max_revocation_age_secs",
        "provenance_chain_sha256", "provenance_authority_public_key_hex", "provenance_link_count",
    }:
        return False
    evaluated = _instant_ns(facts["revocation_evaluated_at"])
    issued = _instant_ns(facts["revocation_issued_at"])
    if (revocation_anchor is None or evaluated is None or issued is None
            or evaluated != _instant_ns(evaluation_time)
            or not _decimal_limit(max_age, 2**64 - 1)
            or facts["max_revocation_age_secs"] != max_age
            or not 0 <= evaluated - issued < int(max_age) * 1_000_000_000
            or not _digest(facts["revocation_list_sha256"])
            or facts["revocation_authority_public_key_hex"] != revocation_anchor
            or not _facts_valid(facts["source"], "publisher-source", anchor, None, None,
                                graph_report_requested=graph_report_requested)):
        return False
    if provenance_anchor is None:
        return all(facts[name] is None for name in (
            "provenance_chain_sha256", "provenance_authority_public_key_hex", "provenance_link_count",
        ))
    return (
        _digest(facts["provenance_chain_sha256"])
        and facts["provenance_authority_public_key_hex"] == provenance_anchor
        and type(facts["provenance_link_count"]) is int
        and 1 <= facts["provenance_link_count"] <= 256
    )


def _publisher_endpoint_valid(value: Any) -> bool:
    if (not isinstance(value, str) or not 1 <= len(value) <= 256
            or not value.isascii() or any(ord(char) < 33 or ord(char) == 127 or char in "*?#@/" for char in value)):
        return False
    if value.startswith("["):
        address, separator, rest = value[1:].partition("]")
        if not separator or not rest.startswith(":") or "%" in address:
            return False
        try:
            ipaddress.IPv6Address(address)
        except ValueError:
            return False
        host, port = f"[{address.lower()}]", rest[1:]
    else:
        host, separator, port = value.rpartition(":")
        if not separator or not host or ":" in host:
            return False
        host = host.lower()
    return (re.fullmatch(r"[1-9][0-9]{0,4}", port) is not None
            and int(port) <= 65535 and value == f"{host}:{port}")


def _publisher_host_authority_valid(host: Any, capabilities: list[str], max_instructions: str) -> bool:
    if (not isinstance(host, dict) or "max_calls_per_epoch" not in host
            or set(host) - {"host_ports", "env_keys", "max_calls_per_epoch"}):
        return False
    for name, capability, valid in (
        ("host_ports", "network_egress", _publisher_endpoint_valid),
        ("env_keys", "env_read", lambda value: isinstance(value, str)
         and re.fullmatch(r"[A-Za-z0-9_]{1,128}", value) is not None),
    ):
        if name in host:
            values = host[name]
            if (capability not in capabilities or not isinstance(values, list) or len(values) > 128
                    or not all(valid(value) for value in values)
                    or any(left >= right for left, right in zip(values, values[1:]))):
                return False
    quotas = host["max_calls_per_epoch"]
    return (isinstance(quotas, dict) and len(quotas) <= 6
            and all(capability in {"fs_read", "fs_write", "network_egress", "random_read", "env_read", "process_spawn"}
                    and capability in capabilities and isinstance(limit, str)
                    and re.fullmatch(r"0|[1-9][0-9]{0,19}", limit) is not None
                    and int(limit) <= int(max_instructions)
                    for capability, limit in quotas.items()))


def _publisher_authority_valid(authority: Any) -> bool:
    if not isinstance(authority, dict) or set(authority) - {"host_io"} != {
        "schema_version", "policy_revision", "allowed_capabilities", "allow_process_shape",
        *_PUBLISHER_LIMITS,
    }:
        return False
    capabilities = authority["allowed_capabilities"]
    return (
        authority["schema_version"] == "franken-node/artifact-runtime-authority/v1"
        and _publisher_text(authority["policy_revision"], 128)
        and type(authority["allow_process_shape"]) is bool
        and isinstance(capabilities, list) and len(capabilities) <= len(_PUBLISHER_CAPABILITIES)
        and all(isinstance(value, str) and value in _PUBLISHER_CAPABILITIES for value in capabilities)
        and len(set(capabilities)) == len(capabilities)
        and {"console", "heap_allocate", "vm_dispatch"}.issubset(capabilities)
        and all(_decimal_limit(authority[name], limit) for name, limit in _PUBLISHER_LIMITS.items())
        and ("host_io" not in authority or _publisher_host_authority_valid(
            authority["host_io"], capabilities, authority["max_instructions"]))
    )


def _source_capsule_valid(summary: Any, capsule_limit: int, payload_limit: int) -> bool:
    counts = ("file_count", "metadata_file_count", "directory_count", "missing_count", "symlink_count")
    if not isinstance(summary, dict) or set(summary) != {
        "schema_version", "graph_input_hash", "graph_hash_recomputed", "capsule_bytes", "payload_bytes",
        "input_count", *counts, "symlink_policy", "condition_count", "additional_condition_count",
    }:
        return False
    if not all(type(summary[name]) is int and 0 <= summary[name] <= 1024
               for name in ("input_count", *counts)):
        return False
    condition_count = summary["condition_count"]
    additional_count = summary["additional_condition_count"]
    return (
        summary["schema_version"] == "franken-node/module-source-capsule/v1"
        and _digest(summary["graph_input_hash"]) and summary["graph_hash_recomputed"] is False
        and type(summary["capsule_bytes"]) is int and 12 <= summary["capsule_bytes"] <= capsule_limit
        and type(summary["payload_bytes"]) is int
        and 0 <= summary["payload_bytes"] <= min(payload_limit, summary["capsule_bytes"] - 12)
        and summary["input_count"] > 0 and sum(summary[name] for name in counts) == summary["input_count"]
        and summary["symlink_policy"] in ("reject", "contained")
        and (summary["symlink_policy"] == "contained" or summary["symlink_count"] == 0)
        and (condition_count is None or type(condition_count) is int and 0 <= condition_count <= 64)
        and type(additional_count) is int and 0 <= additional_count <= 62
        and (condition_count is None or condition_count + additional_count <= 64)
    )


def _source_graph_commitment_valid(report: Any, source: dict[str, Any] | None = None) -> bool:
    return (
        isinstance(report, dict)
        and set(report) == {
            "schema_version", "graph_input_hash", "graph_hash_recomputed", "graph_semantics_reconstructed",
            "capsule_digest", "report_sha256", "observation_count", "module_count",
            "resolution_target_count", "edge_count", "diagnostic_count", "declared_fully_resolved",
        }
        and report["schema_version"] == "franken-verifier/source-graph-commitment/v1"
        and report["graph_hash_recomputed"] is True
        and report["graph_semantics_reconstructed"] is False
        and _digest(report["graph_input_hash"]) and _digest(report["capsule_digest"])
        and isinstance(report["report_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", report["report_sha256"]) is not None
        and type(report["observation_count"]) is int
        and 1 <= report["observation_count"] <= 1024
        and type(report["module_count"]) is int and 1 <= report["module_count"] <= 256
        and type(report["resolution_target_count"]) is int and 0 <= report["resolution_target_count"] <= 256
        and type(report["edge_count"]) is int and 0 <= report["edge_count"] <= 4096
        and type(report["diagnostic_count"]) is int and 0 <= report["diagnostic_count"] <= 4096
        and type(report["declared_fully_resolved"]) is bool
        and (not report["declared_fully_resolved"] or report["diagnostic_count"] == 0)
        and (source is None or (
            report["graph_input_hash"] == source["capsule"]["graph_input_hash"]
            and report["capsule_digest"] == source["capsule_digest"]
            and report["observation_count"] == source["capsule"]["input_count"]
        ))
    )


def _incident_graph_matches(facts: dict[str, Any], data: bytes) -> bool:
    """Bind response facts to the original capture, without opening source paths."""
    try:
        envelope = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
        capture = envelope["initial_state_snapshot"]["native_replay"]
        raw = capture["payload_json"]
        if not isinstance(raw, str):
            return False
        payload_bytes = raw.encode("utf-8")
        if not 0 < len(payload_bytes) <= 4 * 1024 * 1024:
            return False
        payload = json.loads(raw, object_pairs_hook=_object)
        sources = payload["module_sources"]
        native = facts["native_capture"]
        return (
            isinstance(sources, dict)
            and set(sources) == {"capsule_base64", "capsule_digest", "graph_input_hash"}
            and isinstance(sources["capsule_base64"], str)
            and facts["graph_report"]["capsule_digest"] == sources["capsule_digest"]
            and facts["graph_report"]["graph_input_hash"] == sources["graph_input_hash"]
            and isinstance(native, dict)
            and native["payload_sha256"] == capture["payload_sha256"]
            == hashlib.sha256(payload_bytes).hexdigest()
            and native["payload_bytes"] == len(payload_bytes)
            and native["captured_terminal_state"] == payload["expected"]["terminal_state"]
            and isinstance(payload["host_effect_transcript"], list)
            and native["host_io_exchange_count"] == len(payload["host_effect_transcript"])
        )
    except (UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return False


def _native_session_graph_matches(facts: dict[str, Any], data: bytes) -> bool:
    """Bind graph facts to exact signed admission bytes, without opening sources."""
    try:
        envelope = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
        raw = envelope["admission_json"]
        if (envelope["schema_version"] != "franken-node/native-session-forensics/v3"
                or not isinstance(envelope["source_capsule_base64"], str)
                or not isinstance(raw, str)):
            return False
        admission_bytes = raw.encode("utf-8")
        if not 0 < len(admission_bytes) <= 4 * 1024 * 1024:
            return False
        admission = json.loads(raw, object_pairs_hook=_object)
        source, receipt = admission["source_capsule"], envelope["admission_receipt"]
        admission_hash = hashlib.sha256(
            b"franken-node/native-session-admission/v1\0"
            + len(admission_bytes).to_bytes(8, "big") + admission_bytes
        ).hexdigest()
        return (
            isinstance(source, dict) and set(source) == {"capsule_digest", "graph_input_hash", "capsule_bytes"}
            and isinstance(receipt, dict)
            and receipt["schema_version"] == "franken-node/native-session-admission-receipt/v1"
            and all(receipt[field] == facts[field] == admission[field]
                    for field in ("session_nonce", "product_root_key_id"))
            and receipt["admission_sha256"] == admission_hash == facts["admission_sha256"]
            and facts["graph_report"]["capsule_digest"] == source["capsule_digest"]
            and facts["graph_report"]["graph_input_hash"] == source["graph_input_hash"]
            and type(source["capsule_bytes"]) is int
            and facts["source_capsule"]["capsule_bytes"] == source["capsule_bytes"]
        )
    except (UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return False


def _read_graph_report_digest(path: str) -> str:
    """Pin the bounded caller-read bytes before the verifier opens the path."""
    try:
        descriptor = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOCTTY", 0),
        )
        try:
            source = os.fdopen(descriptor, "rb")
        except (OSError, TypeError, ValueError):
            os.close(descriptor)
            raise
        with source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("report is not a regular file")
            if metadata.st_size > MAX_SOURCE_GRAPH_REPORT_BYTES:
                raise VerifierError("INPUT_TOO_LARGE", "source graph report exceeds its byte bound")
            digest = hashlib.sha256()
            total = 0
            while True:
                block = source.read(min(64 * 1024, MAX_SOURCE_GRAPH_REPORT_BYTES + 1 - total))
                if not block:
                    break
                total += len(block)
                if total > MAX_SOURCE_GRAPH_REPORT_BYTES:
                    raise VerifierError("INPUT_TOO_LARGE", "source graph report exceeds its byte bound")
                digest.update(block)
        return digest.hexdigest()
    except VerifierError:
        raise
    except (OSError, TypeError, UnicodeError, ValueError):
        raise VerifierError("GRAPH_REPORT_IO", "cannot read a bounded regular source graph report") from None


def _publisher_source_valid(facts: dict[str, Any], anchor: str) -> bool:
    return (
        _publisher_text(facts["package_name"], 256) and _publisher_text(facts["publisher_id"], 256)
        and _publisher_text(facts["version"], 128)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", facts["version"]) is not None
        and all(_digest(facts[name]) for name in ("manifest_sha256", "artifact_sha256", "capsule_digest"))
        and facts["signer_key_id"] == hashlib.sha256(
            b"artifact_signing_keyid_v1:" + (32).to_bytes(8, "little") + bytes.fromhex(anchor)
        ).hexdigest()[:16]
        and (facts["registration_schema"] == "franken-node/extension-registration-manifest/v1"
             and facts["runtime_authority"] is None
             or facts["registration_schema"] == "franken-node/extension-registration-manifest/v2"
             and _publisher_authority_valid(facts["runtime_authority"]))
        and _source_capsule_valid(facts["capsule"], 5 * 1024 * 1024, 5 * 1024 * 1024 - 12)
        and ("graph_report" not in facts or _source_graph_commitment_valid(facts["graph_report"], facts))
    )


# Validate the typed CLI protocol, not guest execution or the original source.
def _native_path_parts(value: Any) -> list[str] | None:
    if not isinstance(value, str) or not value or "\0" in value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    windows = re.match(r"^[a-zA-Z]:[/\\]", value) is not None
    unc = value.startswith("\\\\")
    if not value.startswith("/") and not windows and not unc:
        return None
    parts = re.split(r"[/\\]", value) if windows or unc else value.split("/")
    while len(parts) > 1 and parts[-1] == "":
        parts.pop()
    return None if any(part in (".", "..") for part in parts) else parts


def _native_count(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 2**53 - 1


def _native_journal_valid(journal: Any, facts: dict[str, Any]) -> bool:
    if (not isinstance(journal, dict) or set(journal) != {
            "schema_version", "scope", "session_nonce", "product_root_key_id", "admission_sha256",
            "record_count", "event_count", "admitted_provider_calls", "returned_provider_calls",
            "indeterminate_provider_calls", "head_record_sha256", "trailing_partial_record",
            "replay_certified", "quiescence_certified", "historical_completeness",
        }
            or journal["schema_version"] != "franken-node/native-effect-journal-record/v1"
            or journal["scope"] != "host_io_provider_calls"
            or any(journal[key] != facts[key] for key in ("session_nonce", "product_root_key_id", "admission_sha256"))
            or any(journal[key] is not False for key in ("replay_certified", "quiescence_certified", "historical_completeness"))
            or type(journal["trailing_partial_record"]) is not bool
            or not isinstance(journal["head_record_sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", journal["head_record_sha256"]) is None
            or any(not _native_count(journal[key]) for key in (
                "record_count", "event_count", "admitted_provider_calls",
                "returned_provider_calls", "indeterminate_provider_calls",
            ))):
        return False
    return (
        1 <= journal["record_count"] <= 2049
        and journal["event_count"] == journal["record_count"] - 1
        and journal["event_count"] == journal["admitted_provider_calls"] + journal["returned_provider_calls"]
        and journal["admitted_provider_calls"] <= 1024
        and journal["returned_provider_calls"] <= journal["admitted_provider_calls"]
        and journal["indeterminate_provider_calls"] == journal["admitted_provider_calls"] - journal["returned_provider_calls"]
        and journal["indeterminate_provider_calls"] <= 1
    )


def _native_drain_archive_valid(facts: Any, anchor: str) -> bool:
    return (
        isinstance(facts, dict)
        and set(facts) == {
            "schema_version", "scope", "archive_sha256", "signer_public_key_hex", "product_root_key_id",
            "archived_at", "drain_count", "project_count", "original_census_signatures_verified",
            "original_terminal_signatures_verified", "current_quiescence_proven",
            "historical_completeness", "latest_generation_retention_proven",
        }
        and facts["schema_version"] == "franken-verifier/native-session-drain-archive/v1"
        and facts["scope"] == "authenticated_historical_released_drains"
        and facts["signer_public_key_hex"] == anchor
        and facts["product_root_key_id"] == "ed25519:" + anchor
        and isinstance(facts["archive_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", facts["archive_sha256"]) is not None
        and _instant_ns(facts["archived_at"]) is not None
        and type(facts["drain_count"]) is int and 1 <= facts["drain_count"] <= 16_384
        and type(facts["project_count"]) is int and 1 <= facts["project_count"] <= facts["drain_count"]
        and facts["original_census_signatures_verified"] is True
        and facts["original_terminal_signatures_verified"] is True
        and facts["current_quiescence_proven"] is False
        and facts["historical_completeness"] is False
        and facts["latest_generation_retention_proven"] is False
    )


def _native_archive_valid(facts: Any, anchor: str, admission_requested: bool) -> bool:
    return (
        isinstance(facts, dict)
        and set(facts) == {
            "schema_version", "scope", "archive_sha256", "signer_public_key_hex", "product_root_key_id",
            "archived_at", "session_count", "source_bound_sessions", "identity_captures_verified",
            "merkle_root_sha256",
            "original_receipt_signatures_verified", "replay_certified", "quiescence_certified",
            "historical_completeness", *(["matched_session"] if admission_requested else []),
        }
        and (not admission_requested or (
            isinstance(facts["matched_session"], dict)
            and set(facts["matched_session"]) == {"session_nonce", "admission_sha256", "leaf_sha256"}
            and isinstance(facts["matched_session"]["leaf_sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", facts["matched_session"]["leaf_sha256"]) is not None
        ))
        and facts["schema_version"] in ("franken-node/native-session-cold-archive/v1",
                                        "franken-node/native-session-cold-archive/v2")
        and facts["scope"] == "authenticated_archived_supervisor_observations"
        and facts["signer_public_key_hex"] == anchor
        and facts["product_root_key_id"] == "ed25519:" + anchor
        and all(isinstance(facts[field], str) and re.fullmatch(r"[0-9a-f]{64}", facts[field]) is not None
                for field in ("archive_sha256", "merkle_root_sha256"))
        and _instant_ns(facts["archived_at"]) is not None
        and type(facts["session_count"]) is int and 1 <= facts["session_count"] <= 16_384
        and type(facts["source_bound_sessions"]) is int
        and 0 <= facts["source_bound_sessions"] <= facts["session_count"]
        and type(facts["identity_captures_verified"]) is int
        and facts["identity_captures_verified"] == (
            facts["session_count"] if facts["schema_version"] == "franken-node/native-session-cold-archive/v2" else 0
        )
        and all(facts[field] is False for field in (
            "original_receipt_signatures_verified", "replay_certified", "quiescence_certified",
            "historical_completeness",
        ))
    )


def _native_archive_proof_valid(facts: Any, anchor: str) -> bool:
    return (
        isinstance(facts, dict)
        and set(facts) == {
            "schema_version", "scope", "proof_sha256", "archive_schema_version",
            "signer_public_key_hex", "product_root_key_id", "archived_at", "archive_session_count",
            "leaf_index", "merkle_root_sha256", "matched_session", "identity_capture_verified", "source_bound",
            "archive_population_verified", "original_receipt_signatures_verified", "replay_certified",
            "quiescence_certified", "historical_completeness",
        }
        and facts["schema_version"] == "franken-node/native-session-archive-proof/v1"
        and facts["scope"] == "authenticated_archived_session_membership"
        and facts["archive_schema_version"] in ("franken-node/native-session-cold-archive/v1",
                                                "franken-node/native-session-cold-archive/v2")
        and facts["signer_public_key_hex"] == anchor
        and facts["product_root_key_id"] == "ed25519:" + anchor
        and all(isinstance(facts[field], str) and re.fullmatch(r"[0-9a-f]{64}", facts[field]) is not None
                for field in ("proof_sha256", "merkle_root_sha256"))
        and _instant_ns(facts["archived_at"]) is not None
        and type(facts["archive_session_count"]) is int and 1 <= facts["archive_session_count"] <= 16_384
        and type(facts["leaf_index"]) is int and 0 <= facts["leaf_index"] < facts["archive_session_count"]
        and isinstance(facts["matched_session"], dict)
        and set(facts["matched_session"]) == {"session_nonce", "admission_sha256", "leaf_sha256"}
        and isinstance(facts["matched_session"]["session_nonce"], str)
        and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                         facts["matched_session"]["session_nonce"]) is not None
        and facts["matched_session"]["session_nonce"] != "00000000-0000-0000-0000-000000000000"
        and all(isinstance(facts["matched_session"][field], str)
                and re.fullmatch(r"[0-9a-f]{64}", facts["matched_session"][field]) is not None
                for field in ("admission_sha256", "leaf_sha256"))
        and facts["identity_capture_verified"] is (facts["archive_schema_version"] == "franken-node/native-session-cold-archive/v2")
        and type(facts["source_bound"]) is bool
        and all(facts[field] is False for field in (
            "archive_population_verified", "original_receipt_signatures_verified", "replay_certified",
            "quiescence_certified", "historical_completeness",
        ))
    )


def _native_session_valid(facts: Any, anchor: str, graph_report_requested: bool = False,
                          timeline_requested: bool = False) -> bool:
    source_backed = isinstance(facts, dict) and facts.get("schema_version") == "franken-node/native-session-forensics/v3"
    if (not isinstance(facts, dict) or set(facts) != {
            "schema_version", "scope", "session_nonce", "product_root_key_id", "admission_sha256",
            "project_root", "entrypoint", "security_epoch", "admitted_at", "observed_at", "outcome_kind",
            "process_observation", "effect_observation", "containment_empty_observed", "completed_provider_calls",
            "indeterminate_provider_calls", "final_ledger_effect_count", "failed_effect_count", "journal_complete",
            "durable_journal", "replay_certified", "quiescence_certified", "historical_completeness",
            *({"source_capsule"} if source_backed else set()),
            *({"graph_report"} if graph_report_requested else set()),
            *({"timeline_page"} if timeline_requested else set()),
        }
            or facts["schema_version"] not in ("franken-node/native-session-forensics/v1",
                                               "franken-node/native-session-forensics/v2",
                                               "franken-node/native-session-forensics/v3")
            or facts["scope"] != "authenticated_supervisor_observations"
            or facts["product_root_key_id"] != "ed25519:" + anchor
            or not isinstance(facts["session_nonce"], str)
            or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", facts["session_nonce"]) is None
            or facts["session_nonce"] == "00000000-0000-0000-0000-000000000000"
            or not isinstance(facts["admission_sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", facts["admission_sha256"]) is None
            or not isinstance(facts["security_epoch"], str)
            or re.fullmatch(r"0|[1-9][0-9]{0,19}", facts["security_epoch"]) is None
            or int(facts["security_epoch"]) > 2**64 - 1
            or _instant_ns(facts["admitted_at"]) is None
            or any(facts[key] is not False for key in ("replay_certified", "quiescence_certified", "historical_completeness"))):
        return False
    project, entry = _native_path_parts(facts["project_root"]), _native_path_parts(facts["entrypoint"])
    if project is None or entry is None or len(entry) <= len(project) or entry[:len(project)] != project:
        return False
    if source_backed and not _source_capsule_valid(facts["source_capsule"], 40 * 1024 * 1024 + 12, 32 * 1024 * 1024):
        return False
    if graph_report_requested and (
        not source_backed or not _source_graph_commitment_valid(facts["graph_report"])
        or facts["graph_report"]["graph_input_hash"] != facts["source_capsule"]["graph_input_hash"]
        or facts["graph_report"]["observation_count"] != facts["source_capsule"]["input_count"]
    ):
        return False
    journal = facts["durable_journal"]
    if facts["schema_version"] == "franken-node/native-session-forensics/v1":
        if journal is not None:
            return False
    elif (journal is not None or not source_backed) and not _native_journal_valid(journal, facts):
        return False
    outcome_fields = (
        "observed_at", "process_observation", "effect_observation", "containment_empty_observed",
        "completed_provider_calls", "indeterminate_provider_calls", "final_ledger_effect_count",
        "failed_effect_count", "journal_complete",
    )
    if facts["outcome_kind"] == "pending":
        return all(facts[key] is None for key in outcome_fields)
    if (facts["outcome_kind"] not in ("completed", "execution_failed", "control_stopped", "interrupted",
                                     "telemetry_failed", "panicked", "supervision_incomplete")
            or _instant_ns(facts["observed_at"]) is None
            or facts["process_observation"] not in ("not_spawned", "worker_reaped", "unproven")
            or facts["effect_observation"] not in ("not_started", "no_admitted_host_effects",
                                                  "final_ledger_observed", "interrupted", "unknown")
            or type(facts["containment_empty_observed"]) is not bool):
        return False
    if facts["process_observation"] == "not_spawned":
        if (facts["outcome_kind"] != "supervision_incomplete" or facts["effect_observation"] != "not_started"
                or facts["containment_empty_observed"] is not False):
            return False
    elif facts["effect_observation"] == "not_started":
        return False
    if (facts["outcome_kind"] in ("completed", "execution_failed", "control_stopped", "telemetry_failed", "panicked")
            and facts["process_observation"] != "worker_reaped"):
        return False
    if facts["outcome_kind"] == "control_stopped" and facts["effect_observation"] != "final_ledger_observed":
        return False
    if (facts["outcome_kind"] == "interrupted") != (facts["effect_observation"] == "interrupted"):
        return False
    completed, indeterminate = facts["completed_provider_calls"], facts["indeterminate_provider_calls"]
    final_count, failed_count = facts["final_ledger_effect_count"], facts["failed_effect_count"]
    if facts["effect_observation"] == "final_ledger_observed":
        if (facts["outcome_kind"] not in ("completed", "execution_failed", "control_stopped")
                or not _native_count(final_count) or not _native_count(failed_count) or failed_count > final_count
                or completed is not None or indeterminate is not None or facts["journal_complete"] is not None):
            return False
    else:
        if final_count is not None or failed_count is not None:
            return False
        if facts["effect_observation"] == "interrupted":
            if (not _native_count(completed) or not _native_count(indeterminate) or indeterminate > 1
                    or completed * 2 + indeterminate > 2048 or type(facts["journal_complete"]) is not bool):
                return False
        elif facts["effect_observation"] == "no_admitted_host_effects":
            if (facts["outcome_kind"] != "panicked" or type(completed) is not int or completed != 0
                    or type(indeterminate) is not int or indeterminate != 0
                    or (facts["journal_complete"] is not None and facts["journal_complete"] is not True)):
                return False
        elif facts["outcome_kind"] == "panicked" and completed is not None:
            if (not _native_count(completed) or completed > 1024 or type(indeterminate) is not int
                    or indeterminate != 0 or facts["journal_complete"] is not True):
                return False
        elif completed is not None or indeterminate is not None or facts["journal_complete"] is not None:
            return False
    if journal is not None:
        if (facts["effect_observation"] in ("not_started", "no_admitted_host_effects")
                and journal["admitted_provider_calls"] != 0):
            return False
        # A later durable append does not repair an incomplete signed outcome.
        if (facts["journal_complete"] is True and completed is not None
                and (journal["admitted_provider_calls"] > completed + indeterminate
                     or journal["returned_provider_calls"] > completed)):
            return False
    return True


def _ltv_policy_matches(facts: dict[str, Any], data: bytes) -> bool:
    try:
        # Commit the exact root-signed bytes; never reconstruct trusted policy
        # from the candidate evidence or from a reserialized JSON value.
        envelope = json.loads(data.decode("utf-8"), object_pairs_hook=_object)
        encoded = envelope["witness_anchor_base64"]
        if not isinstance(encoded, str) or len(encoded) > ((65536 + 2) // 3) * 4:
            return False
        policy = base64.b64decode(encoded, validate=True)
        return (0 < len(policy) <= 65536 and base64.b64encode(policy).decode("ascii") == encoded
                and facts["trust_policy_sha256"] == hashlib.sha256(policy).hexdigest())
    except (UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        return False


def _read_session_policy(path: Any) -> tuple[str, bytes, dict[str, Any]]:
    """Read independent caller policy without exposing its path or contents."""
    try:
        filename = os.fspath(path)
        if not isinstance(filename, str) or not filename or "\0" in filename:
            raise ValueError("invalid policy path")
        descriptor = os.open(
            filename,
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOCTTY", 0),
        )
        try:
            source = os.fdopen(descriptor, "rb")
        except (OSError, TypeError, ValueError):
            os.close(descriptor)
            raise
        with source:
            metadata = os.fstat(source.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise ValueError("policy is not a regular file")
            if metadata.st_size > MAX_SIGNED_SESSION_POLICY_BYTES:
                raise VerifierError(
                    "SESSION_POLICY_TOO_LARGE", "trusted session policy exceeds its byte bound"
                )
            raw = source.read(MAX_SIGNED_SESSION_POLICY_BYTES + 1)
        if len(raw) > MAX_SIGNED_SESSION_POLICY_BYTES:
            raise VerifierError(
                "SESSION_POLICY_TOO_LARGE", "trusted session policy exceeds its byte bound"
            )
    except VerifierError:
        raise
    except (OSError, TypeError, UnicodeError, ValueError):
        raise VerifierError(
            "SESSION_POLICY_IO", "cannot read a bounded regular trusted session policy"
        ) from None

    try:
        policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
    except (UnicodeError, ValueError, RecursionError):
        raise VerifierError(
            "SESSION_POLICY_INVALID", "trusted session policy contains invalid or ambiguous JSON"
        ) from None
    valid = (
        isinstance(policy, dict)
        and set(policy) == {"schema_version", "session_id", "verifier_identity", "steps"}
        and policy["schema_version"] == "franken-verifier/signed-session-policy/v1"
        and isinstance(policy["session_id"], str)
        and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", policy["session_id"]) is not None
        and isinstance(policy["verifier_identity"], str)
        and re.fullmatch(r"verifier://[A-Za-z0-9._-]{1,255}", policy["verifier_identity"]) is not None
        and isinstance(policy["steps"], list)
        and len(policy["steps"]) <= 1024
    )
    if valid:
        for step in policy["steps"]:
            if not (
                isinstance(step, dict)
                and set(step) == {"operation", "artifact_binding_hash", "verdict"}
                and isinstance(step["operation"], str)
                and step["operation"] in {
                    "claim", "migration_artifact", "trust_state",
                    "long_term_validation", "workflow", "workflow_execution",
                }
                and isinstance(step["artifact_binding_hash"], str)
                and re.fullmatch(r"[0-9a-f]{64}", step["artifact_binding_hash"]) is not None
                and isinstance(step["verdict"], str)
                and step["verdict"] in {"pass", "fail", "inconclusive"}
            ):
                valid = False
                break
    if not valid:
        raise VerifierError(
            "SESSION_POLICY_INVALID", "trusted session policy has an invalid contract"
        ) from None
    return filename, raw, policy


def _session_policy_facts_valid(
    facts: Any,
    anchor: str,
    policy_input: tuple[str, bytes, dict[str, Any]],
) -> bool:
    """Accept facts bound to exactly the policy admitted before dispatch."""
    if not isinstance(facts, dict):
        return False
    _, raw, policy = policy_input
    if facts.get("trusted_session_policy_sha256") != hashlib.sha256(raw).hexdigest():
        return False
    session_facts = dict(facts)
    session_facts.pop("trusted_session_policy_sha256")
    if not _facts_valid(session_facts, "signed-session", anchor, None, None):
        return False
    expected_verdict = (
        "inconclusive"
        if not policy["steps"]
        else "pass"
        if all(step["verdict"] == "pass" for step in policy["steps"])
        else "fail"
    )
    return (
        facts["session_id"] == policy["session_id"]
        and facts["verifier_identity"] == policy["verifier_identity"]
        and facts["step_count"] == len(policy["steps"])
        and facts["final_verdict"] == expected_verdict
    )


def _read_fleet_policy(path: Any) -> tuple[str, bytes, dict[str, Any]]:
    """Read a bounded caller-owned policy, independently of candidate evidence."""
    try:
        filename = os.fspath(path)
        if not isinstance(filename, str) or not filename or "\0" in filename:
            raise ValueError("invalid policy path")
        if not stat.S_ISREG(os.stat(filename).st_mode):
            raise ValueError("policy is not a regular file")
        with open(filename, "rb") as source:
            if not stat.S_ISREG(os.fstat(source.fileno()).st_mode):
                raise ValueError("policy is not a regular file")
            raw = source.read(MAX_FLEET_QUIESCENCE_POLICY_BYTES + 1)
        if not raw or len(raw) > MAX_FLEET_QUIESCENCE_POLICY_BYTES:
            raise ValueError("policy exceeds its byte bound")
        try:
            policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
        except (UnicodeError, ValueError, RecursionError) as error:
            raise VerifierError("FLEET_JSON_INVALID", "trusted fleet policy contains invalid or ambiguous JSON") from error
        if not isinstance(policy, dict):
            raise ValueError("policy is not an object")
        return filename, raw, policy
    except (OSError, TypeError, UnicodeError, ValueError, RecursionError) as error:
        raise VerifierError("FLEET_POLICY_INVALID", "cannot read a bounded trusted fleet policy") from error


def _fleet_facts_valid(facts: Any, raw_policy: bytes, policy: dict[str, Any], data: bytes,
                      coordinator: tuple[str, str] | None = None) -> bool:
    fields = {"schema_version", "evidence_sha256", "trust_policy_sha256", "trusted_policy_input_sha256",
              "evaluation_time", "observed_at", "participant_count", "admitted_sessions", "terminal_sessions",
              "supervisor_signatures_verified", "expected_population_complete", "expected_action_context_matched",
              "epoch_commit_authenticated", "current_quiescence_proven"}
    if coordinator is not None:
        fields.update({"coordinator_id", "coordinator_key_id", "committed_epoch", "transition_id", "statement_sha256"})
        if isinstance(facts, dict) and ("operation_id" in facts or "operation_request_sha256" in facts):
            fields.update({"operation_id", "operation_request_sha256"})
            operation_id = facts.get("operation_id")
            request_digest = facts.get("operation_request_sha256")
            if (not isinstance(operation_id, str) or not 1 <= len(operation_id) <= 128
                    or operation_id == "." or ".." in operation_id
                    or re.fullmatch(r"[A-Za-z0-9._-]+", operation_id) is None
                    or not isinstance(request_digest, str)
                    or re.fullmatch(r"[0-9a-f]{64}", request_digest) is None):
                return False
    if not isinstance(facts, dict) or set(facts) != fields:
        return False
    if coordinator is not None:
        pre_epoch = policy.get("expected_pre_epoch")
        if (facts["coordinator_id"] != coordinator[0]
                or facts["coordinator_key_id"] != "ed25519:" + coordinator[1]
                or not _decimal_limit(facts["committed_epoch"], 2**64 - 1)
                or type(pre_epoch) is not int or not 0 <= pre_epoch < 2**64 - 1
                or int(facts["committed_epoch"]) != pre_epoch + 1
                or not _bounded_text(facts["transition_id"])
                or re.search(r"[\x00-\x1f\x7f-\x9f]", facts["transition_id"]) is not None
                or not isinstance(facts["statement_sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", facts["statement_sha256"]) is None):
            return False
    evaluated, observed = _instant_ns(facts["evaluation_time"]), _instant_ns(facts["observed_at"])
    max_age = policy.get("max_observation_age_secs")
    participants = policy.get("participants")
    return (
        facts["schema_version"] == ("franken-verifier/fleet-epoch-commit/v1" if coordinator is not None
                                    else "franken-verifier/fleet-quiescence-observations/v1")
        and facts["evidence_sha256"] == hashlib.sha256(data).hexdigest()
        and facts["trusted_policy_input_sha256"] == hashlib.sha256(raw_policy).hexdigest()
        and isinstance(facts["trust_policy_sha256"], str)
        and re.fullmatch(r"[0-9a-f]{64}", facts["trust_policy_sha256"]) is not None
        and evaluated is not None and observed is not None
        and evaluated == _instant_ns(policy.get("evaluation_time"))
        and type(max_age) is int and 1 <= max_age <= 300
        and 0 <= evaluated - observed < max_age * 1_000_000_000
        and isinstance(participants, list) and 0 < len(participants) <= 1024
        and type(facts["participant_count"]) is int and facts["participant_count"] == len(participants)
        and isinstance(facts["admitted_sessions"], str)
        and re.fullmatch(r"0|[1-9][0-9]{0,19}", facts["admitted_sessions"]) is not None
        and int(facts["admitted_sessions"]) <= 2**64 - 1
        and facts["terminal_sessions"] == facts["admitted_sessions"]
        and facts["supervisor_signatures_verified"] is True
        and facts["expected_population_complete"] is True
        and facts["expected_action_context_matched"] is True
        and facts["epoch_commit_authenticated"] is (coordinator is not None)
        and facts["current_quiescence_proven"] is False
    )


def _native_timeline_matches(facts: dict[str, Any], first: int, data: bytes) -> bool:
    """Bind the requested projection to original journal bytes, counts and head."""
    try:
        page, summary = facts["timeline_page"], facts["durable_journal"]
        if (not isinstance(summary, dict) or not isinstance(page, dict)
                or set(page) != {"scope", "first_sequence", "next_sequence", "total_calls",
                                 "journal_head_sha256", "events"}
                or page["scope"] != "authenticated_host_io_provider_calls"
                or type(page["first_sequence"]) is not int or page["first_sequence"] != first
                or type(page["total_calls"]) is not int
                or page["total_calls"] != summary["admitted_provider_calls"]
                or not 0 <= page["total_calls"] <= 1024 or first > max(1, page["total_calls"])
                or page["journal_head_sha256"] != summary["head_record_sha256"]):
            return False
        journal = json.loads(data.decode("utf-8"), object_pairs_hook=_object)["journal_jsonl"]
        if not isinstance(journal, str) or len(journal.encode("utf-8")) > 4 * 1024 * 1024:
            return False
        fragments = journal.split("\n")
        lines, torn = fragments[:-1], bool(fragments[-1])
        if (not 1 <= len(lines) <= 2049 or len(lines) != summary["record_count"]
                or len(lines) - 1 != summary["event_count"]
                or torn is not summary["trailing_partial_record"]
                or len(fragments[-1].encode("utf-8")) > 4096):
            return False
        calls: list[dict[str, Any]] = []
        head, pending = "0" * 64, None
        public_kinds = {"fs_read", "fs_write", "fs_meta", "network_send", "network_recv",
                        "network_request", "random_read", "env_read"}
        for index, line in enumerate(lines):
            raw = line.encode("utf-8")
            if len(raw) > 4096:
                return False
            record = json.loads(line, object_pairs_hook=_object)
            payload = json.loads(record["payload_json"], object_pairs_hook=_object)
            if (payload["schema_version"] != "franken-node/native-effect-journal-record/v1"
                    or type(payload["event_index"]) is not int or payload["event_index"] != index
                    or payload["previous_record_sha256"] != head
                    or any(payload[key] != facts[key] for key in
                           ("session_nonce", "product_root_key_id", "admission_sha256"))):
                return False
            event = payload["event"]
            if index == 0:
                if event != {"kind": "header", "scope": "host_io_provider_calls",
                             "event_cap": 2048, "byte_cap": 4194304}:
                    return False
            elif event["kind"] == "admitted":
                if (pending is not None or len(calls) >= 1024
                        or type(event["sequence"]) is not int or event["sequence"] != len(calls)
                        or not isinstance(event["effect_kind"], str)
                        or not _digest(event["request_hash"])):
                    return False
                kind = event["effect_kind"]
                pending = len(calls)
                calls.append({
                    "sequence_number": len(calls) + 1, "provider_sequence": event["sequence"],
                    "effect_kind": kind if kind in public_kinds else None,
                    "effect_kind_sha256": hashlib.sha256(kind.encode("utf-8")).hexdigest(),
                    "request_hash": event["request_hash"], "state": "interrupted_indeterminate",
                })
            elif event["kind"] == "provider_returned":
                if pending is None or type(event["sequence"]) is not int or event["sequence"] != pending:
                    return False
                calls[pending]["state"] = "provider_returned"
                pending = None
            else:
                return False
            head = hashlib.sha256(
                b"franken-node/native-effect-journal-record/v1\0"
                + len(raw).to_bytes(8, "big") + raw
            ).hexdigest()
        if (head != page["journal_head_sha256"] or len(calls) != page["total_calls"]
                or summary["returned_provider_calls"] != len(calls) - int(pending is not None)
                or summary["indeterminate_provider_calls"] != int(pending is not None)):
            return False
        rows = calls[first - 1:first - 1 + 32]
        next_sequence = first + len(rows) if first + len(rows) <= len(calls) else None
        if (type(page["next_sequence"]) is not type(next_sequence) or page["next_sequence"] != next_sequence
                or not isinstance(page["events"], list) or len(page["events"]) != len(rows)):
            return False
        return all(isinstance(row, dict) and type(row.get("sequence_number")) is int
                   and type(row.get("provider_sequence")) is int and row == original
                   for row, original in zip(page["events"], rows))
    except (KeyError, TypeError, ValueError, UnicodeError, OverflowError, RecursionError):
        return False


def _timeline_matches(page: Any, first: int, total: int, data: bytes) -> bool:
    """Check the requested window and the exact public projection of the verified bytes."""
    try:
        timeline = json.loads(data.decode("utf-8"), object_pairs_hook=_object)["timeline"]
        if not isinstance(timeline, list) or len(timeline) != total or first > max(1, total):
            return False
        rows = timeline[first - 1:first - 1 + 32]
        next_sequence = first + len(rows) if first + len(rows) <= total else None
        if (not isinstance(page, dict) or set(page) != {"first_sequence", "next_sequence", "events"}
                or type(page["first_sequence"]) is not int or page["first_sequence"] != first
                or type(page["next_sequence"]) is not type(next_sequence) or page["next_sequence"] != next_sequence
                or not isinstance(page["events"], list) or len(page["events"]) != len(rows)):
            return False
        for sequence, (row, source) in enumerate(zip(page["events"], rows), first):
            if (not isinstance(row, dict) or set(row) != {"sequence_number", "causal_parent", "timestamp", "event_type", "effect"}
                    or type(row["sequence_number"]) is not int or row["sequence_number"] != sequence
                    or row["event_type"] not in ("state_change", "policy_eval", "external_signal", "operator_action")
                    or not isinstance(row["timestamp"], str)
                    or (row["causal_parent"] is not None and (type(row["causal_parent"]) is not int
                        or not 1 <= row["causal_parent"] < sequence))
                    or any(row[key] != source[key] for key in ("sequence_number", "causal_parent", "timestamp", "event_type"))):
                return False
            payload = source["payload"]
            if not isinstance(payload, dict) or "effect_receipt_chain_entry" not in payload:
                if row["effect"] is not None:
                    return False
                continue
            entry = payload["effect_receipt_chain_entry"]
            effect = row["effect"]
            if (not isinstance(effect, dict)
                    or effect.get("effect_kind") not in ("fs_read", "fs_write", "net_connect", "http_request",
                                                         "spawn", "module_resolve", "random_read", "env_read")
                    or effect.get("outcome") not in ("allowed", "denied", "failed")
                    or not _digest(effect.get("receipt_hash")) or not _digest(effect.get("chain_hash"))):
                return False
            if effect != {
                "effect_kind": entry["receipt"]["effect_kind"],
                "outcome": entry["receipt"]["policy_outcome"]["outcome"],
                "receipt_hash": entry["receipt_hash"],
                "chain_hash": entry["chain_hash"],
            }:
                return False
        return True
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


def _vef_service_proof_valid(facts: Any, anchor: str) -> bool:
    if not isinstance(facts, dict) or set(facts) != {
        "input_commitment_hash", "merkle_root", "policy_hash", "chain_head_hash",
        "signer_public_key_hex", "receipt_count", "receipt_start_index", "receipt_end_index",
        "generated_at_millis", "signature_verified", "receipt_inclusions_verified",
        "expected_input_matched", "policy_compliance_verified", "execution_verified",
        "freshness_verified",
    }:
        return False
    return (
        facts["signer_public_key_hex"] == anchor
        and all(_digest(facts[key]) for key in ("input_commitment_hash", "merkle_root"))
        and all(isinstance(facts[key], str)
                and re.fullmatch(r"sha256:[0-9a-fA-F]{64}", facts[key]) is not None
                for key in ("policy_hash", "chain_head_hash"))
        and type(facts["receipt_count"]) is int and 1 <= facts["receipt_count"] <= 4096
        and all(isinstance(facts[key], str)
                and re.fullmatch(r"0|[1-9][0-9]{0,19}", facts[key]) is not None
                and int(facts[key]) <= 2**64 - 1
                for key in ("receipt_start_index", "receipt_end_index", "generated_at_millis"))
        and int(facts["receipt_end_index"]) - int(facts["receipt_start_index"]) + 1 == facts["receipt_count"]
        and facts["signature_verified"] is True
        and facts["receipt_inclusions_verified"] is True
        and facts["expected_input_matched"] is True
        and facts["policy_compliance_verified"] is False
        and facts["execution_verified"] is False
        and facts["freshness_verified"] is False
    )


def _facts_valid(facts: Any, format: str, anchor: str, run_anchor: str | None,
                 runtime_anchor: str | None, revocation_anchor: str | None = None,
                 provenance_anchor: str | None = None, evaluation_time: str | None = None,
                 max_age: str | None = None, incident_anchor: str | None = None,
                 expected_baseline: str | None = None, graph_report_requested: bool = False,
                 archive_admission_requested: bool = False, timeline_requested: bool = False) -> bool:
    if format == "vef-service-proof":
        return _vef_service_proof_valid(facts, anchor)
    if format == "native-session-forensics":
        return _native_session_valid(facts, anchor, graph_report_requested, timeline_requested)
    if format == "native-session-cold-archive":
        return _native_archive_valid(facts, anchor, archive_admission_requested)
    if format == "native-session-archive-proof":
        return _native_archive_proof_valid(facts, anchor)
    if format == "native-session-drain-archive":
        return _native_drain_archive_valid(facts, anchor)
    if format == "publisher-source-trust":
        return _publisher_source_trust_valid(
            facts, anchor, revocation_anchor, provenance_anchor, evaluation_time, max_age,
            graph_report_requested,
        )
    if format == "counterfactual-promotion":
        baseline_scope = ("authenticated_runtime_incident" if runtime_anchor is not None else
                          "authenticated_run_incident" if run_anchor is not None else
                          "authenticated_recorded_incident")
        return (
            isinstance(facts, dict)
            and set(facts) == {"baseline_integrity_hash", "signer_public_key_hex", "operator_id",
                               "report_sha256", "counterfactual_digest", "counterfactual_output_sha256",
                               "promotion_contract_digest", "mitigation_id", "executor", "mode",
                               "result_count", "expected_loss_delta", "valid_from_epoch_ms",
                               "valid_until_epoch_ms", "baseline_scope", "baseline",
                               "guest_execution_verified", "rollout_authorized"}
            and facts["signer_public_key_hex"] == anchor
            and isinstance(expected_baseline, str)
            and facts["baseline_integrity_hash"] == expected_baseline
            and all(isinstance(facts[key], str)
                    and re.fullmatch(r"[0-9a-f]{64}", facts[key]) is not None
                    for key in ("report_sha256", "counterfactual_output_sha256"))
            and all(_digest(facts[key]) for key in ("counterfactual_digest", "promotion_contract_digest"))
            and all(_publisher_text(facts[key], 4096) for key in ("operator_id", "mitigation_id"))
            and facts["executor"] in ("synthetic", "production")
            and facts["mode"] in ("single", "sweep")
            and type(facts["result_count"]) is int and 1 <= facts["result_count"] <= 20
            and (facts["mode"] == "sweep" or facts["result_count"] == 1)
            and all(_signed_i64_decimal(facts[key]) for key in (
                "expected_loss_delta", "valid_from_epoch_ms", "valid_until_epoch_ms"))
            and int(facts["expected_loss_delta"]) > 0
            and int(facts["valid_until_epoch_ms"]) > int(facts["valid_from_epoch_ms"])
            and facts["baseline_scope"] == baseline_scope
            and facts["guest_execution_verified"] is False
            and facts["rollout_authorized"] is False
            and isinstance(incident_anchor, str)
            and _facts_valid(facts["baseline"], "incident-bundle", incident_anchor,
                             run_anchor, runtime_anchor)
            and facts["baseline"]["integrity_hash"] == expected_baseline
        )
    if format == "counterfactual-incident":
        baseline_scope = ("authenticated_runtime_incident" if runtime_anchor is not None else
                          "authenticated_run_incident" if run_anchor is not None else
                          "authenticated_recorded_incident")
        return (
            isinstance(facts, dict)
            and set(facts) == {"baseline_integrity_hash", "counterfactual_output_sha256",
                               "signer_public_key_hex", "mode", "result_count", "baseline_scope",
                               "baseline", "guest_execution_verified"}
            and facts["signer_public_key_hex"] == anchor
            and isinstance(expected_baseline, str)
            and facts["baseline_integrity_hash"] == expected_baseline
            and isinstance(facts["counterfactual_output_sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", facts["counterfactual_output_sha256"]) is not None
            and facts["mode"] in ("single", "sweep")
            and type(facts["result_count"]) is int and 1 <= facts["result_count"] <= 20
            and (facts["mode"] == "sweep" or facts["result_count"] == 1)
            and facts["baseline_scope"] == baseline_scope
            and facts["guest_execution_verified"] is False
            and isinstance(incident_anchor, str)
            and _facts_valid(facts["baseline"], "incident-bundle", incident_anchor,
                             run_anchor, runtime_anchor)
            and facts["baseline"]["integrity_hash"] == expected_baseline
        )
    if not isinstance(facts, dict) or facts.get("signer_public_key_hex") != anchor:
        return False
    expected = {
        "incident-bundle": {"bundle_id", "incident_id", "created_at", "policy_version", "event_count",
                            "integrity_hash", "decision_sequence_hash", "signer_public_key_hex",
                            "signing_identity", "native_capture"},
        "capsule": {"capsule_id", "expected_hash", "actual_hash", "signer_public_key_hex"},
        "signed-bundle": {"bundle_id", "incident_id", "event_count", "integrity_hash", "signer_public_key_hex"},
        "signed-session": {"session_id", "verifier_identity", "created_at", "final_verdict",
                           "step_count", "transcript_hash", "signer_public_key_hex"},
        "resolution-receipt": {"receipt_id", "crypto_suite", "module_graph_hash", "package_name",
                               "requested_range", "policy_profile", "capability_budget_mode", "decision",
                               "selected_version", "rejected_alternative_count", "canonical_hash",
                               "signer_key_id", "signer_public_key_hex"},
        "publisher-source": {"registration_schema", "package_name", "publisher_id", "version",
                             "manifest_sha256", "artifact_sha256", "capsule_digest", "signer_key_id",
                             "signer_public_key_hex", "runtime_authority", "capsule"},
        "counterfactual-receipt": {"baseline_integrity_hash", "mode", "result_count", "signer_public_key_hex"},
        "ltv-evidence": {"artifact_id", "artifact_hash", "crypto_suite", "as_of_unix_seconds",
                         "claimed_at_unix_seconds", "witness_group_id", "witness_policy_id", "trust_policy_sha256",
                         "reattestation_count", "hybrid_survived_algo_death", "signer_public_key_hex"},
    }[format]
    if format in ("incident-bundle", "publisher-source") and graph_report_requested:
        expected.add("graph_report")
    if timeline_requested:
        expected.add("timeline_page")
    if run_anchor is not None:
        expected.add("run_origin")
    if runtime_anchor is not None:
        expected.add("runtime_origin")
    if set(facts) != expected:
        return False
    if format == "publisher-source":
        return _publisher_source_valid(facts, anchor)
    if format == "signed-session":
        return (
            isinstance(facts["session_id"], str)
            and re.fullmatch(r"[A-Za-z0-9._-]{1,255}", facts["session_id"]) is not None
            and isinstance(facts["verifier_identity"], str)
            and re.fullmatch(r"verifier://[A-Za-z0-9._-]{1,255}", facts["verifier_identity"]) is not None
            and _instant_ns(facts["created_at"]) is not None
            and facts["final_verdict"] in ("pass", "fail", "inconclusive")
            and type(facts["step_count"]) is int and 0 <= facts["step_count"] <= 1024
            and (facts["step_count"] == 0) == (facts["final_verdict"] == "inconclusive")
            and isinstance(facts["transcript_hash"], str)
            and re.fullmatch(r"[0-9a-f]{64}", facts["transcript_hash"]) is not None
        )
    if format == "counterfactual-receipt":
        return (
            isinstance(facts["baseline_integrity_hash"], str)
            and re.fullmatch(r"[0-9a-f]{64}", facts["baseline_integrity_hash"]) is not None
            and facts["mode"] in ("single", "sweep")
            and type(facts["result_count"]) is int and 1 <= facts["result_count"] <= 1024
            and (facts["mode"] == "sweep" or facts["result_count"] == 1)
        )
    if format == "ltv-evidence":
        artifact_hash = facts["artifact_hash"]
        hex_body = artifact_hash[7:] if isinstance(artifact_hash, str) and artifact_hash.startswith("sha256:") else artifact_hash
        return (
            _publisher_text(facts["artifact_id"], 256)
            and isinstance(hex_body, str) and re.fullmatch(r"[0-9a-f]{64}", hex_body) is not None
            and _publisher_text(facts["crypto_suite"], 128)
            and all(isinstance(facts[k], str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", facts[k]) is not None
                    and int(facts[k]) <= 2**64 - 1 for k in ("as_of_unix_seconds", "claimed_at_unix_seconds"))
            and _publisher_text(facts["witness_group_id"], 256)
            and _publisher_text(facts["witness_policy_id"], 256)
            and isinstance(facts["trust_policy_sha256"], str)
            and re.fullmatch(r"[0-9a-f]{64}", facts["trust_policy_sha256"]) is not None
            and type(facts["reattestation_count"]) is int and 0 <= facts["reattestation_count"] <= 64
            and type(facts["hybrid_survived_algo_death"]) is bool
        )
    if format == "resolution-receipt":
        selected = facts["selected_version"]
        return (
            all(_bounded_text(facts[key])
                for key in ("receipt_id", "package_name", "requested_range"))
            and all(isinstance(facts[key], str)
                    and re.fullmatch(r"sha256:[0-9a-f]{64}", facts[key]) is not None
                    for key in ("module_graph_hash", "canonical_hash", "signer_key_id"))
            and facts["signer_key_id"] == "sha256:" + hashlib.sha256(
                b"franken-node/resolution-receipt/signer-key-id/v1:" + bytes.fromhex(anchor)
            ).hexdigest()
            and facts["crypto_suite"] == "ed25519-v1"
            and facts["policy_profile"] in ("strict", "balanced", "legacy_risky")
            and facts["capability_budget_mode"] in ("advisory", "enforced")
            and type(facts["rejected_alternative_count"]) is int
            and 0 <= facts["rejected_alternative_count"] <= 1024
            and (facts["decision"] == "reject" and selected is None
                 or facts["decision"] == "admit" and _bounded_text(selected))
        )
    for key, value in facts.items():
        if key == "event_count":
            if type(value) is not int or not 0 <= value <= 2**53 - 1:
                return False
        elif key == "timeline_page":
            continue  # Checked against the exact input bytes after the response shape.
        elif key == "run_origin":
            if run_anchor is None or not _run_origin_valid(value, run_anchor):
                return False
        elif key == "runtime_origin":
            if runtime_anchor is None or not _runtime_origin_valid(value, runtime_anchor):
                return False
        elif key == "graph_report":
            if not _source_graph_commitment_valid(value) or facts["native_capture"] is None:
                return False
        elif key == "native_capture":
            if value is not None:
                if not isinstance(value, dict) or set(value) != {
                    "payload_sha256", "payload_bytes", "captured_terminal_state", "host_io_exchange_count"
                }:
                    return False
                if (not _hex(value["payload_sha256"], 64)
                        or not isinstance(value["captured_terminal_state"], str)
                        or value["captured_terminal_state"] not in {
                    "completed", "uncaught_exception", "engine_failure"
                }):
                    return False
                if any(type(value[k]) is not int or not 0 <= value[k] <= MAX_INPUT_BYTES
                       for k in ("payload_bytes", "host_io_exchange_count")):
                    return False
        elif not isinstance(value, str) or not value:
            return False
    return True


def verify_artifact(
    data: bytes,
    trusted_public_key_hex: str | None,
    *,
    verifier: str | os.PathLike[str],
    format: EvidenceFormat = "incident-bundle",
    trusted_fleet_policy: str | os.PathLike[str] | None = None,
    trusted_session_policy_path: str | os.PathLike[str] | None = None,
    trusted_coordinator_id: str | None = None,
    trusted_coordinator_public_key_hex: str | None = None,
    trusted_incident_public_key_hex: str | None = None,
    expected_baseline_integrity_hash: str | None = None,
    trusted_run_public_key_hex: str | None = None,
    trusted_runtime_public_key_hex: str | None = None,
    trusted_revocation_public_key_hex: str | None = None,
    trusted_provenance_public_key_hex: str | None = None,
    evaluation_time: str | None = None,
    max_revocation_age_secs: str | None = None,
    expected_manifest_sha256: str | None = None,
    expected_source_artifact_sha256: str | None = None,
    expected_graph_input_hash: str | None = None,
    expected_resolution_hash: str | None = None,
    expected_input_commitment: str | None = None,
    graph_report: str | os.PathLike[str] | None = None,
    timeline_from: int | None = None,
    expected_session_nonce: str | None = None,
    expected_admission_sha256: str | None = None,
    expected_archive_root_sha256: str | None = None,
    expected_drain_archive_sha256: str | None = None,
    signature_hex: str | None = None,
    timeout: float = 10.0,
) -> Verification:
    """Authenticate raw artifact bytes using an explicit trusted executable/key.

    ``timeline_from`` selects up to 32 signed incident events or native-session
    provider calls, starting at a one-based sequence. Follow
    ``timeline_page.next_sequence`` until it is None. Native pages expose only
    request commitments, recognized public kinds, and observed return markers;
    an indeterminate call might not have started. Neither state proves success.
    Missing native journals are unavailable rather than empty. Every retained
    record must authenticate before any page is returned.
    ``graph_report`` supplies a bounded regular SourceGraphReport JSON file for
    incident-bundle, native-session-forensics or publisher-source formats. The
    returned commitment must match the caller-read report and authenticated
    capsule. Incidents bind it to their exact retained native capture; native
    sessions bind it to their signed pre-entry admission and optional identity
    pins without changing supervisor-observation scope.
    This does not reconstruct parser/resolver semantics or execute sources.
    ``expected_resolution_hash`` requires resolution-receipt and pins its
    independently approved ``canonical_hash`` (including ``sha256:``), not the
    transport or module-graph hash. It prevents substitution by another valid
    receipt from the same authority; it does not establish current freshness.
    ``vef-service-proof`` requires ``expected_input_commitment``: the canonical
    ``sha256:`` commitment retained from the caller's original VEF request,
    never taken from the candidate proof. The signer and each receipt inclusion
    are authenticated, but policy compliance, execution and freshness are not.
    ``native-session-drain-archive`` authenticates retained, released drains,
    including their original census and terminal signatures. It never proves
    current quiescence, complete history or retention of the latest generation.
    Optional ``expected_drain_archive_sha256`` pins the exact original bytes
    using 64 lowercase hexadecimal digits; it applies only to that format.
    Supported formats and proof scopes are in ``_SCOPES``. Capsule verification
    re-derives signed content hashes; incident verification checks recorded
    evidence. Neither constitutes guest execution or original-policy replay.
    For incident bundles, supplying ``trusted_run_public_key_hex`` additionally
    requires the original receipt authority's signature and matching run data.
    Missing proof, a different run signer or a narrower response is refused;
    the bundle exporter never supplies this separate authority implicitly.
    Adding ``trusted_runtime_public_key_hex`` requires that run authority plus
    the portable product-root/session signatures over the original effect ledger.
    It does not establish guest replay, external effect completion or quiescence.
    Counterfactual incidents require a separate incident exporter key and a
    caller-pinned raw lowercase baseline integrity hash. The primary key and
    detached signature authenticate the counterfactual receipt; optional run
    and runtime keys strengthen the nested baseline's origin evidence only.
    The binding never claims that the guest was independently re-executed.
    Counterfactual promotions authenticate the product report's embedded operator
    signatures with the primary key and the same independent baseline authorities.
    They accept no detached signature and grant no current rollout authority.
    Loss deltas and validity-window milliseconds remain exact signed i64 strings.
    Native-session forensics authenticates retained supervisor observations.
    A pending outcome and a retained journal prefix never certify complete history.
    Version 3 authenticates retained source capsule content without replaying it.
    Its security_epoch is an exact decimal u64 string, including zero.
    Optional ``expected_session_nonce`` and ``expected_admission_sha256`` must
    be supplied together from independent admission records. They require that
    exact run, even when the same product root signs other valid observations.
    The admission pin is 64 lowercase hex digits from the original receipt's
    domain-separated commitment, not a plain hash of JSON or the export. A
    match does not prove that the supplied outcome or journal is the latest.
    Native-session cold archives require the independently enrolled product root
    as the primary key. They authenticate compaction-time observations, without
    original receipt signatures, replay, quiescence, or historical completeness.
    Native-session archive proofs authenticate one selected session's membership
    without disclosing or verifying the other sessions. Admission and root pins
    apply to this format with the same independently retained authorities.
    Optional ``expected_archive_root_sha256`` pins an independently retained
    ordered session population with 64 lowercase hex digits, without ``sha256:``.
    The pin does not fix archive metadata or establish freshness. The returned
    archive SHA-256 always identifies the exact input bytes.
    Supply the session nonce and admission commitment together to require
    membership of an original admission. Its verified leaf is in matched_session.
    Publisher-source trust requires an independent revocation authority, an
    explicit RFC3339 evaluation time, and a positive decimal u64 freshness window.
    An optional independent provenance authority requires matching chain evidence.
    Times use four-digit years, non-leap seconds, and at most nine fractional
    digits; comparison preserves nanoseconds and the exact freshness boundary.
    Publisher identity pins come from caller policy. An exact manifest SHA-256
    pin is required when optional raw source-artifact or graph pins are supplied.
    Pins use ``sha256:`` plus 64 lowercase hex digits. The source-artifact pin
    names raw capsule bytes, not input transport bytes or the capsule domain
    digest. A graph pin matches an authenticated claim without reconstructing it.
    For signed sessions, optional ``trusted_session_policy_path`` binds the
    authenticated transcript to an independently requested identity, exact
    ordered operations, artifact commitments and recorded verdicts. A matched
    failing or empty session retains its fail or inconclusive outcome. The
    returned policy hash commits exact file bytes, including whitespace; it
    neither re-executes steps nor establishes freshness. Use a unique caller-
    chosen session ID when an older audit must not satisfy the request.
    The supplied executable is part of the caller's trusted verifier
    distribution. It is never inferred from an artifact or run through a shell.
    Fleet observations require ``trusted_public_key_hex=None`` and a separately
    provisioned ``trusted_fleet_policy`` file containing the enrolled supervisor
    keys, expected action context, population, and evaluation time. Their signed
    local observations do not authenticate an epoch commit or present quiescence.
    ``fleet-epoch-commit`` additionally requires ``trusted_coordinator_id`` and
    ``trusted_coordinator_public_key_hex`` from independent enrollment. It
    authenticates the retained commit and local observations at the policy's
    evaluation time, without establishing current quiescence or a full history.
    """
    if not isinstance(data, bytes):
        raise VerifierError("INPUT_INVALID", "data must be the original bytes")
    if not isinstance(format, str) or format not in _SCOPES:
        raise VerifierError("UNSUPPORTED_FORMAT", "unsupported evidence format")
    if timeline_from is not None and (
        format not in ("incident-bundle", "native-session-forensics")
        or type(timeline_from) is not int or not 1 <= timeline_from <= 2**53 - 1
    ):
        raise VerifierError("INPUT_INVALID", "timeline_from requires an incident bundle or native session and a positive safe integer")
    input_limit = (MAX_NATIVE_SESSION_INPUT_BYTES if format == "native-session-forensics" else
                   MAX_NATIVE_SESSION_COLD_ARCHIVE_BYTES if format == "native-session-cold-archive" else
                   MAX_NATIVE_SESSION_ARCHIVE_PROOF_BYTES if format == "native-session-archive-proof" else
                   MAX_NATIVE_SESSION_DRAIN_ARCHIVE_BYTES if format == "native-session-drain-archive" else
                   MAX_VEF_SERVICE_PROOF_BYTES if format == "vef-service-proof" else
                   MAX_FLEET_QUIESCENCE_INPUT_BYTES if format in ("fleet-quiescence-observations", "fleet-epoch-commit") else MAX_INPUT_BYTES)
    if len(data) > input_limit:
        raise VerifierError("INPUT_TOO_LARGE", f"evidence exceeds {input_limit // (1024 * 1024)} MiB")
    session_policy = None
    if trusted_session_policy_path is not None:
        if format != "signed-session":
            raise VerifierError("INPUT_INVALID", "session policy applies only to signed-session")
        session_policy = _read_session_policy(trusted_session_policy_path)
    fleet_policy = None
    coordinator = None
    if format == "fleet-epoch-commit":
        if (not isinstance(trusted_coordinator_id, str)
                or re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", trusted_coordinator_id) is None
                or trusted_coordinator_id == "." or ".." in trusted_coordinator_id
                or not _hex(trusted_coordinator_public_key_hex, 64)):
            raise VerifierError("FLEET_COORDINATOR_TRUST_INVALID", "an independently enrolled coordinator ID and public key are required")
        coordinator = (trusted_coordinator_id, trusted_coordinator_public_key_hex.lower())
    elif trusted_coordinator_id is not None or trusted_coordinator_public_key_hex is not None:
        raise VerifierError("INPUT_INVALID", "coordinator trust applies only to fleet-epoch-commit")
    if format in ("fleet-quiescence-observations", "fleet-epoch-commit"):
        if trusted_public_key_hex is not None or trusted_fleet_policy is None:
            raise VerifierError("FLEET_POLICY_INVALID", "fleet verification requires a separate enrolled policy and no single-key anchor")
        fleet_policy = _read_fleet_policy(trusted_fleet_policy)
    else:
        if trusted_fleet_policy is not None:
            raise VerifierError("INPUT_INVALID", "fleet policy applies only to fleet verification formats")
        if not _hex(trusted_public_key_hex, 64):
            raise VerifierError("ANCHOR_INVALID", "expected a 32-byte hexadecimal public key")
    if format in ("counterfactual-incident", "counterfactual-promotion"):
        if not _hex(trusted_incident_public_key_hex, 64):
            raise VerifierError("INCIDENT_ANCHOR_INVALID", "an independent incident exporter public key is required")
        if (not isinstance(expected_baseline_integrity_hash, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_baseline_integrity_hash) is None):
            raise VerifierError("EXPECTED_BASELINE_INVALID", "an exact lowercase baseline integrity hash is required")
    elif trusted_incident_public_key_hex is not None or expected_baseline_integrity_hash is not None:
        raise VerifierError("INPUT_INVALID", "incident exporter trust and baseline pins require a composed counterfactual format")
    if trusted_run_public_key_hex is not None:
        if format not in ("incident-bundle", "counterfactual-incident", "counterfactual-promotion"):
            raise VerifierError("INPUT_INVALID", "original-run trust requires an incident verification format")
        if not _hex(trusted_run_public_key_hex, 64):
            raise VerifierError("RUN_ANCHOR_INVALID", "expected a 32-byte hexadecimal run public key")
    if trusted_runtime_public_key_hex is not None:
        if format not in ("incident-bundle", "counterfactual-incident", "counterfactual-promotion") or trusted_run_public_key_hex is None:
            raise VerifierError("INPUT_INVALID", "runtime trust requires incident verification and original-run trust")
        if not _hex(trusted_runtime_public_key_hex, 64):
            raise VerifierError("RUNTIME_ANCHOR_INVALID", "expected a 32-byte hexadecimal product-root public key")
    publisher_trust_options = (
        trusted_revocation_public_key_hex, trusted_provenance_public_key_hex,
        evaluation_time, max_revocation_age_secs,
    )
    if format == "publisher-source-trust":
        if not _hex(trusted_revocation_public_key_hex, 64):
            raise VerifierError("REVOCATION_ANCHOR_INVALID", "an independent revocation public key is required")
        if trusted_provenance_public_key_hex is not None and not _hex(trusted_provenance_public_key_hex, 64):
            raise VerifierError("PROVENANCE_ANCHOR_INVALID", "expected a 32-byte hexadecimal provenance public key")
        if _instant_ns(evaluation_time) is None:
            raise VerifierError("EVALUATION_TIME_INVALID", "a precise RFC3339 evaluation time is required")
        if not _decimal_limit(max_revocation_age_secs, 2**64 - 1):
            raise VerifierError("REVOCATION_FRESHNESS_POLICY_INVALID", "freshness must be a positive decimal u64 string")
    elif any(value is not None for value in publisher_trust_options):
        raise VerifierError("INPUT_INVALID", "publisher trust options require publisher-source-trust")
    graph_report_path = None
    if graph_report is not None:
        if format not in ("incident-bundle", "native-session-forensics", "publisher-source", "publisher-source-trust"):
            raise VerifierError("INPUT_INVALID", "graph reports require an incident, native-session-forensics or publisher-source format")
        try:
            graph_report_path = os.fspath(graph_report)
            if not isinstance(graph_report_path, str) or not graph_report_path or "\0" in graph_report_path:
                raise ValueError("invalid path")
            graph_report_path.encode("utf-8")
        except (TypeError, ValueError, UnicodeError) as error:
            raise VerifierError("GRAPH_REPORT_INVALID", "graph_report must be a report file path") from error
    expected_identity = (expected_manifest_sha256, expected_source_artifact_sha256, expected_graph_input_hash)
    if (format == "vef-service-proof" and not _digest(expected_input_commitment)
            or format != "vef-service-proof" and expected_input_commitment is not None):
        raise VerifierError("VEF_EXPECTED_COMMITMENT_INVALID", "vef-service-proof requires an independently retained canonical SHA-256 input commitment")
    if expected_resolution_hash is not None and (
        format != "resolution-receipt" or not _digest(expected_resolution_hash)
    ):
        raise VerifierError("EXPECTED_RESOLUTION_IDENTITY_INVALID", "a resolution decision pin requires resolution-receipt and a canonical SHA-256 receipt commitment")
    if any(value is not None for value in expected_identity) and (
        format not in ("publisher-source", "publisher-source-trust")
        or not _digest(expected_manifest_sha256)
        or any(value is not None and not _digest(value) for value in expected_identity)
    ):
        raise VerifierError("EXPECTED_IDENTITY_INVALID", "publisher identity pins require an exact manifest SHA-256 and canonical optional source commitments")
    if expected_session_nonce is not None or expected_admission_sha256 is not None:
        if (format not in ("native-session-forensics", "native-session-cold-archive", "native-session-archive-proof")
                or not isinstance(expected_session_nonce, str)
                or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", expected_session_nonce) is None
                or expected_session_nonce == "00000000-0000-0000-0000-000000000000"
                or not isinstance(expected_admission_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", expected_admission_sha256) is None):
            raise VerifierError("EXPECTED_NATIVE_IDENTITY_INVALID", "native-session identity pins require a canonical session nonce and admission SHA-256")
    if expected_archive_root_sha256 is not None and (
        format not in ("native-session-cold-archive", "native-session-archive-proof")
        or not isinstance(expected_archive_root_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_archive_root_sha256) is None
    ):
        raise VerifierError("EXPECTED_ARCHIVE_ROOT_INVALID", "an archive root pin requires native-session-cold-archive or native-session-archive-proof and a lowercase SHA-256")
    if expected_drain_archive_sha256 is not None and (
        format != "native-session-drain-archive"
        or not isinstance(expected_drain_archive_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_drain_archive_sha256) is None
    ):
        raise VerifierError("EXPECTED_DRAIN_ARCHIVE_DIGEST_INVALID", "a drain archive pin requires native-session-drain-archive and a lowercase SHA-256")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 120 or not math.isfinite(timeout):
        raise VerifierError("TIMEOUT_INVALID", "timeout must be finite and in (0, 120] seconds")
    try:
        executable = os.fspath(verifier)
    except TypeError as error:
        raise VerifierError("EXECUTABLE_INVALID", "verifier must be a trusted executable path") from error
    if not isinstance(executable, str) or not executable or "\0" in executable:
        raise VerifierError("EXECUTABLE_INVALID", "verifier must be a trusted executable path")
    anchor = trusted_public_key_hex.lower() if trusted_public_key_hex is not None else None
    incident_anchor = trusted_incident_public_key_hex.lower() if trusted_incident_public_key_hex is not None else None
    run_anchor = trusted_run_public_key_hex.lower() if trusted_run_public_key_hex is not None else None
    runtime_anchor = trusted_runtime_public_key_hex.lower() if trusted_runtime_public_key_hex is not None else None
    revocation_anchor = trusted_revocation_public_key_hex.lower() if trusted_revocation_public_key_hex is not None else None
    provenance_anchor = trusted_provenance_public_key_hex.lower() if trusted_provenance_public_key_hex is not None else None
    scope = (_SCOPES[format] if format in ("counterfactual-incident", "counterfactual-promotion") else
             "authenticated_runtime_incident" if runtime_anchor is not None else
             "authenticated_run_incident" if run_anchor is not None else _SCOPES[format])
    args = [executable, "verify", "--format", format]
    if fleet_policy is not None:
        args.extend(["--trusted-fleet-policy", fleet_policy[0]])
        if coordinator is not None:
            args.extend(["--trusted-coordinator-id", coordinator[0], "--trusted-coordinator-key-hex", coordinator[1]])
    else:
        args.extend(["--trusted-key-hex", anchor])
    if session_policy is not None:
        args.extend(["--trusted-session-policy", session_policy[0]])
    if incident_anchor is not None:
        args.extend(["--trusted-incident-key-hex", incident_anchor,
                     "--expected-baseline-integrity-hash", expected_baseline_integrity_hash])
    if run_anchor is not None:
        args.extend(["--trusted-run-key-hex", run_anchor])
    if runtime_anchor is not None:
        args.extend(["--trusted-runtime-key-hex", runtime_anchor])
    if revocation_anchor is not None:
        args.extend(["--trusted-revocation-key-hex", revocation_anchor,
                     "--evaluation-time", evaluation_time, "--max-revocation-age-secs", max_revocation_age_secs])
    if provenance_anchor is not None:
        args.extend(["--trusted-provenance-key-hex", provenance_anchor])
    if expected_manifest_sha256 is not None:
        args.extend(["--expected-manifest-sha256", expected_manifest_sha256])
    if expected_source_artifact_sha256 is not None:
        args.extend(["--expected-source-artifact-sha256", expected_source_artifact_sha256])
    if expected_graph_input_hash is not None:
        args.extend(["--expected-graph-input-hash", expected_graph_input_hash])
    if timeline_from is not None:
        args.extend(["--timeline-from", str(timeline_from)])
    if expected_resolution_hash is not None:
        args.extend(["--expected-resolution-hash", expected_resolution_hash])
    if expected_input_commitment is not None:
        args.extend(["--expected-input-commitment", expected_input_commitment])
    if graph_report_path is not None:
        args.extend(["--graph-report", graph_report_path])
    if expected_session_nonce is not None:
        args.extend(["--expected-session-nonce", expected_session_nonce,
                     "--expected-admission-sha256", expected_admission_sha256])
    if expected_archive_root_sha256 is not None:
        args.extend(["--expected-archive-root-sha256", expected_archive_root_sha256])
    if expected_drain_archive_sha256 is not None:
        args.extend(["--expected-drain-archive-sha256", expected_drain_archive_sha256])
    if format in ("signed-bundle", "publisher-source", "publisher-source-trust", "counterfactual-receipt", "counterfactual-incident"):
        if not _hex(signature_hex, 128):
            raise VerifierError("SIGNATURE_MALFORMED", "a detached 64-byte signature is required")
        args.extend(["--signature-hex", signature_hex])
    elif signature_hex is not None:
        raise VerifierError("INPUT_INVALID", "this format does not accept a detached signature")
    graph_report_digest = (
        _read_graph_report_digest(graph_report_path) if graph_report_path is not None else None
    )
    try:
        process = _run_bounded(args, data, timeout)
    except OSError as error:
        raise VerifierError("PROCESS_UNAVAILABLE", "cannot execute the trusted verifier") from error
    try:
        result = json.loads(process.stdout.decode("utf-8"), object_pairs_hook=_object)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise VerifierError("PROTOCOL_INVALID", "verifier returned invalid JSON") from error
    if not isinstance(result, dict) or result.get("schema_version") != PROTOCOL:
        raise VerifierError("PROTOCOL_INVALID", "unsupported verifier response schema")
    if result.get("verdict") == "rejected":
        error = result.get("error")
        if (process.returncode not in (1, 2) or set(result) != {"schema_version", "verdict", "error"}
                or not isinstance(error, dict) or set(error) != {"code", "message"}
                or not isinstance(error.get("code"), str) or not error["code"]
                or not isinstance(error.get("message"), str)):
            raise VerifierError("PROTOCOL_INVALID", "inconsistent rejection response")
        raise VerifierError(error["code"], error["message"], exit_code=process.returncode,
                            stderr=process.stderr)
    if (process.returncode != 0 or result.get("verdict") != "verified"
            or set(result) != {"schema_version", "verdict", "format", "scope", "artifact_sha256", "facts"}
            or result.get("format") != format or result.get("scope") != scope
            or result.get("artifact_sha256") != hashlib.sha256(data).hexdigest()
            or not (_fleet_facts_valid(result.get("facts"), fleet_policy[1], fleet_policy[2], data, coordinator)
                    if fleet_policy is not None else
                    _session_policy_facts_valid(result.get("facts"), anchor, session_policy)
                    if session_policy is not None else
                    _facts_valid(result.get("facts"), format, anchor, run_anchor, runtime_anchor,
                                 revocation_anchor, provenance_anchor, evaluation_time, max_revocation_age_secs,
                                 incident_anchor, expected_baseline_integrity_hash,
                                 graph_report_path is not None, expected_session_nonce is not None, timeline_from is not None))
            or (timeline_from is not None and not (
                _native_timeline_matches(result["facts"], timeline_from, data)
                if format == "native-session-forensics" else
                _timeline_matches(result["facts"]["timeline_page"], timeline_from, result["facts"]["event_count"], data)))
            or (format == "ltv-evidence" and not _ltv_policy_matches(result["facts"], data))):
        raise VerifierError("PROTOCOL_INVALID", "verification response does not match the request")
    if graph_report_path is not None:
        source = result["facts"]["source"] if format == "publisher-source-trust" else result["facts"]
        if (source["graph_report"]["report_sha256"] != graph_report_digest
                or (format == "incident-bundle" and not _incident_graph_matches(source, data))
                or (format == "native-session-forensics" and not _native_session_graph_matches(source, data))):
            raise VerifierError("PROTOCOL_INVALID", "graph commitment does not match the requested inputs")
    if format in ("native-session-cold-archive", "native-session-drain-archive"):
        if result["facts"]["archive_sha256"] != result["artifact_sha256"]:
            raise VerifierError("PROTOCOL_INVALID", "archive facts do not match the supplied bytes")
    if format == "native-session-drain-archive" and (
        expected_drain_archive_sha256 is not None
        and result["facts"]["archive_sha256"] != expected_drain_archive_sha256
    ):
        raise VerifierError("DRAIN_ARCHIVE_EXPECTED_DIGEST_MISMATCH", "authenticated drain archive does not match the expected bytes")
    if format == "native-session-archive-proof" and result["facts"]["proof_sha256"] != result["artifact_sha256"]:
        raise VerifierError("PROTOCOL_INVALID", "archive proof facts do not match the supplied bytes")
    if format in ("native-session-cold-archive", "native-session-archive-proof"):
        if (expected_archive_root_sha256 is not None
                and result["facts"]["merkle_root_sha256"] != expected_archive_root_sha256):
            raise VerifierError("EXPECTED_ARCHIVE_ROOT_MISMATCH", "authenticated native archive does not match the expected root")
    if expected_manifest_sha256 is not None:
        source = result["facts"]["source"] if format == "publisher-source-trust" else result["facts"]
        if (source["manifest_sha256"] != expected_manifest_sha256
                or (expected_source_artifact_sha256 is not None and source["artifact_sha256"] != expected_source_artifact_sha256)
                or (expected_graph_input_hash is not None and source["capsule"]["graph_input_hash"] != expected_graph_input_hash)):
            raise VerifierError("EXPECTED_IDENTITY_MISMATCH", "authenticated publisher source does not match the expected identity")
    if expected_session_nonce is not None:
        admission = (result["facts"]["matched_session"]
                     if format in ("native-session-cold-archive", "native-session-archive-proof") else result["facts"])
        if admission["session_nonce"] != expected_session_nonce or admission["admission_sha256"] != expected_admission_sha256:
            raise VerifierError("EXPECTED_NATIVE_IDENTITY_MISMATCH", "authenticated native-session evidence does not match the expected admission")
    if expected_resolution_hash is not None and result["facts"]["canonical_hash"] != expected_resolution_hash:
        raise VerifierError("EXPECTED_RESOLUTION_IDENTITY_MISMATCH", "authenticated resolution receipt does not match the expected decision")
    if expected_input_commitment is not None and result["facts"]["input_commitment_hash"] != expected_input_commitment:
        raise VerifierError("VEF_COMMITMENT_MISMATCH", "authenticated VEF window does not match the expected input")
    return result
