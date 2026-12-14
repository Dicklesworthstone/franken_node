//! Native-capture inspection without linking the engine or executing its input.
//!
//! Called only after the enclosing incident bundle passes the auditor-supplied
//! Ed25519 anchor and replay-structure checks. Raw JSON is signed as a string:
//! outer duplicate-key checks cannot see duplicate members inside that string.
//! This module checks its own envelope/digest, embedded source-capsule byte
//! integrity, completion witness linkage, terminal declaration and recorded trace structure, not
//! graph resolution, IR correctness, event values, provider outcomes, cleanup
//! certification or replayability.
//! Frozen captures also bind the package's portable entry identity and active
//! conditions to its capsule and require a retained UTF-8 entry. JavaScript
//! entry bytes must match their exact hashbang preparation; TypeScript
//! preparation and graph reconstruction still require native replay.
//! Run references and terminal events must agree with the capture when present.
//! These are consistency checks on signed assertions, not independent signature
//! verification of an original run receipt that the bundle does not contain.

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{IncidentBundleError, UnambiguousJson, ct_str_eq};

#[path = "incident_module_capsule.rs"]
pub(crate) mod module_capsule;

const CAPTURE_SCHEMA: &str = "franken-node/native-replay-capture/v3";
const SCOPED_CAPTURE_SCHEMA: &str = "franken-node/native-replay-capture/v4";
const MAX_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
const MAX_PROCESS_PREPARATION_ENTRIES: usize = 4096;
const MAX_PROCESS_PREPARATION_BYTES: usize = MAX_PAYLOAD_BYTES / 2;
// Engine-independent v3 wire contract. Product integration tests exercise these
// values against actual native captures; inspection never executes the guest.
const MAX_NATIVE_CONSOLE_BYTES: u64 = 8 * 1024 * 1024;
const DEFAULT_NATIVE_CONSOLE_ENTRIES: [u64; 2] = [100_000, 1_000_000];
const MAX_DENIED_CAPABILITY_BYTES: usize = 256;
// (heap objects, estimated live bytes), paired by execution profile. Mixing
// the deterministic object ceiling with the throughput byte ceiling is invalid.
const DEFAULT_NATIVE_MEMORY_LIMITS: [(u32, u64); 2] =
    [(100_000, 67_108_864), (1_000_000, 536_870_912)];
const ENVELOPE_FIELDS: &[&str] = &["schema_version", "payload_json", "payload_sha256"];
const PAYLOAD_FIELDS: &[&str] = &[
    "package",
    "orchestrator",
    "runtime",
    "ambient_authority",
    "host_io_exception_provenance",
    "process_argv",
    "host_effect_transcript",
    "expected",
];
const COMPLETED_FIELDS: &[&str] = &[
    "terminal_state",
    "trace_id",
    "ir4_witness",
    "execution_value",
    "instructions_executed",
    "console_output",
    "nondeterminism_trace",
    "lane",
    "decisions",
];
const EXCEPTION_FIELDS: &[&str] = &[
    "terminal_state",
    "trace_id",
    "exception_value",
    "console_output",
];
const ENGINE_FAILURE_FIELDS: &[&str] = &[
    "terminal_state",
    "trace_id",
    "reason",
    "diagnostic",
    "console_output",
];
const FAILURE_CONTEXT_FIELDS: &[&str] = &[
    "ir3_hash",
    "instructions_executed",
    "dropped_console_entries",
    "randomness_transcript",
    "imported_module_hashes",
];
const MAX_IMPORTED_MODULE_HASHES: usize = 1024;
const MAX_IMPORTED_MODULE_PATH_BYTES: usize = 4096;
const EMPTY_DETERMINISTIC_WITNESS_DIGEST: u64 = 0xcbf2_9ce4_8422_2325;

type Result<T> = std::result::Result<T, IncidentBundleError>;

/// The producer's authenticated terminal declaration, not an executed result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapturedNativeTerminalState {
    Completed,
    UncaughtException,
    EngineFailure,
}

impl CapturedNativeTerminalState {
    fn is_failure(self) -> bool {
        match self {
            Self::Completed => false,
            Self::UncaughtException | Self::EngineFailure => true,
        }
    }
}

/// Metadata derived from a capture carried by an authenticated incident bundle.
/// No source, arguments, environment values or diagnostics are returned. A
/// successful inspection is NOT a claim of native-execution equivalence or a
/// substitute for `incident replay --execute` and its consumption checks.
/// Embedded module sources, when present, pass independent capsule framing,
/// digest and byte-integrity checks; graph resolution is not re-executed here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedNativeCaptureMetadata {
    pub payload_sha256: String,
    pub payload_bytes: usize,
    pub captured_terminal_state: CapturedNativeTerminalState,
    /// Count of recorded host-I/O exchanges; their semantic results are not
    /// verified here, and process effects are not included in this count.
    pub host_io_exchange_count: usize,
}

fn invalid(field: &str, reason: &'static str) -> IncidentBundleError {
    // All callers supply a fixed field path, never a private captured value.
    IncidentBundleError::Structure {
        path: format!("$.initial_state_snapshot.native_replay{field}"),
        reason,
    }
}

fn object<'a>(value: &'a Value, field: &str) -> Result<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| invalid(field, "expected object"))
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value
        .as_str()
        .ok_or_else(|| invalid(field, "expected string"))
}

fn array<'a>(value: &'a Value, field: &str) -> Result<&'a [Value]> {
    value
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(field, "expected array"))
}

fn exact<'a>(
    value: &'a Value,
    field: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'a Map<String, Value>> {
    let map = object(value, field)?;
    if required.iter().any(|key| !map.contains_key(*key))
        || map
            .keys()
            .any(|key| !required.contains(&key.as_str()) && !optional.contains(&key.as_str()))
    {
        return Err(invalid(field, "missing or unknown native capture field"));
    }
    Ok(map)
}

fn nonblank<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    let value = text(value, field)?;
    if value.trim().is_empty() {
        return Err(invalid(field, "empty native capture identity"));
    }
    Ok(value)
}

fn canonical_scope_strings(value: &Value, max_len: usize) -> Result<Vec<&str>> {
    const FIELD: &str = ".payload.capability_ceiling";
    let values = array(value, FIELD)?;
    if values.len() > 1024 {
        return Err(invalid(FIELD, "publisher scope exceeds its entry bound"));
    }
    let mut strings = Vec::with_capacity(values.len());
    for value in values {
        let value = text(value, FIELD)?;
        if value.is_empty()
            || value.len() > max_len
            || value.chars().any(char::is_control)
            || strings.last().is_some_and(|previous| *previous >= value)
        {
            return Err(invalid(
                FIELD,
                "publisher scope must be bounded, unique and sorted",
            ));
        }
        strings.push(value);
    }
    Ok(strings)
}

/// Inspect the historical ceiling authenticated by the containing statement.
/// This does not grant authority or claim that its predicates were enforced;
/// native replay re-derives the provider decisions against the exact I/O tape.
fn capability_ceiling(value: &Value) -> Result<()> {
    const FIELD: &str = ".payload.capability_ceiling";
    const CAPABILITIES: &[&str] = &[
        "builtin",
        "console",
        "env_read",
        "fs_read",
        "fs_write",
        "heap_allocate",
        "module_load",
        "network_egress",
        "process_spawn",
        "random_read",
        "timer",
        "vm_dispatch",
    ];
    let ceiling = exact(
        value,
        FIELD,
        &[
            "contract_id",
            "allowed_capabilities",
            "max_calls_per_epoch",
            "capability_scopes",
            "path_prefixes",
            "host_ports",
            "env_keys",
            "module_scope_prefix",
        ],
        &[],
    )?;
    if nonblank(&ceiling["contract_id"], FIELD)?.len() > 4096 {
        return Err(invalid(
            FIELD,
            "publisher contract identity exceeds its bound",
        ));
    }
    let capabilities = canonical_scope_strings(&ceiling["allowed_capabilities"], 64)?;
    if capabilities
        .iter()
        .any(|capability| !CAPABILITIES.contains(capability))
    {
        return Err(invalid(FIELD, "unsupported publisher capability"));
    }
    for (capability, quota) in object(&ceiling["max_calls_per_epoch"], FIELD)? {
        if !capabilities.contains(&capability.as_str()) || quota.as_u64().is_none() {
            return Err(invalid(
                FIELD,
                "publisher quota is not bound to a declared capability",
            ));
        }
    }
    for (capability, scope) in object(&ceiling["capability_scopes"], FIELD)? {
        if !capabilities.contains(&capability.as_str()) || nonblank(scope, FIELD)?.len() > 4096 {
            return Err(invalid(
                FIELD,
                "publisher scope is not bound to a declared capability",
            ));
        }
    }
    for (name, maximum) in [
        ("path_prefixes", 4096),
        ("host_ports", 256),
        ("env_keys", 128),
    ] {
        if !ceiling[name].is_null() {
            canonical_scope_strings(&ceiling[name], maximum)?;
        }
    }
    if !ceiling["module_scope_prefix"].is_null()
        && text(&ceiling["module_scope_prefix"], FIELD)?.len() > 4096
    {
        return Err(invalid(FIELD, "publisher module scope exceeds its bound"));
    }
    Ok(())
}

fn console_budget_reason(payload: &Value, reason: &Value) -> Result<()> {
    exact(
        reason,
        ".payload.expected.reason",
        &["kind", "entries", "max_entries", "bytes", "max_bytes"],
        &[],
    )?;
    let counter = |field: &str| {
        reason[field].as_u64().ok_or_else(|| {
            invalid(
                ".payload.expected.reason",
                "console counters must be unsigned integers",
            )
        })
    };
    let entries = counter("entries")?;
    let max_entries = counter("max_entries")?;
    let bytes = counter("bytes")?;
    let max_bytes = counter("max_bytes")?;
    let runtime = object(&payload["runtime"], ".payload.runtime")?;
    // Omitted execution settings use RuntimeConfig's defaults. A present null
    // or nonobject execution value cannot deserialize as native configuration.
    let execution = runtime
        .get("execution")
        .map(|value| object(value, ".payload.runtime.execution"))
        .transpose()?;
    let configured_entries = execution.and_then(|value| value.get("max_console_entries"));
    let bound_entries = match configured_entries {
        None | Some(Value::Null) => DEFAULT_NATIVE_CONSOLE_ENTRIES.contains(&max_entries),
        Some(value) => value.as_u64() == Some(max_entries),
    };
    if !bound_entries || max_bytes != MAX_NATIVE_CONSOLE_BYTES {
        return Err(invalid(
            ".payload.expected.reason",
            "console limits are not bound to captured runtime settings",
        ));
    }
    if entries <= max_entries && bytes <= max_bytes {
        return Err(invalid(
            ".payload.expected.reason",
            "console counters do not exceed either captured limit",
        ));
    }
    // Timer/count labels also consume console budgets without emitting entries.
    // Do not invent a relationship between attempted counts and retained output.
    Ok(())
}

fn memory_budget_reason(payload: &Value, reason: &Value, diagnostic: &str) -> Result<()> {
    const FIELD: &str = ".payload.expected.reason";
    exact(
        reason,
        FIELD,
        &[
            "kind",
            "requested_bytes",
            "max_bytes",
            "requested_heap_objects",
            "max_heap_objects",
        ],
        &[],
    )?;
    let counter = |field: &str| {
        reason[field]
            .as_u64()
            .ok_or_else(|| invalid(FIELD, "memory counters must be unsigned integers"))
    };
    let requested_bytes = counter("requested_bytes")?;
    let max_bytes = counter("max_bytes")?;
    let requested_heap_objects = u32::try_from(counter("requested_heap_objects")?)
        .map_err(|_| invalid(FIELD, "heap object counters must fit u32"))?;
    let max_heap_objects = u32::try_from(counter("max_heap_objects")?)
        .map_err(|_| invalid(FIELD, "heap object counters must fit u32"))?;
    if max_bytes == 0 || max_heap_objects == 0 {
        return Err(invalid(FIELD, "memory limits must be nonzero"));
    }
    if payload["expected"].get("failure_context").is_none() {
        return Err(invalid(
            ".payload.expected.failure_context",
            "memory budget stops require a sealed failure context",
        ));
    }
    let runtime = object(&payload["runtime"], ".payload.runtime")?;
    let execution = runtime
        .get("execution")
        .map(|value| object(value, ".payload.runtime.execution"))
        .transpose()?;
    let configured = |field: &str| match execution.and_then(|value| value.get(field)) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .filter(|value| *value > 0)
            .map(Some)
            .ok_or_else(|| {
                invalid(
                    ".payload.runtime.execution",
                    "configured memory limits must be positive unsigned integers",
                )
            }),
    };
    let configured_objects = configured("max_heap_objects")?
        .map(u32::try_from)
        .transpose()
        .map_err(|_| {
            invalid(
                ".payload.runtime.execution.max_heap_objects",
                "configured heap object limit must fit u32",
            )
        })?;
    let configured_bytes = configured("max_total_memory_bytes")?;
    if !DEFAULT_NATIVE_MEMORY_LIMITS
        .iter()
        .any(|&(objects, bytes)| {
            max_heap_objects == configured_objects.unwrap_or(objects)
                && max_bytes == configured_bytes.unwrap_or(bytes)
        })
    {
        return Err(invalid(
            FIELD,
            "memory limits are not bound to one captured execution profile",
        ));
    }
    // The engine reserves u64::MAX requested bytes as an accounting-overflow
    // sentinel. It refuses that request even when the configured limit is MAX.
    if requested_bytes != u64::MAX
        && requested_bytes <= max_bytes
        && requested_heap_objects <= max_heap_objects
    {
        return Err(invalid(
            FIELD,
            "memory counters do not exceed either captured limit",
        ));
    }
    if diagnostic
        != format!(
            "memory budget exceeded: requested {requested_heap_objects} heap objects / {requested_bytes} bytes, limits {max_heap_objects} heap objects / {max_bytes} bytes"
        )
    {
        return Err(invalid(
            ".payload.expected.diagnostic",
            "diagnostic must match the exact typed memory budget stop",
        ));
    }
    Ok(())
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Inspect the public NondeterminismTrace wire contract independently of the
/// engine. A valid signature authenticates a recorded stream; it cannot make a
/// missing finalization, impossible sequence or malformed byte payload valid.
/// Nonempty deterministic witnesses are opaque commitments: their digest and
/// every recorded event value still require actual execution to reproduce.
fn validate_nondeterminism_trace(value: &Value, field: &str) -> Result<()> {
    let trace = exact(
        value,
        field,
        &[
            "session_id",
            "events",
            "next_sequence",
            "capture_started_vts",
            "capture_ended_vts",
        ],
        &["deterministic_witness"],
    )?;
    text(&trace["session_id"], field)?;
    let unsigned = |value: &Value| {
        value
            .as_u64()
            .ok_or_else(|| invalid(field, "trace counters must be unsigned integers"))
    };
    let events = array(&trace["events"], field)?;
    let next_sequence = unsigned(&trace["next_sequence"])?;
    let start = unsigned(&trace["capture_started_vts"])?;
    // A missing or null finalization is an unfinished recording, including for
    // an interpreter failure prefix. It must not pass finalized trace checks.
    let end = unsigned(&trace["capture_ended_vts"])?;
    if end < start || next_sequence != events.len() as u64 {
        return Err(invalid(
            field,
            "trace finalization bounds or event counter are inconsistent",
        ));
    }
    // The witness was added after the original trace format. Its absence means
    // the initial empty witness, while a present object must be fully typed.
    if let Some(witness) = trace.get("deterministic_witness") {
        let witness = exact(witness, field, &["event_count", "digest"], &[])?;
        let count = unsigned(&witness["event_count"])?;
        let digest = unsigned(&witness["digest"])?;
        if count == 0 && digest != EMPTY_DETERMINISTIC_WITNESS_DIGEST {
            return Err(invalid(
                field,
                "empty deterministic witness does not have its initial digest",
            ));
        }
    }
    let mut previous_timestamp = start;
    for (position, event) in events.iter().enumerate() {
        let event = exact(
            event,
            field,
            &["sequence", "source", "value", "virtual_ts", "component"],
            &[],
        )?;
        let sequence = unsigned(&event["sequence"])?;
        let timestamp = unsigned(&event["virtual_ts"])?;
        if sequence != position as u64 || timestamp < previous_timestamp || timestamp > end {
            return Err(invalid(
                field,
                "trace events must be contiguous and timestamp-ordered within the capture window",
            ));
        }
        previous_timestamp = timestamp;
        // Serde's public enum encoding uses variant names, not the lowercase
        // diagnostic labels returned by the engine's as_str helper.
        if !matches!(
            text(&event["source"], field)?,
            "LaneSelectionRandom"
                | "TimerRead"
                | "ExternalApiResponse"
                | "ThreadSchedule"
                | "ResourceCheck"
                | "UserInteractionTiming"
                | "FloatingPointResult"
                | "ArrayCacheInvalidation"
                | "SecurityViolation"
                | "PropertyResolution"
                | "StackLimitEnforcement"
        ) {
            return Err(invalid(field, "unsupported nondeterminism source"));
        }
        text(&event["component"], field)?;
        for byte in array(&event["value"], field)? {
            if !byte.as_u64().is_some_and(|byte| byte <= u8::MAX.into()) {
                return Err(invalid(field, "trace event payload must contain bytes"));
            }
        }
    }
    Ok(())
}

fn validate_failure_context(value: &Value) -> Result<()> {
    const FIELD: &str = ".payload.expected.failure_context";
    let context = exact(value, FIELD, FAILURE_CONTEXT_FIELDS, &[])?;
    let ir3_hash = text(
        &context["ir3_hash"],
        ".payload.expected.failure_context.ir3_hash",
    )?;
    if !is_lower_hex_sha256(ir3_hash) {
        return Err(invalid(
            ".payload.expected.failure_context.ir3_hash",
            "expected 64-character lowercase hex digest",
        ));
    }
    if context["instructions_executed"].as_u64().is_none() {
        return Err(invalid(
            ".payload.expected.failure_context.instructions_executed",
            "expected unsigned integer",
        ));
    }
    if context["dropped_console_entries"].as_u64().is_none() {
        return Err(invalid(
            ".payload.expected.failure_context.dropped_console_entries",
            "expected unsigned integer",
        ));
    }
    validate_nondeterminism_trace(
        &context["randomness_transcript"],
        ".payload.expected.failure_context.randomness_transcript",
    )?;
    let imported = object(
        &context["imported_module_hashes"],
        ".payload.expected.failure_context.imported_module_hashes",
    )?;
    if imported.len() > MAX_IMPORTED_MODULE_HASHES {
        return Err(invalid(
            ".payload.expected.failure_context.imported_module_hashes",
            "imported module hash table exceeds its entry bound",
        ));
    }
    for (path, digest) in imported {
        if path.is_empty()
            || path.len() > MAX_IMPORTED_MODULE_PATH_BYTES
            || path.chars().any(char::is_control)
        {
            return Err(invalid(
                ".payload.expected.failure_context.imported_module_hashes",
                "imported module path must be non-empty, bounded, and control-free",
            ));
        }
        let digest = text(
            digest,
            ".payload.expected.failure_context.imported_module_hashes",
        )?;
        if !is_lower_hex_sha256(digest) {
            return Err(invalid(
                ".payload.expected.failure_context.imported_module_hashes",
                "imported module digest must be 64-character lowercase hex",
            ));
        }
    }
    Ok(())
}

fn capability_denial_reason(expected: &Value, diagnostic: &str) -> Result<()> {
    let reason = &expected["reason"];
    exact(
        reason,
        ".payload.expected.reason",
        &["kind", "capability"],
        &[],
    )?;
    let capability = text(&reason["capability"], ".payload.expected.reason.capability")?;
    if capability.is_empty()
        || capability.len() > MAX_DENIED_CAPABILITY_BYTES
        || capability
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(invalid(
            ".payload.expected.reason.capability",
            "denied capability must be bounded and contain no whitespace or controls",
        ));
    }
    if diagnostic != format!("capability denied: {capability}") {
        return Err(invalid(
            ".payload.expected.diagnostic",
            "diagnostic must match the exact typed capability denial",
        ));
    }

    // Frozen v3 contract for historical captures without a sealed failure
    // context. Do not treat dispatcher prefixes as authority names: arbitrary
    // guest hostcalls and runtime policy stops can have identical denied tags.
    // The suffix of a tag never establishes which security policy rejected it.
    let historical_authority = matches!(
        capability,
        "vm_dispatch"
            | "gc_invoke"
            | "ir_lowering"
            | "policy_read"
            | "policy_write"
            | "evidence_emit"
            | "decision_invoke"
            | "network_egress"
            | "lease_management"
            | "idempotency_derive"
            | "extension_lifecycle"
            | "heap_allocate"
            | "env_read"
            | "process_spawn"
            | "fs_read"
            | "fs_write"
            | "module_load"
            | "console"
            | "timer"
            | "builtin"
            | "declassify"
            | "random_read"
            | "module:require"
            | "module:import"
            | "module.import"
            | "module:dynamic_import"
            | "fs"
            | "fs.read"
            | "fs:read"
            | "fs:read:promise"
            | "fs.write"
            | "fs:write"
            | "env.read"
            | "env.has"
            | "env:read"
            | "env:has"
            | "network"
            | "net"
            | "net.write"
            | "network.write"
            | "net.send"
            | "net.connect"
            | "net:connect"
            | "net.fetch"
            | "net:fetch"
            | "net.request"
            | "net:request"
            | "net.outbound"
            | "net:outbound"
            | "net:client_request"
            | "telemetry.emit"
            | "evidence.emit"
            | "timer.set"
            | "random.read"
            | "process.spawn"
    );
    if !historical_authority && expected.get("failure_context").is_none() {
        return Err(invalid(
            ".payload.expected.failure_context",
            "noncanonical denied tags require a sealed failure context",
        ));
    }
    Ok(())
}

// Both IR3 hashes are commitments from the recorder. Verify their linkage
// and the IR4 wire records without recompiling or executing any guest code.
fn validate_completed_witness(payload: &Value) -> Result<()> {
    const FIELD: &str = ".payload.expected.ir4_witness";
    let expected = &payload["expected"];
    let witness = &expected["ir4_witness"];
    let header = &witness["header"];
    let hash = &witness["executed_ir3_hash"];
    let byte_digest = |value: &Value| {
        value.as_array().is_some_and(|bytes| {
            bytes.len() == 32
                && bytes
                    .iter()
                    .all(|byte| byte.as_u64().is_some_and(|n| n <= 255))
        })
    };
    let u32_field = |value: &Value| value.as_u64().is_some_and(|n| u32::try_from(n).is_ok());

    if header["level"] != "Ir4"
        || !["major", "minor", "patch"]
            .iter()
            .all(|name| u32_field(&header["schema_version"][*name]))
        || !header["source_label"].is_string()
        || !byte_digest(hash)
        || &header["source_hash"] != hash
        || witness["outcome"] != "Completed"
        || witness["instructions_executed"].as_u64().is_none()
        || witness["instructions_executed"] != expected["instructions_executed"]
        || witness["duration_ticks"].as_u64().is_none()
        || !array(&witness["active_specialization_ids"], FIELD)?
            .iter()
            .all(Value::is_string)
    {
        return Err(invalid(
            FIELD,
            "invalid completed witness header, outcome or counters",
        ));
    }
    let mut previous = None;
    for event in array(&witness["events"], FIELD)? {
        let sequence = event["seq"]
            .as_u64()
            .ok_or_else(|| invalid(FIELD, "invalid witness event sequence"))?;
        if previous.is_some_and(|last| last >= sequence)
            || !u32_field(&event["instruction_index"])
            || !byte_digest(&event["payload_hash"])
            || event["timestamp_tick"].as_u64().is_none()
            || !matches!(
                event["kind"].as_str(),
                Some(
                    "HostcallDispatched"
                        | "CapabilityChecked"
                        | "ExceptionRaised"
                        | "GcTriggered"
                        | "ExecutionCompleted"
                        | "FlowLabelChecked"
                        | "DeclassificationRequested"
                        | "ContainmentAction"
                )
            )
        {
            return Err(invalid(FIELD, "invalid or unordered witness event"));
        }
        previous = Some(sequence);
    }
    for decision in array(&witness["hostcall_decisions"], FIELD)? {
        let tag = text(&decision["capability"], FIELD)?;
        if decision["seq"].as_u64().is_none()
            || !decision["allowed"].is_boolean()
            || !u32_field(&decision["instruction_index"])
        {
            return Err(invalid(FIELD, "invalid witness hostcall decision"));
        }
        if payload.get("module_sources").is_none()
            && matches!(
                tag,
                "module_load"
                    | "module:require"
                    | "module:import"
                    | "module.import"
                    | "module:dynamic_import"
            )
        {
            return Err(invalid(
                FIELD,
                "module hostcall requires captured module sources",
            ));
        }
    }
    Ok(())
}

fn terminal(payload: &Value) -> Result<CapturedNativeTerminalState> {
    let expected = &payload["expected"];
    object(expected, ".payload.expected")?;
    let state = match text(
        &expected["terminal_state"],
        ".payload.expected.terminal_state",
    )? {
        "completed" => {
            exact(
                expected,
                ".payload.expected",
                COMPLETED_FIELDS,
                &["exit_code"],
            )?;
            validate_completed_witness(payload)?;
            validate_nondeterminism_trace(
                &expected["nondeterminism_trace"],
                ".payload.expected.nondeterminism_trace",
            )?;
            text(
                &expected["execution_value"],
                ".payload.expected.execution_value",
            )?;
            text(&expected["lane"], ".payload.expected.lane")?;
            if let Some(exit) = expected.get("exit_code")
                && !exit.is_null()
                && !exit
                    .as_i64()
                    .is_some_and(|code| i32::try_from(code).is_ok())
            {
                return Err(invalid(
                    ".payload.expected.exit_code",
                    "expected null or i32 exit code",
                ));
            }
            CapturedNativeTerminalState::Completed
        }
        "uncaught_exception" => {
            exact(
                expected,
                ".payload.expected",
                EXCEPTION_FIELDS,
                &["failure_context"],
            )?;
            // Throwing an empty string is a legitimate guest exception.
            text(
                &expected["exception_value"],
                ".payload.expected.exception_value",
            )?;
            if let Some(context) = expected.get("failure_context") {
                validate_failure_context(context)?;
            }
            CapturedNativeTerminalState::UncaughtException
        }
        "engine_failure" => {
            exact(
                expected,
                ".payload.expected",
                ENGINE_FAILURE_FIELDS,
                &["failure_context"],
            )?;
            let diagnostic = text(&expected["diagnostic"], ".payload.expected.diagnostic")?;
            if diagnostic.is_empty() || diagnostic.len() > 4096 {
                return Err(invalid(
                    ".payload.expected.diagnostic",
                    "expected bounded native diagnostic",
                ));
            }
            if let Some(context) = expected.get("failure_context") {
                validate_failure_context(context)?;
            }
            let reason = &expected["reason"];
            object(reason, ".payload.expected.reason")?;
            match text(&reason["kind"], ".payload.expected.reason.kind")? {
                "capability_denied" => {
                    capability_denial_reason(expected, diagnostic)?;
                }
                "instruction_budget_exhausted" => {
                    exact(reason, ".payload.expected.reason", &["kind", "budget"], &[])?;
                    let budget = reason["budget"].as_u64().ok_or_else(|| {
                        invalid(
                            ".payload.expected.reason.budget",
                            "expected unsigned integer",
                        )
                    })?;
                    let execution = &payload["runtime"]["execution"];
                    if execution["deterministic_budget"].as_u64() != Some(budget)
                        && execution["throughput_budget"].as_u64() != Some(budget)
                    {
                        return Err(invalid(
                            ".payload.expected.reason.budget",
                            "instruction limit is not bound to captured runtime settings",
                        ));
                    }
                }
                "console_budget_exceeded" => console_budget_reason(payload, reason)?,
                "memory_budget_exceeded" => memory_budget_reason(payload, reason, diagnostic)?,
                _ => {
                    return Err(invalid(
                        ".payload.expected.reason.kind",
                        "unsupported native stopping reason",
                    ));
                }
            }
            CapturedNativeTerminalState::EngineFailure
        }
        _ => {
            return Err(invalid(
                ".payload.expected.terminal_state",
                "unsupported native terminal state",
            ));
        }
    };
    nonblank(&expected["trace_id"], ".payload.expected.trace_id")?;
    for entry in array(
        &expected["console_output"],
        ".payload.expected.console_output",
    )? {
        object(entry, ".payload.expected.console_output[]")?;
        text(
            &entry["message"],
            ".payload.expected.console_output[].message",
        )?;
    }
    Ok(state)
}

fn run_context(initial: &Value) -> Result<Option<(&str, &str)>> {
    if initial.get("run_receipt_id").is_none() && initial.get("run_receipt_hash").is_none() {
        return Ok(None);
    }
    let id = nonblank(&initial["run_receipt_id"], ".binding.run_receipt_id")?;
    let hash = nonblank(&initial["run_receipt_hash"], ".binding.run_receipt_hash")?;
    Ok(Some((id, hash)))
}

fn run_failure(initial: &Value) -> Result<Option<&str>> {
    initial
        .get("execution_failure")
        .map(|value| nonblank(value, ".binding.execution_failure"))
        .transpose()
}

fn bind_run_context(
    initial: &Value,
    payload: &Value,
    state: CapturedNativeTerminalState,
) -> Result<()> {
    let context = run_context(initial)?;
    let failure = run_failure(initial)?;
    // Operator-authored captures need not claim a run receipt. Once a run is
    // named, however, its failure marker and the native declaration must agree.
    // A completed process can have a nonzero exit code: never infer failure
    // from exit_code, stderr, or text resembling an engine diagnostic.
    if (context.is_some() && state.is_failure() != failure.is_some())
        || (failure.is_some() && !state.is_failure())
    {
        return Err(invalid(
            ".binding.execution_failure",
            "run context disagrees with captured terminal state",
        ));
    }
    if let Some(trace) = initial.get("trace_id")
        && nonblank(trace, ".binding.trace_id")?
            != payload["expected"]["trace_id"].as_str().unwrap_or_default()
    {
        return Err(invalid(
            ".binding.trace_id",
            "run context names a different execution trace",
        ));
    }
    Ok(())
}

pub(super) fn verify_terminal_events(
    initial: &Value,
    timeline: &[Value],
    capture: Option<&VerifiedNativeCaptureMetadata>,
) -> Result<()> {
    let mut terminals = 0_usize;
    for event in timeline {
        let payload = &event["payload"];
        for (field, failed) in [
            ("native_execution_completed", false),
            ("native_execution_failed", true),
        ] {
            let Some(marker) = payload.get(field) else {
                continue;
            };
            terminals += 1;
            if terminals > 1 {
                return Err(invalid(
                    ".binding.terminal_event",
                    "multiple native terminal events",
                ));
            }
            let capture = capture.ok_or_else(|| {
                invalid(
                    ".binding.terminal_event",
                    "native terminal event has no capture",
                )
            })?;
            let (id, hash) = run_context(initial)?.ok_or_else(|| {
                invalid(
                    ".binding.terminal_event",
                    "native terminal event has no run context",
                )
            })?;
            let fields: &[&str] = if failed {
                &[
                    "run_receipt_id",
                    "run_receipt_hash",
                    "payload_sha256",
                    "execution_failure",
                ]
            } else {
                &["run_receipt_id", "run_receipt_hash", "payload_sha256"]
            };
            let marker = exact(marker, ".binding.terminal_event", fields, &[])?;
            if event["event_type"].as_str() != Some("state_change")
                || failed != capture.captured_terminal_state.is_failure()
                || text(
                    &marker["run_receipt_id"],
                    ".binding.terminal_event.run_receipt_id",
                )? != id
                || !ct_str_eq(
                    text(
                        &marker["run_receipt_hash"],
                        ".binding.terminal_event.run_receipt_hash",
                    )?,
                    hash,
                )
                || !ct_str_eq(
                    text(
                        &marker["payload_sha256"],
                        ".binding.terminal_event.payload_sha256",
                    )?,
                    &capture.payload_sha256,
                )
            {
                return Err(invalid(
                    ".binding.terminal_event",
                    "terminal event disagrees with captured run",
                ));
            }
            if failed
                && Some(text(
                    &marker["execution_failure"],
                    ".binding.terminal_event.execution_failure",
                )?) != run_failure(initial)?
            {
                return Err(invalid(
                    ".binding.terminal_event.execution_failure",
                    "terminal event reports a different run failure",
                ));
            }
        }
    }
    if capture.is_some()
        && run_context(initial)?.is_some()
        && let Some(count) = initial.get("effect_count")
    {
        let count = count
            .as_u64()
            .ok_or_else(|| invalid(".binding.effect_count", "expected unsigned effect count"))?;
        // The product represents a run with no host effects using one
        // state event. It must not silently vanish or become a fake effect.
        if count == 0 && terminals != 1 {
            return Err(invalid(
                ".binding.terminal_event",
                "zero-effect run requires one native terminal event",
            ));
        }
    }
    Ok(())
}

fn recorded_outcome<'a>(value: &'a Value, field: &str) -> Result<&'a Map<String, Value>> {
    let outcome = object(value, field)?;
    if outcome.len() != 1 || !(outcome.contains_key("Ok") || outcome.contains_key("Err")) {
        return Err(invalid(field, "expected one result outcome"));
    }
    Ok(outcome)
}

// Inspect the v3/v4 wire records without linking the engine or invoking a
// provider. The process journal interleaves both families. Its host-I/O
// subsequence must be exactly the tape stored separately by the recorder.
fn verify_process_capture(payload: &Value, host_io: &[Value]) -> Result<()> {
    const FIELD: &str = ".payload.process";
    let has_authority = array(
        &payload["package"]["capabilities"],
        ".payload.package.capabilities",
    )?
    .iter()
    .any(|cap| matches!(cap.as_str(), Some("process_spawn" | "process.spawn")));
    let process = payload.get("process").filter(|value| !value.is_null());
    if has_authority != process.is_some() {
        return Err(invalid(
            FIELD,
            "process authority and its capture must be present together",
        ));
    }
    let Some(process) = process else {
        return Ok(());
    };
    let process = exact(process, FIELD, &["preparation", "journal"], &[])?;
    let entries = array(&process["preparation"], FIELD)?;
    if entries.len() > MAX_PROCESS_PREPARATION_ENTRIES {
        return Err(invalid(
            FIELD,
            "process preparation exceeds its entry bound",
        ));
    }
    let mut seen = std::collections::HashSet::with_capacity(entries.len());
    let mut encoded_bytes = 0;
    for entry in entries {
        let record = exact(entry, FIELD, &["kind", "request", "outcome"], &[])?;
        let kind = text(&record["kind"], FIELD)?;
        let request = &record["request"];
        process_operation(request)?;
        if !seen.insert((kind, request)) {
            return Err(invalid(FIELD, "repeated process preparation request"));
        }
        let outcome = recorded_outcome(&record["outcome"], FIELD)?;
        match (kind, outcome.get("Ok")) {
            ("preflight", Some(Value::Null)) | ("preflight" | "prepare", None) => {}
            ("prepare", Some(prepared)) => process_operation(prepared)?,
            _ => return Err(invalid(FIELD, "invalid process preparation")),
        }
        if let Some(error) = outcome.get("Err") {
            nonblank(&error["kind"], FIELD)?;
        }
        // The producer budgets the sum of compact record sizes, excluding the
        // enclosing array's punctuation. Key order cannot change these sizes.
        encoded_bytes += serde_json::to_vec(entry)
            .map_err(|_| invalid(FIELD, "cannot encode process preparation"))?
            .len();
        if encoded_bytes > MAX_PROCESS_PREPARATION_BYTES {
            return Err(invalid(FIELD, "process preparation exceeds its byte bound"));
        }
    }
    let mut exchanges = host_io.iter();
    for entry in array(&process["journal"], FIELD)? {
        let record = exact(entry, FIELD, &["effect_family", "request", "outcome"], &[])?;
        match record["effect_family"].as_str() {
            Some("host_io") => {
                let Some(pair) = exchanges.next().and_then(Value::as_array) else {
                    return Err(invalid(FIELD, "unmatched host I/O in process journal"));
                };
                if pair.first() != Some(&record["request"])
                    || pair.get(1) != Some(&record["outcome"])
                {
                    return Err(invalid(FIELD, "process journal disagrees with host I/O"));
                }
            }
            Some("process_spawn") => {
                process_operation(&record["request"])?;
                let outcome = recorded_outcome(&record["outcome"], FIELD)?;
                let observation = outcome.get("Ok").unwrap_or(&record["outcome"]["Err"]);
                nonblank(&observation["kind"], FIELD)?;
            }
            _ => return Err(invalid(FIELD, "unknown process journal effect family")),
        }
    }
    if exchanges.next().is_some() {
        return Err(invalid(FIELD, "process journal omits recorded host I/O"));
    }
    Ok(())
}

fn process_operation(request: &Value) -> Result<()> {
    match request["operation"].as_str() {
        Some("run" | "spawn" | "write_stdin" | "close_stdin" | "wait" | "kill" | "cleanup") => {
            Ok(())
        }
        _ => Err(invalid(
            ".payload.process",
            "unknown process request operation",
        )),
    }
}

/// Called only after the enclosing bundle and native capture have passed their
/// authority and structure checks. Reparse the exact authenticated payload,
/// never a source capsule supplied separately by the caller.
pub(super) fn verify_graph_report(
    initial: &Value,
    report_bytes: &[u8],
) -> Result<module_capsule::SourceGraphCommitment> {
    let raw = initial
        .get("native_replay")
        .and_then(|capture| capture.get("payload_json"))
        .and_then(Value::as_str)
        .ok_or(IncidentBundleError::SourceGraphMissing)?;
    let UnambiguousJson(payload) =
        serde_json::from_str(raw).map_err(|_| IncidentBundleError::SourceGraphInvalid)?;
    let sources = payload
        .get("module_sources")
        .ok_or(IncidentBundleError::SourceGraphMissing)?;
    let (capsule, recorded_graph_hash) = module_capsule::decode_sources(sources)
        .map_err(|_| IncidentBundleError::SourceGraphInvalid)?;
    let graph = module_capsule::inspect_graph_report(&capsule, report_bytes)
        .map_err(|_| IncidentBundleError::SourceGraphInvalid)?;
    if !ct_str_eq(&graph.graph_input_hash, recorded_graph_hash) {
        return Err(IncidentBundleError::SourceGraphInvalid);
    }
    Ok(graph)
}

pub(super) fn verify(initial: &Value) -> Result<Option<VerifiedNativeCaptureMetadata>> {
    let Some(capture) = initial.get("native_replay") else {
        return Ok(None);
    };
    let envelope = exact(capture, "", ENVELOPE_FIELDS, &[])?;
    let schema = text(&envelope["schema_version"], ".schema_version")?;
    if !matches!(schema, CAPTURE_SCHEMA | SCOPED_CAPTURE_SCHEMA) {
        return Err(invalid(
            ".schema_version",
            "unsupported native capture schema",
        ));
    }
    let raw = text(&envelope["payload_json"], ".payload_json")?;
    if raw.is_empty() || raw.len() > MAX_PAYLOAD_BYTES {
        return Err(invalid(
            ".payload_json",
            "native payload must contain 1..=4194304 bytes",
        ));
    }
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    if !ct_str_eq(
        text(&envelope["payload_sha256"], ".payload_sha256")?,
        &digest,
    ) {
        return Err(invalid(
            ".payload_sha256",
            "does not match the exact captured payload bytes",
        ));
    }
    // Do not canonicalize or regenerate raw: even whitespace is part of its
    // authenticated digest. The inner parser rejects ambiguity independently.
    let UnambiguousJson(payload) = serde_json::from_str(raw)
        .map_err(|_| invalid(".payload_json", "native payload must be unambiguous JSON"))?;
    exact(
        &payload,
        ".payload",
        PAYLOAD_FIELDS,
        &[
            "process",
            "module_sources",
            "clock_epoch_ms",
            "capability_ceiling",
        ],
    )?;
    match (schema, payload.get("capability_ceiling")) {
        (SCOPED_CAPTURE_SCHEMA, Some(ceiling)) => capability_ceiling(ceiling)?,
        (CAPTURE_SCHEMA, None) => {}
        _ => {
            return Err(invalid(
                ".payload.capability_ceiling",
                "publisher ceiling must be present only in the scoped native capture schema",
            ));
        }
    }
    if let Some(clock_epoch_ms) = payload.get("clock_epoch_ms")
        && clock_epoch_ms.as_i64().is_none()
    {
        return Err(invalid(
            ".payload.clock_epoch_ms",
            "expected signed integer clock epoch milliseconds",
        ));
    }
    for field in ["package", "orchestrator", "runtime"] {
        object(&payload[field], ".payload.settings")?;
    }
    if let Some(sources) = payload.get("module_sources") {
        module_capsule::verify_capture_binding(
            sources,
            &payload["package"],
            &payload["orchestrator"],
        )?;
    } else {
        nonblank(&payload["package"]["source"], ".payload.package.source")?;
    }
    nonblank(
        &payload["package"]["extension_id"],
        ".payload.package.extension_id",
    )?;
    for capability in array(
        &payload["package"]["capabilities"],
        ".payload.package.capabilities",
    )? {
        nonblank(capability, ".payload.package.capabilities[]")?;
    }
    for arg in array(&payload["process_argv"], ".payload.process_argv")? {
        text(arg, ".payload.process_argv[]")?;
    }
    match text(&payload["ambient_authority"], ".payload.ambient_authority")? {
        "deny_all" | "trusted_process_shape" => {}
        _ => {
            return Err(invalid(
                ".payload.ambient_authority",
                "unsupported captured ambient grant",
            ));
        }
    }
    text(
        &payload["host_io_exception_provenance"],
        ".payload.host_io_exception_provenance",
    )?;
    let exchanges = array(
        &payload["host_effect_transcript"],
        ".payload.host_effect_transcript",
    )?;
    for exchange in exchanges {
        let pair = array(exchange, ".payload.host_effect_transcript[]")?;
        if pair.len() != 2 {
            return Err(invalid(
                ".payload.host_effect_transcript[]",
                "expected request/outcome pair",
            ));
        }
        object(&pair[0], ".payload.host_effect_transcript[].request")?;
        recorded_outcome(&pair[1], ".payload.host_effect_transcript[].outcome")?;
    }
    verify_process_capture(&payload, exchanges)?;
    let captured_terminal_state = terminal(&payload)?;
    bind_run_context(initial, &payload, captured_terminal_state)?;
    Ok(Some(VerifiedNativeCaptureMetadata {
        payload_sha256: digest,
        payload_bytes: raw.len(),
        captured_terminal_state,
        host_io_exchange_count: exchanges.len(),
    }))
}

#[cfg(test)]
pub(in crate::incident_bundle) mod tests {
    use super::*;
    use serde_json::json;

    // Public wire shape written by the engine's NondeterminismTrace. These
    // fixtures describe recorded data, not an execution or an event oracle.
    fn empty_nondeterminism_trace() -> Value {
        json!({
            "session_id": "PRIVATE-TRACE-SENTINEL",
            "events": [],
            "next_sequence": 0,
            "capture_started_vts": 10,
            "capture_ended_vts": 12,
            "deterministic_witness": {"event_count": 0, "digest": 0xcbf2_9ce4_8422_2325_u64},
        })
    }

    fn nondeterminism_trace() -> Value {
        let mut trace = empty_nondeterminism_trace();
        trace["next_sequence"] = json!(2);
        trace["events"] = json!([
            {"sequence": 0, "source": "TimerRead", "value": [0, 255],
             "virtual_ts": 10, "component": "PRIVATE-COMPONENT-SENTINEL"},
            {"sequence": 1, "source": "LaneSelectionRandom", "value": [],
             "virtual_ts": 12, "component": "interpreter"},
        ]);
        trace
    }

    // Minimal metadata fixtures, not claims of valid engine IR or actual guest
    // execution. Engine settings, IR and transcript semantics still require
    // the product's native replay validator and re-execution.
    fn payload(state: &str) -> Value {
        let mut expected = json!({"terminal_state":state,"trace_id":"trace-1","console_output":[]});
        match state {
            "completed" => {
                // IR4 field from the pinned engine's perf_h2/run_output.golden.json
                // (ed33d8b563bba2a445cc12439ee3b7de960a87c9). The enclosing
                // synthetic incident is not a replay of that benchmark.
                let witness: Value = serde_json::from_str(include_str!(
                    "../tests/fixtures/native_completed_ir4.json"
                ))
                .unwrap();
                expected["instructions_executed"] = witness["instructions_executed"].clone();
                expected["ir4_witness"] = witness;
                expected["execution_value"] = json!("42");
                expected["nondeterminism_trace"] = empty_nondeterminism_trace();
                expected["lane"] = json!("deterministic");
                expected["exit_code"] = Value::Null;
                expected["decisions"] = Value::Null;
            }
            "uncaught_exception" => expected["exception_value"] = json!(""),
            "engine_failure" => {
                expected["reason"] = json!({"kind":"instruction_budget_exhausted","budget":100});
                expected["diagnostic"] = json!("instruction budget exhausted");
            }
            _ => {}
        }
        json!({
            "package":{"extension_id":"test","source":"throw '';","capabilities":["builtin"]},
            "orchestrator":{},"runtime":{"execution":{"deterministic_budget":100,"throughput_budget":200}},
            "ambient_authority":"deny_all","host_io_exception_provenance":"provider_internal",
            "process_argv":[],"host_effect_transcript":[],"expected":expected
        })
    }

    fn captured_raw(raw: String) -> Value {
        json!({"native_replay":{
            "schema_version":CAPTURE_SCHEMA,"payload_sha256":hex::encode(Sha256::digest(raw.as_bytes())),
            "payload_json":raw
        }})
    }

    fn captured(payload: &Value) -> Value {
        captured_raw(serde_json::to_string(payload).unwrap())
    }

    fn payload_with_trace(state: &str, trace: Value) -> Value {
        let mut value = payload(state);
        if state == "completed" {
            value["expected"]["nondeterminism_trace"] = trace;
        } else {
            value["expected"]["failure_context"] = json!({
                "ir3_hash": "a".repeat(64),
                "instructions_executed": 42,
                "dropped_console_entries": 0,
                "randomness_transcript": trace,
                "imported_module_hashes": {},
            });
        }
        value
    }

    #[test]
    fn process_capture_binds_authority_preparation_and_the_ordered_host_io_subsequence() {
        let mut value = payload("completed");
        value["package"]["capabilities"] = json!(["process_spawn", "fs_read"]);
        let request = json!({"operation":"cleanup","handle":"PRIVATE-HANDLE"});
        let process = json!({"effect_family":"process_spawn","request":request,
            "outcome":{"Ok":{"kind":"cleaned","was_present":false}}});
        let read = |path: &str| {
            json!({"effect_family":"host_io",
            "request":{"kind":"fs_read","path":path},"outcome":{"Ok":{"kind":"fs_read","bytes":[]}}})
        };
        let first = read("PRIVATE-FIRST");
        let second = read("PRIVATE-SECOND");
        value["host_effect_transcript"] = json!([
            [first["request"], first["outcome"]],
            [second["request"], second["outcome"]]
        ]);
        let preflight = json!({"kind":"preflight","request":request,"outcome":{"Ok":null}});
        let prepare = json!({"kind":"prepare","request":request,"outcome":{"Ok":request}});
        value["process"] =
            json!({"preparation":[preflight, prepare],"journal":[first,process,second]});
        assert_eq!(
            verify(&captured(&value))
                .unwrap()
                .unwrap()
                .host_io_exchange_count,
            2
        );
        let mut alias = value.clone();
        alias["package"]["capabilities"][0] = json!("process.spawn");
        assert!(verify(&captured(&alias)).is_ok());

        let reject = |value: &Value| {
            let error = verify(&captured(value)).unwrap_err();
            assert!(matches!(&error, IncidentBundleError::Structure {path, ..}
                if path == "$.initial_state_snapshot.native_replay.payload.process"));
            assert!(!format!("{error:?}").contains("PRIVATE-"));
        };
        for journal in [
            json!([second, process, first]),
            json!([first, process]),
            json!([first, process, second, second]),
            json!([first, {"effect_family":"unknown"}, second]),
        ] {
            let mut changed = value.clone();
            changed["process"]["journal"] = journal;
            reject(&changed);
        }
        let mut changed = value.clone();
        changed["process"]["journal"][0]["outcome"]["Ok"]["bytes"] = json!([1]);
        reject(&changed);
        for preparation in [
            json!([prepare, prepare]),
            json!([{"kind":"preflight","request":request,"outcome":{"Ok":request}}]),
            json!([{"kind":"prepare","request":request,"outcome":{"Ok":null}}]),
            json!([{"kind":"prepare","request":request,"outcome":{"Ok":request,"Err":{"kind":"denied"}}}]),
        ] {
            let mut changed = value.clone();
            changed["process"]["preparation"] = preparation;
            reject(&changed);
        }
        for malformed in [Value::Null, json!({}), json!({"journal":[]})] {
            let mut changed = value.clone();
            changed["process"] = malformed;
            reject(&changed);
        }
        value["package"]["capabilities"] = json!(["fs_read"]);
        reject(&value);
    }

    #[test]
    fn completed_incident_authenticates_consistent_ir4_witness_metadata() {
        use super::super::verify_incident_bundle;
        let anchor = signing_key().verifying_key();
        let verify_signed = |value: &Value| {
            let mut initial = with_run_context("completed");
            initial["native_replay"] = captured(value)["native_replay"].clone();
            verify_incident_bundle(&signed_bundle(initial), &anchor)
        };
        let valid = payload("completed");
        verify_signed(&valid).unwrap();
        let witness = &valid["expected"]["ir4_witness"];
        let event = &witness["events"][0];
        for (path, replacement) in [
            ("", json!({})),
            ("/header/level", json!("Ir3")),
            ("/header/source_hash", json!(vec![0; 32])),
            ("/executed_ir3_hash", json!([256])),
            ("/outcome", json!("Exception")),
            ("/instructions_executed", json!(0)),
            ("/events", json!([event, event])),
            ("/events/0/payload_hash", json!(false)),
            ("/hostcall_decisions", json!([{}])),
        ] {
            let mut value = valid.clone();
            *value["expected"]["ir4_witness"].pointer_mut(path).unwrap() = replacement;
            assert!(
                matches!(verify_signed(&value), Err(IncidentBundleError::Structure {path, ..})
                if path.ends_with(".payload.expected.ir4_witness"))
            );
        }

        for tag in [
            "module_load",
            "module:require",
            "module:import",
            "module.import",
            "module:dynamic_import",
        ] {
            let mut value = valid.clone();
            value["expected"]["ir4_witness"]["hostcall_decisions"] = json!([{
                "seq": 1, "instruction_index": 4, "allowed": true, "capability": tag
            }]);
            assert!(verify_signed(&value).is_err(), "{tag}");
            value["module_sources"] = module_capsule::tests::producer_sources();
            value["package"] = module_capsule::tests::producer_package();
            verify_signed(&value).unwrap();
        }
    }

    #[test]
    fn valid_incident_signature_cannot_substitute_for_recorded_process_evidence() {
        use super::super::verify_incident_bundle;

        let mut initial = with_run_context("completed");
        let mut value = payload("completed");
        value["package"]["capabilities"] = json!(["process_spawn"]);
        value["process"] = json!({"preparation":[],"journal":[]});
        initial["native_replay"] = captured(&value)["native_replay"].clone();
        let anchor = signing_key().verifying_key();
        verify_incident_bundle(&signed_bundle(initial.clone()), &anchor).unwrap();
        value["process"] = json!({});
        initial["native_replay"] = captured(&value)["native_replay"].clone();
        assert!(
            matches!(verify_incident_bundle(&signed_bundle(initial), &anchor),
            Err(IncidentBundleError::Structure {path, ..}) if path.ends_with(".payload.process"))
        );
    }

    #[test]
    fn native_traces_accept_finalized_streams_and_historical_witness_omission() {
        let mut historical = nondeterminism_trace();
        historical
            .as_object_mut()
            .unwrap()
            .remove("deterministic_witness");
        let mut equal_timestamps = nondeterminism_trace();
        equal_timestamps["events"][1]["virtual_ts"] = json!(10);
        let mut nonempty_witness = nondeterminism_trace();
        nonempty_witness["deterministic_witness"] = json!({"event_count": u64::MAX, "digest": 0});
        let mut final_tick = empty_nondeterminism_trace();
        final_tick["capture_started_vts"] = json!(u64::MAX);
        final_tick["capture_ended_vts"] = json!(u64::MAX);
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            for trace in [
                empty_nondeterminism_trace(),
                nondeterminism_trace(),
                historical.clone(),
                equal_timestamps.clone(),
                nonempty_witness.clone(),
                final_tick.clone(),
            ] {
                let metadata = verify(&captured(&payload_with_trace(state, trace)))
                    .unwrap()
                    .unwrap();
                assert!(!format!("{metadata:?}").contains("PRIVATE-"));
            }
        }
    }

    fn invalid_nondeterminism_traces() -> Vec<(String, Value)> {
        let original = nondeterminism_trace();
        let mut cases = vec![("empty object".into(), json!({}))];
        for field in [
            "session_id",
            "events",
            "next_sequence",
            "capture_started_vts",
            "capture_ended_vts",
        ] {
            let mut trace = original.clone();
            trace.as_object_mut().unwrap().remove(field);
            cases.push((format!("missing {field}"), trace));
        }
        for (field, invalid) in [
            ("session_id", Value::Null),
            ("events", json!({})),
            ("next_sequence", json!(1)),
            ("next_sequence", json!("2")),
            ("next_sequence", json!(2.0)),
            ("capture_started_vts", json!(-1)),
            ("capture_started_vts", json!(13)),
            ("capture_ended_vts", Value::Null),
            ("capture_ended_vts", json!("12")),
            ("capture_ended_vts", json!(true)),
            ("deterministic_witness", json!([])),
            ("deterministic_witness", json!({})),
            (
                "deterministic_witness",
                json!({"event_count": 0, "digest": 0}),
            ),
            (
                "deterministic_witness",
                json!({"event_count": -1, "digest": 0}),
            ),
            (
                "deterministic_witness",
                json!({"event_count": 1, "digest": "0"}),
            ),
        ] {
            let mut trace = original.clone();
            trace[field] = invalid;
            cases.push((format!("invalid {field}"), trace));
        }
        for field in ["sequence", "source", "value", "virtual_ts", "component"] {
            let mut trace = original.clone();
            trace["events"][0].as_object_mut().unwrap().remove(field);
            cases.push((format!("missing event {field}"), trace));
        }
        for (position, field, invalid) in [
            (1, "sequence", json!(0)),
            (1, "sequence", json!(2)),
            (0, "sequence", json!(-1)),
            (0, "source", json!("PRIVATE-UNKNOWN-SOURCE")),
            (0, "source", json!("timer_read")),
            (0, "value", json!([256])),
            (0, "value", json!([-1])),
            (0, "value", json!([1.0])),
            (0, "value", json!([true])),
            (0, "value", json!("PRIVATE-NOT-BYTES")),
            (0, "virtual_ts", json!(9)),
            (1, "virtual_ts", json!(13)),
            (0, "virtual_ts", json!("10")),
            (0, "component", Value::Null),
        ] {
            let mut trace = original.clone();
            trace["events"][position][field] = invalid;
            cases.push((format!("invalid event {position} {field}"), trace));
        }
        let mut regressed = original.clone();
        regressed["events"][0]["virtual_ts"] = json!(12);
        regressed["events"][1]["virtual_ts"] = json!(11);
        cases.push(("timestamp regression".into(), regressed));
        for pointer in ["", "/events/0", "/deterministic_witness"] {
            let mut trace = original.clone();
            trace.pointer_mut(pointer).unwrap()["unknown"] = json!("PRIVATE-EXTENSION");
            cases.push((format!("unknown trace field {pointer}"), trace));
        }
        cases
    }

    #[test]
    fn signed_native_captures_reject_malformed_nondeterminism_streams() {
        use super::super::verify_incident_bundle;

        for state in ["completed", "uncaught_exception", "engine_failure"] {
            for (case, trace) in invalid_nondeterminism_traces() {
                let mut initial = with_run_context(state);
                initial["native_replay"] =
                    captured(&payload_with_trace(state, trace))["native_replay"].clone();
                // Re-sign the exact malformed payload and refresh every outer
                // digest. Only independent transcript inspection can refuse it.
                let raw = signed_bundle(initial);
                let error = match verify_incident_bundle(&raw, &signing_key().verifying_key()) {
                    Err(error) => error,
                    Ok(_) => panic!("{state}: {case}"),
                };
                let field = if state == "completed" {
                    ".payload.expected.nondeterminism_trace"
                } else {
                    ".payload.expected.failure_context.randomness_transcript"
                };
                assert!(
                    matches!(&error, IncidentBundleError::Structure { path, .. }
                    if path == &format!("$.initial_state_snapshot.native_replay{field}")),
                    "{state}: {case}: {error:?}"
                );
                assert!(
                    !format!("{error:?}").contains("PRIVATE-"),
                    "{state}: {case}"
                );
            }
        }
    }

    #[test]
    fn captures_keep_distinct_terminal_declarations_and_absent_capture_is_not_successful_execution()
    {
        assert_eq!(verify(&json!({})).unwrap(), None);
        for (state, expected) in [
            ("completed", CapturedNativeTerminalState::Completed),
            (
                "uncaught_exception",
                CapturedNativeTerminalState::UncaughtException,
            ),
            ("engine_failure", CapturedNativeTerminalState::EngineFailure),
        ] {
            let capture = captured(&payload(state));
            let metadata = verify(&capture).unwrap().unwrap();
            assert_eq!(metadata.captured_terminal_state, expected);
            assert_eq!(
                metadata.payload_sha256,
                capture["native_replay"]["payload_sha256"]
            );
            assert_eq!(metadata.host_io_exchange_count, 0);
        }
    }

    #[test]
    fn scoped_capture_binds_its_complete_ceiling_and_refuses_schema_downgrades() {
        use super::super::verify_incident_bundle;

        let mut value = payload("completed");
        value["capability_ceiling"] = json!({
            "contract_id":"publisher-test",
            "allowed_capabilities":["env_read", "network_egress"],
            "max_calls_per_epoch":{"env_read":1, "network_egress":u64::MAX},
            "capability_scopes":{"env_read":"env:read", "network_egress":"network:egress"},
            "path_prefixes":null,
            "host_ports":["api.example.test:443"],
            "env_keys":["PUBLIC_NAME"],
            "module_scope_prefix":null
        });
        let legacy = captured(&value);
        assert!(verify(&legacy).is_err(), "v3 cannot smuggle v4 authority");
        let scoped = |payload: &Value| {
            let mut initial = captured(payload);
            initial["native_replay"]["schema_version"] = json!(SCOPED_CAPTURE_SCHEMA);
            initial
        };
        assert!(verify(&scoped(&value)).is_ok());
        let mut initial = with_run_context("completed");
        initial["native_replay"] = scoped(&value)["native_replay"].clone();
        let bytes = signed_bundle(initial);
        let verified = verify_incident_bundle(&bytes, &signing_key().verifying_key()).unwrap();
        assert!(verified.native_capture.is_some());
        let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x13; 32]);
        assert!(verify_incident_bundle(&bytes, &stranger.verifying_key()).is_err());

        let mut missing = value.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("capability_ceiling");
        assert!(verify(&scoped(&missing)).is_err());
        for invalid_ceiling in [
            Value::Null,
            json!({}),
            {
                let mut changed = value["capability_ceiling"].clone();
                changed["allowed_capabilities"] = json!(["env_read", "env_read"]);
                changed
            },
            {
                let mut changed = value["capability_ceiling"].clone();
                changed["max_calls_per_epoch"]["env_read"] = json!("1");
                changed
            },
            {
                let mut changed = value["capability_ceiling"].clone();
                changed["max_calls_per_epoch"]["process_spawn"] = json!(1);
                changed
            },
            {
                let mut changed = value["capability_ceiling"].clone();
                changed["unknown"] = json!(true);
                changed
            },
        ] {
            let mut changed = value.clone();
            changed["capability_ceiling"] = invalid_ceiling;
            assert!(verify(&scoped(&changed)).is_err());
        }
    }

    #[test]
    fn frozen_source_byte_integrity_is_checked_without_claiming_native_execution() {
        let mut value = payload("completed");
        // The source capsule comes from the real producer. The surrounding
        // metadata remains a structural fixture, not an executed guest run.
        value["module_sources"] = module_capsule::tests::producer_sources();
        value["package"] = module_capsule::tests::producer_package();
        let original = captured(&value);
        let metadata = verify(&original).unwrap().unwrap();
        assert!(
            !format!("{metadata:?}")
                .contains(value["module_sources"]["capsule_base64"].as_str().unwrap())
        );
        let mut changed = original.clone();
        let mut altered = value.clone();
        altered["module_sources"]["capsule_base64"] = json!("changed");
        changed["native_replay"]["payload_json"] = json!(serde_json::to_string(&altered).unwrap());
        assert!(
            verify(&changed).is_err(),
            "new source bytes require a new authenticated digest"
        );
        for field in ["capsule_base64", "capsule_digest", "graph_input_hash"] {
            let mut invalid = value.clone();
            invalid["module_sources"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(verify(&captured(&invalid)).is_err(), "missing {field}");
        }
        let mut invalid = value.clone();
        invalid["module_sources"]["extra"] = json!(true);
        assert!(verify(&captured(&invalid)).is_err());
        invalid["module_sources"] = Value::Null;
        assert!(verify(&captured(&invalid)).is_err());
        let mut historical = original;
        historical["native_replay"]["schema_version"] =
            json!("franken-node/native-replay-capture/v2");
        assert!(
            verify(&historical).is_err(),
            "historical signatures do not attest the new schema"
        );
    }

    #[test]
    fn nested_ambiguity_cannot_hide_inside_an_authentic_raw_json_string() {
        let raw = serde_json::to_string(&payload("uncaught_exception")).unwrap();
        for (needle, replacement) in [
            ("\"trace_id\":", "\"trace_id\":\"other\",\"trace_id\":"),
            (
                "\"trace_id\":",
                "\"trace\\u005fid\":\"other\",\"trace_id\":",
            ),
            ("\"runtime\":", "\"runtime\":{},\"runtime\":"),
        ] {
            assert!(raw.contains(needle));
            let duplicate = raw.replacen(needle, replacement, 1);
            assert_eq!(
                serde_json::from_str::<Value>(&duplicate).unwrap(),
                serde_json::from_str::<Value>(&raw).unwrap()
            );
            let error = verify(&captured_raw(duplicate)).unwrap_err();
            assert!(matches!(
                error,
                IncidentBundleError::Structure {
                    reason: "native payload must be unambiguous JSON",
                    ..
                }
            ));
        }
    }

    #[test]
    fn envelope_limits_exact_bytes_and_schema_are_enforced_before_payload_use() {
        let value = payload("completed");
        let mut capture = captured(&value);
        capture["native_replay"]["payload_json"] = json!(format!(
            "{} ",
            capture["native_replay"]["payload_json"].as_str().unwrap()
        ));
        assert!(verify(&capture).is_err());
        let raw = serde_json::to_string_pretty(&value).unwrap();
        assert_eq!(
            verify(&captured_raw(raw.clone()))
                .unwrap()
                .unwrap()
                .payload_bytes,
            raw.len()
        );
        for raw in [
            String::new(),
            " ".repeat(MAX_PAYLOAD_BYTES + 1),
            "{} {}".into(),
            "[1]".into(),
        ] {
            assert!(verify(&captured_raw(raw)).is_err());
        }
        for key in ENVELOPE_FIELDS {
            let mut capture = captured(&value);
            capture["native_replay"]
                .as_object_mut()
                .unwrap()
                .remove(*key);
            assert!(verify(&capture).is_err());
        }
        let mut capture = captured(&value);
        capture["native_replay"]["schema_version"] =
            json!("franken-node/native-replay-capture/v99");
        assert!(verify(&capture).is_err());
        assert!(verify(&json!({"native_replay":null})).is_err());
    }

    #[test]
    fn failed_prefixes_cannot_manufacture_completed_witness_fields() {
        for state in ["uncaught_exception", "engine_failure"] {
            for field in [
                "ir4_witness",
                "instructions_executed",
                "nondeterminism_trace",
                "exit_code",
                "decisions",
            ] {
                let mut value = payload(state);
                value["expected"][field] = Value::Null;
                assert!(verify(&captured(&value)).is_err(), "{state}: {field}");
            }
        }
        for state in ["cancelled", "panicked", "timeout", "unknown"] {
            assert!(verify(&captured(&payload(state))).is_err());
        }
    }

    #[test]
    fn failure_context_validates_prefix_fields_and_rejects_tampering() {
        let valid_hash = "a".repeat(64);
        let valid_context = json!({
            "ir3_hash": valid_hash,
            "instructions_executed": 42,
            "dropped_console_entries": 0,
            "randomness_transcript": nondeterminism_trace(),
            "imported_module_hashes": {"dep.cjs": "b".repeat(64)},
        });
        for state in ["uncaught_exception", "engine_failure"] {
            let mut value = payload(state);
            value["expected"]["failure_context"] = valid_context.clone();
            assert!(verify(&captured(&value)).is_ok(), "{state} valid context");

            for (label, tampered) in [
                ("null_context", Value::Null),
                (
                    "uppercase_ir3_hash",
                    json!({
                        "ir3_hash": "A".repeat(64),
                        "instructions_executed": 42,
                        "dropped_console_entries": 0,
                        "randomness_transcript": nondeterminism_trace(),
                        "imported_module_hashes": {},
                    }),
                ),
                (
                    "negative_instructions",
                    json!({
                        "ir3_hash": "a".repeat(64),
                        "instructions_executed": -1,
                        "dropped_console_entries": 0,
                        "randomness_transcript": nondeterminism_trace(),
                        "imported_module_hashes": {},
                    }),
                ),
                (
                    "non_object_randomness",
                    json!({
                        "ir3_hash": "a".repeat(64),
                        "instructions_executed": 42,
                        "dropped_console_entries": 0,
                        "randomness_transcript": [],
                        "imported_module_hashes": {},
                    }),
                ),
                (
                    "bad_imported_module_digest",
                    json!({
                        "ir3_hash": "a".repeat(64),
                        "instructions_executed": 42,
                        "dropped_console_entries": 0,
                        "randomness_transcript": nondeterminism_trace(),
                        "imported_module_hashes": {"dep.cjs": "not-hex"},
                    }),
                ),
                (
                    "extra_completed_witness_field",
                    json!({
                        "ir3_hash": "a".repeat(64),
                        "instructions_executed": 42,
                        "dropped_console_entries": 0,
                        "randomness_transcript": nondeterminism_trace(),
                        "imported_module_hashes": {},
                        "ir4_witness": {},
                    }),
                ),
            ] {
                let mut bad = payload(state);
                bad["expected"]["failure_context"] = tampered;
                assert!(verify(&captured(&bad)).is_err(), "{state}:{label}");
            }
        }
        let mut completed = payload("completed");
        completed["expected"]["failure_context"] = valid_context;
        assert!(verify(&captured(&completed)).is_err());
    }

    #[test]
    fn native_reasons_need_their_own_typed_shape_and_bound_budget() {
        let mut value = payload("engine_failure");
        value["expected"]["reason"] = json!({"kind":"capability_denied","capability":"env_read"});
        value["expected"]["diagnostic"] = json!("capability denied: env_read");
        assert!(verify(&captured(&value)).is_ok());
        for reason in [
            json!({"kind":"instruction_budget_exhausted","budget":99}),
            json!({"kind":"instruction_budget_exhausted","budget":-1}),
            json!({"kind":"instruction_budget_exhausted","budget":100,"capability":"env_read"}),
            json!({"kind":"capability_denied","capability":""}),
            json!({"kind":"watchdog_timeout"}),
        ] {
            value["expected"]["reason"] = reason;
            assert!(verify(&captured(&value)).is_err());
        }
        let mut value = payload("uncaught_exception");
        value["expected"]["exception_value"] = json!("instruction budget exhausted");
        assert_eq!(
            verify(&captured(&value))
                .unwrap()
                .unwrap()
                .captured_terminal_state,
            CapturedNativeTerminalState::UncaughtException
        );
    }

    fn denied_hostcall_payload(capability: &str) -> Value {
        let mut value = payload_with_trace("engine_failure", empty_nondeterminism_trace());
        value["expected"]["reason"] = json!({"kind":"capability_denied","capability":capability});
        value["expected"]["diagnostic"] = json!(format!("capability denied: {capability}"));
        value
    }

    #[test]
    fn exact_denied_hostcalls_retain_signed_metadata_without_inventing_policy_origin() {
        use super::super::verify_incident_bundle;

        for capability in [
            "fs:write:confidentiality",
            "net:request:confidentiality",
            "process_spawn:confidentiality",
            "console:log:confidentiality",
            "PRIVATE-UNKNOWN-HOSTCALL",
        ] {
            let value = denied_hostcall_payload(capability);
            let mut initial = with_run_context("engine_failure");
            initial["native_replay"] = captured(&value)["native_replay"].clone();
            let raw = signed_bundle(initial);
            let verified = verify_incident_bundle(&raw, &signing_key().verifying_key()).unwrap();
            let metadata = verified.native_capture.unwrap();
            assert_eq!(
                metadata.captured_terminal_state,
                CapturedNativeTerminalState::EngineFailure
            );
            assert!(!format!("{metadata:?}").contains(capability));
            let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
            assert!(matches!(
                verify_incident_bundle(&raw, &stranger.verifying_key()),
                Err(IncidentBundleError::SignerNotTrusted)
            ));

            // The wire representation retains the typed denial only. Neither
            // guest-controlled spellings nor a diagnostic certify an IFC cause.
            let mut invented = value.clone();
            invented["expected"]["reason"]["kind"] = json!("confidentiality_denied");
            assert!(verify(&captured(&invented)).is_err());
            invented = value.clone();
            invented["expected"]["reason"]["source_label"] = json!("Secret");
            assert!(verify(&captured(&invented)).is_err());

            let mut guest = payload("uncaught_exception");
            guest["expected"]["exception_value"] = value["expected"]["diagnostic"].clone();
            assert_eq!(
                verify(&captured(&guest))
                    .unwrap()
                    .unwrap()
                    .captured_terminal_state,
                CapturedNativeTerminalState::UncaughtException
            );
        }
    }

    #[test]
    fn denied_tag_families_require_context_and_exact_native_diagnostics() {
        for capability in [
            "unknown:hostcall",
            "fs:write:confidentiality",
            "console:log",
            "console:log:confidentiality:confidentiality",
            "builtin:CryptoRandomBytes",
            "timer:unknown",
            "declassify:unknown",
        ] {
            let value = denied_hostcall_payload(capability);
            assert!(verify(&captured(&value)).is_ok());
            let mut changed = value.clone();
            changed["expected"]
                .as_object_mut()
                .unwrap()
                .remove("failure_context");
            assert!(verify(&captured(&changed)).is_err(), "{capability}");
            changed["expected"]["failure_context"] = Value::Null;
            assert!(verify(&captured(&changed)).is_err(), "{capability}");

            for diagnostic in [
                "capability denied",
                "capability denied: fs_write",
                "guest says capability denied: unknown:hostcall",
                "capability denied: unknown:hostcall ",
            ] {
                let mut changed = value.clone();
                changed["expected"]["diagnostic"] = json!(diagnostic);
                assert!(verify(&captured(&changed)).is_err(), "{capability}");
            }
        }
        for capability in ["fs_write", "fs:write", "env_read", "env.has", "module_load"] {
            let mut value = denied_hostcall_payload(capability);
            value["expected"]
                .as_object_mut()
                .unwrap()
                .remove("failure_context");
            assert!(verify(&captured(&value)).is_ok(), "{capability}");
            value["expected"]["diagnostic"] = json!("capability denied: a_different_tag");
            assert!(verify(&captured(&value)).is_err(), "{capability}");
        }
    }

    #[test]
    fn denied_hostcall_bounds_count_utf8_bytes_and_never_echo_invalid_tags() {
        for capability in ["x".repeat(256), "α".repeat(128)] {
            assert!(verify(&captured(&denied_hostcall_payload(&capability))).is_ok());
        }
        for capability in [
            String::new(),
            "x".repeat(257),
            "α".repeat(129),
            "PRIVATE-TAG\nFORGED".into(),
            "PRIVATE-TAG\0".into(),
            "PRIVATE TAG".into(),
            " PRIVATE-TAG".into(),
            "PRIVATE-TAG\u{2003}".into(),
        ] {
            let error = verify(&captured(&denied_hostcall_payload(&capability))).unwrap_err();
            assert!(matches!(&error, IncidentBundleError::Structure { path, .. }
                if path == "$.initial_state_snapshot.native_replay.payload.expected.reason.capability"));
            assert!(!format!("{error:?}").contains("PRIVATE"));
        }
    }

    fn memory_stop_payload(
        requested_objects: u32,
        requested_bytes: u64,
        max_objects: u32,
        max_bytes: u64,
    ) -> Value {
        let mut value = payload_with_trace("engine_failure", empty_nondeterminism_trace());
        value["runtime"]["execution"]["max_heap_objects"] = json!(max_objects);
        value["runtime"]["execution"]["max_total_memory_bytes"] = json!(max_bytes);
        value["expected"]["reason"] = json!({
            "kind":"memory_budget_exceeded",
            "requested_bytes":requested_bytes,
            "max_bytes":max_bytes,
            "requested_heap_objects":requested_objects,
            "max_heap_objects":max_objects,
        });
        value["expected"]["diagnostic"] = json!(format!(
            "memory budget exceeded: requested {requested_objects} heap objects / {requested_bytes} bytes, limits {max_objects} heap objects / {max_bytes} bytes"
        ));
        value
    }

    #[test]
    fn signed_memory_stops_preserve_heap_byte_and_overflow_boundaries_without_execution_claims() {
        use super::super::verify_incident_bundle;

        for mut value in [
            memory_stop_payload(129, 512, 128, 1_048_576),
            memory_stop_payload(1, 1025, 128, 1024),
            memory_stop_payload(129, 1025, 128, 1024),
            memory_stop_payload(0, u64::MAX, u32::MAX, u64::MAX),
        ] {
            // Initialization can fail before the first guest instruction.
            value["expected"]["failure_context"]["instructions_executed"] = json!(0);
            let mut initial = with_run_context("engine_failure");
            initial["native_replay"] = captured(&value)["native_replay"].clone();
            let raw = signed_bundle(initial);
            let verified = verify_incident_bundle(&raw, &signing_key().verifying_key()).unwrap();
            assert_eq!(
                verified.native_capture.unwrap().captured_terminal_state,
                CapturedNativeTerminalState::EngineFailure
            );
            let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
            assert!(matches!(
                verify_incident_bundle(&raw, &stranger.verifying_key()),
                Err(IncidentBundleError::SignerNotTrusted)
            ));
            let mut guest = payload("uncaught_exception");
            guest["expected"]["exception_value"] = value["expected"]["diagnostic"].clone();
            assert_eq!(
                verify(&captured(&guest))
                    .unwrap()
                    .unwrap()
                    .captured_terminal_state,
                CapturedNativeTerminalState::UncaughtException
            );
        }
    }

    #[test]
    fn memory_stops_bind_a_single_profile_including_partial_and_default_settings() {
        for (objects, bytes) in [(100_000, 67_108_864), (1_000_000, 536_870_912)] {
            for (override_objects, override_bytes) in
                [(None, None), (Some(128), None), (None, Some(1024))]
            {
                let objects = override_objects.unwrap_or(objects);
                let bytes = override_bytes.unwrap_or(bytes);
                let mut value = memory_stop_payload(objects + 1, 0, objects, bytes);
                let execution = value["runtime"]["execution"].as_object_mut().unwrap();
                if override_objects.is_none() {
                    execution.remove("max_heap_objects");
                }
                if override_bytes.is_none() {
                    execution.remove("max_total_memory_bytes");
                }
                assert!(verify(&captured(&value)).is_ok());
                if override_objects.is_none() {
                    value["runtime"]["execution"]["max_heap_objects"] = Value::Null;
                }
                if override_bytes.is_none() {
                    value["runtime"]["execution"]["max_total_memory_bytes"] = Value::Null;
                }
                assert!(verify(&captured(&value)).is_ok());
                if override_objects.is_none() && override_bytes.is_none() {
                    value["runtime"]
                        .as_object_mut()
                        .unwrap()
                        .remove("execution");
                    assert!(verify(&captured(&value)).is_ok());
                }
            }
        }
        // Each ceiling exists, but the pair never belongs to a single lane.
        for (objects, bytes) in [(100_000, 536_870_912), (1_000_000, 67_108_864)] {
            let mut value = memory_stop_payload(objects + 1, 0, objects, bytes);
            value["runtime"]
                .as_object_mut()
                .unwrap()
                .remove("execution");
            assert!(verify(&captured(&value)).is_err());
        }
        let valid = memory_stop_payload(129, 512, 128, 1024);
        for (field, replacement) in [
            ("max_heap_objects", json!(127)),
            ("max_total_memory_bytes", json!(2048)),
        ] {
            let mut value = valid.clone();
            value["runtime"]["execution"][field] = replacement;
            assert!(verify(&captured(&value)).is_err());
        }
    }

    #[test]
    fn memory_stops_reject_false_counters_contexts_and_diagnostics() {
        for value in [
            memory_stop_payload(128, 1024, 128, 1024),
            memory_stop_payload(0, 0, 128, 1024),
            memory_stop_payload(u32::MAX, u64::MAX - 1, u32::MAX, u64::MAX),
            memory_stop_payload(1, 0, 0, 1024),
            memory_stop_payload(1, 1, 128, 0),
        ] {
            assert!(verify(&captured(&value)).is_err());
        }
        let original = memory_stop_payload(129, 512, 128, 1024);
        let mut missing = original.clone();
        missing["expected"]
            .as_object_mut()
            .unwrap()
            .remove("failure_context");
        assert!(verify(&captured(&missing)).is_err());
        for context in [Value::Null, json!({}), json!("PRIVATE-CONTEXT")] {
            let mut changed = original.clone();
            changed["expected"]["failure_context"] = context;
            assert!(verify(&captured(&changed)).is_err());
        }
        for diagnostic in [
            "memory budget exceeded",
            "PRIVATE-INVENTED-DIAGNOSTIC",
            "memory budget exceeded: requested 130 heap objects / 512 bytes, limits 128 heap objects / 1024 bytes",
        ] {
            let mut changed = original.clone();
            changed["expected"]["diagnostic"] = json!(diagnostic);
            let error = verify(&captured(&changed)).unwrap_err();
            assert!(matches!(&error, IncidentBundleError::Structure { path, .. }
                if path == "$.initial_state_snapshot.native_replay.payload.expected.diagnostic"));
            assert!(!format!("{error:?}").contains("PRIVATE"));
        }
        let mut invented = original;
        invented["expected"]["reason"]["allocator_witness"] = json!({});
        assert!(verify(&captured(&invented)).is_err());
    }

    #[test]
    fn memory_stop_wire_fields_preserve_integer_widths_and_runtime_option_types() {
        let original = memory_stop_payload(129, 512, 128, 1024);
        for field in [
            "requested_bytes",
            "max_bytes",
            "requested_heap_objects",
            "max_heap_objects",
        ] {
            for bad in [
                Value::Null,
                json!(-1),
                json!(1.5),
                json!("128"),
                json!(true),
            ] {
                let mut value = original.clone();
                value["expected"]["reason"][field] = bad;
                assert!(verify(&captured(&value)).is_err(), "{field}");
            }
            let mut value = original.clone();
            value["expected"]["reason"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(verify(&captured(&value)).is_err(), "missing {field}");
        }
        for field in ["requested_heap_objects", "max_heap_objects"] {
            let mut value = original.clone();
            value["expected"]["reason"][field] = json!(u64::from(u32::MAX) + 1);
            assert!(verify(&captured(&value)).is_err(), "{field}");
        }
        for field in ["max_heap_objects", "max_total_memory_bytes"] {
            for bad in [json!(0), json!(-1), json!(1.5), json!("128"), json!(true)] {
                let mut value = original.clone();
                value["runtime"]["execution"][field] = bad;
                assert!(verify(&captured(&value)).is_err(), "{field}");
            }
        }
        let mut value = original.clone();
        value["runtime"]["execution"]["max_heap_objects"] = json!(u64::from(u32::MAX) + 1);
        assert!(verify(&captured(&value)).is_err());
        for bad in [
            Value::Null,
            json!(true),
            json!([]),
            json!("settings"),
            json!(1),
        ] {
            let mut value = original.clone();
            value["runtime"]["execution"] = bad;
            assert!(verify(&captured(&value)).is_err());
        }
    }

    fn console_stop_payload(entries: u64, max_entries: u64, bytes: u64) -> Value {
        let mut value = payload("engine_failure");
        value["runtime"]["execution"]["max_console_entries"] = json!(max_entries);
        value["expected"]["reason"] = json!({
            "kind":"console_budget_exceeded",
            "entries":entries,
            "max_entries":max_entries,
            "bytes":bytes,
            "max_bytes":MAX_NATIVE_CONSOLE_BYTES
        });
        value["expected"]["diagnostic"] = json!("console output budget exceeded");
        value
    }

    #[test]
    fn console_budget_stops_bind_entry_and_byte_limits_without_claiming_execution() {
        use super::super::verify_incident_bundle;

        for value in [
            console_stop_payload(3, 2, 30),
            console_stop_payload(1, 2, MAX_NATIVE_CONSOLE_BYTES + 1),
        ] {
            let mut initial = with_run_context("engine_failure");
            initial["native_replay"] = captured(&value)["native_replay"].clone();
            let raw = signed_bundle(initial);
            let verified = verify_incident_bundle(&raw, &signing_key().verifying_key()).unwrap();
            assert_eq!(
                verified.native_capture.unwrap().captured_terminal_state,
                CapturedNativeTerminalState::EngineFailure
            );
            let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
            assert!(matches!(
                verify_incident_bundle(&raw, &stranger.verifying_key()),
                Err(IncidentBundleError::SignerNotTrusted)
            ));
        }
        for max_entries in DEFAULT_NATIVE_CONSOLE_ENTRIES {
            let mut value = console_stop_payload(max_entries + 1, max_entries, 30);
            value["runtime"]["execution"]
                .as_object_mut()
                .unwrap()
                .remove("max_console_entries");
            assert!(verify(&captured(&value)).is_ok());
            value["runtime"]["execution"]["max_console_entries"] = Value::Null;
            assert!(verify(&captured(&value)).is_ok());
            value["runtime"]
                .as_object_mut()
                .unwrap()
                .remove("execution");
            assert!(verify(&captured(&value)).is_ok());
            // Labels can exhaust budgets with no accepted console output.
            assert_eq!(value["expected"]["console_output"], json!([]));
        }
    }

    #[test]
    fn console_budget_stops_reject_unbound_limits_false_stops_and_malformed_counters() {
        let original = console_stop_payload(3, 2, 30);
        for field in ["entries", "max_entries", "bytes", "max_bytes"] {
            for invalid in [Value::Null, json!(-1), json!(1.5), json!("3"), json!(true)] {
                let mut value = original.clone();
                value["expected"]["reason"][field] = invalid;
                assert!(verify(&captured(&value)).is_err(), "{field}");
            }
            let mut value = original.clone();
            value["expected"]["reason"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(verify(&captured(&value)).is_err(), "missing {field}");
        }
        for (field, replacement) in [
            ("max_entries", json!(1)),
            ("max_bytes", json!(MAX_NATIVE_CONSOLE_BYTES - 1)),
            ("unknown", json!(true)),
        ] {
            let mut value = original.clone();
            value["expected"]["reason"][field] = replacement;
            assert!(verify(&captured(&value)).is_err(), "{field}");
        }
        for invalid in [
            json!(1),
            json!(-1),
            json!(1.5),
            json!("2"),
            json!(true),
            Value::Null,
        ] {
            let mut value = original.clone();
            value["runtime"]["execution"]["max_console_entries"] = invalid;
            assert!(verify(&captured(&value)).is_err());
        }
        for invalid in [
            Value::Null,
            json!(true),
            json!([]),
            json!("settings"),
            json!(1),
        ] {
            let mut value = console_stop_payload(100_001, 100_000, 30);
            value["runtime"]["execution"] = invalid;
            assert!(verify(&captured(&value)).is_err());
        }
        let mut value = console_stop_payload(2, 2, MAX_NATIVE_CONSOLE_BYTES);
        assert!(
            verify(&captured(&value)).is_err(),
            "equal limits are not exhaustion"
        );
        value["expected"]["reason"]["bytes"] = json!(MAX_NATIVE_CONSOLE_BYTES + 1);
        assert!(verify(&captured(&value)).is_ok());
    }

    #[test]
    fn metadata_never_echoes_private_source_arguments_or_diagnostics() {
        let secret = "PRIVATE-SENTINEL-δ";
        let mut value = payload("engine_failure");
        value["package"]["source"] = json!(secret);
        value["process_argv"] = json!([secret]);
        value["expected"]["diagnostic"] = json!(secret);
        assert!(!format!("{:?}", verify(&captured(&value)).unwrap()).contains(secret));
        value["expected"]["reason"]["kind"] = json!(secret);
        let error = verify(&captured(&value)).unwrap_err();
        assert!(!format!("{error:?}: {error}").contains(secret));
    }

    pub(in crate::incident_bundle) fn with_run_context(state: &str) -> Value {
        let mut initial = captured(&payload(state));
        initial["run_receipt_id"] = json!("run-1");
        initial["run_receipt_hash"] = json!("a".repeat(64));
        initial["trace_id"] = json!("trace-1");
        initial["host_effect_chain_head"] = json!(crate::bundle::EFFECT_RECEIPT_CHAIN_GENESIS);
        for field in [
            "effect_count",
            "allowed_count",
            "denied_count",
            "failed_count",
        ] {
            initial[field] = json!(0);
        }
        if state != "completed" {
            initial["execution_failure"] = json!("original wrapper diagnostic");
        }
        initial
    }

    fn terminal_event(initial: &Value, failed: bool) -> Value {
        let mut marker = json!({
            "run_receipt_id":initial["run_receipt_id"],
            "run_receipt_hash":initial["run_receipt_hash"],
            "payload_sha256":initial["native_replay"]["payload_sha256"]
        });
        if failed {
            marker["execution_failure"] = initial["execution_failure"].clone();
        }
        let mut payload = json!({});
        payload[if failed {
            "native_execution_failed"
        } else {
            "native_execution_completed"
        }] = marker;
        json!({"event_type":"state_change","payload":payload})
    }

    #[test]
    fn native_run_context_checks_failure_kind_and_trace_without_relabeling_exits() {
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let initial = with_run_context(state);
            assert!(verify(&initial).is_ok());
            let mut wrong = initial.clone();
            if state == "completed" {
                wrong["execution_failure"] = json!("failed");
            } else {
                wrong.as_object_mut().unwrap().remove("execution_failure");
            }
            assert!(verify(&wrong).is_err());
            let mut wrong = initial.clone();
            wrong["trace_id"] = json!("different");
            assert!(verify(&wrong).is_err());
            for field in ["run_receipt_id", "run_receipt_hash"] {
                let mut wrong = initial.clone();
                wrong.as_object_mut().unwrap().remove(field);
                assert!(verify(&wrong).is_err());
            }
        }
        let mut completed = payload("completed");
        completed["expected"]["exit_code"] = json!(1);
        let mut initial = with_run_context("completed");
        initial["native_replay"] = captured(&completed)["native_replay"].clone();
        assert_eq!(
            verify(&initial).unwrap().unwrap().captured_terminal_state,
            CapturedNativeTerminalState::Completed
        );
    }

    #[test]
    fn native_terminal_events_bind_exact_digest_receipt_and_failure() {
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let mut initial = with_run_context(state);
            initial["effect_count"] = json!(0);
            let metadata = verify(&initial).unwrap().unwrap();
            let event = terminal_event(&initial, state != "completed");
            assert!(
                verify_terminal_events(&initial, std::slice::from_ref(&event), Some(&metadata))
                    .is_ok()
            );
            assert!(verify_terminal_events(&initial, &[], Some(&metadata)).is_err());
            assert!(
                verify_terminal_events(&initial, &[event.clone(), event.clone()], Some(&metadata))
                    .is_err()
            );
            assert!(verify_terminal_events(&initial, std::slice::from_ref(&event), None).is_err());
            let field = if state == "completed" {
                "native_execution_completed"
            } else {
                "native_execution_failed"
            };
            for key in ["run_receipt_id", "run_receipt_hash", "payload_sha256"] {
                let mut wrong = event.clone();
                wrong["payload"][field][key] = json!("different");
                assert!(
                    verify_terminal_events(&initial, &[wrong], Some(&metadata)).is_err(),
                    "{key}"
                );
            }
            let mut wrong = event.clone();
            wrong["event_type"] = json!("external_signal");
            assert!(verify_terminal_events(&initial, &[wrong], Some(&metadata)).is_err());
            if state != "completed" {
                let mut wrong = event.clone();
                wrong["payload"][field]["execution_failure"] = json!("another failure");
                assert!(verify_terminal_events(&initial, &[wrong], Some(&metadata)).is_err());
            }
        }
    }

    #[test]
    fn native_event_markers_cannot_claim_the_opposite_terminal_state() {
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let initial = with_run_context(state);
            let metadata = verify(&initial).unwrap().unwrap();
            let wrong = terminal_event(&initial, state == "completed");
            assert!(verify_terminal_events(&initial, &[wrong], Some(&metadata)).is_err());
        }
    }

    fn signing_key() -> ed25519_dalek::SigningKey {
        let mut seed = [0_u8; 32];
        hex::decode_to_slice(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            &mut seed,
        )
        .unwrap();
        ed25519_dalek::SigningKey::from_bytes(&seed)
    }

    pub(in crate::incident_bundle) fn signed_bundle(initial: Value) -> Vec<u8> {
        use super::super::structure::tests::{refresh_timeline_metadata, resign, set_chunks};
        // Retain the CLI envelope, but construct a coherent zero-effect run:
        // the captured terminal is its sole timeline event. These metadata
        // fixtures still make no claim about executing valid engine IR.
        let mut bundle: Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/cli_incident_bundle/INC-SDK-FIXTURE-1.fnbundle"
        ))
        .unwrap();
        let mut event = terminal_event(&initial, initial.get("execution_failure").is_some());
        event["sequence_number"] = json!(1);
        event["timestamp"] = bundle["timeline"][0]["timestamp"].clone();
        event["causal_parent"] = Value::Null;
        bundle["timeline"] = json!([event]);
        bundle["initial_state_snapshot"] = initial;
        refresh_timeline_metadata(&mut bundle);
        set_chunks(&mut bundle, std::slice::from_ref(&(0..1)));
        resign(&mut bundle)
    }

    #[test]
    fn public_sdk_verification_requires_external_anchor_before_capture_metadata() {
        use super::super::verify_incident_bundle;
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let raw = signed_bundle(with_run_context(state));
            let verified = verify_incident_bundle(&raw, &signing_key().verifying_key()).unwrap();
            assert!(verified.native_capture.is_some());
            assert_eq!(verified.event_count, 1);
            let stranger = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]);
            assert!(matches!(
                verify_incident_bundle(&raw, &stranger.verifying_key()),
                Err(IncidentBundleError::SignerNotTrusted)
            ));
        }
    }

    #[test]
    fn incident_graph_report_recomputes_the_authenticated_capsule_without_execution_claims() {
        use super::super::verify_incident_bundle_with_graph_report;
        let report = include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json");
        // Retained producer sources in signed protocol fixtures, not newly
        // executed native programs or a native-replay qualification campaign.
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let bytes = incident_with_graph_sources(2, state);
            let verified = verify_incident_bundle_with_graph_report(
                &bytes,
                &signing_key().verifying_key(),
                None,
                None,
                report,
            )
            .unwrap();
            assert_eq!(verified.bundle.event_count, 1);
            assert!(verified.bundle.native_capture.is_some());
            assert!(verified.run_origin.is_none());
            assert!(verified.runtime_origin.is_none());
            assert!(verified.graph_report.graph_hash_recomputed);
            assert!(!verified.graph_report.graph_semantics_reconstructed);
            assert_eq!(verified.graph_report.module_count, 3);
            assert_eq!(verified.graph_report.edge_count, 2);
            assert_eq!(
                verified.graph_report.graph_input_hash,
                "sha256:5a28658ea038488586da68c54c902aefcb2fa9bff17fc80fcca87abc801dedea"
            );
            let public = format!("{verified:?}");
            assert!(!public.contains("packages/workspace"));
            assert!(!public.contains("import 'workspace'"));
        }
    }

    fn incident_with_graph_sources(vector_index: usize, state: &str) -> Vec<u8> {
        let vectors: Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/module_source_capsules.json"
        ))
        .unwrap();
        let vector = &vectors["vectors"][vector_index];
        let mut initial = with_run_context(state);
        let mut payload: Value =
            serde_json::from_str(initial["native_replay"]["payload_json"].as_str().unwrap())
                .unwrap();
        payload["module_sources"] = vector["module_sources"].clone();
        payload["package"]["source"] = vector["project_files"]["app.mjs"].clone();
        payload["package"]["module_root"] = json!("/captured");
        payload["package"]["source_file"] = json!("/captured/app.mjs");
        initial["native_replay"] = captured(&payload)["native_replay"].clone();
        signed_bundle(initial)
    }

    #[test]
    fn incident_graph_report_refuses_missing_foreign_and_tampered_sources_or_witnesses() {
        use super::super::{verify_incident_bundle, verify_incident_bundle_with_graph_report};
        let report = include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json");
        let key = signing_key().verifying_key();
        for bytes in [
            include_bytes!("../tests/fixtures/cli_incident_bundle/INC-SDK-FIXTURE-1.fnbundle")
                .to_vec(),
            signed_bundle(with_run_context("completed")),
        ] {
            verify_incident_bundle(&bytes, &key).unwrap();
            assert_eq!(
                verify_incident_bundle_with_graph_report(&bytes, &key, None, None, report)
                    .unwrap_err(),
                IncidentBundleError::SourceGraphMissing
            );
        }
        let foreign = incident_with_graph_sources(0, "completed");
        verify_incident_bundle(&foreign, &key).unwrap();
        assert_eq!(
            verify_incident_bundle_with_graph_report(&foreign, &key, None, None, report)
                .unwrap_err(),
            IncidentBundleError::SourceGraphInvalid
        );
        let bytes = incident_with_graph_sources(2, "completed");
        let mut tampered: Value = serde_json::from_slice(report).unwrap();
        tampered["edges"][0]["specifier"] = json!("PRIVATE-GRAPH-SENTINEL");
        let ambiguous = String::from_utf8(report.to_vec()).unwrap().replacen(
            "\"scope\":",
            "\"scope\":\"ignored\",\"scope\":",
            1,
        );
        for witness in [
            serde_json::to_vec(&tampered).unwrap(),
            ambiguous.into_bytes(),
            b"{}".to_vec(),
            Vec::new(),
            vec![b' '; module_capsule::MAX_SOURCE_GRAPH_REPORT_BYTES + 1],
        ] {
            let error =
                verify_incident_bundle_with_graph_report(&bytes, &key, None, None, &witness)
                    .unwrap_err();
            assert_eq!(error, IncidentBundleError::SourceGraphInvalid);
            assert!(!error.to_string().contains("PRIVATE-GRAPH-SENTINEL"));
        }
    }

    #[test]
    fn incident_graph_report_cannot_downgrade_requested_origin_authentication() {
        use super::super::verify_incident_bundle_with_graph_report;
        let bytes = incident_with_graph_sources(2, "completed");
        let report = include_bytes!("../tests/fixtures/module_source_graph_workspace_report.json");
        let key = signing_key().verifying_key();
        let foreign = ed25519_dalek::SigningKey::from_bytes(&[0x12; 32]).verifying_key();
        assert_eq!(
            verify_incident_bundle_with_graph_report(&bytes, &foreign, None, None, report)
                .unwrap_err(),
            IncidentBundleError::SignerNotTrusted
        );
        for root in [None, Some(&key)] {
            assert_eq!(
                verify_incident_bundle_with_graph_report(&bytes, &key, Some(&key), root, report)
                    .unwrap_err(),
                IncidentBundleError::RunOriginMissing
            );
        }
        assert!(matches!(
            verify_incident_bundle_with_graph_report(&bytes, &key, None, Some(&key), report),
            Err(IncidentBundleError::RuntimeOriginInvalid { .. })
        ));
    }

    #[test]
    fn valid_outer_signatures_cannot_authorize_corrupted_embedded_source_capsules() {
        use super::super::verify_incident_bundle;

        let with_sources = |sources: Value| {
            let mut initial = with_run_context("completed");
            let mut payload: Value =
                serde_json::from_str(initial["native_replay"]["payload_json"].as_str().unwrap())
                    .unwrap();
            payload["module_sources"] = sources;
            payload["package"] = module_capsule::tests::producer_package();
            initial["native_replay"] = captured(&payload)["native_replay"].clone();
            initial
        };
        let valid = signed_bundle(with_sources(module_capsule::tests::producer_sources()));
        verify_incident_bundle(&valid, &signing_key().verifying_key()).unwrap();
        for (case, sources) in module_capsule::tests::negative_sources() {
            // Recompute payload, timeline and bundle hashes, and sign with the
            // trusted test key. Only independent capsule checks can reject an
            // internally inconsistent source record supplied by this producer.
            let bytes = signed_bundle(with_sources(sources));
            let error = verify_incident_bundle(&bytes, &signing_key().verifying_key()).unwrap_err();
            assert!(
                matches!(error, IncidentBundleError::Structure { ref path, .. }
                if path == "$.initial_state_snapshot.native_replay.payload.module_sources"),
                "{case}: {error:?}"
            );
            assert!(
                !format!("{error:?}").contains("PRIVATE-SOURCE-SENTINEL"),
                "{case}"
            );
        }
    }

    #[test]
    fn blank_native_sources_require_an_exact_frozen_javascript_entry() {
        for (raw, prepared) in [("", ""), (" \r\n", " \r\n"), ("#!js", "    ")] {
            let mut original = payload("completed");
            original["package"]["source"] = json!(prepared);
            original["package"]["module_root"] = json!("/root");
            original["package"]["source_file"] = json!("/root/app.mjs");
            original["orchestrator"] = json!({"parse_goal":"Module","commonjs_entry":false});
            assert!(verify(&captured(&original)).is_err());
            original["module_sources"] =
                module_capsule::tests::entry_bytes_sources("app.mjs", raw.as_bytes());
            verify(&captured(&original))
                .unwrap()
                .expect("verified capture");

            for change in ["bytes", "metadata", "typed", "nel", "format"] {
                let mut bad = original.clone();
                match change {
                    "bytes" => bad["package"]["source"] = json!(format!("{prepared} ")),
                    "metadata" => bad["orchestrator"] = json!({}),
                    "typed" | "format" => {
                        let name = if change == "typed" {
                            "app.ts"
                        } else {
                            "app.node"
                        };
                        bad["package"]["source_file"] = json!(format!("/root/{name}"));
                        bad["module_sources"] =
                            module_capsule::tests::entry_bytes_sources(name, b"run();");
                    }
                    "nel" => {
                        bad["package"]["source"] = json!("\u{85}");
                        bad["module_sources"] = module_capsule::tests::entry_bytes_sources(
                            "app.mjs",
                            "\u{85}".as_bytes(),
                        );
                    }
                    _ => unreachable!(),
                }
                assert!(verify(&captured(&bad)).is_err(), "{change}");
            }
        }
    }

    #[test]
    fn blank_typescript_files_must_match_their_own_authenticated_bytes() {
        for (path, goal, commonjs) in [
            ("app.ts", "Script", true),
            ("app.mts", "Module", false),
            ("app.cts", "Script", true),
        ] {
            let mut input = payload("completed");
            input["package"]["module_root"] = json!("/root");
            input["package"]["source_file"] = json!(format!("/root/{path}"));
            input["orchestrator"] = json!({"parse_goal": goal, "commonjs_entry": commonjs});
            for (raw, prepared) in [("", ""), (" \r\n", " \r\n"), ("#!ts\n ", "    \n ")] {
                input["package"]["source"] = json!(prepared);
                input["module_sources"] =
                    module_capsule::tests::entry_bytes_sources(path, raw.as_bytes());
                verify(&captured(&input)).unwrap().expect("verified file");
                for other in ["console.log(42);", "type X = number;", "\u{85}", "\r"] {
                    input["module_sources"] =
                        module_capsule::tests::entry_bytes_sources(path, other.as_bytes());
                    assert!(verify(&captured(&input)).is_err(), "{path} {other:?}");
                }
            }
        }
    }

    #[test]
    fn signed_frozen_captures_cannot_mix_entry_source_identity_or_conditions() {
        use super::super::verify_incident_bundle;

        let initial = with_run_context("completed");
        let mut payload: Value =
            serde_json::from_str(initial["native_replay"]["payload_json"].as_str().unwrap())
                .unwrap();
        payload["module_sources"] = module_capsule::tests::producer_sources();
        payload["package"] = module_capsule::tests::producer_package();
        let mut valid = initial.clone();
        valid["native_replay"] = captured(&payload)["native_replay"].clone();
        verify_incident_bundle(&signed_bundle(valid), &signing_key().verifying_key()).unwrap();

        for case in [
            "source",
            "source-file",
            "module-root",
            "missing-origin",
            "conditions",
            "non-utf8",
        ] {
            let mut candidate = payload.clone();
            match case {
                "source" => {
                    candidate["package"]["source"] = json!("throw 'PRIVATE-UNBOUND-ENTRY';")
                }
                "source-file" => {
                    candidate["package"]["source_file"] =
                        json!("/captured/PRIVATE-UNBOUND-ENTRY.mjs")
                }
                "module-root" => {
                    candidate["package"]["module_root"] = json!("/PRIVATE-UNBOUND-ROOT")
                }
                "missing-origin" => candidate["package"]["module_root"] = Value::Null,
                "conditions" => {
                    candidate["orchestrator"]["module_conditions"] = json!(["development"])
                }
                "non-utf8" => {
                    candidate["module_sources"] =
                        module_capsule::tests::entry_bytes_sources("app.mjs", b"\xff")
                }
                _ => unreachable!(),
            }
            let mut initial = initial.clone();
            initial["native_replay"] = captured(&candidate)["native_replay"].clone();
            // Re-sign the complete bundle, payload digest and timeline. A bad
            // outer signature must not mask the internal entry contradiction.
            let error =
                verify_incident_bundle(&signed_bundle(initial), &signing_key().verifying_key())
                    .unwrap_err();
            assert!(
                matches!(&error, IncidentBundleError::Structure { path, .. }
                    if path == "$.initial_state_snapshot.native_replay.payload.module_sources"),
                "{case}: {error}"
            );
            assert!(!error.to_string().contains("PRIVATE-UNBOUND"));
        }
    }

    #[test]
    fn resigned_capture_contradictions_fail_after_valid_signature_and_outer_structure() {
        use super::super::verify_incident_bundle;
        let original = with_run_context("engine_failure");
        for change in 0..5 {
            let mut invalid = original.clone();
            match change {
                0 => invalid["native_replay"]["payload_sha256"] = json!("0".repeat(64)),
                1 => {
                    invalid.as_object_mut().unwrap().remove("execution_failure");
                }
                2 => invalid["trace_id"] = json!("wrong-trace"),
                3 => invalid["native_replay"]["schema_version"] = json!("unsupported"),
                _ => {
                    let raw = invalid["native_replay"]["payload_json"]
                        .as_str()
                        .unwrap()
                        .replacen("\"trace_id\":", "\"trace_id\":\"erased\",\"trace_id\":", 1);
                    invalid["native_replay"] = captured_raw(raw)["native_replay"].clone();
                }
            }
            // Recompute both outer hashes and an actual Ed25519 signature for
            // the contradiction, so rejection is attributable to native checks.
            let raw = signed_bundle(invalid);
            assert!(
                matches!(verify_incident_bundle(&raw, &signing_key().verifying_key()),
                Err(IncidentBundleError::Structure { ref path, .. })
                    if path.starts_with("$.initial_state_snapshot.native_replay")),
                "mutation {change}"
            );
        }
    }
    #[test]
    fn zero_effect_native_run_cannot_claim_a_nonempty_ledger_or_drop_its_terminal() {
        use super::super::structure::tests::{refresh_timeline_metadata, resign, set_chunks};
        use super::super::verify_incident_bundle;
        for state in ["completed", "uncaught_exception", "engine_failure"] {
            let bytes = signed_bundle(with_run_context(state));
            verify_incident_bundle(&bytes, &signing_key().verifying_key()).unwrap();
            for field in [
                "effect_count",
                "allowed_count",
                "denied_count",
                "failed_count",
                "host_effect_chain_head",
            ] {
                let mut value: Value = serde_json::from_slice(&bytes).unwrap();
                value["initial_state_snapshot"][field] = if field == "host_effect_chain_head" {
                    json!(format!("sha256:{}", "f".repeat(64)))
                } else {
                    json!(1)
                };
                let error =
                    verify_incident_bundle(&resign(&mut value), &signing_key().verifying_key())
                        .unwrap_err();
                assert!(
                    matches!(error, IncidentBundleError::Structure { path, .. }
                    if path == format!("$.initial_state_snapshot.{field}")),
                    "{state}: {field}"
                );
            }
            let mut value: Value = serde_json::from_slice(&bytes).unwrap();
            value["timeline"] = json!([]);
            refresh_timeline_metadata(&mut value);
            set_chunks(&mut value, std::slice::from_ref(&(0..0)));
            assert!(
                matches!(verify_incident_bundle(&resign(&mut value), &signing_key().verifying_key()),
                Err(IncidentBundleError::Structure { path, .. }) if path == "$.timeline")
            );
        }
    }

    #[test]
    fn clock_epoch_ms_accepts_signed_integer_and_rejects_non_integer() {
        let mut ok_payload = payload("completed");
        ok_payload["clock_epoch_ms"] = json!(1_795_000_000_123_i64);
        assert!(verify(&captured(&ok_payload)).unwrap().is_some());

        for bad in [Value::Null, json!("1795000000123"), json!(1.5), json!({})] {
            let mut bad_payload = payload("completed");
            bad_payload["clock_epoch_ms"] = bad;
            assert!(
                matches!(
                    verify(&captured(&bad_payload)),
                    Err(IncidentBundleError::Structure { ref path, .. })
                        if path == "$.initial_state_snapshot.native_replay.payload.clock_epoch_ms"
                ),
                "non-i64 clock_epoch_ms must fail closed"
            );
        }
    }
}
