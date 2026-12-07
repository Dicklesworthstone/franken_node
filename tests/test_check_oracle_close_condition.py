"""Tests for scripts/check_oracle_close_condition.py (dual-oracle gate)."""

import copy
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check_oracle_close_condition.py"
ORACLE_GATE_FIXTURES = ROOT / "tests" / "fixtures" / "oracle_gate"

spec = importlib.util.spec_from_file_location("check_oracle_close_condition", str(SCRIPT))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

def test_required_dimensions_count():
    assert len(mod.REQUIRED_DIMENSIONS) == 3


def test_dimension_ids():
    ids = {d["id"] for d in mod.REQUIRED_DIMENSIONS}
    assert ids == {"l1_product", "l2_engine_boundary", "release_policy_linkage"}


def l1_proof_evidence():
    """v2 evidence with a genuine re-derivable chain (v1 declared-summary
    acceptance is retired, bd-qr5i2.4), plus the real-lockstep verdict block
    required since bd-ry7d1."""
    return {
        "evidence": {
            "proof_carrying_effects": v2_proof(
                acceptance_chain_entries(),
                ["fs.read", "fs.write", "http.request"],
                3,
            ),
            "lockstep_verdict": l1_lockstep_evidence(),
        }
    }


def lockstep_report(trace_id="l1-lockstep:pytest"):
    """A structurally consistent nversion-oracle DivergenceReport: two
    distinct runtimes (one reference, one franken), one agreeing check, no
    divergences, Pass verdict — mirroring what the Rust producer embeds."""
    return {
        "schema_version": mod.NVERSION_ORACLE_REPORT_SCHEMA,
        "trace_id": trace_id,
        "runtimes": {
            "bun": {
                "runtime_id": "bun",
                "runtime_name": "bun",
                "version": "1.0-test",
                "is_reference": True,
            },
            "franken-engine-native": {
                "runtime_id": "franken-engine-native",
                "runtime_name": "franken-engine-native",
                "version": "0.1-test",
                "is_reference": False,
            },
        },
        "checks": [
            {
                "check_id": f"{trace_id}:check-0",
                "boundary_scope": "IO",
                "input": list(b"guest-src"),
                "trace_id": trace_id,
                "outcome": {"Agree": {"canonical_output": list(b"l1-lockstep:ok\n")}},
            }
        ],
        "divergences": [],
        "voting_results": [],
        "receipts": [],
        "verdict": "Pass",
        "event_log": [],
    }


def l1_lockstep_evidence(trace_id="l1-lockstep:pytest"):
    report = lockstep_report(trace_id)
    return {
        "schema_version": mod.L1_LOCKSTEP_VERDICT_SCHEMA,
        "trace_id": trace_id,
        "produced_at": "2026-07-10T00:00:00+00:00",
        "producer": "pytest",
        "guest_program_content_hash": _content_hash(b"guest-src"),
        "runtimes": sorted(report["runtimes"].keys()),
        "oracle_verdict": "pass",
        "checks_total": len(report["checks"]),
        "divergence_count": len(report["divergences"]),
        "report": report,
    }


def green_payload(dim_id):
    payload = {"verdict": "GREEN"}
    if dim_id == "l1_product":
        payload.update(l1_proof_evidence())
    return payload


NODE_REVISION = "1" * 40
ENGINE_REVISION = "2" * 40
RELEASE_RUN_URL = (
    "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/1"
)
_RELEASE_TEST_PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHVvAUl+RBwJjotTmYSsHtGGU1UKlx2A9uO7xYUCMeGB
-----END PRIVATE KEY-----
"""
_RELEASE_TEST_PUBLIC_KEY = "24fde2db8557b80e6279a658b42eddbfa84d37b28e28f3e4fb3f43d5c85955b0"
_RELEASE_TEST_KEY_ID = "f3b8a3095b9d8911"


def source_revision(node=NODE_REVISION, engine=ENGINE_REVISION):
    return {
        "schema_version": mod.SOURCE_REVISION_SCHEMA,
        "franken_node_commit": node,
        "franken_engine_commit": engine,
    }


def successful_runtime_observation(elapsed_ms=1):
    empty_digest = f"sha256:{hashlib.sha256(b'').hexdigest()}"
    return {
        "stdout_digest": empty_digest,
        "stderr_digest": empty_digest,
        "stdout_bytes": 0,
        "stderr_bytes": 0,
        "stdout_truncated": False,
        "stderr_truncated": False,
        "exit_code": 0,
        "termination_kind": "exited",
        "timed_out": False,
        "elapsed_ms": elapsed_ms,
    }


def bind_runtime_observations(document, *, topology="triad"):
    from scripts.check_compatibility_corpus_pass_gate import (
        RUNTIME_OBSERVATIONS_SCHEMA_VERSION,
        compute_runtime_observations_digest,
    )

    runtime_ids = ["bun", "franken-engine-native"]
    references = [
        {
            "runtime_id": "bun",
            "runtime_name": "bun",
            "version": "1.3.14",
            "is_reference": True,
        }
    ]
    if topology == "triad":
        runtime_ids.append("node")
        references.insert(
            0,
            {
                "runtime_id": "node",
                "runtime_name": "node",
                "version": "v22.14.0",
                "is_reference": True,
            },
        )
    for index, row in enumerate(document["per_test_results"]):
        row["runtime_observations"] = {
            runtime_id: successful_runtime_observation(index + offset + 1)
            for offset, runtime_id in enumerate(runtime_ids)
        }
    corpus = document["corpus"]
    corpus.update(
        {
            "runtime_observations_schema_version": (
                RUNTIME_OBSERVATIONS_SCHEMA_VERSION
            ),
            "lockstep_topology": topology,
            "reference_runtimes": references,
            "product_runtime": {
                "runtime_id": "franken-engine-native",
                "runtime_name": "franken-engine-native",
                "version": "0.1.0",
                "is_reference": False,
            },
        }
    )
    corpus["runtime_observations_digest"] = compute_runtime_observations_digest(
        document
    )
    return document


def release_corpus(proof, generated_at):
    from scripts.check_compatibility_corpus_pass_gate import compute_result_digest

    rows = [
        {
            "test_id": f"release-pass-{index}",
            "api_family": "fs",
            "band": "core",
            "risk_band": "low",
            "status": "pass",
        }
        for index in range(20)
    ]
    document = {
        "corpus": {
            "provenance": "lockstep-oracle-run",
            "generated_at_utc": generated_at,
            "result_digest": compute_result_digest(rows),
            "source_revision": source_revision(),
        },
        "totals": {
            "total_test_cases": 20,
            "passed_test_cases": 20,
            "failed_test_cases": 0,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
        },
        "thresholds": {"overall_pass_rate_min_pct": 95.0},
        "per_test_results": rows,
        "proof_carrying_effects": proof,
    }
    return bind_runtime_observations(document)


def sign_release_receipt(preimage):
    with tempfile.TemporaryDirectory(prefix="franken-node-test-signature-") as directory:
        directory_path = Path(directory)
        private_key_path = directory_path / "private-key.pem"
        payload_path = directory_path / "signed-preimage.bin"
        private_key_path.write_text(_RELEASE_TEST_PRIVATE_KEY, encoding="utf-8")
        payload_path.write_bytes(preimage)
        completed = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key_path),
                "-rawin",
                "-in",
                str(payload_path),
            ],
            check=True,
            capture_output=True,
            timeout=10,
        )
    assert len(completed.stdout) == 64
    return completed.stdout.hex()


def release_receipt(generated_at, *, composite_verdict="GREEN"):
    core = {
        "schema_version": "oracle-close-condition-receipt/v1",
        "receipt_path": "artifacts/oracle/close_condition_receipt.json",
        "generated_at_utc": generated_at,
        "source_revision": source_revision(),
        "L1_product_oracle": {"verdict": "GREEN"},
        "L2_engine_boundary_oracle": {"verdict": "GREEN"},
        "release_policy_linkage": {
            "verdict": "GREEN",
            "source": "github_actions_release_certification_context",
            "ci_outputs_accessible": True,
            "ci_output_ref": RELEASE_RUN_URL,
            "consumed_oracles": ["L1_product_oracle", "L2_engine_boundary_oracle"],
        },
        "composite_verdict": composite_verdict,
        "failing_dimensions": [],
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":"))
    preimage = (
        mod._CLOSE_RECEIPT_PREIMAGE_DOMAIN
        + len(canonical.encode()).to_bytes(8, "little")
        + canonical.encode()
    )
    digest = hashlib.sha256(preimage).hexdigest()
    return {
        **core,
        "tamper_evidence": {
            "sha256": f"sha256:{digest}",
            "signature": {
                "algorithm": "ed25519",
                "public_key_hex": _RELEASE_TEST_PUBLIC_KEY,
                "key_id": _RELEASE_TEST_KEY_ID,
                "signed_payload_sha256": digest,
                "signature_hex": sign_release_receipt(preimage),
            },
        },
    }


def write_release_fixture(tmp_path, generated_at):
    l1 = green_payload("l1_product")
    l1["timestamp"] = generated_at
    l1["source_revision"] = source_revision()
    (tmp_path / "l1_product_verdict.json").write_text(json.dumps(l1))
    corpus_path = tmp_path / "compatibility_corpus_results.json"
    corpus_path.write_text(
        json.dumps(release_corpus(l1["evidence"]["proof_carrying_effects"], generated_at))
    )
    receipt_path = tmp_path / "close_condition_receipt.json"
    receipt_path.write_text(json.dumps(release_receipt(generated_at)))
    return corpus_path, receipt_path


# ---------------------------------------------------------------------------
# check_dimension
# ---------------------------------------------------------------------------

class TestCheckDimension:
    def _dim(self, dim_id="l1_product"):
        return next(d for d in mod.REQUIRED_DIMENSIONS if d["id"] == dim_id)

    def test_green_verdict(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps(green_payload(dim["id"])))
        result = mod.check_dimension(tmp_path, dim)
        assert result["present"] is True
        assert result["verdict"] == "GREEN"
        assert result["error"] is None

    def test_yellow_verdict(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        payload = green_payload(dim["id"])
        payload["verdict"] = "YELLOW"
        artifact.write_text(json.dumps(payload))
        result = mod.check_dimension(tmp_path, dim)
        assert result["present"] is True
        assert result["verdict"] == "YELLOW"
        assert result["error"] is not None
        assert "YELLOW" in result["error"]

    def test_red_verdict(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        payload = green_payload(dim["id"])
        payload["verdict"] = "RED"
        artifact.write_text(json.dumps(payload))
        result = mod.check_dimension(tmp_path, dim)
        assert result["verdict"] == "RED"
        assert "RED" in result["error"]

    def test_missing_artifact(self, tmp_path):
        dim = self._dim()
        result = mod.check_dimension(tmp_path, dim)
        assert result["present"] is False
        assert result["verdict"] is None
        assert "not found" in result["error"]

    def test_malformed_json(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        artifact.write_text("not json")
        result = mod.check_dimension(tmp_path, dim)
        assert result["present"] is True
        assert "Malformed" in result["error"]

    def test_invalid_verdict_value(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps({"verdict": "BLUE"}))
        result = mod.check_dimension(tmp_path, dim)
        assert "Invalid verdict" in result["error"]

    def test_missing_verdict_key(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps({"status": "ok"}))
        result = mod.check_dimension(tmp_path, dim)
        assert "Invalid verdict" in result["error"]

    def test_all_dimensions_green(self, tmp_path):
        for dim in mod.REQUIRED_DIMENSIONS:
            artifact = tmp_path / dim["artifact"]
            artifact.write_text(json.dumps(green_payload(dim["id"])))
        results = [mod.check_dimension(tmp_path, d) for d in mod.REQUIRED_DIMENSIONS]
        assert all(r["verdict"] == "GREEN" for r in results)
        assert all(r["error"] is None for r in results)

    def test_result_structure(self, tmp_path):
        dim = self._dim()
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps(green_payload(dim["id"])))
        result = mod.check_dimension(tmp_path, dim)
        expected_keys = {"dimension", "label", "owner_track", "present", "verdict"}
        missing_keys = expected_keys.difference(result)
        if missing_keys:
            raise AssertionError(f"missing result keys: {sorted(missing_keys)}")
        assert result["dimension"] == "l1_product"

    def test_l2_engine_boundary_dimension(self, tmp_path):
        dim = self._dim("l2_engine_boundary")
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps(green_payload(dim["id"])))
        result = mod.check_dimension(tmp_path, dim)
        assert result["dimension"] == "l2_engine_boundary"
        assert result["verdict"] == "GREEN"

    def test_l1_green_without_proof_carrying_effects_fails_closed(self, tmp_path):
        dim = self._dim("l1_product")
        artifact = tmp_path / dim["artifact"]
        artifact.write_text(json.dumps({"verdict": "GREEN", "evidence": {}}))
        result = mod.check_dimension(tmp_path, dim)
        assert result["present"] is True
        assert result["verdict"] == "GREEN"
        assert "proof_carrying_effects evidence missing" in result["error"]

    def test_l1_incomplete_proof_carrying_effects_fails_closed(self, tmp_path):
        # Understating every declared summary field against a genuine chain:
        # each disagreement with the re-derived values fails closed.
        dim = self._dim("l1_product")
        artifact = tmp_path / dim["artifact"]
        payload = green_payload("l1_product")
        proof = payload["evidence"]["proof_carrying_effects"]
        proof["verified_subjects"] = ["fs.read", "fs.write"]
        proof["effect_receipts_verified"] = 2
        proof["receipt_chain_verified"] = False
        artifact.write_text(json.dumps(payload))
        result = mod.check_dimension(tmp_path, dim)
        assert "verified_subjects" in result["error"]
        assert "effect_receipts_verified 2 does not match re-derived 3" in result["error"]
        assert "receipt_chain_verified False does not match re-derived True" in result["error"]

    def test_l1_retired_v1_evidence_is_rejected(self, tmp_path):
        # bd-qr5i2.4: a fully-populated v1 declared summary that used to pass
        # now fails closed with an unsupported-schema finding.
        dim = self._dim("l1_product")
        artifact = tmp_path / dim["artifact"]
        payload = {
            "verdict": "GREEN",
            "evidence": {
                "proof_carrying_effects": {
                    "schema_version": mod.L1_PROOF_EVIDENCE_SCHEMA,
                    "required_subjects": ["fs.read", "fs.write", "http.request"],
                    "verified_subjects": ["fs.read", "fs.write", "http.request"],
                    "effect_receipts_verified": 3,
                    "invalid_receipts": 0,
                    "receipt_chain_verified": True,
                }
            },
        }
        artifact.write_text(json.dumps(payload))
        result = mod.check_dimension(tmp_path, dim)
        assert result["error"] is not None
        assert "is unsupported" in result["error"]
        assert "proof-carrying-evidence" in result["error"]


# ---------------------------------------------------------------------------
# proof_carrying_effects v2: the gate re-derives the embedded chain
# (bd-qr5i2.3, mirroring the Rust doctor gate's v2 path)
# ---------------------------------------------------------------------------

EMPTY_LINEAGE = "sha256:" + hashlib.sha256(b"").hexdigest()
CHAIN_GENESIS = "sha256:" + "0" * 64


def _content_hash(data: bytes) -> str:
    """Mirror storage::cas::content_hash: CAS domain separator + u64-LE
    length prefix + bytes (NOT a plain sha256 of the payload)."""
    h = hashlib.sha256()
    h.update(b"storage_cas_content_hash_v1:")
    h.update(len(data).to_bytes(8, "little"))
    h.update(data)
    return "sha256:" + h.hexdigest()


def allowed_receipt(seq, kind):
    """Mirror EffectReceipt::allowed + the deterministic inputs used by the
    Rust parity helper l1_acceptance_chain_entries (doctor_close_condition_e2e)."""
    return {
        "schema_version": "effect-receipt-v1.1",
        "seq": seq,
        "trace_id": "acceptance-evidence-v2-e2e",
        "effect_kind": kind,
        "policy_outcome": {"outcome": "allowed", "capability_ref": "cap-l1-acceptance"},
        "pre_state_hash": _content_hash(b"pre-state"),
        "args_hash": _content_hash(b"args"),
        "result_hash": _content_hash(b"result"),
        "post_state_hash": _content_hash(b"post-state"),
        "input_lineage_hash": EMPTY_LINEAGE,
        "output_lineage_hash": EMPTY_LINEAGE,
        "label_set_commitment": EMPTY_LINEAGE,
        "declassification_ref": None,
        "flow_policy_verdict": "label_clean",
        "recorded_at_millis": 1_774_000_000_000,
    }


def denied_receipt(seq, kind, reason="policy refused the effect"):
    """Mirror EffectReceipt::denied — no result/post-state/output lineage."""
    return {
        "schema_version": "effect-receipt-v1.1",
        "seq": seq,
        "trace_id": "acceptance-evidence-v2-e2e",
        "effect_kind": kind,
        "policy_outcome": {"outcome": "denied", "reason": reason},
        "pre_state_hash": _content_hash(b"pre-state"),
        "args_hash": _content_hash(b"args"),
        "result_hash": None,
        "post_state_hash": None,
        "input_lineage_hash": EMPTY_LINEAGE,
        "output_lineage_hash": None,
        "label_set_commitment": EMPTY_LINEAGE,
        "declassification_ref": None,
        "flow_policy_verdict": "label_clean",
        "recorded_at_millis": 1_774_000_000_000,
    }


def build_chain(receipts):
    """Build a genuine chain through the module's own canonical hashing."""
    entries = []
    prev = CHAIN_GENESIS
    for index, receipt in enumerate(receipts):
        rh = mod.receipt_hash(receipt)
        ch = mod.chain_hash(index, prev, rh)
        entries.append(
            {
                "index": index,
                "prev_chain_hash": prev,
                "receipt_hash": rh,
                "chain_hash": ch,
                "receipt": receipt,
            }
        )
        prev = ch
    return entries


def acceptance_chain_entries():
    return build_chain(
        [
            allowed_receipt(0, "fs_read"),
            allowed_receipt(1, "fs_write"),
            allowed_receipt(2, "http_request"),
        ]
    )


def v2_proof(entries, verified_subjects, effect_receipts_verified,
             invalid_receipts=0, receipt_chain_verified=True):
    return {
        "schema_version": mod.L1_PROOF_EVIDENCE_SCHEMA_V2,
        "required_subjects": ["fs.read", "fs.write", "http.request"],
        "verified_subjects": verified_subjects,
        "effect_receipts_verified": effect_receipts_verified,
        "invalid_receipts": invalid_receipts,
        "receipt_chain_verified": receipt_chain_verified,
        "receipt_chain_entries": entries,
    }


def test_parity_pin_hashes():
    """Cross-language parity pin: these constants are also asserted by the
    Rust test effect_receipt_hash_cross_language_parity_pin_bd_qr5i2_3 in
    crates/franken-node/tests/doctor_close_condition_e2e.rs against the
    production EffectReceipt implementation. Preimage drift on either side
    breaks exactly one suite and names the divergent implementation."""
    entries = acceptance_chain_entries()
    assert entries[0]["receipt_hash"] == (
        "sha256:4c95c6f0ba9a43d07dbf8646b3876e1588873165b1ee91862490fc4bf4939979"
    )
    assert entries[2]["chain_hash"] == (
        "sha256:ff29fcb4bbbff4bcd338d6b7bdaa2a9f137de11990190aebc841feb034c1b3c1"
    )


class TestProofCarryingV2:
    def test_green_rederivable_chain_yields_no_errors(self):
        proof = v2_proof(
            acceptance_chain_entries(), ["fs.read", "fs.write", "http.request"], 3
        )
        assert mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        ) == []

    def test_missing_receipt_chain_entries_fails_closed(self):
        proof = v2_proof([], ["fs.read", "fs.write", "http.request"], 3)
        del proof["receipt_chain_entries"]
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("missing receipt_chain_entries" in e for e in errors)

    def test_unparseable_entries_fail_closed(self):
        entries = acceptance_chain_entries()
        entries[1]["receipt"]["effect_kind"] = "teleport"
        proof = v2_proof(entries, ["fs.read", "fs.write", "http.request"], 3)
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("failed to parse" in e for e in errors)

    def test_tampered_receipt_hash_fails_rederivation(self):
        entries = acceptance_chain_entries()
        rh = entries[1]["receipt_hash"]
        entries[1]["receipt_hash"] = rh[:-1] + ("0" if rh[-1] != "0" else "1")
        proof = v2_proof(entries, ["fs.read", "fs.write", "http.request"], 3)
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("failed re-derivation" in e for e in errors)
        # The declared summary now also disagrees with the derived chain state.
        assert any("receipt_chain_verified" in e for e in errors)

    def test_tampered_receipt_contents_fail_rederivation(self):
        entries = acceptance_chain_entries()
        entries[2]["receipt"]["trace_id"] = "rewritten-history"
        proof = v2_proof(entries, ["fs.read", "fs.write", "http.request"], 3)
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("failed re-derivation" in e for e in errors)

    def test_inflated_declared_count_fails_closed(self):
        proof = v2_proof(
            acceptance_chain_entries(), ["fs.read", "fs.write", "http.request"], 4
        )
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any(
            "effect_receipts_verified" in e and "does not match re-derived 3" in e
            for e in errors
        )

    def test_overstated_declared_subjects_fail_closed(self):
        entries = build_chain(
            [allowed_receipt(0, "fs_read"), allowed_receipt(1, "fs_write")]
        )
        proof = v2_proof(entries, ["fs.read", "fs.write", "http.request"], 2)
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("verified_subjects" in e and "do not match" in e for e in errors)

    def test_honest_missing_subject_still_fails_acceptance(self):
        entries = build_chain(
            [allowed_receipt(0, "fs_read"), allowed_receipt(1, "fs_write")]
        )
        proof = v2_proof(entries, ["fs.read", "fs.write"], 2)
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        assert any("missing subject http.request" in e for e in errors)
        assert any("below required 3" in e for e in errors)

    def test_denied_receipt_tolerated_in_chain_but_never_counted(self):
        receipts = [
            allowed_receipt(0, "fs_read"),
            allowed_receipt(1, "fs_write"),
            allowed_receipt(2, "http_request"),
            denied_receipt(3, "spawn"),
        ]
        entries = build_chain(receipts)
        proof = v2_proof(entries, ["fs.read", "fs.write", "http.request"], 3)
        assert mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        ) == []

    def test_invalid_receipt_counted_and_fails_acceptance(self):
        # An allowed receipt whose result_hash was stripped violates the
        # allowed/denied invariant: parseable, but invalid on validate().
        receipts = [
            allowed_receipt(0, "fs_read"),
            allowed_receipt(1, "fs_write"),
            allowed_receipt(2, "http_request"),
        ]
        receipts[2]["result_hash"] = None
        entries = build_chain(receipts)
        proof = v2_proof(
            entries, ["fs.read", "fs.write"], 2, invalid_receipts=1
        )
        errors = mod.validate_l1_proof_carrying_evidence(
            {"evidence": {"proof_carrying_effects": proof}}
        )
        # Declared matches derived (honest), but acceptance still fails on the
        # derived values: missing subject, count floor, nonzero invalid.
        assert any("missing subject http.request" in e for e in errors)
        assert any("below required 3" in e for e in errors)
        assert any("contains 1 invalid receipt(s)" in e for e in errors)
        assert not any("does not match" in e for e in errors)

    def test_v2_pass_fixture_directory_is_green(self):
        for dim in mod.REQUIRED_DIMENSIONS:
            result = mod.check_dimension(ORACLE_GATE_FIXTURES / "pass_v2", dim)
            assert result["verdict"] == "GREEN", result
            assert result["error"] is None, result

    def test_v2_tampered_fixture_directory_fails_l1(self):
        dim = next(d for d in mod.REQUIRED_DIMENSIONS if d["id"] == "l1_product")
        result = mod.check_dimension(ORACLE_GATE_FIXTURES / "fail_v2_tampered", dim)
        assert result["error"] is not None
        assert "failed re-derivation" in result["error"]


# ---------------------------------------------------------------------------
# lockstep_verdict: the gate re-derives the verdict from the embedded
# nversion-oracle report (bd-ry7d1, mirroring the Rust doctor gate)
# ---------------------------------------------------------------------------


class TestLockstepVerdict:
    def test_consistent_pass_block_yields_no_errors(self):
        data = {"evidence": {"lockstep_verdict": l1_lockstep_evidence()}}
        assert mod.validate_l1_lockstep_verdict(data) == []

    def test_missing_block_fails_closed(self):
        errors = mod.validate_l1_lockstep_verdict({"evidence": {}})
        assert any("lockstep_verdict missing" in e for e in errors)

    def test_unsupported_schema_fails_closed(self):
        block = l1_lockstep_evidence()
        block["schema_version"] = "franken-node/l1-lockstep-verdict/v0"
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("is unsupported" in e for e in errors)

    def test_missing_report_fails_closed(self):
        block = l1_lockstep_evidence()
        del block["report"]
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("missing embedded report" in e for e in errors)

    def test_malformed_report_fails_closed(self):
        block = l1_lockstep_evidence()
        block["report"]["runtimes"] = "not-an-object"
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("failed to parse" in e for e in errors)

    def test_single_runtime_fails_closed(self):
        block = l1_lockstep_evidence()
        del block["report"]["runtimes"]["bun"]
        block["runtimes"] = ["franken-engine-native"]
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("requires at least 2" in e for e in errors)
        assert any("no reference runtime leg" in e for e in errors)

    def test_self_agreement_fails_closed(self):
        block = l1_lockstep_evidence()
        for entry in block["report"]["runtimes"].values():
            entry["runtime_name"] = "bun"
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("self-agreement" in e for e in errors)

    def test_diverged_check_fails_closed(self):
        block = l1_lockstep_evidence()
        block["report"]["checks"][0]["outcome"] = {
            "Diverge": {"outputs": {"bun": [1], "franken-engine-native": [2]}}
        }
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("diverged across runtimes" in e for e in errors)

    def test_missing_check_outcome_fails_closed(self):
        block = l1_lockstep_evidence()
        block["report"]["checks"][0]["outcome"] = None
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("no recorded outcome" in e for e in errors)

    def test_nonempty_divergences_fail_closed(self):
        block = l1_lockstep_evidence()
        block["report"]["divergences"] = [{"divergence_id": "div-0"}]
        block["divergence_count"] = 1
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("divergence(s); the L1 bar requires zero" in e for e in errors)

    def test_non_pass_verdict_fails_closed(self):
        block = l1_lockstep_evidence()
        block["report"]["verdict"] = {"BlockRelease": {"blocking_divergence_ids": ["div-0"]}}
        block["oracle_verdict"] = "block_release"
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("verdict is block_release (not pass)" in e for e in errors)

    def test_declared_verdict_mismatch_fails_closed(self):
        block = l1_lockstep_evidence()
        block["oracle_verdict"] = "block_release"
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any(
            "declared oracle_verdict" in e and "does not match re-derived" in e
            for e in errors
        )

    def test_declared_runtimes_mismatch_fails_closed(self):
        block = l1_lockstep_evidence()
        block["runtimes"] = ["bun"]
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("declared runtimes" in e for e in errors)

    def test_declared_counts_mismatch_fails_closed(self):
        block = l1_lockstep_evidence()
        block["checks_total"] = 7
        block["divergence_count"] = 3
        errors = mod.validate_l1_lockstep_verdict({"evidence": {"lockstep_verdict": block}})
        assert any("declared checks_total 7" in e for e in errors)
        assert any("declared divergence_count 3" in e for e in errors)


# ---------------------------------------------------------------------------
# corpus binding: the verdict artifact's proof block must equal the
# corpus-results copy (bd-ry7d1)
# ---------------------------------------------------------------------------


class TestCorpusBinding:
    @staticmethod
    def _green_corpus_document(proof):
        """A corpus copy that satisfies the bd-kfseq gate-parity legs: genuine
        provenance, digest-bound per_test_results, re-derivable totals, zero
        errored cases, and a pass rate at the threshold."""
        from scripts.check_compatibility_corpus_pass_gate import (
            ONLINE_PROVENANCE,
            compute_result_digest,
        )

        per_tests = [
            {
                "test_id": f"tc::fs::{index:04d}",
                "api_family": "fs",
                "band": "core",
                "risk_band": "critical",
                "status": "pass",
            }
            for index in range(1, 21)
        ]
        document = {
            "corpus": {
                "provenance": ONLINE_PROVENANCE,
                "result_digest": compute_result_digest(per_tests),
            },
            "totals": {
                "total_test_cases": len(per_tests),
                "passed_test_cases": len(per_tests),
                "errored_test_cases": 0,
            },
            "thresholds": {"overall_pass_rate_min_pct": 95.0},
            "per_test_results": per_tests,
            "proof_carrying_effects": proof,
        }
        return bind_runtime_observations(document)

    def _write_corpus(self, tmp_path, proof, mutate=None):
        document = self._green_corpus_document(proof)
        if mutate is not None:
            mutate(document)
        corpus_path = tmp_path / "compatibility_corpus_results.json"
        corpus_path.write_text(json.dumps(document))
        return corpus_path

    def test_matching_copies_yield_no_errors(self, tmp_path):
        payload = green_payload("l1_product")
        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"]
        )
        assert mod.validate_l1_corpus_binding(payload, corpus_path) == []

    def test_drifted_copies_fail_closed(self, tmp_path):
        payload = green_payload("l1_product")
        drifted = copy.deepcopy(payload["evidence"]["proof_carrying_effects"])
        drifted["effect_receipts_verified"] = 99
        corpus_path = self._write_corpus(tmp_path, drifted)
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("does not match the corpus-results copy" in e for e in errors)

    def test_missing_artifact_copy_fails_closed(self, tmp_path):
        payload = {"evidence": {}}
        corpus_path = self._write_corpus(tmp_path, {"schema_version": "x"})
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("proof_carrying_effects missing" in e for e in errors)

    def test_missing_corpus_copy_fails_closed(self, tmp_path):
        payload = green_payload("l1_product")
        corpus_path = tmp_path / "compatibility_corpus_results.json"
        corpus_path.write_text(json.dumps({"totals": {}}))
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("binding unverifiable" in e for e in errors)

    def test_unreadable_corpus_fails_closed(self, tmp_path):
        payload = green_payload("l1_product")
        errors = mod.validate_l1_corpus_binding(payload, tmp_path / "nope.json")
        assert any("binding input unreadable" in e for e in errors)

    def test_check_dimension_enforces_binding_when_path_given(self, tmp_path):
        dim = next(d for d in mod.REQUIRED_DIMENSIONS if d["id"] == "l1_product")
        payload = green_payload("l1_product")
        (tmp_path / dim["artifact"]).write_text(json.dumps(payload))
        drifted = copy.deepcopy(payload["evidence"]["proof_carrying_effects"])
        drifted["invalid_receipts"] = 5
        corpus_path = tmp_path / "compatibility_corpus_results.json"
        corpus_path.write_text(json.dumps({"proof_carrying_effects": drifted}))
        result = mod.check_dimension(tmp_path, dim, corpus_path)
        assert result["error"] is not None
        assert "does not match the corpus-results copy" in result["error"]

    # -- bd-kfseq gate parity: the Python close-condition gate re-derives the
    # same L1 corpus pass-rate bar as the Rust gate over the bound copy. --

    def test_authored_provenance_fails_closed(self, tmp_path):
        payload = green_payload("l1_product")

        def mutate(document):
            document["corpus"]["provenance"] = "authored-fixture-expectations"

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("not a genuine oracle run" in e for e in errors)

    def test_tampered_digest_fails_closed(self, tmp_path):
        payload = green_payload("l1_product")

        def mutate(document):
            document["corpus"]["result_digest"] = "sha256:" + "0" * 64

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("does not match the digest recomputed" in e for e in errors)

    def test_pass_rate_below_threshold_fails_closed(self, tmp_path):
        from scripts.check_compatibility_corpus_pass_gate import compute_result_digest

        payload = green_payload("l1_product")

        def mutate(document):
            for row in document["per_test_results"][:5]:
                row["status"] = "fail"
            document["totals"]["passed_test_cases"] = 15
            document["corpus"]["result_digest"] = compute_result_digest(
                document["per_test_results"]
            )
            from scripts.check_compatibility_corpus_pass_gate import (
                compute_runtime_observations_digest,
            )

            document["corpus"]["runtime_observations_digest"] = (
                compute_runtime_observations_digest(document)
            )

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("below required" in e for e in errors)

    def test_errored_cases_fail_closed(self, tmp_path):
        payload = green_payload("l1_product")

        def mutate(document):
            document["totals"]["errored_test_cases"] = 2

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("errored test cases" in e for e in errors)

    def test_totals_drift_fails_closed(self, tmp_path):
        payload = green_payload("l1_product")

        def mutate(document):
            document["totals"]["total_test_cases"] = 99

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("does not match declared total_test_cases" in e for e in errors)

    def test_hidden_errored_row_in_per_test_results_fails_closed(self, tmp_path):
        from scripts.check_compatibility_corpus_pass_gate import compute_result_digest

        payload = green_payload("l1_product")

        def mutate(document):
            document["per_test_results"][0]["status"] = "error"
            document["totals"]["passed_test_cases"] = 19
            document["totals"]["failed_test_cases"] = 1
            document["totals"]["errored_test_cases"] = 0
            document["corpus"]["result_digest"] = compute_result_digest(
                document["per_test_results"]
            )

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("declared errored_test_cases 0 does not match the 1 errors" in e for e in errors)
        assert any("1 errored test cases" in e for e in errors)

    def test_declared_band_floor_shortfall_fails_closed_even_when_overall_passes(self, tmp_path):
        from scripts.check_compatibility_corpus_pass_gate import (
            compute_result_digest,
            compute_runtime_observations_digest,
        )

        payload = green_payload("l1_product")

        def mutate(document):
            rows = []
            for idx in range(50):
                rows.append(
                    {
                        "test_id": f"tc::fs::{idx:04d}",
                        "api_family": "fs",
                        "band": "core",
                        "risk_band": "critical",
                        "status": "pass" if idx < 49 else "fail",
                    }
                )
            for idx in range(5):
                rows.append(
                    {
                        "test_id": f"tc::http::{idx:04d}",
                        "api_family": "http",
                        "band": "high-value",
                        "risk_band": "high",
                        "status": "pass",
                    }
                )
            for idx in range(5):
                rows.append(
                    {
                        "test_id": f"tc::url::{idx:04d}",
                        "api_family": "url",
                        "band": "edge",
                        "risk_band": "low",
                        "status": "pass",
                    }
                )
            document["per_test_results"] = rows
            document["totals"] = {
                "total_test_cases": 60,
                "passed_test_cases": 59,
                "failed_test_cases": 1,
                "errored_test_cases": 0,
                "skipped_test_cases": 0,
            }
            document["thresholds"] = {
                "overall_pass_rate_min_pct": 95.0,
                "per_family_pass_rate_min_pct": 80.0,
                "band_pass_rate_min_pct": {
                    "core": 99.0,
                    "high-value": 95.0,
                    "edge": 90.0,
                },
            }
            document["corpus"]["result_digest"] = compute_result_digest(rows)
            bind_runtime_observations(document)
            document["corpus"]["runtime_observations_digest"] = (
                compute_runtime_observations_digest(document)
            )

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("band `core` pass rate 98.00% is below required 99.00%" in e for e in errors)

    def test_declared_family_floor_and_undeclared_band_and_ci_gate_fail_closed(self, tmp_path):
        from scripts.check_compatibility_corpus_pass_gate import (
            compute_result_digest,
            compute_runtime_observations_digest,
        )

        payload = green_payload("l1_product")

        def mutate_unlabeled_and_undeclared(document):
            rows = [
                {"test_id": "tc::fs::0000", "api_family": "fs", "band": "core", "risk_band": "critical", "status": "pass"},
                {"test_id": "tc::http::0000", "api_family": "http", "band": "high-value", "risk_band": "high", "status": "pass"},
                {"test_id": "tc::url::0000", "api_family": "url", "band": "edge", "risk_band": "low", "status": "pass"},
                {"test_id": "tc::bad::0000", "api_family": "", "band": "custom", "risk_band": "low", "status": "pass"},
            ]
            document["per_test_results"] = rows
            document["totals"] = {
                "total_test_cases": 4,
                "passed_test_cases": 4,
                "failed_test_cases": 0,
                "errored_test_cases": 0,
                "skipped_test_cases": 0,
            }
            document["thresholds"] = {
                "overall_pass_rate_min_pct": 95.0,
                "per_family_pass_rate_min_pct": 80.0,
                "band_pass_rate_min_pct": {"core": 99.0, "high-value": 95.0, "edge": 90.0},
            }
            document["corpus"]["result_digest"] = compute_result_digest(rows)
            bind_runtime_observations(document)
            document["corpus"]["runtime_observations_digest"] = (
                compute_runtime_observations_digest(document)
            )

        corpus_path = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate_unlabeled_and_undeclared
        )
        errors = mod.validate_l1_corpus_binding(payload, corpus_path)
        assert any("missing non-empty `api_family`" in e for e in errors)
        assert any("undeclared band `custom`" in e for e in errors)

        def mutate_ci_gate_blocked(document):
            document["ci_gate"] = {"threshold_met": False, "release_blocked": True}

        corpus_path2 = self._write_corpus(
            tmp_path, payload["evidence"]["proof_carrying_effects"], mutate_ci_gate_blocked
        )
        errors2 = mod.validate_l1_corpus_binding(payload, corpus_path2)
        assert any("ci_gate reports threshold_met=false or release_blocked=true" in e for e in errors2)


class TestReleaseEvidenceBinding:
    def test_release_mode_accepts_fresh_source_bound_evidence(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        corpus_path, receipt_path = write_release_fixture(tmp_path, generated_at)
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--release-mode",
                "--artifacts-dir",
                str(tmp_path),
                "--corpus-results",
                str(corpus_path),
                "--close-receipt",
                str(receipt_path),
                "--expected-franken-node-revision",
                NODE_REVISION,
                "--expected-franken-engine-revision",
                ENGINE_REVISION,
                "--expected-release-run-url",
                RELEASE_RUN_URL,
                "--max-age-hours",
                "6",
                "--json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        report = json.loads(proc.stdout)
        assert report["verdict"] == "PASS"
        assert report["release_mode"] is True
        assert report["expected_source_revision"] == {
            "franken_node_commit": NODE_REVISION,
            "franken_engine_commit": ENGINE_REVISION,
        }

    def test_release_mode_rejects_dyad_corpus_even_when_other_evidence_is_green(
        self, tmp_path
    ):
        generated_at = datetime.now(timezone.utc).isoformat()
        corpus_path, receipt_path = write_release_fixture(tmp_path, generated_at)
        corpus = json.loads(corpus_path.read_text())
        corpus["corpus"]["lockstep_topology"] = "dyad"
        corpus["corpus"]["reference_runtimes"] = [
            runtime
            for runtime in corpus["corpus"]["reference_runtimes"]
            if runtime["runtime_id"] == "bun"
        ]
        corpus_path.write_text(json.dumps(corpus))

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--release-mode",
                "--artifacts-dir",
                str(tmp_path),
                "--corpus-results",
                str(corpus_path),
                "--close-receipt",
                str(receipt_path),
                "--expected-franken-node-revision",
                NODE_REVISION,
                "--expected-franken-engine-revision",
                ENGINE_REVISION,
                "--expected-release-run-url",
                RELEASE_RUN_URL,
                "--max-age-hours",
                "6",
                "--json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert report["verdict"] == "FAIL"
        assert "lockstep_topology must be 'triad'" in report["dimensions"][
            "l1_product"
        ]["error"]

    def test_source_mismatch_fails_closed(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        _, receipt_path = write_release_fixture(tmp_path, generated_at)
        receipt = json.loads(receipt_path.read_text())
        receipt["source_revision"]["franken_engine_commit"] = "5" * 40
        receipt_path.write_text(json.dumps(receipt))
        result = mod.check_release_receipt(
            receipt_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            expected_release_run_url=RELEASE_RUN_URL,
            max_age=timedelta(hours=6),
        )
        assert result["error"] is not None
        assert "does not match release source" in result["error"]

    def test_stale_receipt_fails_closed(self, tmp_path):
        generated_at = (datetime.now(timezone.utc) - timedelta(hours=7)).isoformat()
        _, receipt_path = write_release_fixture(tmp_path, generated_at)
        result = mod.check_release_receipt(
            receipt_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            expected_release_run_url=RELEASE_RUN_URL,
            max_age=timedelta(hours=6),
        )
        assert result["error"] is not None
        assert "is stale" in result["error"]

    def test_tampered_receipt_fails_closed(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        _, receipt_path = write_release_fixture(tmp_path, generated_at)
        receipt = json.loads(receipt_path.read_text())
        receipt["L2_engine_boundary_oracle"]["verdict"] = "RED"
        receipt_path.write_text(json.dumps(receipt))
        result = mod.check_release_receipt(
            receipt_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            expected_release_run_url=RELEASE_RUN_URL,
            max_age=timedelta(hours=6),
        )
        assert result["error"] is not None
        assert "tamper hash does not match" in result["error"]
        assert "L2_engine_boundary_oracle verdict is 'RED'" in result["error"]

    def test_rehashed_but_forged_receipt_signature_fails_closed(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        _, receipt_path = write_release_fixture(tmp_path, generated_at)
        receipt = json.loads(receipt_path.read_text())
        receipt["release_policy_linkage"]["verdict"] = "RED"
        core = copy.deepcopy(receipt)
        core.pop("tamper_evidence")
        canonical = json.dumps(
            core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode()
        preimage = (
            mod._CLOSE_RECEIPT_PREIMAGE_DOMAIN
            + len(canonical).to_bytes(8, "little")
            + canonical
        )
        digest = hashlib.sha256(preimage).hexdigest()
        receipt["tamper_evidence"]["sha256"] = f"sha256:{digest}"
        receipt["tamper_evidence"]["signature"]["signed_payload_sha256"] = digest
        receipt["tamper_evidence"]["signature"]["signature_hex"] = "0" * 128
        receipt_path.write_text(json.dumps(receipt))

        result = mod.check_release_receipt(
            receipt_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            expected_release_run_url=RELEASE_RUN_URL,
            max_age=timedelta(hours=6),
        )

        assert result["error"] is not None
        assert "Ed25519 signature verification failed" in result["error"]

    def test_release_workflow_executes_and_consumes_live_gate(self):
        workflow = (ROOT / ".github" / "workflows" / "dist.yml").read_text()
        required = [
            "release-certification:",
            "needs: release-certification",
            "ops compat-corpus-run",
            "./target/release/franken-node verify corpus",
            "--kind compatibility-report",
            "--report artifacts/13/compatibility_corpus_results.json",
            "--min-cases 1000",
            "/tmp/release_verify_corpus.json",
            "ops proof-carrying-evidence",
            "doctor close-condition",
            "--release-mode",
            "--expected-franken-node-revision",
            "--expected-franken-engine-revision",
            "--expected-release-run-url",
            "--max-age-hours",
            "NODE_VERSION: 22.14.0",
            "actions/setup-node@820762786026740c76f36085b0efc47a31fe5020",
            '--engine-ref "$FRANKEN_ENGINE_REVISION"',
            'test "$(git -C ../franken_engine rev-parse HEAD)" = "${FRANKEN_ENGINE_REVISION}"',
            "franken-node-release-certification-${GITHUB_SHA}.tar.xz",
            "FRANKEN_NODE_SOURCE_GIT_SHA: ${{ github.sha }}",
            "FRANKEN_ENGINE_SOURCE_GIT_SHA: ${{ env.FRANKEN_ENGINE_REVISION }}",
            "--require-node-reference",
        ]
        for token in required:
            assert token in workflow, f"dist workflow missing release gate token: {token}"
        dist_engine_match = re.search(
            r"^\s*FRANKEN_ENGINE_REVISION:\s*([0-9a-f]{40})\s*$",
            workflow,
            flags=re.MULTILINE,
        )
        assert dist_engine_match is not None, (
            "dist workflow must pin FRANKEN_ENGINE_REVISION to a full 40-hex commit SHA"
        )
        siblings_action = (
            ROOT / ".github" / "actions" / "franken-siblings" / "action.yml"
        ).read_text()
        siblings_engine_match = re.search(
            r"--engine-ref\s+([0-9a-f]{40})\b",
            siblings_action,
        )
        assert siblings_engine_match is not None, (
            "franken-siblings action must pin --engine-ref to a full 40-hex commit SHA"
        )
        assert dist_engine_match.group(1) == siblings_engine_match.group(1), (
            "dist.yml FRANKEN_ENGINE_REVISION must stay synchronized with "
            "franken-siblings --engine-ref "
            f"({dist_engine_match.group(1)} != {siblings_engine_match.group(1)})"
        )
        corpus_run_index = workflow.index("ops compat-corpus-run")
        semantic_verify_index = workflow.index(
            "./target/release/franken-node verify corpus"
        )
        operational_gate_index = workflow.index(
            "scripts/check_compatibility_corpus_pass_gate.py"
        )
        proof_index = workflow.index("ops proof-carrying-evidence")
        assert (
            corpus_run_index
            < semantic_verify_index
            < operational_gate_index
            < proof_index
        )
        assert workflow.count("/tmp/release_verify_corpus.json") >= 3
        assert "ref: main" not in workflow
        action_uses = re.findall(
            r"^\s*(?:-\s*)?uses:\s+([^\s#]+)", workflow, flags=re.MULTILINE
        )
        assert action_uses
        assert all(
            re.fullmatch(r"[^@]+@[0-9a-f]{40}", action) for action in action_uses
        ), f"dist workflow has mutable action references: {action_uses}"
