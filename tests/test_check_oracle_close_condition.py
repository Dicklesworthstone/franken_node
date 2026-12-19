"""Tests for scripts/check_oracle_close_condition.py (dual-oracle gate)."""

import copy
import hashlib
import hmac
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


def write_green_dimension(directory, dim):
    if dim["id"] == "l2_engine_boundary":
        for name in (dim["artifact"], "l2_engine_verdict.json", "test262_language_slice_cases.jsonl"):
            (directory / name).write_bytes((ORACLE_GATE_FIXTURES / "pass_v2" / name).read_bytes())
    else:
        (directory / dim["artifact"]).write_text(json.dumps(green_payload(dim["id"])))


NODE_REVISION = "1" * 40
ENGINE_REVISION = "2" * 40
FRANKENTUI_REVISION = "3" * 40
FASTAPI_RUST_REVISION = "4" * 40
SQLMODEL_RUST_REVISION = "5" * 40
DSR_REPOSITORY = "Dicklesworthstone/franken_node"
DSR_RUN_ID = "dsr-run-20261213-001"
DSR_ATTEMPT = 1
DSR_COMPILER = "rustc 1.97.0-nightly (nightly-2026-09-21)"
DSR_PROFILE = "release-enterprise"
DSR_BINARY_PATH = "target/release-enterprise/franken-node"
DSR_BINARY_SHA256 = f"sha256:{'7' * 64}"
LEGACY_GH_ACTIONS_RELEASE_RUN_URL = (
    "https://github.com/Dicklesworthstone/franken_node/actions/runs/123/attempts/1"
)
_RELEASE_TEST_PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIHVvAUl+RBwJjotTmYSsHtGGU1UKlx2A9uO7xYUCMeGB
-----END PRIVATE KEY-----
"""
_RELEASE_TEST_PUBLIC_KEY = "24fde2db8557b80e6279a658b42eddbfa84d37b28e28f3e4fb3f43d5c85955b0"
_RELEASE_TEST_KEY_ID = "f3b8a3095b9d8911"
_UNTRUSTED_TEST_PRIVATE_KEY = """-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEILmZdlJWD/0ly2l2Ijjvw5Wv1hxVESuJLpU8sckqplz/
-----END PRIVATE KEY-----
"""
_UNTRUSTED_TEST_PUBLIC_KEY = (
    "ec5b27c35700ac156cb1653a289dfbeba38a5a867d0d5a75fa6e92a14583cb00"
)
_UNTRUSTED_TEST_KEY_ID = mod.derive_artifact_signing_key_id(
    bytes.fromhex(_UNTRUSTED_TEST_PUBLIC_KEY)
)


def five_repo_pins(
    *,
    node=NODE_REVISION,
    engine=ENGINE_REVISION,
    frankentui=FRANKENTUI_REVISION,
    fastapi_rust=FASTAPI_RUST_REVISION,
    sqlmodel_rust=SQLMODEL_RUST_REVISION,
):
    return {
        "franken_node": node,
        "franken_engine": engine,
        "frankentui": frankentui,
        "fastapi_rust": fastapi_rust,
        "sqlmodel_rust": sqlmodel_rust,
    }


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


def release_corpus(proof, generated_at, *, case_count=None, topology="triad"):
    from scripts.check_compat_registry import release_corpus_snapshot
    from scripts.check_compatibility_corpus_pass_gate import compute_result_digest

    # Synthetic observations over the actual checkout inventory. Never release evidence.
    version, cases = release_corpus_snapshot()
    rows = [
        {
            "test_id": tid,
            "api_family": fixture.family,
            "band": fixture.band,
            "risk_band": fixture.risk_band,
            "status": "pass",
        }
        for tid, fixture in sorted(cases.items())[:case_count]
    ]
    case_count = len(rows)
    document = {
        "corpus": {
            "corpus_version": version,
            "policy_mode": "balanced",
            "provenance": "lockstep-oracle-run",
            "generated_at_utc": generated_at,
            "result_digest": compute_result_digest(rows),
            "source_revision": source_revision(),
        },
        "totals": {
            "total_test_cases": case_count,
            "passed_test_cases": case_count,
            "failed_test_cases": 0,
            "errored_test_cases": 0,
            "skipped_test_cases": 0,
        },
        "thresholds": {"overall_pass_rate_min_pct": 95.0},
        "per_test_results": rows,
        "proof_carrying_effects": proof,
    }
    return bind_runtime_observations(document, topology=topology)


def sign_release_receipt(preimage, *, private_key_pem=_RELEASE_TEST_PRIVATE_KEY):
    with tempfile.TemporaryDirectory(prefix="franken-node-test-signature-") as directory:
        directory_path = Path(directory)
        private_key_path = directory_path / "private-key.pem"
        payload_path = directory_path / "signed-preimage.bin"
        private_key_path.write_text(private_key_pem, encoding="utf-8")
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


def build_signed_dsr_receipt(
    corpus_path,
    l1_verdict_path,
    l2_verdict_path,
    l2_case_log_path,
    generated_at,
    *,
    started_at=None,
    run_id=DSR_RUN_ID,
    attempt=DSR_ATTEMPT,
    repository=DSR_REPOSITORY,
    run_status="completed",
    pins=None,
    compiler=DSR_COMPILER,
    profile=DSR_PROFILE,
    binary_path=DSR_BINARY_PATH,
    binary_sha256=DSR_BINARY_SHA256,
    l1_consumed=True,
    l2_consumed=True,
    verdict_override=None,
    private_key_pem=_RELEASE_TEST_PRIVATE_KEY,
    public_key_hex=_RELEASE_TEST_PUBLIC_KEY,
    key_id=_RELEASE_TEST_KEY_ID,
    signer_id="dsr-owner-authority",
):
    recomputed_l1 = mod.compute_l1_oracle_input_digest(corpus_path, l1_verdict_path)
    recomputed_l2 = mod.compute_l2_oracle_input_digest(l2_verdict_path, l2_case_log_path)
    computed_verdict = (
        "GREEN"
        if (
            run_status == "completed"
            and l1_consumed
            and l2_consumed
            and recomputed_l1["verdict"] == "GREEN"
            and recomputed_l2["verdict"] == "GREEN"
        )
        else "RED"
    )
    core = {
        "schema_version": mod.DSR_RELEASE_RECEIPT_SCHEMA,
        "provider": "dsr",
        "repository": repository,
        "run_id": run_id,
        "attempt": attempt,
        "started_at_utc": started_at or generated_at,
        "completed_at_utc": generated_at,
        "run_status": run_status,
        "source_pins": pins or five_repo_pins(),
        "build": {
            "compiler": compiler,
            "profile": profile,
            "binary_path": binary_path,
            "binary_sha256": binary_sha256,
        },
        "oracles": {
            "l1_product": {
                "artifact_path": "artifacts/oracle/l1_product_verdict.json",
                "corpus_results_path": "artifacts/13/compatibility_corpus_results.json",
                "recomputed_digest": recomputed_l1["digest"],
                "case_count": recomputed_l1["case_count"],
                "verdict": recomputed_l1["verdict"],
                "consumed": l1_consumed,
            },
            "l2_engine_boundary": {
                "artifact_path": "artifacts/oracle/l2_engine_boundary_verdict.json",
                "case_log_path": "artifacts/compat/test262_language_slice_cases.jsonl",
                "recomputed_digest": recomputed_l2["digest"],
                "case_count": recomputed_l2["case_count"],
                "verdict": recomputed_l2["verdict"],
                "consumed": l2_consumed,
            },
        },
        "consumed_oracles": ["L1_product_oracle", "L2_engine_boundary_oracle"],
        "verdict": verdict_override if verdict_override is not None else computed_verdict,
    }
    preimage = mod.dsr_release_receipt_signed_preimage(core)
    digest = hashlib.sha256(preimage).hexdigest()
    return {
        **core,
        "tamper_evidence": {
            "algorithm": "sha256",
            "canonicalization": "rfc8785-sorted-compact-json",
            "hash_scope": "core_without_tamper_evidence",
            "sha256": f"sha256:{digest}",
            "signature": {
                "algorithm": "ed25519",
                "public_key_hex": public_key_hex,
                "key_id": key_id,
                "signer_id": signer_id,
                "trust_scope": "dsr_release_completion",
                "signed_payload_sha256": digest,
                "signature_hex": sign_release_receipt(
                    preimage, private_key_pem=private_key_pem
                ),
            },
        },
    }


def release_receipt(
    generated_at,
    *,
    dsr_receipt=None,
    l1_verdict="GREEN",
    l2_verdict="GREEN",
    composite_verdict=None,
    historical_gh_url=None,
    private_key_pem=_RELEASE_TEST_PRIVATE_KEY,
    public_key_hex=_RELEASE_TEST_PUBLIC_KEY,
    key_id=_RELEASE_TEST_KEY_ID,
):
    if historical_gh_url is not None:
        linkage = {
            "verdict": "GREEN",
            "source": "github_actions_release_certification_context",
            "ci_outputs_accessible": True,
            "ci_output_ref": historical_gh_url,
            "consumed_oracles": ["L1_product_oracle", "L2_engine_boundary_oracle"],
        }
        comp = composite_verdict or "GREEN"
    else:
        assert dsr_receipt is not None
        dsr_verdict = dsr_receipt["verdict"]
        linkage_verdict = "GREEN" if dsr_verdict == "GREEN" else "RED"
        comp = (
            composite_verdict
            if composite_verdict is not None
            else (
                "GREEN"
                if (
                    l1_verdict == "GREEN"
                    and l2_verdict == "GREEN"
                    and linkage_verdict == "GREEN"
                )
                else "RED"
            )
        )
        linkage = {
            "verdict": linkage_verdict,
            "source": mod.DSR_RELEASE_LINKAGE_SOURCE,
            "ci_outputs_accessible": True,
            "ci_output_ref": (
                f"dsr://{dsr_receipt['repository']}/runs/"
                f"{dsr_receipt['run_id']}/attempts/{dsr_receipt['attempt']}"
            ),
            "consumed_oracles": ["L1_product_oracle", "L2_engine_boundary_oracle"],
            "dsr_linkage": {
                "provider": dsr_receipt["provider"],
                "repository": dsr_receipt["repository"],
                "run_id": dsr_receipt["run_id"],
                "attempt": dsr_receipt["attempt"],
                "started_at_utc": dsr_receipt["started_at_utc"],
                "completed_at_utc": dsr_receipt["completed_at_utc"],
                "run_status": dsr_receipt["run_status"],
                "dsr_receipt_sha256": dsr_receipt["tamper_evidence"]["sha256"],
                "signer_key_id": dsr_receipt["tamper_evidence"]["signature"]["key_id"],
                "signer_id": dsr_receipt["tamper_evidence"]["signature"]["signer_id"],
                "source_pins": dsr_receipt["source_pins"],
                "compiler": dsr_receipt["build"]["compiler"],
                "profile": dsr_receipt["build"]["profile"],
                "binary_path": dsr_receipt["build"]["binary_path"],
                "binary_sha256": dsr_receipt["build"]["binary_sha256"],
                "l1_recomputed_digest": dsr_receipt["oracles"]["l1_product"][
                    "recomputed_digest"
                ],
                "l2_recomputed_digest": dsr_receipt["oracles"]["l2_engine_boundary"][
                    "recomputed_digest"
                ],
                "consumption_authenticated": True,
                "receipt_verdict": dsr_verdict,
                "qualifies_for_release": dsr_verdict == "GREEN",
            },
        }
    dimensions = {
        "L1_product_oracle": l1_verdict,
        "L2_engine_boundary_oracle": l2_verdict,
        "release_policy_linkage": linkage["verdict"],
    }
    failing = [name for name, verdict in dimensions.items() if verdict != "GREEN"]
    core = {
        "schema_version": "oracle-close-condition-receipt/v1",
        "receipt_path": "artifacts/oracle/close_condition_receipt.json",
        "generated_at_utc": generated_at,
        "source_revision": source_revision(),
        "L1_product_oracle": {"verdict": l1_verdict},
        "L2_engine_boundary_oracle": {"verdict": l2_verdict},
        "release_policy_linkage": linkage,
        "composite_verdict": comp,
        "failing_dimensions": failing,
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
                "public_key_hex": public_key_hex,
                "key_id": key_id,
                "signed_payload_sha256": digest,
                "signature_hex": sign_release_receipt(
                    preimage, private_key_pem=private_key_pem
                ),
            },
        },
    }


def write_release_fixture(
    tmp_path,
    generated_at,
    *,
    case_count=None,
    topology="triad",
    l2_green=True,
    dsr_kwargs=None,
):
    l1 = green_payload("l1_product")
    l1["timestamp"] = generated_at
    l1["source_revision"] = source_revision()
    l1_verdict_path = tmp_path / "l1_product_verdict.json"
    l1_verdict_path.write_text(json.dumps(l1))

    corpus_path = tmp_path / "compatibility_corpus_results.json"
    corpus_path.write_text(
        json.dumps(
            release_corpus(
                l1["evidence"]["proof_carrying_effects"],
                generated_at,
                case_count=case_count,
                topology=topology,
            )
        )
    )

    l2_case_log_path = tmp_path / "test262_language_slice_cases.jsonl"
    if l2_green:
        l2_rows = [
            {
                "test_id": "language/z-case.js",
                "subdir": "z",
                "node_pass": True,
                "node_detail": "ok",
                "franken_pass": True,
                "franken_detail": "ok",
                "franken_exit_code": 0,
                "franken_timed_out": False,
            },
            {
                "test_id": "language/a-case.js",
                "subdir": "a",
                "node_pass": True,
                "node_detail": "ok",
                "franken_pass": True,
                "franken_detail": "ok",
                "franken_exit_code": 0,
                "franken_timed_out": False,
            },
        ]
        l2_verdict_val = "GREEN"
        l2_passed, l2_failed = 2, 0
    else:
        l2_rows = [
            {
                "test_id": "language/z-case.js",
                "subdir": "z",
                "node_pass": True,
                "node_detail": "ok",
                "franken_pass": True,
                "franken_detail": "ok",
                "franken_exit_code": 0,
                "franken_timed_out": False,
            },
            {
                "test_id": "language/a-case.js",
                "subdir": "a",
                "node_pass": True,
                "node_detail": "ok",
                "franken_pass": False,
                "franken_detail": "unexpected_error:TypeError",
                "franken_exit_code": 1,
                "franken_timed_out": False,
            },
        ]
        l2_verdict_val = "RED"
        l2_passed, l2_failed = 1, 1

    l2_case_log_path.write_text(
        "\n".join(json.dumps(row) for row in l2_rows) + "\n", encoding="utf-8"
    )
    l2_verdict_path = tmp_path / "l2_engine_boundary_verdict.json"
    l2_verdict_path.write_text(
        json.dumps(
            {
                "dimension": "l2_engine_boundary",
                "verdict": l2_verdict_val,
                "timestamp": generated_at,
                "source_revision": source_revision(),
                "evidence": {
                    "tests_passed": l2_passed,
                    "tests_failed": l2_failed,
                    "case_log_ref": "test262_language_slice_cases.jsonl",
                    "case_log_sha256": hashlib.sha256(l2_case_log_path.read_bytes()).hexdigest(),
                    "test262_language_slice": {
                        "executed": 2,
                        "franken_passed": l2_passed,
                        "franken_failed": l2_failed,
                        "franken_panics": 0,
                        "franken_timed_out": 0,
                    },
                },
            }
        )
    )

    (tmp_path / "l2_engine_verdict.json").write_bytes(l2_verdict_path.read_bytes())
    pub_path = tmp_path / "trusted_dsr.pub"
    pub_path.write_text(f"{_RELEASE_TEST_PUBLIC_KEY}\n", encoding="utf-8")
    untrusted_pub_path = tmp_path / "untrusted_dsr.pub"
    untrusted_pub_path.write_text(f"{_UNTRUSTED_TEST_PUBLIC_KEY}\n", encoding="utf-8")

    dsr_doc = build_signed_dsr_receipt(
        corpus_path,
        l1_verdict_path,
        l2_verdict_path,
        l2_case_log_path,
        generated_at,
        **(dsr_kwargs or {}),
    )
    dsr_receipt_path = tmp_path / "dsr_release_receipt.json"
    dsr_receipt_path.write_text(json.dumps(dsr_doc))

    close_receipt_doc = release_receipt(
        generated_at,
        dsr_receipt=dsr_doc,
        l1_verdict="GREEN",
        l2_verdict=l2_verdict_val,
    )
    close_receipt_path = tmp_path / "close_condition_receipt.json"
    close_receipt_path.write_text(json.dumps(close_receipt_doc))

    return {
        "artifacts_dir": tmp_path,
        "corpus_path": corpus_path,
        "l1_verdict_path": l1_verdict_path,
        "l2_verdict_path": l2_verdict_path,
        "l2_case_log_path": l2_case_log_path,
        "dsr_receipt_path": dsr_receipt_path,
        "close_receipt_path": close_receipt_path,
        "trusted_pub_path": pub_path,
        "untrusted_pub_path": untrusted_pub_path,
        "dsr_doc": dsr_doc,
    }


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
            write_green_dimension(tmp_path, dim)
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
        write_green_dimension(tmp_path, dim)
        result = mod.check_dimension(tmp_path, dim)
        assert result["dimension"] == "l2_engine_boundary"
        assert result["verdict"] == "GREEN"
        assert result["error"] is None

    def test_l2_pass_requires_matching_exit_phase_and_exception_after_rehash(self, tmp_path):
        dim = self._dim("l2_engine_boundary")
        base = ORACLE_GATE_FIXTURES / "pass_v2"
        doc = json.loads((base / dim["artifact"]).read_bytes())
        log = tmp_path / "test262_language_slice_cases.jsonl"
        first, second = map(json.loads, (base / log.name).read_bytes().splitlines())
        parse = dict(first, negative={"phase": "parse", "type": "SyntaxError"},
                     franken_detail="negative_matched:parse:SyntaxError", franken_exit_code=1)
        runtime = dict(first, negative={"phase": "runtime", "type": "ReferenceError"},
                       franken_detail="negative_matched:runtime:ReferenceError", franken_exit_code=1)
        valid = [first, parse, runtime, dict(first, node_pass=False, node_detail="unexpected_error:TypeError")]
        invalid = [
            *(dict(first, franken_exit_code=code) for code in (-9, None, False, 1, 101)),
            {k: v for k, v in first.items() if k != "franken_exit_code"},
            {k: v for k, v in first.items() if k != "franken_detail"},
            dict(first, franken_detail="unexpected_error:panic"),
            dict(first, franken_timed_out=True), dict(first, node_timed_out=True),
            dict(first, node_detail="timeout"), dict(first, node_timed_out=0),
            dict(parse, negative=None), dict(parse, negative=[]), dict(parse, franken_exit_code=0),
            dict(parse, franken_detail="negative_matched:runtime:SyntaxError"),
            dict(runtime, franken_detail="negative_matched:runtime:TypeError"),
            dict(runtime, franken_exit_code=101),
            dict(runtime, negative={"phase": "runtime", "type": "panic"},
                 franken_detail="negative_matched:runtime:panic"),
        ]
        for expected, cases in (("GREEN", valid), ("RED", invalid)):
            for case in cases:
                log.write_text(f"{json.dumps(case)}\n{json.dumps(second)}\n")
                doc["evidence"]["case_log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
                for name in (dim["artifact"], "l2_engine_verdict.json"):
                    (tmp_path / name).write_text(json.dumps(doc))
                result = mod.check_dimension(tmp_path, dim, require_green=False)
                assert result["verdict"] == expected, (case, result)
                try:
                    mod.compute_l2_oracle_input_digest(tmp_path / dim["artifact"], log)
                except ValueError:
                    assert expected == "RED", case
                else:
                    assert expected == "GREEN", case

    def test_l2_missing_or_drifted_mirror_fails_with_green_primary(self, tmp_path):
        dim = self._dim("l2_engine_boundary")
        base = ORACLE_GATE_FIXTURES / "pass_v2"
        for name in (dim["artifact"], "test262_language_slice_cases.jsonl"):
            (tmp_path / name).write_bytes((base / name).read_bytes())
        missing = mod.check_dimension(tmp_path, dim)
        assert missing["verdict"] == "RED"
        assert "l2_engine_verdict.json" in missing["error"]
        for group, key in (("source_revision", "franken_engine_commit"), ("evidence", "case_log_sha256")):
            mirror = json.loads((base / dim["artifact"]).read_bytes())
            mirror[group][key] = "0" + mirror[group][key][1:]
            (tmp_path / "l2_engine_verdict.json").write_text(json.dumps(mirror))
            drift = mod.check_dimension(tmp_path, dim, require_green=False)
            assert drift["verdict"] == "RED"
            assert "mirror disagrees" in drift["error"]

    def test_l2_recomputes_hash_and_counts_even_when_both_verdicts_match(self, tmp_path):
        dim = self._dim("l2_engine_boundary")
        write_green_dimension(tmp_path, dim)
        log = tmp_path / "test262_language_slice_cases.jsonl"
        original = log.read_bytes()
        log.write_bytes(original.replace(b'"ok"', b'"oK"', 1))
        drift = mod.check_dimension(tmp_path, dim)
        assert drift["verdict"] == "RED"
        assert "case_log_sha256" in drift["error"]
        log.write_bytes(original.replace(b'"franken_pass":true', b'"franken_pass":false', 1))
        doc = json.loads((tmp_path / dim["artifact"]).read_bytes())
        doc["evidence"]["case_log_sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
        for name in (dim["artifact"], "l2_engine_verdict.json"):
            (tmp_path / name).write_text(json.dumps(doc))
        mismatch = mod.check_dimension(tmp_path, dim)
        assert mismatch["verdict"] == "RED"
        assert "recomputed case log passed=1" in mismatch["error"]

    def test_l2_details_must_identify_the_same_source_pair_and_sample(self, tmp_path):
        dim = self._dim("l2_engine_boundary")
        write_green_dimension(tmp_path, dim)
        doc = json.loads((tmp_path / dim["artifact"]).read_bytes())
        doc["evidence"].update(
            details_ref="summary.json",
            test262_language_slice=dict(executed=2, franken_passed=2, franken_failed=0,
                                        franken_timed_out=0, franken_panics=0, test262_commit="b" * 40),
        )
        for name in (dim["artifact"], "l2_engine_verdict.json"):
            (tmp_path / name).write_text(json.dumps(doc))
        pins = dict(franken_node_git_sha=NODE_REVISION, franken_engine_commit=ENGINE_REVISION,
                    test262_commit="b" * 40)
        summary = dict(totals=dict(franken_passed=2, franken_failed=0), provenance=pins)
        path = tmp_path / "summary.json"
        path.write_text(json.dumps(summary))
        assert mod.check_dimension(tmp_path, dim)["error"] is None
        for key in pins:
            changed = copy.deepcopy(summary)
            changed["provenance"][key] = "0" + pins[key][1:]
            path.write_text(json.dumps(changed))
            result = mod.check_dimension(tmp_path, dim)
            assert result["verdict"] == "RED"
            assert key in result["error"]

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
    @staticmethod
    def _cli_release_args(fixture, *, extra_args=None, jsonl_out=None):
        cmd = [
            sys.executable,
            str(SCRIPT),
            "--release-mode",
            "--artifacts-dir",
            str(fixture["artifacts_dir"]),
            "--corpus-results",
            str(fixture["corpus_path"]),
            "--close-receipt",
            str(fixture["close_receipt_path"]),
            "--dsr-receipt",
            str(fixture["dsr_receipt_path"]),
            "--trusted-dsr-public-key",
            str(fixture["trusted_pub_path"]),
            "--l2-case-log",
            str(fixture["l2_case_log_path"]),
            "--expected-dsr-run-id",
            DSR_RUN_ID,
            "--expected-dsr-attempt",
            str(DSR_ATTEMPT),
            "--expected-repository",
            DSR_REPOSITORY,
            "--expected-franken-node-revision",
            NODE_REVISION,
            "--expected-franken-engine-revision",
            ENGINE_REVISION,
            "--expected-frankentui-revision",
            FRANKENTUI_REVISION,
            "--expected-fastapi-rust-revision",
            FASTAPI_RUST_REVISION,
            "--expected-sqlmodel-rust-revision",
            SQLMODEL_RUST_REVISION,
            "--expected-compiler",
            DSR_COMPILER,
            "--expected-profile",
            DSR_PROFILE,
            "--expected-binary-sha256",
            DSR_BINARY_SHA256,
            "--max-age-hours",
            "6",
            "--json",
        ]
        if jsonl_out is not None:
            cmd.extend(["--jsonl-out", str(jsonl_out)])
        if extra_args:
            cmd.extend(extra_args)
        return cmd

    def test_dsr_oracle_digests_cross_language_parity_pin_r62(self, tmp_path):
        """Cross-language parity pin mirrored in Rust close_condition.rs::dsr_oracle_digests_cross_language_parity_pin_r62."""
        generated_at = "2026-12-13T15:08:00+00:00"
        fixture = write_release_fixture(tmp_path, generated_at, case_count=2, l2_green=False)
        l2 = mod.compute_l2_oracle_input_digest(
            fixture["l2_verdict_path"], fixture["l2_case_log_path"]
        )
        assert l2["case_count"] == 2
        assert l2["passed_cases"] == 1
        assert l2["failed_cases"] == 1
        assert l2["verdict"] == "RED"
        assert hmac.compare_digest(
            l2["digest"],
            "sha256:1cbc121a31c45dfda70e2813b2d3340a665b50b9b9a428f1aed66ea213721694",
        )
        assert hmac.compare_digest(
            mod.derive_artifact_signing_key_id(bytes.fromhex(_RELEASE_TEST_PUBLIC_KEY)),
            _RELEASE_TEST_KEY_ID,
        )

    def test_l1_v2_input_digest_matches_rust_vector(self, tmp_path):
        from scripts.check_compatibility_corpus_pass_gate import (
            compute_result_digest, compute_runtime_observations_digest,
        )

        doc = release_corpus({}, "2026-12-13T15:08:00+00:00", case_count=2)
        metadata = doc["corpus"]
        metadata["corpus_version"] = "compat-corpus-test"
        for runtime in [*metadata["reference_runtimes"], metadata["product_runtime"]]:
            runtime["version"] += "-test"
        for i, row in enumerate(doc["per_test_results"]):
            row.update(test_id=f"tc-pass-{i}", api_family="fs", band=("core", "high-value")[i],
                       risk_band="low")
            for runtime in row["runtime_observations"]:
                row["runtime_observations"][runtime] = successful_runtime_observation(i + 1)
        metadata["result_digest"] = compute_result_digest(doc["per_test_results"])
        metadata["runtime_observations_digest"] = compute_runtime_observations_digest(doc)
        verdict = tmp_path / "verdict.json"
        verdict.write_text('{"verdict":"GREEN"}')
        assert mod._l1_digest_from_document(doc, verdict)["digest"] == (
            "sha256:750ff935ea8610c0addc95e83d644588843806caf45b037ff90ea25976d904d2"
        )

    def test_release_mode_accepts_signed_dsr_receipt_and_full_triad(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(tmp_path, generated_at, l2_green=True)
        jsonl_path = tmp_path / "release_audit.jsonl"
        proc = subprocess.run(
            self._cli_release_args(fixture, jsonl_out=jsonl_path),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 0, proc.stderr or proc.stdout
        report = json.loads(proc.stdout)
        assert report["verdict"] == "PASS"
        assert report["mode"] == "release_dsr"
        assert report["release_mode"] is True
        assert report["qualifies_for_release"] is True
        assert report["dsr_verification"]["consumption_authenticated"] is True
        assert report["dsr_verification"]["qualifies_for_release"] is True
        assert report["dsr_verification"]["signer_key_id"] == _RELEASE_TEST_KEY_ID
        assert report["dsr_verification"]["signer_id"] == "dsr-owner-authority"
        assert report["expected_source_pins"] == five_repo_pins()

        rows = [json.loads(line) for line in jsonl_path.read_text().splitlines() if line.strip()]
        assert len(rows) == 1
        row = rows[0]
        assert row["dsr_run_id"] == DSR_RUN_ID
        assert row["dsr_attempt"] == DSR_ATTEMPT
        assert row["dsr_signer_key_id"] == _RELEASE_TEST_KEY_ID
        assert row["dsr_signer_id"] == "dsr-owner-authority"
        assert row["close_receipt_key_id"] == _RELEASE_TEST_KEY_ID
        assert row["consumption_authenticated"] is True
        assert row["qualifies_for_release"] is True
        assert row["verdict"] == "PASS"
        assert row["reasons"] == []
        assert row["l1_recomputed_digest"].startswith("sha256:")
        assert row["l2_recomputed_digest"].startswith("sha256:")

    def test_release_mode_authenticates_consumption_on_measured_red_l2_oracle_and_keeps_composite_red(
        self, tmp_path
    ):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(tmp_path, generated_at, l2_green=False)
        jsonl_path = tmp_path / "red_audit.jsonl"
        proc = subprocess.run(
            self._cli_release_args(fixture, jsonl_out=jsonl_path),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert report["verdict"] == "FAIL"
        assert report["qualifies_for_release"] is False
        assert report["dsr_verification"]["consumption_authenticated"] is True
        assert report["dsr_verification"]["qualifies_for_release"] is False
        assert report["dsr_verification"]["receipt_verdict"] == "RED"
        assert "honestly consumed measured RED oracle" in report["dsr_verification"]["error"]
        row = json.loads(jsonl_path.read_text().splitlines()[0])
        assert row["consumption_authenticated"] is True
        assert row["qualifies_for_release"] is False
        assert row["verdict"] == "FAIL"
        assert row["reasons"]

    def test_release_mode_forbids_github_actions_url_and_historical_mode_is_readonly_nonqualifying(
        self, tmp_path
    ):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(tmp_path, generated_at, l2_green=True)

        # 1. Passing --expected-release-run-url in --release-mode must fail at CLI parse (exit 2).
        proc = subprocess.run(
            self._cli_release_args(
                fixture,
                extra_args=["--expected-release-run-url", LEGACY_GH_ACTIONS_RELEASE_RUN_URL],
            ),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 2
        assert "--expected-release-run-url is forbidden in --release-mode" in proc.stderr

        # 2. Mutually exclusive --release-mode + --historical-mode must fail (exit 2).
        proc_conflict = subprocess.run(
            self._cli_release_args(fixture, extra_args=["--historical-mode"]),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc_conflict.returncode == 2
        assert "mutually exclusive" in proc_conflict.stderr

        # 3. --historical-mode inspects a legacy GH Actions receipt read-only and NEVER qualifies.
        legacy_path = tmp_path / "historical_gh_receipt.json"
        legacy_path.write_text(
            json.dumps(
                release_receipt(generated_at, historical_gh_url=LEGACY_GH_ACTIONS_RELEASE_RUN_URL)
            )
        )
        jsonl_path = tmp_path / "historical_audit.jsonl"
        proc_hist = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--historical-mode",
                "--close-receipt",
                str(legacy_path),
                "--jsonl-out",
                str(jsonl_path),
                "--json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc_hist.returncode == 0, proc_hist.stderr or proc_hist.stdout
        hist_report = json.loads(proc_hist.stdout)
        assert hist_report["mode"] == "historical_readonly"
        assert hist_report["historical_only"] is True
        assert hist_report["qualifies_for_release"] is False
        assert hist_report["verdict"] == "NONQUALIFYING_HISTORICAL"
        assert hist_report["historical_receipt"]["signature_valid"] is True
        assert (
            hist_report["historical_receipt"]["ci_output_ref"]
            == LEGACY_GH_ACTIONS_RELEASE_RUN_URL
        )

    def test_release_mode_rejects_dyad_corpus_even_when_other_evidence_is_green(
        self, tmp_path
    ):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(
            tmp_path, generated_at, topology="dyad", l2_green=True
        )
        proc = subprocess.run(
            self._cli_release_args(fixture),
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

    def test_release_case_identity_and_missing_floor_declarations(self):
        doc = release_corpus({}, datetime.now(timezone.utc).isoformat())
        rows = doc["per_test_results"]
        rows.reverse()
        assert not mod._release_corpus_findings(doc)
        for field, value in (
            ("test_id", "invented"), ("test_id", rows[1]["test_id"]),
            ("api_family", "unrelated"), ("band", "other"), ("risk_band", "unknown"),
            ("status", "skip"),
        ):
            changed = dict(doc, per_test_results=[{**rows[0], field: value}, *rows[1:]])
            assert mod._release_corpus_findings(changed), field
        stale = dict(doc, corpus={**doc["corpus"], "corpus_version": "previous"})
        assert "corpus_version" in str(mod._release_corpus_findings(stale))
        permissive = dict(doc, corpus={**doc["corpus"], "policy_mode": "legacy-risky"})
        assert "balanced or strict" in str(mod._release_corpus_findings(permissive))

        # Isolate each floor. All of these reports clear the overall floor.
        for matches, allowed, scope in (
            (lambda row: row["band"] == "core", 5, "bands=['core']"),
            (lambda row: row["api_family"] == "cluster" and row["band"] == "high-value",
             6, "families=['cluster']"),
        ):
            candidates = [row for row in copy.deepcopy(rows) if matches(row)]
            by_id = {row["test_id"]: row for row in candidates}
            report = dict(doc, per_test_results=[by_id.get(row["test_id"], row) for row in rows])
            for row in candidates[:allowed]:
                row["status"] = "fail"
            assert not mod._release_corpus_findings(report)
            candidates[allowed]["status"] = "fail"
            assert scope in str(mod._release_corpus_findings(report))

    def test_signed_observation_cannot_be_relabelled_as_another_valid_policy(self, tmp_path):
        fixture = write_release_fixture(tmp_path, datetime.now(timezone.utc).isoformat())
        path = fixture["corpus_path"]
        report = json.loads(path.read_text())
        report["corpus"]["policy_mode"] = "strict"
        path.write_text(json.dumps(report))
        proc = subprocess.run(
            self._cli_release_args(fixture), cwd=ROOT, capture_output=True, text=True, timeout=30
        )
        assert proc.returncode == 1
        verdict = json.loads(proc.stdout)
        assert verdict["qualifies_for_release"] is False
        assert "does not match live recomputed" in verdict["dsr_verification"]["error"]

    def test_release_mode_rejects_signed_1000_case_subset(self, tmp_path):
        fixture = write_release_fixture(
            tmp_path, datetime.now(timezone.utc).isoformat(), case_count=1000, l2_green=True
        )
        proc = subprocess.run(
            self._cli_release_args(fixture), cwd=ROOT, capture_output=True, text=True, timeout=30
        )
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert report["qualifies_for_release"] is False
        for dimension in (report["dimensions"]["l1_product"], report["dsr_verification"]):
            assert "inventory mismatch" in dimension["error"]

    def test_release_mode_rejects_under_1000_l1_cases_even_when_signed(self, tmp_path):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(tmp_path, generated_at, case_count=20, l2_green=True)
        proc = subprocess.run(
            self._cli_release_args(fixture),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert report["verdict"] == "FAIL"
        assert report["qualifies_for_release"] is False
        assert "at least 1000 L1 corpus cases, got 20" in report["dimensions"]["l1_product"]["error"]
        assert "at least 1000 L1 corpus cases, got 20" in report["dsr_verification"]["error"]

    def test_dsr_negative_controls_fail_closed(self, tmp_path):
        now = datetime(2026, 12, 13, 15, 30, 0, tzinfo=timezone.utc)
        fresh = (now - timedelta(minutes=20)).isoformat()
        fixture = write_release_fixture(tmp_path, fresh, l2_green=True)
        trusted_key = mod.load_trusted_ed25519_public_key(fixture["trusted_pub_path"])
        untrusted_key = mod.load_trusted_ed25519_public_key(fixture["untrusted_pub_path"])

        def verify(**overrides):
            kwargs = dict(
                receipt_path=fixture["dsr_receipt_path"],
                trusted_public_key=trusted_key,
                expected_repository=DSR_REPOSITORY,
                expected_dsr_run_id=DSR_RUN_ID,
                expected_dsr_attempt=DSR_ATTEMPT,
                expected_source_pins=five_repo_pins(),
                corpus_results_path=fixture["corpus_path"],
                l1_verdict_path=fixture["l1_verdict_path"],
                l2_verdict_path=fixture["l2_verdict_path"],
                l2_case_log_path=fixture["l2_case_log_path"],
                max_age=timedelta(hours=6),
                expected_compiler=DSR_COMPILER,
                expected_profile=DSR_PROFILE,
                expected_binary_sha256=DSR_BINARY_SHA256,
                now=now,
            )
            kwargs.update(overrides)
            return mod.verify_dsr_release_receipt(**kwargs)

        # Baseline passes.
        ok = verify()
        assert ok["consumption_authenticated"] is True
        assert ok["qualifies_for_release"] is True
        assert ok["error"] is None

        # 1. Missing receipt.
        missing = verify(receipt_path=tmp_path / "does_not_exist.json")
        assert missing["present"] is False
        assert missing["consumption_authenticated"] is False
        assert "not found" in missing["error"]

        # 2. Wrong / untrusted key (receipt validly self-signed by a different key).
        wrong_key = verify(trusted_public_key=untrusted_key)
        assert wrong_key["consumption_authenticated"] is False
        assert "does not match trusted /dsr key" in wrong_key["error"]

        # 3. Wrong run_id & wrong attempt.
        wrong_run = verify(expected_dsr_run_id="dsr-other-run")
        assert wrong_run["consumption_authenticated"] is False
        assert "run_id" in wrong_run["error"]
        wrong_attempt = verify(expected_dsr_attempt=2)
        assert wrong_attempt["consumption_authenticated"] is False
        assert "attempt" in wrong_attempt["error"]

        # 4. Changed 5th source pin (sqlmodel_rust).
        bad_pins = five_repo_pins(sqlmodel_rust="9" * 40)
        wrong_pin = verify(expected_source_pins=bad_pins)
        assert wrong_pin["consumption_authenticated"] is False
        assert "source_pins.sqlmodel_rust" in wrong_pin["error"]

        # 5. Wrong compiler / profile / binary sha256.
        wrong_compiler = verify(expected_compiler="rustc stable")
        assert "build.compiler" in wrong_compiler["error"]
        wrong_profile = verify(expected_profile="debug")
        assert "build.profile" in wrong_profile["error"]
        wrong_bin = verify(expected_binary_sha256=f"sha256:{'a' * 64}")
        assert "build.binary_sha256" in wrong_bin["error"]

        # 6. Stale receipt & future-skewed receipt.
        stale = verify(now=now + timedelta(hours=7))
        assert stale["consumption_authenticated"] is False
        assert "is stale" in stale["error"]
        future_skew = verify(now=now - timedelta(hours=1))
        assert future_skew["consumption_authenticated"] is False
        assert "in the future" in future_skew["error"]

        # 7. Tampered L2 case observation breaks recomputed digest even without modifying receipt.
        l2_tampered_log = tmp_path / "l2_tampered.jsonl"
        l2_tampered_log.write_text(
            fixture["l2_case_log_path"].read_text().replace("language/z-case.js", "language/z-tampered.js")
        )
        bad_l2 = verify(l2_case_log_path=l2_tampered_log)
        assert bad_l2["consumption_authenticated"] is False
        assert "case_log_sha256" in bad_l2["error"]
        # Even if the local pin is also changed, the signed digest still binds
        # the original observations.
        changed_primary = json.loads(fixture["l2_verdict_path"].read_bytes())
        changed_primary["evidence"]["case_log_sha256"] = hashlib.sha256(l2_tampered_log.read_bytes()).hexdigest()
        forged_path = tmp_path / "changed_primary.json"
        forged_path.write_text(json.dumps(changed_primary))
        bad_l2 = verify(l2_case_log_path=l2_tampered_log, l2_verdict_path=forged_path)
        assert bad_l2["consumption_authenticated"] is False
        assert "L2 recomputed_digest" in bad_l2["error"]

        # 8. Incomplete consumption (consumed=False).
        incomplete_path = tmp_path / "dsr_incomplete.json"
        incomplete_path.write_text(
            json.dumps(
                build_signed_dsr_receipt(
                    fixture["corpus_path"],
                    fixture["l1_verdict_path"],
                    fixture["l2_verdict_path"],
                    fixture["l2_case_log_path"],
                    fresh,
                    l2_consumed=False,
                )
            )
        )
        incomplete = verify(receipt_path=incomplete_path)
        assert incomplete["consumption_authenticated"] is False
        assert "did not consume L2_engine_boundary_oracle" in incomplete["error"]

        # 9. Failed run status.
        failed_path = tmp_path / "dsr_failed.json"
        failed_path.write_text(
            json.dumps(
                build_signed_dsr_receipt(
                    fixture["corpus_path"],
                    fixture["l1_verdict_path"],
                    fixture["l2_verdict_path"],
                    fixture["l2_case_log_path"],
                    fresh,
                    run_status="failed",
                )
            )
        )
        failed = verify(receipt_path=failed_path)
        assert failed["consumption_authenticated"] is False
        assert "must be 'completed'" in failed["error"]

        # 10. Mixed verdict: GREEN /dsr receipt over RED L2 oracle fails closed.
        red_dir = tmp_path / "red_mixed"
        red_dir.mkdir()
        red_fixture = write_release_fixture(
            red_dir,
            fresh,
            l2_green=False,
            dsr_kwargs={"verdict_override": "GREEN"},
        )
        mixed = mod.verify_dsr_release_receipt(
            red_fixture["dsr_receipt_path"],
            trusted_public_key=trusted_key,
            expected_repository=DSR_REPOSITORY,
            expected_dsr_run_id=DSR_RUN_ID,
            expected_dsr_attempt=DSR_ATTEMPT,
            expected_source_pins=five_repo_pins(),
            corpus_results_path=red_fixture["corpus_path"],
            l1_verdict_path=red_fixture["l1_verdict_path"],
            l2_verdict_path=red_fixture["l2_verdict_path"],
            l2_case_log_path=red_fixture["l2_case_log_path"],
            max_age=timedelta(hours=6),
            now=now,
        )
        assert mixed["consumption_authenticated"] is False
        assert mixed["qualifies_for_release"] is False
        assert "contradicts oracle verdicts" in mixed["error"]

    def test_close_receipt_source_mismatch_stale_tampered_forged_and_untrusted_key_fail_closed(
        self, tmp_path
    ):
        generated_at = datetime.now(timezone.utc).isoformat()
        fixture = write_release_fixture(tmp_path, generated_at, l2_green=True)
        trusted_key = mod.load_trusted_ed25519_public_key(fixture["trusted_pub_path"])
        untrusted_key = mod.load_trusted_ed25519_public_key(fixture["untrusted_pub_path"])
        dsr_ver = mod.verify_dsr_release_receipt(
            fixture["dsr_receipt_path"],
            trusted_public_key=trusted_key,
            expected_repository=DSR_REPOSITORY,
            expected_dsr_run_id=DSR_RUN_ID,
            expected_dsr_attempt=DSR_ATTEMPT,
            expected_source_pins=five_repo_pins(),
            corpus_results_path=fixture["corpus_path"],
            l1_verdict_path=fixture["l1_verdict_path"],
            l2_verdict_path=fixture["l2_verdict_path"],
            l2_case_log_path=fixture["l2_case_log_path"],
            max_age=timedelta(hours=6),
        )
        assert dsr_ver["qualifies_for_release"] is True

        # 1. GH Actions URL is refused even on direct check_release_receipt call.
        gh_res = mod.check_release_receipt(
            fixture["close_receipt_path"],
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            expected_release_run_url=LEGACY_GH_ACTIONS_RELEASE_RUN_URL,
            max_age=timedelta(hours=6),
        )
        assert "nonqualifying under /dsr-only policy" in gh_res["error"]

        # 2. Untrusted close-receipt signer key rejected (self-signed key bypass blocked).
        untrusted_res = mod.check_release_receipt(
            fixture["close_receipt_path"],
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            max_age=timedelta(hours=6),
            trusted_close_receipt_public_key=untrusted_key,
            dsr_verification=dsr_ver,
        )
        assert "does not match trusted public key" in untrusted_res["error"]

        # 3. Source mismatch rejected.
        receipt = json.loads(fixture["close_receipt_path"].read_text())
        mismatch_path = tmp_path / "mismatch_close.json"
        bad_src = copy.deepcopy(receipt)
        bad_src["source_revision"]["franken_engine_commit"] = "9" * 40
        mismatch_path.write_text(json.dumps(bad_src))
        src_res = mod.check_release_receipt(
            mismatch_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            max_age=timedelta(hours=6),
            trusted_close_receipt_public_key=trusted_key,
            dsr_verification=dsr_ver,
        )
        assert "does not match release source" in src_res["error"]

        # 4. Stale close receipt rejected.
        stale_res = mod.check_release_receipt(
            fixture["close_receipt_path"],
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            max_age=timedelta(hours=6),
            trusted_close_receipt_public_key=trusted_key,
            dsr_verification=dsr_ver,
            now=datetime.now(timezone.utc) + timedelta(hours=7),
        )
        assert "is stale" in stale_res["error"]

        # 5. Tampered close receipt rejected.
        tampered_path = tmp_path / "tampered_close.json"
        tampered = copy.deepcopy(receipt)
        tampered["L2_engine_boundary_oracle"]["verdict"] = "RED"
        tampered_path.write_text(json.dumps(tampered))
        tamp_res = mod.check_release_receipt(
            tampered_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            max_age=timedelta(hours=6),
            trusted_close_receipt_public_key=trusted_key,
            dsr_verification=dsr_ver,
        )
        assert "tamper hash does not match" in tamp_res["error"]
        assert "L2_engine_boundary_oracle verdict is 'RED'" in tamp_res["error"]

        # 6. Rehashed but forged signature rejected.
        forged_path = tmp_path / "forged_close.json"
        forged = copy.deepcopy(receipt)
        forged["release_policy_linkage"]["verdict"] = "RED"
        core = copy.deepcopy(forged)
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
        forged["tamper_evidence"]["sha256"] = f"sha256:{digest}"
        forged["tamper_evidence"]["signature"]["signed_payload_sha256"] = digest
        forged["tamper_evidence"]["signature"]["signature_hex"] = "0" * 128
        forged_path.write_text(json.dumps(forged))
        forged_res = mod.check_release_receipt(
            forged_path,
            expected_franken_node=NODE_REVISION,
            expected_franken_engine=ENGINE_REVISION,
            max_age=timedelta(hours=6),
            trusted_close_receipt_public_key=trusted_key,
            dsr_verification=dsr_ver,
        )
        assert "Ed25519 signature verification failed" in forged_res["error"]

    def test_exact_old_vs_new_acceptance_split_with_case_ids(self, tmp_path):
        """Publish and enforce the exact 4-bucket acceptance split (Rule 0.5 #1 & bd-reality-20260923-26n9r.62).

        Buckets (12 named cases):
          - old_only (3): accepted by legacy GH-Actions-URL gate, REJECTED by new /dsr gate:
              R62-OLD-01: GitHub Actions URL syntax + self-signed close receipt (no /dsr receipt)
              R62-OLD-02: 20-case L1 triad corpus + GH Actions URL (below 1000-case floor)
              R62-OLD-03: Self-signed close receipt with untrusted Ed25519 key + missing L2 artifact
          - new_only (1): REJECTED by legacy GH-Actions-URL gate (no GH URL), ACCEPTED by new /dsr gate:
              R62-NEW-01: Signed /dsr completion receipt (trusted key, 5 pins, >=1000 L1, recomputed L1+L2 digests)
          - both (2): ACCEPTED by both legacy and new gates:
              R62-BOTH-01: Local 3-dimension GREEN diagnostic check (non-release mode)
              R62-BOTH-02: Consistency-mode honest RED L1 artifact check (non-release mode)
          - neither (6): REJECTED by both legacy and new gates:
              R62-NEITHER-01: Dyad L1 corpus in release mode
              R62-NEITHER-02: Stale (> max_age_hours) release receipt
              R62-NEITHER-03: Forged / tampered Ed25519 signature
              R62-NEITHER-04: Mismatched source revision commit
              R62-NEITHER-05: Authenticated /dsr consumption of measured RED L2 oracle (stays FAIL/RED)
              R62-NEITHER-06: Mixed GREEN /dsr receipt contradicting RED L2 oracle
        """
        generated_at = datetime.now(timezone.utc).isoformat()
        results: dict[str, tuple[str, bool]] = {}

        # R62-NEW-01 (new_only -> PASS under new gate)
        d_new = tmp_path / "R62-NEW-01"
        d_new.mkdir()
        fx_new = write_release_fixture(d_new, generated_at, l2_green=True)
        p_new = subprocess.run(
            self._cli_release_args(fx_new),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-NEW-01"] = ("new_only", p_new.returncode == 0)

        # R62-OLD-01 (old_only -> REJECTED under new gate)
        p_old1 = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--release-mode",
                "--artifacts-dir",
                str(d_new),
                "--corpus-results",
                str(fx_new["corpus_path"]),
                "--close-receipt",
                str(fx_new["close_receipt_path"]),
                "--expected-franken-node-revision",
                NODE_REVISION,
                "--expected-franken-engine-revision",
                ENGINE_REVISION,
                "--expected-release-run-url",
                LEGACY_GH_ACTIONS_RELEASE_RUN_URL,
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
        results["R62-OLD-01"] = ("old_only", p_old1.returncode == 0)

        # R62-OLD-02 (20-case corpus -> REJECTED under new gate)
        d_old2 = tmp_path / "R62-OLD-02"
        d_old2.mkdir()
        fx_old2 = write_release_fixture(d_old2, generated_at, case_count=20, l2_green=True)
        p_old2 = subprocess.run(
            self._cli_release_args(fx_old2),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-OLD-02"] = ("old_only", p_old2.returncode == 0)

        # R62-OLD-03 (self-signed untrusted key -> REJECTED under new gate)
        p_old3 = subprocess.run(
            self._cli_release_args(
                fx_new,
                extra_args=[
                    "--trusted-close-receipt-public-key",
                    str(fx_new["untrusted_pub_path"]),
                ],
            ),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-OLD-03"] = ("old_only", p_old3.returncode == 0)

        # R62-BOTH-01 (local 3-dimension GREEN -> PASS under both)
        d_both1 = tmp_path / "R62-BOTH-01"
        d_both1.mkdir()
        for dim in mod.REQUIRED_DIMENSIONS:
            write_green_dimension(d_both1, dim)
        p_both1 = subprocess.run(
            [sys.executable, str(SCRIPT), "--artifacts-dir", str(d_both1), "--json"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-BOTH-01"] = ("both", p_both1.returncode == 0)

        # R62-BOTH-02 (consistency mode honest RED L1 -> PASS under both)
        d_both2 = tmp_path / "R62-BOTH-02"
        d_both2.mkdir()
        for dim in mod.REQUIRED_DIMENSIONS:
            if dim["id"] == "l2_engine_boundary":
                write_green_dimension(d_both2, dim)
                continue
            payload = green_payload(dim["id"])
            if dim["id"] == "l1_product":
                payload["verdict"] = "RED"
            (d_both2 / dim["artifact"]).write_text(json.dumps(payload))
        p_both2 = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--consistency-mode",
                "--artifacts-dir",
                str(d_both2),
                "--json",
            ],
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-BOTH-02"] = ("both", p_both2.returncode == 0)

        # R62-NEITHER-01 (dyad corpus -> REJECTED)
        d_n1 = tmp_path / "R62-NEITHER-01"
        d_n1.mkdir()
        fx_n1 = write_release_fixture(d_n1, generated_at, topology="dyad", l2_green=True)
        p_n1 = subprocess.run(self._cli_release_args(fx_n1), cwd=ROOT, check=False, capture_output=True, text=True, timeout=30)
        results["R62-NEITHER-01"] = ("neither", p_n1.returncode == 0)

        # R62-NEITHER-02 (stale receipt -> REJECTED)
        d_n2 = tmp_path / "R62-NEITHER-02"
        d_n2.mkdir()
        stale_ts = (datetime.now(timezone.utc) - timedelta(hours=8)).isoformat()
        fx_n2 = write_release_fixture(d_n2, stale_ts, l2_green=True)
        p_n2 = subprocess.run(self._cli_release_args(fx_n2), cwd=ROOT, check=False, capture_output=True, text=True, timeout=30)
        results["R62-NEITHER-02"] = ("neither", p_n2.returncode == 0)

        # R62-NEITHER-03 (forged signature -> REJECTED)
        d_n3 = tmp_path / "R62-NEITHER-03"
        d_n3.mkdir()
        fx_n3 = write_release_fixture(d_n3, generated_at, l2_green=True)
        forged_dsr = json.loads(fx_n3["dsr_receipt_path"].read_text())
        forged_dsr["tamper_evidence"]["signature"]["signature_hex"] = "0" * 128
        fx_n3["dsr_receipt_path"].write_text(json.dumps(forged_dsr))
        p_n3 = subprocess.run(self._cli_release_args(fx_n3), cwd=ROOT, check=False, capture_output=True, text=True, timeout=30)
        results["R62-NEITHER-03"] = ("neither", p_n3.returncode == 0)

        # R62-NEITHER-04 (source mismatch -> REJECTED)
        p_n4 = subprocess.run(
            self._cli_release_args(fx_new, extra_args=["--expected-sqlmodel-rust-revision", "9" * 40]),
            cwd=ROOT,
            check=False,
            capture_output=True,
            text=True,
            timeout=30,
        )
        results["R62-NEITHER-04"] = ("neither", p_n4.returncode == 0)

        # R62-NEITHER-05 (authenticated consumption of RED L2 oracle -> stays FAIL)
        d_n5 = tmp_path / "R62-NEITHER-05"
        d_n5.mkdir()
        fx_n5 = write_release_fixture(d_n5, generated_at, l2_green=False)
        p_n5 = subprocess.run(self._cli_release_args(fx_n5), cwd=ROOT, check=False, capture_output=True, text=True, timeout=30)
        results["R62-NEITHER-05"] = ("neither", p_n5.returncode == 0)

        # R62-NEITHER-06 (mixed GREEN over RED L2 -> REJECTED)
        d_n6 = tmp_path / "R62-NEITHER-06"
        d_n6.mkdir()
        fx_n6 = write_release_fixture(
            d_n6, generated_at, l2_green=False, dsr_kwargs={"verdict_override": "GREEN"}
        )
        p_n6 = subprocess.run(self._cli_release_args(fx_n6), cwd=ROOT, check=False, capture_output=True, text=True, timeout=30)
        results["R62-NEITHER-06"] = ("neither", p_n6.returncode == 0)

        buckets = {"old_only": [], "new_only": [], "both": [], "neither": []}
        for case_id, (bucket, new_accepted) in results.items():
            buckets[bucket].append(case_id)
            expected_new_accept = bucket in ("new_only", "both")
            assert new_accepted is expected_new_accept, (
                f"{case_id} ({bucket}): expected new_accepted={expected_new_accept}, got {new_accepted}"
            )
        assert len(buckets["old_only"]) == 3
        assert len(buckets["new_only"]) == 1
        assert len(buckets["both"]) == 2
        assert len(buckets["neither"]) == 6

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
            "NODE_VERSION: 26.3.0",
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
