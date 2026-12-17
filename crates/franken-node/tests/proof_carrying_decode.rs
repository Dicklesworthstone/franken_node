//! Determinism property tests for proof-carrying decode repair artifacts.

use frankenengine_node::repair::proof_carrying_decode::{
    AlgorithmId, Fragment, ProofCarryingDecodeError, ProofCarryingDecoder, ProofMode,
    ProofVerificationApi, VerificationResult,
};
use proptest::prelude::*;
use proptest::string::string_regex;

const MAX_ALGORITHM_ID_BYTES: usize = 256;

fn deterministic_decoder() -> ProofCarryingDecoder {
    ProofCarryingDecoder::new(ProofMode::Mandatory, "test-signer", "test-secret")
}

#[test]
fn register_algorithm_rejects_overlong_and_control_ids() {
    let mut decoder = deterministic_decoder();
    let overlong_id = "x".repeat(MAX_ALGORITHM_ID_BYTES + 1);
    let overlong_err = decoder
        .register_algorithm(AlgorithmId::new(&overlong_id))
        .expect_err("overlong algorithm_id must fail closed");

    assert!(matches!(
        overlong_err,
        ProofCarryingDecodeError::ReconstructionFailed { .. }
    ));
    assert!(overlong_err.to_string().contains("exceeds maximum length"));

    let mut decoder = deterministic_decoder();
    let control_err = decoder
        .register_algorithm(AlgorithmId::new("algo\r\nINJECT"))
        .expect_err("control-character algorithm_id must fail closed");

    assert!(matches!(
        control_err,
        ProofCarryingDecodeError::ReconstructionFailed { .. }
    ));
    assert!(control_err.to_string().contains("control characters"));
    assert!(!control_err.to_string().contains("INJECT"));

    let mut decoder = deterministic_decoder();
    let at_limit_id = "y".repeat(MAX_ALGORITHM_ID_BYTES);
    decoder
        .register_algorithm(AlgorithmId::new(&at_limit_id))
        .expect("algorithm_id at length limit should be accepted");
    assert!(
        decoder
            .registered_algorithms()
            .iter()
            .any(|algorithm| algorithm.as_str() == at_limit_id)
    );
}

#[test]
fn rejected_lookups_never_echo_invalid_text_or_emit_proofs() {
    let mut decoder = deterministic_decoder();
    let fragments = [Fragment {
        fragment_id: "one".into(),
        data: vec![1],
    }];
    for (name, reason) in [
        ("bad\r\nnext".to_string(), "control characters"),
        ("é".repeat(MAX_ALGORITHM_ID_BYTES / 2 + 1), "maximum length"),
    ] {
        let err = decoder
            .decode("widget", &fragments, &AlgorithmId::new(&name), 1, "lookup")
            .expect_err("invalid lookup must be rejected before registry diagnostics");
        assert!(matches!(
            err,
            ProofCarryingDecodeError::ReconstructionFailed { object_id, reason: ref message }
                if object_id == "widget" && message.contains(reason) && !message.contains(&name)
        ));
    }
    assert!(decoder.audit_log().is_empty());
    let id = AlgorithmId::new("é".repeat(MAX_ALGORITHM_ID_BYTES / 2));
    decoder.register_algorithm(id.clone()).unwrap();
    let valid = decoder
        .decode("widget", &fragments, &id, 1, "lookup")
        .unwrap();
    assert_eq!(valid.proof.unwrap().algorithm_id, id);
    assert_eq!(decoder.audit_log().len(), 1);
}

#[test]
fn signed_reconstruction_matches_independent_v3_vector() {
    // Computed offline with Python hashlib, length-prefixed UTF-8/bytes and
    // little-endian u64 counts. The empty middle fragment still has a digest.
    let originals = [
        "e84297476d8543b339a9a0a4d998e462da9e2717a836488bbb03694698bab539".to_string(),
        "18c40e080084aee2eda3d9ea1bbcb24f2b21e8721f630e31b483e4c0c773ddc7".to_string(),
        "b0f048b1f8c47438d56fdda93f4423cf007651a79b9a82f8e3296a4477fd52ca".to_string(),
    ];
    let output = "05ac1dbf009e630644ddbbc625538d4aa4051097c450b2096cdbe5097a92f0e0";
    let fragments = [
        ("left", vec![0, 255]),
        ("กลาง", vec![]),
        ("right", vec![1, 0, 254]),
    ]
    .map(|(id, data)| Fragment {
        fragment_id: id.into(),
        data,
    });
    let mut decoder = deterministic_decoder();
    let algorithm = AlgorithmId::new("simple_concat");
    let decoded = decoder
        .decode("widget", &fragments, &algorithm, u64::MAX, "rebuild")
        .unwrap();
    assert_eq!(decoded.output_data, [0, 255, 1, 0, 254]);
    let mut proof = decoded.proof.expect("mandatory proof");
    assert_eq!(proof.input_fragment_hashes, originals);
    assert_eq!(proof.output_hash, output);
    assert_eq!(proof.proof_id, "rp-05ac1dbf009e6306");
    assert_eq!(proof.fragment_count, 3);
    assert_eq!(
        proof.attestation.payload_hash,
        "a9f3a79a38486c65de7aee675cb93b7ddd4f1780492dc30e5974a9780d746d67"
    );
    assert_eq!(
        proof.attestation.signature,
        "c53f6321c731d0638a846c49c27ca1a43bf54f6da8652bef3cc33d5cdf222c3f"
    );
    let verifier = ProofVerificationApi::new("test-secret", vec![algorithm.clone()]);
    let wrong_key = ProofVerificationApi::new("other-secret", vec![algorithm]);
    proof.proof_id = "operator label".into();
    assert_eq!(
        verifier.verify(&proof, &originals, output),
        VerificationResult::Valid
    );
    assert_eq!(
        wrong_key.verify(&proof, &originals, output),
        VerificationResult::InvalidSignature
    );
    let mut reordered = originals.clone();
    reordered.swap(1, 2);
    assert_eq!(
        verifier.verify(&proof, &reordered, output),
        VerificationResult::InvalidFragmentHash {
            index: 1,
            expected: originals[2].clone(),
            actual: originals[1].clone(),
        }
    );
    assert!(matches!(
        verifier.verify(&proof, &originals, &originals[0]),
        VerificationResult::OutputHashMismatch { .. }
    ));
    proof.object_id = "elsewhere".into();
    assert_eq!(
        verifier.verify(&proof, &originals, output),
        VerificationResult::InvalidSignature
    );

    // This second signature is correct for the declared count of four.
    // The stored list and signed hash list each contain only three entries.
    proof.object_id = "widget".into();
    proof.fragment_count = 4;
    proof.attestation.payload_hash =
        "e806354e91025473a5b7eb882d7bd8d85e0efaeefd203faa36052f7d09e29b66".into();
    proof.attestation.signature =
        "aa9cbff00011a43308d8267fd615dfec9bd1dd9958a6c1bd0d91ea53b9d390d1".into();
    assert_eq!(
        verifier.verify(&proof, &originals, output),
        VerificationResult::InvalidSignature
    );
}

proptest! {
    #![proptest_config(proptest::test_runner::Config::with_cases(100))]

    #[test]
    fn proof_deterministic_across_random_valid_inputs(
        object_id in string_regex("obj-[a-z0-9_-]{1,24}").expect("object id regex should compile"),
        trace_id in string_regex("trace-[a-z0-9_-]{1,24}").expect("trace id regex should compile"),
        timestamp_epoch_secs in any::<u64>(),
        algorithm_id in prop_oneof![
            Just(AlgorithmId::new("reed_solomon_8_4")),
            Just(AlgorithmId::new("xor_parity_2")),
            Just(AlgorithmId::new("simple_concat")),
        ],
        fragments in prop::collection::vec(
            (
                string_regex("frag-[a-z0-9_-]{1,24}")
                    .expect("fragment id regex should compile"),
                prop::collection::vec(any::<u8>(), 0..=128),
            ),
            1..=8,
        ),
    ) {
        let fragments = fragments
            .into_iter()
            .map(|(fragment_id, data)| Fragment { fragment_id, data })
            .collect::<Vec<_>>();
        let mut first_decoder = deterministic_decoder();
        let mut second_decoder = deterministic_decoder();
        let first = first_decoder
            .decode(
                &object_id,
                &fragments,
                &algorithm_id,
                timestamp_epoch_secs,
                &trace_id,
            )
            .map_err(|err| {
                TestCaseError::fail(format!(
                    "first decode unexpectedly failed for deterministic case: {err}"
                ))
            })?;
        let second = second_decoder
            .decode(
                &object_id,
                &fragments,
                &algorithm_id,
                timestamp_epoch_secs,
                &trace_id,
            )
            .map_err(|err| {
                TestCaseError::fail(format!(
                    "second decode unexpectedly failed for deterministic case: {err}"
                ))
            })?;

        let expected = fragments
            .iter()
            .flat_map(|fragment| fragment.data.iter().copied())
            .collect::<Vec<_>>();
        prop_assert_eq!(&first.output_data, &expected);
        prop_assert_eq!(
            &first.output_data,
            &second.output_data,
            "decode output bytes changed across identical inputs"
        );
        prop_assert_eq!(
            first.proof.as_ref(),
            second.proof.as_ref(),
            "repair proof structure changed across identical inputs"
        );

        let first_bytes = serde_json::to_vec(&first).map_err(|err| {
            TestCaseError::fail(format!(
                "failed serializing first decode result for deterministic comparison: {err}"
            ))
        })?;
        let second_bytes = serde_json::to_vec(&second).map_err(|err| {
            TestCaseError::fail(format!(
                "failed serializing second decode result for deterministic comparison: {err}"
            ))
        })?;
        prop_assert_eq!(
            first_bytes,
            second_bytes,
            "serialized decode result bytes changed across identical inputs"
        );
    }
}
