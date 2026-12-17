//! Transformations of real repair inputs, signed proofs and verifier registries.

mod tests {
    use crate::repair::proof_carrying_decode::{
        AlgorithmId, DecodeResult, Fragment, ProofCarryingDecodeError, ProofCarryingDecoder,
        ProofMode, ProofVerificationApi, VerificationResult,
    };
    use proptest::prelude::*;
    use sha2::{Digest, Sha256};

    fn fragment() -> impl Strategy<Value = Fragment> {
        (
            "[a-z0-9-]{1,20}",
            prop::collection::vec(any::<u8>(), 0..=128),
        )
            .prop_map(|(fragment_id, data)| Fragment { fragment_id, data })
    }

    fn fragments(min: usize) -> impl Strategy<Value = Vec<Fragment>> {
        prop::collection::vec(fragment(), min..=16).prop_map(|mut list| {
            for (i, item) in list.iter_mut().enumerate() {
                item.fragment_id = format!("{i}-{}", item.fragment_id);
            }
            list
        })
    }

    fn ordered_bytes(inputs: &[Fragment]) -> Vec<u8> {
        inputs.iter().flat_map(|f| f.data.iter().copied()).collect()
    }

    fn output_digest(bytes: &[u8]) -> String {
        let mut digest = Sha256::new();
        digest.update(b"proof_carrying_output_v1:");
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(bytes);
        hex::encode(digest.finalize())
    }

    proptest! {
        #[test]
        fn mr_fragment_permutation_reorders_signed_hashes(
            mut inputs in fragments(2),
            epoch in any::<u64>(),
            trace in any::<String>(),
        ) {
            let id = AlgorithmId::new("simple_concat");
            let mut decoder = ProofCarryingDecoder::new(ProofMode::Advisory, "signer", "secret");
            let original = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap();
            prop_assert_eq!(&original.output_data, &ordered_bytes(&inputs));
            let original = original.proof.unwrap();
            inputs.reverse();
            let reversed = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap();
            let expected = ordered_bytes(&inputs);
            prop_assert_eq!(reversed.output_data, expected.as_slice());
            let reversed = reversed.proof.unwrap();
            let mut hashes = original.input_fragment_hashes.clone();
            hashes.reverse();
            prop_assert_eq!(&reversed.input_fragment_hashes, &hashes);
            // Even equal or empty data has distinct, ordered fragment IDs.
            prop_assert_ne!(&original.attestation, &reversed.attestation);
            let verifier = ProofVerificationApi::new("secret", vec![id]);
            prop_assert_eq!(
                verifier.verify(&reversed, &hashes, &output_digest(&expected)),
                VerificationResult::Valid
            );
            let stale = verifier.verify(
                &reversed, &original.input_fragment_hashes, &output_digest(&expected)
            );
            prop_assert_eq!(stale, VerificationResult::InvalidFragmentHash {
                index: 0,
                expected: original.input_fragment_hashes[0].clone(),
                actual: hashes[0].clone(),
            });
        }

        #[test]
        fn mr_invertive_encode_decode_roundtrip(
            inputs in fragments(1),
            name in "[a-z_]{1,20}",
            epoch in any::<u64>(),
            trace in any::<String>(),
        ) {
            let id = AlgorithmId::new(name);
            let mut decoder = ProofCarryingDecoder::new(ProofMode::Advisory, "signer", "secret");
            decoder.register_algorithm(id.clone()).unwrap();
            let original = decoder.decode("roundtrip", &inputs, &id, epoch, &trace).unwrap();
            let encoded = serde_json::to_vec(&original).unwrap();
            let restored: DecodeResult = serde_json::from_slice(&encoded).unwrap();
            prop_assert_eq!(&restored, &original);
            let expected = ordered_bytes(&inputs);
            prop_assert_eq!(restored.output_data, expected.as_slice());
            let proof = restored.proof.unwrap();
            let hashes: Vec<_> = inputs.iter().map(|f| hex::encode(f.hash())).collect();
            let verifier = ProofVerificationApi::new("secret", vec![id.clone()]);
            prop_assert_eq!(
                verifier.verify(&proof, &hashes, &output_digest(&expected)),
                VerificationResult::Valid
            );
            prop_assert_eq!(restored.object_id.as_str(), "roundtrip");
            prop_assert_eq!(proof.object_id, restored.object_id);
            prop_assert_eq!(proof.algorithm_id, id);
            prop_assert_eq!(proof.timestamp_epoch_secs, epoch);
            prop_assert_eq!(proof.trace_id, trace);
        }

        #[test]
        fn mr_additive_fragment_monotonicity(
            mut inputs in fragments(1),
            extra in fragment(),
            epoch in any::<u64>(),
            trace in any::<String>(),
        ) {
            let id = AlgorithmId::new("simple_concat");
            let mut decoder = ProofCarryingDecoder::new(ProofMode::Advisory, "signer", "secret");
            let base = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap();
            let mut expected = ordered_bytes(&inputs);
            prop_assert_eq!(base.output_data, expected.as_slice());
            let mut hashes = base.proof.unwrap().input_fragment_hashes;
            hashes.push(hex::encode(extra.hash()));
            expected.extend_from_slice(&extra.data);
            inputs.push(extra);
            let extended = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap();
            prop_assert_eq!(extended.output_data, expected.as_slice());
            let proof = extended.proof.unwrap();
            prop_assert_eq!(proof.fragment_count, inputs.len());
            prop_assert_eq!(proof.input_fragment_hashes, hashes);
            prop_assert_eq!(proof.output_hash, output_digest(&expected));
        }

        #[test]
        fn mr_equivalence_proof_mode_determinism(
            inputs in fragments(1),
            epoch in any::<u64>(),
            trace in any::<String>(),
        ) {
            let id = AlgorithmId::new("simple_concat");
            let mut strict = ProofCarryingDecoder::new(ProofMode::Mandatory, "signer", "secret");
            let mut relaxed = ProofCarryingDecoder::new(ProofMode::Advisory, "signer", "secret");
            let first = strict.decode("test", &inputs, &id, epoch, &trace).unwrap();
            let second = relaxed.decode("test", &inputs, &id, epoch, &trace).unwrap();
            prop_assert!(first.proof.is_some());
            prop_assert_eq!(&first, &second);
            prop_assert_eq!(&first, &strict.decode("test", &inputs, &id, epoch, &trace).unwrap());
            prop_assert_eq!(&second, &relaxed.decode("test", &inputs, &id, epoch, &trace).unwrap());
            let api = ProofVerificationApi::new("secret", vec![id]);
            prop_assert_eq!(api.check_proof_presence(None, ProofMode::Advisory, "test"), Ok(()));
            prop_assert_eq!(
                api.check_proof_presence(None, ProofMode::Mandatory, "test"),
                Err(ProofCarryingDecodeError::MissingProofInMandatoryMode {
                    object_id: "test".to_string(),
                })
            );
        }

        #[test]
        fn mr_inclusive_algorithm_capability_subset(
            inputs in fragments(1),
            name in "private_[a-z_]{1,20}",
            epoch in any::<u64>(),
            trace in any::<String>(),
        ) {
            let id = AlgorithmId::new(name);
            let mut decoder = ProofCarryingDecoder::new(ProofMode::Mandatory, "signer", "secret");
            let old = ProofVerificationApi::new("secret", decoder.registered_algorithms().to_vec());
            let error = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap_err();
            prop_assert_eq!(error, ProofCarryingDecodeError::ReconstructionFailed {
                object_id: "test".into(),
                reason: format!("unregistered algorithm: {id}"),
            });
            prop_assert!(decoder.audit_log().is_empty());
            decoder.register_algorithm(id.clone()).unwrap();
            let new = ProofVerificationApi::new("secret", decoder.registered_algorithms().to_vec());
            let hashes: Vec<_> = inputs.iter().map(|f| hex::encode(f.hash())).collect();
            let output = output_digest(&ordered_bytes(&inputs));
            let common = AlgorithmId::new("simple_concat");
            let shared = decoder.decode("test", &inputs, &common, epoch, &trace).unwrap().proof.unwrap();
            let added = decoder.decode("test", &inputs, &id, epoch, &trace).unwrap().proof.unwrap();
            prop_assert_eq!(old.verify(&shared, &hashes, &output), VerificationResult::Valid);
            prop_assert_eq!(new.verify(&shared, &hashes, &output), VerificationResult::Valid);
            prop_assert_eq!(new.verify(&added, &hashes, &output), VerificationResult::Valid);
            prop_assert_eq!(
                old.verify(&added, &hashes, &output),
                VerificationResult::UnknownAlgorithm { algorithm_id: id }
            );
        }
    }
}
