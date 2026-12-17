//! Integration tests for bd-12h8: Artifact persistence with deterministic replay.

use frankenengine_node::connector::artifact_persistence::{
    ArtifactStore, ArtifactType, PersistenceError,
};
use frankenengine_node::control_plane::control_epoch::{
    ControlEpoch, EpochRejectionReason, ValidityWindowPolicy,
};

#[test]
fn inv_pra_complete() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../artifacts/section_10_13/bd-12h8/artifact_replay_fixtures.json"
    ))
    .expect("artifact replay fixtures");
    let fixtures = vectors["fixtures"].as_array().expect("artifact rows");
    assert_eq!(fixtures.len(), 6);
    let mut store = ArtifactStore::new();
    for row in fixtures {
        let id = row["artifact_id"].as_str().expect("artifact ID");
        let kind = ArtifactType::from_label(row["artifact_type"].as_str().expect("type label"))
            .expect("registered artifact type");
        let hash = row["payload_hash"].as_str().expect("payload hash");
        let trace = row["trace_id"].as_str().expect("trace ID");
        let saved = store
            .persist(id, kind, ControlEpoch::GENESIS, hash, trace, 1000)
            .expect("persist fixture");
        assert!(saved.persisted);
        assert_eq!(saved.artifact_id, id);
        assert_eq!(saved.trace_id, trace);
        assert_eq!(saved.sequence_number, 0);
        assert_eq!(row["sequence_number"].as_u64(), Some(saved.sequence_number));
        assert_eq!(saved.epoch_event.event_code, "EPOCH_ARTIFACT_ACCEPTED");
        assert_eq!(saved.epoch_event.artifact_id, id);
        assert_eq!(saved.epoch_event.trace_id, trace);
        assert_eq!(saved.epoch_event.rejection_reason, None);
        store.verify_replay(id, hash).expect("exact fixture replay");
    }
    assert_eq!(
        store.total_count(),
        6,
        "INV-PRA-COMPLETE: all 6 types must be persistable"
    );
    for t in ArtifactType::all() {
        assert_eq!(
            store.count_by_type(*t),
            1,
            "INV-PRA-COMPLETE: type {} missing",
            t.label()
        );
    }

    let replay = vectors["replay_sequence"].as_array().expect("replay steps");
    assert_eq!(replay.len(), 3);
    for (index, step) in replay.iter().enumerate() {
        assert_eq!(step["step"], index + 1);
        let id = step["artifact_id"].as_str().expect("artifact ID");
        let hash = step["verify_hash"].as_str().expect("replay hash");
        let result = store.verify_replay(id, hash);
        match step["expected"].as_str() {
            Some("match") => result.expect("recorded hash must match"),
            Some("mismatch") => assert!(matches!(
                result,
                Err(PersistenceError::ReplayMismatch { artifact_id, got_hash, .. })
                    if artifact_id == id && got_hash == hash
            )),
            _ => panic!("unknown replay verdict at step {}", index + 1),
        }
    }
}

#[test]
fn inv_pra_durable() {
    let mut store = ArtifactStore::new();
    let genesis = ControlEpoch::GENESIS;
    let records = [
        ("a1", ArtifactType::Invoke, "h1", 1000),
        ("a2", ArtifactType::Response, "h2", 1001),
    ];
    for (id, kind, hash, time) in records {
        store.persist(id, kind, genesis, hash, "tr", time).unwrap();
    }

    // Narrowing the admission window must preserve already accepted records.
    let current = ControlEpoch::new(2);
    store.set_validity_policy(ValidityWindowPolicy::new(current, 1));
    let rejected = store
        .persist("a3", ArtifactType::Invoke, genesis, "h3", "tr", 1002)
        .unwrap_err();
    assert!(matches!(
        rejected,
        PersistenceError::EpochRejected { rejection }
            if rejection.rejection_reason == EpochRejectionReason::ExpiredEpoch
                && rejection.artifact_id == "a3"
    ));
    assert!(store.get("a3").is_none());
    assert_eq!(
        store
            .persist("a1", ArtifactType::Response, current, "new", "other", 1003)
            .unwrap_err(),
        PersistenceError::Duplicate {
            artifact_id: "a1".into(),
        }
    );
    assert_eq!(store.total_count(), 2);
    for (id, kind, hash, stored_at) in records {
        let saved = store
            .get(id)
            .expect("INV-PRA-DURABLE: persisted artifact must remain");
        assert_eq!(saved.artifact_type, kind);
        assert_eq!(saved.artifact_epoch, ControlEpoch::GENESIS);
        assert_eq!(saved.stored_at, stored_at);
        assert_eq!(saved.trace_id, "tr");
        store.verify_replay(id, hash).expect("original hash");
    }
    let oldest_valid = ControlEpoch::new(1);
    let accepted = store
        .persist("a3", ArtifactType::Invoke, oldest_valid, "h3", "tr", 1004)
        .expect("inclusive lower epoch boundary");
    assert_eq!(accepted.sequence_number, 1);
    assert_eq!(accepted.epoch_event.current_epoch, current);
    assert_eq!(accepted.epoch_event.artifact_epoch, oldest_valid);
}

#[test]
fn inv_pra_replay() {
    let mut store = ArtifactStore::new();
    store
        .persist(
            "a1",
            ArtifactType::Invoke,
            ControlEpoch::GENESIS,
            "hash-abc",
            "tr",
            1000,
        )
        .unwrap();
    // Verify replay matches
    store.verify_replay("a1", "hash-abc").unwrap();
    // Verify replay detects mismatch
    let err = store.verify_replay("a1", "wrong-hash").unwrap_err();
    assert_eq!(
        err.code(),
        "PRA_REPLAY_MISMATCH",
        "INV-PRA-REPLAY: mismatch must be detected"
    );
    assert_eq!(
        err,
        PersistenceError::ReplayMismatch {
            artifact_id: "a1".into(),
            expected_hash: "hash-abc".into(),
            got_hash: "wrong-hash".into(),
        }
    );
    assert!(matches!(
        store.verify_replay("missing", "hash-abc"),
        Err(PersistenceError::InvalidArtifact { .. })
    ));
    store
        .verify_replay("a1", "hash-abc")
        .expect("intact after mismatch");
}

#[test]
fn inv_pra_ordered() {
    let mut store = ArtifactStore::new();
    // Neither lexicographic ID order nor wall-clock order matches insertion order.
    for (id, kind, hash, time) in [
        ("a2", ArtifactType::Invoke, "h2", 1002),
        ("r1", ArtifactType::Response, "reply", 1003),
        ("a1", ArtifactType::Invoke, "h1", 1001),
        ("a3", ArtifactType::Invoke, "h3", 1000),
    ] {
        store
            .persist(id, kind, ControlEpoch::GENESIS, hash, "tr", time)
            .unwrap();
    }
    let responses = store.replay_hooks(ArtifactType::Response);
    assert_eq!(responses.len(), 1);
    assert_eq!(responses[0].artifact_id, "r1");
    assert_eq!(responses[0].sequence_number, 0);
    let hooks = store.replay_hooks(ArtifactType::Invoke);
    assert_eq!(hooks.len(), 3, "INV-PRA-ORDERED: all hooks returned");
    let expected = [("a2", "h2"), ("a1", "h1"), ("a3", "h3")];
    for (i, hook) in hooks.iter().enumerate() {
        assert_eq!(hook.artifact_type, ArtifactType::Invoke);
        assert_eq!(hook.artifact_id, expected[i].0);
        assert_eq!(hook.payload_hash, expected[i].1);
        assert_eq!(
            hook.replay_order, i as u64,
            "INV-PRA-ORDERED: insertion order preserved"
        );
        assert_eq!(
            hook.sequence_number, i as u64,
            "INV-PRA-ORDERED: sequence monotonic"
        );
    }
}
