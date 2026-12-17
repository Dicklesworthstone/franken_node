//! Integration tests for bd-21z signed decision receipt export.

use frankenengine_node::security::decision_receipt::{
    Decision, HighImpactActionRegistry, Receipt, ReceiptError, ReceiptQuery, SignedReceipt,
    append_signed_receipt, enforce_high_impact_receipt, export_receipts, export_receipts_json,
    signing_key_id, verify_hash_chain, verify_receipt,
};
#[cfg(feature = "cbor-serialization")]
use frankenengine_node::security::decision_receipt::{export_receipts_cbor, import_receipts_cbor};
use serde_json::json;

fn sample_receipt(action: &str, decision: Decision) -> Receipt {
    Receipt::new(
        action,
        "control-plane@test",
        "franken-node",
        &json!({"action": action}),
        &json!({"status": "ok"}),
        decision,
        "integration test decision",
        vec!["ledger-42".to_string()],
        vec!["policy.rule.demo".to_string()],
        0.88,
        "franken-node trust sync --force",
    )
    .expect("receipt should build")
}

#[test]
fn sign_verify_chain_export_roundtrip() {
    let mut chain = Vec::new();
    let key = super::signing_key_from_seed(21);
    let pub_key = key.verifying_key();

    append_signed_receipt(
        &mut chain,
        sample_receipt("quarantine", Decision::Approved),
        &key,
    )
    .expect("append #1");
    append_signed_receipt(
        &mut chain,
        sample_receipt("revocation", Decision::Denied),
        &key,
    )
    .expect("append #2");

    verify_hash_chain(&chain).expect("chain should verify");
    assert!(verify_receipt(&chain[0], &pub_key).expect("verify #1"));
    assert!(verify_receipt(&chain[1], &pub_key).expect("verify #2"));
    assert_eq!(chain[0].signer_key_id, signing_key_id(&pub_key));
    assert_eq!(chain[1].signer_key_id, signing_key_id(&pub_key));

    let filter = ReceiptQuery::default();
    let json = export_receipts_json(&chain, &filter).expect("encode JSON");
    assert_eq!(
        json,
        serde_json::to_string_pretty(&chain).expect("wire JSON")
    );
    let mut decoded: Vec<SignedReceipt> = serde_json::from_str(&json).expect("decode JSON");
    assert_eq!(decoded, chain);
    verify_hash_chain(&decoded).expect("links after import");
    for signed in &decoded {
        assert!(verify_receipt(signed, &pub_key).expect("signature after import"));
    }
    decoded.swap(0, 1);
    assert!(matches!(
        verify_hash_chain(&decoded),
        Err(ReceiptError::HashChainMismatch { .. })
    ));

    #[cfg(feature = "cbor-serialization")]
    {
        let cbor = export_receipts_cbor(&chain, &filter).expect("encode CBOR");
        let restored = import_receipts_cbor(&cbor).expect("decode CBOR");
        assert_eq!(restored, chain);
        verify_hash_chain(&restored).expect("CBOR links");
        for signed in &restored {
            assert!(verify_receipt(signed, &pub_key).expect("CBOR signature"));
        }
    }
}

#[test]
fn query_and_high_impact_enforcement_work() {
    let mut chain = Vec::new();
    let key = super::signing_key_from_seed(22);
    for (action, timestamp) in [
        ("quarantine", "2000-02-20T08:59:59Z"),
        ("revocation", "2000-02-20T09:00:00Z"),
        ("quarantine", "2000-02-20T10:00:00+01:00"),
        ("quarantine", "2000-02-20T12:00:00Z"),
        ("quarantine", "2000-02-20T12:00:01Z"),
    ] {
        let mut receipt = sample_receipt(action, Decision::Approved);
        receipt.timestamp = timestamp.to_owned();
        append_signed_receipt(&mut chain, receipt, &key).expect("append");
    }
    verify_hash_chain(&chain).expect("archived links");
    assert!(matches!(
        verify_receipt(&chain[2], &key.verifying_key()),
        Err(ReceiptError::StaleReceipt { .. })
    ));

    let mut filter = ReceiptQuery {
        action_name: Some("quarantine".to_string()),
        from_timestamp: Some("2000-02-20T09:00:00Z".to_string()),
        to_timestamp: Some("2000-02-20T12:00:00Z".to_string()),
        limit: Some(5),
    };
    assert_eq!(export_receipts(&chain, &filter), chain[2..4]);
    filter.limit = Some(1);
    assert_eq!(export_receipts(&chain, &filter), chain[2..3]);
    let json = export_receipts_json(&chain, &filter).expect("filtered JSON");
    assert_eq!(
        json,
        serde_json::to_string_pretty(&chain[2..3]).expect("one row")
    );
    #[cfg(feature = "cbor-serialization")]
    {
        let cbor = export_receipts_cbor(&chain, &filter).expect("filtered CBOR");
        assert_eq!(import_receipts_cbor(&cbor).expect("one row"), chain[2..3]);
    }
    filter.from_timestamp = Some("invalid".to_owned());
    assert_eq!(
        export_receipts_json(&chain, &filter).expect("invalid bound"),
        "[]"
    );

    let registry = HighImpactActionRegistry::with_defaults();
    enforce_high_impact_receipt("quarantine", &registry, Some(&chain[0]))
        .expect("receipt should satisfy high-impact requirement");
    assert!(matches!(
        enforce_high_impact_receipt("quarantine", &registry, Some(&chain[1])),
        Err(ReceiptError::MissingHighImpactReceipt { .. })
    ));
    assert!(enforce_high_impact_receipt("quarantine", &registry, None).is_err());
}
