//! Integration tests for bd-v97o: Authenticated control channel.

use frankenengine_node::connector::control_channel::{
    ChannelConfig, ChannelCredential, ChannelError, ChannelMessage, ControlChannel, Direction,
    sign_channel_message,
};
use frankenengine_node::control_plane::control_epoch::ControlEpoch;
use frankenengine_node::security::epoch_scoped_keys::{DERIVED_KEY_LEN, RootSecret, SIGNATURE_LEN};

fn config() -> ChannelConfig {
    ChannelConfig {
        replay_window_size: 10,
        require_auth: true,
        channel_id: "integration-channel".into(),
        audience: "integration-audience".into(),
    }
}

fn test_secret() -> RootSecret {
    RootSecret::from_bytes([0xAB; DERIVED_KEY_LEN])
}

fn msg(id: &str, dir: Direction, seq: u64) -> ChannelMessage {
    let cfg = config();
    let payload_hash = format!("hash-{id}-{seq}");
    let mut nonce = [0u8; 16];
    for (idx, byte) in format!("{id}:{seq}").bytes().take(16).enumerate() {
        nonce[idx] = byte;
    }
    let credential = sign_channel_message(
        &cfg,
        "integration-subject",
        dir,
        seq,
        &payload_hash,
        ControlEpoch::new(1),
        nonce,
        &test_secret(),
    );

    ChannelMessage {
        message_id: id.into(),
        direction: dir,
        sequence_number: seq,
        credential,
        payload_hash,
    }
}

fn forged_msg(id: &str, dir: Direction, seq: u64) -> ChannelMessage {
    ChannelMessage {
        message_id: id.into(),
        direction: dir,
        sequence_number: seq,
        credential: ChannelCredential {
            subject_id: "attacker".into(),
            epoch: ControlEpoch::new(1),
            nonce: [0xFF; 16],
            mac: [0x00; SIGNATURE_LEN],
        },
        payload_hash: format!("hash-{id}-{seq}"),
    }
}

#[test]
fn inv_acc_authenticated() {
    let mut ch = ControlChannel::new(config(), test_secret()).unwrap();
    let err = ch
        .process_message(&forged_msg("m1", Direction::Send, 1), "ts")
        .unwrap_err();
    assert_eq!(
        err.code(),
        "ACC_AUTH_FAILED",
        "INV-ACC-AUTHENTICATED: invalid credential must fail"
    );
    assert_eq!(
        err,
        ChannelError::AuthFailed {
            message_id: "m1".into(),
            reason: "transcript_mac_mismatch".into(),
        }
    );

    // Independent Python hmac vector for the v1 length-framed transcript,
    // epoch 1, send sequence 1, nonce "m1:1" padded with twelve zero bytes.
    let signed = msg("m1", Direction::Send, 1);
    assert_eq!(
        hex::encode(signed.credential.mac),
        "fbe8a257e8f870459903c634dbc614ef0874ac594a2d7c0f408f287ad4c04d7f"
    );
    let mut changed = signed.clone();
    changed.payload_hash.push('!');
    assert!(matches!(
        ch.process_message(&changed, "ts"),
        Err(ChannelError::AuthFailed { reason, .. }) if reason == "transcript_mac_mismatch"
    ));
    let (result, _) = ch
        .process_message(&signed, "ts")
        .expect("denials must leave the nonce and sequence available");
    assert!(result.authenticated && result.sequence_valid && result.replay_clean);
    assert_eq!(result.verdict, "ACCEPT");
    assert_eq!(result.reason_code, None);
}

#[test]
fn inv_acc_monotonic() {
    let mut ch = ControlChannel::new(config(), test_secret()).unwrap();
    ch.process_message(&msg("m1", Direction::Send, 5), "ts")
        .unwrap();
    let err = ch
        .process_message(&msg("m2", Direction::Send, 3), "ts")
        .unwrap_err();
    assert_eq!(
        err.code(),
        "ACC_SEQUENCE_REGRESS",
        "INV-ACC-MONOTONIC: regress must be rejected"
    );
    assert_eq!(
        err,
        ChannelError::SequenceRegress {
            message_id: "m2".into(),
            expected_min: 6,
            got: 3,
        }
    );
    // Different direction unaffected
    let (_, receive) = ch
        .process_message(&msg("m3", Direction::Receive, 1), "ts")
        .expect("independent receive sequence");
    assert_eq!(receive.direction, "receive");
    assert_eq!(receive.sequence_number, 1);
    assert_eq!(receive.verdict, "ACCEPT");
    assert!(matches!(
        ch.process_message(&msg("m4", Direction::Send, 4), "ts"),
        Err(ChannelError::SequenceRegress {
            expected_min: 6,
            got: 4,
            ..
        })
    ));
    ch.process_message(&msg("m5", Direction::Send, 6), "ts")
        .expect("first permitted send sequence");
}

#[test]
fn inv_acc_replay_window() {
    let mut cfg = config();
    cfg.replay_window_size = 2;
    let mut ch = ControlChannel::new(cfg, test_secret()).unwrap();
    let first = msg("m0", Direction::Send, 0);
    ch.process_message(&first, "ts").unwrap();
    ch.process_message(&msg("m1", Direction::Send, 1), "ts")
        .unwrap();

    // A byte-identical repeat fails nonce freshness before the sequence check.
    assert!(matches!(
        ch.process_message(&first, "ts"),
        Err(ChannelError::AuthFailed { reason, .. }) if reason == "nonce_reuse_detected"
    ));
    let err = ch
        .process_message(&msg("m0-replay", Direction::Send, 0), "ts")
        .unwrap_err();
    assert_eq!(
        err.code(),
        "ACC_REPLAY_DETECTED",
        "INV-ACC-REPLAY-WINDOW: zero-based replay must stay in-window"
    );
    assert_eq!(
        err,
        ChannelError::ReplayDetected {
            message_id: "m0-replay".into(),
            sequence: 0,
        }
    );
    ch.process_message(&msg("m2", Direction::Send, 2), "ts")
        .expect("advance the window to [1, 2]");
    assert!(matches!(
        ch.process_message(&msg("m1-replay", Direction::Send, 1), "ts"),
        Err(ChannelError::ReplayDetected { sequence: 1, .. })
    ));
    assert!(matches!(
        ch.process_message(&msg("m0-expired", Direction::Send, 0), "ts"),
        Err(ChannelError::SequenceRegress {
            expected_min: 3,
            got: 0,
            ..
        })
    ));
    let log = ch.audit_log();
    assert_eq!(log.len(), 7);
    assert_eq!(log[5].verdict, "REJECT_REPLAY");
    assert!(log[5].authenticated && !log[5].sequence_valid && !log[5].replay_clean);
    assert_eq!(log[6].verdict, "REJECT_SEQUENCE");
    assert!(log[6].authenticated && !log[6].sequence_valid && log[6].replay_clean);
}

#[test]
fn inv_acc_auditable() {
    let mut ch = ControlChannel::new(config(), test_secret()).unwrap();
    let (accepted, event) = ch
        .process_message(&msg("m1", Direction::Send, 1), "t1")
        .unwrap();
    assert_eq!(accepted.message_id, "m1");
    assert_eq!(event.verdict, "ACCEPT");
    assert_eq!(event.sequence_number, 1);
    let err = ch
        .process_message(&forged_msg("m2", Direction::Send, 2), "t2")
        .unwrap_err();
    assert_eq!(
        err,
        ChannelError::AuthFailed {
            message_id: "m2".into(),
            reason: "transcript_mac_mismatch".into(),
        }
    );
    let log = ch.audit_log();
    assert_eq!(log.len(), 2, "INV-ACC-AUDITABLE: all checks must be logged");
    let accepted = &log[0];
    assert_eq!(accepted.verdict, "ACCEPT");
    assert_eq!(accepted.message_id, "m1");
    assert_eq!(accepted.subject_id, "integration-subject");
    assert_eq!(accepted.timestamp, "t1");
    assert_eq!(accepted.sequence_number, 1);
    assert_eq!(accepted.reason_code, None);
    assert!(accepted.authenticated && accepted.sequence_valid && accepted.replay_clean);
    let rejected = &log[1];
    assert_eq!(rejected.verdict, "REJECT_AUTH");
    assert_eq!(rejected.message_id, "m2");
    assert_eq!(rejected.subject_id, "attacker");
    assert_eq!(rejected.timestamp, "t2");
    assert_eq!(rejected.sequence_number, 2);
    assert_eq!(
        rejected.reason_code.as_deref(),
        Some("transcript_mac_mismatch")
    );
    assert!(!rejected.authenticated && !rejected.sequence_valid && !rejected.replay_clean);
    for entry in log {
        assert_eq!(entry.direction, "send");
        assert_eq!(entry.epoch, 1);
    }
}
