//! Security, Tamper Matrix, and Forward Secrecy validation tests.

use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite};
use sec_mavlink::crypto::handshake::{GcsHandshakeInitiator, UavHandshakeResponder};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::frame::SecureMavlinkFrame;
use sec_mavlink::messages::standard::{CommandLong, Heartbeat};

#[test]
fn test_exhaustive_tamper_matrix_100_percent_detection() {
    let key = [0xABu8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x13579BDF).unwrap();
    let replay_filter = AntiReplayFilter::new();

    let cmd = CommandLong {
        param1: 1.0,
        param2: 0.0,
        param3: 0.0,
        param4: 0.0,
        param5: 0.0,
        param6: 0.0,
        param7: 0.0,
        command: 400,
        target_system: 1,
        target_component: 1,
        confirmation: 0,
    };

    let original_frame = SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1000, 1, &cmd, &engine).unwrap();
    let original_wire = original_frame.serialize();

    let mut rejected_count = 0;
    let total_bytes = original_wire.len();

    // Flip bit 0 in every single byte position of the packet
    for byte_idx in 0..total_bytes {
        let mut tampered_wire = original_wire.clone();
        tampered_wire[byte_idx] ^= 0x01; // Flip single bit

        let mut test_filter = replay_filter.clone();
        let was_rejected = match SecureMavlinkFrame::deserialize(&tampered_wire) {
            Some(parsed) => {
                // If deserialization succeeded (e.g. CRC somehow passed), AEAD tag MUST reject it
                parsed.decrypt_and_verify(&engine, &mut test_filter).is_err()
            }
            None => true, // CRC rejected immediately
        };

        assert!(
            was_rejected,
            "Tampered byte at position {} was NOT rejected!",
            byte_idx
        );
        if was_rejected {
            rejected_count += 1;
        }
    }

    assert_eq!(
        rejected_count, total_bytes,
        "100% of single-bit tampered frames must be rejected by CRC or AEAD tag"
    );
}

#[test]
fn test_forward_secrecy_session_isolation() {
    // Session 1
    let gcs1 = GcsHandshakeInitiator::new(0x1001, CipherSuite::ChaCha20Poly1305);
    let req1 = gcs1.create_handshake_request();
    let uav1 = UavHandshakeResponder::from_request(&req1).unwrap();
    let (resp1, _uav_keys1) = uav1.respond().unwrap();
    let gcs_keys1 = gcs1.complete_handshake(&resp1).unwrap();

    // Session 2 (New Mission / Re-keying)
    let gcs2 = GcsHandshakeInitiator::new(0x1002, CipherSuite::ChaCha20Poly1305);
    let req2 = gcs2.create_handshake_request();
    let uav2 = UavHandshakeResponder::from_request(&req2).unwrap();
    let (resp2, _uav_keys2) = uav2.respond().unwrap();
    let gcs_keys2 = gcs2.complete_handshake(&resp2).unwrap();

    // Ephemeral session keys MUST be distinct
    assert_ne!(gcs_keys1.gcs_to_uav_key, gcs_keys2.gcs_to_uav_key);
    assert_ne!(gcs_keys1.uav_to_gcs_key, gcs_keys2.uav_to_gcs_key);

    let engine1 = AeadEngine::new(
        gcs_keys1.cipher_suite,
        &gcs_keys1.gcs_to_uav_key,
        gcs_keys1.session_salt,
    ).unwrap();

    let engine2 = AeadEngine::new(
        gcs_keys2.cipher_suite,
        &gcs_keys2.gcs_to_uav_key,
        gcs_keys2.session_salt,
    ).unwrap();

    let hb = Heartbeat::new_quadrotor_active();
    let frame_session2 = SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1002, 1, &hb, &engine2).unwrap();

    let mut filter = AntiReplayFilter::new();

    // Compromised Session 1 key attempting to decrypt Session 2 packet MUST fail
    let dec_res = frame_session2.decrypt_and_verify(&engine1, &mut filter);
    assert!(dec_res.is_err(), "Session 1 key should not be able to decrypt Session 2 frames");
}

#[test]
fn test_reverse_order_burst_delivery() {
    let key = [0x55u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0xAABBCCDD).unwrap();
    let mut filter = AntiReplayFilter::new();

    let hb = Heartbeat::new_quadrotor_active();

    // Generate 64 frames (within window size)
    let mut frames = Vec::new();
    for i in 1..=64 {
        let frame = SecureMavlinkFrame::encrypt_message(1, 1, (i % 255) as u8, 0x1000, i, &hb, &engine).unwrap();
        frames.push(frame);
    }

    // Deliver in reverse order: Frame 64 first, then 63, 62... down to 1
    for frame in frames.iter().rev() {
        let res = frame.decrypt_and_verify(&engine, &mut filter);
        assert!(res.is_ok(), "Frame with counter {} should be accepted in reverse burst", frame.counter);
    }

    // Now re-delivering any frame from 1..=64 must be rejected as duplicate
    for frame in &frames {
        let res = frame.decrypt_and_verify(&engine, &mut filter);
        assert!(res.is_err(), "Duplicate frame {} must be rejected", frame.counter);
    }
}
