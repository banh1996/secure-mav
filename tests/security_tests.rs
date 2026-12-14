//! Security, Tamper Matrix, and Forward Secrecy validation tests.

use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::crypto::sw_mls::{create_test_swarm, GroupDecryptStatus, SwMlsMode};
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

    let original_frame =
        SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1000, 1, &cmd, &engine).unwrap();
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
                parsed
                    .decrypt_and_verify(&engine, &mut test_filter)
                    .is_err()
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
fn test_forward_secrecy_and_pcs_epoch_isolation() {
    let (mut swarm, _, _, _) =
        create_test_swarm(0x1001, 4, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
    // Epoch 1 Anchor Commit
    let c1 = swarm[0].create_commit(None).unwrap();
    for leaf in 1..4 {
        swarm[leaf].process_commit(&c1).unwrap();
    }
    // Compromise leaf 3 -> Leader issues HARD_EVICT(3) at Epoch 2
    let c2 = swarm[0].create_commit(Some(3)).unwrap();
    swarm[1].process_commit(&c2).unwrap();
    assert!(swarm[3].process_commit(&c2).is_err());

    let hb = Heartbeat::new_quadrotor_active();
    let frame_ep2 = swarm[0].encrypt_group_mavlink(1, 1, &hb).unwrap();
    assert!(matches!(swarm[1].decrypt_group_mavlink(&frame_ep2), GroupDecryptStatus::Ok { .. }));
    assert!(!matches!(swarm[3].decrypt_group_mavlink(&frame_ep2), GroupDecryptStatus::Ok { .. }));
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
        let frame =
            SecureMavlinkFrame::encrypt_message(1, 1, (i % 255) as u8, 0x1000, i, &hb, &engine)
                .unwrap();
        frames.push(frame);
    }

    // Deliver in reverse order: Frame 64 first, then 63, 62... down to 1
    for frame in frames.iter().rev() {
        let res = frame.decrypt_and_verify(&engine, &mut filter);
        assert!(
            res.is_ok(),
            "Frame with counter {} should be accepted in reverse burst",
            frame.counter
        );
    }

    // Now re-delivering any frame from 1..=64 must be rejected as duplicate
    for frame in &frames {
        let res = frame.decrypt_and_verify(&engine, &mut filter);
        assert!(
            res.is_err(),
            "Duplicate frame {} must be rejected",
            frame.counter
        );
    }
}

#[test]
fn forged_counters_do_not_poison_either_rust_receive_path() {
    use sec_mavlink::layer2_3::SecL2L3Frame;
    for suite in [CipherSuite::ChaCha20Poly1305, CipherSuite::Aes128Gcm] {
        let engine = AeadEngine::new(suite, &[0x73; 32], 7).unwrap();
        let hb = Heartbeat::new_quadrotor_active();
        let valid = SecureMavlinkFrame::encrypt_message(1, 1, 1, 42, 1, &hb, &engine).unwrap();
        let generic = SecL2L3Frame::wrap_pdu(b"routing", 42, 1, b"payload", &engine).unwrap();
        for counter in [1, 64, 1000, u64::MAX] {
            let mut filter = AntiReplayFilter::new();
            let before = filter.clone();
            let mut forged = valid.clone();
            forged.counter = counter;
            forged.ciphertext_and_tag[0] ^= 1;
            assert!(forged.decrypt_and_verify(&engine, &mut filter).is_err());
            assert_eq!(filter, before);
            assert!(valid.decrypt_and_verify(&engine, &mut filter).is_ok());
            let committed = filter.clone();
            assert!(forged.decrypt_and_verify(&engine, &mut filter).is_err());
            assert_eq!(filter, committed);

            let mut filter = AntiReplayFilter::new();
            let before = filter.clone();
            let mut forged = generic.clone();
            forged.counter = counter;
            forged.ciphertext_and_tag[0] ^= 1;
            assert!(forged.unwrap_and_verify(&engine, &mut filter).is_err());
            assert_eq!(filter, before);
            assert!(generic.unwrap_and_verify(&engine, &mut filter).is_ok());
            assert!(generic.unwrap_and_verify(&engine, &mut filter).is_err());
        }
    }
}
