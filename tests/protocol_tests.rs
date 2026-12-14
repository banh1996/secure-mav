use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite, CryptoError};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::crypto::sw_mls::{create_test_swarm, GroupDecryptStatus, SwMlsMode};
use sec_mavlink::frame::SecureMavlinkFrame;
use sec_mavlink::messages::standard::{Attitude, Heartbeat, MavlinkPayload};

#[test]
fn test_sw_mls_group_commit_and_secure_exchange() {
    let (mut swarm, _, _, _) =
        create_test_swarm(0x55AA, 4, SwMlsMode::PqHybrid, CipherSuite::ChaCha20Poly1305, 3);
    let commit = swarm[0].create_commit(None).unwrap();
    for leaf in 1..4 {
        assert_eq!(swarm[leaf].process_commit(&commit).unwrap(), 1);
    }

    let att = Attitude {
        time_boot_ms: 1000,
        roll: 0.1,
        pitch: -0.2,
        yaw: 1.5,
        rollspeed: 0.0,
        pitchspeed: 0.0,
        yawspeed: 0.0,
    };

    let wire = swarm[0].encrypt_group_mavlink(1, 1, &att).unwrap();
    match swarm[2].decrypt_group_mavlink(&wire) {
        GroupDecryptStatus::Ok { msgid, payload, .. } => {
            assert_eq!(msgid, Attitude::MSG_ID);
            let recovered_att = Attitude::deserialize_payload(&payload).unwrap();
            assert_eq!(att, recovered_att);
        }
        other => panic!("Expected GroupDecryptStatus::Ok, got {:?}", other),
    }
}

#[test]
fn test_anti_replay_active_defense() {
    let key = [0x99u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
    let mut filter = AntiReplayFilter::new();

    let hb = Heartbeat::new_quadrotor_active();

    // Packet 1
    let frame1 = SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1000, 1, &hb, &engine).unwrap();
    let res1 = frame1.decrypt_and_verify(&engine, &mut filter);
    assert!(res1.is_ok());

    // Packet 2
    let frame2 = SecureMavlinkFrame::encrypt_message(1, 1, 2, 0x1000, 2, &hb, &engine).unwrap();
    let res2 = frame2.decrypt_and_verify(&engine, &mut filter);
    assert!(res2.is_ok());

    // Replay Packet 1
    let replay_res = frame1.decrypt_and_verify(&engine, &mut filter);
    assert_eq!(replay_res.unwrap_err(), CryptoError::ReplayDetected);

    // Replay Packet 2
    let replay_res2 = frame2.decrypt_and_verify(&engine, &mut filter);
    assert_eq!(replay_res2.unwrap_err(), CryptoError::ReplayDetected);
}
