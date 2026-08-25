use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite, CryptoError};
use sec_mavlink::crypto::handshake::{GcsHandshakeInitiator, UavHandshakeResponder};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::frame::SecureMavlinkFrame;
use sec_mavlink::messages::standard::{Attitude, Heartbeat, MavlinkPayload};

#[test]
fn test_end_to_end_handshake_and_secure_exchange() {
    let session_id = 0x55AA;
    let initiator = GcsHandshakeInitiator::new(session_id, CipherSuite::ChaCha20Poly1305);
    let req = initiator.create_handshake_request();

    let responder = UavHandshakeResponder::from_request(&req).unwrap();
    let (resp, uav_keys) = responder.respond().unwrap();
    let gcs_keys = initiator.complete_handshake(&resp).unwrap();

    assert_eq!(gcs_keys.session_id, uav_keys.session_id);
    assert_eq!(gcs_keys.gcs_to_uav_key, uav_keys.gcs_to_uav_key);

    let gcs_tx_engine = AeadEngine::new(
        gcs_keys.cipher_suite,
        &gcs_keys.gcs_to_uav_key,
        gcs_keys.session_salt,
    ).unwrap();

    let uav_rx_engine = AeadEngine::new(
        uav_keys.cipher_suite,
        &uav_keys.gcs_to_uav_key,
        uav_keys.session_salt,
    ).unwrap();

    let mut uav_filter = AntiReplayFilter::new();

    // Send Attitude
    let att = Attitude {
        time_boot_ms: 1000,
        roll: 0.1,
        pitch: -0.2,
        yaw: 1.5,
        rollspeed: 0.0,
        pitchspeed: 0.0,
        yawspeed: 0.0,
    };

    let frame = SecureMavlinkFrame::encrypt_message(1, 1, 1, session_id, 1, &att, &gcs_tx_engine).unwrap();
    let wire = frame.serialize();

    let parsed = SecureMavlinkFrame::deserialize(&wire).expect("Frame parse failed");
    let (msg_id, payload) = parsed.decrypt_and_verify(&uav_rx_engine, &mut uav_filter).unwrap();

    assert_eq!(msg_id, Attitude::MSG_ID);
    let recovered_att = Attitude::deserialize_payload(&payload).unwrap();
    assert_eq!(att, recovered_att);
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
