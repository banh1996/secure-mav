//! Telemetry channel resilience and attack simulation tests.

use sec_mavlink::channel::{AttackType, ChannelConfig, TelemetryChannel};
use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite};
use sec_mavlink::crypto::replay::AntiReplayFilter;
use sec_mavlink::frame::SecureMavlinkFrame;
use sec_mavlink::messages::standard::{GlobalPositionInt, Heartbeat};

#[test]
fn test_channel_packet_loss_no_desynchronization() {
    let key = [0x88u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
    let mut filter = AntiReplayFilter::new();

    let mut channel = TelemetryChannel::new(ChannelConfig {
        packet_loss_rate: 0.25, // 25% drop rate
        max_jitter_ms: 0,
    });

    let hb = Heartbeat::new_quadrotor_active();
    let mut transmitted_count = 0;
    let mut successfully_decrypted = 0;

    for i in 1..=200 {
        let frame = SecureMavlinkFrame::encrypt_message(1, 1, (i % 255) as u8, 0x1000, i, &hb, &engine).unwrap();
        let wire = frame.serialize();

        if let Some(rx_wire) = channel.transmit(wire, AttackType::None) {
            transmitted_count += 1;
            let parsed = SecureMavlinkFrame::deserialize(&rx_wire).expect("Parse failed");
            let (msg_id, payload) = parsed.decrypt_and_verify(&engine, &mut filter).expect("Decryption failed despite packet loss");
            assert_eq!(msg_id, Heartbeat::MSG_ID);
            assert_eq!(payload.len(), 9);
            successfully_decrypted += 1;
        }
    }

    assert_eq!(transmitted_count, successfully_decrypted);
    assert!(successfully_decrypted > 100, "Should have received majority of packets");
    assert!(channel.dropped_packets > 0, "Some packets should have been dropped by simulator");
}

#[test]
fn test_channel_eavesdropping_ciphertext_randomness() {
    let key = [0x33u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x55667788).unwrap();
    let mut channel = TelemetryChannel::new(ChannelConfig::default());

    let pos = GlobalPositionInt {
        time_boot_ms: 100,
        lat: 370000000,
        lon: -1220000000,
        alt: 100000,
        relative_alt: 50000,
        vx: 100,
        vy: 200,
        vz: 0,
        hdg: 9000,
    };

    // Send 10 identical position messages with incrementing counter
    for i in 1..=10 {
        let frame = SecureMavlinkFrame::encrypt_message(1, 1, i as u8, 0x1000, i, &pos, &engine).unwrap();
        channel.transmit(frame.serialize(), AttackType::EavesdropOnly);
    }

    assert_eq!(channel.attacker_captured_frames.len(), 10);

    // Each frame's ciphertext should be completely different despite identical inner plaintext
    for i in 0..9 {
        let frame_a = SecureMavlinkFrame::deserialize(&channel.attacker_captured_frames[i]).unwrap();
        let frame_b = SecureMavlinkFrame::deserialize(&channel.attacker_captured_frames[i + 1]).unwrap();
        assert_ne!(
            frame_a.ciphertext_and_tag,
            frame_b.ciphertext_and_tag,
            "Ciphertexts must be distinct due to unique nonces"
        );
    }
}
