//! Robustness & Fuzz-style input validation tests for MAVLink parsers.

use rand::RngCore;
use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite};
use sec_mavlink::frame::{MavlinkV2Frame, SecureMavlinkFrame};
use sec_mavlink::messages::standard::Heartbeat;

#[test]
fn test_fuzz_parser_with_random_garbage() {
    let mut rng = rand::thread_rng();

    for _ in 0..1000 {
        let len = (rng.next_u32() % 300) as usize;
        let mut random_bytes = vec![0u8; len];
        rng.fill_bytes(&mut random_bytes);

        // Parser must never panic on arbitrary random byte sequences
        let _ = MavlinkV2Frame::deserialize(&random_bytes);
        let _ = SecureMavlinkFrame::deserialize(&random_bytes);
    }
}

#[test]
fn test_fuzz_parser_with_truncated_valid_frames() {
    let key = [0x12u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
    let hb = Heartbeat::new_quadrotor_active();

    let valid_secure = SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1000, 1, &hb, &engine).unwrap();
    let valid_wire = valid_secure.serialize();

    // Test every single truncation prefix from 0 up to len-1
    for prefix_len in 0..valid_wire.len() {
        let truncated = &valid_wire[0..prefix_len];
        assert!(
            SecureMavlinkFrame::deserialize(truncated).is_none(),
            "Truncated frame of length {} should not deserialize as valid",
            prefix_len
        );
    }
}

#[test]
fn test_fuzz_corrupted_payload_length_byte() {
    let key = [0x12u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
    let hb = Heartbeat::new_quadrotor_active();

    let valid_secure = SecureMavlinkFrame::encrypt_message(1, 1, 1, 0x1000, 1, &hb, &engine).unwrap();
    let valid_wire = valid_secure.serialize();

    // Mutate LEN byte (index 1) to claim 255 bytes or 0 bytes
    for fake_len in [0u8, 1, 10, 50, 100, 200, 255] {
        let mut corrupted = valid_wire.clone();
        corrupted[1] = fake_len;

        // Deserializer must reject due to length mismatch or CRC mismatch, never panic
        let _ = SecureMavlinkFrame::deserialize(&corrupted);
    }
}
