use sec_mavlink::crypto::aead::{AeadEngine, CipherSuite, CryptoError};

#[test]
fn test_chacha20_encryption_decryption_multiple_payloads() {
    let key = [0x33u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x11223344).unwrap();

    let payloads = vec![
        b"".to_vec(),
        b"short".to_vec(),
        vec![0xAA; 32],
        vec![0x55; 128],
        vec![0xFF; 253],
    ];

    for (counter, p) in payloads.iter().enumerate() {
        let aad = format!("AAD-{}", counter).into_bytes();
        let ct = engine.encrypt(counter as u64, &aad, p).expect("Encryption failed");
        assert_eq!(ct.len(), p.len() + 16);

        let pt = engine.decrypt(counter as u64, &aad, &ct).expect("Decryption failed");
        assert_eq!(&pt, p);
    }
}

#[test]
fn test_aes128gcm_encryption_decryption_multiple_payloads() {
    let key = [0x77u8; 16];
    let engine = AeadEngine::new(CipherSuite::Aes128Gcm, &key, 0x99887766).unwrap();

    let payloads = vec![
        b"Heartbeat".to_vec(),
        vec![0x12; 64],
        vec![0x34; 250],
    ];

    for (counter, p) in payloads.iter().enumerate() {
        let aad = b"MAVLINK_HEADER_AAD";
        let ct = engine.encrypt(counter as u64 + 1, aad, p).expect("Encryption failed");
        let pt = engine.decrypt(counter as u64 + 1, aad, &ct).expect("Decryption failed");
        assert_eq!(&pt, p);
    }
}

#[test]
fn test_ciphertext_tamper_detection() {
    let key = [0x42u8; 32];
    let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
    let aad = b"AAD";
    let pt = b"CRITICAL_WAYPOINT_LAT_37_LON_122";

    let mut ct = engine.encrypt(1, aad, pt).unwrap();

    // Invert bit in tag
    let last = ct.len() - 1;
    ct[last] ^= 0x01;

    let res = engine.decrypt(1, aad, &ct);
    assert_eq!(res.unwrap_err(), CryptoError::DecryptionFailed);
}
