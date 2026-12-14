//! Authenticated Encryption with Associated Data (AEAD) primitives for Secure-MAVLink.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Key as Aes128Key, Nonce as AesGcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Key as ChaChaKey, Nonce as ChaChaNonce};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// Supported AEAD Cipher Suites
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherSuite {
    /// ChaCha20-Poly1305 (IETF RFC 8439) - Ideal for ARM/microcontrollers without AES-NI
    ChaCha20Poly1305,
    /// AES-128-GCM (NIST SP 800-38D) - High performance on hardware with AES-NI / crypto accelerators
    Aes128Gcm,
}

impl fmt::Display for CipherSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CipherSuite::ChaCha20Poly1305 => write!(f, "ChaCha20-Poly1305"),
            CipherSuite::Aes128Gcm => write!(f, "AES-128-GCM"),
        }
    }
}

/// Cryptographic errors encountered during AEAD operations
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    EncryptionFailed,
    DecryptionFailed,
    InvalidKeyLength,
    InvalidNonceLength,
    TagVerificationFailed,
    ReplayDetected,
    HandshakeFailed(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::EncryptionFailed => write!(f, "AEAD encryption failed"),
            CryptoError::DecryptionFailed => {
                write!(f, "AEAD decryption or tag verification failed")
            }
            CryptoError::InvalidKeyLength => write!(f, "Invalid key length for cipher suite"),
            CryptoError::InvalidNonceLength => write!(f, "Invalid nonce length"),
            CryptoError::TagVerificationFailed => {
                write!(f, "Authentication tag mismatch / payload tampered")
            }
            CryptoError::ReplayDetected => write!(
                f,
                "Replay attack detected: stale or duplicate packet counter"
            ),
            CryptoError::HandshakeFailed(msg) => write!(f, "Key exchange handshake error: {}", msg),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Standard 96-bit (12-byte) AEAD Nonce Constructor.
///
/// Combines a 4-byte Session Salt / Session ID with an 8-byte Monotonic Counter:
/// `Nonce = [Session Salt (4B) || Counter (8B big-endian)]`
/// This guarantees strict uniqueness per key lifetime without transmitting a full 12-byte random IV.
pub fn construct_nonce(session_salt: u32, counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&session_salt.to_be_bytes());
    nonce[4..12].copy_from_slice(&counter.to_be_bytes());
    nonce
}

/// AEAD Engine encapsulating key and cipher state
pub struct AeadEngine {
    cipher_suite: CipherSuite,
    key: Zeroizing<Vec<u8>>,
    session_salt: u32,
}

impl AeadEngine {
    /// Create a new AEAD engine with specified cipher suite, raw key bytes, and session salt.
    pub fn new(
        cipher_suite: CipherSuite,
        key: &[u8],
        session_salt: u32,
    ) -> Result<Self, CryptoError> {
        let expected_key_len = match cipher_suite {
            CipherSuite::ChaCha20Poly1305 => 32,
            CipherSuite::Aes128Gcm => 16,
        };

        if key.len() < expected_key_len {
            return Err(CryptoError::InvalidKeyLength);
        }

        Ok(Self {
            cipher_suite,
            key: Zeroizing::new(key[..expected_key_len].to_vec()),
            session_salt,
        })
    }

    pub fn cipher_suite(&self) -> CipherSuite {
        self.cipher_suite
    }

    /// Encrypt plaintext using AEAD with Additional Authenticated Data (AAD).
    ///
    /// Returns ciphertext with appended 16-byte authentication tag.
    pub fn encrypt(
        &self,
        counter: u64,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce_bytes = construct_nonce(self.session_salt, counter);

        match self.cipher_suite {
            CipherSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(ChaChaKey::from_slice(&self.key));
                let nonce = ChaChaNonce::from_slice(&nonce_bytes);
                let payload = Payload {
                    msg: plaintext,
                    aad,
                };
                cipher
                    .encrypt(nonce, payload)
                    .map_err(|_| CryptoError::EncryptionFailed)
            }
            CipherSuite::Aes128Gcm => {
                let cipher = Aes128Gcm::new(Aes128Key::<Aes128Gcm>::from_slice(&self.key));
                let nonce = AesGcmNonce::from_slice(&nonce_bytes);
                let payload = Payload {
                    msg: plaintext,
                    aad,
                };
                cipher
                    .encrypt(nonce, payload)
                    .map_err(|_| CryptoError::EncryptionFailed)
            }
        }
    }

    /// Decrypt ciphertext and verify authentication tag against AAD.
    ///
    /// Returns decrypted plaintext if valid, or `CryptoError::DecryptionFailed` if corrupted/tampered.
    pub fn decrypt(
        &self,
        counter: u64,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let nonce_bytes = construct_nonce(self.session_salt, counter);

        match self.cipher_suite {
            CipherSuite::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new(ChaChaKey::from_slice(&self.key));
                let nonce = ChaChaNonce::from_slice(&nonce_bytes);
                let payload = Payload {
                    msg: ciphertext,
                    aad,
                };
                cipher
                    .decrypt(nonce, payload)
                    .map_err(|_| CryptoError::DecryptionFailed)
            }
            CipherSuite::Aes128Gcm => {
                let cipher = Aes128Gcm::new(Aes128Key::<Aes128Gcm>::from_slice(&self.key));
                let nonce = AesGcmNonce::from_slice(&nonce_bytes);
                let payload = Payload {
                    msg: ciphertext,
                    aad,
                };
                cipher
                    .decrypt(nonce, payload)
                    .map_err(|_| CryptoError::DecryptionFailed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chacha20_encryption_decryption() {
        let key = [0x42u8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
        let aad = b"MAVLink Header V2";
        let plaintext = b"HEARTBEAT_DATA_PAYLOAD_12345678";

        let ciphertext = engine.encrypt(1, aad, plaintext).unwrap();
        assert_ne!(ciphertext, plaintext);
        assert_eq!(ciphertext.len(), plaintext.len() + 16); // +16 bytes tag

        let decrypted = engine.decrypt(1, aad, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_aes128gcm_encryption_decryption() {
        let key = [0x55u8; 16];
        let engine = AeadEngine::new(CipherSuite::Aes128Gcm, &key, 0x98765432).unwrap();
        let aad = b"MAVLink Header V2";
        let plaintext = b"GLOBAL_POSITION_INT_PAYLOAD_LAT_LON_ALT";

        let ciphertext = engine.encrypt(100, aad, plaintext).unwrap();
        assert_ne!(ciphertext, plaintext);

        let decrypted = engine.decrypt(100, aad, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_tampered_payload_fails() {
        let key = [0x42u8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
        let aad = b"MAVLink Header";
        let plaintext = b"SECRET_MISSION_COORDINATES";

        let mut ciphertext = engine.encrypt(5, aad, plaintext).unwrap();
        // Tamper with one bit
        ciphertext[0] ^= 0x01;

        let result = engine.decrypt(5, aad, &ciphertext);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), CryptoError::DecryptionFailed);
    }

    #[test]
    fn test_tampered_aad_fails() {
        let key = [0x42u8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0x12345678).unwrap();
        let aad = b"MAVLink Header Normal";
        let tampered_aad = b"MAVLink Header Spoofed";
        let plaintext = b"SECRET_COMMAND";

        let ciphertext = engine.encrypt(5, aad, plaintext).unwrap();
        let result = engine.decrypt(5, tampered_aad, &ciphertext);
        assert!(result.is_err());
    }
}
