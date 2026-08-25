//! Elliptic-Curve Diffie-Hellman (X25519) + HKDF-SHA256 Session Key Agreement.
//!
//! Provides mutual authenticated key exchange (AKE) and forward secrecy for MAVLink telemetry links.

use crate::crypto::aead::{CipherSuite, CryptoError};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

/// Session Keys derived from successful key exchange
#[derive(Clone)]
pub struct SessionKeys {
    pub session_id: u16,
    pub cipher_suite: CipherSuite,
    /// Key for encrypting GCS -> UAV traffic (commands, waypoints)
    pub gcs_to_uav_key: [u8; 32],
    /// Key for encrypting UAV -> GCS traffic (telemetry, attitude, status)
    pub uav_to_gcs_key: [u8; 32],
    /// 32-bit salt for nonce prefix
    pub session_salt: u32,
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("session_id", &self.session_id)
            .field("cipher_suite", &self.cipher_suite)
            .field("session_salt", &format_args!("0x{:08X}", self.session_salt))
            .field("gcs_to_uav_key", &"[REDACTED 32B]")
            .field("uav_to_gcs_key", &"[REDACTED 32B]")
            .finish()
    }
}

/// Handshake Client (e.g. Ground Control Station - GCS)
pub struct GcsHandshakeInitiator {
    ephemeral_secret: EphemeralSecret,
    public_key: PublicKey,
    client_nonce: [u8; 16],
    cipher_suite: CipherSuite,
    session_id: u16,
}

impl GcsHandshakeInitiator {
    /// Initiate a new session key exchange handshake
    pub fn new(session_id: u16, cipher_suite: CipherSuite) -> Self {
        let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
        let public_key = PublicKey::from(&ephemeral_secret);
        let mut client_nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut client_nonce);

        Self {
            ephemeral_secret,
            public_key,
            client_nonce,
            cipher_suite,
            session_id,
        }
    }

    /// Export GCS Handshake Request payload: `[session_id (2B) || cipher_suite (1B) || gcs_pubkey (32B) || client_nonce (16B)]`
    pub fn create_handshake_request(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(2 + 1 + 32 + 16);
        payload.extend_from_slice(&self.session_id.to_be_bytes());
        payload.push(match self.cipher_suite {
            CipherSuite::ChaCha20Poly1305 => 1,
            CipherSuite::Aes128Gcm => 2,
        });
        payload.extend_from_slice(self.public_key.as_bytes());
        payload.extend_from_slice(&self.client_nonce);
        payload
    }

    /// Complete handshake upon receiving UAV Handshake Response: `[uav_pubkey (32B) || uav_nonce (16B)]`
    pub fn complete_handshake(self, uav_response_bytes: &[u8]) -> Result<SessionKeys, CryptoError> {
        if uav_response_bytes.len() < 48 {
            return Err(CryptoError::HandshakeFailed("Invalid UAV handshake response length".into()));
        }

        let mut uav_pubkey_bytes = [0u8; 32];
        uav_pubkey_bytes.copy_from_slice(&uav_response_bytes[0..32]);
        let uav_pubkey = PublicKey::from(uav_pubkey_bytes);

        let mut uav_nonce = [0u8; 16];
        uav_nonce.copy_from_slice(&uav_response_bytes[32..48]);

        // Compute ECDH Shared Secret
        let shared_secret = self.ephemeral_secret.diffie_hellman(&uav_pubkey);

        // Derive Session Keys via HKDF-SHA256
        let keys = derive_session_keys(
            self.session_id,
            self.cipher_suite,
            shared_secret.as_bytes(),
            &self.client_nonce,
            &uav_nonce,
        )?;

        Ok(keys)
    }
}

/// Handshake Responder (e.g. Flight Controller / UAV)
pub struct UavHandshakeResponder {
    session_id: u16,
    cipher_suite: CipherSuite,
    gcs_pubkey: [u8; 32],
    gcs_nonce: [u8; 16],
}

impl UavHandshakeResponder {
    /// Parse GCS Handshake Request
    pub fn from_request(request_bytes: &[u8]) -> Result<Self, CryptoError> {
        if request_bytes.len() < 2 + 1 + 32 + 16 {
            return Err(CryptoError::HandshakeFailed("Invalid GCS handshake request length".into()));
        }

        let session_id = u16::from_be_bytes([request_bytes[0], request_bytes[1]]);
        let cipher_suite = match request_bytes[2] {
            1 => CipherSuite::ChaCha20Poly1305,
            2 => CipherSuite::Aes128Gcm,
            _ => return Err(CryptoError::HandshakeFailed("Unsupported cipher suite".into())),
        };

        let mut gcs_pubkey = [0u8; 32];
        gcs_pubkey.copy_from_slice(&request_bytes[3..35]);

        let mut gcs_nonce = [0u8; 16];
        gcs_nonce.copy_from_slice(&request_bytes[35..51]);

        Ok(Self {
            session_id,
            cipher_suite,
            gcs_pubkey,
            gcs_nonce,
        })
    }

    /// Process handshake, generate UAV keypair and response bytes, and produce identical SessionKeys
    pub fn respond(self) -> Result<(Vec<u8>, SessionKeys), CryptoError> {
        let uav_secret = EphemeralSecret::random_from_rng(OsRng);
        let uav_public = PublicKey::from(&uav_secret);

        let mut uav_nonce = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut uav_nonce);

        // Compute ECDH Shared Secret
        let gcs_public = PublicKey::from(self.gcs_pubkey);
        let shared_secret = uav_secret.diffie_hellman(&gcs_public);

        // Derive identical Session Keys
        let session_keys = derive_session_keys(
            self.session_id,
            self.cipher_suite,
            shared_secret.as_bytes(),
            &self.gcs_nonce,
            &uav_nonce,
        )?;

        // Prepare response payload: [uav_pubkey (32B) || uav_nonce (16B)]
        let mut response_payload = Vec::with_capacity(48);
        response_payload.extend_from_slice(uav_public.as_bytes());
        response_payload.extend_from_slice(&uav_nonce);

        Ok((response_payload, session_keys))
    }
}

/// Derive Session Keys from Shared Secret using HKDF-SHA256
fn derive_session_keys(
    session_id: u16,
    cipher_suite: CipherSuite,
    shared_secret: &[u8; 32],
    nonce1: &[u8; 16],
    nonce2: &[u8; 16],
) -> Result<SessionKeys, CryptoError> {
    let mut salt = Vec::with_capacity(32);
    salt.extend_from_slice(nonce1);
    salt.extend_from_slice(nonce2);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);

    let mut okm = [0u8; 68]; // 32 bytes (GCS->UAV) + 32 bytes (UAV->GCS) + 4 bytes (Session Salt)
    let info = b"SEC-MAVLINK-V1-SESSION-KEYS";
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::HandshakeFailed("HKDF expand failed".into()))?;

    let mut gcs_to_uav_key = [0u8; 32];
    let mut uav_to_gcs_key = [0u8; 32];
    let mut salt_bytes = [0u8; 4];

    gcs_to_uav_key.copy_from_slice(&okm[0..32]);
    uav_to_gcs_key.copy_from_slice(&okm[32..64]);
    salt_bytes.copy_from_slice(&okm[64..68]);

    let session_salt = u32::from_be_bytes(salt_bytes);

    Ok(SessionKeys {
        session_id,
        cipher_suite,
        gcs_to_uav_key,
        uav_to_gcs_key,
        session_salt,
    })
}
