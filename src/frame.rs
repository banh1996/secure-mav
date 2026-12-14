//! MAVLink v2 and Secure-MAVLink Framing Implementation (SMEP: Secure MAVLink Encapsulation Protocol)

use crate::crc::{crc_accumulate, crc_accumulate_buffer, CRC_INIT_VALUE};
use crate::crypto::aead::{AeadEngine, CryptoError};
use crate::crypto::replay::AntiReplayFilter;
use crate::messages::MavlinkPayload;
use byteorder::{BigEndian, ByteOrder};
use serde::{Deserialize, Serialize};

pub const MAVLINK_V2_MAGIC: u8 = 0xFD;
pub const MAVLINK_INCOMPAT_FLAG_SECURE: u8 = 0x80;
pub const SEC_ENCRYPTED_CONTAINER_MSG_ID: u32 = 0x00FE00;

/// Standard Unencrypted MAVLink v2 Frame
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MavlinkV2Frame {
    pub incompat_flags: u8,
    pub compat_flags: u8,
    pub seq: u8,
    pub sysid: u8,
    pub compid: u8,
    pub msgid: u32,
    pub payload: Vec<u8>,
    pub checksum: u16,
}

impl MavlinkV2Frame {
    pub fn new(sysid: u8, compid: u8, seq: u8, msg: &dyn MavlinkPayload) -> Self {
        let payload = msg.serialize_payload();
        let mut frame = Self {
            incompat_flags: 0,
            compat_flags: 0,
            seq,
            sysid,
            compid,
            msgid: msg.message_id(),
            payload,
            checksum: 0,
        };
        frame.checksum = frame.calculate_crc();
        frame
    }

    /// Serialize MAVLink v2 frame into wire bytes
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(10 + self.payload.len() + 2);
        buf.push(MAVLINK_V2_MAGIC);
        buf.push(self.payload.len() as u8);
        buf.push(self.incompat_flags);
        buf.push(self.compat_flags);
        buf.push(self.seq);
        buf.push(self.sysid);
        buf.push(self.compid);
        // 24-bit message ID
        buf.push((self.msgid & 0xFF) as u8);
        buf.push(((self.msgid >> 8) & 0xFF) as u8);
        buf.push(((self.msgid >> 16) & 0xFF) as u8);
        // Payload
        buf.extend_from_slice(&self.payload);
        // Checksum
        buf.push((self.checksum & 0xFF) as u8);
        buf.push(((self.checksum >> 8) & 0xFF) as u8);
        buf
    }

    /// Calculate CRC-16 over MAVLink v2 header and payload
    pub fn calculate_crc(&self) -> u16 {
        let mut crc = CRC_INIT_VALUE;
        crc = crc_accumulate(self.payload.len() as u8, crc);
        crc = crc_accumulate(self.incompat_flags, crc);
        crc = crc_accumulate(self.compat_flags, crc);
        crc = crc_accumulate(self.seq, crc);
        crc = crc_accumulate(self.sysid, crc);
        crc = crc_accumulate(self.compid, crc);
        crc = crc_accumulate((self.msgid & 0xFF) as u8, crc);
        crc = crc_accumulate(((self.msgid >> 8) & 0xFF) as u8, crc);
        crc = crc_accumulate(((self.msgid >> 16) & 0xFF) as u8, crc);
        crc = crc_accumulate_buffer(&self.payload, crc);
        crc
    }

    /// Parse MAVLink v2 frame from raw wire bytes
    pub fn deserialize(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 || buf[0] != MAVLINK_V2_MAGIC {
            return None;
        }

        let payload_len = buf[1] as usize;
        let expected_total_len = 10 + payload_len + 2;
        if buf.len() < expected_total_len {
            return None;
        }

        let incompat_flags = buf[2];
        let compat_flags = buf[3];
        let seq = buf[4];
        let sysid = buf[5];
        let compid = buf[6];
        let msgid = (buf[7] as u32) | ((buf[8] as u32) << 8) | ((buf[9] as u32) << 16);
        let payload = buf[10..10 + payload_len].to_vec();
        let checksum = (buf[10 + payload_len] as u16) | ((buf[10 + payload_len + 1] as u16) << 8);

        let frame = Self {
            incompat_flags,
            compat_flags,
            seq,
            sysid,
            compid,
            msgid,
            payload,
            checksum,
        };

        if frame.calculate_crc() != checksum {
            return None; // CRC mismatch
        }

        Some(frame)
    }
}

/// Secure MAVLink Frame (SMEP Container)
///
/// Encapsulates inner encrypted telemetry/commands inside an authenticated envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecureMavlinkFrame {
    pub incompat_flags: u8,
    pub compat_flags: u8,
    pub seq: u8,
    pub sysid: u8,
    pub compid: u8,
    pub msgid: u32,
    pub session_id: u16,
    pub counter: u64,
    /// Ciphertext contains inner [msgid (3B) || inner_payload (NB)] + 16B Auth Tag
    pub ciphertext_and_tag: Vec<u8>,
    pub checksum: u16,
}

impl SecureMavlinkFrame {
    /// Encapsulate and encrypt an inner MAVLink message into a SecureMavlinkFrame
    pub fn encrypt_message(
        sysid: u8,
        compid: u8,
        seq: u8,
        session_id: u16,
        counter: u64,
        msg: &dyn MavlinkPayload,
        engine: &AeadEngine,
    ) -> Result<Self, CryptoError> {
        let msg_id = msg.message_id();
        let payload = msg.serialize_payload();

        // Inner plaintext: [msgid (3B) || payload]
        let mut inner_plaintext = Vec::with_capacity(3 + payload.len());
        inner_plaintext.push((msg_id & 0xFF) as u8);
        inner_plaintext.push(((msg_id >> 8) & 0xFF) as u8);
        inner_plaintext.push(((msg_id >> 16) & 0xFF) as u8);
        inner_plaintext.extend_from_slice(&payload);

        // Construct AAD (Additional Authenticated Data) from outer header fields
        let mut aad = [0u8; 16];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = MAVLINK_INCOMPAT_FLAG_SECURE;
        aad[2] = 0; // compat_flags
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6..8].copy_from_slice(&session_id.to_be_bytes());
        aad[8..16].copy_from_slice(&counter.to_be_bytes());

        // AEAD Encrypt
        let ciphertext_and_tag = engine.encrypt(counter, &aad, &inner_plaintext)?;

        let mut frame = Self {
            incompat_flags: MAVLINK_INCOMPAT_FLAG_SECURE,
            compat_flags: 0,
            seq,
            sysid,
            compid,
            msgid: SEC_ENCRYPTED_CONTAINER_MSG_ID,
            session_id,
            counter,
            ciphertext_and_tag,
            checksum: 0,
        };
        frame.checksum = frame.calculate_crc();
        Ok(frame)
    }

    /// Serialize Secure Frame into raw wire bytes
    pub fn serialize(&self) -> Vec<u8> {
        let sec_payload_len = 2 + 8 + self.ciphertext_and_tag.len(); // session_id (2) + counter (8) + ciphertext
        let mut buf = Vec::with_capacity(10 + sec_payload_len + 2);

        buf.push(MAVLINK_V2_MAGIC);
        buf.push(sec_payload_len as u8);
        buf.push(self.incompat_flags);
        buf.push(self.compat_flags);
        buf.push(self.seq);
        buf.push(self.sysid);
        buf.push(self.compid);
        // Outer Container Message ID: SEC_ENCRYPTED_CONTAINER
        buf.push((self.msgid & 0xFF) as u8);
        buf.push(((self.msgid >> 8) & 0xFF) as u8);
        buf.push(((self.msgid >> 16) & 0xFF) as u8);

        // Security Header
        buf.extend_from_slice(&self.session_id.to_be_bytes());
        buf.extend_from_slice(&self.counter.to_be_bytes());

        // Ciphertext & Tag
        buf.extend_from_slice(&self.ciphertext_and_tag);

        // Outer Checksum
        buf.push((self.checksum & 0xFF) as u8);
        buf.push(((self.checksum >> 8) & 0xFF) as u8);

        buf
    }

    /// Calculate outer CRC-16
    pub fn calculate_crc(&self) -> u16 {
        let sec_payload_len = 2 + 8 + self.ciphertext_and_tag.len();
        let mut crc = CRC_INIT_VALUE;
        crc = crc_accumulate(sec_payload_len as u8, crc);
        crc = crc_accumulate(self.incompat_flags, crc);
        crc = crc_accumulate(self.compat_flags, crc);
        crc = crc_accumulate(self.seq, crc);
        crc = crc_accumulate(self.sysid, crc);
        crc = crc_accumulate(self.compid, crc);
        crc = crc_accumulate((self.msgid & 0xFF) as u8, crc);
        crc = crc_accumulate(((self.msgid >> 8) & 0xFF) as u8, crc);
        crc = crc_accumulate(((self.msgid >> 16) & 0xFF) as u8, crc);
        crc = crc_accumulate_buffer(&self.session_id.to_be_bytes(), crc);
        crc = crc_accumulate_buffer(&self.counter.to_be_bytes(), crc);
        crc = crc_accumulate_buffer(&self.ciphertext_and_tag, crc);
        crc
    }

    /// Deserialize raw wire bytes into SecureMavlinkFrame
    pub fn deserialize(buf: &[u8]) -> Option<Self> {
        if buf.len() < 22 || buf[0] != MAVLINK_V2_MAGIC {
            return None;
        }

        let sec_payload_len = buf[1] as usize;
        let expected_len = 10 + sec_payload_len + 2;
        if buf.len() < expected_len || sec_payload_len < 10 + 16 {
            return None;
        }

        let incompat_flags = buf[2];
        let compat_flags = buf[3];
        let seq = buf[4];
        let sysid = buf[5];
        let compid = buf[6];
        let msgid = (buf[7] as u32) | ((buf[8] as u32) << 8) | ((buf[9] as u32) << 16);

        if msgid != SEC_ENCRYPTED_CONTAINER_MSG_ID
            || (incompat_flags & MAVLINK_INCOMPAT_FLAG_SECURE) == 0
        {
            return None;
        }

        let session_id = BigEndian::read_u16(&buf[10..12]);
        let counter = BigEndian::read_u64(&buf[12..20]);
        let ciphertext_and_tag = buf[20..10 + sec_payload_len].to_vec();
        let checksum =
            (buf[10 + sec_payload_len] as u16) | ((buf[10 + sec_payload_len + 1] as u16) << 8);

        let frame = Self {
            incompat_flags,
            compat_flags,
            seq,
            sysid,
            compid,
            msgid,
            session_id,
            counter,
            ciphertext_and_tag,
            checksum,
        };

        if frame.calculate_crc() != checksum {
            return None; // CRC mismatch
        }

        Some(frame)
    }

    /// Decrypt, verify anti-replay, and extract inner message ID and payload
    pub fn decrypt_and_verify(
        &self,
        engine: &AeadEngine,
        replay_filter: &mut AntiReplayFilter,
    ) -> Result<(u32, Vec<u8>), CryptoError> {
        // 1. Anti-Replay Check
        if !replay_filter.check(self.counter) {
            return Err(CryptoError::ReplayDetected);
        }

        // 2. Reconstruct AAD
        let mut aad = [0u8; 16];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = self.incompat_flags;
        aad[2] = self.compat_flags;
        aad[3] = self.seq;
        aad[4] = self.sysid;
        aad[5] = self.compid;
        aad[6..8].copy_from_slice(&self.session_id.to_be_bytes());
        aad[8..16].copy_from_slice(&self.counter.to_be_bytes());

        // 3. AEAD Decrypt
        let plaintext = engine.decrypt(self.counter, &aad, &self.ciphertext_and_tag)?;

        if plaintext.len() < 3 {
            return Err(CryptoError::DecryptionFailed);
        }

        if !replay_filter.check_and_update(self.counter) {
            return Err(CryptoError::ReplayDetected);
        }
        let inner_msgid =
            (plaintext[0] as u32) | ((plaintext[1] as u32) << 8) | ((plaintext[2] as u32) << 16);
        let inner_payload = plaintext[3..].to_vec();

        Ok((inner_msgid, inner_payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::CipherSuite;
    use crate::messages::Heartbeat;

    #[test]
    fn test_mavlink_v2_unencrypted_frame_roundtrip() {
        let hb = Heartbeat::new_quadrotor_active();
        let frame = MavlinkV2Frame::new(1, 1, 42, &hb);
        let wire_bytes = frame.serialize();

        let parsed = MavlinkV2Frame::deserialize(&wire_bytes).expect("Should parse");
        assert_eq!(frame, parsed);
    }

    #[test]
    fn test_secure_frame_encrypt_decrypt_roundtrip() {
        let key = [0x77u8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0xA1B2C3D4).unwrap();
        let mut replay_filter = AntiReplayFilter::new();

        let hb = Heartbeat::new_quadrotor_active();
        let secure_frame = SecureMavlinkFrame::encrypt_message(1, 1, 5, 0x1001, 1, &hb, &engine)
            .expect("Encryption failed");

        let wire_bytes = secure_frame.serialize();
        let parsed_frame =
            SecureMavlinkFrame::deserialize(&wire_bytes).expect("Deserialization failed");

        let (inner_msgid, inner_payload) = parsed_frame
            .decrypt_and_verify(&engine, &mut replay_filter)
            .expect("Decryption failed");

        assert_eq!(inner_msgid, Heartbeat::MSG_ID);
        let recovered_hb =
            Heartbeat::deserialize_payload(&inner_payload).expect("Heartbeat deserialize failed");
        assert_eq!(hb, recovered_hb);
    }

    #[test]
    fn test_secure_frame_tamper_detection() {
        let key = [0x77u8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0xA1B2C3D4).unwrap();
        let mut replay_filter = AntiReplayFilter::new();

        let hb = Heartbeat::new_quadrotor_active();
        let secure_frame =
            SecureMavlinkFrame::encrypt_message(1, 1, 5, 0x1001, 1, &hb, &engine).unwrap();

        let mut wire_bytes = secure_frame.serialize();
        // Corrupt one ciphertext byte
        let last_idx = wire_bytes.len() - 5;
        wire_bytes[last_idx] ^= 0xFF;

        // Either CRC rejects or Decryption/Tag verification rejects
        if let Some(parsed) = SecureMavlinkFrame::deserialize(&wire_bytes) {
            let res = parsed.decrypt_and_verify(&engine, &mut replay_filter);
            assert!(res.is_err());
        }
    }
}
