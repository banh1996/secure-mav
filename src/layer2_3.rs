//! Protocol-Agnostic Layer-2 & Layer-3 Secure Envelope Codec (`SecL2L3Frame`)
//!
//! Decouples the AEAD + Anti-Replay Security Core from MAVLink so the exact same
//! cryptographic engine and ESP32 6-Layer RAM White-Box Key Vault can protect:
//! - **Layer 2 (Data Link)**: Raw IEEE 802.3 Ethernet, IEEE 802.11 Custom Frames,
//!   ESP-NOW (up to 250B), CAN-FD, Raw LoRa MAC frames.
//! - **Layer 3 (Network / Swarm Mesh)**: IPv4/IPv6 payloads, 6LoWPAN, or custom
//!   UAV Swarm Mesh Routing headers (`[NetID | SrcNode | DstNode | TTL | NextProto]`).
//!
//! ### Wire Format (100% Byte-Compatible with `sec_L2_L3_core.h` on ESP32)
//! ```text
//! +-----------------------------------------------------------------------+
//! | Cleartext L2/L3 Routing Header (H bytes, e.g. 14B Ethernet / 8B Mesh) | -\
//! +-----------------------------------------------------------------------+  | AAD (H + 10 bytes)
//! | Security Header: SessionID (2B BE) || PacketCounter (8B BE) (10 bytes)| -/
//! +-----------------------------------------------------------------------+
//! | Ciphertext: Encrypted Inner L2/L3 PDU (N bytes)                       |
//! +-----------------------------------------------------------------------+
//! | AEAD Authentication Tag: Poly1305 / AES-GCM Tag (16 bytes)            |
//! +-----------------------------------------------------------------------+
//! ```
//! Intermediate Layer-2 switches or Layer-3 mesh routers can inspect the cleartext
//! `routing_header` to forward frames at line rate without holding session keys,
//! while any bit-flip in the routing header or payload is rejected by the AEAD tag.

use crate::crypto::aead::{AeadEngine, CryptoError};
use crate::crypto::replay::AntiReplayFilter;
use byteorder::{BigEndian, ByteOrder};
use serde::{Deserialize, Serialize};

pub const SEC_L2_L3_HEADER_LEN: usize = 10; // SessionID (2B BE) + Counter (8B BE)
pub const SEC_L2_L3_TAG_LEN: usize = 16; // 128-bit Poly1305 / AES-GCM Tag

/// Protocol-Agnostic Layer-2 / Layer-3 Secure Frame
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecL2L3Frame {
    /// Unencrypted Layer-2 (e.g. MAC) or Layer-3 (e.g. IP / Mesh Routing) header,
    /// cryptographically bound into the AEAD Additional Authenticated Data (AAD).
    pub routing_header: Vec<u8>,
    /// 16-bit Active Session Identifier
    pub session_id: u16,
    /// 64-bit Strictly Monotonic Packet Counter
    pub counter: u64,
    /// Encrypted inner Protocol Data Unit (PDU) + 16-byte AEAD Tag
    pub ciphertext_and_tag: Vec<u8>,
}

impl SecL2L3Frame {
    /// Wrap and encrypt an arbitrary Layer-2 or Layer-3 PDU while authenticating
    /// its cleartext routing/switching header (`routing_header`).
    pub fn wrap_pdu(
        routing_header: &[u8],
        session_id: u16,
        counter: u64,
        inner_pdu: &[u8],
        engine: &AeadEngine,
    ) -> Result<Self, CryptoError> {
        let mut aad = Vec::with_capacity(routing_header.len() + SEC_L2_L3_HEADER_LEN);
        aad.extend_from_slice(routing_header);
        aad.extend_from_slice(&session_id.to_be_bytes());
        aad.extend_from_slice(&counter.to_be_bytes());

        let ciphertext_and_tag = engine.encrypt(counter, &aad, inner_pdu)?;

        Ok(Self {
            routing_header: routing_header.to_vec(),
            session_id,
            counter,
            ciphertext_and_tag,
        })
    }

    /// Serialize into raw wire bytes matching `SecProtocolCore::wrap_l2_l3_frame` on ESP32
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let total_len =
            self.routing_header.len() + SEC_L2_L3_HEADER_LEN + self.ciphertext_and_tag.len();
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&self.routing_header);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&self.counter.to_be_bytes());
        out.extend_from_slice(&self.ciphertext_and_tag);
        out
    }

    /// Parse raw wire bytes given the known Layer-2 / Layer-3 routing header length `hdr_len`
    pub fn from_wire_bytes(wire: &[u8], hdr_len: usize) -> Option<Self> {
        let min_len = hdr_len + SEC_L2_L3_HEADER_LEN + SEC_L2_L3_TAG_LEN;
        if wire.len() < min_len {
            return None;
        }
        let routing_header = wire[..hdr_len].to_vec();
        let sec_hdr = &wire[hdr_len..hdr_len + SEC_L2_L3_HEADER_LEN];
        let session_id = BigEndian::read_u16(&sec_hdr[0..2]);
        let counter = BigEndian::read_u64(&sec_hdr[2..10]);
        let ciphertext_and_tag = wire[hdr_len + SEC_L2_L3_HEADER_LEN..].to_vec();

        Some(Self {
            routing_header,
            session_id,
            counter,
            ciphertext_and_tag,
        })
    }

    /// Verify anti-replay window, authenticate the L2/L3 routing header + security header,
    /// and decrypt the inner PDU.
    pub fn unwrap_and_verify(
        &self,
        engine: &AeadEngine,
        replay_filter: &mut AntiReplayFilter,
    ) -> Result<Vec<u8>, CryptoError> {
        if !replay_filter.check(self.counter) {
            return Err(CryptoError::ReplayDetected);
        }

        let mut aad = Vec::with_capacity(self.routing_header.len() + SEC_L2_L3_HEADER_LEN);
        aad.extend_from_slice(&self.routing_header);
        aad.extend_from_slice(&self.session_id.to_be_bytes());
        aad.extend_from_slice(&self.counter.to_be_bytes());

        let plaintext = engine.decrypt(self.counter, &aad, &self.ciphertext_and_tag)?;
        if !replay_filter.check_and_update(self.counter) {
            return Err(CryptoError::ReplayDetected);
        }
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::aead::CipherSuite;

    #[test]
    fn test_layer2_ethernet_espnow_frame_protection() {
        let key = [0x5Au8; 32];
        let engine = AeadEngine::new(CipherSuite::ChaCha20Poly1305, &key, 0xDEADBEEF).unwrap();
        let mut replay = AntiReplayFilter::new();

        // 14-byte IEEE 802.3 / ESP-NOW MAC Header: [DstMAC(6) | SrcMAC(6) | EtherType(2)=0x88B5]
        let l2_mac_hdr: [u8; 14] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x40, 0x22, 0xD8, 0x5D, 0x47, 0x18, 0x88, 0xB5,
        ];
        let pdu = b"L2-Raw-Ethernet-And-ESPNOW-Payload-Protected-By-SecProtocolCore";

        let frame = SecL2L3Frame::wrap_pdu(&l2_mac_hdr, 0x2026, 1, pdu, &engine).unwrap();
        let wire = frame.to_wire_bytes();

        let parsed = SecL2L3Frame::from_wire_bytes(&wire, 14).unwrap();
        let decrypted = parsed.unwrap_and_verify(&engine, &mut replay).unwrap();
        assert_eq!(decrypted.as_slice(), pdu);

        // Tampering with 1 bit of Source MAC in Layer-2 Header must be rejected by AEAD Tag
        let mut tampered_wire = wire.clone();
        tampered_wire[6] ^= 0x01;
        let tampered_parsed = SecL2L3Frame::from_wire_bytes(&tampered_wire, 14).unwrap();
        let mut replay2 = AntiReplayFilter::new();
        assert!(tampered_parsed
            .unwrap_and_verify(&engine, &mut replay2)
            .is_err());
    }

    #[test]
    fn test_layer3_mesh_routing_packet_protection() {
        let key = [0x5Au8; 32];
        let engine = AeadEngine::new(CipherSuite::Aes128Gcm, &key, 0xDEADBEEF).unwrap();
        let mut replay = AntiReplayFilter::new();

        // 8-byte Layer-3 UAV Swarm Mesh Header: [NetID(2) | SrcNode(2) | DstNode(2) | TTL(1) | NextProto(1)]
        let l3_mesh_hdr: [u8; 8] = [0x53, 0x4D, 0x00, 0x01, 0x00, 0xFE, 0x10, 0x99];
        let pdu = b"L3-Swarm-Mesh-Routing-Packet-Independent-Of-MAVLink";

        let frame = SecL2L3Frame::wrap_pdu(&l3_mesh_hdr, 0x2026, 42, pdu, &engine).unwrap();
        let wire = frame.to_wire_bytes();

        let parsed = SecL2L3Frame::from_wire_bytes(&wire, 8).unwrap();
        let decrypted = parsed.unwrap_and_verify(&engine, &mut replay).unwrap();
        assert_eq!(decrypted.as_slice(), pdu);
    }
}
