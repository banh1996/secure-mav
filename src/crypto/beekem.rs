//! BeeKEM for Constrained UAV Swarms (Phase 1 Classical & Phase 2 Minimalist PQ-Hybrid).
//!
//! Adapted from Ink & Switch's decentralized BeeKEM CGKA for 320 KiB SRAM microcontrollers
//! (ESP32-D0WD-V3) and 250-byte ESP-NOW broadcast channels:
//! - Dual Cryptographic Modes:
//!   * `BeeKemMode::Classical` (`= 1`): `X25519 + Ed25519` (compact 2–3 ESP-NOW chunks).
//!   * `BeeKemMode::PqHybrid` (`= 2`): Minimalist Post-Quantum Hybrid `ML-KEM-512 (FIPS 203)
//!     + X25519` KEM with `Ed25519` authentication, featuring **Rootless `mlkem_ek` Elimination**
//!     (`-800 B` RAM & `-800 B` wire on every `BKO1` op since no copath ever targets the root!)
//!     and **Zero-Idle-DK Seed Vaulting** (`0 B` plaintext `1,632 B` `mlkem_dk` in DRAM).
//! - Causal Operation DAG (`OpId = SHA-256(body)[0..16]`, bounded `MAX_DAG_OPS = 64`)
//!   supporting arbitrary concurrent updates and multi-parent merges (`<= 4` heads).
//! - Conflict-Key Ratchet Tree (`MAX_LEAVES = 16`, `MAX_CONFLICTS = 4` versions/node):
//!   concurrent overlapping node updates retain Conflict Keys and are treated as blank
//!   by `resolve()` until causally dominated by a subsequent merge update.
//! - Partition-Scoped `absent_mask` + per-version `covered_mask` invariant
//!   (`v.covered_mask == (target_mask & subtree_mask(x))`): guarantees strict
//!   Cross-Partition Backward Secrecy (neither side can decrypt pre-merge messages of
//!   other partitions upon merge) and 100% decryption liveness for arbitrary topologies.
//! - Monotonic CRDT OR-Set `revoked_mask`: permanently blanked leaves stay locked out
//!   across all concurrent merges (0-epoch Post-Compromise Security).
//! - Multi-key causal traffic ring (`MAX_ACTIVE_KEYS = 4`) indexed by 4-byte `key_id`,
//!   enabling zero-drop telemetry during concurrent merges & Dual-Key Grace Windows.

use crate::crc::crc_accumulate_buffer;
use crate::crypto::aead::{AeadEngine, CipherSuite, CryptoError};
use crate::crypto::ml_dsa::{self, MlDsaSigningKey, MlDsaVerifyingKey};
use crate::crypto::ml_kem::{self, MlKemEncapsulationKey, MlKemKeypair};
use crate::crypto::replay::AntiReplayFilter;
use crate::frame::{MAVLINK_INCOMPAT_FLAG_SECURE, MAVLINK_V2_MAGIC, SEC_ENCRYPTED_CONTAINER_MSG_ID};
use crate::messages::standard::MavlinkPayload;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_LEAVES: usize = 16;
pub const MAX_NODES: usize = 2 * MAX_LEAVES - 1; // 31
pub const MAX_DEPTH: usize = 4; // log2(16)
pub const MAX_CONFLICTS: usize = 4;
pub const MAX_PARENTS: usize = 4;
pub const MAX_DAG_OPS: usize = 64;
pub const MAX_PENDING_OPS: usize = 8;
pub const MAX_ACTIVE_KEYS: usize = 4;

pub const OP_ID_LEN: usize = 16;
pub const KEY_ID_LEN: usize = 4;
pub const BK_GROUP_HEADER_LEN: usize = 16; // gid(2) + key_id(4) + flags_cipher(1) + sender(1) + counter(8)

pub const MAGIC_BK_OP: &[u8; 4] = b"BKO1";
pub const MAGIC_BK_BEACON: &[u8; 4] = b"BKB1";
pub const MAGIC_BK_SYNC_REQ: &[u8; 4] = b"BKQ1";
pub const MAGIC_BK_NACK: &[u8; 4] = b"BKN1";
pub const MAGIC_CHUNK: &[u8; 2] = b"SC";

pub const FILTER_TAG_LEN: usize = 4; // 32-bit fast-reject HMAC-SHA256 admission tag
pub const CHUNK_HEADER_LEN: usize = 12; // "SC"(2) + wire_gid(2) + idx(1) + total(1) + last_len(1) + frame_tag(1) + filter_tag(4)
pub const CHUNK_MAX_PAYLOAD: usize = 238; // 12 + 238 = 250 B (ESP-NOW v1 MTU)
pub const MAX_CHUNKS: usize = 64;
pub const REASM_SLOTS: usize = 2; // 2-slot LRU multi-frame reassembler

pub const FILTER_DOMAIN_SC: &[u8; 13] = b"BEEKEM-F-SC01";
pub const FILTER_DOMAIN_BKB1: &[u8; 13] = b"BEEKEM-F-BKB1";
pub const FILTER_DOMAIN_BKQ1: &[u8; 13] = b"BEEKEM-F-BKQ1";
pub const FILTER_DOMAIN_BKN1: &[u8; 13] = b"BEEKEM-F-BKN1";

pub const OP_FLAG_PARTITION_SPLIT: u8 = 0x01;
pub const OP_FLAG_MERGE: u8 = 0x02;
pub const OP_FLAG_REVOKE: u8 = 0x04;
pub const OP_FLAG_JOIN: u8 = 0x08;
pub const OP_FLAG_AUTH_PQ_HMAC: u8 = 0x10; // Tier-1 Lightweight PQ Auth (+32 B HMAC-SHA256)
pub const OP_FLAG_AUTH_MLDSA: u8 = 0x20;   // Tier-2 Full NIST PQ Auth (+2,420 B ML-DSA-44)

/// Shared `op_eph_x25519_pk[32]` is encoded ONCE per `BKO1` (when `n_cts > 0`),
/// saving `(n_cts - 1) * 32 B` on the wire and `(n_cts - 1)` X25519 keygens on ESP32!
pub const CLASSICAL_CT_ENTRY_LEN: usize = 1 + 1 + 4 + 32; // 38 B
pub const CLASSICAL_PK_ENTRY_LEN: usize = 1 + 32; // 33 B
pub const PQ_HYBRID_PK_NONROOT_LEN: usize = 1 + 32 + ml_kem::EK_BYTES; // 833 B
pub const PQ_HYBRID_PK_ROOT_LEN: usize = 1 + 32; // 33 B (Rootless mlkem_ek optimization: -800 B!)
pub const PQ_HYBRID_CT_ENTRY_LEN: usize = 1 + 1 + 4 + ml_kem::CT_BYTES + 32; // 806 B
pub const JOIN_PAYLOAD_CLASSICAL_LEN: usize = 1 + 32 + 32; // 65 B
pub const JOIN_PAYLOAD_PQ_HYBRID_LEN: usize = 1 + 32 + 32 + ml_kem::EK_BYTES; // 865 B
pub const JOIN_PAYLOAD_PQ_DUAL_TIER_LEN: usize = 1 + 32 + 32 + ml_kem::EK_BYTES + ml_dsa::PK_BYTES; // 2,177 B
pub const PQ_HMAC_LEN: usize = 32;
pub const SYNC_REQ_LEN: usize = 28; // "BKQ1"(4) + wire_gid(2) + leaf(1) + rsv(1) + op_id(16) + filter_tag(4)
pub const NACK_LEN: usize = 20; // "BKN1"(4) + wire_gid(2) + frame_tag(1) + total_chunks(1) + missing_mask(8) + filter_tag(4)

pub type OpId = [u8; OP_ID_LEN];
pub type KeyId = [u8; KEY_ID_LEN];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum BeeKemMode {
    /// Phase 1: Classical X25519 TreeKEM + Ed25519 signatures (compact 2-3 ESP-NOW chunks)
    Classical = 1,
    /// Phase 2: Minimalist Post-Quantum Hybrid (ML-KEM-512 + X25519 + Ed25519, Rootless ek)
    PqHybrid = 2,
    /// Phase 3: Risk-Adaptive Dual-Tier Post-Quantum Hybrid:
    /// - Tier 1 (Update / Split / Normal Merge): Ed25519 (64 B) + 32-B PQ-HMAC(reunion_auth_key_PQ)
    /// - Tier 2 (Leave/Revoke / Dynamic Join / Post-Change Merge): Ed25519 (64 B) + FIPS 204 ML-DSA-44 (2,420 B)
    PqDualTier = 3,
}

impl BeeKemMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Classical),
            2 => Some(Self::PqHybrid),
            3 => Some(Self::PqDualTier),
            _ => None,
        }
    }

    pub fn is_pq(self) -> bool {
        matches!(self, Self::PqHybrid | Self::PqDualTier)
    }

    pub fn is_dual_tier(self) -> bool {
        self == Self::PqDualTier
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::PqHybrid => "pq-hybrid",
            Self::PqDualTier => "pq-dual-tier",
        }
    }
}

pub fn cipher_to_u8(c: CipherSuite) -> u8 {
    match c {
        CipherSuite::ChaCha20Poly1305 => 1,
        CipherSuite::Aes128Gcm => 2,
    }
}

pub fn cipher_from_u8(v: u8) -> Option<CipherSuite> {
    match v {
        1 => Some(CipherSuite::ChaCha20Poly1305),
        2 => Some(CipherSuite::Aes128Gcm),
        _ => None,
    }
}

// ============================================================================
// LEFT-BALANCED BINARY TREE MATH (RFC 9420 §7 / BeeKEM, power-of-two N <= 16)
// ============================================================================

#[inline]
pub fn is_valid_swarm_size(n: usize) -> bool {
    matches!(n, 2 | 4 | 8 | 16)
}

#[inline]
pub fn node_count(num_leaves: usize) -> usize {
    2 * num_leaves - 1
}

#[inline]
pub fn leaf_to_node(leaf: usize) -> usize {
    2 * leaf
}

#[inline]
pub fn is_leaf(node: usize) -> bool {
    (node & 1) == 0
}

#[inline]
pub fn node_level(x: usize) -> u32 {
    if is_leaf(x) {
        return 0;
    }
    let mut k = 0u32;
    while ((x >> k) & 1) == 1 {
        k += 1;
    }
    k
}

#[inline]
pub fn tree_depth(num_leaves: usize) -> usize {
    num_leaves.trailing_zeros() as usize
}

#[inline]
pub fn root_node(num_leaves: usize) -> usize {
    num_leaves - 1
}

#[inline]
pub fn left_child(x: usize) -> usize {
    let k = node_level(x);
    debug_assert!(k > 0);
    x ^ (1 << (k - 1))
}

#[inline]
pub fn right_child(x: usize) -> usize {
    let k = node_level(x);
    debug_assert!(k > 0);
    x ^ (3 << (k - 1))
}

#[inline]
pub fn parent_node(x: usize, num_leaves: usize) -> Option<usize> {
    let r = root_node(num_leaves);
    if x == r {
        return None;
    }
    let k = node_level(x);
    let b = (x >> (k + 1)) & 1;
    Some((x | (1 << k)) & !(b << (k + 1)))
}

#[inline]
pub fn sibling_node(x: usize, num_leaves: usize) -> Option<usize> {
    let p = parent_node(x, num_leaves)?;
    let l = left_child(p);
    let r = right_child(p);
    Some(if x == l { r } else { l })
}

/// Bitmask of all leaf indices (0..N-1) covered by the subtree rooted at node `x`.
pub fn subtree_leaf_mask(x: usize) -> u16 {
    if is_leaf(x) {
        1u16 << (x / 2)
    } else {
        subtree_leaf_mask(left_child(x)) | subtree_leaf_mask(right_child(x))
    }
}

#[inline]
pub fn all_leaves_mask(num_leaves: usize) -> u16 {
    if num_leaves >= 16 {
        0xFFFF
    } else {
        (1u16 << num_leaves) - 1
    }
}

/// Ancestors of `leaf_idx` from direct parent up to root (length = `log2(N)`).
pub fn direct_path(leaf_idx: usize, num_leaves: usize) -> Vec<usize> {
    let mut path = Vec::with_capacity(MAX_DEPTH);
    let mut cur = leaf_to_node(leaf_idx);
    while let Some(p) = parent_node(cur, num_leaves) {
        path.push(p);
        cur = p;
    }
    path
}

/// Sibling of every node along `[leaf, direct_path[0..d-2]]` (length = `log2(N)`).
pub fn copath(leaf_idx: usize, num_leaves: usize) -> Vec<usize> {
    let mut out = Vec::with_capacity(MAX_DEPTH);
    let mut cur = leaf_to_node(leaf_idx);
    while let Some(s) = sibling_node(cur, num_leaves) {
        out.push(s);
        cur = parent_node(cur, num_leaves).unwrap();
    }
    out
}

// ============================================================================
// CRYPTOGRAPHIC KDF & SEAL PRIMITIVES (BIT-EXACT WITH ESP32 C++)
// ============================================================================

pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32-byte PRK");
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("HKDF expand 32");
    out
}

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(prk.as_slice());
    out
}

/// Derive clamped X25519 keypair deterministically from a 32-byte `node_seed`.
pub fn derive_x25519_from_seed(node_seed: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut sk = hkdf_expand_32(node_seed, b"BEEKEM-X25519-SK");
    sk[0] &= 248;
    sk[31] &= 127;
    sk[31] |= 64;
    let x_sk = X25519StaticSecret::from(sk);
    let x_pk = X25519PublicKey::from(&x_sk).to_bytes();
    (sk, x_pk)
}

/// Derive deterministic 64-byte `(d || z)` FIPS 203 ML-KEM-512 seed from a 32-byte `node_seed`.
pub fn derive_mlkem_seed64(node_seed: &[u8; 32]) -> [u8; ml_kem::SEED_BYTES] {
    let d = hkdf_expand_32(node_seed, b"BEEKEM-MLKEM-D");
    let z = hkdf_expand_32(node_seed, b"BEEKEM-MLKEM-Z");
    let mut seed64 = [0u8; ml_kem::SEED_BYTES];
    seed64[0..32].copy_from_slice(&d);
    seed64[32..64].copy_from_slice(&z);
    seed64
}

/// Expand transient FIPS 203 `ML-KEM-512` keypair from a 32-byte `node_seed`.
/// On ESP32, `dk` (`1,632 B`) is expanded transiently on heap and wiped immediately (`0 B` idle DRAM).
pub fn derive_mlkem_from_seed(node_seed: &[u8; 32]) -> MlKemKeypair {
    let mut seed64 = derive_mlkem_seed64(node_seed);
    let kp = MlKemKeypair::from_seed(&seed64);
    seed64.zeroize();
    kp
}

/// Derive deterministic 32-byte FIPS 204 ML-DSA-44 seed `xi` from a leaf's 32-byte Ed25519 seed.
pub fn derive_mldsa_seed(ed25519_seed: &[u8; 32]) -> [u8; ml_dsa::SEED_BYTES] {
    hkdf_expand_32(ed25519_seed, b"BEEKEM-MLDSA44-SEED")
}

/// Expand transient FIPS 204 `ML-DSA-44` signing keypair from an Ed25519 seed (0 B idle sk on ESP32).
pub fn derive_mldsa_from_seed(ed25519_seed: &[u8; 32]) -> MlDsaSigningKey {
    let mut xi = derive_mldsa_seed(ed25519_seed);
    let sk = MlDsaSigningKey::from_seed(&xi);
    xi.zeroize();
    sk
}

/// Derive 256-bit `reunion_auth_key_PQ` from a unified PQ `root_secret` (Genesis `init_secret`
/// or a converged Tier-2 `ML-DSA-44` membership change / Post-Change Merge).
/// Because every active member (including newly joined drones!) decrypts `root_secret` via
/// `ML-KEM-512 + X25519` while revoked members cannot, this synchronizes Tier-1 `PQ-HMAC`
/// across all legitimate members with 0-op Post-Compromise Security and zero extra wire bytes!
pub fn derive_reunion_key_from_root(
    group_id: u16,
    op_id: &OpId,
    root_secret: &[u8; 32],
) -> [u8; 32] {
    let prk = hkdf_extract(b"BEEKEM-REUN-SALT", root_secret);
    let mut info = [0u8; 32];
    info[0..14].copy_from_slice(b"BEEKEM-REUN-K1");
    info[14..16].copy_from_slice(&group_id.to_be_bytes());
    info[16..32].copy_from_slice(op_id);
    hkdf_expand_32(&prk, &info)
}

/// Derive 256-bit `swarm_filter_key` from a converged `root_secret` (Genesis `init_secret`
/// or any converged `BKO1` op). Powers the rolling obfuscated `wire_gid` and 32-bit fast-reject
/// `HMAC-SHA256` L2 admission gate on `"SC"`, `BKB1`, `BKQ1`, and `BKN1` frames.
pub fn derive_filter_key_from_root(
    group_id: u16,
    op_id: &OpId,
    root_secret: &[u8; 32],
) -> [u8; 32] {
    let prk = hkdf_extract(b"BEEKEM-FLT-SALT", root_secret);
    let mut info = [0u8; 32];
    info[0..14].copy_from_slice(b"BEEKEM-FLTK-V1");
    info[14..16].copy_from_slice(&group_id.to_be_bytes());
    info[16..32].copy_from_slice(op_id);
    hkdf_expand_32(&prk, &info)
}

/// Derive pseudorandom 16-bit rolling `wire_gid` from `swarm_filter_key` so plaintext `group_id`
/// never appears on L2 control frames (`"SC"`, `BKB1`, `BKQ1`, `BKN1`).
pub fn derive_wire_gid(filter_key: &[u8; 32], group_id: u16) -> u16 {
    let mut info = [0u8; 16];
    info[0..14].copy_from_slice(b"BEEKEM-WGID-V1");
    info[14..16].copy_from_slice(&group_id.to_be_bytes());
    let out = hkdf_expand_32(filter_key, &info);
    u16::from_be_bytes([out[0], out[1]])
}

/// Compute 32-bit fast-reject `HMAC-SHA256` L2 admission tag (`~25 us` on ESP32).
pub fn compute_filter_tag(
    filter_key: &[u8; 32],
    domain: &[u8; 13],
    part1: &[u8],
    part2: &[u8],
) -> [u8; FILTER_TAG_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(filter_key).expect("32-byte HMAC key");
    mac.update(domain);
    mac.update(part1);
    if !part2.is_empty() {
        mac.update(part2);
    }
    let res = mac.finalize().into_bytes();
    [res[0], res[1], res[2], res[3]]
}

#[derive(Debug, Clone, Copy)]
pub struct SwarmFilterSlot {
    pub valid: bool,
    pub wire_gid: u16,
    pub key: [u8; 32],
}

impl SwarmFilterSlot {
    pub const fn empty() -> Self {
        Self {
            valid: false,
            wire_gid: 0,
            key: [0u8; 32],
        }
    }

    pub fn from_root(group_id: u16, op_id: &OpId, root_secret: &[u8; 32]) -> Self {
        let key = derive_filter_key_from_root(group_id, op_id, root_secret);
        let wire_gid = derive_wire_gid(&key, group_id);
        Self {
            valid: true,
            wire_gid,
            key,
        }
    }

    pub fn wipe(&mut self) {
        self.valid = false;
        self.wire_gid = 0;
        self.key.zeroize();
    }
}

/// Compute Tier-1 32-byte post-quantum authenticator `HMAC-SHA256(reunion_auth_key_PQ, body)`.
pub fn compute_pq_hmac(reunion_key: &[u8; 32], op_body: &[u8]) -> [u8; PQ_HMAC_LEN] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(reunion_key).expect("32-byte HMAC key");
    mac.update(b"BEEKEM-PQHMAC-V1");
    mac.update(op_body);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; PQ_HMAC_LEN];
    out.copy_from_slice(&res);
    out
}

/// Deterministic `OpId` assigned to a dynamically joined leaf's initial key version prior to `Op_Add`.
pub fn join_leaf_init_op_id(group_id: u16, join_leaf: u8) -> OpId {
    let mut h = Sha256::new();
    h.update(b"BEEKEM-JOIN-LEAF");
    h.update(group_id.to_be_bytes());
    h.push_byte(join_leaf);
    let d = h.finalize();
    let mut id = [0u8; OP_ID_LEN];
    id.copy_from_slice(&d[0..OP_ID_LEN]);
    id
}

/// Derive `(x25519_pk, optional_mlkem_ek)` for a ratchet tree node.
/// Rootless `mlkem_ek` optimization: when `is_root == true`, `mlkem_ek` is omitted (`Vec::new()`),
/// saving `800 B` of RAM and `800 B` (`3.4` ESP-NOW chunks) on every `BKO1` op with zero security loss!
pub fn derive_node_pubkeys(
    node_seed: &[u8; 32],
    mode: BeeKemMode,
    is_root: bool,
) -> ([u8; 32], Vec<u8>) {
    let (mut xsk, xpk) = derive_x25519_from_seed(node_seed);
    xsk.zeroize();
    let mlkem_ek = if mode.is_pq() && !is_root {
        let kp = derive_mlkem_from_seed(node_seed);
        kp.encapsulation_key().as_bytes().to_vec()
    } else {
        Vec::new()
    };
    (xpk, mlkem_ek)
}

#[allow(clippy::too_many_arguments)]
pub fn seal_hybrid_secret_deterministic(
    group_id: u16,
    target_node: u8,
    target_op_prefix: &[u8; 4],
    target_xpk: &[u8; 32],
    target_mlkem_ek: &[u8],
    secret: &[u8; 32],
    eph_raw: &[u8; 32],
    mlkem_m: &[u8; 32],
) -> Result<([u8; 32], [u8; ml_kem::CT_BYTES], [u8; 32]), CryptoError> {
    let ek = MlKemEncapsulationKey::from_bytes(target_mlkem_ek)
        .ok_or_else(|| CryptoError::HandshakeFailed("Invalid target ML-KEM-512 ek".into()))?;
    let mut eph_sk_bytes = *eph_raw;
    eph_sk_bytes[0] &= 248;
    eph_sk_bytes[31] &= 127;
    eph_sk_bytes[31] |= 64;
    let eph_sk = X25519StaticSecret::from(eph_sk_bytes);
    eph_sk_bytes.zeroize();
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let mut ss_x = eph_sk
        .diffie_hellman(&X25519PublicKey::from(*target_xpk))
        .to_bytes();
    if bool::from(ss_x.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::HandshakeFailed(
            "Low-order X25519 shared secret".into(),
        ));
    }

    let (mlkem_ct, mut ss_pq) = ek.encapsulate_deterministic(mlkem_m);
    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(&ss_x);
    ikm[32..64].copy_from_slice(&ss_pq);
    ss_x.zeroize();
    ss_pq.zeroize();

    let mut info = [0u8; 20];
    info[0..13].copy_from_slice(b"BEEKEM-PQWRP1");
    info[13..15].copy_from_slice(&group_id.to_be_bytes());
    info[15] = target_node;
    info[16..20].copy_from_slice(target_op_prefix);

    let mut prk = hkdf_extract(b"BEEKEM-PQ-SALT01", &ikm);
    ikm.zeroize();
    let mut mask = hkdf_expand_32(&prk, &info);
    prk.zeroize();

    let mut masked = [0u8; 32];
    for i in 0..32 {
        masked[i] = secret[i] ^ mask[i];
    }
    mask.zeroize();
    Ok((eph_pk, mlkem_ct, masked))
}

pub fn unseal_hybrid_secret(
    group_id: u16,
    target_node: u8,
    target_op_prefix: &[u8; 4],
    my_node_seed: &[u8; 32],
    eph_pk: &[u8; 32],
    mlkem_ct: &[u8],
    masked: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    if mlkem_ct.len() != ml_kem::CT_BYTES {
        return Err(CryptoError::HandshakeFailed("Invalid ML-KEM-512 ct length".into()));
    }
    let mut ct_arr = [0u8; ml_kem::CT_BYTES];
    ct_arr.copy_from_slice(mlkem_ct);

    let (mut my_xsk, _) = derive_x25519_from_seed(my_node_seed);
    let xsk = X25519StaticSecret::from(my_xsk);
    let mut ss_x = xsk
        .diffie_hellman(&X25519PublicKey::from(*eph_pk))
        .to_bytes();
    my_xsk.zeroize();
    if bool::from(ss_x.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::HandshakeFailed(
            "Low-order X25519 shared secret".into(),
        ));
    }

    // Transiently expand ML-KEM-512 decapsulation key from 32-B seed; ZeroizeOnDrop wipes dk!
    let kp = derive_mlkem_from_seed(my_node_seed);
    let mut ss_pq = kp.decapsulate(&ct_arr);
    drop(kp);

    let mut ikm = [0u8; 64];
    ikm[0..32].copy_from_slice(&ss_x);
    ikm[32..64].copy_from_slice(&ss_pq);
    ss_x.zeroize();
    ss_pq.zeroize();

    let mut info = [0u8; 20];
    info[0..13].copy_from_slice(b"BEEKEM-PQWRP1");
    info[13..15].copy_from_slice(&group_id.to_be_bytes());
    info[15] = target_node;
    info[16..20].copy_from_slice(target_op_prefix);

    let mut prk = hkdf_extract(b"BEEKEM-PQ-SALT01", &ikm);
    ikm.zeroize();
    let mut mask = hkdf_expand_32(&prk, &info);
    prk.zeroize();

    let mut secret = [0u8; 32];
    for i in 0..32 {
        secret[i] = masked[i] ^ mask[i];
    }
    mask.zeroize();
    Ok(secret)
}

pub fn seal_x25519_secret_with_eph(
    group_id: u16,
    target_node: u8,
    target_op_prefix: &[u8; 4],
    target_xpk: &[u8; 32],
    secret: &[u8; 32],
    eph_raw: &[u8; 32],
) -> ([u8; 32], [u8; 32]) {
    let mut eph_sk_bytes = *eph_raw;
    eph_sk_bytes[0] &= 248;
    eph_sk_bytes[31] &= 127;
    eph_sk_bytes[31] |= 64;
    let eph_sk = X25519StaticSecret::from(eph_sk_bytes);
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let ss = eph_sk
        .diffie_hellman(&X25519PublicKey::from(*target_xpk))
        .to_bytes();

    let mut info = [0u8; 20];
    info[0..13].copy_from_slice(b"BEEKEM-WRAP01");
    info[13..15].copy_from_slice(&group_id.to_be_bytes());
    info[15] = target_node;
    info[16..20].copy_from_slice(target_op_prefix);

    let prk = hkdf_extract(b"BEEKEM-WRAP-SALT", &ss);
    let mask = hkdf_expand_32(&prk, &info);
    let mut masked = [0u8; 32];
    for i in 0..32 {
        masked[i] = secret[i] ^ mask[i];
    }
    (eph_pk, masked)
}

pub fn unseal_x25519_secret(
    group_id: u16,
    target_node: u8,
    target_op_prefix: &[u8; 4],
    my_node_seed: &[u8; 32],
    eph_pk: &[u8; 32],
    masked: &[u8; 32],
) -> Result<[u8; 32], CryptoError> {
    let (mut my_xsk, _) = derive_x25519_from_seed(my_node_seed);
    let xsk = X25519StaticSecret::from(my_xsk);
    let ss = xsk
        .diffie_hellman(&X25519PublicKey::from(*eph_pk))
        .to_bytes();
    my_xsk.zeroize();

    if bool::from(ss.ct_eq(&[0u8; 32])) {
        return Err(CryptoError::HandshakeFailed(
            "Low-order X25519 shared secret".into(),
        ));
    }
    let mut info = [0u8; 20];
    info[0..13].copy_from_slice(b"BEEKEM-WRAP01");
    info[13..15].copy_from_slice(&group_id.to_be_bytes());
    info[15] = target_node;
    info[16..20].copy_from_slice(target_op_prefix);

    let prk = hkdf_extract(b"BEEKEM-WRAP-SALT", &ss);
    let mask = hkdf_expand_32(&prk, &info);
    let mut secret = [0u8; 32];
    for i in 0..32 {
        secret[i] = masked[i] ^ mask[i];
    }
    Ok(secret)
}

/// Derive `(data_key[32], key_salt[3], obf_gid)` from a BeeKEM op's `root_secret` and `op_id`.
/// `obf_gid` XOR-masks `group_id` per causal op so `Group SMEP-BK` headers never expose static `group_id`.
pub fn derive_root_traffic_key(
    group_id: u16,
    op_id: &OpId,
    root_secret: &[u8; 32],
) -> ([u8; 32], [u8; 3], u16) {
    let mut ctx = [0u8; 30];
    ctx[0..12].copy_from_slice(b"BEEKEM-DATA1");
    ctx[12..14].copy_from_slice(&group_id.to_be_bytes());
    ctx[14..30].copy_from_slice(op_id);
    let prk = hkdf_extract(b"BEEKEM-ROOT-SALT", root_secret);
    let data_key = hkdf_expand_32(&prk, &ctx);
    let mut salt_info = [0u8; 30];
    salt_info[0..12].copy_from_slice(b"BEEKEM-SALT1");
    salt_info[12..14].copy_from_slice(&group_id.to_be_bytes());
    salt_info[14..30].copy_from_slice(op_id);
    let salt_full = hkdf_expand_32(&prk, &salt_info);
    let mut salt = [0u8; 3];
    salt.copy_from_slice(&salt_full[0..3]);
    let mut gidm_info = [0u8; 30];
    gidm_info[0..12].copy_from_slice(b"BEEKEM-GIDM1");
    gidm_info[12..14].copy_from_slice(&group_id.to_be_bytes());
    gidm_info[14..30].copy_from_slice(op_id);
    let gidm_full = hkdf_expand_32(&prk, &gidm_info);
    let obf_gid = group_id ^ u16::from_be_bytes([gidm_full[0], gidm_full[1]]);
    (data_key, salt, obf_gid)
}

#[inline]
pub fn sender_nonce_salt(key_salt: &[u8; 3], sender_leaf: u8) -> u32 {
    ((key_salt[0] as u32) << 24)
        | ((key_salt[1] as u32) << 16)
        | ((key_salt[2] as u32) << 8)
        | (sender_leaf as u32)
}

pub fn compute_op_id(op_body: &[u8]) -> OpId {
    let mut h = Sha256::new();
    h.update(b"BEEKEM-OPID-V1");
    h.update(op_body);
    let d = h.finalize();
    let mut id = [0u8; OP_ID_LEN];
    id.copy_from_slice(&d[0..OP_ID_LEN]);
    id
}

pub fn key_id_from_op(op_id: &OpId) -> KeyId {
    let mut kid = [0u8; KEY_ID_LEN];
    kid.copy_from_slice(&op_id[0..KEY_ID_LEN]);
    kid
}

pub fn genesis_op_id(group_id: u16, num_leaves: usize, init_secret: &[u8; 32]) -> OpId {
    let mut h = Sha256::new();
    h.update(b"BEEKEM-GENESIS-V1");
    h.update(group_id.to_be_bytes());
    h.push_byte(num_leaves as u8);
    h.update(init_secret);
    let d = h.finalize();
    let mut id = [0u8; OP_ID_LEN];
    id.copy_from_slice(&d[0..OP_ID_LEN]);
    id
}

trait ShaExt {
    fn push_byte(&mut self, b: u8);
}
impl ShaExt for Sha256 {
    fn push_byte(&mut self, b: u8) {
        self.update([b]);
    }
}

// ============================================================================
// BEEKEM CONFLICT-KEY TREE & CAUSAL DAG DATA STRUCTURES
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeVersion {
    pub op_id: OpId,
    pub x25519_pk: [u8; 32],
    /// `800 B` NIST FIPS 203 `ML-KEM-512` encapsulation key for non-root nodes in `PqHybrid`
    /// (`empty` at root node due to Rootless `mlkem_ek` optimization, and `empty` in `Classical`).
    pub mlkem_ek: Vec<u8>,
    pub author_leaf: u8,
    /// Exact bitmask of leaves in `subtree(node)` that hold this version's private secret.
    pub covered_mask: u16,
}

#[derive(Debug, Clone, Default)]
pub struct BeeKemNode {
    /// Active concurrent versions at this node (1 = unconflicted, >1 = Conflict Set, 0 = blank).
    pub versions: Vec<NodeVersion>,
    pub ed25519_pk: [u8; 32], // populated for leaf nodes only
    /// `1,312 B` NIST FIPS 204 `ML-DSA-44` verifying key (populated for leaves in `PqDualTier`).
    pub mldsa_pk: Vec<u8>,
}

impl BeeKemNode {
    pub fn is_conflicted(&self) -> bool {
        self.versions.len() > 1
    }

    pub fn unconflicted_version(&self) -> Option<&NodeVersion> {
        if self.versions.len() == 1 {
            Some(&self.versions[0])
        } else {
            None
        }
    }

    pub fn sort_canonical(&mut self) {
        self.versions.sort_by(|a, b| a.op_id.cmp(&b.op_id));
    }
}

#[derive(Debug, Clone)]
pub struct DagEntry {
    pub op_id: OpId,
    pub parents: Vec<OpId>,
    pub author_leaf: u8,
    pub lamport: u32,
    pub raw_op: Vec<u8>, // cached serialized BKO1 for servicing BKQ1 sync requests!
}

#[derive(Debug, Clone)]
pub struct DirectPathSecretEntry {
    pub op_id: OpId,
    pub node_idx: usize,
    pub seed: [u8; 32],
}

impl Drop for DirectPathSecretEntry {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

#[derive(Debug, Clone)]
pub struct CausalKeySlot {
    pub valid: bool,
    pub op_id: OpId,
    pub key_id: KeyId,
    pub lamport: u32,
    pub data_key: [u8; 32],
    pub key_salt: [u8; 3],
    pub obf_gid: u16,
    pub sender_replay: [AntiReplayFilter; MAX_LEAVES],
}

impl CausalKeySlot {
    pub fn empty() -> Self {
        Self {
            valid: false,
            op_id: [0u8; OP_ID_LEN],
            key_id: [0u8; KEY_ID_LEN],
            lamport: 0,
            data_key: [0u8; 32],
            key_salt: [0u8; 3],
            obf_gid: 0,
            sender_replay: core::array::from_fn(|_| AntiReplayFilter::new()),
        }
    }

    pub fn wipe(&mut self) {
        self.valid = false;
        self.op_id = [0u8; OP_ID_LEN];
        self.key_id = [0u8; KEY_ID_LEN];
        self.lamport = 0;
        self.data_key.zeroize();
        self.key_salt.zeroize();
        self.obf_gid = 0;
        for f in &mut self.sender_replay {
            f.reset();
        }
    }
}

impl Drop for CausalKeySlot {
    fn drop(&mut self) {
        self.wipe();
    }
}

// ============================================================================
// WIRE STRUCTS: BKO1 (CAUSAL OP), BKB1 (BEACON), BKQ1 (SYNC REQ)
// ============================================================================

#[derive(Debug, Clone)]
pub struct BkPubKeyUpdate {
    pub node_idx: u8,
    pub x25519_pk: [u8; 32],
    /// `800 B` in `PqHybrid` for non-root nodes; empty at root or in `Classical`.
    pub mlkem_ek: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BkPathCiphertext {
    pub target_node: u8,
    pub path_level: u8, // index in author's direct_path (0..depth-1)
    pub target_op_prefix: KeyId,
    /// `768 B` in `PqHybrid`; empty in `Classical`.
    pub mlkem_ct: Vec<u8>,
    pub masked_secret: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct BkJoinPayload {
    pub join_leaf: u8,
    pub ed25519_pk: [u8; 32],
    pub x25519_pk: [u8; 32],
    /// `800 B` in `PqHybrid`/`PqDualTier`; empty in `Classical`.
    pub mlkem_ek: Vec<u8>,
    /// `1,312 B` in `PqDualTier`; empty in `Classical`/`PqHybrid`.
    pub mldsa_pk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BeeKemOp {
    pub op_id: OpId,
    pub group_id: u16,
    pub mode: BeeKemMode,
    pub op_flags: u8,
    pub author_leaf: u8,
    pub lamport: u32,
    pub absent_mask: u16,
    pub revoked_mask: u16,
    pub parents: Vec<OpId>,
    pub pubkeys: Vec<BkPubKeyUpdate>,
    /// Shared per-op ephemeral X25519 public key (`Some` iff `!ciphertexts.is_empty()`).
    pub op_eph_x25519_pk: Option<[u8; 32]>,
    pub ciphertexts: Vec<BkPathCiphertext>,
    /// Optional dynamic mid-flight Join payload (`Some` iff `OP_FLAG_JOIN` is set).
    pub join_payload: Option<BkJoinPayload>,
    pub signature: [u8; 64],
    /// Tier-1 32-B PQ-HMAC (`Some` iff `OP_FLAG_AUTH_PQ_HMAC` is set).
    pub pq_hmac: Option<[u8; PQ_HMAC_LEN]>,
    /// Tier-2 2,420-B FIPS 204 ML-DSA-44 signature (`Some` iff `OP_FLAG_AUTH_MLDSA` is set).
    pub mldsa_sig: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct BeeKemBeacon {
    pub group_id: u16,
    pub sender_leaf: u8,
    pub lamport: u32,
    pub active_mask: u16,
    pub revoked_mask: u16,
    pub heads: Vec<OpId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOpOutcome {
    /// Applied cleanly; `decrypted_root = true` if this leaf belongs to the op's active partition
    /// and derived its root traffic key (`false` for cross-partition ops where we were absent!).
    Applied {
        op_id: OpId,
        decrypted_root: bool,
        root_conflicted: bool,
        revoked_self: bool,
    },
    /// Already present in local DAG (idempotent broadcast duplicate).
    Duplicate(OpId),
    /// Buffered in pending queue because one or more causal parents are missing!
    MissingParents { op_id: OpId, missing: Vec<OpId> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeeKemDecryptStatus {
    Ok {
        sender_leaf: u8,
        key_id: KeyId,
        sysid: u8,
        compid: u8,
        counter: u64,
        inner_msgid: u32,
        inner_payload: Vec<u8>,
    },
    UnknownKey {
        key_id: KeyId,
        sender_leaf: u8,
    },
    Rejected(&'static str),
}

// ============================================================================
// PROVISIONING CONFIG (JSON <-> ESP32 HEADER)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeeKemProvisioningConfig {
    pub group_id: u16,
    pub max_leaves: usize,
    pub esp32_leaf_idx: usize,
    pub initial_group_secret_hex: String,
    pub member_ed25519_seeds_hex: Vec<String>,
    pub member_leaf_seeds_hex: Vec<String>,
}

// ============================================================================
// BEEKEM SWARM MEMBER ENGINE
// ============================================================================

pub struct BeeKemMember {
    pub group_id: u16,
    pub num_leaves: usize,
    pub leaf_idx: usize,
    pub mode: BeeKemMode,
    pub cipher: CipherSuite,
    pub in_group: bool,

    pub lamport: u32,
    /// Monotonic CRDT OR-set of ever-admitted leaves (default = `all_leaves_mask(num_leaves)`).
    pub joined_mask: u16,
    pub revoked_mask: u16,

    /// Compact BeeKEM ratchet tree (`2 * num_leaves - 1` nodes) with Conflict Sets.
    pub nodes: Vec<BeeKemNode>,
    /// Current causal DAG heads (1 head when converged, >1 when concurrently forked).
    pub heads: Vec<OpId>,
    /// Bounded causal DAG history (`MAX_DAG_OPS = 64`).
    pub dag: Vec<DagEntry>,
    /// Out-of-order causal buffer (`MAX_PENDING_OPS = 8`).
    pub pending: Vec<Vec<u8>>,

    /// Long-term Ed25519 identity key (stored as a zeroizing 32-B seed on ESP32).
    ed25519_sk: SigningKey,
    /// Long-term 32-B FIPS 204 ML-DSA-44 seed `xi` (seed-only ephemeral expansion on ESP32; 0 B idle sk).
    mldsa_seed: [u8; ml_dsa::SEED_BYTES],
    /// Tier-1 256-bit `reunion_auth_key_PQ` for `+32 B` Split/Update/Normal-Merge authentication.
    reunion_auth_key: [u8; 32],
    /// True once this member holds the swarm's current converged `reunion_auth_key_PQ`.
    pub has_reunion_key: bool,
    /// True after a partition-time `Join` or `Revoke` until the next converged Tier-2 Post-Change Merge.
    pub reunion_dirty: bool,
    /// Dual-slot rolling L2 admission filter (`wire_gid` + 32-bit `HMAC-SHA256` gate).
    cur_filter: SwarmFilterSlot,
    prev_filter: SwarmFilterSlot,
    last_op_tx_filter: SwarmFilterSlot,
    /// True once this member is synchronized with the swarm's rolling `cur_filter`.
    pub has_synced_filter: bool,
    /// True after a partitioned `Join`/`Revoke` until the next converged Merge rotates `cur_filter`.
    pub filter_dirty: bool,
    /// Seed-only direct-path secrets per level `[0..depth-1]` (expanded transiently on decaps; 0 B idle dk).
    /// Primary entry + small transient conflict cache zeroized once conflicts resolve.
    level_secrets: [Vec<DirectPathSecretEntry>; MAX_DEPTH],

    /// Active causal root traffic key ring (`MAX_ACTIVE_KEYS = 4`, Arenas 0..3 on ESP32).
    key_ring: [CausalKeySlot; MAX_ACTIVE_KEYS],
    /// Currently selected TX key_id (our most recent decrypted root key).
    pub active_tx_op_id: OpId,
    pub tx_counter: u64,
    pub tx_seq: u8,
}

impl BeeKemMember {
    #[allow(clippy::too_many_arguments)]
    pub fn new_from_mission_roster(
        group_id: u16,
        num_leaves: usize,
        leaf_idx: usize,
        mode: BeeKemMode,
        cipher: CipherSuite,
        my_ed25519_seed: [u8; 32],
        my_leaf_seed: [u8; 32],
        all_ed25519_pks: &[[u8; 32]],
        all_leaf_x25519_pks: &[[u8; 32]],
        initial_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        Self::new_from_mission_roster_with_pq(
            group_id,
            num_leaves,
            leaf_idx,
            mode,
            cipher,
            my_ed25519_seed,
            my_leaf_seed,
            all_ed25519_pks,
            all_leaf_x25519_pks,
            None,
            initial_secret,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_from_mission_roster_with_pq(
        group_id: u16,
        num_leaves: usize,
        leaf_idx: usize,
        mode: BeeKemMode,
        cipher: CipherSuite,
        my_ed25519_seed: [u8; 32],
        my_leaf_seed: [u8; 32],
        all_ed25519_pks: &[[u8; 32]],
        all_leaf_x25519_pks: &[[u8; 32]],
        all_leaf_mlkem_eks: Option<&[[u8; ml_kem::EK_BYTES]]>,
        initial_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        Self::new_from_mission_roster_full(
            group_id,
            num_leaves,
            all_leaves_mask(num_leaves),
            leaf_idx,
            mode,
            cipher,
            my_ed25519_seed,
            my_leaf_seed,
            all_ed25519_pks,
            all_leaf_x25519_pks,
            all_leaf_mlkem_eks,
            None,
            initial_secret,
        )
    }

    /// Initialize a BeeKEM member with full control over `initial_active_mask` (leaving
    /// unpopulated reinforcement slots blank for mid-flight `OP_FLAG_JOIN`!) and optional
    /// NIST FIPS 204 `ML-DSA-44` verifying keys (`BeeKemMode::PqDualTier`).
    #[allow(clippy::too_many_arguments)]
    pub fn new_from_mission_roster_full(
        group_id: u16,
        num_leaves: usize,
        initial_active_mask: u16,
        leaf_idx: usize,
        mode: BeeKemMode,
        cipher: CipherSuite,
        my_ed25519_seed: [u8; 32],
        my_leaf_seed: [u8; 32],
        all_ed25519_pks: &[[u8; 32]],
        all_leaf_x25519_pks: &[[u8; 32]],
        all_leaf_mlkem_eks: Option<&[[u8; ml_kem::EK_BYTES]]>,
        all_leaf_mldsa_pks: Option<&[[u8; ml_dsa::PK_BYTES]]>,
        initial_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        if !is_valid_swarm_size(num_leaves) || leaf_idx >= num_leaves {
            return Err(CryptoError::HandshakeFailed("Invalid BeeKEM swarm size/leaf".into()));
        }
        let all_mask = all_leaves_mask(num_leaves);
        let active_mask = initial_active_mask & all_mask;
        let is_joining_outside = (active_mask & (1u16 << leaf_idx)) == 0;
        if all_ed25519_pks.len() < num_leaves || all_leaf_x25519_pks.len() < num_leaves {
            return Err(CryptoError::HandshakeFailed("Incomplete mission roster".into()));
        }
        let pq_eks = if mode.is_pq() {
            let eks = all_leaf_mlkem_eks.ok_or_else(|| {
                CryptoError::HandshakeFailed("PQ modes require leaf ML-KEM-512 roster".into())
            })?;
            if eks.len() < num_leaves {
                return Err(CryptoError::HandshakeFailed(
                    "Incomplete ML-KEM-512 mission roster".into(),
                ));
            }
            for i in 0..num_leaves {
                if (active_mask & (1u16 << i)) != 0 || i == leaf_idx {
                    if MlKemEncapsulationKey::from_bytes(&eks[i]).is_none() {
                        return Err(CryptoError::HandshakeFailed(
                            "Invalid leaf ML-KEM-512 ek in roster".into(),
                        ));
                    }
                }
            }
            Some(eks)
        } else {
            None
        };
        let dsa_pks = if mode.is_dual_tier() {
            let pks = all_leaf_mldsa_pks.ok_or_else(|| {
                CryptoError::HandshakeFailed("PQ-DualTier requires leaf ML-DSA-44 roster".into())
            })?;
            if pks.len() < num_leaves {
                return Err(CryptoError::HandshakeFailed(
                    "Incomplete ML-DSA-44 mission roster".into(),
                ));
            }
            for i in 0..num_leaves {
                if (active_mask & (1u16 << i)) != 0 || i == leaf_idx {
                    if MlDsaVerifyingKey::from_bytes(&pks[i]).is_none() {
                        return Err(CryptoError::HandshakeFailed(
                            "Invalid leaf ML-DSA-44 pk in roster".into(),
                        ));
                    }
                }
            }
            Some(pks)
        } else {
            None
        };

        let gen_id = genesis_op_id(group_id, num_leaves, initial_secret);
        let total_nodes = node_count(num_leaves);
        let rnode = root_node(num_leaves);
        let mut nodes: Vec<BeeKemNode> = (0..total_nodes).map(|_| BeeKemNode::default()).collect();

        // Populate ONLY initially active leaves at genesis (blank slots stay empty = 0 B PQ heap!)
        for i in 0..num_leaves {
            if (active_mask & (1u16 << i)) == 0 {
                continue;
            }
            let n = leaf_to_node(i);
            nodes[n].ed25519_pk = all_ed25519_pks[i];
            if let Some(pks) = dsa_pks {
                nodes[n].mldsa_pk = pks[i].to_vec();
            }
            let mlkem_ek = match pq_eks {
                Some(eks) => eks[i].to_vec(),
                None => Vec::new(),
            };
            nodes[n].versions.push(NodeVersion {
                op_id: gen_id,
                x25519_pk: all_leaf_x25519_pks[i],
                mlkem_ek,
                author_leaf: i as u8,
                covered_mask: 1u16 << i,
            });
        }

        // Populate balanced internal nodes for subtrees that contain active genesis members
        let d = tree_depth(num_leaves);
        let my_dp = direct_path(leaf_idx, num_leaves);
        let mut level_secrets: [Vec<DirectPathSecretEntry>; MAX_DEPTH] =
            core::array::from_fn(|_| Vec::new());
        if is_joining_outside {
            // Reinforcement UAV joining mid-flight: holds ONLY its own leaf seed tagged with
            // deterministic `join_leaf_init_op_id`, ZERO genesis internal secrets or traffic keys!
            level_secrets[0].push(DirectPathSecretEntry {
                op_id: join_leaf_init_op_id(group_id, leaf_idx as u8),
                node_idx: leaf_to_node(leaf_idx),
                seed: my_leaf_seed,
            });
        } else {
            level_secrets[0].push(DirectPathSecretEntry {
                op_id: gen_id,
                node_idx: leaf_to_node(leaf_idx),
                seed: my_leaf_seed,
            });
        }

        let mut root_secret = [0u8; 32];
        for p in (1..total_nodes).step_by(2) {
            let cov = active_mask & subtree_leaf_mask(p);
            if cov == 0 {
                continue;
            }
            let mut info = [0u8; 17];
            info[0..16].copy_from_slice(b"BEEKEM-INIT-NODE");
            info[16] = p as u8;
            let p_seed = hkdf_expand_32(initial_secret, &info);
            let is_root = p == rnode;
            let (xpk, mlkem_ek) = derive_node_pubkeys(&p_seed, mode, is_root);
            nodes[p].versions.push(NodeVersion {
                op_id: gen_id,
                x25519_pk: xpk,
                mlkem_ek,
                author_leaf: 0,
                covered_mask: cov,
            });
            if is_root {
                root_secret = p_seed;
            } else if !is_joining_outside {
                if let Some(dp_pos) = my_dp[..d.saturating_sub(1)].iter().position(|&x| x == p) {
                    level_secrets[dp_pos + 1].push(DirectPathSecretEntry {
                        op_id: gen_id,
                        node_idx: p,
                        seed: p_seed,
                    });
                }
            }
        }

        let mut key_ring: [CausalKeySlot; MAX_ACTIVE_KEYS] =
            core::array::from_fn(|_| CausalKeySlot::empty());
        let mut reunion_auth_key = [0u8; 32];
        let cur_filter = SwarmFilterSlot::from_root(group_id, &gen_id, &root_secret);
        if !is_joining_outside {
            let (data_key, salt, obf_gid) = derive_root_traffic_key(group_id, &gen_id, &root_secret);
            key_ring[0].valid = true;
            key_ring[0].op_id = gen_id;
            key_ring[0].key_id = key_id_from_op(&gen_id);
            key_ring[0].lamport = 0;
            key_ring[0].data_key = data_key;
            key_ring[0].key_salt = salt;
            key_ring[0].obf_gid = obf_gid;
            reunion_auth_key = derive_reunion_key_from_root(group_id, &gen_id, &root_secret);
        }
        root_secret.zeroize();

        let dag = vec![DagEntry {
            op_id: gen_id,
            parents: Vec::new(),
            author_leaf: 0,
            lamport: 0,
            raw_op: Vec::new(),
        }];

        let mldsa_seed = derive_mldsa_seed(&my_ed25519_seed);

        Ok(Self {
            group_id,
            num_leaves,
            leaf_idx,
            mode,
            cipher,
            in_group: !is_joining_outside,
            lamport: 0,
            joined_mask: active_mask,
            revoked_mask: 0,
            nodes,
            heads: vec![gen_id],
            dag,
            pending: Vec::new(),
            ed25519_sk: SigningKey::from_bytes(&my_ed25519_seed),
            mldsa_seed,
            reunion_auth_key,
            has_reunion_key: !is_joining_outside,
            reunion_dirty: false,
            cur_filter,
            prev_filter: SwarmFilterSlot::empty(),
            last_op_tx_filter: cur_filter,
            has_synced_filter: !is_joining_outside,
            filter_dirty: false,
            level_secrets,
            key_ring,
            active_tx_op_id: gen_id,
            tx_counter: 0,
            tx_seq: 0,
        })
    }

    pub fn active_tx_key_id(&self) -> KeyId {
        key_id_from_op(&self.active_tx_op_id)
    }

    pub fn current_wire_gid(&self) -> u16 {
        self.cur_filter.wire_gid
    }

    pub fn current_filter(&self) -> SwarmFilterSlot {
        self.cur_filter
    }

    pub fn prev_filter(&self) -> SwarmFilterSlot {
        self.prev_filter
    }

    pub fn last_op_tx_filter(&self) -> SwarmFilterSlot {
        self.last_op_tx_filter
    }

    fn rotate_filter_from_root(&mut self, op_id: &OpId, root_secret: &[u8; 32]) {
        self.prev_filter = self.cur_filter;
        self.cur_filter = SwarmFilterSlot::from_root(self.group_id, op_id, root_secret);
        self.has_synced_filter = true;
    }

    /// Fast-reject L2 admission check (`~25 us` on ESP32): verifies `wire_gid` and 32-bit
    /// `HMAC-SHA256` against the 2-slot `(cur_filter, prev_filter)` ring.
    pub fn match_filter_tag(
        &self,
        wire_gid: u16,
        domain: &[u8; 13],
        part1: &[u8],
        part2: &[u8],
        tag: &[u8; FILTER_TAG_LEN],
    ) -> Option<SwarmFilterSlot> {
        for slot in [self.cur_filter, self.prev_filter] {
            if slot.valid && slot.wire_gid == wire_gid {
                let exp = compute_filter_tag(&slot.key, domain, part1, part2);
                if bool::from(exp.ct_eq(tag)) {
                    return Some(slot);
                }
            }
        }
        None
    }

    /// Packetize the most recently authored `BKO1` using `last_op_tx_filter` (the filter key
    /// active BEFORE a converged op rotated `cur_filter`, matching what receivers currently hold!).
    pub fn packetize_op(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        packetize_beekem_filtered(frame, &self.last_op_tx_filter)
    }

    /// Packetize a frame using the current `cur_filter` slot (e.g., for serving cached ops).
    pub fn packetize_current(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        packetize_beekem_filtered(frame, &self.cur_filter)
    }

    pub fn is_revoked(&self, leaf: usize) -> bool {
        (self.revoked_mask & (1u16 << leaf)) != 0
    }

    pub fn root_is_conflicted(&self) -> bool {
        self.nodes[root_node(self.num_leaves)].is_conflicted()
    }

    pub fn total_conflict_versions(&self) -> usize {
        self.nodes
            .iter()
            .map(|n| n.versions.len().saturating_sub(1))
            .sum()
    }

    /// Total dynamic `mlkem_ek` (`800 B` each) bytes currently populated across all active
    /// non-root `NodeVersion`s (verifies Rootless `mlkem_ek` + Conflict-Aware heap savings).
    pub fn active_pq_ek_bytes(&self) -> usize {
        self.nodes
            .iter()
            .flat_map(|n| n.versions.iter())
            .map(|v| v.mlkem_ek.len())
            .sum()
    }

    /// Deterministic bottom-up SHA-256 Merkle hash over all nodes (including sorted Conflict Sets,
    /// `mlkem_ek` for non-root PQ nodes, and `revoked_mask`). Converges identically regardless of
    /// broadcast op arrival order!
    pub fn tree_hash(&self) -> [u8; 32] {
        self.compute_node_hash(root_node(self.num_leaves))
    }

    fn compute_node_hash(&self, x: usize) -> [u8; 32] {
        let nd = &self.nodes[x];
        let mut h = Sha256::new();
        if is_leaf(x) {
            h.update(b"BEEKEM-LEAF");
            h.update([x as u8, nd.versions.len() as u8]);
            h.update(nd.ed25519_pk);
            h.update(self.revoked_mask.to_be_bytes());
            if self.mode.is_dual_tier() {
                h.update(self.joined_mask.to_be_bytes());
                if !nd.mldsa_pk.is_empty() {
                    h.update(Sha256::digest(&nd.mldsa_pk));
                }
            }
            for v in &nd.versions {
                h.update(v.op_id);
                h.update(v.x25519_pk);
                if !v.mlkem_ek.is_empty() {
                    h.update(Sha256::digest(&v.mlkem_ek));
                }
                h.update(v.covered_mask.to_be_bytes());
            }
        } else {
            let lh = self.compute_node_hash(left_child(x));
            let rh = self.compute_node_hash(right_child(x));
            h.update(b"BEEKEM-PARENT");
            h.update([x as u8, nd.versions.len() as u8]);
            for v in &nd.versions {
                h.update(v.op_id);
                h.update(v.x25519_pk);
                if !v.mlkem_ek.is_empty() {
                    h.update(Sha256::digest(&v.mlkem_ek));
                }
                h.update(v.covered_mask.to_be_bytes());
            }
            h.update(lh);
            h.update(rh);
        }
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    }

    /// Exact BeeKEM resolution with `covered_mask` soundness/completeness invariant:
    /// A node `x` is resolved directly ONLY if it has a single unconflicted version `v`
    /// whose `v.covered_mask == (target_mask & subtree_leaf_mask(x))` (and non-zero).
    /// Otherwise (blank, conflicted, or partial/stale coverage), descend into children!
    pub fn resolve_node(&self, x: usize, target_mask: u16) -> Vec<(usize, NodeVersion)> {
        let needed = target_mask & subtree_leaf_mask(x);
        if needed == 0 {
            return Vec::new();
        }
        if let Some(v) = self.nodes[x].unconflicted_version() {
            if v.covered_mask == needed {
                return vec![(x, v.clone())];
            }
        }
        if is_leaf(x) {
            return Vec::new();
        }
        let mut out = self.resolve_node(left_child(x), target_mask);
        out.extend(self.resolve_node(right_child(x), target_mask));
        out
    }

    fn has_op(&self, id: &OpId) -> bool {
        self.dag.iter().any(|e| &e.op_id == id)
    }

    /// Compute bitmask of all indices in `self.dag` that are causal ancestors of `parents`.
    fn causal_ancestors_of_parents(&self, parents: &[OpId]) -> u64 {
        let mut mask = 0u64;
        let mut stack: Vec<usize> = Vec::with_capacity(16);
        for pid in parents {
            if let Some(idx) = self.dag.iter().position(|e| &e.op_id == pid) {
                if (mask & (1u64 << idx)) == 0 {
                    mask |= 1u64 << idx;
                    stack.push(idx);
                }
            }
        }
        while let Some(idx) = stack.pop() {
            for gp in &self.dag[idx].parents {
                if let Some(gidx) = self.dag.iter().position(|e| &e.op_id == gp) {
                    if (mask & (1u64 << gidx)) == 0 {
                        mask |= 1u64 << gidx;
                        stack.push(gidx);
                    }
                }
            }
        }
        mask
    }

    fn is_in_ancestor_mask(&self, op_id: &OpId, anc_mask: u64) -> bool {
        match self.dag.iter().position(|e| &e.op_id == op_id) {
            Some(idx) => (anc_mask & (1u64 << idx)) != 0,
            // If an op was pruned from the 64-op DAG window, it predates the active frontier
            None => true,
        }
    }

    fn insert_dag_entry(&mut self, entry: DagEntry) {
        if self.dag.len() >= MAX_DAG_OPS {
            self.dag.remove(0);
        }
        let new_id = entry.op_id;
        let parents = entry.parents.clone();
        self.dag.push(entry);

        // Update causal heads: remove any head that is now a parent of `new_id`, then add `new_id`.
        self.heads.retain(|h| !parents.contains(h));
        if !self.heads.contains(&new_id) {
            self.heads.push(new_id);
        }
        self.heads.sort();
        if self.heads.len() > MAX_PARENTS {
            self.heads.truncate(MAX_PARENTS);
        }
    }

    fn install_traffic_key(
        &mut self,
        op_id: OpId,
        lamport: u32,
        data_key: [u8; 32],
        salt: [u8; 3],
        obf_gid: u16,
        wipe_others: bool,
    ) {
        if wipe_others {
            for slot in &mut self.key_ring {
                slot.wipe();
            }
        }
        // Choose empty slot, matching slot, or lowest-lamport slot (LRU eviction)
        let mut chosen = 0usize;
        let mut found = false;
        for (i, s) in self.key_ring.iter().enumerate() {
            if !s.valid || s.op_id == op_id {
                chosen = i;
                found = true;
                break;
            }
        }
        if !found {
            let mut min_l = u32::MAX;
            for (i, s) in self.key_ring.iter().enumerate() {
                if s.lamport <= min_l {
                    min_l = s.lamport;
                    chosen = i;
                }
            }
        }
        self.key_ring[chosen].wipe();
        self.key_ring[chosen].valid = true;
        self.key_ring[chosen].op_id = op_id;
        self.key_ring[chosen].key_id = key_id_from_op(&op_id);
        self.key_ring[chosen].lamport = lamport;
        self.key_ring[chosen].data_key = data_key;
        self.key_ring[chosen].key_salt = salt;
        self.key_ring[chosen].obf_gid = obf_gid;

        self.active_tx_op_id = op_id;
        self.tx_counter = 0;
    }

    fn store_level_secret(
        &mut self,
        level: usize,
        node_idx: usize,
        op_id: OpId,
        seed: [u8; 32],
        anc_mask: u64,
        strict_prune: bool,
    ) {
        if level >= MAX_DEPTH {
            return;
        }
        if strict_prune {
            // Immediate Forward Secrecy / PCS wipe on Partition Split or Permanent Revocation
            let to_prune: Vec<OpId> = self.level_secrets[level]
                .iter()
                .filter(|e| self.is_in_ancestor_mask(&e.op_id, anc_mask))
                .map(|e| e.op_id)
                .collect();
            self.level_secrets[level].retain(|e| !to_prune.contains(&e.op_id));
        }
        // Keep bounded FIFO (up to MAX_CONFLICTS) so concurrent sibling updates / double-merge
        // races targeting our immediately-preceding version still decrypt with 0 packet loss!
        if self.level_secrets[level].len() >= MAX_CONFLICTS {
            self.level_secrets[level].remove(0);
        }
        self.level_secrets[level].push(DirectPathSecretEntry {
            op_id,
            node_idx,
            seed,
        });
    }

    fn find_level_secret(&self, target_node: usize, target_op_prefix: &KeyId) -> Option<[u8; 32]> {
        for lvl in &self.level_secrets {
            for e in lvl {
                if e.node_idx == target_node && &e.op_id[0..KEY_ID_LEN] == target_op_prefix {
                    return Some(e.seed);
                }
            }
        }
        None
    }

    /// Create a BeeKEM causal Update / Partition-Split / Revoke / Multi-Way Merge `BKO1` frame:
    /// - `absent_mask`: leaves temporarily unreachable in another partition (guarantees Cross-Partition
    ///   Backward Secrecy because ZERO ciphertexts are encrypted to absent leaves!).
    /// - `add_revoked_mask`: compromised leaves to PERMANENTLY revoke (CRDT OR-set).
    /// - Automatically binds ALL currently observed causal `self.heads` as `parents`, so calling
    ///   `create_update(0, 0)` after receiving concurrent partitions' ops performs a full BeeKEM Merge!
    pub fn create_update(
        &mut self,
        absent_mask: u16,
        add_revoked_mask: u16,
    ) -> Result<(OpId, Vec<u8>), CryptoError> {
        self.create_op_internal(absent_mask, add_revoked_mask, None)
    }

    /// Admit a brand-new reinforcement UAV mid-flight into a currently blank leaf slot (`OP_FLAG_JOIN`).
    /// In `BeeKemMode::PqDualTier`, automatically escalates to Tier-2 `Ed25519 + ML-DSA-44` authentication
    /// and seals a fresh `ML-KEM-512 + X25519` ciphertext to `join_leaf` inside `Op_Add` while preserving
    /// strict pre-join & cross-partition Backward Secrecy!
    #[allow(clippy::too_many_arguments)]
    pub fn create_join_op(
        &mut self,
        join_leaf: usize,
        join_ed25519_pk: [u8; 32],
        join_x25519_pk: [u8; 32],
        join_mlkem_ek: Option<&[u8]>,
        join_mldsa_pk: Option<&[u8]>,
        absent_mask: u16,
    ) -> Result<(OpId, Vec<u8>), CryptoError> {
        if join_leaf >= self.num_leaves {
            return Err(CryptoError::HandshakeFailed("Join leaf out of bounds".into()));
        }
        if (self.joined_mask & (1u16 << join_leaf)) != 0 || self.is_revoked(join_leaf) {
            return Err(CryptoError::HandshakeFailed(
                "Join leaf already admitted or permanently revoked".into(),
            ));
        }
        let mlkem_ek = if self.mode.is_pq() {
            let ek = join_mlkem_ek.ok_or_else(|| {
                CryptoError::HandshakeFailed("PQ join requires 800-B ML-KEM-512 ek".into())
            })?;
            if MlKemEncapsulationKey::from_bytes(ek).is_none() {
                return Err(CryptoError::HandshakeFailed("Invalid join ML-KEM-512 ek".into()));
            }
            ek.to_vec()
        } else {
            Vec::new()
        };
        let mldsa_pk = if self.mode.is_dual_tier() {
            let pk = join_mldsa_pk.ok_or_else(|| {
                CryptoError::HandshakeFailed("PQ-DualTier join requires 1,312-B ML-DSA-44 pk".into())
            })?;
            if MlDsaVerifyingKey::from_bytes(pk).is_none() {
                return Err(CryptoError::HandshakeFailed("Invalid join ML-DSA-44 pk".into()));
            }
            pk.to_vec()
        } else {
            Vec::new()
        };
        let jp = BkJoinPayload {
            join_leaf: join_leaf as u8,
            ed25519_pk: join_ed25519_pk,
            x25519_pk: join_x25519_pk,
            mlkem_ek,
            mldsa_pk,
        };
        self.create_op_internal(absent_mask, 0, Some(jp))
    }

    fn create_op_internal(
        &mut self,
        absent_mask: u16,
        add_revoked_mask: u16,
        join_payload: Option<BkJoinPayload>,
    ) -> Result<(OpId, Vec<u8>), CryptoError> {
        if !self.in_group || self.is_revoked(self.leaf_idx) {
            return Err(CryptoError::HandshakeFailed("Member is revoked / out of group".into()));
        }
        let all_mask = all_leaves_mask(self.num_leaves);
        let new_joined = match join_payload.as_ref() {
            Some(jp) => self.joined_mask | (1u16 << jp.join_leaf),
            None => self.joined_mask,
        } & all_mask;
        let new_revoked = (self.revoked_mask | add_revoked_mask) & all_mask;
        let eligible = new_joined & !new_revoked;
        let effective_absent = absent_mask & eligible;
        if (new_revoked & (1u16 << self.leaf_idx)) != 0
            || (effective_absent & (1u16 << self.leaf_idx)) != 0
        {
            return Err(CryptoError::HandshakeFailed("Author cannot exclude itself".into()));
        }
        let target_mask = eligible & !effective_absent;
        // Encode all currently unjoined/blank slots alongside partitioned absent members into the
        // wire `absent_mask` so `target_mask = all_mask & !(op.revoked_mask | op.absent_mask)` is
        // 100% order-independent (CRDT commutative) across concurrent mid-flight Joins!
        let wire_absent_mask = (effective_absent | (all_mask & !new_joined)) & !new_revoked;

        let mut parents = self.heads.clone();
        parents.sort();
        parents.truncate(MAX_PARENTS);
        if parents.is_empty() {
            return Err(CryptoError::HandshakeFailed("No causal heads".into()));
        }

        let is_merge = parents.len() > 1 || self.total_conflict_versions() > 0;
        let is_join = join_payload.is_some();
        let mut op_flags = 0u8;
        if effective_absent != 0 {
            op_flags |= OP_FLAG_PARTITION_SPLIT;
        }
        if is_merge {
            op_flags |= OP_FLAG_MERGE;
        }
        if add_revoked_mask != 0 {
            op_flags |= OP_FLAG_REVOKE;
        }
        if is_join {
            op_flags |= OP_FLAG_JOIN;
        }

        // Risk-Adaptive Dual-Tier Hybrid Auth Escalation Policy:
        //   - Tier 2 (Ed25519 + ML-DSA-44): Mandatory for Leave/Revoke, Dynamic Join,
        //     Post-Change Merge (`reunion_dirty`), or if author doesn't hold `reunion_auth_key`.
        //   - Tier 1 (Ed25519 + 32-B PQ-HMAC): Routine Update, Partition Split, Normal Merge!
        let use_tier2_mldsa = self.mode.is_dual_tier()
            && (add_revoked_mask != 0 || is_join || (is_merge && self.reunion_dirty) || !self.has_reunion_key);
        if self.mode.is_dual_tier() {
            if use_tier2_mldsa {
                op_flags |= OP_FLAG_AUTH_MLDSA;
            } else {
                op_flags |= OP_FLAG_AUTH_PQ_HMAC;
            }
        }

        // If admitting a new drone mid-flight, stage its leaf public keys BEFORE copath resolution
        // so `resolve_node` encapsulates a fresh ML-KEM-512 + X25519 ciphertext directly to it!
        if let Some(ref jp) = join_payload {
            let jnode = leaf_to_node(jp.join_leaf as usize);
            self.nodes[jnode].ed25519_pk = jp.ed25519_pk;
            self.nodes[jnode].mldsa_pk = jp.mldsa_pk.clone();
            self.nodes[jnode].versions.clear();
            self.nodes[jnode].versions.push(NodeVersion {
                op_id: join_leaf_init_op_id(self.group_id, jp.join_leaf),
                x25519_pk: jp.x25519_pk,
                mlkem_ek: jp.mlkem_ek.clone(),
                author_leaf: jp.join_leaf,
                covered_mask: 1u16 << jp.join_leaf,
            });
        }

        let new_lamport = self.lamport.saturating_add(1);
        let d = tree_depth(self.num_leaves);
        let rnode = root_node(self.num_leaves);
        let my_leaf_node = leaf_to_node(self.leaf_idx);
        let dpath = direct_path(self.leaf_idx, self.num_leaves);
        let cpath = copath(self.leaf_idx, self.num_leaves);

        // 1. Fresh random leaf seed + path_secrets up to root
        let mut new_leaf_seed = [0u8; 32];
        OsRng.fill_bytes(&mut new_leaf_seed);
        let (new_leaf_xpk, new_leaf_mlkem_ek) =
            derive_node_pubkeys(&new_leaf_seed, self.mode, false);

        let mut path_secrets = vec![[0u8; 32]; d];
        path_secrets[0] = hkdf_expand_32(&new_leaf_seed, b"BEEKEM-PATH");
        for i in 1..d {
            path_secrets[i] = hkdf_expand_32(&path_secrets[i - 1], b"BEEKEM-PATH");
        }
        let root_secret = hkdf_expand_32(&path_secrets[d - 1], b"BEEKEM-ROOT-SECRET");

        // 2. Public keys along [my_leaf, dpath[0..d-1]] (Rootless mlkem_ek at dpath[d-1]!)
        let mut pubkeys = Vec::with_capacity(d + 1);
        pubkeys.push(BkPubKeyUpdate {
            node_idx: my_leaf_node as u8,
            x25519_pk: new_leaf_xpk,
            mlkem_ek: new_leaf_mlkem_ek,
        });
        let mut internal_seeds = Vec::with_capacity(d);
        for i in 0..d {
            let p_node = dpath[i];
            let node_seed = hkdf_expand_32(&path_secrets[i], b"BEEKEM-NODE");
            let (xpk, mlkem_ek) = derive_node_pubkeys(&node_seed, self.mode, p_node == rnode);
            pubkeys.push(BkPubKeyUpdate {
                node_idx: p_node as u8,
                x25519_pk: xpk,
                mlkem_ek,
            });
            internal_seeds.push(node_seed);
        }

        // 3. Encrypt path_secrets[i] to resolve_node(cpath[i], target_mask) using ONE shared op_eph_sk!
        let mut op_eph_raw = [0u8; 32];
        OsRng.fill_bytes(&mut op_eph_raw);
        op_eph_raw[0] &= 248;
        op_eph_raw[31] &= 127;
        op_eph_raw[31] |= 64;
        let op_eph_pk = X25519PublicKey::from(&X25519StaticSecret::from(op_eph_raw)).to_bytes();

        let mut ciphertexts = Vec::new();
        for i in 0..d {
            let resolved = self.resolve_node(cpath[i], target_mask);
            for (tnode, tver) in resolved {
                let op_pref = key_id_from_op(&tver.op_id);
                if !self.mode.is_pq() {
                    let (_, masked) = seal_x25519_secret_with_eph(
                        self.group_id,
                        tnode as u8,
                        &op_pref,
                        &tver.x25519_pk,
                        &path_secrets[i],
                        &op_eph_raw,
                    );
                    ciphertexts.push(BkPathCiphertext {
                        target_node: tnode as u8,
                        path_level: i as u8,
                        target_op_prefix: op_pref,
                        mlkem_ct: Vec::new(),
                        masked_secret: masked,
                    });
                } else {
                    let mut mlkem_m = [0u8; 32];
                    OsRng.fill_bytes(&mut mlkem_m);
                    let (_, mlkem_ct, masked) = seal_hybrid_secret_deterministic(
                        self.group_id,
                        tnode as u8,
                        &op_pref,
                        &tver.x25519_pk,
                        &tver.mlkem_ek,
                        &path_secrets[i],
                        &op_eph_raw,
                        &mlkem_m,
                    )?;
                    mlkem_m.zeroize();
                    ciphertexts.push(BkPathCiphertext {
                        target_node: tnode as u8,
                        path_level: i as u8,
                        target_op_prefix: op_pref,
                        mlkem_ct: mlkem_ct.to_vec(),
                        masked_secret: masked,
                    });
                }
            }
        }
        op_eph_raw.zeroize();
        let op_eph_opt = if ciphertexts.is_empty() {
            None
        } else {
            Some(op_eph_pk)
        };

        // 4. Serialize canonical BKO1 body + Dual-Tier Hybrid Auth trailer!
        let body = serialize_op_body(
            self.group_id,
            self.mode,
            op_flags,
            self.leaf_idx as u8,
            new_lamport,
            wire_absent_mask,
            new_revoked,
            &parents,
            &pubkeys,
            op_eph_opt.as_ref(),
            &ciphertexts,
            join_payload.as_ref(),
        );
        let op_id = compute_op_id(&body);
        let mut sh = Sha256::new();
        sh.update(b"BEEKEM-SIGN-V1");
        sh.update(&body);
        let sig_digest = sh.finalize();
        let sig = self.ed25519_sk.sign(&sig_digest).to_bytes();

        let extra_auth_len = if (op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0 {
            PQ_HMAC_LEN
        } else if (op_flags & OP_FLAG_AUTH_MLDSA) != 0 {
            ml_dsa::SIG_BYTES
        } else {
            0
        };
        let mut wire = Vec::with_capacity(body.len() + 64 + extra_auth_len);
        wire.extend_from_slice(&body);
        wire.extend_from_slice(&sig);
        if (op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0 {
            let mac = compute_pq_hmac(&self.reunion_auth_key, &body);
            wire.extend_from_slice(&mac);
        } else if (op_flags & OP_FLAG_AUTH_MLDSA) != 0 {
            let dsa_sk = MlDsaSigningKey::from_seed(&self.mldsa_seed);
            let dsa_sig = dsa_sk.sign_deterministic(&sig_digest);
            drop(dsa_sk);
            wire.extend_from_slice(&dsa_sig);
        }

        // 5. Commit locally to our own tree, DAG, vaulted direct path, and traffic key ring!
        let anc_mask = self.causal_ancestors_of_parents(&parents);
        self.apply_public_state_update(
            op_id,
            self.leaf_idx as u8,
            new_lamport,
            wire_absent_mask,
            new_revoked,
            &parents,
            &pubkeys,
            join_payload.as_ref(),
            anc_mask,
            wire.clone(),
        );

        let strict_prune = add_revoked_mask != 0 || effective_absent != 0;
        self.store_level_secret(0, my_leaf_node, op_id, new_leaf_seed, anc_mask, strict_prune);
        for i in 0..d.saturating_sub(1) {
            self.store_level_secret(i + 1, dpath[i], op_id, internal_seeds[i], anc_mask, strict_prune);
        }

        let (data_key, salt, obf_gid) = derive_root_traffic_key(self.group_id, &op_id, &root_secret);
        self.install_traffic_key(op_id, new_lamport, data_key, salt, obf_gid, strict_prune);

        // Save pre-rotation filter key so broadcasting this op uses the exact key receivers hold!
        // Rotate L2 filter key & wire_gid on converged membership transitions (Join/Revoke/Post-Change Merge)
        // so lagging peers that drop routine updates never desync from BKB1/BKQ1 discovery!
        self.last_op_tx_filter = self.cur_filter;
        let mem_changed = add_revoked_mask != 0 || is_join;
        if mem_changed && (effective_absent != 0 || self.root_is_conflicted()) {
            self.filter_dirty = true;
        } else if effective_absent == 0
            && !self.root_is_conflicted()
            && (mem_changed || (is_merge && self.filter_dirty) || !self.has_synced_filter)
        {
            self.rotate_filter_from_root(&op_id, &root_secret);
            self.filter_dirty = false;
        }

        // Update Dual-Tier reunion key state:
        // - If a membership change happened while partitioned (`effective_absent != 0`), mark dirty
        //   so the next converged merge escalates to Tier-2 ML-DSA-44.
        // - If this converged Tier-2 ML-DSA-44 op reaches ALL active members (`effective_absent == 0`
        //   and `!root_is_conflicted`), immediately synchronize a fresh `reunion_auth_key_PQ`!
        if self.mode.is_dual_tier() {
            if add_revoked_mask != 0 && effective_absent != 0 {
                // Revoked insider knew prior reunion_auth_key -> wipe immediately until converged Tier-2 merge!
                self.has_reunion_key = false;
                self.reunion_auth_key.zeroize();
                self.reunion_dirty = true;
            } else if is_join && effective_absent != 0 {
                self.reunion_dirty = true;
            } else if use_tier2_mldsa && effective_absent == 0 && !self.root_is_conflicted() {
                self.reunion_auth_key =
                    derive_reunion_key_from_root(self.group_id, &op_id, &root_secret);
                self.has_reunion_key = true;
                self.reunion_dirty = false;
            }
        }

        new_leaf_seed.zeroize();
        for mut ps in path_secrets {
            ps.zeroize();
        }
        for mut s in internal_seeds {
            s.zeroize();
        }

        Ok((op_id, wire))
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_public_state_update(
        &mut self,
        op_id: OpId,
        author_leaf: u8,
        lamport: u32,
        absent_mask: u16,
        revoked_mask: u16,
        parents: &[OpId],
        pubkeys: &[BkPubKeyUpdate],
        join_payload: Option<&BkJoinPayload>,
        anc_mask: u64,
        raw_op: Vec<u8>,
    ) {
        let all_mask = all_leaves_mask(self.num_leaves);
        // Monotonic CRDT OR-set for dynamic joins & permanent revocations
        if let Some(jp) = join_payload {
            let jleaf = jp.join_leaf as usize;
            if jleaf < self.num_leaves && !self.is_revoked(jleaf) {
                self.joined_mask |= 1u16 << jleaf;
                let jnode = leaf_to_node(jleaf);
                self.nodes[jnode].ed25519_pk = jp.ed25519_pk;
                self.nodes[jnode].mldsa_pk = jp.mldsa_pk.clone();
                if self.nodes[jnode].versions.is_empty() {
                    self.nodes[jnode].versions.push(NodeVersion {
                        op_id: join_leaf_init_op_id(self.group_id, jp.join_leaf),
                        x25519_pk: jp.x25519_pk,
                        mlkem_ek: jp.mlkem_ek.clone(),
                        author_leaf: jp.join_leaf,
                        covered_mask: 1u16 << jleaf,
                    });
                }
            }
        }
        self.revoked_mask |= revoked_mask & all_mask;
        if lamport > self.lamport {
            self.lamport = lamport;
        }

        // Blank any permanently revoked leaves
        for r in 0..self.num_leaves {
            if self.is_revoked(r) {
                self.nodes[leaf_to_node(r)].versions.clear();
            }
        }

        // Order-independent op target mask: depends strictly on `op.revoked_mask` and `op.absent_mask`
        // (which encodes both partitioned peers and unjoined slots at the op's causal time).
        let target_mask = all_mask & !(revoked_mask | absent_mask);

        // Apply each direct-path public key with BeeKEM causal conflict pruning!
        for pk in pubkeys {
            let nidx = pk.node_idx as usize;
            if nidx >= self.nodes.len() {
                continue;
            }
            // Prune every version at `nidx` that is in `anc_mask` (causally dominated by this op!)
            // Keep any version NOT in `anc_mask` -> forms BeeKEM Conflict Set!
            let dominated: Vec<OpId> = self.nodes[nidx]
                .versions
                .iter()
                .filter(|v| self.is_in_ancestor_mask(&v.op_id, anc_mask))
                .map(|v| v.op_id)
                .collect();
            self.nodes[nidx]
                .versions
                .retain(|v| !dominated.contains(&v.op_id));

            let cov = target_mask & subtree_leaf_mask(nidx);
            if !self.nodes[nidx].versions.iter().any(|v| v.op_id == op_id) {
                if self.nodes[nidx].versions.len() >= MAX_CONFLICTS {
                    self.nodes[nidx].versions.remove(0);
                }
                self.nodes[nidx].versions.push(NodeVersion {
                    op_id,
                    x25519_pk: pk.x25519_pk,
                    mlkem_ek: pk.mlkem_ek.clone(),
                    author_leaf,
                    covered_mask: cov,
                });
                self.nodes[nidx].sort_canonical();
            }
        }

        self.insert_dag_entry(DagEntry {
            op_id,
            parents: parents.to_vec(),
            author_leaf,
            lamport,
            raw_op,
        });
    }

    /// Process an incoming serialized `BKO1` causal op from the broadcast network.
    /// Automatically buffers out-of-order ops whose causal parents haven't arrived yet,
    /// and drains buffered dependents once their parents arrive!
    pub fn process_op(&mut self, wire: &[u8]) -> Result<ApplyOpOutcome, CryptoError> {
        let op = parse_op(wire)?;
        if op.group_id != self.group_id
            || op.mode != self.mode
            || (op.author_leaf as usize) >= self.num_leaves
        {
            return Err(CryptoError::HandshakeFailed("BKO1 group/mode/author mismatch".into()));
        }
        if self.has_op(&op.op_id) {
            return Ok(ApplyOpOutcome::Duplicate(op.op_id));
        }
        // Strict Revoked-Author DAG Quarantine: permanently banned leaves can never inject forks!
        if self.is_revoked(op.author_leaf as usize) {
            return Err(CryptoError::HandshakeFailed(
                "BKO1 rejected: author leaf is permanently revoked".into(),
            ));
        }

        // Check causal parent availability FIRST when author was dynamically joined in a missing ancestor
        let missing: Vec<OpId> = op
            .parents
            .iter()
            .copied()
            .filter(|p| !self.has_op(p))
            .collect();
        if !missing.is_empty() {
            // If author is already known in our tree, verify asymmetric sig(s) before buffering to stop DoS spam
            // (defer Tier-1 PQ-HMAC verification until parents arrive in case a missing parent rotated reunion_auth_key!)
            if (self.joined_mask & (1u16 << op.author_leaf)) != 0 {
                self.verify_op_auth(&op, wire, false)?;
            }
            if !self.pending.iter().any(|p| p == wire) {
                if self.pending.len() >= MAX_PENDING_OPS {
                    self.pending.remove(0);
                }
                self.pending.push(wire.to_vec());
            }
            return Ok(ApplyOpOutcome::MissingParents {
                op_id: op.op_id,
                missing,
            });
        }

        if (self.joined_mask & (1u16 << op.author_leaf)) == 0 {
            return Err(CryptoError::HandshakeFailed(
                "BKO1 author leaf is not an admitted member".into(),
            ));
        }
        self.verify_op_auth(&op, wire, true)?;

        let outcome = self.apply_verified_ready_op(&op, wire.to_vec())?;
        self.drain_pending_ops();
        Ok(outcome)
    }

    /// Verify Ed25519 + Risk-Adaptive Dual-Tier Post-Quantum Authentication (`PQ-HMAC` or `ML-DSA-44`)
    /// with strict anti-downgrade enforcement!
    fn verify_op_auth(
        &self,
        op: &BeeKemOp,
        wire: &[u8],
        check_pq_hmac: bool,
    ) -> Result<(), CryptoError> {
        let auth_trailer_len = 64
            + if (op.op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0 {
                PQ_HMAC_LEN
            } else if (op.op_flags & OP_FLAG_AUTH_MLDSA) != 0 {
                ml_dsa::SIG_BYTES
            } else {
                0
            };
        let body = &wire[..wire.len() - auth_trailer_len];

        // 1. Always verify author's long-term Ed25519 signature
        let author_node = leaf_to_node(op.author_leaf as usize);
        let vk = VerifyingKey::from_bytes(&self.nodes[author_node].ed25519_pk)
            .map_err(|_| CryptoError::HandshakeFailed("Invalid author Ed25519 key".into()))?;
        let mut sh = Sha256::new();
        sh.update(b"BEEKEM-SIGN-V1");
        sh.update(body);
        let sig_digest = sh.finalize();
        vk.verify(&sig_digest, &Signature::from_bytes(&op.signature))
            .map_err(|_| CryptoError::HandshakeFailed("BKO1 Ed25519 signature invalid".into()))?;

        // 2. Enforce Dual-Tier Post-Quantum Authentication Policy in `BeeKemMode::PqDualTier`
        if self.mode.is_dual_tier() {
            let has_hmac = (op.op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0;
            let has_mldsa = (op.op_flags & OP_FLAG_AUTH_MLDSA) != 0;
            let adds_new_revoke = (op.revoked_mask & !self.revoked_mask) != 0;
            // Structural merge check: never trust the author-supplied OP_FLAG_MERGE bit alone!
            let is_structural_merge = (op.op_flags & OP_FLAG_MERGE) != 0
                || op.parents.len() > 1
                || self.root_is_conflicted();
            let is_high_stakes = (op.op_flags & (OP_FLAG_REVOKE | OP_FLAG_JOIN)) != 0
                || adds_new_revoke
                || (is_structural_merge && self.reunion_dirty);

            if is_high_stakes && !has_mldsa {
                return Err(CryptoError::HandshakeFailed(
                    "PQ-DualTier downgrade rejected: Leave/Join/Post-Change Merge requires ML-DSA-44".into(),
                ));
            }
            if !has_hmac && !has_mldsa {
                return Err(CryptoError::HandshakeFailed(
                    "PQ-DualTier downgrade rejected: missing Tier-1 PQ-HMAC or Tier-2 ML-DSA-44".into(),
                ));
            }
            if has_mldsa {
                let dsa_sig = op.mldsa_sig.as_deref().ok_or_else(|| {
                    CryptoError::HandshakeFailed("Missing ML-DSA-44 signature bytes".into())
                })?;
                let dsa_vk = MlDsaVerifyingKey::from_bytes(&self.nodes[author_node].mldsa_pk)
                    .ok_or_else(|| {
                        CryptoError::HandshakeFailed("Missing author ML-DSA-44 public key".into())
                    })?;
                if !dsa_vk.verify(&sig_digest, dsa_sig) {
                    return Err(CryptoError::HandshakeFailed(
                        "BKO1 FIPS 204 ML-DSA-44 signature invalid".into(),
                    ));
                }
            } else if has_hmac && check_pq_hmac && self.has_reunion_key {
                let got = op.pq_hmac.ok_or_else(|| {
                    CryptoError::HandshakeFailed("Missing Tier-1 PQ-HMAC bytes".into())
                })?;
                let expected = compute_pq_hmac(&self.reunion_auth_key, body);
                if !bool::from(got.ct_eq(&expected)) {
                    return Err(CryptoError::HandshakeFailed(
                        "BKO1 Tier-1 PQ-HMAC verification failed".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn apply_verified_ready_op(
        &mut self,
        op: &BeeKemOp,
        raw_op: Vec<u8>,
    ) -> Result<ApplyOpOutcome, CryptoError> {
        let d = tree_depth(self.num_leaves);
        let rnode = root_node(self.num_leaves);
        let author_dp = direct_path(op.author_leaf as usize, self.num_leaves);

        // Strictly validate BKO1 direct-path pubkey topology + FIPS 203 ML-KEM-512 modulus checks!
        if op.pubkeys.len() != d + 1
            || op.pubkeys[0].node_idx as usize != leaf_to_node(op.author_leaf as usize)
        {
            return Err(CryptoError::HandshakeFailed(
                "BKO1 pubkeys do not match author leaf/depth".into(),
            ));
        }
        for lvl in 0..d {
            if op.pubkeys[lvl + 1].node_idx as usize != author_dp[lvl] {
                return Err(CryptoError::HandshakeFailed(
                    "BKO1 pubkeys do not match author direct_path".into(),
                ));
            }
        }
        if self.mode.is_pq() {
            for pk in &op.pubkeys[..d] {
                if MlKemEncapsulationKey::from_bytes(&pk.mlkem_ek).is_none() {
                    return Err(CryptoError::HandshakeFailed(
                        "Invalid ML-KEM-512 ek in BKO1".into(),
                    ));
                }
            }
            if !op.pubkeys[d].mlkem_ek.is_empty() {
                return Err(CryptoError::HandshakeFailed(
                    "Unexpected root ML-KEM-512 ek in BKO1".into(),
                ));
            }
        }
        if let Some(ref jp) = op.join_payload {
            let jleaf = jp.join_leaf as usize;
            if jleaf >= self.num_leaves
                || self.is_revoked(jleaf)
                || (self.joined_mask & (1u16 << jleaf)) != 0
            {
                return Err(CryptoError::HandshakeFailed(
                    "Invalid, revoked, or already-joined join_leaf in BKO1".into(),
                ));
            }
            if self.mode.is_pq() && MlKemEncapsulationKey::from_bytes(&jp.mlkem_ek).is_none() {
                return Err(CryptoError::HandshakeFailed("Invalid join ML-KEM-512 ek".into()));
            }
            if self.mode.is_dual_tier() && MlDsaVerifyingKey::from_bytes(&jp.mldsa_pk).is_none() {
                return Err(CryptoError::HandshakeFailed("Invalid join ML-DSA-44 pk".into()));
            }
        }

        let anc_mask = self.causal_ancestors_of_parents(&op.parents);
        let prev_revoked = self.revoked_mask;
        let effective_revoked = self.revoked_mask | (op.revoked_mask & all_leaves_mask(self.num_leaves));
        let revoked_self = (effective_revoked & (1u16 << self.leaf_idx)) != 0;
        let joined_self = op
            .join_payload
            .as_ref()
            .map(|jp| jp.join_leaf as usize == self.leaf_idx)
            .unwrap_or(false);
        let membership_changed =
            effective_revoked != prev_revoked || op.join_payload.is_some();

        // First, attempt to unseal any ciphertext targeting our vaulted direct path
        // BEFORE mutating/pruning our own level secrets!
        let mut decrypted_root = false;
        let my_dp = direct_path(self.leaf_idx, self.num_leaves);

        let mut derived_root_secret = [0u8; 32];
        let mut new_ancestor_secrets: Vec<(usize, usize, [u8; 32])> = Vec::new();

        if !revoked_self && (op.absent_mask & (1u16 << self.leaf_idx)) == 0 {
            if let Some(ref eph_x25519_pk) = op.op_eph_x25519_pk {
                for ct in &op.ciphertexts {
                    if let Some(my_seed) =
                        self.find_level_secret(ct.target_node as usize, &ct.target_op_prefix)
                    {
                        let mut psec = if !self.mode.is_pq() {
                            unseal_x25519_secret(
                                self.group_id,
                                ct.target_node,
                                &ct.target_op_prefix,
                                &my_seed,
                                eph_x25519_pk,
                                &ct.masked_secret,
                            )?
                        } else {
                            unseal_hybrid_secret(
                                self.group_id,
                                ct.target_node,
                                &ct.target_op_prefix,
                                &my_seed,
                                eph_x25519_pk,
                                &ct.mlkem_ct,
                                &ct.masked_secret,
                            )?
                        };
                        let start_lvl = ct.path_level as usize;
                        if start_lvl >= d {
                            psec.zeroize();
                            return Err(CryptoError::HandshakeFailed("Invalid ciphertext path_level".into()));
                        }
                        // Walk up author's direct path from `start_lvl` to root, verifying public key match!
                        let mut cur_psec = psec;
                        for lvl in start_lvl..d {
                            let p_node = author_dp[lvl];
                            let node_seed = hkdf_expand_32(&cur_psec, b"BEEKEM-NODE");
                            let (calc_xpk, calc_mlkem_ek) =
                                derive_node_pubkeys(&node_seed, self.mode, p_node == rnode);
                            let claimed = &op.pubkeys[lvl + 1];
                            if claimed.x25519_pk != calc_xpk || claimed.mlkem_ek != calc_mlkem_ek {
                                return Err(CryptoError::HandshakeFailed(
                                    "Decrypted path_secret does not match BKO1 ancestor pubkey".into(),
                                ));
                            }
                            if lvl + 1 < d {
                                if let Some(my_pos) =
                                    my_dp[..d.saturating_sub(1)].iter().position(|&x| x == p_node)
                                {
                                    new_ancestor_secrets.push((my_pos + 1, p_node, node_seed));
                                }
                                cur_psec = hkdf_expand_32(&cur_psec, b"BEEKEM-PATH");
                            } else {
                                derived_root_secret = hkdf_expand_32(&cur_psec, b"BEEKEM-ROOT-SECRET");
                            }
                        }
                        psec.zeroize();
                        decrypted_root = true;
                        break;
                    }
                }
            }
        }

        // Anti-ghosting check: reject ops claiming we are active yet omitting a decodable ciphertext!
        if !revoked_self
            && (self.in_group || joined_self)
            && (op.absent_mask & (1u16 << self.leaf_idx)) == 0
            && (op.author_leaf as usize) != self.leaf_idx
            && !decrypted_root
        {
            derived_root_secret.zeroize();
            return Err(CryptoError::HandshakeFailed(
                "BKO1 rejected: active receiver omitted from ciphertexts (ghosting)".into(),
            ));
        }

        // Apply public tree update + CRDT join/revocation + DAG entry
        self.apply_public_state_update(
            op.op_id,
            op.author_leaf,
            op.lamport,
            op.absent_mask,
            op.revoked_mask,
            &op.parents,
            &op.pubkeys,
            op.join_payload.as_ref(),
            anc_mask,
            raw_op,
        );

        if revoked_self {
            self.wipe_group_state();
            return Ok(ApplyOpOutcome::Applied {
                op_id: op.op_id,
                decrypted_root: false,
                root_conflicted: self.root_is_conflicted(),
                revoked_self: true,
            });
        }

        if decrypted_root {
            if joined_self {
                self.in_group = true;
            }
            let newly_revoked = effective_revoked != prev_revoked;
            let active_absent = op.absent_mask & self.joined_mask & !self.revoked_mask;
            // Structural strict_prune: never rely solely on author-supplied header flags!
            let strict_prune = newly_revoked || active_absent != 0;
            for (my_lvl, nidx, seed) in new_ancestor_secrets {
                self.store_level_secret(my_lvl, nidx, op.op_id, seed, anc_mask, strict_prune);
            }
            let (data_key, salt, obf_gid) =
                derive_root_traffic_key(self.group_id, &op.op_id, &derived_root_secret);
            // Rotate rolling L2 filter key & wire_gid on converged membership changes / post-change merges!
            let is_merge_op = op.parents.len() > 1 || (op.op_flags & OP_FLAG_MERGE) != 0;
            if membership_changed && (active_absent != 0 || self.root_is_conflicted()) {
                self.filter_dirty = true;
            } else if active_absent == 0
                && !self.root_is_conflicted()
                && (membership_changed
                    || (is_merge_op && self.filter_dirty)
                    || !self.has_synced_filter)
            {
                self.rotate_filter_from_root(&op.op_id, &derived_root_secret);
                self.filter_dirty = false;
            }
            // Synchronize Dual-Tier `reunion_auth_key` on converged Tier-2 ML-DSA-44 ops!
            if self.mode.is_dual_tier() {
                if newly_revoked && (active_absent != 0 || self.root_is_conflicted()) {
                    // Revoked insider knew old reunion key -> wipe immediately until converged Tier-2 merge!
                    self.has_reunion_key = false;
                    self.reunion_auth_key.zeroize();
                    self.reunion_dirty = true;
                } else if membership_changed && active_absent != 0 {
                    self.reunion_dirty = true;
                } else if (op.op_flags & OP_FLAG_AUTH_MLDSA) != 0
                    && active_absent == 0
                    && !self.root_is_conflicted()
                {
                    self.reunion_auth_key = derive_reunion_key_from_root(
                        self.group_id,
                        &op.op_id,
                        &derived_root_secret,
                    );
                    self.has_reunion_key = true;
                    self.reunion_dirty = false;
                }
            }
            derived_root_secret.zeroize();
            // Wipe prior traffic keys immediately on permanent revocation or partition isolation!
            self.install_traffic_key(op.op_id, op.lamport, data_key, salt, obf_gid, strict_prune);
        } else if membership_changed {
            self.filter_dirty = true;
            if self.mode.is_dual_tier() {
                // Foreign partition performed a Join or Revoke while split -> next merge MUST use Tier-2 ML-DSA-44!
                if effective_revoked != prev_revoked {
                    self.has_reunion_key = false;
                    self.reunion_auth_key.zeroize();
                }
                self.reunion_dirty = true;
            }
        }

        Ok(ApplyOpOutcome::Applied {
            op_id: op.op_id,
            decrypted_root,
            root_conflicted: self.root_is_conflicted(),
            revoked_self: false,
        })
    }

    fn drain_pending_ops(&mut self) {
        loop {
            let mut progressed = false;
            let mut i = 0;
            while i < self.pending.len() {
                if let Ok(op) = parse_op(&self.pending[i]) {
                    if self.has_op(&op.op_id) {
                        self.pending.remove(i);
                        continue;
                    }
                    let ready = op.parents.iter().all(|p| self.has_op(p));
                    if ready {
                        let raw = self.pending.remove(i);
                        if !self.is_revoked(op.author_leaf as usize)
                            && (self.joined_mask & (1u16 << op.author_leaf)) != 0
                            && self.verify_op_auth(&op, &raw, true).is_ok()
                        {
                            let _ = self.apply_verified_ready_op(&op, raw);
                            progressed = true;
                        }
                        continue;
                    }
                }
                i += 1;
            }
            if !progressed {
                break;
            }
        }
    }

    /// Look up cached raw `BKO1` frame in local DAG to answer a peer's `BKQ1` sync request.
    pub fn get_cached_op(&self, op_id: &OpId) -> Option<&[u8]> {
        self.dag
            .iter()
            .find(|e| &e.op_id == op_id && !e.raw_op.is_empty())
            .map(|e| e.raw_op.as_slice())
    }

    /// Build a signed single-frame `BKB1` Swarm Beacon (`100..148 B`, fits 1 ESP-NOW broadcast!).
    /// Carries rolling `wire_gid` and a 4-byte fast-reject `HMAC-SHA256` tag checked before `Ed25519::verify`.
    pub fn create_beacon(&self, active_mask: u16) -> Vec<u8> {
        let mut heads = self.heads.clone();
        heads.sort();
        heads.truncate(MAX_PARENTS);
        let mut buf = Vec::with_capacity(16 + heads.len() * OP_ID_LEN + 64 + FILTER_TAG_LEN);
        buf.extend_from_slice(MAGIC_BK_BEACON);
        buf.extend_from_slice(&self.cur_filter.wire_gid.to_be_bytes());
        buf.push(self.leaf_idx as u8);
        buf.push(heads.len() as u8);
        buf.extend_from_slice(&self.lamport.to_be_bytes());
        buf.extend_from_slice(&active_mask.to_be_bytes());
        buf.extend_from_slice(&self.revoked_mask.to_be_bytes());
        for h in &heads {
            buf.extend_from_slice(h);
        }
        let mut sh = Sha256::new();
        sh.update(b"BEEKEM-BEACON-V1");
        sh.update(&buf);
        let sig = self.ed25519_sk.sign(&sh.finalize()).to_bytes();
        buf.extend_from_slice(&sig);
        let ftag = compute_filter_tag(&self.cur_filter.key, FILTER_DOMAIN_BKB1, &buf, &[]);
        buf.extend_from_slice(&ftag);
        buf
    }

    /// Verify a peer's `BKB1` Beacon (fast-rejecting via rolling `wire_gid` + 32-bit HMAC before
    /// spending ~96 ms on `Ed25519::verify`!) and return any head `OpId`s that we do not yet have.
    pub fn process_beacon(&self, wire: &[u8]) -> Result<(BeeKemBeacon, Vec<OpId>), CryptoError> {
        if wire.len() < 16 + 64 + FILTER_TAG_LEN || &wire[0..4] != MAGIC_BK_BEACON {
            return Err(CryptoError::HandshakeFailed("Malformed BKB1 beacon".into()));
        }
        let wgid = u16::from_be_bytes([wire[4], wire[5]]);
        let sender = wire[6];
        let n_heads = wire[7] as usize;
        if (sender as usize) >= self.num_leaves
            || self.is_revoked(sender as usize)
            || n_heads == 0
            || n_heads > MAX_PARENTS
            || wire.len() != 16 + n_heads * OP_ID_LEN + 64 + FILTER_TAG_LEN
        {
            return Err(CryptoError::HandshakeFailed("Invalid/revoked BKB1 beacon".into()));
        }
        let signed_len = wire.len() - FILTER_TAG_LEN;
        let mut tag = [0u8; FILTER_TAG_LEN];
        tag.copy_from_slice(&wire[signed_len..]);
        if self
            .match_filter_tag(wgid, FILTER_DOMAIN_BKB1, &wire[..signed_len], &[], &tag)
            .is_none()
        {
            return Err(CryptoError::HandshakeFailed(
                "BKB1 fast-rejected: rolling wire_gid / HMAC mismatch".into(),
            ));
        }

        let body = &wire[..signed_len - 64];
        let mut sig_b = [0u8; 64];
        sig_b.copy_from_slice(&wire[signed_len - 64..signed_len]);
        let vk = VerifyingKey::from_bytes(&self.nodes[leaf_to_node(sender as usize)].ed25519_pk)
            .map_err(|_| CryptoError::HandshakeFailed("Bad beacon sender key".into()))?;
        let mut sh = Sha256::new();
        sh.update(b"BEEKEM-BEACON-V1");
        sh.update(body);
        vk.verify(&sh.finalize(), &Signature::from_bytes(&sig_b))
            .map_err(|_| CryptoError::HandshakeFailed("BKB1 sig invalid".into()))?;

        let lamport = u32::from_be_bytes([wire[8], wire[9], wire[10], wire[11]]);
        let active_mask = u16::from_be_bytes([wire[12], wire[13]]);
        let revoked_mask = u16::from_be_bytes([wire[14], wire[15]]);
        let mut heads = Vec::with_capacity(n_heads);
        let mut unknown = Vec::new();
        for i in 0..n_heads {
            let mut id = [0u8; OP_ID_LEN];
            id.copy_from_slice(&wire[16 + i * OP_ID_LEN..16 + (i + 1) * OP_ID_LEN]);
            if !self.has_op(&id) {
                unknown.push(id);
            }
            heads.push(id);
        }
        Ok((
            BeeKemBeacon {
                group_id: self.group_id,
                sender_leaf: sender,
                lamport,
                active_mask,
                revoked_mask,
                heads,
            },
            unknown,
        ))
    }

    pub fn build_sync_request(&self, wanted_op_id: &OpId) -> [u8; SYNC_REQ_LEN] {
        let mut req = [0u8; SYNC_REQ_LEN];
        req[0..4].copy_from_slice(MAGIC_BK_SYNC_REQ);
        req[4..6].copy_from_slice(&self.cur_filter.wire_gid.to_be_bytes());
        req[6] = self.leaf_idx as u8;
        req[7] = 0;
        req[8..24].copy_from_slice(wanted_op_id);
        let tag = compute_filter_tag(&self.cur_filter.key, FILTER_DOMAIN_BKQ1, &req[..24], &[]);
        req[24..28].copy_from_slice(&tag);
        req
    }

    /// Authenticate and parse a 28-byte `BKQ1` sync request against `(cur_filter, prev_filter)`.
    /// Returns the matched `SwarmFilterSlot` so replies use the exact filter key the requester holds!
    pub fn verify_sync_request(&self, wire: &[u8]) -> Option<(SwarmFilterSlot, u8, OpId)> {
        if wire.len() != SYNC_REQ_LEN || &wire[0..4] != MAGIC_BK_SYNC_REQ {
            return None;
        }
        let wgid = u16::from_be_bytes([wire[4], wire[5]]);
        let req_leaf = wire[6];
        if (req_leaf as usize) >= self.num_leaves || self.is_revoked(req_leaf as usize) {
            return None;
        }
        let mut tag = [0u8; FILTER_TAG_LEN];
        tag.copy_from_slice(&wire[24..28]);
        let matched = self.match_filter_tag(wgid, FILTER_DOMAIN_BKQ1, &wire[..24], &[], &tag)?;
        let mut id = [0u8; OP_ID_LEN];
        id.copy_from_slice(&wire[8..24]);
        Some((matched, req_leaf, id))
    }

    /// Authenticate and parse a 20-byte `BKN1` Selective Chunk-Bitmap NACK against `(cur_filter, prev_filter)`.
    pub fn verify_chunk_nack(&self, wire: &[u8]) -> Option<(SwarmFilterSlot, u8, u8, u64)> {
        if wire.len() != NACK_LEN || &wire[0..4] != MAGIC_BK_NACK {
            return None;
        }
        let wgid = u16::from_be_bytes([wire[4], wire[5]]);
        let ftag = wire[6];
        let total = wire[7];
        if total < 2 || (total as usize) > MAX_CHUNKS {
            return None;
        }
        let missing = u64::from_be_bytes([
            wire[8], wire[9], wire[10], wire[11], wire[12], wire[13], wire[14], wire[15],
        ]);
        if missing == 0 {
            return None;
        }
        let mut tag = [0u8; FILTER_TAG_LEN];
        tag.copy_from_slice(&wire[16..20]);
        let matched = self.match_filter_tag(wgid, FILTER_DOMAIN_BKN1, &wire[..16], &[], &tag)?;
        Some((matched, ftag, total, missing))
    }

    pub fn parse_sync_request(wire: &[u8]) -> Option<(u16, u8, OpId)> {
        if wire.len() != SYNC_REQ_LEN || &wire[0..4] != MAGIC_BK_SYNC_REQ {
            return None;
        }
        let wgid = u16::from_be_bytes([wire[4], wire[5]]);
        let req_leaf = wire[6];
        let mut id = [0u8; OP_ID_LEN];
        id.copy_from_slice(&wire[8..24]);
        Some((wgid, req_leaf, id))
    }

    pub fn wipe_group_state(&mut self) {
        self.in_group = false;
        self.has_reunion_key = false;
        self.reunion_auth_key.zeroize();
        self.has_synced_filter = false;
        self.cur_filter.wipe();
        self.prev_filter.wipe();
        self.last_op_tx_filter.wipe();
        for s in &mut self.key_ring {
            s.wipe();
        }
        for lvl in &mut self.level_secrets {
            lvl.clear();
        }
    }

    // ========================================================================
    // GROUP SMEP-BK MAVLINK V2 ENCRYPT / DECRYPT (+35 B, KEY_ID-TAGGED)
    // ========================================================================

    pub fn encrypt_group_mavlink(
        &mut self,
        sysid: u8,
        compid: u8,
        msg: &dyn MavlinkPayload,
    ) -> Result<Vec<u8>, CryptoError> {
        if !self.in_group {
            return Err(CryptoError::EncryptionFailed);
        }
        let tx_kid = self.active_tx_key_id();
        let slot = self
            .key_ring
            .iter()
            .find(|s| s.valid && s.key_id == tx_kid)
            .ok_or(CryptoError::EncryptionFailed)?
            .clone();
        let inner_payload = msg.serialize_payload();
        if inner_payload.len() > 220 {
            return Err(CryptoError::EncryptionFailed);
        }
        self.tx_counter = self
            .tx_counter
            .checked_add(1)
            .ok_or(CryptoError::EncryptionFailed)?;
        let counter = self.tx_counter;
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);

        let flags_cipher = cipher_to_u8(self.cipher) & 0x03;
        let sender_leaf = self.leaf_idx as u8;

        let mut gh = [0u8; BK_GROUP_HEADER_LEN];
        gh[0..2].copy_from_slice(&slot.obf_gid.to_be_bytes());
        gh[2..6].copy_from_slice(&slot.key_id);
        gh[6] = flags_cipher;
        gh[7] = sender_leaf;
        gh[8..16].copy_from_slice(&counter.to_be_bytes());

        let mut aad = [0u8; 6 + BK_GROUP_HEADER_LEN];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = MAVLINK_INCOMPAT_FLAG_SECURE;
        aad[2] = 0;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6..22].copy_from_slice(&gh);

        let msgid = msg.message_id();
        let mut inner_pt = Vec::with_capacity(3 + inner_payload.len());
        inner_pt.push((msgid & 0xFF) as u8);
        inner_pt.push(((msgid >> 8) & 0xFF) as u8);
        inner_pt.push(((msgid >> 16) & 0xFF) as u8);
        inner_pt.extend_from_slice(&inner_payload);

        let salt_u32 = sender_nonce_salt(&slot.key_salt, sender_leaf);
        let aead = AeadEngine::new(self.cipher, &slot.data_key, salt_u32)?;
        let ct_and_tag = aead.encrypt(counter, &aad, &inner_pt)?;

        let sec_payload_len = (BK_GROUP_HEADER_LEN + ct_and_tag.len()) as u8;
        let mut wire = Vec::with_capacity(10 + sec_payload_len as usize + 2);
        wire.push(MAVLINK_V2_MAGIC);
        wire.push(sec_payload_len);
        wire.push(MAVLINK_INCOMPAT_FLAG_SECURE);
        wire.push(0);
        wire.push(seq);
        wire.push(sysid);
        wire.push(compid);
        wire.push((SEC_ENCRYPTED_CONTAINER_MSG_ID & 0xFF) as u8);
        wire.push(((SEC_ENCRYPTED_CONTAINER_MSG_ID >> 8) & 0xFF) as u8);
        wire.push(((SEC_ENCRYPTED_CONTAINER_MSG_ID >> 16) & 0xFF) as u8);
        wire.extend_from_slice(&gh);
        wire.extend_from_slice(&ct_and_tag);

        let crc = crc_accumulate_buffer(&wire[1..], 0xFFFF);
        wire.push((crc & 0xFF) as u8);
        wire.push(((crc >> 8) & 0xFF) as u8);
        Ok(wire)
    }

    pub fn decrypt_group_mavlink(&mut self, wire: &[u8]) -> BeeKemDecryptStatus {
        if !self.in_group
            || wire.len() < 10 + BK_GROUP_HEADER_LEN + 3 + 16 + 2
            || wire[0] != MAVLINK_V2_MAGIC
        {
            return BeeKemDecryptStatus::Rejected("Frame too short or out of group");
        }
        let sec_payload_len = wire[1] as usize;
        if wire.len() != 10 + sec_payload_len + 2 || sec_payload_len < BK_GROUP_HEADER_LEN + 19 {
            return BeeKemDecryptStatus::Rejected("Length mismatch");
        }
        let incompat = wire[2];
        let compat = wire[3];
        let seq = wire[4];
        let sysid = wire[5];
        let compid = wire[6];
        let outer_msgid = (wire[7] as u32) | ((wire[8] as u32) << 8) | ((wire[9] as u32) << 16);
        if outer_msgid != SEC_ENCRYPTED_CONTAINER_MSG_ID
            || (incompat & MAVLINK_INCOMPAT_FLAG_SECURE) == 0
        {
            return BeeKemDecryptStatus::Rejected("Not a SMEP container");
        }
        let exp_crc = (wire[10 + sec_payload_len] as u16)
            | ((wire[10 + sec_payload_len + 1] as u16) << 8);
        if crc_accumulate_buffer(&wire[1..10 + sec_payload_len], 0xFFFF) != exp_crc {
            return BeeKemDecryptStatus::Rejected("Outer CRC mismatch");
        }

        let gh = &wire[10..10 + BK_GROUP_HEADER_LEN];
        let gid_wire = u16::from_be_bytes([gh[0], gh[1]]);
        let mut key_id = [0u8; KEY_ID_LEN];
        key_id.copy_from_slice(&gh[2..6]);
        let pkt_cipher_u8 = gh[6] & 0x03;
        let sender_leaf = gh[7];
        let counter = u64::from_be_bytes([
            gh[8], gh[9], gh[10], gh[11], gh[12], gh[13], gh[14], gh[15],
        ]);
        if (sender_leaf as usize) >= self.num_leaves
            || cipher_from_u8(pkt_cipher_u8) != Some(self.cipher)
        {
            return BeeKemDecryptStatus::Rejected("Sender/cipher mismatch");
        }
        if self.is_revoked(sender_leaf as usize) {
            return BeeKemDecryptStatus::Rejected("Sender leaf permanently revoked");
        }

        let slot_idx = match self
            .key_ring
            .iter()
            .position(|s| s.valid && s.key_id == key_id)
        {
            Some(idx) => idx,
            None => {
                return BeeKemDecryptStatus::UnknownKey {
                    key_id,
                    sender_leaf,
                };
            }
        };
        if gid_wire != self.key_ring[slot_idx].obf_gid {
            return BeeKemDecryptStatus::Rejected("Obfuscated group ID mismatch");
        }

        // Read-only anti-replay precheck BEFORE AEAD verify
        if !self.key_ring[slot_idx].sender_replay[sender_leaf as usize].check(counter) {
            return BeeKemDecryptStatus::Rejected("Per-sender replay detected");
        }

        let mut aad = [0u8; 6 + BK_GROUP_HEADER_LEN];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = incompat;
        aad[2] = compat;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6..22].copy_from_slice(gh);

        let salt_u32 = sender_nonce_salt(&self.key_ring[slot_idx].key_salt, sender_leaf);
        let aead = match AeadEngine::new(self.cipher, &self.key_ring[slot_idx].data_key, salt_u32) {
            Ok(a) => a,
            Err(_) => return BeeKemDecryptStatus::Rejected("AEAD init failed"),
        };
        let ct_and_tag = &wire[10 + BK_GROUP_HEADER_LEN..10 + sec_payload_len];
        let pt = match aead.decrypt(counter, &aad, ct_and_tag) {
            Ok(p) => p,
            Err(_) => return BeeKemDecryptStatus::Rejected("AEAD tag verification failed"),
        };
        if pt.len() < 3 {
            return BeeKemDecryptStatus::Rejected("Inner payload too short");
        }

        // Commit anti-replay strictly AFTER AEAD tag verification
        if !self.key_ring[slot_idx].sender_replay[sender_leaf as usize].check_and_update(counter) {
            return BeeKemDecryptStatus::Rejected("Replay commit failed");
        }

        let inner_msgid = (pt[0] as u32) | ((pt[1] as u32) << 8) | ((pt[2] as u32) << 16);
        BeeKemDecryptStatus::Ok {
            sender_leaf,
            key_id,
            sysid,
            compid,
            counter,
            inner_msgid,
            inner_payload: pt[3..].to_vec(),
        }
    }
}

// ============================================================================
// BKO1 SERIALIZATION & PARSING
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn serialize_op_body(
    group_id: u16,
    mode: BeeKemMode,
    op_flags: u8,
    author_leaf: u8,
    lamport: u32,
    absent_mask: u16,
    revoked_mask: u16,
    parents: &[OpId],
    pubkeys: &[BkPubKeyUpdate],
    op_eph_x25519_pk: Option<&[u8; 32]>,
    ciphertexts: &[BkPathCiphertext],
    join_payload: Option<&BkJoinPayload>,
) -> Vec<u8> {
    let pks_bytes: usize = pubkeys.iter().map(|pk| 1 + 32 + pk.mlkem_ek.len()).sum();
    let eph_bytes: usize = if op_eph_x25519_pk.is_some() { 32 } else { 0 };
    let cts_bytes: usize = ciphertexts
        .iter()
        .map(|ct| 1 + 1 + 4 + ct.mlkem_ct.len() + 32)
        .sum();
    let join_bytes: usize = join_payload
        .map(|jp| 1 + 32 + 32 + jp.mlkem_ek.len() + jp.mldsa_pk.len())
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(
        20 + parents.len() * OP_ID_LEN + pks_bytes + eph_bytes + cts_bytes + join_bytes,
    );
    buf.extend_from_slice(MAGIC_BK_OP);
    buf.extend_from_slice(&group_id.to_be_bytes());
    buf.push(mode as u8);
    buf.push(op_flags);
    buf.push(author_leaf);
    buf.extend_from_slice(&lamport.to_be_bytes());
    buf.extend_from_slice(&absent_mask.to_be_bytes());
    buf.extend_from_slice(&revoked_mask.to_be_bytes());
    buf.push(parents.len() as u8);
    buf.push(pubkeys.len() as u8);
    buf.push(ciphertexts.len() as u8);
    for p in parents {
        buf.extend_from_slice(p);
    }
    for pk in pubkeys {
        buf.push(pk.node_idx);
        buf.extend_from_slice(&pk.x25519_pk);
        if !pk.mlkem_ek.is_empty() {
            buf.extend_from_slice(&pk.mlkem_ek);
        }
    }
    if let Some(eph) = op_eph_x25519_pk {
        buf.extend_from_slice(eph);
    }
    for ct in ciphertexts {
        buf.push(ct.target_node);
        buf.push(ct.path_level);
        buf.extend_from_slice(&ct.target_op_prefix);
        if !ct.mlkem_ct.is_empty() {
            buf.extend_from_slice(&ct.mlkem_ct);
        }
        buf.extend_from_slice(&ct.masked_secret);
    }
    if let Some(jp) = join_payload {
        buf.push(jp.join_leaf);
        buf.extend_from_slice(&jp.ed25519_pk);
        buf.extend_from_slice(&jp.x25519_pk);
        if !jp.mlkem_ek.is_empty() {
            buf.extend_from_slice(&jp.mlkem_ek);
        }
        if !jp.mldsa_pk.is_empty() {
            buf.extend_from_slice(&jp.mldsa_pk);
        }
    }
    buf
}

pub fn parse_op(wire: &[u8]) -> Result<BeeKemOp, CryptoError> {
    if wire.len() < 20 + 64 || &wire[0..4] != MAGIC_BK_OP {
        return Err(CryptoError::HandshakeFailed("Malformed BKO1 op".into()));
    }
    let group_id = u16::from_be_bytes([wire[4], wire[5]]);
    let mode = BeeKemMode::from_u8(wire[6])
        .ok_or_else(|| CryptoError::HandshakeFailed("Unknown BeeKEM mode".into()))?;
    let op_flags = wire[7];
    let author_leaf = wire[8];
    let lamport = u32::from_be_bytes([wire[9], wire[10], wire[11], wire[12]]);
    let absent_mask = u16::from_be_bytes([wire[13], wire[14]]);
    let revoked_mask = u16::from_be_bytes([wire[15], wire[16]]);
    let n_parents = wire[17] as usize;
    let n_pks = wire[18] as usize;
    let n_cts = wire[19] as usize;

    if n_parents == 0
        || n_parents > MAX_PARENTS
        || n_pks < 2
        || n_pks > MAX_DEPTH + 1
        || n_cts > MAX_LEAVES
    {
        return Err(CryptoError::HandshakeFailed("BKO1 counts out of bounds".into()));
    }
    let has_join = (op_flags & OP_FLAG_JOIN) != 0;
    let has_hmac = (op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0;
    let has_mldsa = (op_flags & OP_FLAG_AUTH_MLDSA) != 0;
    if has_hmac && has_mldsa {
        return Err(CryptoError::HandshakeFailed(
            "BKO1 cannot set both PQ-HMAC and ML-DSA flags".into(),
        ));
    }
    if !mode.is_dual_tier() && (has_hmac || has_mldsa) {
        return Err(CryptoError::HandshakeFailed(
            "Dual-Tier auth flags invalid outside PqDualTier mode".into(),
        ));
    }

    let eph_bytes = if n_cts > 0 { 32usize } else { 0usize };
    let (pks_bytes, cts_bytes) = if !mode.is_pq() {
        (
            n_pks * CLASSICAL_PK_ENTRY_LEN,
            n_cts * CLASSICAL_CT_ENTRY_LEN,
        )
    } else {
        (
            (n_pks - 1) * PQ_HYBRID_PK_NONROOT_LEN + PQ_HYBRID_PK_ROOT_LEN,
            n_cts * PQ_HYBRID_CT_ENTRY_LEN,
        )
    };
    let join_bytes = if has_join {
        match mode {
            BeeKemMode::Classical => JOIN_PAYLOAD_CLASSICAL_LEN,
            BeeKemMode::PqHybrid => JOIN_PAYLOAD_PQ_HYBRID_LEN,
            BeeKemMode::PqDualTier => JOIN_PAYLOAD_PQ_DUAL_TIER_LEN,
        }
    } else {
        0
    };
    let extra_auth_bytes = if has_hmac {
        PQ_HMAC_LEN
    } else if has_mldsa {
        ml_dsa::SIG_BYTES
    } else {
        0
    };
    let expected_body =
        20 + n_parents * OP_ID_LEN + pks_bytes + eph_bytes + cts_bytes + join_bytes;
    if wire.len() != expected_body + 64 + extra_auth_bytes {
        return Err(CryptoError::HandshakeFailed("BKO1 exact length mismatch".into()));
    }

    let mut pos = 20usize;
    let mut parents = Vec::with_capacity(n_parents);
    for _ in 0..n_parents {
        let mut p = [0u8; OP_ID_LEN];
        p.copy_from_slice(&wire[pos..pos + OP_ID_LEN]);
        parents.push(p);
        pos += OP_ID_LEN;
    }
    let mut pubkeys = Vec::with_capacity(n_pks);
    for idx in 0..n_pks {
        let node_idx = wire[pos];
        let mut xpk = [0u8; 32];
        xpk.copy_from_slice(&wire[pos + 1..pos + 33]);
        pos += 33;
        let mlkem_ek = if mode.is_pq() && idx + 1 < n_pks {
            let ek = wire[pos..pos + ml_kem::EK_BYTES].to_vec();
            pos += ml_kem::EK_BYTES;
            ek
        } else {
            Vec::new()
        };
        pubkeys.push(BkPubKeyUpdate {
            node_idx,
            x25519_pk: xpk,
            mlkem_ek,
        });
    }
    let op_eph_x25519_pk = if n_cts > 0 {
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&wire[pos..pos + 32]);
        pos += 32;
        Some(eph)
    } else {
        None
    };
    let mut ciphertexts = Vec::with_capacity(n_cts);
    for _ in 0..n_cts {
        let target_node = wire[pos];
        let path_level = wire[pos + 1];
        let mut pref = [0u8; KEY_ID_LEN];
        pref.copy_from_slice(&wire[pos + 2..pos + 6]);
        pos += 6;
        let mlkem_ct = if mode.is_pq() {
            let ct = wire[pos..pos + ml_kem::CT_BYTES].to_vec();
            pos += ml_kem::CT_BYTES;
            ct
        } else {
            Vec::new()
        };
        let mut masked = [0u8; 32];
        masked.copy_from_slice(&wire[pos..pos + 32]);
        pos += 32;
        ciphertexts.push(BkPathCiphertext {
            target_node,
            path_level,
            target_op_prefix: pref,
            mlkem_ct,
            masked_secret: masked,
        });
    }
    let join_payload = if has_join {
        let join_leaf = wire[pos];
        pos += 1;
        let mut ed25519_pk = [0u8; 32];
        ed25519_pk.copy_from_slice(&wire[pos..pos + 32]);
        pos += 32;
        let mut x25519_pk = [0u8; 32];
        x25519_pk.copy_from_slice(&wire[pos..pos + 32]);
        pos += 32;
        let mlkem_ek = if mode.is_pq() {
            let ek = wire[pos..pos + ml_kem::EK_BYTES].to_vec();
            pos += ml_kem::EK_BYTES;
            ek
        } else {
            Vec::new()
        };
        let mldsa_pk = if mode.is_dual_tier() {
            let pk = wire[pos..pos + ml_dsa::PK_BYTES].to_vec();
            pos += ml_dsa::PK_BYTES;
            pk
        } else {
            Vec::new()
        };
        Some(BkJoinPayload {
            join_leaf,
            ed25519_pk,
            x25519_pk,
            mlkem_ek,
            mldsa_pk,
        })
    } else {
        None
    };

    let mut signature = [0u8; 64];
    signature.copy_from_slice(&wire[pos..pos + 64]);
    pos += 64;

    let pq_hmac = if has_hmac {
        let mut mac = [0u8; PQ_HMAC_LEN];
        mac.copy_from_slice(&wire[pos..pos + PQ_HMAC_LEN]);
        Some(mac)
    } else {
        None
    };
    let mldsa_sig = if has_mldsa {
        Some(wire[pos..pos + ml_dsa::SIG_BYTES].to_vec())
    } else {
        None
    };

    let op_id = compute_op_id(&wire[..expected_body]);

    Ok(BeeKemOp {
        op_id,
        group_id,
        mode,
        op_flags,
        author_leaf,
        lamport,
        absent_mask,
        revoked_mask,
        parents,
        pubkeys,
        op_eph_x25519_pk,
        ciphertexts,
        join_payload,
        signature,
        pq_hmac,
        mldsa_sig,
    })
}

// ============================================================================
// AUTHENTICATED 12-BYTE "SC" 250-BYTE ESP-NOW CHUNKING & 2-SLOT LRU REASSEMBLER
// ============================================================================

pub fn compute_frame_tag(frame: &[u8]) -> u8 {
    let mut h: u32 = 2166136261;
    for &b in frame {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    ((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFF) as u8
}

/// Packetize a `BKO1` control frame into `<= 250 B` `"SC"` chunks carrying rolling `wire_gid`
/// and a per-chunk 32-bit `HMAC-SHA256` admission tag checked before reassembly.
pub fn packetize_beekem_filtered(frame: &[u8], filter: &SwarmFilterSlot) -> Vec<Vec<u8>> {
    if frame.len() <= CHUNK_MAX_PAYLOAD {
        return vec![frame.to_vec()];
    }
    let total_chunks = frame.len().div_ceil(CHUNK_MAX_PAYLOAD);
    assert!(total_chunks <= MAX_CHUNKS);
    let wg = filter.wire_gid.to_be_bytes();
    let last_len = (frame.len() - (total_chunks - 1) * CHUNK_MAX_PAYLOAD) as u8;
    let ftag = compute_frame_tag(frame);
    let mut out = Vec::with_capacity(total_chunks);
    for idx in 0..total_chunks {
        let start = idx * CHUNK_MAX_PAYLOAD;
        let end = (start + CHUNK_MAX_PAYLOAD).min(frame.len());
        let payload = &frame[start..end];
        let mut pkt = Vec::with_capacity(CHUNK_HEADER_LEN + payload.len());
        pkt.extend_from_slice(MAGIC_CHUNK);
        pkt.push(wg[0]);
        pkt.push(wg[1]);
        pkt.push(idx as u8);
        pkt.push(total_chunks as u8);
        pkt.push(last_len);
        pkt.push(ftag);
        let tag = compute_filter_tag(&filter.key, FILTER_DOMAIN_SC, &pkt[0..8], payload);
        pkt.extend_from_slice(&tag);
        pkt.extend_from_slice(payload);
        debug_assert!(pkt.len() <= 250);
        out.push(pkt);
    }
    out
}

#[derive(Clone)]
struct ReasmSlot {
    active: bool,
    wire_gid: u16,
    filter_slot: SwarmFilterSlot,
    total_chunks: usize,
    total_len: usize,
    frame_tag: u8,
    received_mask: u64,
    last_touch: u64,
    buf: Vec<u8>,
}

impl ReasmSlot {
    fn empty() -> Self {
        Self {
            active: false,
            wire_gid: 0,
            filter_slot: SwarmFilterSlot::empty(),
            total_chunks: 0,
            total_len: 0,
            frame_tag: 0,
            received_mask: 0,
            last_touch: 0,
            buf: Vec::new(),
        }
    }

    fn missing_mask(&self) -> u64 {
        if !self.active || self.total_chunks == 0 {
            return 0;
        }
        let full_mask = if self.total_chunks == 64 {
            u64::MAX
        } else {
            (1u64 << self.total_chunks) - 1
        };
        full_mask & !self.received_mask
    }
}

pub struct BeeKemReassembler {
    slots: [ReasmSlot; REASM_SLOTS],
    clock: u64,
}

impl Default for BeeKemReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl BeeKemReassembler {
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| ReasmSlot::empty()),
            clock: 0,
        }
    }

    /// Feed an incoming packet through the rolling `wire_gid` + 32-bit `HMAC-SHA256` L2 admission
    /// gate into the 2-slot LRU reassembler. Foreign or spoofed chunks are rejected BEFORE any
    /// slot is mutated or evicted!
    pub fn feed_filtered(&mut self, pkt: &[u8], member: &BeeKemMember) -> Option<Vec<u8>> {
        if pkt.len() >= 4
            && (&pkt[..4] == MAGIC_BK_OP
                || &pkt[..4] == MAGIC_BK_BEACON
                || &pkt[..4] == MAGIC_BK_SYNC_REQ
                || &pkt[..4] == MAGIC_BK_NACK)
        {
            return Some(pkt.to_vec());
        }
        if pkt.len() <= CHUNK_HEADER_LEN || &pkt[..2] != MAGIC_CHUNK {
            return None;
        }
        let wgid = u16::from_be_bytes([pkt[2], pkt[3]]);
        let idx = pkt[4] as usize;
        let total = pkt[5] as usize;
        let last_len = pkt[6] as usize;
        let ftag = pkt[7];
        let mut tag = [0u8; FILTER_TAG_LEN];
        tag.copy_from_slice(&pkt[8..12]);
        let payload = &pkt[CHUNK_HEADER_LEN..];

        if total < 2 || total > MAX_CHUNKS || idx >= total || last_len == 0 || last_len > CHUNK_MAX_PAYLOAD {
            return None;
        }
        let tlen = (total - 1) * CHUNK_MAX_PAYLOAD + last_len;
        let offset = idx * CHUNK_MAX_PAYLOAD;
        let expected = if idx + 1 == total { last_len } else { CHUNK_MAX_PAYLOAD };
        if payload.len() != expected {
            return None;
        }

        // Strict L2 HMAC gate for synced members; bootstrap bypass ONLY for unjoined non-revoked newcomers!
        let matched_slot = match member.match_filter_tag(wgid, FILTER_DOMAIN_SC, &pkt[0..8], payload, &tag) {
            Some(s) => s,
            None => {
                if !member.has_synced_filter && !member.is_revoked(member.leaf_idx) {
                    member.current_filter()
                } else {
                    return None;
                }
            }
        };

        self.clock += 1;
        let now = self.clock;

        // 1. Match existing active slot
        let mut chosen = self.slots.iter().position(|s| {
            s.active
                && s.wire_gid == wgid
                && s.total_chunks == total
                && s.total_len == tlen
                && s.frame_tag == ftag
        });

        // 2. Otherwise allocate an inactive slot or evict LRU slot
        if chosen.is_none() {
            let idx_slot = self
                .slots
                .iter()
                .position(|s| !s.active)
                .unwrap_or_else(|| {
                    self.slots
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, s)| s.last_touch)
                        .map(|(i, _)| i)
                        .unwrap_or(0)
                });
            let s = &mut self.slots[idx_slot];
            s.active = true;
            s.wire_gid = wgid;
            s.filter_slot = matched_slot;
            s.total_chunks = total;
            s.total_len = tlen;
            s.frame_tag = ftag;
            s.received_mask = 0;
            s.buf = vec![0u8; tlen];
            chosen = Some(idx_slot);
        }

        let s = &mut self.slots[chosen.unwrap()];
        s.last_touch = now;
        s.buf[offset..offset + expected].copy_from_slice(payload);
        s.received_mask |= 1u64 << idx;
        let full_mask = if total == 64 { u64::MAX } else { (1u64 << total) - 1 };
        if s.received_mask == full_mask {
            s.active = false;
            s.received_mask = 0;
            return Some(std::mem::take(&mut s.buf));
        }
        None
    }

    pub fn is_incomplete(&self) -> bool {
        self.slots.iter().any(|s| s.active && s.missing_mask() != 0)
    }

    pub fn missing_mask(&self) -> u64 {
        self.slots
            .iter()
            .filter(|s| s.active && s.missing_mask() != 0)
            .min_by_key(|s| s.last_touch)
            .map(|s| s.missing_mask())
            .unwrap_or(0)
    }

    /// Build a 20-byte authenticated `BKN1` Selective Chunk-Bitmap NACK requesting ONLY missing chunks.
    pub fn build_chunk_nack(&self) -> Option<[u8; NACK_LEN]> {
        let s = self
            .slots
            .iter()
            .filter(|s| s.active && s.missing_mask() != 0 && s.filter_slot.valid)
            .min_by_key(|s| s.last_touch)?;
        let missing = s.missing_mask();
        let mut out = [0u8; NACK_LEN];
        out[0..4].copy_from_slice(MAGIC_BK_NACK);
        out[4..6].copy_from_slice(&s.filter_slot.wire_gid.to_be_bytes());
        out[6] = s.frame_tag;
        out[7] = s.total_chunks as u8;
        out[8..16].copy_from_slice(&missing.to_be_bytes());
        let tag = compute_filter_tag(&s.filter_slot.key, FILTER_DOMAIN_BKN1, &out[..16], &[]);
        out[16..20].copy_from_slice(&tag);
        Some(out)
    }

    /// Return ONLY the missing `"SC"` chunks from `frame` authenticated with `filter`.
    pub fn select_missing_chunks_filtered(
        frame: &[u8],
        filter: &SwarmFilterSlot,
        frame_tag: u8,
        total_chunks: u8,
        missing_mask: u64,
    ) -> Vec<Vec<u8>> {
        if compute_frame_tag(frame) != frame_tag {
            return Vec::new();
        }
        let all = packetize_beekem_filtered(frame, filter);
        if all.len() != total_chunks as usize {
            return Vec::new();
        }
        let mut out = Vec::new();
        for (idx, chunk) in all.into_iter().enumerate() {
            if idx < 64 && (missing_mask & (1u64 << idx)) != 0 {
                out.push(chunk);
            }
        }
        out
    }
}

// ============================================================================
// TEST SWARM HELPER & HEX UTILITIES
// ============================================================================

pub fn create_test_beekem_swarm(
    group_id: u16,
    num_leaves: usize,
    mode: BeeKemMode,
    cipher: CipherSuite,
) -> (Vec<BeeKemMember>, Vec<[u8; 32]>, Vec<[u8; 32]>, [u8; 32]) {
    let all_mask = all_leaves_mask(num_leaves);
    let (members, ed_seeds, leaf_seeds, init_secret) =
        create_test_beekem_swarm_partial(group_id, num_leaves, all_mask, mode, cipher);
    (members, ed_seeds, leaf_seeds, init_secret)
}

/// Create a test swarm of capacity `num_leaves` where only leaves in `initial_active_mask`
/// start in the Genesis group; outside leaves (`!(initial_active_mask)`) start outside with
/// blank tree slots and can join dynamically mid-flight via `create_join_op`!
pub fn create_test_beekem_swarm_partial(
    group_id: u16,
    num_leaves: usize,
    initial_active_mask: u16,
    mode: BeeKemMode,
    cipher: CipherSuite,
) -> (Vec<BeeKemMember>, Vec<[u8; 32]>, Vec<[u8; 32]>, [u8; 32]) {
    let mut ed_seeds = Vec::with_capacity(num_leaves);
    let mut leaf_seeds = Vec::with_capacity(num_leaves);
    let mut ed_pks = Vec::with_capacity(num_leaves);
    let mut x_pks = Vec::with_capacity(num_leaves);
    let mut mlkem_eks = Vec::with_capacity(num_leaves);
    let mut mldsa_pks = Vec::with_capacity(num_leaves);

    for i in 0..num_leaves {
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        es[0] = 0x10 + i as u8;
        es[31] = 0xA0 + i as u8;
        ls[0] = 0x40 + i as u8;
        ls[31] = 0xD0 + i as u8;
        let sk = SigningKey::from_bytes(&es);
        ed_pks.push(sk.verifying_key().to_bytes());
        let (_, xpk) = derive_x25519_from_seed(&ls);
        x_pks.push(xpk);
        if mode.is_pq() {
            mlkem_eks.push(*derive_mlkem_from_seed(&ls).encapsulation_key().as_bytes());
        }
        if mode.is_dual_tier() {
            mldsa_pks.push(*derive_mldsa_from_seed(&es).verifying_key().as_bytes());
        }
        ed_seeds.push(es);
        leaf_seeds.push(ls);
    }

    let init_secret = [0x77u8; 32];
    let pq_slice = if mode.is_pq() {
        Some(mlkem_eks.as_slice())
    } else {
        None
    };
    let mldsa_slice = if mode.is_dual_tier() {
        Some(mldsa_pks.as_slice())
    } else {
        None
    };
    let mut members = Vec::with_capacity(num_leaves);
    for i in 0..num_leaves {
        let m = BeeKemMember::new_from_mission_roster_full(
            group_id,
            num_leaves,
            initial_active_mask,
            i,
            mode,
            cipher,
            ed_seeds[i],
            leaf_seeds[i],
            &ed_pks,
            &x_pks,
            pq_slice,
            mldsa_slice,
            &init_secret,
        )
        .expect("init BeeKEM member");
        members.push(m);
    }
    (members, ed_seeds, leaf_seeds, init_secret)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, CryptoError> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return Err(CryptoError::HandshakeFailed("Odd hex length".into()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|_| CryptoError::HandshakeFailed("Invalid hex byte".into()))
        })
        .collect()
}
