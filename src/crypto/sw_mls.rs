//! SW-MLS: Sliding-Window Post-Quantum TreeKEM (RFC 9420-inspired) for Constrained UAV Swarms.
//!
//! Replaces 1-to-1 E2E handshakes with scalable multi-UAV group key management featuring:
//! - Left-balanced binary Ratchet Tree (RFC 9420 §7 indexing) up to `MAX_LEAVES = 16` UAVs (`31` nodes).
//! - Dual cryptographic modes:
//!   * `SwMlsMode::PqHybrid` (Default): 2-Layer `X25519 + NIST FIPS 203 ML-KEM-512` node KEM + `Ed25519` commit auth.
//!   * `SwMlsMode::Classical` (Baseline): `X25519` node KEM + `Ed25519` commit auth.
//! - Dual-Mode Sliding-Window Epoch Schedule (`W = 3` active epochs by default):
//!   * Within anchor window (`epoch - anchor < W`): 0-RTT one-way HKDF ratchet lets lagging UAVs
//!     (e.g., Epoch 4 receiving from Epoch 6) decrypt immediately while retaining `W` past keys.
//!   * Across anchor boundary (`lag >= W`): Requires fresh PQ-TreeKEM Anchor Commit; UAVs lagging
//!     `> W` epochs are automatically evicted (`OUT GROUP`) and expired KeyVault arenas are wiped.
//!   * Immediate Compromise Revocation (`HARD_EVICT`): Blanks evicted leaf + direct path via RFC 9420
//!     `resolve(copath)` for instant 0-epoch PCS; healthy lagging UAVs recover in 1 RTT via a
//!     4-chunk (`<= 250 B`) `SWM5` Targeted Catch-Up encrypted to their vaulted leaf seed.
//! - 250-Byte ESP-NOW MTU-compatible chunking (`SMC1`: 12 B header + <= 238 B slice, up to 48 chunks).

use crate::crc::{crc_accumulate, crc_accumulate_buffer, CRC_INIT_VALUE};
use crate::crypto::aead::{AeadEngine, CipherSuite, CryptoError};
use crate::crypto::ml_dsa::{
    MlDsaSigningKey, MlDsaVerifyingKey, PK_BYTES as MLDSA44_PK_BYTES,
    SIG_BYTES as MLDSA44_SIG_BYTES,
};
use crate::crypto::ml_kem::{
    MlKemEncapsulationKey, MlKemKeypair, CT_BYTES as MLKEM512_CT_BYTES,
    EK_BYTES as MLKEM512_EK_BYTES,
};
use crate::crypto::replay::AntiReplayFilter;
use crate::frame::{MAVLINK_INCOMPAT_FLAG_SECURE, MAVLINK_V2_MAGIC, SEC_ENCRYPTED_CONTAINER_MSG_ID};
use crate::messages::MavlinkPayload;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

pub const MAX_LEAVES: usize = 16;
pub const MAX_NODES: usize = 2 * MAX_LEAVES - 1; // 31
pub const MAX_DEPTH: usize = 4; // log2(16)
pub const DEFAULT_WINDOW_W: u8 = 3;
pub const MAX_WINDOW_W: usize = 3;

// Control wire magics
pub const MAGIC_WELCOME: &[u8; 4] = b"SWM1";
pub const MAGIC_COMMIT: &[u8; 4] = b"SWM2";
pub const MAGIC_BEACON: &[u8; 4] = b"SWM3";
pub const MAGIC_CATCHUP_REQ: &[u8; 4] = b"SWM4";
pub const MAGIC_CATCHUP_RESP: &[u8; 4] = b"SWM5";
pub const MAGIC_EVICTED_NACK: &[u8; 4] = b"SWM6";

// SMC1 250-byte ESP-NOW-compatible chunk framing
pub const MAGIC_CHUNK: &[u8; 4] = b"SMC1";
pub const CHUNK_HEADER_LEN: usize = 12;
pub const CHUNK_MAX_PAYLOAD: usize = 238; // 12 + 238 = 250 B exact
pub const MAX_CHUNKS: usize = 64; // 64-bit received_mask supports up to 64 x 238 = 15,232 B

// Ciphertext sizes for hybrid vs classical node encryption
pub const HYBRID_CT_LEN: usize = 32 + MLKEM512_CT_BYTES + 32; // 832 B (eph_pk + mlkem_ct + wrapped_secret)
pub const CLASSICAL_CT_LEN: usize = 32 + 32; // 64 B (eph_pk + wrapped_secret)

// Exact fixed wire sizes
pub const CATCHUP_REQ_LEN: usize = 90; // 4+2+1+1+2+16+64 (Ed25519)
pub const CATCHUP_REQ_PQFULL_LEN: usize = 90 + MLDSA44_SIG_BYTES; // 2,510 B (11 x <=250 B chunks)
pub const CATCHUP_RESP_PQ_LEN: usize = 950; // 12+2+32+8+832+64 (exact 4 x <=250 B chunks!)
pub const CATCHUP_RESP_PQFULL_LEN: usize = 950 + MLDSA44_SIG_BYTES; // 3,370 B (15 x <=250 B chunks)
pub const CATCHUP_RESP_CL_LEN: usize = 182; // 12+2+32+8+64+64 (1 frame!)
pub const EVICTED_NACK_LEN: usize = 16; // 4+2+1+1+2+2+4
pub const GROUP_SEC_HEADER_LEN: usize = 14; // group_id(2)+epoch(2)+anchor_delta_cipher(1)+sender_leaf(1)+counter(8)

pub const FLAG_HARD_EVICT: u8 = 0x01;
pub const FLAG_PQ_HYBRID: u8 = 0x02;
pub const FLAG_PQ_SIG: u8 = 0x04;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SwMlsMode {
    PqHybrid = 1,
    Classical = 2,
    PqFull = 3,
}

impl SwMlsMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PqHybrid),
            2 => Some(Self::Classical),
            3 => Some(Self::PqFull),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Result<Self, CryptoError> {
        match s.to_ascii_lowercase().as_str() {
            "pq" | "pq-hybrid" | "hybrid" | "ml-kem-512" | "mlkem" => Ok(Self::PqHybrid),
            "classical" | "x25519" | "ed25519" => Ok(Self::Classical),
            "pq-full" | "full-pq" | "mldsa" | "ml-dsa-44" | "pq-sig" => Ok(Self::PqFull),
            _ => Err(CryptoError::HandshakeFailed(format!(
                "Unsupported SW-MLS mode '{}'; expected pq-hybrid, pq-full, or classical",
                s
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PqHybrid => "pq-hybrid",
            Self::Classical => "classical",
            Self::PqFull => "pq-full",
        }
    }

    pub fn uses_pq_kem(self) -> bool {
        matches!(self, Self::PqHybrid | Self::PqFull)
    }

    pub fn uses_pq_sig(self) -> bool {
        matches!(self, Self::PqFull)
    }

    pub fn ct_len(self) -> usize {
        if self.uses_pq_kem() {
            HYBRID_CT_LEN
        } else {
            CLASSICAL_CT_LEN
        }
    }

    pub fn ek_len(self) -> usize {
        if self.uses_pq_kem() {
            MLKEM512_EK_BYTES
        } else {
            0
        }
    }

    pub fn sig_len(self) -> usize {
        if self.uses_pq_sig() {
            64 + MLDSA44_SIG_BYTES
        } else {
            64
        }
    }

    pub fn pk_sig_len(self) -> usize {
        if self.uses_pq_sig() {
            MLDSA44_PK_BYTES
        } else {
            0
        }
    }

    pub fn catchup_req_len(self) -> usize {
        if self.uses_pq_sig() {
            CATCHUP_REQ_PQFULL_LEN
        } else {
            CATCHUP_REQ_LEN
        }
    }

    pub fn catchup_resp_len(self) -> usize {
        match self {
            Self::PqHybrid => CATCHUP_RESP_PQ_LEN,
            Self::Classical => CATCHUP_RESP_CL_LEN,
            Self::PqFull => CATCHUP_RESP_PQFULL_LEN,
        }
    }
}

/// Deterministic 32-byte ML-DSA-44 seed derived from a leaf's 32-byte Ed25519 identity seed.
pub fn derive_mldsa_seed(ed25519_seed: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SWMLS-MLDSA44-SEED");
    h.update(ed25519_seed);
    let dig = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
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
// RFC 9420 §7 LEFT-BALANCED BINARY RATCHET TREE INDEXING (N in {2, 4, 8, 16})
// ============================================================================

pub fn node_count(num_leaves: usize) -> usize {
    assert!(matches!(num_leaves, 2 | 4 | 8 | 16));
    2 * num_leaves - 1
}

pub fn tree_depth(num_leaves: usize) -> usize {
    match num_leaves {
        2 => 1,
        4 => 2,
        8 => 3,
        16 => 4,
        _ => panic!("num_leaves must be 2, 4, 8, or 16"),
    }
}

pub fn root_node(num_leaves: usize) -> usize {
    num_leaves - 1
}

pub fn node_level(x: usize) -> usize {
    x.trailing_ones() as usize
}

pub fn is_leaf(x: usize) -> bool {
    (x & 1) == 0
}

pub fn leaf_to_node(leaf_idx: usize) -> usize {
    2 * leaf_idx
}

pub fn left_child(x: usize) -> usize {
    let k = node_level(x);
    assert!(k > 0);
    x - (1usize << (k - 1))
}

pub fn right_child(x: usize) -> usize {
    let k = node_level(x);
    assert!(k > 0);
    x + (1usize << (k - 1))
}

pub fn parent_node(x: usize, num_leaves: usize) -> usize {
    let r = root_node(num_leaves);
    assert!(x != r);
    let k = node_level(x);
    let b = (x >> (k + 1)) & 1;
    if b == 1 {
        (x | (1usize << k)) & !(1usize << (k + 1))
    } else {
        x | (1usize << k)
    }
}

pub fn sibling_node(x: usize, num_leaves: usize) -> usize {
    let p = parent_node(x, num_leaves);
    if x < p {
        right_child(p)
    } else {
        left_child(p)
    }
}

/// Direct path of leaf `leaf_idx` (from immediate parent up to root, length = depth).
pub fn direct_path(leaf_idx: usize, num_leaves: usize) -> Vec<usize> {
    let r = root_node(num_leaves);
    let mut cur = leaf_to_node(leaf_idx);
    let mut path = Vec::with_capacity(MAX_DEPTH);
    while cur != r {
        cur = parent_node(cur, num_leaves);
        path.push(cur);
    }
    path
}

/// Copath of leaf `leaf_idx` (siblings of `[leaf, parent, ..., child_of_root]`, length = depth).
pub fn copath(leaf_idx: usize, num_leaves: usize) -> Vec<usize> {
    let r = root_node(num_leaves);
    let mut cur = leaf_to_node(leaf_idx);
    let mut cp = Vec::with_capacity(MAX_DEPTH);
    while cur != r {
        cp.push(sibling_node(cur, num_leaves));
        cur = parent_node(cur, num_leaves);
    }
    cp
}

// ============================================================================
// HKDF-SHA256 & DETERMINISTIC SEED -> HYBRID (X25519 + ML-KEM-512) DERIVATION
// ============================================================================

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt).expect("HMAC key");
    mac.update(ikm);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk).expect("HMAC key");
        if !prev.is_empty() {
            mac.update(&prev);
        }
        mac.update(info);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        prev = block.to_vec();
        counter = counter.wrapping_add(1);
    }
    out
}

pub fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let v = hkdf_expand(prk, info, 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    out
}

#[derive(Clone)]
pub struct NodePublicKeys {
    pub active: bool,
    pub x25519_pk: [u8; 32],
    pub mlkem_ek: Vec<u8>, // 800 B if active && uses_pq_kem, else empty
    pub ed25519_pk: [u8; 32], // populated for leaf nodes (even indices)
    pub mldsa_pk: Vec<u8>, // 1,312 B for leaf nodes when uses_pq_sig, else empty
}

impl NodePublicKeys {
    pub fn blank() -> Self {
        Self {
            active: false,
            x25519_pk: [0u8; 32],
            mlkem_ek: Vec::new(),
            ed25519_pk: [0u8; 32],
            mldsa_pk: Vec::new(),
        }
    }
}

pub fn derive_node_keys(
    node_seed: &[u8; 32],
    mode: SwMlsMode,
) -> ([u8; 32], [u8; 32], Option<MlKemKeypair>) {
    let mut x_sk = hkdf_expand_32(node_seed, b"SWMLS-X25519-SK");
    let x_secret = X25519StaticSecret::from(x_sk);
    let x_pk = X25519PublicKey::from(&x_secret).to_bytes();
    let mlkem = if mode.uses_pq_kem() {
        let mut seed64 = [0u8; 64];
        let d = hkdf_expand_32(node_seed, b"SWMLS-MLKEM-D");
        let z = hkdf_expand_32(node_seed, b"SWMLS-MLKEM-Z");
        seed64[0..32].copy_from_slice(&d);
        seed64[32..64].copy_from_slice(&z);
        let kp = MlKemKeypair::from_seed(&seed64);
        seed64.zeroize();
        Some(kp)
    } else {
        None
    };
    let out_sk = x_sk;
    x_sk.zeroize();
    (out_sk, x_pk, mlkem)
}

fn compute_wrap_key(
    mode: SwMlsMode,
    group_id: u16,
    target_node: u8,
    eph_pk: &[u8; 32],
    ss_x25519: &[u8; 32],
    ss_pq: Option<&[u8; 32]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"SWMLS-WRAP");
    h.update([mode as u8]);
    h.update(group_id.to_be_bytes());
    h.update([target_node]);
    h.update(eph_pk);
    h.update(ss_x25519);
    if let Some(pq) = ss_pq {
        h.update(pq);
    }
    let dig = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&dig);
    out
}

pub fn hybrid_seal_secret(
    mode: SwMlsMode,
    group_id: u16,
    target_node: u8,
    target_x_pk: &[u8; 32],
    target_mlkem_ek: Option<&[u8]>,
    secret: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let mut eph_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut eph_bytes);
    let eph_sk = X25519StaticSecret::from(eph_bytes);
    eph_bytes.zeroize();
    let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();
    let ss_x = eph_sk
        .diffie_hellman(&X25519PublicKey::from(*target_x_pk))
        .to_bytes();
    if ss_x.ct_eq(&[0u8; 32]).unwrap_u8() == 1 {
        return Err(CryptoError::HandshakeFailed(
            "Non-contributory X25519 target key".into(),
        ));
    }

    let mut out = Vec::with_capacity(mode.ct_len());
    out.extend_from_slice(&eph_pk);
    let wrap_key = if mode.uses_pq_kem() {
        let ek_bytes = target_mlkem_ek
            .ok_or_else(|| CryptoError::HandshakeFailed("Missing ML-KEM ek".into()))?;
        let ek = MlKemEncapsulationKey::from_bytes(ek_bytes)
            .ok_or_else(|| CryptoError::HandshakeFailed("Invalid ML-KEM ek bytes".into()))?;
        let (ct, mut ss_pq) = ek.encapsulate(&mut OsRng);
        out.extend_from_slice(&ct);
        let wk = compute_wrap_key(mode, group_id, target_node, &eph_pk, &ss_x, Some(&ss_pq));
        ss_pq.zeroize();
        wk
    } else {
        compute_wrap_key(mode, group_id, target_node, &eph_pk, &ss_x, None)
    };

    let mut wrapped = [0u8; 32];
    for i in 0..32 {
        wrapped[i] = secret[i] ^ wrap_key[i];
    }
    out.extend_from_slice(&wrapped);
    Ok(out)
}

pub fn hybrid_unseal_secret(
    mode: SwMlsMode,
    group_id: u16,
    target_node: u8,
    node_seed: &[u8; 32],
    ct_bytes: &[u8],
) -> Result<[u8; 32], CryptoError> {
    if ct_bytes.len() != mode.ct_len() {
        return Err(CryptoError::HandshakeFailed("Invalid ciphertext length".into()));
    }
    let (mut x_sk_bytes, _, mlkem_opt) = derive_node_keys(node_seed, mode);
    let x_sk = X25519StaticSecret::from(x_sk_bytes);
    x_sk_bytes.zeroize();

    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&ct_bytes[0..32]);
    let mut ss_x = x_sk
        .diffie_hellman(&X25519PublicKey::from(eph_pk))
        .to_bytes();
    if ss_x.ct_eq(&[0u8; 32]).unwrap_u8() == 1 {
        return Err(CryptoError::HandshakeFailed(
            "Non-contributory X25519 ephemeral key".into(),
        ));
    }

    let (wrap_key, wrapped_slice) = if mode.uses_pq_kem() {
        let kp = mlkem_opt.expect("ML-KEM keypair");
        let mut mlkem_ct = [0u8; MLKEM512_CT_BYTES];
        mlkem_ct.copy_from_slice(&ct_bytes[32..32 + MLKEM512_CT_BYTES]);
        let mut ss_pq = kp.decapsulate(&mlkem_ct);
        let wk = compute_wrap_key(mode, group_id, target_node, &eph_pk, &ss_x, Some(&ss_pq));
        ss_pq.zeroize();
        (wk, &ct_bytes[32 + MLKEM512_CT_BYTES..])
    } else {
        let wk = compute_wrap_key(mode, group_id, target_node, &eph_pk, &ss_x, None);
        (wk, &ct_bytes[32..])
    };
    ss_x.zeroize();

    let mut secret = [0u8; 32];
    for i in 0..32 {
        secret[i] = wrapped_slice[i] ^ wrap_key[i];
    }
    Ok(secret)
}

// ============================================================================
// PUBLIC RATCHET TREE & RFC 9420 RESOLUTION / MERKLE TREE_HASH
// ============================================================================

#[derive(Clone)]
pub struct RatchetTree {
    pub num_leaves: usize,
    pub mode: SwMlsMode,
    pub nodes: Vec<NodePublicKeys>, // length = 2*num_leaves - 1
}

impl RatchetTree {
    pub fn new(num_leaves: usize, mode: SwMlsMode) -> Self {
        let n = node_count(num_leaves);
        Self {
            num_leaves,
            mode,
            nodes: vec![NodePublicKeys::blank(); n],
        }
    }

    /// RFC 9420 §7.1 Resolution: non-blank node returns `[x]`, blank leaf returns `[]`,
    /// blank parent recursively resolves left and right subtrees.
    pub fn resolve(&self, x: usize) -> Vec<usize> {
        if self.nodes[x].active {
            vec![x]
        } else if is_leaf(x) {
            Vec::new()
        } else {
            let mut out = self.resolve(left_child(x));
            out.extend(self.resolve(right_child(x)));
            out
        }
    }

    /// Blank leaf `evicted_leaf` and every ancestor along its direct path.
    pub fn blank_leaf_and_path(&mut self, evicted_leaf: usize) {
        let leaf_node = leaf_to_node(evicted_leaf);
        self.nodes[leaf_node].active = false;
        self.nodes[leaf_node].x25519_pk = [0u8; 32];
        self.nodes[leaf_node].mlkem_ek.clear();
        for p in direct_path(evicted_leaf, self.num_leaves) {
            self.nodes[p].active = false;
            self.nodes[p].x25519_pk = [0u8; 32];
            self.nodes[p].mlkem_ek.clear();
        }
    }

    pub fn node_hash(&self, x: usize) -> [u8; 32] {
        let node = &self.nodes[x];
        let mut h = Sha256::new();
        if is_leaf(x) {
            h.update(b"SWMLS-LEAF");
            h.update([x as u8, u8::from(node.active)]);
            h.update(node.ed25519_pk);
            if self.mode.uses_pq_sig() {
                h.update(&node.mldsa_pk);
            }
            h.update(node.x25519_pk);
            if node.active && self.mode.uses_pq_kem() {
                h.update(&node.mlkem_ek);
            }
        } else {
            let lh = self.node_hash(left_child(x));
            let rh = self.node_hash(right_child(x));
            h.update(b"SWMLS-PARENT");
            h.update([x as u8, u8::from(node.active)]);
            if node.active {
                h.update(node.x25519_pk);
                if self.mode.uses_pq_kem() {
                    h.update(&node.mlkem_ek);
                }
            }
            h.update(lh);
            h.update(rh);
        }
        let dig = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&dig);
        out
    }

    pub fn tree_hash(&self) -> [u8; 32] {
        self.node_hash(root_node(self.num_leaves))
    }

    /// Approximate public tree RAM footprint on an embedded MCU (bytes).
    pub fn public_ram_bytes(&self) -> usize {
        let n = node_count(self.num_leaves);
        let per_node = 1 + 32 + self.mode.ek_len();
        n * per_node + self.num_leaves * (32 + self.mode.pk_sig_len())
    }
}

// ============================================================================
// SLIDING-WINDOW KEY SCHEDULE & EPOCH RING BUFFER (W = 3)
// ============================================================================

#[derive(Clone)]
pub struct EpochKeySlot {
    pub valid: bool,
    pub epoch: u16,
    pub anchor_epoch: u16,
    pub data_key: [u8; 32],
    pub epoch_salt: [u8; 3],
    pub sender_replay: Vec<AntiReplayFilter>,
}

impl EpochKeySlot {
    pub fn empty() -> Self {
        Self {
            valid: false,
            epoch: 0,
            anchor_epoch: 0,
            data_key: [0u8; 32],
            epoch_salt: [0u8; 3],
            sender_replay: (0..MAX_LEAVES).map(|_| AntiReplayFilter::new()).collect(),
        }
    }

    pub fn wipe(&mut self) {
        self.valid = false;
        self.epoch = 0;
        self.anchor_epoch = 0;
        self.data_key.zeroize();
        self.epoch_salt.zeroize();
        for f in &mut self.sender_replay {
            *f = AntiReplayFilter::new();
        }
    }
}

pub fn derive_anchor_epoch_keys(
    group_id: u16,
    epoch: u16,
    anchor_epoch: u16,
    tree_hash: &[u8; 32],
    prev_init_secret: &[u8; 32],
    commit_secret: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 3], [u8; 8]) {
    let mut joiner = hkdf_extract(prev_init_secret, commit_secret);
    let mut info = Vec::with_capacity(11 + 38);
    info.extend_from_slice(b"SWMLS-EPOCH");
    info.extend_from_slice(&group_id.to_be_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&anchor_epoch.to_be_bytes());
    info.extend_from_slice(tree_hash);
    let epoch_secret = hkdf_expand_32(&joiner, &info);
    joiner.zeroize();

    let (next_init, data_key, salt, confirm) = expand_from_epoch_secret(&epoch_secret);
    (epoch_secret, next_init, data_key, salt, confirm)
}

pub fn expand_from_epoch_secret(
    epoch_secret: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 3], [u8; 8]) {
    let next_init = hkdf_expand_32(epoch_secret, b"SWMLS-INIT");
    let data_key = hkdf_expand_32(epoch_secret, b"SWMLS-DATA");
    let salt_v = hkdf_expand(epoch_secret, b"SWMLS-SALT", 3);
    let conf_v = hkdf_expand(epoch_secret, b"SWMLS-CONFIRM", 8);
    let mut salt = [0u8; 3];
    salt.copy_from_slice(&salt_v);
    let mut confirm = [0u8; 8];
    confirm.copy_from_slice(&conf_v);
    (next_init, data_key, salt, confirm)
}

pub fn derive_soft_ratchet_key(
    group_id: u16,
    next_epoch: u16,
    anchor_epoch: u16,
    prev_data_key: &[u8; 32],
) -> ([u8; 32], [u8; 3]) {
    let mut info = Vec::with_capacity(15 + 6);
    info.extend_from_slice(b"SWMLS-SOFT-DATA");
    info.extend_from_slice(&group_id.to_be_bytes());
    info.extend_from_slice(&next_epoch.to_be_bytes());
    info.extend_from_slice(&anchor_epoch.to_be_bytes());
    let next_key = hkdf_expand_32(prev_data_key, &info);
    let salt_v = hkdf_expand(&next_key, b"SWMLS-SALT", 3);
    let mut salt = [0u8; 3];
    salt.copy_from_slice(&salt_v);
    (next_key, salt)
}

pub fn sender_nonce_salt(epoch_salt: &[u8; 3], sender_leaf: u8) -> u32 {
    ((epoch_salt[0] as u32) << 24)
        | ((epoch_salt[1] as u32) << 16)
        | ((epoch_salt[2] as u32) << 8)
        | (sender_leaf as u32)
}

// ============================================================================
// SW-MLS GROUP MEMBER (LEAF / LEADER) STATE MACHINE
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupDecryptStatus {
    Ok {
        sender_leaf: u8,
        epoch: u16,
        anchor_epoch: u16,
        soft_ratcheted: bool,
        sysid: u8,
        compid: u8,
        counter: u64,
        msgid: u32,
        payload: Vec<u8>,
    },
    /// Healthy lagging leaf saw a newer Anchor Epoch within `W`: must send `SWM4` Catch-Up.
    NeedsCatchUp {
        pkt_epoch: u16,
        pkt_anchor: u16,
    },
    /// Packet is > W epochs old or > W epochs ahead (expired / OUT GROUP).
    OutOfWindow {
        pkt_epoch: u16,
        local_epoch: u16,
    },
    /// Cryptographic tag failure, replay, or malformed frame.
    Rejected(&'static str),
}

/// Pre-provisioned mission-briefing roster entry for deterministic swarm initialization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmRosterMember {
    pub leaf_idx: u8,
    pub ed25519_pk_hex: String,
    pub initial_leaf_seed_hex: String, // public-derived in roster for host; device only gets its own private seeds
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SwarmProvisioningConfig {
    pub group_id: u16,
    pub num_leaves: u8,
    pub window_w: u8,
    pub mode: String,
    pub cipher: String,
    pub esp32_leaf_idx: u8,
    pub initial_group_secret_hex: String,
    pub leader_ed25519_seed_hex: String,
    pub member_ed25519_seeds_hex: Vec<String>,
    pub member_leaf_seeds_hex: Vec<String>,
}

/// Complete SW-MLS member state (used by Rust Coordinator/Leader and simulated peer UAVs).
pub struct SwMlsMember {
    pub group_id: u16,
    pub leaf_idx: usize,
    pub leader_leaf: usize,
    pub mode: SwMlsMode,
    pub cipher: CipherSuite,
    pub window_w: u8,
    pub epoch: u16,
    pub anchor_epoch: u16,
    pub evicted_mask: u16,
    pub tree: RatchetTree,

    ed25519_sk: SigningKey,
    mldsa_sk: Option<MlDsaSigningKey>,
    /// Private node seeds along direct path: index 0 = leaf, 1..D-1 = internal ancestors.
    /// Zero idle plaintext ML-KEM dk is stored.
    path_seeds: [Option<[u8; 32]>; MAX_DEPTH],
    init_secret: [u8; 32],
    /// Current Anchor Epoch's `epoch_secret` (retained by Leader for targeted `SWM5` catch-up).
    current_anchor_epoch_secret: [u8; 32],
    /// Sliding-window ring buffer of `W = 3` active traffic keys.
    ring: [EpochKeySlot; MAX_WINDOW_W],
    tx_counter: u64,
    tx_seq: u8,
    pending_catchup_nonce: Option<[u8; 16]>,
}

impl SwMlsMember {
    /// Initialize a mission-briefed swarm member deterministically from roster leaf seeds & Ed25519 keys.
    /// For `SwMlsMode::PqFull`, pass `all_mldsa_pks` via `new_from_mission_roster_full`.
    pub fn new_from_mission_roster(
        group_id: u16,
        num_leaves: usize,
        leaf_idx: usize,
        leader_leaf: usize,
        mode: SwMlsMode,
        cipher: CipherSuite,
        window_w: u8,
        my_ed25519_seed: [u8; 32],
        my_leaf_seed: [u8; 32],
        all_ed25519_pks: &[[u8; 32]],
        all_leaf_x25519_pks: &[[u8; 32]],
        all_leaf_mlkem_eks: &[Vec<u8>],
        initial_commit_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        Self::new_from_mission_roster_full(
            group_id,
            num_leaves,
            leaf_idx,
            leader_leaf,
            mode,
            cipher,
            window_w,
            my_ed25519_seed,
            my_leaf_seed,
            all_ed25519_pks,
            all_leaf_x25519_pks,
            all_leaf_mlkem_eks,
            None,
            initial_commit_secret,
        )
    }

    pub fn new_from_mission_roster_full(
        group_id: u16,
        num_leaves: usize,
        leaf_idx: usize,
        leader_leaf: usize,
        mode: SwMlsMode,
        cipher: CipherSuite,
        window_w: u8,
        my_ed25519_seed: [u8; 32],
        my_leaf_seed: [u8; 32],
        all_ed25519_pks: &[[u8; 32]],
        all_leaf_x25519_pks: &[[u8; 32]],
        all_leaf_mlkem_eks: &[Vec<u8>],
        all_leaf_mldsa_pks: Option<&[Vec<u8>]>,
        initial_commit_secret: &[u8; 32],
    ) -> Result<Self, CryptoError> {
        if !matches!(num_leaves, 2 | 4 | 8 | 16) || leaf_idx >= num_leaves {
            return Err(CryptoError::HandshakeFailed("Invalid swarm size or leaf_idx".into()));
        }
        if window_w == 0 || (window_w as usize) > MAX_WINDOW_W {
            return Err(CryptoError::HandshakeFailed("window_w must be 1..=3".into()));
        }
        if mode.uses_pq_sig() && all_leaf_mldsa_pks.map(|p| p.len()).unwrap_or(0) < num_leaves {
            return Err(CryptoError::HandshakeFailed(
                "Missing ML-DSA-44 public keys for PQ-Full mode".into(),
            ));
        }

        let mut tree = RatchetTree::new(num_leaves, mode);
        for i in 0..num_leaves {
            let n = leaf_to_node(i);
            tree.nodes[n] = NodePublicKeys {
                active: true,
                x25519_pk: all_leaf_x25519_pks[i],
                mlkem_ek: if mode.uses_pq_kem() {
                    all_leaf_mlkem_eks[i].clone()
                } else {
                    Vec::new()
                },
                ed25519_pk: all_ed25519_pks[i],
                mldsa_pk: if mode.uses_pq_sig() {
                    all_leaf_mldsa_pks.unwrap()[i].clone()
                } else {
                    Vec::new()
                },
            };
        }

        // Populate balanced internal parent nodes (odd indices) deterministically at mission
        // pre-flight briefing so TreeKEM achieves optimal O(log N) copath resolution from Epoch 0.
        // Each UAV only seals its own direct-path ancestor seeds (Arenas 5..7 on ESP32).
        let d = tree_depth(num_leaves);
        let my_dp = direct_path(leaf_idx, num_leaves);
        let mut path_seeds = [None; MAX_DEPTH];
        path_seeds[0] = Some(my_leaf_seed);

        let total_nodes = node_count(num_leaves);
        for p in (1..total_nodes).step_by(2) {
            let mut info = Vec::with_capacity(16);
            info.extend_from_slice(b"SWMLS-INIT-NODE");
            info.push(p as u8);
            let p_seed = hkdf_expand_32(initial_commit_secret, &info);
            let (_, xpk, mlkp) = derive_node_keys(&p_seed, mode);
            tree.nodes[p] = NodePublicKeys {
                active: true,
                x25519_pk: xpk,
                mlkem_ek: mlkp
                    .map(|k| k.encapsulation_key().as_bytes().to_vec())
                    .unwrap_or_default(),
                ed25519_pk: [0u8; 32],
                mldsa_pk: Vec::new(),
            };
            // Seal only ancestors strictly below root on this leaf's direct path
            if let Some(dp_pos) = my_dp[..d.saturating_sub(1)].iter().position(|&x| x == p) {
                path_seeds[dp_pos + 1] = Some(p_seed);
            }
        }

        let tree_hash = tree.tree_hash();
        let zero_init = [0u8; 32];
        let (epoch_secret, next_init, data_key, salt, _) =
            derive_anchor_epoch_keys(group_id, 0, 0, &tree_hash, &zero_init, initial_commit_secret);

        let mut ring = [
            EpochKeySlot::empty(),
            EpochKeySlot::empty(),
            EpochKeySlot::empty(),
        ];
        ring[0].valid = true;
        ring[0].epoch = 0;
        ring[0].anchor_epoch = 0;
        ring[0].data_key = data_key;
        ring[0].epoch_salt = salt;

        let mldsa_sk = if mode.uses_pq_sig() {
            let mseed = derive_mldsa_seed(&my_ed25519_seed);
            Some(MlDsaSigningKey::from_seed(&mseed))
        } else {
            None
        };

        Ok(Self {
            group_id,
            leaf_idx,
            leader_leaf,
            mode,
            cipher,
            window_w,
            epoch: 0,
            anchor_epoch: 0,
            evicted_mask: 0,
            tree,
            ed25519_sk: SigningKey::from_bytes(&my_ed25519_seed),
            mldsa_sk,
            path_seeds,
            init_secret: next_init,
            current_anchor_epoch_secret: epoch_secret,
            ring,
            tx_counter: 0,
            tx_seq: 0,
            pending_catchup_nonce: None,
        })
    }

    pub fn is_evicted(&self, leaf: usize) -> bool {
        (self.evicted_mask & (1u16 << leaf)) != 0
    }

    pub fn active_epochs(&self) -> Vec<u16> {
        let mut out: Vec<u16> = self
            .ring
            .iter()
            .filter(|s| s.valid)
            .map(|s| s.epoch)
            .collect();
        out.sort_unstable();
        out
    }

    fn slot_for_epoch(&self, ep: u16) -> Option<&EpochKeySlot> {
        let slot = &self.ring[(ep as usize) % MAX_WINDOW_W];
        if slot.valid && slot.epoch == ep {
            Some(slot)
        } else {
            None
        }
    }

    fn slot_for_epoch_mut(&mut self, ep: u16) -> Option<&mut EpochKeySlot> {
        let slot = &mut self.ring[(ep as usize) % MAX_WINDOW_W];
        if slot.valid && slot.epoch == ep {
            Some(slot)
        } else {
            None
        }
    }

    fn prune_expired_slots(&mut self) {
        let min_keep = self.epoch.saturating_sub((self.window_w - 1) as u16);
        for slot in &mut self.ring {
            if slot.valid && slot.epoch < min_keep {
                slot.wipe();
            }
        }
    }

    fn install_epoch_key(&mut self, ep: u16, anchor: u16, data_key: [u8; 32], salt: [u8; 3]) {
        let idx = (ep as usize) % MAX_WINDOW_W;
        self.ring[idx].wipe();
        self.ring[idx].valid = true;
        self.ring[idx].epoch = ep;
        self.ring[idx].anchor_epoch = anchor;
        self.ring[idx].data_key = data_key;
        self.ring[idx].epoch_salt = salt;
        if ep > self.epoch {
            self.epoch = ep;
            self.tx_counter = 0;
        }
        self.prune_expired_slots();
    }

    /// Advance 1 soft epoch (`epoch -> epoch + 1`) within the current anchor window (`epoch + 1 - anchor < W`).
    /// Zero network control packets required; lagging peers catch up in 0 RTT via one-way HKDF!
    pub fn advance_soft_epoch(&mut self) -> Result<u16, CryptoError> {
        let next_ep = self.epoch.checked_add(1).ok_or_else(|| {
            CryptoError::HandshakeFailed("Epoch overflow".into())
        })?;
        if next_ep - self.anchor_epoch >= self.window_w as u16 {
            return Err(CryptoError::HandshakeFailed(
                "Anchor window exhausted; must execute PQ-TreeKEM Anchor Commit".into(),
            ));
        }
        let cur_key = self
            .slot_for_epoch(self.epoch)
            .ok_or_else(|| CryptoError::HandshakeFailed("Missing current epoch key".into()))?
            .data_key;
        let (next_key, next_salt) =
            derive_soft_ratchet_key(self.group_id, next_ep, self.anchor_epoch, &cur_key);
        self.install_epoch_key(next_ep, self.anchor_epoch, next_key, next_salt);
        Ok(next_ep)
    }

    /// Soft-advance locally from `self.epoch` up to `target_epoch` (when `pkt_anchor == self.anchor_epoch`
    /// and `target_epoch - self.anchor_epoch < W`). Retains prior epochs within `W` in the ring!
    pub fn soft_ratchet_to(&mut self, target_epoch: u16, pkt_anchor: u16) -> Result<(), CryptoError> {
        if pkt_anchor != self.anchor_epoch || target_epoch <= self.epoch {
            return Err(CryptoError::HandshakeFailed("Invalid soft ratchet target".into()));
        }
        if target_epoch - self.anchor_epoch >= self.window_w as u16 {
            return Err(CryptoError::HandshakeFailed("Target exceeds anchor window W".into()));
        }
        while self.epoch < target_epoch {
            self.advance_soft_epoch()?;
        }
        Ok(())
    }

    /// Create a genuine RFC 9420 PQ-TreeKEM Commit (`SWM2`):
    /// - If `evict_leaf = None`: periodic `ANCHOR_COMMIT` (advances anchor boundary, evicts stale `> W` peers).
    /// - If `evict_leaf = Some(k)`: immediate `HARD_EVICT` (blanks leaf `k` + direct path, 0-epoch PCS!).
    pub fn create_commit(&mut self, evict_leaf: Option<usize>) -> Result<Vec<u8>, CryptoError> {
        if let Some(k) = evict_leaf {
            if k >= self.tree.num_leaves || k == self.leaf_idx {
                return Err(CryptoError::HandshakeFailed("Invalid evicted leaf".into()));
            }
            self.tree.blank_leaf_and_path(k);
            self.evicted_mask |= 1u16 << k;
        }

        let d = tree_depth(self.tree.num_leaves);
        let dpath = direct_path(self.leaf_idx, self.tree.num_leaves);
        let cpath = copath(self.leaf_idx, self.tree.num_leaves);

        // 1. Fresh leaf seed for committer
        let mut new_leaf_seed = [0u8; 32];
        OsRng.fill_bytes(&mut new_leaf_seed);
        let (_, new_leaf_xpk, new_leaf_mlkem) = derive_node_keys(&new_leaf_seed, self.mode);
        let my_leaf_node = leaf_to_node(self.leaf_idx);
        self.tree.nodes[my_leaf_node].active = true;
        self.tree.nodes[my_leaf_node].x25519_pk = new_leaf_xpk;
        self.tree.nodes[my_leaf_node].mlkem_ek = new_leaf_mlkem
            .as_ref()
            .map(|k| k.encapsulation_key().as_bytes().to_vec())
            .unwrap_or_default();
        self.path_seeds[0] = Some(new_leaf_seed);

        // 2. Derive path_secret[0..d-1] along direct_path & encrypt to resolve(copath[i])
        let mut path_secrets = vec![[0u8; 32]; d];
        path_secrets[0] = hkdf_expand_32(&new_leaf_seed, b"SWMLS-PATH");
        for i in 1..d {
            path_secrets[i] = hkdf_expand_32(&path_secrets[i - 1], b"SWMLS-PATH");
        }
        let commit_secret = hkdf_expand_32(&path_secrets[d - 1], b"SWMLS-COMMIT-SECRET");

        // Update direct_path public keys and committer's vaulted ancestor seeds (levels 1..d-1)
        let mut updated_nodes: Vec<(u8, [u8; 32], Vec<u8>)> = Vec::with_capacity(d + 1);
        updated_nodes.push((
            my_leaf_node as u8,
            new_leaf_xpk,
            self.tree.nodes[my_leaf_node].mlkem_ek.clone(),
        ));

        let mut ciphertexts: Vec<(u8, u8, Vec<u8>)> = Vec::new(); // (target_node, path_idx, ct)
        for i in 0..d {
            let p_node = dpath[i];
            let node_seed = hkdf_expand_32(&path_secrets[i], b"SWMLS-NODE");
            let (_, xpk, mlkem_kp) = derive_node_keys(&node_seed, self.mode);
            let ek = mlkem_kp
                .as_ref()
                .map(|k| k.encapsulation_key().as_bytes().to_vec())
                .unwrap_or_default();
            self.tree.nodes[p_node].active = true;
            self.tree.nodes[p_node].x25519_pk = xpk;
            self.tree.nodes[p_node].mlkem_ek = ek.clone();
            updated_nodes.push((p_node as u8, xpk, ek));

            // Save private seed for internal levels 1..d-1 (not root)
            if i + 1 < d {
                self.path_seeds[i + 1] = Some(node_seed);
            }

            // Encrypt path_secrets[i] to every active node in resolve(copath[i])
            let resolved = self.tree.resolve(cpath[i]);
            for target in resolved {
                let tnode = &self.tree.nodes[target];
                let ct = hybrid_seal_secret(
                    self.mode,
                    self.group_id,
                    target as u8,
                    &tnode.x25519_pk,
                    if self.mode.uses_pq_kem() {
                        Some(&tnode.mlkem_ek)
                    } else {
                        None
                    },
                    &path_secrets[i],
                )?;
                ciphertexts.push((target as u8, i as u8, ct));
            }
        }

        let new_epoch = self.epoch.wrapping_add(1);
        let new_anchor = new_epoch;
        let tree_hash = self.tree.tree_hash();
        let (epoch_secret, next_init, data_key, salt, _) = derive_anchor_epoch_keys(
            self.group_id,
            new_epoch,
            new_anchor,
            &tree_hash,
            &self.init_secret,
            &commit_secret,
        );

        // Serialize SWM2 Commit
        let mut flags = 0u8;
        if evict_leaf.is_some() {
            flags |= FLAG_HARD_EVICT;
        }
        if self.mode.uses_pq_kem() {
            flags |= FLAG_PQ_HYBRID;
        }
        if self.mode.uses_pq_sig() {
            flags |= FLAG_PQ_SIG;
        }
        let mut buf = Vec::with_capacity(
            64 + updated_nodes.len() * (33 + self.mode.ek_len())
                + ciphertexts.len() * (2 + self.mode.ct_len())
                + self.mode.sig_len(),
        );
        buf.extend_from_slice(MAGIC_COMMIT);
        buf.extend_from_slice(&self.group_id.to_be_bytes());
        buf.extend_from_slice(&new_epoch.to_be_bytes());
        buf.extend_from_slice(&new_anchor.to_be_bytes());
        buf.push(self.leaf_idx as u8);
        buf.push(flags);
        buf.push(evict_leaf.map(|k| k as u8).unwrap_or(0xFF));
        buf.extend_from_slice(&self.evicted_mask.to_be_bytes());
        buf.push(updated_nodes.len() as u8);
        buf.push(ciphertexts.len() as u8);
        buf.extend_from_slice(&tree_hash);

        for (nidx, xpk, ek) in &updated_nodes {
            buf.push(*nidx);
            buf.extend_from_slice(xpk);
            if self.mode.uses_pq_kem() {
                buf.extend_from_slice(ek);
            }
        }
        for (target, pidx, ct) in &ciphertexts {
            buf.push(*target);
            buf.push(*pidx);
            buf.extend_from_slice(ct);
        }

        // Sign SHA-256("SWMLS-COMMIT" || body) with Committer Ed25519 (+ ML-DSA-44 if PqFull)
        let mut h = Sha256::new();
        h.update(b"SWMLS-COMMIT");
        h.update(&buf);
        let digest = h.finalize();
        let sig = self.ed25519_sk.sign(&digest);
        buf.extend_from_slice(&sig.to_bytes());
        if self.mode.uses_pq_sig() {
            let dsa_sig = self
                .mldsa_sk
                .as_ref()
                .expect("ML-DSA signing key")
                .sign(&digest, &mut OsRng);
            buf.extend_from_slice(&dsa_sig);
        }

        // Commit state transition locally
        self.anchor_epoch = new_anchor;
        self.init_secret = next_init;
        self.current_anchor_epoch_secret = epoch_secret;
        self.install_epoch_key(new_epoch, new_anchor, data_key, salt);

        // Hard-evict wipes prior epoch keys if desired? Note: we retain W-1 past keys ONLY
        // when not hard-evicting, or if hard-evicting we wipe prior keys so evicted leaf cannot
        // inject packets under old epochs either!
        if evict_leaf.is_some() {
            for slot in &mut self.ring {
                if slot.valid && slot.epoch < new_epoch {
                    slot.wipe();
                }
            }
        }
        Ok(buf)
    }

    /// Process an incoming `SWM2` Commit from a peer committer.
    pub fn process_commit(&mut self, frame: &[u8]) -> Result<u16, CryptoError> {
        let sig_len = self.mode.sig_len();
        if frame.len() < 49 + sig_len || &frame[0..4] != MAGIC_COMMIT {
            return Err(CryptoError::HandshakeFailed("Malformed SWM2 Commit".into()));
        }
        let body_len = frame.len() - sig_len;
        let body = &frame[..body_len];
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&frame[body_len..body_len + 64]);

        let gid = u16::from_be_bytes([body[4], body[5]]);
        let new_epoch = u16::from_be_bytes([body[6], body[7]]);
        let new_anchor = u16::from_be_bytes([body[8], body[9]]);
        let committer_leaf = body[10] as usize;
        let flags = body[11];
        let evicted_leaf = body[12];
        let evicted_mask = u16::from_be_bytes([body[13], body[14]]);
        let num_updates = body[15] as usize;
        let num_cts = body[16] as usize;
        let mut claimed_tree_hash = [0u8; 32];
        claimed_tree_hash.copy_from_slice(&body[17..49]);

        if gid != self.group_id
            || committer_leaf >= self.tree.num_leaves
            || committer_leaf == self.leaf_idx
            || new_epoch <= self.epoch
            || new_anchor != new_epoch
        {
            return Err(CryptoError::HandshakeFailed("Invalid Commit header".into()));
        }
        let pkt_mode = if (flags & FLAG_PQ_SIG) != 0 && (flags & FLAG_PQ_HYBRID) != 0 {
            SwMlsMode::PqFull
        } else if (flags & FLAG_PQ_HYBRID) != 0 {
            SwMlsMode::PqHybrid
        } else if (flags & FLAG_PQ_SIG) == 0 {
            SwMlsMode::Classical
        } else {
            return Err(CryptoError::HandshakeFailed("Invalid Commit flags".into()));
        };
        if pkt_mode != self.mode {
            return Err(CryptoError::HandshakeFailed("Commit mode mismatch".into()));
        }

        // Verify committer Ed25519 (+ ML-DSA-44 if PqFull) BEFORE touching tree or KeyVault!
        let committer_node = leaf_to_node(committer_leaf);
        if !self.tree.nodes[committer_node].active {
            return Err(CryptoError::HandshakeFailed("Inactive committer".into()));
        }
        let vk = VerifyingKey::from_bytes(&self.tree.nodes[committer_node].ed25519_pk)
            .map_err(|_| CryptoError::HandshakeFailed("Bad committer key".into()))?;
        let mut h = Sha256::new();
        h.update(b"SWMLS-COMMIT");
        h.update(body);
        let digest = h.finalize();
        vk.verify(&digest, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| CryptoError::HandshakeFailed("Commit Ed25519 signature invalid".into()))?;
        if self.mode.uses_pq_sig() {
            let mldsa_vk = MlDsaVerifyingKey::from_bytes(&self.tree.nodes[committer_node].mldsa_pk)
                .ok_or_else(|| CryptoError::HandshakeFailed("Bad committer ML-DSA key".into()))?;
            let mldsa_sig = &frame[body_len + 64..];
            if !mldsa_vk.verify(&digest, mldsa_sig) {
                return Err(CryptoError::HandshakeFailed("Commit ML-DSA-44 signature invalid".into()));
            }
        }

        // Parse updates & ciphertexts
        let mut off = 49usize;
        let upd_stride = 1 + 32 + self.mode.ek_len();
        let ct_stride = 2 + self.mode.ct_len();
        if off + num_updates * upd_stride + num_cts * ct_stride != body_len {
            return Err(CryptoError::HandshakeFailed("Commit length mismatch".into()));
        }

        let mut updates = Vec::with_capacity(num_updates);
        for _ in 0..num_updates {
            let nidx = body[off] as usize;
            let mut xpk = [0u8; 32];
            xpk.copy_from_slice(&body[off + 1..off + 33]);
            let ek = if self.mode.uses_pq_kem() {
                body[off + 33..off + 33 + MLKEM512_EK_BYTES].to_vec()
            } else {
                Vec::new()
            };
            updates.push((nidx, xpk, ek));
            off += upd_stride;
        }

        let mut cts = Vec::with_capacity(num_cts);
        for _ in 0..num_cts {
            let target = body[off] as usize;
            let pidx = body[off + 1] as usize;
            let ct = &body[off + 2..off + 2 + self.mode.ct_len()];
            cts.push((target, pidx, ct));
            off += ct_stride;
        }

        // Reject if we are the evicted leaf!
        if evicted_leaf as usize == self.leaf_idx || (evicted_mask & (1u16 << self.leaf_idx)) != 0 {
            self.wipe_group_state();
            return Err(CryptoError::HandshakeFailed("This leaf was evicted (OUT GROUP)".into()));
        }

        // Find which ciphertext targets one of our own direct-path nodes (level 0=leaf, 1..d-1=ancestors)
        let d = tree_depth(self.tree.num_leaves);
        let mut my_nodes = Vec::with_capacity(d);
        my_nodes.push(leaf_to_node(self.leaf_idx));
        let my_dp = direct_path(self.leaf_idx, self.tree.num_leaves);
        for &p in &my_dp[..d - 1] {
            my_nodes.push(p);
        }

        let mut found: Option<(usize, usize, &[u8])> = None; // (my_level, path_idx, ct)
        for &(target, pidx, ct) in &cts {
            if let Some(lvl) = my_nodes.iter().position(|&n| n == target) {
                if self.path_seeds[lvl].is_some() {
                    found = Some((lvl, pidx, ct));
                    break;
                }
            }
        }
        let (my_lvl, start_pidx, ct) = found.ok_or_else(|| {
            CryptoError::HandshakeFailed("No decryptable copath ciphertext for this leaf".into())
        })?;
        let my_seed = self.path_seeds[my_lvl].unwrap();
        let target_node = my_nodes[my_lvl] as u8;

        // Decapsulate path_secret[start_pidx]
        let mut cur_ps =
            hybrid_unseal_secret(self.mode, self.group_id, target_node, &my_seed, ct)?;

        // Apply blanking + direct path public updates on a clone first to verify tree_hash!
        let mut next_tree = self.tree.clone();
        if evicted_leaf != 0xFF && (evicted_leaf as usize) < next_tree.num_leaves {
            next_tree.blank_leaf_and_path(evicted_leaf as usize);
        }
        for (nidx, xpk, ek) in updates {
            if nidx >= next_tree.nodes.len() {
                return Err(CryptoError::HandshakeFailed("Node index OOB".into()));
            }
            next_tree.nodes[nidx].active = true;
            next_tree.nodes[nidx].x25519_pk = xpk;
            next_tree.nodes[nidx].mlkem_ek = ek;
        }
        let calc_tree_hash = next_tree.tree_hash();
        if calc_tree_hash.ct_eq(&claimed_tree_hash).unwrap_u8() != 1 {
            return Err(CryptoError::HandshakeFailed("Merkle tree_hash mismatch!".into()));
        }

        // Chain path_secret up to root & update our vaulted ancestor seeds above `my_lvl`
        let committer_dp = direct_path(committer_leaf, self.tree.num_leaves);
        let mut next_seeds = self.path_seeds;
        for pidx in start_pidx..d {
            let p_node = committer_dp[pidx];
            if let Some(lvl) = my_nodes.iter().position(|&n| n == p_node) {
                let nseed = hkdf_expand_32(&cur_ps, b"SWMLS-NODE");
                next_seeds[lvl] = Some(nseed);
            }
            if pidx + 1 < d {
                cur_ps = hkdf_expand_32(&cur_ps, b"SWMLS-PATH");
            }
        }
        let commit_secret = hkdf_expand_32(&cur_ps, b"SWMLS-COMMIT-SECRET");

        let (epoch_secret, next_init, data_key, salt, _) = derive_anchor_epoch_keys(
            self.group_id,
            new_epoch,
            new_anchor,
            &calc_tree_hash,
            &self.init_secret,
            &commit_secret,
        );

        // Commit state atomically
        self.tree = next_tree;
        self.path_seeds = next_seeds;
        self.evicted_mask = evicted_mask;
        self.anchor_epoch = new_anchor;
        self.init_secret = next_init;
        self.current_anchor_epoch_secret = epoch_secret;
        self.install_epoch_key(new_epoch, new_anchor, data_key, salt);

        if (flags & FLAG_HARD_EVICT) != 0 {
            for slot in &mut self.ring {
                if slot.valid && slot.epoch < new_epoch {
                    slot.wipe();
                }
            }
        }
        Ok(new_epoch)
    }

    /// Build a `SWM4` Targeted Catch-Up Request (90 B for PqHybrid/Classical; 2,510 B / 11 chunks for PqFull).
    pub fn create_catchup_request(&mut self) -> Vec<u8> {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        self.pending_catchup_nonce = Some(nonce);

        let mut buf = Vec::with_capacity(self.mode.catchup_req_len());
        buf.extend_from_slice(MAGIC_CATCHUP_REQ);
        buf.extend_from_slice(&self.group_id.to_be_bytes());
        buf.push(self.leaf_idx as u8);
        buf.push(self.mode as u8);
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&nonce);

        let mut h = Sha256::new();
        h.update(b"SWMLS-CATCHUP-REQ");
        h.update(&buf);
        let dig = h.finalize();
        let sig = self.ed25519_sk.sign(&dig);
        buf.extend_from_slice(&sig.to_bytes());
        if self.mode.uses_pq_sig() {
            let dsa_sig = self
                .mldsa_sk
                .as_ref()
                .expect("ML-DSA signing key")
                .sign(&dig, &mut OsRng);
            buf.extend_from_slice(&dsa_sig);
        }
        debug_assert_eq!(buf.len(), self.mode.catchup_req_len());
        buf
    }

    /// Leader/Coordinator handles a `SWM4` Catch-Up Request:
    /// - Verifies requester Ed25519 (+ ML-DSA-44 if PqFull) sig.
    /// - Enforces NOT evicted AND `self.epoch - req_epoch <= window_w` (strict sliding window!).
    /// - Returns either `SWM5` (`950 B` = 4 chunks PQ-Hybrid; `3,370 B` = 15 chunks PQ-Full; `182 B` Classical)
    ///   or `SWM6` (`16 B` `EVICTED_NACK` -> `OUT GROUP`).
    pub fn respond_catchup_request(&self, req: &[u8]) -> Result<(bool, Vec<u8>), CryptoError> {
        let expected_req = self.mode.catchup_req_len();
        if req.len() != expected_req || &req[0..4] != MAGIC_CATCHUP_REQ {
            return Err(CryptoError::HandshakeFailed("Malformed SWM4 Catch-Up Req".into()));
        }
        let gid = u16::from_be_bytes([req[4], req[5]]);
        let req_leaf = req[6] as usize;
        let req_mode = SwMlsMode::from_u8(req[7])
            .ok_or_else(|| CryptoError::HandshakeFailed("Invalid mode".into()))?;
        let req_epoch = u16::from_be_bytes([req[8], req[9]]);
        let mut req_nonce = [0u8; 16];
        req_nonce.copy_from_slice(&req[10..26]);
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&req[26..90]);

        if gid != self.group_id || req_leaf >= self.tree.num_leaves || req_mode != self.mode {
            return Err(CryptoError::HandshakeFailed("Catch-up header mismatch".into()));
        }
        let leaf_node = leaf_to_node(req_leaf);
        let vk = VerifyingKey::from_bytes(&self.tree.nodes[leaf_node].ed25519_pk)
            .map_err(|_| CryptoError::HandshakeFailed("Bad requester key".into()))?;
        let mut h = Sha256::new();
        h.update(b"SWMLS-CATCHUP-REQ");
        h.update(&req[0..26]);
        let dig = h.finalize();
        vk.verify(&dig, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| CryptoError::HandshakeFailed("Catch-up Ed25519 sig invalid".into()))?;
        if self.mode.uses_pq_sig() {
            let mldsa_vk = MlDsaVerifyingKey::from_bytes(&self.tree.nodes[leaf_node].mldsa_pk)
                .ok_or_else(|| CryptoError::HandshakeFailed("Bad requester ML-DSA key".into()))?;
            if !mldsa_vk.verify(&dig, &req[90..]) {
                return Err(CryptoError::HandshakeFailed("Catch-up ML-DSA-44 sig invalid".into()));
            }
        }

        // Enforce eviction & sliding-window bound W!
        let lag = self.epoch.saturating_sub(req_epoch);
        let out_of_window = lag > self.window_w as u16;
        if self.is_evicted(req_leaf) || !self.tree.nodes[leaf_node].active || out_of_window {
            let reason = if self.is_evicted(req_leaf) { 1u8 } else { 2u8 }; // 1=evicted, 2=window_expired
            let mut nack = Vec::with_capacity(EVICTED_NACK_LEN);
            nack.extend_from_slice(MAGIC_EVICTED_NACK);
            nack.extend_from_slice(&self.group_id.to_be_bytes());
            nack.push(req_leaf as u8);
            nack.push(reason);
            nack.extend_from_slice(&self.epoch.to_be_bytes());
            nack.extend_from_slice(&self.evicted_mask.to_be_bytes());
            nack.extend_from_slice(&req_nonce[0..4]);
            return Ok((false, nack));
        }

        // Healthy leaf within sliding window W -> build SWM5 Targeted Catch-Up
        let tree_hash = self.tree.tree_hash();
        let (_, _, _, confirm) = expand_from_epoch_secret(&self.current_anchor_epoch_secret);
        let target_node = leaf_node as u8;
        let tnode = &self.tree.nodes[leaf_node];
        let ct = hybrid_seal_secret(
            self.mode,
            self.group_id,
            target_node,
            &tnode.x25519_pk,
            if self.mode.uses_pq_kem() {
                Some(&tnode.mlkem_ek)
            } else {
                None
            },
            &self.current_anchor_epoch_secret,
        )?;

        let mut flags = 0u8;
        if self.mode.uses_pq_kem() {
            flags |= FLAG_PQ_HYBRID;
        }
        if self.mode.uses_pq_sig() {
            flags |= FLAG_PQ_SIG;
        }
        let mut resp = Vec::with_capacity(54 + ct.len() + self.mode.sig_len());
        resp.extend_from_slice(MAGIC_CATCHUP_RESP);
        resp.extend_from_slice(&self.group_id.to_be_bytes());
        resp.extend_from_slice(&self.epoch.to_be_bytes());
        resp.extend_from_slice(&self.anchor_epoch.to_be_bytes());
        resp.push(target_node);
        resp.push(flags);
        resp.extend_from_slice(&self.evicted_mask.to_be_bytes());
        resp.extend_from_slice(&tree_hash);
        resp.extend_from_slice(&confirm);
        resp.extend_from_slice(&ct);

        // Implicit 128-bit nonce binding in signature (saves 16 B on wire -> exact 950 B = 4 chunks in PQ-Hybrid!)
        let mut sh = Sha256::new();
        sh.update(b"SWMLS-CATCHUP-RESP");
        sh.update(req_nonce);
        sh.update(&resp);
        let sdig = sh.finalize();
        let sig = self.ed25519_sk.sign(&sdig);
        resp.extend_from_slice(&sig.to_bytes());
        if self.mode.uses_pq_sig() {
            let dsa_sig = self
                .mldsa_sk
                .as_ref()
                .expect("ML-DSA signing key")
                .sign(&sdig, &mut OsRng);
            resp.extend_from_slice(&dsa_sig);
        }
        Ok((true, resp))
    }

    /// Lagging leaf processes `SWM5` Targeted Catch-Up or `SWM6` Evicted NACK.
    pub fn process_catchup_response(&mut self, resp: &[u8]) -> Result<u16, CryptoError> {
        if resp.len() == EVICTED_NACK_LEN && &resp[0..4] == MAGIC_EVICTED_NACK {
            self.wipe_group_state();
            return Err(CryptoError::HandshakeFailed(
                "Evicted or exceeded sliding window W (OUT GROUP)".into(),
            ));
        }
        let expected_len = self.mode.catchup_resp_len();
        if resp.len() != expected_len || &resp[0..4] != MAGIC_CATCHUP_RESP {
            return Err(CryptoError::HandshakeFailed("Malformed SWM5 Catch-Up Resp".into()));
        }
        let req_nonce = self.pending_catchup_nonce.ok_or_else(|| {
            CryptoError::HandshakeFailed("No pending catch-up request".into())
        })?;

        let sig_len = self.mode.sig_len();
        let body_len = resp.len() - sig_len;
        let body = &resp[..body_len];
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&resp[body_len..body_len + 64]);

        // Verify Leader Ed25519 (+ ML-DSA-44 if PqFull) signature bound to our 16-byte req_nonce
        let leader_node = leaf_to_node(self.leader_leaf);
        let lvk = VerifyingKey::from_bytes(&self.tree.nodes[leader_node].ed25519_pk)
            .map_err(|_| CryptoError::HandshakeFailed("Bad leader key".into()))?;
        let mut sh = Sha256::new();
        sh.update(b"SWMLS-CATCHUP-RESP");
        sh.update(req_nonce);
        sh.update(body);
        let sdig = sh.finalize();
        lvk.verify(&sdig, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| CryptoError::HandshakeFailed("Catch-up resp Ed25519 sig invalid".into()))?;
        if self.mode.uses_pq_sig() {
            let mldsa_vk = MlDsaVerifyingKey::from_bytes(&self.tree.nodes[leader_node].mldsa_pk)
                .ok_or_else(|| CryptoError::HandshakeFailed("Bad leader ML-DSA key".into()))?;
            if !mldsa_vk.verify(&sdig, &resp[body_len + 64..]) {
                return Err(CryptoError::HandshakeFailed("Catch-up resp ML-DSA-44 sig invalid".into()));
            }
        }

        let gid = u16::from_be_bytes([body[4], body[5]]);
        let new_epoch = u16::from_be_bytes([body[6], body[7]]);
        let new_anchor = u16::from_be_bytes([body[8], body[9]]);
        let target_node = body[10];
        let evicted_mask = u16::from_be_bytes([body[12], body[13]]);
        let mut confirm_claimed = [0u8; 8];
        confirm_claimed.copy_from_slice(&body[46..54]);
        let ct = &body[54..];

        if gid != self.group_id || target_node as usize != leaf_to_node(self.leaf_idx) {
            return Err(CryptoError::HandshakeFailed("Catch-up target mismatch".into()));
        }
        if new_epoch < new_anchor || (new_epoch - new_anchor) >= self.window_w as u16 {
            return Err(CryptoError::HandshakeFailed("Invalid catch-up anchor delta".into()));
        }
        let my_leaf_seed = self.path_seeds[0]
            .ok_or_else(|| CryptoError::HandshakeFailed("Missing leaf seed".into()))?;

        let epoch_secret =
            hybrid_unseal_secret(self.mode, self.group_id, target_node, &my_leaf_seed, ct)?;
        let (next_init, anchor_data_key, anchor_salt, confirm_calc) =
            expand_from_epoch_secret(&epoch_secret);
        if confirm_calc.ct_eq(&confirm_claimed).unwrap_u8() != 1 {
            return Err(CryptoError::HandshakeFailed("Catch-up key_confirm failed".into()));
        }

        // Apply evicted leaves blanking locally & clear stale internal ancestor seeds
        for i in 0..self.tree.num_leaves {
            if (evicted_mask & (1u16 << i)) != 0 && self.tree.nodes[leaf_to_node(i)].active {
                self.tree.blank_leaf_and_path(i);
            }
        }
        for lvl in 1..MAX_DEPTH {
            self.path_seeds[lvl] = None;
        }

        // Wipe prior epochs if hard-evicted / anchor jumped, then install anchor + soft-ratchet up to new_epoch
        for slot in &mut self.ring {
            slot.wipe();
        }
        self.evicted_mask = evicted_mask;
        self.anchor_epoch = new_anchor;
        self.epoch = new_anchor;
        self.init_secret = next_init;
        self.current_anchor_epoch_secret = epoch_secret;
        self.install_epoch_key(new_anchor, new_anchor, anchor_data_key, anchor_salt);
        if new_epoch > new_anchor {
            self.soft_ratchet_to(new_epoch, new_anchor)?;
        }
        self.pending_catchup_nonce = None;
        Ok(self.epoch)
    }

    pub fn wipe_group_state(&mut self) {
        for slot in &mut self.ring {
            slot.wipe();
        }
        for s in &mut self.path_seeds {
            if let Some(mut v) = s.take() {
                v.zeroize();
            }
        }
        self.init_secret.zeroize();
        self.current_anchor_epoch_secret.zeroize();
    }

    /// Encrypt a MAVLink v2 message into a Group SMEP wire frame (`N + 45 B`) at `self.epoch`.
    pub fn encrypt_group_mavlink(
        &mut self,
        sysid: u8,
        compid: u8,
        msg: &dyn MavlinkPayload,
    ) -> Result<Vec<u8>, CryptoError> {
        let ep = self.epoch;
        let anchor = self.anchor_epoch;
        let slot = self
            .slot_for_epoch(ep)
            .ok_or(CryptoError::EncryptionFailed)?
            .clone();
        let inner_payload = msg.serialize_payload();
        if inner_payload.len() > 222 {
            return Err(CryptoError::EncryptionFailed);
        }
        self.tx_counter = self.tx_counter.checked_add(1).ok_or(CryptoError::EncryptionFailed)?;
        let counter = self.tx_counter;
        let seq = self.tx_seq;
        self.tx_seq = self.tx_seq.wrapping_add(1);

        let anchor_delta = (ep - anchor) as u8;
        let anchor_delta_cipher = (anchor_delta & 0x0F) | ((cipher_to_u8(self.cipher) & 0x03) << 4);
        let sender_leaf = self.leaf_idx as u8;

        let mut group_hdr = [0u8; GROUP_SEC_HEADER_LEN];
        group_hdr[0..2].copy_from_slice(&self.group_id.to_be_bytes());
        group_hdr[2..4].copy_from_slice(&ep.to_be_bytes());
        group_hdr[4] = anchor_delta_cipher;
        group_hdr[5] = sender_leaf;
        group_hdr[6..14].copy_from_slice(&counter.to_be_bytes());

        let mut aad = [0u8; 6 + GROUP_SEC_HEADER_LEN];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = MAVLINK_INCOMPAT_FLAG_SECURE;
        aad[2] = 0;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6..20].copy_from_slice(&group_hdr);

        let msgid = msg.message_id();
        let mut inner_pt = Vec::with_capacity(3 + inner_payload.len());
        inner_pt.push((msgid & 0xFF) as u8);
        inner_pt.push(((msgid >> 8) & 0xFF) as u8);
        inner_pt.push(((msgid >> 16) & 0xFF) as u8);
        inner_pt.extend_from_slice(&inner_payload);

        let salt_u32 = sender_nonce_salt(&slot.epoch_salt, sender_leaf);
        let aead = AeadEngine::new(self.cipher, &slot.data_key, salt_u32)?;
        let ct_and_tag = aead.encrypt(counter, &aad, &inner_pt)?;

        let sec_payload_len = (GROUP_SEC_HEADER_LEN + ct_and_tag.len()) as u8;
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
        wire.extend_from_slice(&group_hdr);
        wire.extend_from_slice(&ct_and_tag);

        let mut crc = CRC_INIT_VALUE;
        crc = crc_accumulate_buffer(&wire[1..], crc);
        wire.push((crc & 0xFF) as u8);
        wire.push(((crc >> 8) & 0xFF) as u8);
        Ok(wire)
    }

    /// Decrypt an incoming Group SMEP MAVLink frame with full Sliding-Window `W` semantics:
    /// - Same or past epoch within `W`: decrypts immediately from KeyVault ring.
    /// - Newer epoch under SAME anchor within `W`: 0-RTT soft-ratchets locally and decrypts!
    /// - Newer anchor within `W`: returns `NeedsCatchUp` (triggering 4-chunk `SWM4`/`SWM5`).
    /// - Lag >= `W` (expired) or evicted sender: returns `OutOfWindow` / `Rejected` (`OUT GROUP`).
    pub fn decrypt_group_mavlink(&mut self, wire: &[u8]) -> GroupDecryptStatus {
        if wire.len() < 10 + GROUP_SEC_HEADER_LEN + 3 + 16 + 2 || wire[0] != MAVLINK_V2_MAGIC {
            return GroupDecryptStatus::Rejected("Frame too short or bad magic");
        }
        let sec_payload_len = wire[1] as usize;
        if wire.len() != 10 + sec_payload_len + 2 || sec_payload_len < GROUP_SEC_HEADER_LEN + 19 {
            return GroupDecryptStatus::Rejected("Length mismatch");
        }
        let incompat = wire[2];
        let compat = wire[3];
        let seq = wire[4];
        let sysid = wire[5];
        let compid = wire[6];
        let outer_msgid = (wire[7] as u32) | ((wire[8] as u32) << 8) | ((wire[9] as u32) << 16);
        if outer_msgid != SEC_ENCRYPTED_CONTAINER_MSG_ID || (incompat & MAVLINK_INCOMPAT_FLAG_SECURE) == 0 {
            return GroupDecryptStatus::Rejected("Not a SMEP container");
        }
        let expected_crc = (wire[10 + sec_payload_len] as u16)
            | ((wire[10 + sec_payload_len + 1] as u16) << 8);
        let calc_crc = crc_accumulate_buffer(&wire[1..10 + sec_payload_len], CRC_INIT_VALUE);
        if calc_crc != expected_crc {
            return GroupDecryptStatus::Rejected("Outer CRC mismatch");
        }

        let gh = &wire[10..10 + GROUP_SEC_HEADER_LEN];
        let gid = u16::from_be_bytes([gh[0], gh[1]]);
        let pkt_epoch = u16::from_be_bytes([gh[2], gh[3]]);
        let anchor_delta = (gh[4] & 0x0F) as u16;
        let pkt_cipher_u8 = (gh[4] >> 4) & 0x03;
        let sender_leaf = gh[5];
        let counter = u64::from_be_bytes([
            gh[6], gh[7], gh[8], gh[9], gh[10], gh[11], gh[12], gh[13],
        ]);
        if gid != self.group_id
            || (sender_leaf as usize) >= self.tree.num_leaves
            || pkt_epoch < anchor_delta
            || cipher_from_u8(pkt_cipher_u8) != Some(self.cipher)
        {
            return GroupDecryptStatus::Rejected("Header/group/cipher mismatch");
        }
        if self.is_evicted(sender_leaf as usize) {
            return GroupDecryptStatus::Rejected("Sender leaf evicted");
        }
        let pkt_anchor = pkt_epoch - anchor_delta;

        // Sliding-window decision!
        let mut soft_ratcheted = false;
        if pkt_epoch > self.epoch {
            let ahead = pkt_epoch - self.epoch;
            if ahead > self.window_w as u16 {
                return GroupDecryptStatus::OutOfWindow {
                    pkt_epoch,
                    local_epoch: self.epoch,
                };
            }
            if pkt_anchor == self.anchor_epoch && (pkt_epoch - self.anchor_epoch) < self.window_w as u16 {
                // 0-RTT Sliding-Window Soft Ratchet!
                if self.soft_ratchet_to(pkt_epoch, pkt_anchor).is_err() {
                    return GroupDecryptStatus::Rejected("Soft ratchet failed");
                }
                soft_ratcheted = true;
            } else {
                // Anchor changed (Hard-Evict or Anchor Commit missed) within window W -> 1-RTT Targeted Catch-Up!
                return GroupDecryptStatus::NeedsCatchUp {
                    pkt_epoch,
                    pkt_anchor,
                };
            }
        } else if self.epoch - pkt_epoch >= self.window_w as u16 {
            return GroupDecryptStatus::OutOfWindow {
                pkt_epoch,
                local_epoch: self.epoch,
            };
        }

        // Check slot exists (may have been wiped on HARD_EVICT!) & check per-sender anti-replay
        let (key_copy, salt_copy) = match self.slot_for_epoch(pkt_epoch) {
            Some(slot) => {
                if !slot.sender_replay[sender_leaf as usize].check(counter) {
                    return GroupDecryptStatus::Rejected("Per-sender replay detected");
                }
                (slot.data_key, slot.epoch_salt)
            }
            None => {
                return GroupDecryptStatus::OutOfWindow {
                    pkt_epoch,
                    local_epoch: self.epoch,
                };
            }
        };

        let mut aad = [0u8; 6 + GROUP_SEC_HEADER_LEN];
        aad[0] = MAVLINK_V2_MAGIC;
        aad[1] = incompat;
        aad[2] = compat;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        aad[6..20].copy_from_slice(gh);

        let salt_u32 = sender_nonce_salt(&salt_copy, sender_leaf);
        let aead = match AeadEngine::new(self.cipher, &key_copy, salt_u32) {
            Ok(a) => a,
            Err(_) => return GroupDecryptStatus::Rejected("AEAD init failed"),
        };
        let ct_and_tag = &wire[10 + GROUP_SEC_HEADER_LEN..10 + sec_payload_len];
        let pt = match aead.decrypt(counter, &aad, ct_and_tag) {
            Ok(p) => p,
            Err(_) => return GroupDecryptStatus::Rejected("AEAD tag verification failed"),
        };
        if pt.len() < 3 {
            return GroupDecryptStatus::Rejected("Inner payload too short");
        }

        // Commit per-sender replay state strictly AFTER AEAD tag verification!
        let slot_mut = self.slot_for_epoch_mut(pkt_epoch).unwrap();
        if !slot_mut.sender_replay[sender_leaf as usize].check_and_update(counter) {
            return GroupDecryptStatus::Rejected("Replay commit failed");
        }

        let inner_msgid = (pt[0] as u32) | ((pt[1] as u32) << 8) | ((pt[2] as u32) << 16);
        GroupDecryptStatus::Ok {
            sender_leaf,
            epoch: pkt_epoch,
            anchor_epoch: pkt_anchor,
            soft_ratcheted,
            sysid,
            compid,
            counter,
            msgid: inner_msgid,
            payload: pt[3..].to_vec(),
        }
    }
}

// ============================================================================
// SMC1 250-BYTE ESP-NOW MTU CHUNKING & 64-BIT REASSEMBLER (UP TO 48 CHUNKS)
// ============================================================================

pub fn compute_frame_tag(frame: &[u8]) -> u8 {
    let mut h: u32 = 2166136261;
    for &b in frame {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    ((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFF) as u8
}

pub fn packetize_sw_mls(frame: &[u8]) -> Vec<Vec<u8>> {
    if frame.len() <= CHUNK_MAX_PAYLOAD {
        return vec![frame.to_vec()];
    }
    let total_chunks = frame.len().div_ceil(CHUNK_MAX_PAYLOAD);
    assert!(
        total_chunks <= MAX_CHUNKS,
        "SW-MLS frame {} B exceeds {} x {} B chunk limit",
        frame.len(),
        MAX_CHUNKS,
        CHUNK_MAX_PAYLOAD
    );
    let msg_type = frame.get(3).copied().unwrap_or(0); // '1','2','4','5','6'
    let gid_hi = frame.get(4).copied().unwrap_or(0);
    let gid_lo = frame.get(5).copied().unwrap_or(0);
    let total_len = frame.len() as u16;
    let frame_tag = compute_frame_tag(frame);
    let mut out = Vec::with_capacity(total_chunks);
    for idx in 0..total_chunks {
        let start = idx * CHUNK_MAX_PAYLOAD;
        let end = (start + CHUNK_MAX_PAYLOAD).min(frame.len());
        let mut pkt = Vec::with_capacity(CHUNK_HEADER_LEN + (end - start));
        pkt.extend_from_slice(MAGIC_CHUNK);
        pkt.push(msg_type);
        pkt.push(gid_hi);
        pkt.push(gid_lo);
        pkt.push(idx as u8);
        pkt.push(total_chunks as u8);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.push(frame_tag);
        pkt.extend_from_slice(&frame[start..end]);
        debug_assert!(pkt.len() <= 250);
        out.push(pkt);
    }
    out
}

pub struct SwMlsReassembler {
    active: bool,
    msg_type: u8,
    group_id: u16,
    total_chunks: usize,
    total_len: usize,
    frame_tag: u8,
    received_mask: u64,
    buf: Vec<u8>,
}

impl Default for SwMlsReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl SwMlsReassembler {
    pub fn new() -> Self {
        Self {
            active: false,
            msg_type: 0,
            group_id: 0,
            total_chunks: 0,
            total_len: 0,
            frame_tag: 0,
            received_mask: 0,
            buf: Vec::new(),
        }
    }

    pub fn reset(&mut self) {
        self.active = false;
        self.received_mask = 0;
        self.buf.clear();
    }

    pub fn feed(&mut self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() >= 4
            && (&pkt[..4] == MAGIC_WELCOME
                || &pkt[..4] == MAGIC_COMMIT
                || &pkt[..4] == MAGIC_BEACON
                || &pkt[..4] == MAGIC_CATCHUP_REQ
                || &pkt[..4] == MAGIC_CATCHUP_RESP
                || &pkt[..4] == MAGIC_EVICTED_NACK)
        {
            return Some(pkt.to_vec());
        }
        if pkt.len() <= CHUNK_HEADER_LEN || &pkt[..4] != MAGIC_CHUNK {
            return None;
        }
        let mt = pkt[4];
        let gid = u16::from_be_bytes([pkt[5], pkt[6]]);
        let idx = pkt[7] as usize;
        let total = pkt[8] as usize;
        let tlen = u16::from_be_bytes([pkt[9], pkt[10]]) as usize;
        let ftag = pkt[11];
        let payload = &pkt[CHUNK_HEADER_LEN..];

        if total == 0 || total > MAX_CHUNKS || idx >= total || tlen == 0 {
            return None;
        }
        let offset = idx * CHUNK_MAX_PAYLOAD;
        if offset >= tlen {
            return None;
        }
        let expected = (tlen - offset).min(CHUNK_MAX_PAYLOAD);
        if payload.len() != expected {
            return None;
        }

        if !self.active
            || self.msg_type != mt
            || self.group_id != gid
            || self.total_chunks != total
            || self.total_len != tlen
            || self.frame_tag != ftag
        {
            self.active = true;
            self.msg_type = mt;
            self.group_id = gid;
            self.total_chunks = total;
            self.total_len = tlen;
            self.frame_tag = ftag;
            self.received_mask = 0;
            self.buf = vec![0u8; tlen];
        }

        self.buf[offset..offset + expected].copy_from_slice(payload);
        self.received_mask |= 1u64 << idx;
        let full_mask = if total == 64 { u64::MAX } else { (1u64 << total) - 1 };
        if self.received_mask == full_mask {
            self.active = false;
            self.received_mask = 0;
            return Some(std::mem::take(&mut self.buf));
        }
        None
    }
}

/// Helper to build a complete mission swarm of `num_leaves` members for testing & host coordination.
pub fn create_test_swarm(
    group_id: u16,
    num_leaves: usize,
    mode: SwMlsMode,
    cipher: CipherSuite,
    window_w: u8,
) -> (Vec<SwMlsMember>, Vec<[u8; 32]>, Vec<[u8; 32]>, [u8; 32]) {
    let mut ed_seeds = Vec::with_capacity(num_leaves);
    let mut leaf_seeds = Vec::with_capacity(num_leaves);
    let mut ed_pks = Vec::with_capacity(num_leaves);
    let mut x_pks = Vec::with_capacity(num_leaves);
    let mut ml_eks = Vec::with_capacity(num_leaves);
    let mut dsa_pks = Vec::with_capacity(num_leaves);

    for i in 0..num_leaves {
        let mut es = [0u8; 32];
        let mut ls = [0u8; 32];
        es[0] = 0x10 + i as u8;
        es[31] = 0xA0 + i as u8;
        ls[0] = 0x40 + i as u8;
        ls[31] = 0xD0 + i as u8;
        let sk = SigningKey::from_bytes(&es);
        ed_pks.push(sk.verifying_key().to_bytes());
        let (_, xpk, mlkp) = derive_node_keys(&ls, mode);
        x_pks.push(xpk);
        ml_eks.push(
            mlkp.map(|k| k.encapsulation_key().as_bytes().to_vec())
                .unwrap_or_default(),
        );
        if mode.uses_pq_sig() {
            let mseed = derive_mldsa_seed(&es);
            dsa_pks.push(MlDsaSigningKey::from_seed(&mseed).verifying_key().as_bytes().to_vec());
        }
        ed_seeds.push(es);
        leaf_seeds.push(ls);
    }

    let init_commit = [0x77u8; 32];
    let dsa_opt = if mode.uses_pq_sig() { Some(dsa_pks.as_slice()) } else { None };
    let mut members = Vec::with_capacity(num_leaves);
    for i in 0..num_leaves {
        let m = SwMlsMember::new_from_mission_roster_full(
            group_id,
            num_leaves,
            i,
            0,
            mode,
            cipher,
            window_w,
            ed_seeds[i],
            leaf_seeds[i],
            &ed_pks,
            &x_pks,
            &ml_eks,
            dsa_opt,
            &init_commit,
        )
        .expect("init member");
        members.push(m);
    }
    (members, ed_seeds, leaf_seeds, init_commit)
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

// Keep unused crc_accumulate imported if needed by tests
#[allow(dead_code)]
fn _use_crc(b: u8, c: u16) -> u16 {
    crc_accumulate(b, c)
}
