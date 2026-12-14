#pragma once
// SW-MLS: Sliding-Window Post-Quantum TreeKEM (RFC 9420-inspired) for ESP32-D0WD-V3.
//
// Features:
//   - Compact Left-Balanced Binary Ratchet Tree (N in {2, 4, 8, 16}; up to 31 nodes)
//     allocated strictly for `2*N - 1` nodes in DRAM and Merkle-pinned by `tree_hash`.
//   - Seed-Vaulted TreeKEM Direct-Path Storage (Esp32TreeKemVault, Arenas 4..7):
//     ONLY 32-byte `node_seed[0..3]` live scattered across 4 physical SRAM banks
//     (DRAM / IRAM / SRAM1_DMA / RTC_SLOW + 60 TRNG honeypots + eFuse/IRAM binding).
//     ZERO idle plaintext ML-KEM-512 dk (1,632 B x 4) or X25519 sk ever reside in DRAM!
//   - 3-Epoch Sliding-Window Group Traffic KeyVault Ring (Arenas 0..2, W = 3):
//     0-RTT one-way HKDF soft ratchet within anchor window; expired arenas crypto-shredded.
//   - Dual-Mode Cryptographic Profiles:
//       * MODE_PQ_HYBRID (Default): 2-Layer X25519 + NIST FIPS 203 ML-KEM-512 + Ed25519
//       * MODE_CLASSICAL (Baseline): X25519 + Ed25519
//   - Immediate HARD_EVICT (0-epoch PCS via RFC 9420 resolve(copath)) + 4-Chunk (<=250 B)
//     SWM5 Targeted Catch-Up for healthy lagging UAVs within W = 3 epochs.
//   - SMC1 250-byte ESP-NOW MTU-compatible chunking (64-bit received_mask, up to 64 chunks).

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <new>
#include <Ed25519.h>
#include <Curve25519.h>
#include <SHA256.h>
#include "esp32_whitebox_vault.h"
#include "ml_kem_512.h"
#include "ml_dsa_44.h"
#include "sec_L2_L3_core.h"

#ifdef ARDUINO
#include <Arduino.h>
#endif

namespace SwMls {

static constexpr size_t MAX_LEAVES         = 16;
static constexpr size_t MAX_NODES          = 2 * MAX_LEAVES - 1; // 31
static constexpr size_t MAX_DEPTH          = 4;
static constexpr uint8_t DEFAULT_WINDOW_W  = 3;
static constexpr size_t MAX_WINDOW_W       = 3;

static constexpr size_t CHUNK_HEADER_LEN   = 12;
static constexpr size_t CHUNK_MAX_PAYLOAD  = 238;
static constexpr size_t MAX_CHUNKS         = 64;
static constexpr size_t MAX_FRAME_BYTES    = MAX_CHUNKS * CHUNK_MAX_PAYLOAD; // 15,232 B

static constexpr size_t HYBRID_CT_LEN          = 32 + MlKem512::CT_BYTES + 32; // 832 B
static constexpr size_t CLASSICAL_CT_LEN       = 32 + 32;                      // 64 B
static constexpr size_t CATCHUP_REQ_LEN        = 90;
static constexpr size_t CATCHUP_REQ_PQFULL_LEN = 90 + MlDsa44::SIG_BYTES;      // 2,510 B (11 chunks)
static constexpr size_t CATCHUP_RESP_PQ_LEN    = 950;                          // exact 4 x <=250 B chunks
static constexpr size_t CATCHUP_RESP_PQFULL_LEN = 950 + MlDsa44::SIG_BYTES;    // 3,370 B (15 chunks)
static constexpr size_t CATCHUP_RESP_CL_LEN    = 182;                          // 1 unfragmented frame
static constexpr size_t EVICTED_NACK_LEN       = 16;

static constexpr size_t GROUP_SEC_HEADER_LEN = 14;
static constexpr uint8_t SMEP_MAGIC_V2       = 0xFD;
static constexpr uint8_t SMEP_INCOMPAT_FLAG  = 0x80;
static constexpr uint32_t SMEP_CONTAINER_ID  = 0x00FE00;

static constexpr uint8_t FLAG_HARD_EVICT     = 0x01;
static constexpr uint8_t FLAG_PQ_HYBRID      = 0x02;
static constexpr uint8_t FLAG_PQ_SIG         = 0x04;

enum Mode : uint8_t {
    MODE_PQ_HYBRID = 1,
    MODE_CLASSICAL = 2,
    MODE_PQ_FULL   = 3,
};

inline bool uses_pq_kem(Mode m) { return m == MODE_PQ_HYBRID || m == MODE_PQ_FULL; }
inline bool uses_pq_sig(Mode m) { return m == MODE_PQ_FULL; }
inline size_t mode_sig_len(Mode m) { return uses_pq_sig(m) ? (64 + MlDsa44::SIG_BYTES) : 64; }
inline size_t mode_catchup_req_len(Mode m) { return uses_pq_sig(m) ? CATCHUP_REQ_PQFULL_LEN : CATCHUP_REQ_LEN; }
inline size_t mode_catchup_resp_len(Mode m) {
    if (m == MODE_PQ_FULL) return CATCHUP_RESP_PQFULL_LEN;
    return (m == MODE_PQ_HYBRID) ? CATCHUP_RESP_PQ_LEN : CATCHUP_RESP_CL_LEN;
}

enum DecryptCode : uint8_t {
    DEC_OK             = 0,
    DEC_NEEDS_CATCHUP  = 1,
    DEC_OUT_OF_WINDOW  = 2,
    DEC_REJECTED       = 3,
};

inline uint32_t now_us() {
#ifdef ARDUINO
    return micros();
#else
    return (uint32_t)esp_timer_get_time();
#endif
}

inline void wipe(void* p, size_t n) {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    while (n--) *b++ = 0;
}

inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

inline bool is_all_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

inline void sha256_simple(const uint8_t* a, size_t an, const uint8_t* b, size_t bn, uint8_t out[32]) {
    SHA256 h;
    h.reset();
    if (an) h.update(a, an);
    if (bn) h.update(b, bn);
    h.finalize(out, 32);
}

inline void hkdf_extract(const uint8_t* salt, size_t salt_len, const uint8_t* ikm, size_t ikm_len, uint8_t prk[32]) {
    SHA256 h;
    h.resetHMAC(salt, salt_len);
    h.update(ikm, ikm_len);
    h.finalizeHMAC(salt, salt_len, prk, 32);
}

inline void hkdf_expand(const uint8_t prk[32], const uint8_t* info, size_t info_len, uint8_t* out, size_t out_len) {
    SHA256 h;
    uint8_t block[32] = {};
    size_t off = 0;
    size_t prev_len = 0;
    for (uint8_t c = 1; off < out_len; ++c) {
        h.resetHMAC(prk, 32);
        if (prev_len) h.update(block, prev_len);
        if (info_len) h.update(info, info_len);
        h.update(&c, 1);
        h.finalizeHMAC(prk, 32, block, 32);
        size_t take = (out_len - off < 32) ? (out_len - off) : 32;
        memcpy(out + off, block, take);
        off += take;
        prev_len = 32;
    }
    wipe(block, sizeof(block));
}

inline void hkdf_expand_str(const uint8_t prk[32], const char* label, uint8_t* out, size_t out_len) {
    hkdf_expand(prk, reinterpret_cast<const uint8_t*>(label), strlen(label), out, out_len);
}

inline uint16_t mav_crc_accum(uint8_t b, uint16_t crc) {
    uint8_t tmp = b ^ (uint8_t)(crc & 0xFF);
    tmp ^= (uint8_t)(tmp << 4);
    return (uint16_t)((crc >> 8) ^ ((uint16_t)tmp << 8) ^ ((uint16_t)tmp << 3) ^ ((uint16_t)tmp >> 4));
}

// ============================================================================
// RFC 9420 §7 LEFT-BALANCED BINARY RATCHET TREE INDEXING
// ============================================================================
inline size_t node_count(size_t n_leaves) { return 2 * n_leaves - 1; }
inline size_t tree_depth(size_t n_leaves) {
    if (n_leaves == 2) return 1;
    if (n_leaves == 4) return 2;
    if (n_leaves == 8) return 3;
    return 4;
}
inline size_t root_node(size_t n_leaves) { return n_leaves - 1; }
inline size_t node_level(size_t x) {
    size_t k = 0;
    while ((x & (1u << k)) != 0) ++k;
    return k;
}
inline bool is_leaf(size_t x) { return (x & 1u) == 0; }
inline size_t leaf_to_node(size_t leaf) { return 2 * leaf; }
inline size_t left_child(size_t x) { return x - (1u << (node_level(x) - 1)); }
inline size_t right_child(size_t x) { return x + (1u << (node_level(x) - 1)); }
inline size_t parent_node(size_t x, size_t n_leaves) {
    (void)n_leaves;
    size_t k = node_level(x);
    size_t b = (x >> (k + 1)) & 1u;
    if (b == 1u) return (x | (1u << k)) & ~(1u << (k + 1));
    return x | (1u << k);
}
inline size_t sibling_node(size_t x, size_t n_leaves) {
    size_t p = parent_node(x, n_leaves);
    return (x < p) ? right_child(p) : left_child(p);
}
inline size_t build_direct_path(size_t leaf, size_t n_leaves, size_t out[MAX_DEPTH]) {
    size_t r = root_node(n_leaves);
    size_t cur = leaf_to_node(leaf);
    size_t len = 0;
    while (cur != r && len < MAX_DEPTH) {
        cur = parent_node(cur, n_leaves);
        out[len++] = cur;
    }
    return len;
}

// ============================================================================
// NODE KEY DERIVATION & HYBRID SEAL / UNSEAL (STACK-SAFE, HEAP-TRANSIENT DK)
// ============================================================================
inline void derive_node_x25519(const uint8_t node_seed[32], uint8_t x_sk[32], uint8_t x_pk[32]) {
    hkdf_expand_str(node_seed, "SWMLS-X25519-SK", x_sk, 32);
    // RFC 7748 scalar clamping (matches x25519-dalek StaticSecret::from)
    x_sk[0]  &= 0xF8;
    x_sk[31]  = (x_sk[31] & 0x7F) | 0x40;
    Curve25519::eval(x_pk, x_sk, nullptr);
}

inline bool derive_node_mlkem_ek(const uint8_t node_seed[32], uint8_t ek_out[MlKem512::EK_BYTES]) {
    uint8_t seed64[64];
    hkdf_expand_str(node_seed, "SWMLS-MLKEM-D", seed64, 32);
    hkdf_expand_str(node_seed, "SWMLS-MLKEM-Z", seed64 + 32, 32);
    uint8_t* tmp_dk = new (std::nothrow) uint8_t[MlKem512::DK_BYTES];
    if (!tmp_dk) {
        wipe(seed64, sizeof(seed64));
        return false;
    }
    bool ok = MlKem512::keygen_from_seed(seed64, ek_out, tmp_dk);
    wipe(tmp_dk, MlKem512::DK_BYTES);
    delete[] tmp_dk;
    wipe(seed64, sizeof(seed64));
    return ok;
}

inline void compute_wrap_key(Mode mode, uint16_t group_id, uint8_t target_node,
                             const uint8_t eph_pk[32], const uint8_t ss_x[32],
                             const uint8_t* ss_pq, uint8_t out[32]) {
    SHA256 h;
    h.reset();
    h.update("SWMLS-WRAP", 10);
    uint8_t hdr[4] = {
        static_cast<uint8_t>(mode),
        static_cast<uint8_t>((group_id >> 8) & 0xFF),
        static_cast<uint8_t>(group_id & 0xFF),
        target_node
    };
    h.update(hdr, 4);
    h.update(eph_pk, 32);
    h.update(ss_x, 32);
    if (uses_pq_kem(mode) && ss_pq != nullptr) {
        h.update(ss_pq, 32);
    }
    h.finalize(out, 32);
}

inline bool hybrid_unseal_secret(Mode mode, uint16_t group_id, uint8_t target_node,
                                 const uint8_t node_seed[32], const uint8_t* ct, size_t ct_len,
                                 uint8_t secret_out[32]) {
    size_t expected = uses_pq_kem(mode) ? HYBRID_CT_LEN : CLASSICAL_CT_LEN;
    if (ct_len != expected) return false;

    uint8_t x_sk[32], x_pk_unused[32], ss_x[32];
    derive_node_x25519(node_seed, x_sk, x_pk_unused);
    uint8_t x_sk_tmp[32];
    memcpy(x_sk_tmp, x_sk, 32);
    bool x_ok = Curve25519::eval(ss_x, x_sk_tmp, ct);
    wipe(x_sk, sizeof(x_sk));
    wipe(x_sk_tmp, sizeof(x_sk_tmp));
    wipe(x_pk_unused, sizeof(x_pk_unused));
    if (!x_ok || is_all_zero(ss_x, 32)) {
        wipe(ss_x, sizeof(ss_x));
        return false;
    }

    uint8_t wrap_key[32];
    const uint8_t* wrapped_ptr = nullptr;
    if (uses_pq_kem(mode)) {
        uint8_t seed64[64];
        hkdf_expand_str(node_seed, "SWMLS-MLKEM-D", seed64, 32);
        hkdf_expand_str(node_seed, "SWMLS-MLKEM-Z", seed64 + 32, 32);
        uint8_t* tmp_ek = new (std::nothrow) uint8_t[MlKem512::EK_BYTES];
        uint8_t* tmp_dk = new (std::nothrow) uint8_t[MlKem512::DK_BYTES];
        if (!tmp_ek || !tmp_dk) {
            if (tmp_ek) { wipe(tmp_ek, MlKem512::EK_BYTES); delete[] tmp_ek; }
            if (tmp_dk) { wipe(tmp_dk, MlKem512::DK_BYTES); delete[] tmp_dk; }
            wipe(seed64, sizeof(seed64));
            wipe(ss_x, sizeof(ss_x));
            return false;
        }
        bool kg_ok = MlKem512::keygen_from_seed(seed64, tmp_ek, tmp_dk);
        wipe(seed64, sizeof(seed64));
        wipe(tmp_ek, MlKem512::EK_BYTES);
        delete[] tmp_ek;
        if (!kg_ok) {
            wipe(tmp_dk, MlKem512::DK_BYTES);
            delete[] tmp_dk;
            wipe(ss_x, sizeof(ss_x));
            return false;
        }
        uint8_t ss_pq[32];
        bool dec_ok = MlKem512::decaps(tmp_dk, ct + 32, ss_pq);
        wipe(tmp_dk, MlKem512::DK_BYTES);
        delete[] tmp_dk;
        if (!dec_ok) {
            wipe(ss_pq, sizeof(ss_pq));
            wipe(ss_x, sizeof(ss_x));
            return false;
        }
        compute_wrap_key(mode, group_id, target_node, ct, ss_x, ss_pq, wrap_key);
        wipe(ss_pq, sizeof(ss_pq));
        wrapped_ptr = ct + 32 + MlKem512::CT_BYTES;
    } else {
        compute_wrap_key(mode, group_id, target_node, ct, ss_x, nullptr, wrap_key);
        wrapped_ptr = ct + 32;
    }
    wipe(ss_x, sizeof(ss_x));

    for (size_t i = 0; i < 32; ++i) secret_out[i] = wrapped_ptr[i] ^ wrap_key[i];
    wipe(wrap_key, sizeof(wrap_key));
    return true;
}

// ============================================================================
// SMC1 250-BYTE CHUNKING & 64-BIT REASSEMBLER (HEAP-BACKED, STACK-SAFE)
// ============================================================================
inline size_t chunk_count(size_t frame_len) {
    if (frame_len <= CHUNK_MAX_PAYLOAD) return 1;
    return (frame_len + CHUNK_MAX_PAYLOAD - 1) / CHUNK_MAX_PAYLOAD;
}

inline uint8_t compute_frame_tag(const uint8_t* frame, size_t frame_len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < frame_len; ++i) {
        h ^= frame[i];
        h *= 16777619u;
    }
    return static_cast<uint8_t>((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFFu);
}

inline size_t build_chunk(const uint8_t* frame, size_t frame_len, size_t idx, uint8_t out_pkt[250]) {
    if (frame_len <= CHUNK_MAX_PAYLOAD) {
        if (idx != 0) return 0;
        memcpy(out_pkt, frame, frame_len);
        return frame_len;
    }
    size_t total = chunk_count(frame_len);
    if (idx >= total || total > MAX_CHUNKS || frame_len > MAX_FRAME_BYTES) return 0;
    size_t offset = idx * CHUNK_MAX_PAYLOAD;
    size_t slice = frame_len - offset;
    if (slice > CHUNK_MAX_PAYLOAD) slice = CHUNK_MAX_PAYLOAD;
    memcpy(out_pkt, "SMC1", 4);
    out_pkt[4]  = (frame_len >= 4) ? frame[3] : 0;
    out_pkt[5]  = (frame_len >= 6) ? frame[4] : 0;
    out_pkt[6]  = (frame_len >= 6) ? frame[5] : 0;
    out_pkt[7]  = static_cast<uint8_t>(idx);
    out_pkt[8]  = static_cast<uint8_t>(total);
    out_pkt[9]  = static_cast<uint8_t>((frame_len >> 8) & 0xFF);
    out_pkt[10] = static_cast<uint8_t>(frame_len & 0xFF);
    out_pkt[11] = compute_frame_tag(frame, frame_len);
    memcpy(out_pkt + CHUNK_HEADER_LEN, frame + offset, slice);
    return CHUNK_HEADER_LEN + slice;
}

class Reassembler {
    uint8_t* buf = nullptr;
    size_t   cap = 0;
    bool     active = false;
    uint8_t  msg_type = 0;
    uint16_t group_id = 0;
    uint8_t  total_chunks = 0;
    size_t   total_len = 0;
    uint8_t  frame_tag = 0;
    uint64_t received_mask = 0;
    uint32_t started_ms = 0;

public:
    Reassembler() = default;
    ~Reassembler() { delete[] buf; }
    Reassembler(const Reassembler&) = delete;
    Reassembler& operator=(const Reassembler&) = delete;

    void reset() {
        active = false;
        received_mask = 0;
        total_len = 0;
    }

    const uint8_t* feed_chunk(const uint8_t* pkt, size_t len, uint32_t now_ms, size_t* out_len) {
        if (len <= CHUNK_HEADER_LEN || memcmp(pkt, "SMC1", 4) != 0) return nullptr;
        uint8_t mt = pkt[4];
        uint16_t gid = static_cast<uint16_t>((static_cast<uint16_t>(pkt[5]) << 8) | pkt[6]);
        uint8_t idx = pkt[7];
        uint8_t total = pkt[8];
        size_t tlen = (static_cast<size_t>(pkt[9]) << 8) | pkt[10];
        uint8_t ftag = pkt[11];
        size_t plen = len - CHUNK_HEADER_LEN;

        if (total == 0 || total > MAX_CHUNKS || idx >= total || tlen == 0 || tlen > MAX_FRAME_BYTES) {
            return nullptr;
        }
        size_t offset = static_cast<size_t>(idx) * CHUNK_MAX_PAYLOAD;
        if (offset >= tlen) return nullptr;
        size_t expected = tlen - offset;
        if (expected > CHUNK_MAX_PAYLOAD) expected = CHUNK_MAX_PAYLOAD;
        if (plen != expected) return nullptr;

        if (cap < tlen) {
            delete[] buf;
            buf = new (std::nothrow) uint8_t[tlen];
            if (!buf) { cap = 0; return nullptr; }
            cap = tlen;
        }

        if (!active || (now_ms - started_ms) > 5000 ||
            msg_type != mt || group_id != gid || total_chunks != total ||
            total_len != tlen || frame_tag != ftag) {
            active = true;
            msg_type = mt;
            group_id = gid;
            total_chunks = total;
            total_len = tlen;
            frame_tag = ftag;
            received_mask = 0;
            started_ms = now_ms;
        }

        memcpy(buf + offset, pkt + CHUNK_HEADER_LEN, plen);
        received_mask |= (1ULL << idx);
        uint64_t full_mask = (total == 64) ? ~0ULL : ((1ULL << total) - 1ULL);
        if (received_mask == full_mask) {
            *out_len = total_len;
            active = false;
            received_mask = 0;
            return buf;
        }
        return nullptr;
    }
};

// ============================================================================
// COMPACT MERKLE-PINNED PUBLIC RATCHET TREE (EXACT 2*N - 1 NODES IN DRAM)
// ============================================================================
struct PublicNode {
    bool     active = false;
    uint8_t  x25519_pk[32] = {};
    uint8_t* mlkem_ek = nullptr; // allocated (800 B) only when mode == MODE_PQ_HYBRID
};

// ============================================================================
// EPOCH KEY RING SLOT BACKED BY Esp32WhiteBoxVault (ARENAS 0, 1, 2)
// ============================================================================
struct EpochVaultSlot {
    Esp32WhiteBoxVault vault;
    bool               valid        = false;
    uint16_t           epoch        = 0;
    uint16_t           anchor_epoch = 0;
    uint8_t            epoch_salt[3] = {};
    SmepAntiReplay     sender_replay[MAX_LEAVES];

    explicit EpochVaultSlot(uint8_t arena_id) : vault(arena_id) {}

    void wipe() {
        vault.clear();
        valid = false;
        epoch = 0;
        anchor_epoch = 0;
        memset(epoch_salt, 0, sizeof(epoch_salt));
        for (size_t i = 0; i < MAX_LEAVES; ++i) sender_replay[i].reset();
    }
};

// ============================================================================
// SW-MLS UAV LEAF ENGINE (9-ARENA KEYVAULT + SEED-VAULTED TREEKEM + DATA PLANE)
// ============================================================================
class SwMlsLeaf {
public:
    uint16_t        group_id      = 0;
    size_t          num_leaves    = 0;
    size_t          leaf_idx      = 0;
    size_t          leader_leaf   = 0;
    Mode            mode          = MODE_PQ_HYBRID;
    SmepCipherSuite cipher_suite  = SMEP_CIPHER_CHACHA20_POLY1305;
    CryptoExecMode  exec_mode     = CRYPTO_EXEC_WHITEBOX;
    uint8_t         window_w      = DEFAULT_WINDOW_W;
    uint16_t        epoch         = 0;
    uint16_t        anchor_epoch  = 0;
    uint16_t        evicted_mask  = 0;
    bool            initialized   = false;
    bool            in_group      = false;

    uint64_t        tx_counter    = 0;
    uint8_t         tx_seq        = 0;

    // 9-Arena Hardware-Scattered RAM KeyVault:
    //   Arenas 0..2: Sliding-Window Traffic KeyVault Ring (W = 3 active epochs)
    //   Arenas 3..8: Ed25519 Identity + TreeKEM Direct-Path Seeds [0..3] + init_secret
    EpochVaultSlot  ring[MAX_WINDOW_W];
    Esp32TreeKemVault tree_vault;

    // Compact Public Tree (only 2*num_leaves - 1 nodes allocated on heap)
    PublicNode*     nodes         = nullptr;
    size_t          num_nodes     = 0;
    uint8_t         leaf_ed_pks[MAX_LEAVES][32] = {};
    uint8_t*        leaf_mldsa_pks[MAX_LEAVES] = {}; // allocated (1,312 B/leaf) ONLY when mode == MODE_PQ_FULL
    uint8_t         cached_tree_hash[32] = {};

    // Pending Targeted Catch-Up nonce (16 B)
    bool            has_pending_catchup = false;
    uint8_t         pending_catchup_nonce[16] = {};

    // Microsecond silicon performance counters
    uint32_t        last_init_us            = 0;
    uint32_t        last_commit_verify_us   = 0;
    uint32_t        last_commit_kem_us      = 0;
    uint32_t        last_commit_treehash_us = 0;
    uint32_t        last_commit_total_us    = 0;
    uint32_t        last_catchup_req_us     = 0;
    uint32_t        last_catchup_resp_us    = 0;
    uint32_t        last_soft_ratchet_us    = 0;
    uint32_t        last_encrypt_us         = 0;
    uint32_t        last_decrypt_us         = 0;

    SwMlsLeaf()
        : ring{EpochVaultSlot(0), EpochVaultSlot(1), EpochVaultSlot(2)} {}

    ~SwMlsLeaf() { free_tree(); }
    SwMlsLeaf(const SwMlsLeaf&) = delete;
    SwMlsLeaf& operator=(const SwMlsLeaf&) = delete;

    void free_tree() {
        if (nodes) {
            for (size_t i = 0; i < num_nodes; ++i) {
                delete[] nodes[i].mlkem_ek;
                nodes[i].mlkem_ek = nullptr;
            }
            delete[] nodes;
            nodes = nullptr;
        }
        for (size_t i = 0; i < MAX_LEAVES; ++i) {
            delete[] leaf_mldsa_pks[i];
            leaf_mldsa_pks[i] = nullptr;
        }
        num_nodes = 0;
    }

    size_t public_tree_ram_bytes() const {
        if (!nodes) return 0;
        size_t ek_b = uses_pq_kem(mode) ? MlKem512::EK_BYTES : 0;
        size_t dsa_b = uses_pq_sig(mode) ? MlDsa44::PK_BYTES : 0;
        return num_nodes * (1 + 32 + ek_b) + num_leaves * (32 + dsa_b);
    }

    uint32_t total_vault_generations() const {
        uint32_t g = tree_vault.total_generations();
        for (size_t i = 0; i < MAX_WINDOW_W; ++i) g += ring[i].vault.remask_generation;
        return g;
    }

    const char* mode_name() const {
        if (mode == MODE_PQ_FULL) return "PQ-Full (ML-KEM-512+X25519 + Ed25519+ML-DSA-44)";
        return (mode == MODE_PQ_HYBRID) ? "PQ-Hybrid (ML-KEM-512 + X25519)" : "Classical (X25519)";
    }

    // ------------------------------------------------------------------------
    // MERKLE TREE_HASH (RFC 9420 §7.8)
    // ------------------------------------------------------------------------
    void compute_node_hash(size_t x, uint8_t out[32]) const {
        const PublicNode& nd = nodes[x];
        SHA256 h;
        h.reset();
        if (is_leaf(x)) {
            uint8_t meta[2] = {static_cast<uint8_t>(x), static_cast<uint8_t>(nd.active ? 1 : 0)};
            h.update("SWMLS-LEAF", 10);
            h.update(meta, 2);
            h.update(leaf_ed_pks[x / 2], 32);
            if (uses_pq_sig(mode) && leaf_mldsa_pks[x / 2]) {
                h.update(leaf_mldsa_pks[x / 2], MlDsa44::PK_BYTES);
            }
            h.update(nd.x25519_pk, 32);
            if (nd.active && uses_pq_kem(mode) && nd.mlkem_ek) {
                h.update(nd.mlkem_ek, MlKem512::EK_BYTES);
            }
        } else {
            uint8_t lh[32], rh[32];
            compute_node_hash(left_child(x), lh);
            compute_node_hash(right_child(x), rh);
            uint8_t meta[2] = {static_cast<uint8_t>(x), static_cast<uint8_t>(nd.active ? 1 : 0)};
            h.update("SWMLS-PARENT", 12);
            h.update(meta, 2);
            if (nd.active) {
                h.update(nd.x25519_pk, 32);
                if (uses_pq_kem(mode) && nd.mlkem_ek) {
                    h.update(nd.mlkem_ek, MlKem512::EK_BYTES);
                }
            }
            h.update(lh, 32);
            h.update(rh, 32);
        }
        h.finalize(out, 32);
    }

    void compute_tree_hash(uint8_t out[32]) const {
        compute_node_hash(root_node(num_leaves), out);
    }

    void blank_leaf_and_path(size_t ev_leaf) {
        size_t ln = leaf_to_node(ev_leaf);
        nodes[ln].active = false;
        memset(nodes[ln].x25519_pk, 0, 32);
        if (nodes[ln].mlkem_ek) memset(nodes[ln].mlkem_ek, 0, MlKem512::EK_BYTES);
        size_t dp[MAX_DEPTH];
        size_t dlen = build_direct_path(ev_leaf, num_leaves, dp);
        for (size_t i = 0; i < dlen; ++i) {
            nodes[dp[i]].active = false;
            memset(nodes[dp[i]].x25519_pk, 0, 32);
            if (nodes[dp[i]].mlkem_ek) memset(nodes[dp[i]].mlkem_ek, 0, MlKem512::EK_BYTES);
        }
    }

    // ------------------------------------------------------------------------
    // EPOCH KEY SCHEDULE & 3-ARENA KEYVAULT RING MANAGEMENT
    // ------------------------------------------------------------------------
    static void expand_from_epoch_secret(const uint8_t epoch_secret[32],
                                         uint8_t next_init[32], uint8_t data_key[32],
                                         uint8_t salt[3], uint8_t confirm[8]) {
        hkdf_expand_str(epoch_secret, "SWMLS-INIT", next_init, 32);
        hkdf_expand_str(epoch_secret, "SWMLS-DATA", data_key, 32);
        hkdf_expand_str(epoch_secret, "SWMLS-SALT", salt, 3);
        hkdf_expand_str(epoch_secret, "SWMLS-CONFIRM", confirm, 8);
    }

    static void derive_anchor_keys(uint16_t gid, uint16_t ep, uint16_t anc,
                                   const uint8_t tree_hash[32],
                                   const uint8_t prev_init[32], const uint8_t commit_secret[32],
                                   uint8_t epoch_secret[32], uint8_t next_init[32],
                                   uint8_t data_key[32], uint8_t salt[3], uint8_t confirm[8]) {
        uint8_t joiner[32];
        hkdf_extract(prev_init, 32, commit_secret, 32, joiner);
        uint8_t info[11 + 38];
        memcpy(info, "SWMLS-EPOCH", 11);
        info[11] = static_cast<uint8_t>((gid >> 8) & 0xFF);
        info[12] = static_cast<uint8_t>(gid & 0xFF);
        info[13] = static_cast<uint8_t>((ep >> 8) & 0xFF);
        info[14] = static_cast<uint8_t>(ep & 0xFF);
        info[15] = static_cast<uint8_t>((anc >> 8) & 0xFF);
        info[16] = static_cast<uint8_t>(anc & 0xFF);
        memcpy(info + 17, tree_hash, 32);
        hkdf_expand(joiner, info, sizeof(info), epoch_secret, 32);
        wipe(joiner, sizeof(joiner));
        expand_from_epoch_secret(epoch_secret, next_init, data_key, salt, confirm);
    }

    static void derive_soft_ratchet(uint16_t gid, uint16_t next_ep, uint16_t anc,
                                    const uint8_t prev_key[32],
                                    uint8_t next_key[32], uint8_t next_salt[3]) {
        uint8_t info[15 + 6];
        memcpy(info, "SWMLS-SOFT-DATA", 15);
        info[15] = static_cast<uint8_t>((gid >> 8) & 0xFF);
        info[16] = static_cast<uint8_t>(gid & 0xFF);
        info[17] = static_cast<uint8_t>((next_ep >> 8) & 0xFF);
        info[18] = static_cast<uint8_t>(next_ep & 0xFF);
        info[19] = static_cast<uint8_t>((anc >> 8) & 0xFF);
        info[20] = static_cast<uint8_t>(anc & 0xFF);
        hkdf_expand(prev_key, info, sizeof(info), next_key, 32);
        hkdf_expand_str(next_key, "SWMLS-SALT", next_salt, 3);
    }

    EpochVaultSlot* slot_for_epoch(uint16_t ep) {
        EpochVaultSlot& s = ring[ep % MAX_WINDOW_W];
        return (s.valid && s.epoch == ep) ? &s : nullptr;
    }

    void prune_expired_slots() {
        uint16_t min_keep = (epoch >= (uint16_t)(window_w - 1)) ? (uint16_t)(epoch - (window_w - 1)) : 0;
        for (size_t i = 0; i < MAX_WINDOW_W; ++i) {
            if (ring[i].valid && ring[i].epoch < min_keep) {
                ring[i].wipe();
            }
        }
    }

    void install_epoch_key(uint16_t ep, uint16_t anc, const uint8_t data_key[32], const uint8_t salt[3]) {
        EpochVaultSlot& s = ring[ep % MAX_WINDOW_W];
        s.wipe();
        s.vault.seal_key(data_key, SwAes128Gcm::SBOX, SwAes128Gcm::RCON);
        s.valid = true;
        s.epoch = ep;
        s.anchor_epoch = anc;
        memcpy(s.epoch_salt, salt, 3);
        if (ep > epoch) {
            epoch = ep;
            tx_counter = 0;
        }
        prune_expired_slots();
    }

    // ------------------------------------------------------------------------
    // MISSION-BRIEFING SWARM INITIALIZATION (SEALS ALL PRIVATE SEEDS IN VAULT!)
    // ------------------------------------------------------------------------
    bool init_from_mission_roster(
        uint16_t gid,
        size_t n_leaves,
        size_t my_leaf,
        size_t leader,
        Mode sw_mode,
        SmepCipherSuite suite,
        uint8_t w_size,
        const uint8_t my_ed_seed[32],
        const uint8_t my_leaf_seed[32],
        const uint8_t all_ed_pks[][32],
        const uint8_t all_leaf_seeds[][32], // used only to populate peer public keys at pre-flight init
        const uint8_t init_commit_secret[32],
        const uint8_t* my_mldsa_seed = nullptr,
        const uint8_t (*all_mldsa_pks)[MlDsa44::PK_BYTES] = nullptr
    ) {
        uint32_t t0 = now_us();
        if ((n_leaves != 2 && n_leaves != 4 && n_leaves != 8 && n_leaves != 16) ||
            my_leaf >= n_leaves || leader >= n_leaves || w_size == 0 || w_size > MAX_WINDOW_W) {
            return false;
        }
        if (uses_pq_sig(sw_mode) && (!my_mldsa_seed || !all_mldsa_pks)) return false;

        free_tree();
        for (size_t i = 0; i < MAX_WINDOW_W; ++i) ring[i].wipe();
        tree_vault.clear_all();

        group_id     = gid;
        num_leaves   = n_leaves;
        leaf_idx     = my_leaf;
        leader_leaf  = leader;
        mode         = sw_mode;
        cipher_suite = suite;
        window_w     = w_size;
        epoch        = 0;
        anchor_epoch = 0;
        evicted_mask = 0;
        tx_counter   = 0;
        tx_seq       = 0;
        has_pending_catchup = false;

        num_nodes = node_count(n_leaves);
        nodes = new (std::nothrow) PublicNode[num_nodes];
        if (!nodes) return false;

        // Allocate ML-KEM ek slots for PQ-Hybrid and PQ-Full modes
        if (uses_pq_kem(mode)) {
            for (size_t i = 0; i < num_nodes; ++i) {
                nodes[i].mlkem_ek = new (std::nothrow) uint8_t[MlKem512::EK_BYTES];
                if (!nodes[i].mlkem_ek) { free_tree(); return false; }
            }
        }
        // Allocate ML-DSA-44 public verifying key slots ONLY for PQ-Full mode
        if (uses_pq_sig(mode)) {
            for (size_t i = 0; i < n_leaves; ++i) {
                leaf_mldsa_pks[i] = new (std::nothrow) uint8_t[MlDsa44::PK_BYTES];
                if (!leaf_mldsa_pks[i]) { free_tree(); return false; }
                memcpy(leaf_mldsa_pks[i], all_mldsa_pks[i], MlDsa44::PK_BYTES);
            }
        }

        // Seal our own Ed25519 identity seed (Arena 3), leaf seed (Arena 4), and ML-DSA seed (Arena 9)
        tree_vault.seal_ed25519(my_ed_seed);
        tree_vault.seal_path_seed(0, my_leaf_seed);
        if (my_mldsa_seed) {
            tree_vault.seal_mldsa(my_mldsa_seed);
        }

        // Populate leaf public keys (even nodes)
        for (size_t i = 0; i < n_leaves; ++i) {
            memcpy(leaf_ed_pks[i], all_ed_pks[i], 32);
            size_t n = leaf_to_node(i);
            nodes[n].active = true;
            uint8_t dummy_sk[32];
            derive_node_x25519(all_leaf_seeds[i], dummy_sk, nodes[n].x25519_pk);
            wipe(dummy_sk, sizeof(dummy_sk));
            if (uses_pq_kem(mode)) {
                if (!derive_node_mlkem_ek(all_leaf_seeds[i], nodes[n].mlkem_ek)) {
                    free_tree();
                    return false;
                }
            }
        }

        // Populate balanced internal parent nodes (odd nodes); seal ONLY our direct-path ancestors in Arenas 5..7!
        size_t d = tree_depth(n_leaves);
        size_t my_dp[MAX_DEPTH];
        build_direct_path(my_leaf, n_leaves, my_dp);

        for (size_t p = 1; p < num_nodes; p += 2) {
            uint8_t info[16];
            memcpy(info, "SWMLS-INIT-NODE", 15);
            info[15] = static_cast<uint8_t>(p);
            uint8_t p_seed[32];
            hkdf_expand(init_commit_secret, info, sizeof(info), p_seed, 32);

            nodes[p].active = true;
            uint8_t dummy_sk[32];
            derive_node_x25519(p_seed, dummy_sk, nodes[p].x25519_pk);
            wipe(dummy_sk, sizeof(dummy_sk));
            if (uses_pq_kem(mode)) {
                if (!derive_node_mlkem_ek(p_seed, nodes[p].mlkem_ek)) {
                    wipe(p_seed, sizeof(p_seed));
                    free_tree();
                    return false;
                }
            }
            for (size_t lvl = 0; lvl + 1 < d; ++lvl) {
                if (my_dp[lvl] == p) {
                    tree_vault.seal_path_seed(lvl + 1, p_seed);
                }
            }
            wipe(p_seed, sizeof(p_seed));
        }

        compute_tree_hash(cached_tree_hash);

        uint8_t zero_init[32] = {};
        uint8_t ep_sec[32], next_init[32], data_key[32], salt[3], confirm[8];
        derive_anchor_keys(gid, 0, 0, cached_tree_hash, zero_init, init_commit_secret,
                           ep_sec, next_init, data_key, salt, confirm);
        tree_vault.seal_init_secret(next_init);
        install_epoch_key(0, 0, data_key, salt);

        wipe(ep_sec, sizeof(ep_sec));
        wipe(next_init, sizeof(next_init));
        wipe(data_key, sizeof(data_key));
        wipe(confirm, sizeof(confirm));

        initialized = true;
        in_group    = true;
        last_init_us = now_us() - t0;
        return true;
    }

    // Production/Firmware initializer: ZERO peer private seeds ever enter ESP32 flash/RAM!
    // Loads ONLY peer public keys (x25519_pk, mlkem_ek, ed25519_pk) into compact DRAM tree,
    // and seals ONLY this leaf's own private seeds into KeyVault Arenas 3..8.
    bool init_from_public_roster(
        uint16_t gid,
        size_t n_leaves,
        size_t my_leaf,
        size_t leader,
        Mode sw_mode,
        SmepCipherSuite suite,
        uint8_t w_size,
        const uint8_t my_ed_seed[32],
        const uint8_t my_leaf_seed[32],
        const uint8_t all_ed_pks[][32],
        const uint8_t all_leaf_x_pks[][32],
        const uint8_t all_leaf_mlkem_eks[][MlKem512::EK_BYTES],
        const uint8_t init_commit_secret[32],
        const uint8_t* my_mldsa_seed = nullptr,
        const uint8_t (*all_mldsa_pks)[MlDsa44::PK_BYTES] = nullptr
    ) {
        uint32_t t0 = now_us();
        if ((n_leaves != 2 && n_leaves != 4 && n_leaves != 8 && n_leaves != 16) ||
            my_leaf >= n_leaves || leader >= n_leaves || w_size == 0 || w_size > MAX_WINDOW_W) {
            return false;
        }
        if (uses_pq_sig(sw_mode) && (!my_mldsa_seed || !all_mldsa_pks)) return false;

        free_tree();
        for (size_t i = 0; i < MAX_WINDOW_W; ++i) ring[i].wipe();
        tree_vault.clear_all();

        group_id     = gid;
        num_leaves   = n_leaves;
        leaf_idx     = my_leaf;
        leader_leaf  = leader;
        mode         = sw_mode;
        cipher_suite = suite;
        window_w     = w_size;
        epoch        = 0;
        anchor_epoch = 0;
        evicted_mask = 0;
        tx_counter   = 0;
        tx_seq       = 0;
        has_pending_catchup = false;

        num_nodes = node_count(n_leaves);
        nodes = new (std::nothrow) PublicNode[num_nodes];
        if (!nodes) return false;

        if (uses_pq_kem(mode)) {
            for (size_t i = 0; i < num_nodes; ++i) {
                nodes[i].mlkem_ek = new (std::nothrow) uint8_t[MlKem512::EK_BYTES];
                if (!nodes[i].mlkem_ek) { free_tree(); return false; }
            }
        }
        if (uses_pq_sig(mode)) {
            for (size_t i = 0; i < n_leaves; ++i) {
                leaf_mldsa_pks[i] = new (std::nothrow) uint8_t[MlDsa44::PK_BYTES];
                if (!leaf_mldsa_pks[i]) { free_tree(); return false; }
                memcpy(leaf_mldsa_pks[i], all_mldsa_pks[i], MlDsa44::PK_BYTES);
            }
        }

        // Seal our own Ed25519 identity seed (Arena 3), leaf seed (Arena 4), and ML-DSA seed (Arena 9)
        tree_vault.seal_ed25519(my_ed_seed);
        tree_vault.seal_path_seed(0, my_leaf_seed);
        if (my_mldsa_seed) {
            tree_vault.seal_mldsa(my_mldsa_seed);
        }

        // Copy strictly PUBLIC keys for all N leaves (zero peer private seeds!)
        for (size_t i = 0; i < n_leaves; ++i) {
            memcpy(leaf_ed_pks[i], all_ed_pks[i], 32);
            size_t n = leaf_to_node(i);
            nodes[n].active = true;
            memcpy(nodes[n].x25519_pk, all_leaf_x_pks[i], 32);
            if (uses_pq_kem(mode)) {
                memcpy(nodes[n].mlkem_ek, all_leaf_mlkem_eks[i], MlKem512::EK_BYTES);
            }
        }

        // Populate balanced internal parent nodes (odd indices) from mission-briefing epoch 0
        // commitment; seal ONLY our direct-path ancestors into KeyVault Arenas 5..7!
        size_t d = tree_depth(n_leaves);
        size_t my_dp[MAX_DEPTH];
        build_direct_path(my_leaf, n_leaves, my_dp);

        for (size_t p = 1; p < num_nodes; p += 2) {
            uint8_t info[16];
            memcpy(info, "SWMLS-INIT-NODE", 15);
            info[15] = static_cast<uint8_t>(p);
            uint8_t p_seed[32];
            hkdf_expand(init_commit_secret, info, sizeof(info), p_seed, 32);

            nodes[p].active = true;
            uint8_t dummy_sk[32];
            derive_node_x25519(p_seed, dummy_sk, nodes[p].x25519_pk);
            wipe(dummy_sk, sizeof(dummy_sk));
            if (uses_pq_kem(mode)) {
                if (!derive_node_mlkem_ek(p_seed, nodes[p].mlkem_ek)) {
                    wipe(p_seed, sizeof(p_seed));
                    free_tree();
                    return false;
                }
            }
            for (size_t lvl = 0; lvl + 1 < d; ++lvl) {
                if (my_dp[lvl] == p) {
                    tree_vault.seal_path_seed(lvl + 1, p_seed);
                }
            }
            wipe(p_seed, sizeof(p_seed));
        }

        compute_tree_hash(cached_tree_hash);

        uint8_t zero_init[32] = {};
        uint8_t ep_sec[32], next_init[32], data_key[32], salt[3], confirm[8];
        derive_anchor_keys(gid, 0, 0, cached_tree_hash, zero_init, init_commit_secret,
                           ep_sec, next_init, data_key, salt, confirm);
        tree_vault.seal_init_secret(next_init);
        install_epoch_key(0, 0, data_key, salt);

        wipe(ep_sec, sizeof(ep_sec));
        wipe(next_init, sizeof(next_init));
        wipe(data_key, sizeof(data_key));
        wipe(confirm, sizeof(confirm));

        initialized = true;
        in_group    = true;
        last_init_us = now_us() - t0;
        return true;
    }

    // ------------------------------------------------------------------------
    // 0-RTT SLIDING-WINDOW SOFT RATCHET (WITHIN ANCHOR WINDOW W)
    // ------------------------------------------------------------------------
    bool soft_ratchet_to(uint16_t target_epoch, uint16_t pkt_anchor) {
        if (!in_group || pkt_anchor != anchor_epoch || target_epoch <= epoch) return false;
        if ((uint16_t)(target_epoch - anchor_epoch) >= window_w) return false;

        uint32_t t0 = now_us();
        while (epoch < target_epoch) {
            EpochVaultSlot* cur_slot = slot_for_epoch(epoch);
            if (!cur_slot) return false;
            uint8_t cur_key[32], next_key[32], next_salt[3];
            cur_slot->vault.export_key(cur_key);
            cur_slot->vault.remask_key_shares_fast();
            uint16_t next_ep = static_cast<uint16_t>(epoch + 1);
            derive_soft_ratchet(group_id, next_ep, anchor_epoch, cur_key, next_key, next_salt);
            wipe(cur_key, sizeof(cur_key));
            install_epoch_key(next_ep, anchor_epoch, next_key, next_salt);
            wipe(next_key, sizeof(next_key));
        }
        last_soft_ratchet_us = now_us() - t0;
        return true;
    }

    // ------------------------------------------------------------------------
    // PROCESS SWM2 TREEKEM COMMIT (ANCHOR COMMIT OR HARD_EVICT)
    // ------------------------------------------------------------------------
    bool process_commit(const uint8_t* frame, size_t len) {
        size_t slen = mode_sig_len(mode);
        if (!in_group || len < 49 + slen || memcmp(frame, "SWM2", 4) != 0) return false;
        uint32_t t_start = now_us();

        size_t body_len = len - slen;
        const uint8_t* sig = frame + body_len;

        uint16_t gid        = (static_cast<uint16_t>(frame[4]) << 8) | frame[5];
        uint16_t new_epoch  = (static_cast<uint16_t>(frame[6]) << 8) | frame[7];
        uint16_t new_anchor = (static_cast<uint16_t>(frame[8]) << 8) | frame[9];
        size_t committer    = frame[10];
        uint8_t flags       = frame[11];
        uint8_t ev_leaf     = frame[12];
        uint16_t ev_mask    = (static_cast<uint16_t>(frame[13]) << 8) | frame[14];
        size_t num_updates  = frame[15];
        size_t num_cts      = frame[16];
        const uint8_t* claimed_th = frame + 17;

        Mode pkt_mode;
        if ((flags & FLAG_PQ_SIG) != 0 && (flags & FLAG_PQ_HYBRID) != 0) {
            pkt_mode = MODE_PQ_FULL;
        } else if ((flags & FLAG_PQ_HYBRID) != 0) {
            pkt_mode = MODE_PQ_HYBRID;
        } else if ((flags & FLAG_PQ_SIG) == 0) {
            pkt_mode = MODE_CLASSICAL;
        } else {
            return false;
        }
        if (gid != group_id || pkt_mode != mode || committer >= num_leaves ||
            committer == leaf_idx || new_epoch <= epoch || new_anchor != new_epoch) {
            return false;
        }
        if (!nodes[leaf_to_node(committer)].active) return false;

        // 1. Verify Committer Ed25519 (+ ML-DSA-44 if MODE_PQ_FULL) BEFORE touching Tree or KeyVault
        uint32_t tv0 = now_us();
        uint8_t digest[32];
        sha256_simple(reinterpret_cast<const uint8_t*>("SWMLS-COMMIT"), 12, frame, body_len, digest);
        bool sig_ok = Ed25519::verify(sig, leaf_ed_pks[committer], digest, 32);
        if (sig_ok && uses_pq_sig(mode)) {
            sig_ok = (leaf_mldsa_pks[committer] != nullptr) &&
                     MlDsa44::verify(leaf_mldsa_pks[committer], digest, 32, sig + 64);
        }
        last_commit_verify_us = now_us() - tv0;
        if (!sig_ok) return false;

        // Validate lengths
        size_t ek_len = uses_pq_kem(mode) ? MlKem512::EK_BYTES : 0;
        size_t ct_len = uses_pq_kem(mode) ? HYBRID_CT_LEN : CLASSICAL_CT_LEN;
        size_t upd_stride = 1 + 32 + ek_len;
        size_t ct_stride  = 2 + ct_len;
        size_t upd_off    = 49;
        size_t ct_off     = upd_off + num_updates * upd_stride;
        if (ct_off + num_cts * ct_stride != body_len) return false;

        // If WE were evicted -> wipe group state and reject!
        if (ev_leaf == leaf_idx || (ev_mask & (1u << leaf_idx)) != 0) {
            wipe_group_state();
            return false;
        }

        // 2. Locate ciphertext targeting one of our vaulted direct-path nodes (level 0..d-1)
        size_t d = tree_depth(num_leaves);
        size_t my_dp[MAX_DEPTH];
        build_direct_path(leaf_idx, num_leaves, my_dp);
        size_t my_nodes[MAX_DEPTH];
        my_nodes[0] = leaf_to_node(leaf_idx);
        for (size_t i = 0; i + 1 < d; ++i) my_nodes[i + 1] = my_dp[i];

        int matched_lvl = -1;
        size_t start_pidx = 0;
        const uint8_t* matched_ct = nullptr;
        for (size_t i = 0; i < num_cts; ++i) {
            const uint8_t* entry = frame + ct_off + i * ct_stride;
            size_t target = entry[0];
            size_t pidx   = entry[1];
            for (size_t lvl = 0; lvl < d; ++lvl) {
                if (my_nodes[lvl] == target && tree_vault.has_path_seed(lvl)) {
                    matched_lvl = static_cast<int>(lvl);
                    start_pidx  = pidx;
                    matched_ct  = entry + 2;
                    break;
                }
            }
            if (matched_lvl >= 0) break;
        }
        if (matched_lvl < 0) return false;

        // 3. Unseal vaulted node_seed[matched_lvl] (TRNG slot-hopping!), decapsulate path_secret
        uint32_t tk0 = now_us();
        uint8_t my_seed[32], cur_ps[32];
        if (!tree_vault.extract_path_seed(static_cast<size_t>(matched_lvl), my_seed)) return false;
        bool unseal_ok = hybrid_unseal_secret(
            mode, group_id, static_cast<uint8_t>(my_nodes[matched_lvl]),
            my_seed, matched_ct, ct_len, cur_ps
        );
        wipe(my_seed, sizeof(my_seed));
        last_commit_kem_us = now_us() - tk0;
        if (!unseal_ok) {
            wipe(cur_ps, sizeof(cur_ps));
            return false;
        }

        // 4. Apply blanking & direct-path public key updates, verify Merkle tree_hash!
        //    (Signature already verified; still verify tree_hash before committing key state.)
        uint32_t th0 = now_us();
        if (ev_leaf != 0xFF && ev_leaf < num_leaves) {
            blank_leaf_and_path(ev_leaf);
        }
        for (size_t i = 0; i < num_updates; ++i) {
            const uint8_t* u = frame + upd_off + i * upd_stride;
            size_t nidx = u[0];
            if (nidx >= num_nodes) { wipe(cur_ps, sizeof(cur_ps)); return false; }
            nodes[nidx].active = true;
            memcpy(nodes[nidx].x25519_pk, u + 1, 32);
            if (uses_pq_kem(mode) && nodes[nidx].mlkem_ek) {
                memcpy(nodes[nidx].mlkem_ek, u + 33, MlKem512::EK_BYTES);
            }
        }
        uint8_t calc_th[32];
        compute_tree_hash(calc_th);
        last_commit_treehash_us = now_us() - th0;
        if (!ct_equal(calc_th, claimed_th, 32)) {
            wipe(cur_ps, sizeof(cur_ps));
            return false;
        }

        // 5. Chain path_secret up to root, seal updated ancestor seeds into KeyVault Arenas 5..7
        size_t comm_dp[MAX_DEPTH];
        build_direct_path(committer, num_leaves, comm_dp);
        for (size_t pidx = start_pidx; pidx < d; ++pidx) {
            size_t p_node = comm_dp[pidx];
            for (size_t lvl = 0; lvl < d; ++lvl) {
                if (my_nodes[lvl] == p_node) {
                    uint8_t nseed[32];
                    hkdf_expand_str(cur_ps, "SWMLS-NODE", nseed, 32);
                    tree_vault.seal_path_seed(lvl, nseed);
                    wipe(nseed, sizeof(nseed));
                }
            }
            if (pidx + 1 < d) {
                uint8_t next_ps[32];
                hkdf_expand_str(cur_ps, "SWMLS-PATH", next_ps, 32);
                memcpy(cur_ps, next_ps, 32);
                wipe(next_ps, sizeof(next_ps));
            }
        }
        uint8_t commit_secret[32];
        hkdf_expand_str(cur_ps, "SWMLS-COMMIT-SECRET", commit_secret, 32);
        wipe(cur_ps, sizeof(cur_ps));

        uint8_t prev_init[32], ep_sec[32], next_init[32], data_key[32], salt[3], confirm[8];
        if (!tree_vault.extract_init_secret(prev_init)) {
            wipe(commit_secret, sizeof(commit_secret));
            return false;
        }
        derive_anchor_keys(group_id, new_epoch, new_anchor, calc_th, prev_init, commit_secret,
                           ep_sec, next_init, data_key, salt, confirm);
        wipe(prev_init, sizeof(prev_init));
        wipe(commit_secret, sizeof(commit_secret));
        wipe(ep_sec, sizeof(ep_sec));
        wipe(confirm, sizeof(confirm));

        memcpy(cached_tree_hash, calc_th, 32);
        evicted_mask = ev_mask;
        anchor_epoch = new_anchor;
        tree_vault.seal_init_secret(next_init);
        wipe(next_init, sizeof(next_init));
        install_epoch_key(new_epoch, new_anchor, data_key, salt);
        wipe(data_key, sizeof(data_key));

        if ((flags & FLAG_HARD_EVICT) != 0) {
            for (size_t i = 0; i < MAX_WINDOW_W; ++i) {
                if (ring[i].valid && ring[i].epoch < new_epoch) ring[i].wipe();
            }
        }

        last_commit_total_us = now_us() - t_start;
        return true;
    }

    // ------------------------------------------------------------------------
    // CREATE SWM4 CATCHUP_REQ (90 B PQ-Hybrid/Class.; 2,510 B PQ-Full) & PROCESS SWM5
    // ------------------------------------------------------------------------
    size_t create_catchup_request(const uint8_t rand16[16], uint8_t* out, size_t out_cap = CATCHUP_REQ_LEN,
                                  const uint8_t* mldsa_rnd32 = nullptr) {
        size_t req_len = mode_catchup_req_len(mode);
        if (!in_group || out_cap < req_len) return 0;
        uint32_t t0 = now_us();
        memcpy(pending_catchup_nonce, rand16, 16);
        has_pending_catchup = true;

        memcpy(out, "SWM4", 4);
        out[4] = static_cast<uint8_t>((group_id >> 8) & 0xFF);
        out[5] = static_cast<uint8_t>(group_id & 0xFF);
        out[6] = static_cast<uint8_t>(leaf_idx);
        out[7] = static_cast<uint8_t>(mode);
        out[8] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
        out[9] = static_cast<uint8_t>(epoch & 0xFF);
        memcpy(out + 10, rand16, 16);

        uint8_t digest[32];
        sha256_simple(reinterpret_cast<const uint8_t*>("SWMLS-CATCHUP-REQ"), 17, out, 26, digest);

        uint8_t ed_seed[32];
        if (!tree_vault.extract_ed25519(ed_seed)) return 0;
        Ed25519::sign(out + 26, ed_seed, leaf_ed_pks[leaf_idx], digest, 32);
        wipe(ed_seed, sizeof(ed_seed));

        if (uses_pq_sig(mode)) {
            uint8_t dsa_seed[32];
            if (!tree_vault.extract_mldsa(dsa_seed)) return 0;
            uint8_t* tmp_pk = new (std::nothrow) uint8_t[MlDsa44::PK_BYTES];
            uint8_t* tmp_sk = new (std::nothrow) uint8_t[MlDsa44::SK_BYTES];
            if (!tmp_pk || !tmp_sk) {
                if (tmp_pk) { wipe(tmp_pk, MlDsa44::PK_BYTES); delete[] tmp_pk; }
                if (tmp_sk) { wipe(tmp_sk, MlDsa44::SK_BYTES); delete[] tmp_sk; }
                wipe(dsa_seed, sizeof(dsa_seed));
                return 0;
            }
            bool kg_ok = MlDsa44::keygen_from_seed(dsa_seed, tmp_pk, tmp_sk);
            wipe(dsa_seed, sizeof(dsa_seed));
            wipe(tmp_pk, MlDsa44::PK_BYTES);
            delete[] tmp_pk;
            uint8_t rnd[32] = {};
            if (mldsa_rnd32) {
                memcpy(rnd, mldsa_rnd32, 32);
            } else {
                for (size_t i = 0; i < 8; ++i) {
                    uint32_t w = Esp32WhiteBoxVault::hw_trng_u32();
                    memcpy(rnd + i * 4, &w, 4);
                }
            }
            bool s_ok = kg_ok && MlDsa44::sign_with_rnd(tmp_sk, digest, 32, rnd, out + 90);
            wipe(rnd, sizeof(rnd));
            wipe(tmp_sk, MlDsa44::SK_BYTES);
            delete[] tmp_sk;
            if (!s_ok) return 0;
        }

        last_catchup_req_us = now_us() - t0;
        return req_len;
    }

    // Returns: 1 = caught up OK, -1 = EVICTED / OUT GROUP (SWM6), 0 = malformed/invalid
    int process_catchup_response(const uint8_t* resp, size_t len) {
        if (len == EVICTED_NACK_LEN && memcmp(resp, "SWM6", 4) == 0) {
            wipe_group_state();
            return -1;
        }
        size_t expected = mode_catchup_resp_len(mode);
        if (!in_group || !has_pending_catchup || len != expected || memcmp(resp, "SWM5", 4) != 0) {
            return 0;
        }

        uint32_t t0 = now_us();
        size_t slen = mode_sig_len(mode);
        size_t body_len = len - slen;
        const uint8_t* sig = resp + body_len;

        // Verify Leader Ed25519 (+ ML-DSA-44 if MODE_PQ_FULL) signature bound to pending_catchup_nonce
        SHA256 sh;
        sh.reset();
        sh.update("SWMLS-CATCHUP-RESP", 18);
        sh.update(pending_catchup_nonce, 16);
        sh.update(resp, body_len);
        uint8_t sdig[32];
        sh.finalize(sdig, 32);
        if (!Ed25519::verify(sig, leaf_ed_pks[leader_leaf], sdig, 32)) return 0;
        if (uses_pq_sig(mode)) {
            if (!leaf_mldsa_pks[leader_leaf] ||
                !MlDsa44::verify(leaf_mldsa_pks[leader_leaf], sdig, 32, sig + 64)) {
                return 0;
            }
        }

        uint16_t gid        = (static_cast<uint16_t>(resp[4]) << 8) | resp[5];
        uint16_t new_epoch  = (static_cast<uint16_t>(resp[6]) << 8) | resp[7];
        uint16_t new_anchor = (static_cast<uint16_t>(resp[8]) << 8) | resp[9];
        uint8_t target_node = resp[10];
        uint16_t ev_mask    = (static_cast<uint16_t>(resp[12]) << 8) | resp[13];
        const uint8_t* th_ptr = resp + 14;
        const uint8_t* conf_claimed = resp + 46;
        const uint8_t* ct   = resp + 54;
        size_t ct_len       = body_len - 54;

        if (gid != group_id || target_node != leaf_to_node(leaf_idx) ||
            new_epoch < new_anchor || (uint16_t)(new_epoch - new_anchor) >= window_w) {
            return 0;
        }

        // Unseal leaf seed from KeyVault Arena 4 (TRNG slot-hopping!), decapsulate epoch_secret!
        uint8_t leaf_seed[32], epoch_secret[32];
        if (!tree_vault.extract_path_seed(0, leaf_seed)) return 0;
        bool ok = hybrid_unseal_secret(mode, group_id, target_node, leaf_seed, ct, ct_len, epoch_secret);
        wipe(leaf_seed, sizeof(leaf_seed));
        if (!ok) { wipe(epoch_secret, sizeof(epoch_secret)); return 0; }

        uint8_t next_init[32], anchor_key[32], anchor_salt[3], conf_calc[8];
        expand_from_epoch_secret(epoch_secret, next_init, anchor_key, anchor_salt, conf_calc);
        wipe(epoch_secret, sizeof(epoch_secret));
        if (!ct_equal(conf_calc, conf_claimed, 8)) {
            wipe(next_init, sizeof(next_init));
            wipe(anchor_key, sizeof(anchor_key));
            return 0;
        }

        // Blank evicted leaves locally & clear stale internal ancestor seeds (Arenas 5..7)
        for (size_t i = 0; i < num_leaves; ++i) {
            if ((ev_mask & (1u << i)) != 0 && nodes[leaf_to_node(i)].active) {
                blank_leaf_and_path(i);
            }
        }
        for (size_t lvl = 1; lvl < Esp32TreeKemVault::MAX_PATH_LEVELS; ++lvl) {
            tree_vault.clear_path_seed(lvl);
        }

        for (size_t i = 0; i < MAX_WINDOW_W; ++i) ring[i].wipe();
        memcpy(cached_tree_hash, th_ptr, 32);
        evicted_mask = ev_mask;
        anchor_epoch = new_anchor;
        epoch        = new_anchor;
        tree_vault.seal_init_secret(next_init);
        wipe(next_init, sizeof(next_init));
        install_epoch_key(new_anchor, new_anchor, anchor_key, anchor_salt);
        wipe(anchor_key, sizeof(anchor_key));

        if (new_epoch > new_anchor) {
            soft_ratchet_to(new_epoch, new_anchor);
        }
        has_pending_catchup = false;
        last_catchup_resp_us = now_us() - t0;
        return 1;
    }

    void wipe_group_state() {
        in_group = false;
        for (size_t i = 0; i < MAX_WINDOW_W; ++i) ring[i].wipe();
        tree_vault.clear_group_state();
        has_pending_catchup = false;
    }

    // ------------------------------------------------------------------------
    // GROUP SMEP DATA PLANE (AEAD + 3-ARENA VAULT + PER-SENDER NONCE & REPLAY)
    // ------------------------------------------------------------------------
    static void build_sender_nonce(const uint8_t epoch_salt[3], uint8_t sender_leaf,
                                   uint64_t counter, uint8_t nonce[12]) {
        nonce[0] = epoch_salt[0];
        nonce[1] = epoch_salt[1];
        nonce[2] = epoch_salt[2];
        nonce[3] = sender_leaf;
        for (int i = 0; i < 8; ++i) {
            nonce[4 + i] = static_cast<uint8_t>((counter >> ((7 - i) * 8)) & 0xFF);
        }
    }

    bool aead_encrypt_with_slot(EpochVaultSlot& slot, uint8_t sender_leaf, uint64_t counter,
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* pt, size_t pt_len, uint8_t* ct_and_tag) {
        uint32_t t0 = now_us();
        uint8_t nonce[12];
        build_sender_nonce(slot.epoch_salt, sender_leaf, counter, nonce);
        uint8_t* tag = ct_and_tag + pt_len;
        bool ok = false;

        if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
            if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
                ok = SwAes128Gcm::crypt_and_tag_whitebox(slot.vault, nonce, aad, aad_len, pt, pt_len, ct_and_tag, tag);
            } else {
                ok = SwChaCha20Poly1305::encrypt_and_tag_whitebox(slot.vault, SwAes128Gcm::SBOX, nonce, aad, aad_len, pt, pt_len, ct_and_tag, tag);
            }
        } else {
            uint8_t k[32];
            slot.vault.export_key(k);
            if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
                if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                    mbedtls_gcm_context ctx;
                    mbedtls_gcm_init(&ctx);
                    if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, k, 128) == 0) {
                        ok = (mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, pt_len,
                                                        nonce, 12, aad, aad_len, pt, ct_and_tag, 16, tag) == 0);
                    }
                    mbedtls_gcm_free(&ctx);
                } else {
                    ok = SwAes128Gcm::crypt_and_tag(k, nonce, aad, aad_len, pt, pt_len, ct_and_tag, tag);
                }
            } else {
                ok = SwChaCha20Poly1305::encrypt_and_tag(k, nonce, aad, aad_len, pt, pt_len, ct_and_tag, tag);
            }
            wipe(k, sizeof(k));
        }
        last_encrypt_us = now_us() - t0;
        return ok;
    }

    bool aead_decrypt_with_slot(EpochVaultSlot& slot, uint8_t sender_leaf, uint64_t counter,
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* ct_and_tag, size_t ct_and_tag_len,
                                uint8_t* pt_out, size_t* pt_len_out) {
        if (ct_and_tag_len < 16) return false;
        uint32_t t0 = now_us();
        size_t pt_len = ct_and_tag_len - 16;
        const uint8_t* tag = ct_and_tag + pt_len;
        uint8_t nonce[12];
        build_sender_nonce(slot.epoch_salt, sender_leaf, counter, nonce);
        bool ok = false;

        if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
            if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
                ok = SwAes128Gcm::auth_decrypt_whitebox(slot.vault, nonce, aad, aad_len, ct_and_tag, pt_len, tag, pt_out);
            } else {
                ok = SwChaCha20Poly1305::auth_decrypt_whitebox(slot.vault, SwAes128Gcm::SBOX, nonce, aad, aad_len, ct_and_tag, pt_len, tag, pt_out);
            }
        } else {
            uint8_t k[32];
            slot.vault.export_key(k);
            if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
                if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                    mbedtls_gcm_context ctx;
                    mbedtls_gcm_init(&ctx);
                    if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, k, 128) == 0) {
                        ok = (mbedtls_gcm_auth_decrypt(&ctx, pt_len, nonce, 12,
                                                       aad, aad_len, tag, 16, ct_and_tag, pt_out) == 0);
                    }
                    mbedtls_gcm_free(&ctx);
                } else {
                    ok = SwAes128Gcm::auth_decrypt(k, nonce, aad, aad_len, ct_and_tag, pt_len, tag, pt_out);
                }
            } else {
                ok = SwChaCha20Poly1305::auth_decrypt(k, nonce, aad, aad_len, ct_and_tag, pt_len, tag, pt_out);
            }
            wipe(k, sizeof(k));
        }
        *pt_len_out = ok ? pt_len : 0;
        if (!ok) wipe(pt_out, pt_len);
        last_decrypt_us = now_us() - t0;
        return ok;
    }

    size_t encrypt_group_mavlink(uint8_t sysid, uint8_t compid, uint32_t inner_msgid,
                                 const uint8_t* inner_payload, uint8_t inner_len,
                                 uint8_t* wire_out) {
        if (!in_group || inner_len > 222 || tx_counter == UINT64_MAX) return 0;
        EpochVaultSlot* slot = slot_for_epoch(epoch);
        if (!slot) return 0;

        tx_counter++;
        uint8_t seq = tx_seq++;

        uint8_t anchor_delta = static_cast<uint8_t>((epoch - anchor_epoch) & 0x0F);
        uint8_t adc = static_cast<uint8_t>(anchor_delta | ((static_cast<uint8_t>(cipher_suite) & 0x03) << 4));
        uint8_t sender_leaf = static_cast<uint8_t>(leaf_idx);

        uint8_t gh[GROUP_SEC_HEADER_LEN];
        gh[0] = static_cast<uint8_t>((group_id >> 8) & 0xFF);
        gh[1] = static_cast<uint8_t>(group_id & 0xFF);
        gh[2] = static_cast<uint8_t>((epoch >> 8) & 0xFF);
        gh[3] = static_cast<uint8_t>(epoch & 0xFF);
        gh[4] = adc;
        gh[5] = sender_leaf;
        for (int i = 0; i < 8; ++i) {
            gh[6 + i] = static_cast<uint8_t>((tx_counter >> ((7 - i) * 8)) & 0xFF);
        }

        uint8_t aad[6 + GROUP_SEC_HEADER_LEN];
        aad[0] = SMEP_MAGIC_V2;
        aad[1] = SMEP_INCOMPAT_FLAG;
        aad[2] = 0;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        memcpy(aad + 6, gh, GROUP_SEC_HEADER_LEN);

        uint8_t inner_pt[226];
        inner_pt[0] = static_cast<uint8_t>(inner_msgid & 0xFF);
        inner_pt[1] = static_cast<uint8_t>((inner_msgid >> 8) & 0xFF);
        inner_pt[2] = static_cast<uint8_t>((inner_msgid >> 16) & 0xFF);
        memcpy(inner_pt + 3, inner_payload, inner_len);
        size_t pt_len = 3 + inner_len;

        uint8_t ct_tag[245];
        if (!aead_encrypt_with_slot(*slot, sender_leaf, tx_counter, aad, sizeof(aad), inner_pt, pt_len, ct_tag)) {
            return 0;
        }
        size_t ct_tag_len = pt_len + 16;
        uint8_t sec_payload_len = static_cast<uint8_t>(GROUP_SEC_HEADER_LEN + ct_tag_len);

        wire_out[0] = SMEP_MAGIC_V2;
        wire_out[1] = sec_payload_len;
        wire_out[2] = SMEP_INCOMPAT_FLAG;
        wire_out[3] = 0;
        wire_out[4] = seq;
        wire_out[5] = sysid;
        wire_out[6] = compid;
        wire_out[7] = static_cast<uint8_t>(SMEP_CONTAINER_ID & 0xFF);
        wire_out[8] = static_cast<uint8_t>((SMEP_CONTAINER_ID >> 8) & 0xFF);
        wire_out[9] = static_cast<uint8_t>((SMEP_CONTAINER_ID >> 16) & 0xFF);
        memcpy(wire_out + 10, gh, GROUP_SEC_HEADER_LEN);
        memcpy(wire_out + 10 + GROUP_SEC_HEADER_LEN, ct_tag, ct_tag_len);

        uint16_t crc = 0xFFFF;
        size_t before_crc = 10 + sec_payload_len;
        for (size_t i = 1; i < before_crc; ++i) crc = mav_crc_accum(wire_out[i], crc);
        wire_out[before_crc]     = static_cast<uint8_t>(crc & 0xFF);
        wire_out[before_crc + 1] = static_cast<uint8_t>((crc >> 8) & 0xFF);
        return before_crc + 2;
    }

    DecryptCode decrypt_group_mavlink(
        const uint8_t* wire, size_t wire_len,
        uint8_t* out_sender_leaf, uint16_t* out_epoch, bool* out_soft_ratcheted,
        uint8_t* out_sysid, uint8_t* out_compid, uint64_t* out_counter,
        uint32_t* out_inner_msgid, uint8_t* out_payload, size_t* out_payload_len
    ) {
        if (!in_group || wire_len < 10 + GROUP_SEC_HEADER_LEN + 19 + 2 || wire[0] != SMEP_MAGIC_V2) {
            return DEC_REJECTED;
        }
        size_t sec_payload_len = wire[1];
        if (wire_len != 10 + sec_payload_len + 2 || sec_payload_len < GROUP_SEC_HEADER_LEN + 19) {
            return DEC_REJECTED;
        }
        uint8_t incompat = wire[2], compat = wire[3], seq = wire[4], sysid = wire[5], compid = wire[6];
        uint32_t outer_msgid = (uint32_t)wire[7] | ((uint32_t)wire[8] << 8) | ((uint32_t)wire[9] << 16);
        if (outer_msgid != SMEP_CONTAINER_ID || (incompat & SMEP_INCOMPAT_FLAG) == 0) return DEC_REJECTED;

        uint16_t exp_crc = (uint16_t)wire[10 + sec_payload_len] | ((uint16_t)wire[10 + sec_payload_len + 1] << 8);
        uint16_t calc_crc = 0xFFFF;
        for (size_t i = 1; i < 10 + sec_payload_len; ++i) calc_crc = mav_crc_accum(wire[i], calc_crc);
        if (calc_crc != exp_crc) return DEC_REJECTED;

        const uint8_t* gh = wire + 10;
        uint16_t gid       = (static_cast<uint16_t>(gh[0]) << 8) | gh[1];
        uint16_t pkt_epoch = (static_cast<uint16_t>(gh[2]) << 8) | gh[3];
        uint16_t anc_delta = gh[4] & 0x0F;
        uint8_t pkt_cipher = (gh[4] >> 4) & 0x03;
        uint8_t sender     = gh[5];
        uint64_t counter   = 0;
        for (int i = 0; i < 8; ++i) counter = (counter << 8) | gh[6 + i];

        if (gid != group_id || sender >= num_leaves || pkt_epoch < anc_delta ||
            pkt_cipher != static_cast<uint8_t>(cipher_suite)) {
            return DEC_REJECTED;
        }
        if ((evicted_mask & (1u << sender)) != 0) return DEC_REJECTED;
        uint16_t pkt_anchor = static_cast<uint16_t>(pkt_epoch - anc_delta);

        bool soft_ratcheted = false;
        if (pkt_epoch > epoch) {
            uint16_t ahead = static_cast<uint16_t>(pkt_epoch - epoch);
            if (ahead > window_w) return DEC_OUT_OF_WINDOW;
            if (pkt_anchor == anchor_epoch && (uint16_t)(pkt_epoch - anchor_epoch) < window_w) {
                if (!soft_ratchet_to(pkt_epoch, pkt_anchor)) return DEC_REJECTED;
                soft_ratcheted = true;
            } else {
                return DEC_NEEDS_CATCHUP;
            }
        } else if ((uint16_t)(epoch - pkt_epoch) >= window_w) {
            return DEC_OUT_OF_WINDOW;
        }

        EpochVaultSlot* slot = slot_for_epoch(pkt_epoch);
        if (!slot) return DEC_OUT_OF_WINDOW;
        if (!slot->sender_replay[sender].check(counter)) return DEC_REJECTED;

        uint8_t aad[6 + GROUP_SEC_HEADER_LEN];
        aad[0] = SMEP_MAGIC_V2;
        aad[1] = incompat;
        aad[2] = compat;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        memcpy(aad + 6, gh, GROUP_SEC_HEADER_LEN);

        uint8_t pt[240];
        size_t pt_len = 0;
        size_t ct_tag_len = sec_payload_len - GROUP_SEC_HEADER_LEN;
        if (!aead_decrypt_with_slot(*slot, sender, counter, aad, sizeof(aad),
                                    wire + 10 + GROUP_SEC_HEADER_LEN, ct_tag_len, pt, &pt_len)) {
            return DEC_REJECTED;
        }
        if (pt_len < 3) return DEC_REJECTED;
        if (!slot->sender_replay[sender].check_and_update(counter)) return DEC_REJECTED;

        if (out_sender_leaf)    *out_sender_leaf    = sender;
        if (out_epoch)          *out_epoch          = pkt_epoch;
        if (out_soft_ratcheted) *out_soft_ratcheted = soft_ratcheted;
        if (out_sysid)          *out_sysid          = sysid;
        if (out_compid)         *out_compid         = compid;
        if (out_counter)        *out_counter        = counter;
        if (out_inner_msgid)    *out_inner_msgid    = (uint32_t)pt[0] | ((uint32_t)pt[1] << 8) | ((uint32_t)pt[2] << 16);
        if (out_payload && out_payload_len) {
            size_t plen = pt_len - 3;
            memcpy(out_payload, pt + 3, plen);
            *out_payload_len = plen;
        }
        return DEC_OK;
    }
};

} // namespace SwMls
