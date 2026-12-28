#pragma once
// ============================================================================
// Embedded BeeKEM for Constrained UAV Swarms (ESP32 / ESP32-C3 / ESP32-S3, C++17)
// Classical (X25519), PQ-Hybrid (ML-KEM-512 + X25519), and PQ-DualTier (ML-DSA-44 / PQ-HMAC)
//
// 100% Bit-Exact with Rust `src/crypto/beekem.rs`:
//   - Modes: `MODE_CLASSICAL = 1`, `MODE_PQ_HYBRID = 2`, `MODE_PQ_DUAL_TIER = 3`
//   - Rootless `mlkem_ek` Elimination: omits unused 800-B `mlkem_ek` at the root node,
//     saving 800 B RAM + 800 B (3.4 ESP-NOW chunks) on EVERY `BKO1` op!
//   - Four-State `EkKind` Tree Compression: Flash DROM zero-copy leaf keys, 32-B self-path
//     hashes, dynamic 800-B heap allocation ONLY for active copath/rotated peers, freed on merge!
//   - Seed-Only Ephemeral Expansion: `0 B` idle 1,632-B `mlkem_dk` or 2,560-B `mldsa_sk` in DRAM;
//     direct-path and signing secrets stay as 32-B seeds and expand transiently on heap + zeroize!
//   - Causal Operation DAG (`MAX_DAG_OPS = 64`, 16-byte `OpId`, <= 4 parents)
//   - Conflict-Key Ratchet Tree (`MAX_LEAVES = 16`, `MAX_CONFLICTS = 4`/node)
//   - Partition-Scoped `absent_mask` + `covered_mask` soundness/completeness invariant
//   - Monotonic CRDT OR-Set `revoked_mask` permanent revocation across merges
//   - 4-Slot Active Causal Traffic Key Ring (`KeySlot32`, zeroized on overwrite/revoke)
//   - `"SC"` 250-B ESP-NOW chunker with 8-bit `frame_tag` reassembly guard & `BKN1` chunk NACK
//   - `SwarmPartitionTracker` with RSSI/Timeout Hysteresis for real ESP-NOW Broadcast
// ============================================================================

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <new>

#include <SHA256.h>
#include <Curve25519.h>
#include <Ed25519.h>

#include "ml_kem_512.h"
#include "ml_dsa_44.h"
#include "sec_mavlink_esp32.h"

namespace BeeKem {

static constexpr size_t MAX_LEAVES        = 16;
static constexpr size_t MAX_NODES         = 2 * MAX_LEAVES - 1; // 31
static constexpr size_t MAX_DEPTH         = 4;
static constexpr size_t MAX_CONFLICTS     = 4;
static constexpr size_t MAX_PARENTS       = 4;
static constexpr size_t MAX_DAG_OPS       = 64;
static constexpr size_t MAX_CACHED_RAW    = 4; // Bounded for PQ-Hybrid (~17-27 KiB max heap)
static constexpr size_t MAX_PENDING_OPS   = 4;
static constexpr size_t MAX_ACTIVE_KEYS   = 4;

static constexpr size_t OP_ID_LEN         = 16;
static constexpr size_t KEY_ID_LEN        = 4;
static constexpr size_t BK_GROUP_HDR_LEN  = 16;

static constexpr size_t FILTER_TAG_LEN    = 4;  // 32-bit fast-reject HMAC-SHA256 admission tag
static constexpr size_t CHUNK_HEADER_LEN  = 12; // "SC"(2) + wire_gid(2) + idx(1) + total(1) + last_len(1) + tag(1) + ftag(4)
static constexpr size_t CHUNK_MAX_PAYLOAD = 238; // 12 + 238 = 250 B (ESP-NOW v1 MTU)
static constexpr size_t MAX_CHUNKS        = 64;
static constexpr size_t MAX_FRAME_BYTES   = MAX_CHUNKS * CHUNK_MAX_PAYLOAD; // 15,232 B
static constexpr size_t MAX_OP_BYTES      = MAX_FRAME_BYTES;
static constexpr size_t REASM_SLOTS       = 2;  // 2-slot LRU multi-frame reassembler

static constexpr size_t CLASSICAL_PK_LEN      = 33; // 1 + 32
static constexpr size_t CLASSICAL_CT_LEN      = 38; // 1 + 1 + 4 + 32 (shared op_eph_x25519_pk!)
static constexpr size_t PQ_HYBRID_PK_NONROOT  = 1 + 32 + MlKem512::EK_BYTES; // 833 B
static constexpr size_t PQ_HYBRID_PK_ROOT     = 1 + 32; // 33 B (Rootless mlkem_ek!)
static constexpr size_t PQ_HYBRID_CT_LEN            = 1 + 1 + 4 + MlKem512::CT_BYTES + 32; // 806 B
static constexpr size_t SYNC_REQ_LEN                = 28; // "BKQ1"(4) + wire_gid(2) + leaf(1) + rsv(1) + op_id(16) + tag(4)
static constexpr size_t NACK_LEN                    = 20; // "BKN1"(4) + wire_gid(2) + ftag(1) + total(1) + missing_mask(8) + tag(4)
static constexpr size_t PQ_HMAC_LEN                 = 32;
static constexpr size_t JOIN_PAYLOAD_CLASSICAL_LEN  = 1 + 32 + 32; // 65 B
static constexpr size_t JOIN_PAYLOAD_PQ_HYBRID_LEN  = 1 + 32 + 32 + MlKem512::EK_BYTES; // 865 B
static constexpr size_t JOIN_PAYLOAD_PQ_DUAL_LEN    = 1 + 32 + 32 + MlKem512::EK_BYTES + MlDsa44::PK_BYTES; // 2,177 B

static constexpr uint8_t OP_FLAG_SPLIT        = 0x01;
static constexpr uint8_t OP_FLAG_MERGE        = 0x02;
static constexpr uint8_t OP_FLAG_REVOKE       = 0x04;
static constexpr uint8_t OP_FLAG_JOIN         = 0x08;
static constexpr uint8_t OP_FLAG_AUTH_PQ_HMAC = 0x10;
static constexpr uint8_t OP_FLAG_AUTH_MLDSA   = 0x20;

static constexpr uint8_t SMEP_MAGIC_V2       = 0xFD;
static constexpr uint8_t SMEP_INCOMPAT_FLAG  = 0x80;
static constexpr uint32_t SMEP_CONTAINER_ID  = 0x00FE00;

enum Mode : uint8_t {
    MODE_CLASSICAL    = 1,
    MODE_PQ_HYBRID    = 2,
    MODE_PQ_DUAL_TIER = 3, // ML-KEM-512 + X25519 + Risk-Adaptive Tier-1 PQ-HMAC (+32B) / Tier-2 ML-DSA-44 (+2,420B)
};

inline bool mode_is_pq(Mode m) { return m == MODE_PQ_HYBRID || m == MODE_PQ_DUAL_TIER; }
inline bool mode_is_dual_tier(Mode m) { return m == MODE_PQ_DUAL_TIER; }

enum ApplyStatus : int8_t {
    APPLY_ERR             = -1,
    APPLY_DUPLICATE       = 0,
    APPLY_OK_NO_KEY       = 1, // Valid cross-partition op (strict backward secrecy: no key!)
    APPLY_OK_DECRYPTED    = 2, // Decrypted root key & installed in active traffic key ring
    APPLY_MISSING_PARENTS = 3, // Buffered in pending queue; caller should emit BKQ1
    APPLY_REVOKED_SELF    = 4, // Self permanently revoked -> group key slots zeroized!
};

enum DecryptCode : uint8_t {
    DEC_OK          = 0,
    DEC_UNKNOWN_KEY = 1,
    DEC_REJECTED    = 2,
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

inline bool is_all_zero(const uint8_t* p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

inline uint16_t get_u16_be(const uint8_t* p) {
    return (static_cast<uint16_t>(p[0]) << 8) | p[1];
}
inline uint32_t get_u32_be(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
inline void put_u16_be(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}
inline void put_u32_be(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

// ============================================================================
// CRYPTOGRAPHIC KDF & X25519 SEAL PRIMITIVES (BIT-EXACT WITH RUST)
// ============================================================================

inline void hmac_sha256(const uint8_t* key, size_t klen,
                        const uint8_t* m1, size_t l1,
                        const uint8_t* m2, size_t l2,
                        uint8_t out[32]) {
    uint8_t kblock[64];
    memset(kblock, 0, 64);
    if (klen > 64) {
        SHA256 h;
        h.reset();
        h.update(key, klen);
        h.finalize(kblock, 32);
    } else if (klen > 0) {
        memcpy(kblock, key, klen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5C;
    }
    uint8_t inner[32];
    SHA256 hi;
    hi.reset();
    hi.update(ipad, 64);
    if (l1 > 0) hi.update(m1, l1);
    if (l2 > 0) hi.update(m2, l2);
    hi.finalize(inner, 32);

    SHA256 ho;
    ho.reset();
    ho.update(opad, 64);
    ho.update(inner, 32);
    ho.finalize(out, 32);

    wipe(kblock, sizeof(kblock));
    wipe(ipad, sizeof(ipad));
    wipe(opad, sizeof(opad));
    wipe(inner, sizeof(inner));
}

inline void hmac_sha256_3(const uint8_t* key, size_t klen,
                          const uint8_t* m1, size_t l1,
                          const uint8_t* m2, size_t l2,
                          const uint8_t* m3, size_t l3,
                          uint8_t out[32]) {
    uint8_t kblock[64];
    memset(kblock, 0, 64);
    if (klen > 64) {
        SHA256 h;
        h.reset();
        h.update(key, klen);
        h.finalize(kblock, 32);
    } else if (klen > 0) {
        memcpy(kblock, key, klen);
    }
    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = kblock[i] ^ 0x36;
        opad[i] = kblock[i] ^ 0x5C;
    }
    uint8_t inner[32];
    SHA256 hi;
    hi.reset();
    hi.update(ipad, 64);
    if (l1 > 0) hi.update(m1, l1);
    if (l2 > 0) hi.update(m2, l2);
    if (l3 > 0) hi.update(m3, l3);
    hi.finalize(inner, 32);

    SHA256 ho;
    ho.reset();
    ho.update(opad, 64);
    ho.update(inner, 32);
    ho.finalize(out, 32);

    wipe(kblock, sizeof(kblock));
    wipe(ipad, sizeof(ipad));
    wipe(opad, sizeof(opad));
    wipe(inner, sizeof(inner));
}

inline void hkdf_extract(const uint8_t* salt, size_t slen,
                         const uint8_t* ikm, size_t ilen, uint8_t prk[32]) {
    hmac_sha256(salt, slen, ikm, ilen, nullptr, 0, prk);
}

inline void hkdf_expand_32(const uint8_t prk[32], const uint8_t* info, size_t ilen, uint8_t out[32]) {
    uint8_t ctr = 0x01;
    hmac_sha256(prk, 32, info, ilen, &ctr, 1, out);
}

inline void sha256_two(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[32]) {
    SHA256 h;
    h.reset();
    if (alen > 0) h.update(a, alen);
    if (blen > 0) h.update(b, blen);
    h.finalize(out, 32);
}

inline void derive_x25519_from_seed(const uint8_t seed[32], uint8_t out_sk[32], uint8_t out_pk[32]) {
    hkdf_expand_32(seed, reinterpret_cast<const uint8_t*>("BEEKEM-X25519-SK"), 16, out_sk);
    out_sk[0]  &= 248;
    out_sk[31] &= 127;
    out_sk[31] |= 64;
    uint8_t sk_copy[32];
    memcpy(sk_copy, out_sk, 32);
    Curve25519::eval(out_pk, sk_copy, nullptr);
    wipe(sk_copy, sizeof(sk_copy));
}

// Zero-allocation FIPS 203 §7.2 encapsulation key modulus check (all 12-bit coeffs < 3329)
inline bool is_valid_mlkem_ek(const uint8_t ek[MlKem512::EK_BYTES]) {
    for (size_t p = 0; p < MlKem512::K; ++p) {
        const uint8_t* a = ek + p * 384;
        for (size_t i = 0; i < 128; ++i) {
            uint16_t d1 = static_cast<uint16_t>(a[3 * i]) |
                          (static_cast<uint16_t>(a[3 * i + 1] & 0x0Fu) << 8);
            uint16_t d2 = static_cast<uint16_t>(a[3 * i + 1] >> 4) |
                          (static_cast<uint16_t>(a[3 * i + 2]) << 4);
            if (d1 >= 3329u || d2 >= 3329u) return false;
        }
    }
    return true;
}

inline void derive_mlkem_seed64(const uint8_t node_seed[32], uint8_t out_seed64[MlKem512::SEED_BYTES]) {
    hkdf_expand_32(node_seed, reinterpret_cast<const uint8_t*>("BEEKEM-MLKEM-D"), 14, out_seed64);
    hkdf_expand_32(node_seed, reinterpret_cast<const uint8_t*>("BEEKEM-MLKEM-Z"), 14, out_seed64 + 32);
}

// Expand ML-KEM-512 encapsulation key from 32-B seed using transient heap dk (0 B idle DRAM, stack-safe)
inline bool derive_mlkem_ek_from_seed(const uint8_t node_seed[32], uint8_t out_ek[MlKem512::EK_BYTES]) {
    uint8_t* dk = new (std::nothrow) uint8_t[MlKem512::DK_BYTES];
    if (!dk) return false;
    uint8_t seed64[MlKem512::SEED_BYTES];
    derive_mlkem_seed64(node_seed, seed64);
    bool ok = MlKem512::keygen_from_seed(seed64, out_ek, dk);
    wipe(seed64, sizeof(seed64));
    wipe(dk, MlKem512::DK_BYTES);
    delete[] dk;
    return ok;
}

inline void derive_mldsa_seed(const uint8_t ed25519_seed[32], uint8_t out_xi[MlDsa44::SEED_BYTES]) {
    hkdf_expand_32(ed25519_seed, reinterpret_cast<const uint8_t*>("BEEKEM-MLDSA44-SEED"), 19, out_xi);
}

inline bool is_valid_mldsa_pk(const uint8_t* pk) {
    return pk != nullptr && !is_all_zero(pk, MlDsa44::PK_BYTES);
}

inline bool derive_mldsa_pk_from_ed_seed(const uint8_t ed25519_seed[32], uint8_t out_pk[MlDsa44::PK_BYTES]) {
    uint8_t* sk = new (std::nothrow) uint8_t[MlDsa44::SK_BYTES];
    if (!sk) return false;
    uint8_t xi[MlDsa44::SEED_BYTES];
    derive_mldsa_seed(ed25519_seed, xi);
    bool ok = MlDsa44::keygen_from_seed(xi, out_pk, sk);
    wipe(xi, sizeof(xi));
    wipe(sk, MlDsa44::SK_BYTES);
    delete[] sk;
    return ok;
}

// Transiently expand 2,560-B ML-DSA-44 secret key from 32-B seed xi, sign deterministically, and zeroize!
inline bool sign_mldsa_from_seed(const uint8_t xi[MlDsa44::SEED_BYTES],
                                 const uint8_t* msg, size_t msg_len,
                                 uint8_t out_sig[MlDsa44::SIG_BYTES]) {
    struct DsaBuf {
        uint8_t pk[MlDsa44::PK_BYTES];
        uint8_t sk[MlDsa44::SK_BYTES];
    };
    DsaBuf* b = new (std::nothrow) DsaBuf();
    if (!b) return false;
    uint8_t zero_rnd[32] = {};
    bool ok = MlDsa44::keygen_from_seed(xi, b->pk, b->sk) &&
              MlDsa44::sign_with_rnd(b->sk, msg, msg_len, zero_rnd, out_sig);
    wipe(b, sizeof(DsaBuf));
    delete b;
    return ok;
}

inline void derive_reunion_key_from_root(
    uint16_t gid, const uint8_t op_id[OP_ID_LEN], const uint8_t root_secret[32],
    uint8_t out_key[32]
) {
    uint8_t prk[32], info[32];
    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-REUN-SALT"), 16, root_secret, 32, prk);
    memcpy(info, "BEEKEM-REUN-K1", 14);
    put_u16_be(info + 14, gid);
    memcpy(info + 16, op_id, OP_ID_LEN);
    hkdf_expand_32(prk, info, sizeof(info), out_key);
    wipe(prk, sizeof(prk));
}

inline void derive_filter_key_from_root(
    uint16_t gid, const uint8_t op_id[OP_ID_LEN], const uint8_t root_secret[32],
    uint8_t out_key[32]
) {
    uint8_t prk[32], info[32];
    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-FLT-SALT"), 15, root_secret, 32, prk);
    memcpy(info, "BEEKEM-FLTK-V1", 14);
    put_u16_be(info + 14, gid);
    memcpy(info + 16, op_id, OP_ID_LEN);
    hkdf_expand_32(prk, info, sizeof(info), out_key);
    wipe(prk, sizeof(prk));
}

inline uint16_t derive_wire_gid(const uint8_t filter_key[32], uint16_t gid) {
    uint8_t info[16], out[32];
    memcpy(info, "BEEKEM-WGID-V1", 14);
    put_u16_be(info + 14, gid);
    hkdf_expand_32(filter_key, info, sizeof(info), out);
    uint16_t wg = get_u16_be(out);
    wipe(out, sizeof(out));
    return wg;
}

inline void compute_filter_tag(const uint8_t filter_key[32], const char domain13[14],
                               const uint8_t* p1, size_t l1,
                               const uint8_t* p2, size_t l2,
                               uint8_t out_tag[FILTER_TAG_LEN]) {
    uint8_t full[32];
    hmac_sha256_3(filter_key, 32,
                  reinterpret_cast<const uint8_t*>(domain13), 13,
                  p1, l1, p2, l2, full);
    memcpy(out_tag, full, FILTER_TAG_LEN);
    wipe(full, sizeof(full));
}

inline bool ct_equal_4(const uint8_t a[4], const uint8_t b[4]) {
    uint8_t diff = 0;
    for (int i = 0; i < 4; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

struct SwarmFilterSlot {
    bool     valid    = false;
    uint16_t wire_gid = 0;
    uint8_t  key[32]  = {};

    void clear() {
        valid = false;
        wire_gid = 0;
        wipe(key, sizeof(key));
    }

    void set_from_root(uint16_t gid, const uint8_t op_id[OP_ID_LEN], const uint8_t root_secret[32]) {
        derive_filter_key_from_root(gid, op_id, root_secret, key);
        wire_gid = derive_wire_gid(key, gid);
        valid = true;
    }
};

inline void compute_pq_hmac(const uint8_t reunion_key[32], const uint8_t* body, size_t body_len,
                            uint8_t out_mac[PQ_HMAC_LEN]) {
    hmac_sha256(reunion_key, 32,
                reinterpret_cast<const uint8_t*>("BEEKEM-PQHMAC-V1"), 16,
                body, body_len, out_mac);
}

inline void compute_join_leaf_init_op_id(uint16_t gid, uint8_t join_leaf, uint8_t out[OP_ID_LEN]) {
    SHA256 h;
    h.reset();
    h.update("BEEKEM-JOIN-LEAF", 16);
    uint8_t hdr[3] = {static_cast<uint8_t>(gid >> 8), static_cast<uint8_t>(gid & 0xFF), join_leaf};
    h.update(hdr, 3);
    uint8_t full[32];
    h.finalize(full, 32);
    memcpy(out, full, OP_ID_LEN);
}

inline bool ct_equal_32(const uint8_t a[32], const uint8_t b[32]) {
    uint8_t diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

inline bool seal_x25519_secret_shared_eph(
    uint16_t gid, uint8_t target_node, const uint8_t target_op_prefix[4],
    const uint8_t target_xpk[32], const uint8_t secret[32], const uint8_t clamped_eph_sk[32],
    uint8_t out_masked[32]
) {
    uint8_t esk_c[32], ss[32];
    memcpy(esk_c, clamped_eph_sk, 32);
    Curve25519::eval(ss, esk_c, target_xpk);
    wipe(esk_c, sizeof(esk_c));
    if (is_all_zero(ss, 32)) {
        wipe(ss, sizeof(ss));
        return false;
    }

    uint8_t info[20];
    memcpy(info, "BEEKEM-WRAP01", 13);
    put_u16_be(info + 13, gid);
    info[15] = target_node;
    memcpy(info + 16, target_op_prefix, 4);

    uint8_t prk[32], mask[32];
    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-WRAP-SALT"), 16, ss, 32, prk);
    hkdf_expand_32(prk, info, sizeof(info), mask);
    for (int i = 0; i < 32; ++i) out_masked[i] = secret[i] ^ mask[i];

    wipe(ss, sizeof(ss));
    wipe(prk, sizeof(prk));
    wipe(mask, sizeof(mask));
    return true;
}

inline bool seal_hybrid_secret_shared_eph(
    uint16_t gid, uint8_t target_node, const uint8_t target_op_prefix[4],
    const uint8_t target_xpk[32], const uint8_t target_mlkem_ek[MlKem512::EK_BYTES],
    const uint8_t secret[32], const uint8_t clamped_eph_sk[32], const uint8_t mlkem_m[32],
    uint8_t out_mlkem_ct[MlKem512::CT_BYTES], uint8_t out_masked[32]
) {
    if (!target_mlkem_ek || !is_valid_mlkem_ek(target_mlkem_ek)) return false;

    uint8_t esk_c[32], ss_x[32];
    memcpy(esk_c, clamped_eph_sk, 32);
    Curve25519::eval(ss_x, esk_c, target_xpk);
    wipe(esk_c, sizeof(esk_c));
    if (is_all_zero(ss_x, 32)) {
        wipe(ss_x, sizeof(ss_x));
        return false;
    }

    uint8_t ss_pq[MlKem512::SS_BYTES];
    if (!MlKem512::encaps_deterministic(target_mlkem_ek, mlkem_m, out_mlkem_ct, ss_pq)) {
        wipe(ss_x, sizeof(ss_x));
        wipe(ss_pq, sizeof(ss_pq));
        return false;
    }

    uint8_t ikm[64], prk[32], mask[32], info[20];
    memcpy(ikm, ss_x, 32);
    memcpy(ikm + 32, ss_pq, 32);
    wipe(ss_x, sizeof(ss_x));
    wipe(ss_pq, sizeof(ss_pq));

    memcpy(info, "BEEKEM-PQWRP1", 13);
    put_u16_be(info + 13, gid);
    info[15] = target_node;
    memcpy(info + 16, target_op_prefix, 4);

    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-PQ-SALT01"), 16, ikm, sizeof(ikm), prk);
    wipe(ikm, sizeof(ikm));
    hkdf_expand_32(prk, info, sizeof(info), mask);
    wipe(prk, sizeof(prk));

    for (int i = 0; i < 32; ++i) out_masked[i] = secret[i] ^ mask[i];
    wipe(mask, sizeof(mask));
    return true;
}

inline bool unseal_hybrid_secret(
    uint16_t gid, uint8_t target_node, const uint8_t target_op_prefix[4],
    const uint8_t my_seed[32], const uint8_t eph_pk[32],
    const uint8_t mlkem_ct[MlKem512::CT_BYTES], const uint8_t masked[32],
    uint8_t out_secret[32]
) {
    uint8_t xsk[32], xpk_unused[32], ss_x[32];
    derive_x25519_from_seed(my_seed, xsk, xpk_unused);
    Curve25519::eval(ss_x, xsk, eph_pk);
    wipe(xsk, sizeof(xsk));
    if (is_all_zero(ss_x, 32)) {
        wipe(ss_x, sizeof(ss_x));
        return false;
    }

    // Transient heap workspace: 1,632-B mlkem_dk exists ONLY for ~4 ms and is volatile-wiped!
    struct PqDecapsBuf {
        uint8_t ek[MlKem512::EK_BYTES];
        uint8_t dk[MlKem512::DK_BYTES];
    };
    PqDecapsBuf* w = new (std::nothrow) PqDecapsBuf();
    if (!w) {
        wipe(ss_x, sizeof(ss_x));
        return false;
    }
    uint8_t seed64[MlKem512::SEED_BYTES];
    uint8_t ss_pq[MlKem512::SS_BYTES];
    derive_mlkem_seed64(my_seed, seed64);
    bool ok = MlKem512::keygen_from_seed(seed64, w->ek, w->dk) &&
              MlKem512::decaps(w->dk, mlkem_ct, ss_pq);
    wipe(seed64, sizeof(seed64));
    wipe(w, sizeof(PqDecapsBuf));
    delete w;
    if (!ok) {
        wipe(ss_x, sizeof(ss_x));
        wipe(ss_pq, sizeof(ss_pq));
        return false;
    }

    uint8_t ikm[64], prk[32], mask[32], info[20];
    memcpy(ikm, ss_x, 32);
    memcpy(ikm + 32, ss_pq, 32);
    wipe(ss_x, sizeof(ss_x));
    wipe(ss_pq, sizeof(ss_pq));

    memcpy(info, "BEEKEM-PQWRP1", 13);
    put_u16_be(info + 13, gid);
    info[15] = target_node;
    memcpy(info + 16, target_op_prefix, 4);

    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-PQ-SALT01"), 16, ikm, sizeof(ikm), prk);
    wipe(ikm, sizeof(ikm));
    hkdf_expand_32(prk, info, sizeof(info), mask);
    wipe(prk, sizeof(prk));

    for (int i = 0; i < 32; ++i) out_secret[i] = masked[i] ^ mask[i];
    wipe(mask, sizeof(mask));
    return true;
}

inline bool unseal_x25519_secret(
    uint16_t gid, uint8_t target_node, const uint8_t target_op_prefix[4],
    const uint8_t my_seed[32], const uint8_t eph_pk[32], const uint8_t masked[32],
    uint8_t out_secret[32]
) {
    uint8_t xsk[32], xpk_unused[32], ss[32];
    derive_x25519_from_seed(my_seed, xsk, xpk_unused);
    Curve25519::eval(ss, xsk, eph_pk);
    wipe(xsk, sizeof(xsk));
    if (is_all_zero(ss, 32)) return false;

    uint8_t info[20];
    memcpy(info, "BEEKEM-WRAP01", 13);
    put_u16_be(info + 13, gid);
    info[15] = target_node;
    memcpy(info + 16, target_op_prefix, 4);

    uint8_t prk[32], mask[32];
    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-WRAP-SALT"), 16, ss, 32, prk);
    hkdf_expand_32(prk, info, sizeof(info), mask);
    for (int i = 0; i < 32; ++i) out_secret[i] = masked[i] ^ mask[i];

    wipe(ss, sizeof(ss));
    wipe(prk, sizeof(prk));
    wipe(mask, sizeof(mask));
    return true;
}

inline void derive_root_traffic_key(
    uint16_t gid, const uint8_t op_id[OP_ID_LEN], const uint8_t root_secret[32],
    uint8_t out_key[32], uint8_t out_salt[3], uint16_t* out_obf_gid
) {
    uint8_t prk[32], ctx[30], tmp[32];
    hkdf_extract(reinterpret_cast<const uint8_t*>("BEEKEM-ROOT-SALT"), 16, root_secret, 32, prk);

    memcpy(ctx, "BEEKEM-DATA1", 12);
    put_u16_be(ctx + 12, gid);
    memcpy(ctx + 14, op_id, OP_ID_LEN);
    hkdf_expand_32(prk, ctx, sizeof(ctx), out_key);

    memcpy(ctx, "BEEKEM-SALT1", 12);
    put_u16_be(ctx + 12, gid);
    memcpy(ctx + 14, op_id, OP_ID_LEN);
    hkdf_expand_32(prk, ctx, sizeof(ctx), tmp);
    memcpy(out_salt, tmp, 3);

    memcpy(ctx, "BEEKEM-GIDM1", 12);
    put_u16_be(ctx + 12, gid);
    memcpy(ctx + 14, op_id, OP_ID_LEN);
    hkdf_expand_32(prk, ctx, sizeof(ctx), tmp);
    if (out_obf_gid) *out_obf_gid = static_cast<uint16_t>(gid ^ get_u16_be(tmp));

    wipe(prk, sizeof(prk));
    wipe(tmp, sizeof(tmp));
}

inline void compute_op_id(const uint8_t* body, size_t body_len, uint8_t out[OP_ID_LEN]) {
    uint8_t full[32];
    sha256_two(reinterpret_cast<const uint8_t*>("BEEKEM-OPID-V1"), 14, body, body_len, full);
    memcpy(out, full, OP_ID_LEN);
}

inline void compute_genesis_op_id(uint16_t gid, size_t n_leaves,
                                  const uint8_t init_secret[32], uint8_t out[OP_ID_LEN]) {
    SHA256 h;
    h.reset();
    h.update("BEEKEM-GENESIS-V1", 17);
    uint8_t hdr[3] = {static_cast<uint8_t>(gid >> 8), static_cast<uint8_t>(gid & 0xFF), static_cast<uint8_t>(n_leaves)};
    h.update(hdr, 3);
    h.update(init_secret, 32);
    uint8_t full[32];
    h.finalize(full, 32);
    memcpy(out, full, OP_ID_LEN);
}

// ============================================================================
// LEFT-BALANCED BINARY TREE MATH
// ============================================================================
inline bool is_valid_swarm_size(size_t n) { return n == 2 || n == 4 || n == 8 || n == 16; }
inline size_t node_count(size_t n) { return 2 * n - 1; }
inline size_t leaf_to_node(size_t l) { return 2 * l; }
inline bool is_leaf(size_t x) { return (x & 1u) == 0; }
inline uint32_t node_level(size_t x) {
    if (is_leaf(x)) return 0;
    uint32_t k = 0;
    while (((x >> k) & 1u) == 1u) ++k;
    return k;
}
inline size_t tree_depth(size_t n) {
    size_t d = 0;
    while ((size_t(1) << d) < n) ++d;
    return d;
}
inline size_t root_node(size_t n) { return n - 1; }
inline size_t left_child(size_t x) { return x ^ (size_t(1) << (node_level(x) - 1)); }
inline size_t right_child(size_t x) { return x ^ (size_t(3) << (node_level(x) - 1)); }
inline bool parent_node(size_t x, size_t n, size_t* out) {
    if (x == root_node(n)) return false;
    uint32_t k = node_level(x);
    size_t b = (x >> (k + 1)) & 1u;
    *out = (x | (size_t(1) << k)) & ~(b << (k + 1));
    return true;
}
inline bool sibling_node(size_t x, size_t n, size_t* out) {
    size_t p = 0;
    if (!parent_node(x, n, &p)) return false;
    size_t l = left_child(p), r = right_child(p);
    *out = (x == l) ? r : l;
    return true;
}
inline uint16_t subtree_leaf_mask(size_t x) {
    if (is_leaf(x)) return static_cast<uint16_t>(1u << (x / 2));
    return static_cast<uint16_t>(subtree_leaf_mask(left_child(x)) | subtree_leaf_mask(right_child(x)));
}
inline uint16_t all_leaves_mask(size_t n) {
    return (n >= 16) ? 0xFFFFu : static_cast<uint16_t>((1u << n) - 1u);
}
inline size_t direct_path(size_t leaf, size_t n, size_t out[MAX_DEPTH]) {
    size_t cur = leaf_to_node(leaf), p = 0, cnt = 0;
    while (parent_node(cur, n, &p) && cnt < MAX_DEPTH) {
        out[cnt++] = p;
        cur = p;
    }
    return cnt;
}
inline size_t copath(size_t leaf, size_t n, size_t out[MAX_DEPTH]) {
    size_t cur = leaf_to_node(leaf), s = 0, p = 0, cnt = 0;
    while (sibling_node(cur, n, &s) && cnt < MAX_DEPTH) {
        out[cnt++] = s;
        parent_node(cur, n, &p);
        cur = p;
    }
    return cnt;
}

// ============================================================================
// AUTHENTICATED 12-BYTE "SC" 250-BYTE CHUNKING & 2-SLOT LRU REASSEMBLER
// ============================================================================
inline uint8_t compute_frame_tag(const uint8_t* frame, size_t len) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < len; ++i) {
        h ^= frame[i];
        h *= 16777619u;
    }
    return static_cast<uint8_t>((h ^ (h >> 8) ^ (h >> 16) ^ (h >> 24)) & 0xFFu);
}

inline size_t chunk_count(size_t frame_len) {
    if (frame_len <= CHUNK_MAX_PAYLOAD) return 1;
    return (frame_len + CHUNK_MAX_PAYLOAD - 1) / CHUNK_MAX_PAYLOAD;
}

inline size_t build_chunk_filtered(const uint8_t* frame, size_t frame_len, size_t idx,
                                   const SwarmFilterSlot& flt, uint8_t out_pkt[250]) {
    if (frame_len <= CHUNK_MAX_PAYLOAD) {
        if (idx != 0) return 0;
        memcpy(out_pkt, frame, frame_len);
        return frame_len;
    }
    size_t total = chunk_count(frame_len);
    if (idx >= total || total > MAX_CHUNKS || frame_len > MAX_FRAME_BYTES || !flt.valid) return 0;
    size_t offset = idx * CHUNK_MAX_PAYLOAD;
    size_t slice = frame_len - offset;
    if (slice > CHUNK_MAX_PAYLOAD) slice = CHUNK_MAX_PAYLOAD;
    uint8_t last_len = static_cast<uint8_t>(frame_len - (total - 1) * CHUNK_MAX_PAYLOAD);
    out_pkt[0] = 'S';
    out_pkt[1] = 'C';
    put_u16_be(out_pkt + 2, flt.wire_gid);
    out_pkt[4] = static_cast<uint8_t>(idx);
    out_pkt[5] = static_cast<uint8_t>(total);
    out_pkt[6] = last_len;
    out_pkt[7] = compute_frame_tag(frame, frame_len);
    compute_filter_tag(flt.key, "BEEKEM-F-SC01", out_pkt, 8, frame + offset, slice, out_pkt + 8);
    memcpy(out_pkt + CHUNK_HEADER_LEN, frame + offset, slice);
    return CHUNK_HEADER_LEN + slice;
}

class Reassembler {
    struct Slot {
        uint8_t*        buf = nullptr;
        size_t          cap = 0;
        bool            active = false;
        uint16_t        wire_gid = 0;
        SwarmFilterSlot filter_slot;
        uint8_t         total_chunks = 0;
        size_t          total_len = 0;
        uint8_t         frame_tag = 0;
        uint64_t        received_mask = 0;
        uint32_t        started_ms = 0;
        uint32_t        last_rx_ms = 0;

        ~Slot() { delete[] buf; filter_slot.clear(); }

        void reset() {
            active = false;
            received_mask = 0;
            total_len = 0;
            filter_slot.clear();
        }

        uint64_t missing_mask() const {
            if (!active || total_chunks == 0) return 0;
            uint64_t full_mask = (total_chunks == 64) ? ~0ULL : ((1ULL << total_chunks) - 1ULL);
            return full_mask & ~received_mask;
        }
    };

    Slot slots[REASM_SLOTS];

public:
    uint32_t last_filter_reject_us = 0;

    Reassembler() = default;
    ~Reassembler() = default;
    Reassembler(const Reassembler&) = delete;
    Reassembler& operator=(const Reassembler&) = delete;

    void reset() {
        for (size_t i = 0; i < REASM_SLOTS; ++i) slots[i].reset();
    }

    const uint8_t* feed_chunk_filtered(
        const uint8_t* pkt, size_t len, uint32_t now_ms,
        const SwarmFilterSlot& cur_flt, const SwarmFilterSlot& prev_flt,
        bool strict_filter, size_t* out_len
    ) {
        uint32_t t0 = now_us();
        if (len <= CHUNK_HEADER_LEN || pkt[0] != 'S' || pkt[1] != 'C') return nullptr;
        uint16_t wgid = get_u16_be(pkt + 2);
        uint8_t idx = pkt[4];
        uint8_t total = pkt[5];
        size_t last_len = pkt[6];
        uint8_t ftag = pkt[7];
        const uint8_t* tag = pkt + 8;
        const uint8_t* payload = pkt + CHUNK_HEADER_LEN;
        size_t plen = len - CHUNK_HEADER_LEN;

        if (total < 2 || total > MAX_CHUNKS || idx >= total || last_len == 0 || last_len > CHUNK_MAX_PAYLOAD) {
            return nullptr;
        }
        size_t tlen = static_cast<size_t>(total - 1) * CHUNK_MAX_PAYLOAD + last_len;
        if (tlen > MAX_FRAME_BYTES) return nullptr;
        size_t offset = static_cast<size_t>(idx) * CHUNK_MAX_PAYLOAD;
        size_t expected = (static_cast<size_t>(idx + 1) == static_cast<size_t>(total)) ? last_len : CHUNK_MAX_PAYLOAD;
        if (plen != expected) return nullptr;

        // Fast-reject L2 admission gate (~25 us) BEFORE mutating any reassembly slot!
        const SwarmFilterSlot* matched = nullptr;
        const SwarmFilterSlot* cands[2] = {&cur_flt, &prev_flt};
        for (int c = 0; c < 2; ++c) {
            if (cands[c]->valid && cands[c]->wire_gid == wgid) {
                uint8_t exp_tag[FILTER_TAG_LEN];
                compute_filter_tag(cands[c]->key, "BEEKEM-F-SC01", pkt, 8, payload, plen, exp_tag);
                bool ok = ct_equal_4(exp_tag, tag);
                wipe(exp_tag, sizeof(exp_tag));
                if (ok) {
                    matched = cands[c];
                    break;
                }
            }
        }
        if (!matched) {
            if (strict_filter) {
                last_filter_reject_us = now_us() - t0;
                return nullptr;
            }
            matched = &cur_flt;
        }

        // Expire stale slots (>5 s)
        for (size_t i = 0; i < REASM_SLOTS; ++i) {
            if (slots[i].active && (now_ms - slots[i].started_ms) > 5000) {
                slots[i].reset();
            }
        }

        // 1. Match existing active slot
        int chosen = -1;
        for (size_t i = 0; i < REASM_SLOTS; ++i) {
            if (slots[i].active &&
                slots[i].wire_gid == wgid &&
                slots[i].total_chunks == total &&
                slots[i].total_len == tlen &&
                slots[i].frame_tag == ftag) {
                chosen = static_cast<int>(i);
                break;
            }
        }

        // 2. Otherwise pick an inactive slot or evict LRU slot
        if (chosen < 0) {
            for (size_t i = 0; i < REASM_SLOTS; ++i) {
                if (!slots[i].active) { chosen = static_cast<int>(i); break; }
            }
            if (chosen < 0) {
                chosen = 0;
                for (size_t i = 1; i < REASM_SLOTS; ++i) {
                    if ((now_ms - slots[i].last_rx_ms) > (now_ms - slots[chosen].last_rx_ms)) {
                        chosen = static_cast<int>(i);
                    }
                }
            }
            Slot& s = slots[chosen];
            if (s.cap < tlen) {
                delete[] s.buf;
                s.buf = new (std::nothrow) uint8_t[tlen];
                if (!s.buf) { s.cap = 0; s.reset(); return nullptr; }
                s.cap = tlen;
            }
            s.active = true;
            s.wire_gid = wgid;
            s.filter_slot = *matched;
            s.total_chunks = total;
            s.total_len = tlen;
            s.frame_tag = ftag;
            s.received_mask = 0;
            s.started_ms = now_ms;
        }

        Slot& s = slots[chosen];
        s.last_rx_ms = now_ms;
        memcpy(s.buf + offset, payload, plen);
        s.received_mask |= (1ULL << idx);
        uint64_t full_mask = (total == 64) ? ~0ULL : ((1ULL << total) - 1ULL);
        if (s.received_mask == full_mask) {
            *out_len = s.total_len;
            s.active = false;
            s.received_mask = 0;
            return s.buf;
        }
        return nullptr;
    }

    const Slot* oldest_incomplete_slot(uint32_t now_ms) const {
        const Slot* best = nullptr;
        uint32_t best_age = 0;
        for (size_t i = 0; i < REASM_SLOTS; ++i) {
            if (slots[i].active && slots[i].missing_mask() != 0) {
                uint32_t age = now_ms - slots[i].started_ms;
                if (!best || age >= best_age) {
                    best = &slots[i];
                    best_age = age;
                }
            }
        }
        return best;
    }

    bool is_incomplete() const {
        for (size_t i = 0; i < REASM_SLOTS; ++i) {
            if (slots[i].active && slots[i].missing_mask() != 0) return true;
        }
        return false;
    }

    uint32_t age_ms(uint32_t now_ms) const {
        const Slot* s = oldest_incomplete_slot(now_ms);
        return s ? (now_ms - s->started_ms) : 0;
    }

    // Build 20-byte authenticated BKN1 Selective Chunk-Bitmap NACK for the oldest incomplete slot
    size_t build_chunk_nack(uint32_t now_ms, uint8_t out[NACK_LEN]) const {
        const Slot* s = oldest_incomplete_slot(now_ms);
        if (!s || !s->filter_slot.valid) return 0;
        uint64_t miss = s->missing_mask();
        if (miss == 0) return 0;
        memcpy(out, "BKN1", 4);
        put_u16_be(out + 4, s->filter_slot.wire_gid);
        out[6] = s->frame_tag;
        out[7] = s->total_chunks;
        for (int i = 0; i < 8; ++i) {
            out[8 + i] = static_cast<uint8_t>((miss >> (56 - i * 8)) & 0xFFu);
        }
        compute_filter_tag(s->filter_slot.key, "BEEKEM-F-BKN1", out, 16, nullptr, 0, out + 16);
        return NACK_LEN;
    }
};

// ============================================================================
// BEEKEM NODE, DAG, AND ZEROIZING KEY-SLOT STORAGE STRUCTS
// ============================================================================

enum EkKind : uint8_t {
    EK_NONE     = 0, // Classical or Root node (0 B heap)
    EK_DROM_800 = 1, // Borrowed pointer into Flash DROM BEEKEM_ROSTER_MLKEM_EKS (0 B heap!)
    EK_HEAP_800 = 2, // Dynamic 800-B heap allocation for copath/peer node
    EK_HASH_32  = 3, // Self-path node: stores ONLY 32-B SHA-256(mlkem_ek) (saves 768 B/node!)
};

struct NodeVersion {
    uint8_t        op_id[OP_ID_LEN] = {};
    uint8_t        x25519_pk[32]    = {};
    const uint8_t* ek_ptr           = nullptr;
    uint8_t        author_leaf      = 0;
    uint8_t        ek_kind          = EK_NONE;
    uint16_t       covered_mask     = 0;

    NodeVersion() = default;
    ~NodeVersion() { clear(); }
    NodeVersion(const NodeVersion&) = delete;
    NodeVersion& operator=(const NodeVersion&) = delete;

    void free_ek() {
        if ((ek_kind == EK_HEAP_800 || ek_kind == EK_HASH_32) && ek_ptr != nullptr) {
            delete[] const_cast<uint8_t*>(ek_ptr);
        }
        ek_ptr = nullptr;
        ek_kind = EK_NONE;
    }

    void clear() {
        free_ek();
        memset(op_id, 0, sizeof(op_id));
        memset(x25519_pk, 0, sizeof(x25519_pk));
        author_leaf = 0;
        covered_mask = 0;
    }

    // Full 800-B encapsulation key pointer (valid for EK_DROM_800 and EK_HEAP_800)
    const uint8_t* full_mlkem_ek() const {
        return (ek_kind == EK_DROM_800 || ek_kind == EK_HEAP_800) ? ek_ptr : nullptr;
    }

    size_t heap_bytes() const {
        if (ek_kind == EK_HEAP_800) return MlKem512::EK_BYTES;
        if (ek_kind == EK_HASH_32)  return 32;
        return 0;
    }

    void set_drom_mlkem_ek(const uint8_t* drom_ek) {
        free_ek();
        if (drom_ek) {
            ek_ptr = drom_ek;
            ek_kind = EK_DROM_800;
        }
    }

    bool set_owned_mlkem_ek(const uint8_t* ek_bytes) {
        free_ek();
        if (!ek_bytes) return true;
        uint8_t* p = new (std::nothrow) uint8_t[MlKem512::EK_BYTES];
        if (!p) return false;
        memcpy(p, ek_bytes, MlKem512::EK_BYTES);
        ek_ptr = p;
        ek_kind = EK_HEAP_800;
        return true;
    }

    bool set_self_path_ek_hash(const uint8_t* ek_bytes) {
        free_ek();
        if (!ek_bytes) return true;
        uint8_t* hbuf = new (std::nothrow) uint8_t[32];
        if (!hbuf) return false;
        SHA256 h;
        h.reset();
        h.update(ek_bytes, MlKem512::EK_BYTES);
        h.finalize(hbuf, 32);
        ek_ptr = hbuf;
        ek_kind = EK_HASH_32;
        return true;
    }

    void move_from(NodeVersion& src) {
        if (this == &src) return;
        free_ek();
        memcpy(op_id, src.op_id, OP_ID_LEN);
        memcpy(x25519_pk, src.x25519_pk, 32);
        ek_ptr = src.ek_ptr;
        author_leaf = src.author_leaf;
        ek_kind = src.ek_kind;
        covered_mask = src.covered_mask;
        src.ek_ptr = nullptr;
        src.ek_kind = EK_NONE;
        memset(src.op_id, 0, OP_ID_LEN);
        memset(src.x25519_pk, 0, 32);
        src.author_leaf = 0;
        src.covered_mask = 0;
    }

    void swap_with(NodeVersion& other) {
        if (this == &other) return;
        uint8_t tmp_id[OP_ID_LEN];
        memcpy(tmp_id, op_id, OP_ID_LEN);
        memcpy(op_id, other.op_id, OP_ID_LEN);
        memcpy(other.op_id, tmp_id, OP_ID_LEN);

        uint8_t tmp_x[32];
        memcpy(tmp_x, x25519_pk, 32);
        memcpy(x25519_pk, other.x25519_pk, 32);
        memcpy(other.x25519_pk, tmp_x, 32);

        const uint8_t* tmp_ek = ek_ptr;
        ek_ptr = other.ek_ptr;
        other.ek_ptr = tmp_ek;

        uint8_t tmp_a = author_leaf;
        author_leaf = other.author_leaf;
        other.author_leaf = tmp_a;

        uint8_t tmp_k = ek_kind;
        ek_kind = other.ek_kind;
        other.ek_kind = tmp_k;

        uint16_t tmp_c = covered_mask;
        covered_mask = other.covered_mask;
        other.covered_mask = tmp_c;
    }
};

struct PublicNode {
    uint8_t     num_versions = 0;
    NodeVersion versions[MAX_CONFLICTS];

    bool is_conflicted() const { return num_versions > 1; }
    const NodeVersion* unconflicted() const {
        return (num_versions == 1) ? &versions[0] : nullptr;
    }
    void clear_all() {
        for (size_t i = 0; i < MAX_CONFLICTS; ++i) versions[i].clear();
        num_versions = 0;
    }
    void sort_canonical() {
        for (uint8_t i = 1; i < num_versions; ++i) {
            uint8_t j = i;
            while (j > 0 && memcmp(versions[j - 1].op_id, versions[j].op_id, OP_ID_LEN) > 0) {
                versions[j - 1].swap_with(versions[j]);
                --j;
            }
        }
    }
};

struct DagEntry {
    uint8_t  op_id[OP_ID_LEN] = {};
    uint8_t  num_parents      = 0;
    uint8_t  parents[MAX_PARENTS][OP_ID_LEN] = {};
    uint8_t  author_leaf      = 0;
    uint32_t lamport          = 0;
};

struct RawOpCacheEntry {
    bool     valid = false;
    uint8_t  op_id[OP_ID_LEN] = {};
    uint8_t* data  = nullptr;
    size_t   len   = 0;
    void clear() {
        delete[] data;
        data = nullptr;
        len = 0;
        valid = false;
    }
};

struct CausalKeySlot {
    KeySlot32          key;
    bool               valid = false;
    uint8_t            op_id[OP_ID_LEN] = {};
    uint8_t            key_id[KEY_ID_LEN] = {};
    uint32_t           lamport = 0;
    uint8_t            key_salt[3] = {};
    uint16_t           obf_gid = 0;
    SmepAntiReplay     sender_replay[MAX_LEAVES];

    void wipe_slot() {
        key.clear();
        valid = false;
        memset(op_id, 0, sizeof(op_id));
        memset(key_id, 0, sizeof(key_id));
        lamport = 0;
        memset(key_salt, 0, sizeof(key_salt));
        obf_gid = 0;
        for (size_t i = 0; i < MAX_LEAVES; ++i) sender_replay[i].reset();
    }
};

// Primary direct-path 32-B seed (expanded transiently to ML-KEM-512 dk on demand, 0 B idle dk) +
// bounded transient sibling conflict cache (max 3 entries, zeroized on prune).
struct LevelSecretSlot {
    KeySlot32      primary;
    bool           has_primary = false;
    uint8_t        primary_op_id[OP_ID_LEN] = {};
    uint8_t        primary_node = 0;

    // Transient secondary slots ONLY used when concurrent sibling updates occur
    static constexpr size_t MAX_EXTRA = MAX_CONFLICTS - 1;
    uint8_t extra_count = 0;
    uint8_t extra_op_id[MAX_EXTRA][OP_ID_LEN] = {};
    uint8_t extra_node[MAX_EXTRA] = {};
    uint8_t extra_seed[MAX_EXTRA][32] = {};

    ~LevelSecretSlot() { clear(); }

    void clear() {
        primary.clear();
        has_primary = false;
        memset(primary_op_id, 0, sizeof(primary_op_id));
        primary_node = 0;
        extra_count = 0;
        wipe(extra_seed, sizeof(extra_seed));
        memset(extra_op_id, 0, sizeof(extra_op_id));
    }

    void push_secret(uint8_t node_idx, const uint8_t op_id[OP_ID_LEN], const uint8_t seed[32], bool strict_prune) {
        if (strict_prune) {
            // Zeroize all previous sibling seeds immediately for Forward Secrecy / PCS
            extra_count = 0;
            wipe(extra_seed, sizeof(extra_seed));
            primary_node = node_idx;
            memcpy(primary_op_id, op_id, OP_ID_LEN);
            primary.set(seed);
            has_primary = true;
            return;
        }
        // Preserve previous primary in bounded transient cache for concurrent double-merge race
        if (has_primary) {
            uint8_t old_seed[32];
            if (primary.copy_out(old_seed)) {
                if (extra_count >= MAX_EXTRA) {
                    memmove(extra_op_id[0], extra_op_id[1], (MAX_EXTRA - 1) * OP_ID_LEN);
                    memmove(&extra_node[0], &extra_node[1], MAX_EXTRA - 1);
                    memmove(extra_seed[0], extra_seed[1], (MAX_EXTRA - 1) * 32);
                    extra_count = MAX_EXTRA - 1;
                }
                memcpy(extra_op_id[extra_count], primary_op_id, OP_ID_LEN);
                extra_node[extra_count] = primary_node;
                memcpy(extra_seed[extra_count], old_seed, 32);
                extra_count++;
                wipe(old_seed, sizeof(old_seed));
            }
        }
        primary_node = node_idx;
        memcpy(primary_op_id, op_id, OP_ID_LEN);
        primary.set(seed);
        has_primary = true;
    }

    bool find_and_extract(uint8_t target_node, const uint8_t op_prefix[KEY_ID_LEN], uint8_t out_seed[32]) const {
        if (has_primary && primary_node == target_node &&
            memcmp(primary_op_id, op_prefix, KEY_ID_LEN) == 0) {
            return primary.copy_out(out_seed);
        }
        for (int i = static_cast<int>(extra_count) - 1; i >= 0; --i) {
            if (extra_node[i] == target_node &&
                memcmp(extra_op_id[i], op_prefix, KEY_ID_LEN) == 0) {
                memcpy(out_seed, extra_seed[i], 32);
                return true;
            }
        }
        return false;
    }
};

// ============================================================================
// RF-AWARE HYSTERESIS NEIGHBOR & PARTITION TRACKER (FOR ESP-NOW BROADCAST)
// ============================================================================
struct SwarmPartitionTracker {
    static constexpr uint32_t DEFAULT_SPLIT_TIMEOUT_MS = 4000;
    static constexpr int8_t   DEFAULT_MERGE_RSSI_MIN   = -82;
    static constexpr uint8_t  DEFAULT_MERGE_STREAK     = 3;

    uint32_t split_timeout_ms = DEFAULT_SPLIT_TIMEOUT_MS;
    int8_t   merge_rssi_min   = DEFAULT_MERGE_RSSI_MIN;
    uint8_t  merge_streak_req = DEFAULT_MERGE_STREAK;

    uint32_t last_heard_ms[MAX_LEAVES] = {};
    int8_t   ema_rssi[MAX_LEAVES]      = {};
    bool     reachable[MAX_LEAVES]     = {};
    uint8_t  merge_streak[MAX_LEAVES]  = {};

    void reset(size_t my_leaf, size_t n_leaves, uint32_t now_ms) {
        for (size_t i = 0; i < MAX_LEAVES; ++i) {
            last_heard_ms[i] = now_ms;
            ema_rssi[i] = -50;
            reachable[i] = (i < n_leaves);
            merge_streak[i] = 0;
        }
        if (my_leaf < MAX_LEAVES) reachable[my_leaf] = true;
    }

    // Record incoming valid signed BKB1 beacon with real Wi-Fi/ESP-NOW RSSI (dBm)
    // Returns true if a previously unreachable peer just crossed Hysteresis merge threshold!
    bool observe_beacon(uint8_t peer_leaf, int8_t rssi_dbm, uint32_t now_ms) {
        if (peer_leaf >= MAX_LEAVES) return false;
        last_heard_ms[peer_leaf] = now_ms;
        ema_rssi[peer_leaf] = static_cast<int8_t>((ema_rssi[peer_leaf] * 3 + rssi_dbm) / 4);
        if (!reachable[peer_leaf]) {
            if (ema_rssi[peer_leaf] >= merge_rssi_min) {
                if (merge_streak[peer_leaf] < 255) merge_streak[peer_leaf]++;
                if (merge_streak[peer_leaf] >= merge_streak_req) {
                    reachable[peer_leaf] = true;
                    merge_streak[peer_leaf] = 0;
                    return true;
                }
            } else {
                merge_streak[peer_leaf] = 0;
            }
        }
        return false;
    }

    // Mark an author reachable immediately upon receiving a cryptographically verified BKO1 op
    // so deterministic sponsor election stays synchronized during reunion merges.
    void observe_verified_op(uint8_t author_leaf, uint32_t now_ms) {
        if (author_leaf >= MAX_LEAVES) return;
        last_heard_ms[author_leaf] = now_ms;
        reachable[author_leaf] = true;
        merge_streak[author_leaf] = 0;
    }

    // Periodic tick: returns true if any peer timed out (> split_timeout_ms)
    bool tick(size_t my_leaf, size_t n_leaves, uint32_t now_ms) {
        bool any_split = false;
        for (size_t i = 0; i < n_leaves; ++i) {
            if (i == my_leaf) continue;
            if (reachable[i] && (now_ms - last_heard_ms[i]) > split_timeout_ms) {
                reachable[i] = false;
                merge_streak[i] = 0;
                any_split = true;
            }
        }
        return any_split;
    }

    uint16_t active_mask(size_t n_leaves) const {
        uint16_t m = 0;
        for (size_t i = 0; i < n_leaves; ++i) {
            if (reachable[i]) m |= static_cast<uint16_t>(1u << i);
        }
        return m;
    }

    uint16_t absent_mask(size_t n_leaves, uint16_t revoked_mask) const {
        return static_cast<uint16_t>(all_leaves_mask(n_leaves) & ~(active_mask(n_leaves) | revoked_mask));
    }

    // Deterministic zero-message sponsor election: lowest active non-revoked leaf_idx!
    uint8_t elect_sponsor(size_t n_leaves, uint16_t revoked_mask) const {
        for (size_t i = 0; i < n_leaves; ++i) {
            if (reachable[i] && ((revoked_mask & (1u << i)) == 0)) return static_cast<uint8_t>(i);
        }
        return 0;
    }
};

// ============================================================================
// BEEKEM UAV LEAF ENGINE (SEED-ONLY EPHEMERAL EXPANSION + CONFLICT TREE + DAG)
// ============================================================================
class BeeKemLeaf {
public:
    uint16_t        group_id      = 0;
    size_t          num_leaves    = 0;
    size_t          leaf_idx      = 0;
    Mode            mode          = MODE_CLASSICAL;
    SmepCipherSuite cipher_suite  = SMEP_CIPHER_CHACHA20_POLY1305;
    CryptoExecMode  exec_mode     = CRYPTO_EXEC_SOFTWARE;
    bool            initialized   = false;
    bool            in_group      = false;

    uint32_t        lamport       = 0;
    uint16_t        joined_mask   = 0;
    uint16_t        revoked_mask  = 0;

    // Risk-Adaptive Dual-Tier Post-Quantum Authentication state (`MODE_PQ_DUAL_TIER`):
    // `reunion_auth_key` is derived from Genesis `init_secret` and rotated on every converged
    // Tier-2 ML-DSA-44 op (`root_secret`), enabling 32-B Tier-1 PQ-HMAC with 0-op PCS!
    uint8_t         reunion_auth_key[32] = {};
    bool            has_reunion_key      = false;
    bool            reunion_dirty        = false;

    // Dual-slot rolling L2 admission filter (`wire_gid` + 32-bit `HMAC-SHA256` gate)
    SwarmFilterSlot cur_filter;
    SwarmFilterSlot prev_filter;
    SwarmFilterSlot last_op_tx_filter;
    bool            has_synced_filter    = false;
    bool            filter_dirty         = false;
    mutable uint32_t last_filter_reject_us = 0;

    // Zeroizing 32-B Key & Seed Slots (Seed-Only Ephemeral Expansion: 0 B idle mlkem_dk/mldsa_sk in DRAM):
    //   key_ring[0..3]      : 4 Active Causal Root Traffic Keys (dual-key grace + concurrent merges)
    //   ed25519_seed        : Ed25519 Long-Term Leaf Signing Seed (32 B)
    //   level_secrets[0..3] : BeeKEM Direct-Path 32-B Seeds [0..3] (expanded transiently on decaps)
    //   mldsa_seed          : FIPS 204 ML-DSA-44 Signing Seed xi (32 B, expanded transiently on sign)
    CausalKeySlot   key_ring[MAX_ACTIVE_KEYS];
    KeySlot32       ed25519_seed;
    LevelSecretSlot level_secrets[MAX_DEPTH];
    KeySlot32       mldsa_seed;

    // Compact Conflict-Key Ratchet Tree (exact 2*N - 1 nodes active; <= 7.1 KiB for N=16!)
    PublicNode      nodes[MAX_NODES];
    uint8_t         leaf_ed_pks[MAX_LEAVES][32] = {};
    // Flash DROM pointers (0 B DRAM!) for pre-provisioned peers; owned heap ONLY for mid-flight joins
    const uint8_t*  leaf_mldsa_pks[MAX_LEAVES] = {};
    bool            leaf_mldsa_pk_owned[MAX_LEAVES] = {};
    uint8_t         cached_tree_hash[32] = {};

    // Causal DAG Heads & Bounded History Ring (MAX_DAG_OPS = 64)
    uint8_t         num_heads = 0;
    uint8_t         heads[MAX_PARENTS][OP_ID_LEN] = {};
    size_t          dag_count = 0;
    DagEntry        dag[MAX_DAG_OPS];

    // Raw BKO1 cache (for answering BKQ1 sync requests) + Pending out-of-order buffer
    RawOpCacheEntry raw_cache[MAX_CACHED_RAW];
    size_t          raw_cache_next = 0;
    RawOpCacheEntry pending[MAX_PENDING_OPS];

    // Active TX key & counters
    uint8_t         active_tx_op_id[OP_ID_LEN] = {};
    uint64_t        tx_counter = 0;
    uint8_t         tx_seq     = 0;

    // Missing parent info populated on APPLY_MISSING_PARENTS & last processed op author
    uint8_t         last_missing_count = 0;
    uint8_t         last_missing_parents[MAX_PARENTS][OP_ID_LEN] = {};
    uint8_t         last_op_author = 0;

    // On-silicon microsecond performance counters
    uint32_t        last_init_us       = 0;
    uint32_t        last_op_verify_us  = 0;
    uint32_t        last_op_kem_us     = 0;
    uint32_t        last_op_total_us   = 0;
    uint32_t        last_create_op_us  = 0;
    uint32_t        last_beacon_us     = 0;
    uint32_t        last_encrypt_us    = 0;
    uint32_t        last_decrypt_us    = 0;

    BeeKemLeaf() = default;

    ~BeeKemLeaf() {
        clear_caches();
        clear_mldsa_pks();
        wipe(reunion_auth_key, sizeof(reunion_auth_key));
        cur_filter.clear();
        prev_filter.clear();
        last_op_tx_filter.clear();
    }
    BeeKemLeaf(const BeeKemLeaf&) = delete;
    BeeKemLeaf& operator=(const BeeKemLeaf&) = delete;

    void clear_mldsa_pks() {
        for (size_t i = 0; i < MAX_LEAVES; ++i) {
            if (leaf_mldsa_pk_owned[i] && leaf_mldsa_pks[i] != nullptr) {
                delete[] const_cast<uint8_t*>(leaf_mldsa_pks[i]);
            }
            leaf_mldsa_pks[i] = nullptr;
            leaf_mldsa_pk_owned[i] = false;
        }
    }

    bool set_leaf_mldsa_pk_owned(size_t leaf, const uint8_t* pk_bytes) {
        if (leaf >= MAX_LEAVES) return false;
        if (leaf_mldsa_pk_owned[leaf] && leaf_mldsa_pks[leaf] != nullptr) {
            delete[] const_cast<uint8_t*>(leaf_mldsa_pks[leaf]);
        }
        leaf_mldsa_pks[leaf] = nullptr;
        leaf_mldsa_pk_owned[leaf] = false;
        if (!pk_bytes) return true;
        uint8_t* p = new (std::nothrow) uint8_t[MlDsa44::PK_BYTES];
        if (!p) return false;
        memcpy(p, pk_bytes, MlDsa44::PK_BYTES);
        leaf_mldsa_pks[leaf] = p;
        leaf_mldsa_pk_owned[leaf] = true;
        return true;
    }

    void clear_caches() {
        for (size_t i = 0; i < MAX_CACHED_RAW; ++i) raw_cache[i].clear();
        for (size_t i = 0; i < MAX_PENDING_OPS; ++i) pending[i].clear();
        raw_cache_next = 0;
    }

    bool is_on_self_path(size_t nidx) const {
        if (nidx == leaf_to_node(leaf_idx)) return true;
        size_t my_dp[MAX_DEPTH];
        size_t d = direct_path(leaf_idx, num_leaves, my_dp);
        for (size_t i = 0; i < d; ++i) {
            if (my_dp[i] == nidx) return true;
        }
        return false;
    }

    size_t active_pq_ek_bytes() const {
        size_t dyn = 0;
        size_t nn = node_count(num_leaves);
        for (size_t i = 0; i < nn; ++i) {
            for (uint8_t j = 0; j < nodes[i].num_versions; ++j) {
                dyn += nodes[i].versions[j].heap_bytes();
            }
        }
        return dyn;
    }

    size_t active_tree_ram_bytes() const {
        size_t dsa_heap = 0;
        for (size_t i = 0; i < num_leaves; ++i) {
            if (leaf_mldsa_pk_owned[i] && leaf_mldsa_pks[i] != nullptr) dsa_heap += MlDsa44::PK_BYTES;
        }
        return node_count(num_leaves) * sizeof(PublicNode) + num_leaves * 32 + active_pq_ek_bytes() + dsa_heap;
    }

    uint32_t total_key_rotations() const {
        uint32_t g = ed25519_seed.rotation_count + mldsa_seed.rotation_count;
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) g += key_ring[i].key.rotation_count;
        for (size_t i = 0; i < MAX_DEPTH; ++i) g += level_secrets[i].primary.rotation_count;
        return g;
    }

    bool root_is_conflicted() const {
        return initialized && nodes[root_node(num_leaves)].is_conflicted();
    }

    size_t total_conflict_versions() const {
        size_t s = 0, nn = node_count(num_leaves);
        for (size_t i = 0; i < nn; ++i) {
            if (nodes[i].num_versions > 1) s += (nodes[i].num_versions - 1);
        }
        return s;
    }

    // ------------------------------------------------------------------------
    // DETERMINISTIC MERKLE TREE_HASH (HASHES 32-B SHA-256(mlkem_ek) FOR PQ NODES)
    // ------------------------------------------------------------------------
    static void append_version_ek_hash(SHA256& h, const NodeVersion& v) {
        if (v.ek_kind == EK_HASH_32 && v.ek_ptr != nullptr) {
            h.update(v.ek_ptr, 32);
        } else if ((v.ek_kind == EK_DROM_800 || v.ek_kind == EK_HEAP_800) && v.ek_ptr != nullptr) {
            uint8_t ek_dig[32];
            SHA256 eh;
            eh.reset();
            eh.update(v.ek_ptr, MlKem512::EK_BYTES);
            eh.finalize(ek_dig, 32);
            h.update(ek_dig, 32);
        }
    }

    void compute_node_hash(size_t x, uint8_t out[32]) const {
        const PublicNode& nd = nodes[x];
        SHA256 h;
        h.reset();
        if (is_leaf(x)) {
            uint8_t meta[2] = {static_cast<uint8_t>(x), nd.num_versions};
            uint8_t rev_be[2];
            put_u16_be(rev_be, revoked_mask);
            h.update("BEEKEM-LEAF", 11);
            h.update(meta, 2);
            h.update(leaf_ed_pks[x / 2], 32);
            h.update(rev_be, 2);
            if (mode_is_dual_tier(mode)) {
                uint8_t j_be[2];
                put_u16_be(j_be, joined_mask);
                h.update(j_be, 2);
                const uint8_t* dpk = leaf_mldsa_pks[x / 2];
                if (dpk != nullptr) {
                    uint8_t d_dig[32];
                    SHA256 dh;
                    dh.reset();
                    dh.update(dpk, MlDsa44::PK_BYTES);
                    dh.finalize(d_dig, 32);
                    h.update(d_dig, 32);
                }
            }
            for (uint8_t i = 0; i < nd.num_versions; ++i) {
                uint8_t cov_be[2];
                put_u16_be(cov_be, nd.versions[i].covered_mask);
                h.update(nd.versions[i].op_id, OP_ID_LEN);
                h.update(nd.versions[i].x25519_pk, 32);
                append_version_ek_hash(h, nd.versions[i]);
                h.update(cov_be, 2);
            }
        } else {
            uint8_t lh[32], rh[32];
            compute_node_hash(left_child(x), lh);
            compute_node_hash(right_child(x), rh);
            uint8_t meta[2] = {static_cast<uint8_t>(x), nd.num_versions};
            h.update("BEEKEM-PARENT", 13);
            h.update(meta, 2);
            for (uint8_t i = 0; i < nd.num_versions; ++i) {
                uint8_t cov_be[2];
                put_u16_be(cov_be, nd.versions[i].covered_mask);
                h.update(nd.versions[i].op_id, OP_ID_LEN);
                h.update(nd.versions[i].x25519_pk, 32);
                append_version_ek_hash(h, nd.versions[i]);
                h.update(cov_be, 2);
            }
            h.update(lh, 32);
            h.update(rh, 32);
        }
        h.finalize(out, 32);
    }

    void refresh_tree_hash() {
        compute_node_hash(root_node(num_leaves), cached_tree_hash);
    }

    // ------------------------------------------------------------------------
    // DAG HELPERS
    // ------------------------------------------------------------------------
    int find_dag_idx(const uint8_t op_id[OP_ID_LEN]) const {
        for (size_t i = 0; i < dag_count; ++i) {
            if (memcmp(dag[i].op_id, op_id, OP_ID_LEN) == 0) return static_cast<int>(i);
        }
        return -1;
    }

    bool has_op(const uint8_t op_id[OP_ID_LEN]) const {
        return find_dag_idx(op_id) >= 0;
    }

    uint64_t causal_ancestors_of_parents(const uint8_t parents[][OP_ID_LEN], uint8_t n_parents) const {
        uint64_t mask = 0;
        uint8_t stack[MAX_DAG_OPS];
        size_t sp = 0;
        for (uint8_t i = 0; i < n_parents; ++i) {
            int idx = find_dag_idx(parents[i]);
            if (idx >= 0 && ((mask & (1ULL << idx)) == 0)) {
                mask |= (1ULL << idx);
                stack[sp++] = static_cast<uint8_t>(idx);
            }
        }
        while (sp > 0) {
            uint8_t idx = stack[--sp];
            for (uint8_t j = 0; j < dag[idx].num_parents; ++j) {
                int gidx = find_dag_idx(dag[idx].parents[j]);
                if (gidx >= 0 && ((mask & (1ULL << gidx)) == 0)) {
                    mask |= (1ULL << gidx);
                    stack[sp++] = static_cast<uint8_t>(gidx);
                }
            }
        }
        return mask;
    }

    bool is_in_ancestor_mask(const uint8_t op_id[OP_ID_LEN], uint64_t anc_mask) const {
        int idx = find_dag_idx(op_id);
        if (idx < 0) return true; // Evicted from 64-op DAG window -> predates frontier
        return (anc_mask & (1ULL << idx)) != 0;
    }

    void insert_dag_and_update_heads(const uint8_t op_id[OP_ID_LEN],
                                     const uint8_t parents[][OP_ID_LEN], uint8_t n_parents,
                                     uint8_t author, uint32_t op_lamport,
                                     const uint8_t* raw, size_t raw_len) {
        if (dag_count >= MAX_DAG_OPS) {
            memmove(&dag[0], &dag[1], (MAX_DAG_OPS - 1) * sizeof(DagEntry));
            dag_count = MAX_DAG_OPS - 1;
        }
        DagEntry& e = dag[dag_count++];
        memcpy(e.op_id, op_id, OP_ID_LEN);
        e.num_parents = n_parents;
        for (uint8_t i = 0; i < n_parents && i < MAX_PARENTS; ++i) {
            memcpy(e.parents[i], parents[i], OP_ID_LEN);
        }
        e.author_leaf = author;
        e.lamport = op_lamport;

        // Update heads: remove parents, add op_id, sort canonically, then truncate to MAX_PARENTS
        // (matches Rust `insert_dag_entry` sort-before-truncate parity!)
        uint8_t tmp_heads[MAX_PARENTS + 1][OP_ID_LEN];
        uint8_t new_n = 0;
        for (uint8_t i = 0; i < num_heads; ++i) {
            bool is_p = false;
            for (uint8_t j = 0; j < n_parents; ++j) {
                if (memcmp(heads[i], parents[j], OP_ID_LEN) == 0) { is_p = true; break; }
            }
            if (!is_p) {
                memcpy(tmp_heads[new_n++], heads[i], OP_ID_LEN);
            }
        }
        bool already = false;
        for (uint8_t i = 0; i < new_n; ++i) {
            if (memcmp(tmp_heads[i], op_id, OP_ID_LEN) == 0) { already = true; break; }
        }
        if (!already && new_n < MAX_PARENTS + 1) {
            memcpy(tmp_heads[new_n++], op_id, OP_ID_LEN);
        }
        for (uint8_t i = 1; i < new_n; ++i) {
            uint8_t key[OP_ID_LEN];
            memcpy(key, tmp_heads[i], OP_ID_LEN);
            int j = static_cast<int>(i) - 1;
            while (j >= 0 && memcmp(tmp_heads[j], key, OP_ID_LEN) > 0) {
                memcpy(tmp_heads[j + 1], tmp_heads[j], OP_ID_LEN);
                --j;
            }
            memcpy(tmp_heads[j + 1], key, OP_ID_LEN);
        }
        num_heads = (new_n > MAX_PARENTS) ? static_cast<uint8_t>(MAX_PARENTS) : new_n;
        for (uint8_t i = 0; i < num_heads; ++i) {
            memcpy(heads[i], tmp_heads[i], OP_ID_LEN);
        }

        // Cache raw BKO1 op for answering BKQ1 sync requests
        if (raw && raw_len > 0) {
            RawOpCacheEntry& slot = raw_cache[raw_cache_next];
            raw_cache_next = (raw_cache_next + 1) % MAX_CACHED_RAW;
            slot.clear();
            slot.data = new (std::nothrow) uint8_t[raw_len];
            if (slot.data) {
                memcpy(slot.data, raw, raw_len);
                slot.len = raw_len;
                memcpy(slot.op_id, op_id, OP_ID_LEN);
                slot.valid = true;
            }
        }
    }

    const uint8_t* get_cached_op(const uint8_t op_id[OP_ID_LEN], size_t* out_len) const {
        for (size_t i = 0; i < MAX_CACHED_RAW; ++i) {
            if (raw_cache[i].valid && memcmp(raw_cache[i].op_id, op_id, OP_ID_LEN) == 0) {
                *out_len = raw_cache[i].len;
                return raw_cache[i].data;
            }
        }
        return nullptr;
    }

    // Look up a cached raw BKO1 frame matching a 16-byte BKN1 Selective Chunk NACK!
    const uint8_t* get_cached_op_by_frame_tag(uint8_t ftag, uint8_t total_chunks, size_t* out_len) const {
        for (size_t i = 0; i < MAX_CACHED_RAW; ++i) {
            if (raw_cache[i].valid && raw_cache[i].data && raw_cache[i].len > 0) {
                if (chunk_count(raw_cache[i].len) == static_cast<size_t>(total_chunks) &&
                    compute_frame_tag(raw_cache[i].data, raw_cache[i].len) == ftag) {
                    *out_len = raw_cache[i].len;
                    return raw_cache[i].data;
                }
            }
        }
        return nullptr;
    }

    // ------------------------------------------------------------------------
    // INITIALIZATION FROM PUBLIC MISSION ROSTER (ZERO PEER SECRETS IN FLASH!)
    // ------------------------------------------------------------------------
    bool init_from_public_roster(
        uint16_t gid, size_t n_leaves, size_t my_leaf,
        Mode m, SmepCipherSuite suite,
        const uint8_t my_ed25519_seed[32],
        const uint8_t my_leaf_seed[32],
        const uint8_t all_ed_pks[][32],
        const uint8_t all_leaf_x25519_pks[][32],
        const uint8_t initial_secret[32],
        const uint8_t (*all_leaf_mlkem_eks)[MlKem512::EK_BYTES] = nullptr,
        const uint8_t (*all_leaf_mldsa_pks)[MlDsa44::PK_BYTES] = nullptr,
        uint16_t initial_active_mask = 0xFFFFu
    ) {
        if (!is_valid_swarm_size(n_leaves) || my_leaf >= n_leaves) return false;
        uint16_t all_m = all_leaves_mask(n_leaves);
        uint16_t active_mask = initial_active_mask & all_m;
        bool is_joining_outside = ((active_mask & (1u << my_leaf)) == 0);

        if (mode_is_pq(m) && all_leaf_mlkem_eks == nullptr) return false;
        if (mode_is_dual_tier(m) && all_leaf_mldsa_pks == nullptr) return false;
        if (mode_is_pq(m)) {
            for (size_t i = 0; i < n_leaves; ++i) {
                if (((active_mask & (1u << i)) != 0 || i == my_leaf) && !is_valid_mlkem_ek(all_leaf_mlkem_eks[i])) {
                    return false;
                }
            }
        }
        if (mode_is_dual_tier(m)) {
            for (size_t i = 0; i < n_leaves; ++i) {
                if (((active_mask & (1u << i)) != 0 || i == my_leaf) && !is_valid_mldsa_pk(all_leaf_mldsa_pks[i])) {
                    return false;
                }
            }
        }
        uint32_t t0 = now_us();

        clear_caches();
        clear_mldsa_pks();
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) key_ring[i].wipe_slot();
        for (size_t i = 0; i < MAX_DEPTH; ++i) level_secrets[i].clear();
        for (size_t i = 0; i < MAX_NODES; ++i) nodes[i].clear_all();
        memset(leaf_ed_pks, 0, sizeof(leaf_ed_pks));
        wipe(reunion_auth_key, sizeof(reunion_auth_key));

        group_id = gid;
        num_leaves = n_leaves;
        leaf_idx = my_leaf;
        mode = m;
        cipher_suite = suite;
        lamport = 0;
        joined_mask = active_mask;
        revoked_mask = 0;
        has_reunion_key = false;
        reunion_dirty = false;
        tx_counter = 0;
        tx_seq = 0;
        dag_count = 0;
        num_heads = 0;
        in_group = !is_joining_outside;

        ed25519_seed.set(my_ed25519_seed);
        if (mode_is_dual_tier(m)) {
            uint8_t dsa_xi[MlDsa44::SEED_BYTES];
            derive_mldsa_seed(my_ed25519_seed, dsa_xi);
            mldsa_seed.set(dsa_xi);
            wipe(dsa_xi, sizeof(dsa_xi));
        } else {
            mldsa_seed.clear();
        }

        uint8_t gen_id[OP_ID_LEN];
        compute_genesis_op_id(gid, n_leaves, initial_secret, gen_id);

        for (size_t i = 0; i < n_leaves; ++i) {
            if ((active_mask & (1u << i)) == 0) continue;
            memcpy(leaf_ed_pks[i], all_ed_pks[i], 32);
            if (mode_is_dual_tier(m)) {
                leaf_mldsa_pks[i] = all_leaf_mldsa_pks[i]; // Flash DROM pointer (0 B DRAM!)
                leaf_mldsa_pk_owned[i] = false;
            }
            size_t ln = leaf_to_node(i);
            nodes[ln].num_versions = 1;
            memcpy(nodes[ln].versions[0].op_id, gen_id, OP_ID_LEN);
            memcpy(nodes[ln].versions[0].x25519_pk, all_leaf_x25519_pks[i], 32);
            nodes[ln].versions[0].author_leaf = static_cast<uint8_t>(i);
            nodes[ln].versions[0].covered_mask = static_cast<uint16_t>(1u << i);
            if (mode_is_pq(m)) {
                if (i == my_leaf) {
                    if (!nodes[ln].versions[0].set_self_path_ek_hash(all_leaf_mlkem_eks[i])) return false;
                } else {
                    nodes[ln].versions[0].set_drom_mlkem_ek(all_leaf_mlkem_eks[i]);
                }
            }
        }

        size_t d = tree_depth(n_leaves);
        size_t rnode = root_node(n_leaves);
        size_t my_dp[MAX_DEPTH];
        direct_path(my_leaf, n_leaves, my_dp);
        if (is_joining_outside) {
            uint8_t jinit_id[OP_ID_LEN];
            compute_join_leaf_init_op_id(gid, static_cast<uint8_t>(my_leaf), jinit_id);
            level_secrets[0].push_secret(static_cast<uint8_t>(leaf_to_node(my_leaf)), jinit_id, my_leaf_seed, true);
        } else {
            level_secrets[0].push_secret(static_cast<uint8_t>(leaf_to_node(my_leaf)), gen_id, my_leaf_seed, true);
        }

        uint8_t* tmp_ek = mode_is_pq(m) ? new (std::nothrow) uint8_t[MlKem512::EK_BYTES] : nullptr;
        if (mode_is_pq(m) && !tmp_ek) return false;

        uint8_t root_secret[32] = {};
        size_t nn = node_count(n_leaves);
        for (size_t p = 1; p < nn; p += 2) {
            uint16_t cov = active_mask & subtree_leaf_mask(p);
            if (cov == 0) continue;
            uint8_t info[17];
            memcpy(info, "BEEKEM-INIT-NODE", 16);
            info[16] = static_cast<uint8_t>(p);
            uint8_t p_seed[32], xsk_u[32], xpk[32];
            hkdf_expand_32(initial_secret, info, sizeof(info), p_seed);
            derive_x25519_from_seed(p_seed, xsk_u, xpk);
            wipe(xsk_u, sizeof(xsk_u));

            nodes[p].num_versions = 1;
            memcpy(nodes[p].versions[0].op_id, gen_id, OP_ID_LEN);
            memcpy(nodes[p].versions[0].x25519_pk, xpk, 32);
            nodes[p].versions[0].author_leaf = 0;
            nodes[p].versions[0].covered_mask = cov;

            if (mode_is_pq(m) && p != rnode) {
                bool ok_ek = derive_mlkem_ek_from_seed(p_seed, tmp_ek) &&
                             (is_on_self_path(p)
                                  ? nodes[p].versions[0].set_self_path_ek_hash(tmp_ek)
                                  : nodes[p].versions[0].set_owned_mlkem_ek(tmp_ek));
                if (!ok_ek) {
                    wipe(p_seed, sizeof(p_seed));
                    delete[] tmp_ek;
                    return false;
                }
            }

            if (p == rnode) {
                memcpy(root_secret, p_seed, 32);
            } else if (!is_joining_outside) {
                for (size_t lvl = 0; lvl + 1 < d; ++lvl) {
                    if (my_dp[lvl] == p) {
                        level_secrets[lvl + 1].push_secret(static_cast<uint8_t>(p), gen_id, p_seed, true);
                        break;
                    }
                }
            }
            wipe(p_seed, sizeof(p_seed));
        }
        delete[] tmp_ek;

        cur_filter.set_from_root(gid, gen_id, root_secret);
        prev_filter.clear();
        last_op_tx_filter = cur_filter;
        has_synced_filter = !is_joining_outside;
        filter_dirty = false;

        if (!is_joining_outside) {
            uint8_t data_key[32], salt[3];
            uint16_t obf_gid = 0;
            derive_root_traffic_key(gid, gen_id, root_secret, data_key, salt, &obf_gid);
            install_traffic_key(gen_id, 0, data_key, salt, obf_gid, true);
            wipe(data_key, sizeof(data_key));
            derive_reunion_key_from_root(gid, gen_id, root_secret, reunion_auth_key);
            has_reunion_key = true;
        }
        wipe(root_secret, sizeof(root_secret));

        uint8_t empty_p[1][OP_ID_LEN] = {};
        insert_dag_and_update_heads(gen_id, empty_p, 0, 0, 0, nullptr, 0);
        refresh_tree_hash();

        initialized = true;
        last_init_us = now_us() - t0;
        return true;
    }

    // ------------------------------------------------------------------------
    // EXACT BEEKEM RESOLUTION WITH COVERED_MASK INVARIANT
    // ------------------------------------------------------------------------
    struct ResolvedTarget {
        uint8_t            node_idx;
        const NodeVersion* ver;
    };

    void resolve_node(size_t x, uint16_t target_mask, ResolvedTarget* out, size_t* out_cnt, size_t max_out) const {
        uint16_t needed = target_mask & subtree_leaf_mask(x);
        if (needed == 0 || *out_cnt >= max_out) return;
        const NodeVersion* v = nodes[x].unconflicted();
        if (v && v->covered_mask == needed) {
            out[*out_cnt].node_idx = static_cast<uint8_t>(x);
            out[*out_cnt].ver = v;
            (*out_cnt)++;
            return;
        }
        if (is_leaf(x)) return;
        resolve_node(left_child(x), target_mask, out, out_cnt, max_out);
        resolve_node(right_child(x), target_mask, out, out_cnt, max_out);
    }

    // ------------------------------------------------------------------------
    // CREATE BEEKEM CAUSAL OP (UPDATE / PARTITION SPLIT / REVOKE / MERGE / JOIN)
    // ------------------------------------------------------------------------
    struct JoinPayloadRef {
        uint8_t        join_leaf  = 0;
        const uint8_t* ed25519_pk = nullptr;
        const uint8_t* x25519_pk  = nullptr;
        const uint8_t* mlkem_ek   = nullptr;
        const uint8_t* mldsa_pk   = nullptr;
    };

    size_t create_update(
        uint16_t absent_mask, uint16_t add_revoked_mask,
        const uint8_t rand_leaf_seed[32],
        uint8_t* out_wire, size_t max_wire,
        uint8_t out_op_id[OP_ID_LEN] = nullptr
    ) {
        return create_op_internal(absent_mask, add_revoked_mask, nullptr, rand_leaf_seed, out_wire, max_wire, out_op_id);
    }

    size_t create_join_op(
        uint8_t join_leaf,
        const uint8_t join_ed25519_pk[32],
        const uint8_t join_x25519_pk[32],
        const uint8_t* join_mlkem_ek,
        const uint8_t* join_mldsa_pk,
        uint16_t absent_mask,
        const uint8_t rand_leaf_seed[32],
        uint8_t* out_wire, size_t max_wire,
        uint8_t out_op_id[OP_ID_LEN] = nullptr
    ) {
        if (!initialized || !in_group || join_leaf >= num_leaves) return 0;
        if ((revoked_mask & (1u << join_leaf)) != 0 || (joined_mask & (1u << join_leaf)) != 0) return 0;
        if (mode_is_pq(mode) && (!join_mlkem_ek || !is_valid_mlkem_ek(join_mlkem_ek))) return 0;
        if (mode_is_dual_tier(mode) && !is_valid_mldsa_pk(join_mldsa_pk)) return 0;
        JoinPayloadRef jp;
        jp.join_leaf = join_leaf;
        jp.ed25519_pk = join_ed25519_pk;
        jp.x25519_pk = join_x25519_pk;
        jp.mlkem_ek = mode_is_pq(mode) ? join_mlkem_ek : nullptr;
        jp.mldsa_pk = mode_is_dual_tier(mode) ? join_mldsa_pk : nullptr;
        return create_op_internal(absent_mask, 0, &jp, rand_leaf_seed, out_wire, max_wire, out_op_id);
    }

    size_t create_op_internal(
        uint16_t absent_mask, uint16_t add_revoked_mask,
        const JoinPayloadRef* join_payload,
        const uint8_t rand_leaf_seed[32],
        uint8_t* out_wire, size_t max_wire,
        uint8_t out_op_id[OP_ID_LEN] = nullptr
    ) {
        if (!initialized || !in_group || ((revoked_mask & (1u << leaf_idx)) != 0)) return 0;
        uint32_t t0 = now_us();

        uint16_t all_m = all_leaves_mask(num_leaves);
        uint16_t new_joined = joined_mask;
        if (join_payload) new_joined |= static_cast<uint16_t>(1u << join_payload->join_leaf);
        new_joined &= all_m;
        uint16_t new_rev = (revoked_mask | add_revoked_mask) & all_m;
        uint16_t eligible = new_joined & static_cast<uint16_t>(~new_rev);
        uint16_t eff_abs = absent_mask & eligible;
        if (((new_rev | eff_abs) & (1u << leaf_idx)) != 0 || num_heads == 0) return 0;
        uint16_t target_mask = eligible & static_cast<uint16_t>(~eff_abs);
        uint16_t wire_absent_mask = static_cast<uint16_t>((eff_abs | (all_m & static_cast<uint16_t>(~new_joined))) & static_cast<uint16_t>(~new_rev));

        bool is_merge = (num_heads > 1 || total_conflict_versions() > 0);
        bool is_join = (join_payload != nullptr);
        uint8_t op_flags = 0;
        if (eff_abs != 0) op_flags |= OP_FLAG_SPLIT;
        if (is_merge) op_flags |= OP_FLAG_MERGE;
        if (add_revoked_mask != 0) op_flags |= OP_FLAG_REVOKE;
        if (is_join) op_flags |= OP_FLAG_JOIN;

        // Risk-Adaptive Dual-Tier Hybrid Auth Escalation Policy
        bool use_tier2_mldsa = mode_is_dual_tier(mode) &&
            (add_revoked_mask != 0 || is_join || (is_merge && reunion_dirty) || !has_reunion_key);
        if (mode_is_dual_tier(mode)) {
            op_flags |= use_tier2_mldsa ? OP_FLAG_AUTH_MLDSA : OP_FLAG_AUTH_PQ_HMAC;
        }

        // If admitting a new UAV mid-flight, stage its leaf public keys BEFORE copath resolution!
        if (join_payload) {
            size_t jleaf = join_payload->join_leaf;
            size_t jnode = leaf_to_node(jleaf);
            memcpy(leaf_ed_pks[jleaf], join_payload->ed25519_pk, 32);
            if (mode_is_dual_tier(mode)) {
                if (!set_leaf_mldsa_pk_owned(jleaf, join_payload->mldsa_pk)) return 0;
            }
            nodes[jnode].clear_all();
            nodes[jnode].num_versions = 1;
            compute_join_leaf_init_op_id(group_id, join_payload->join_leaf, nodes[jnode].versions[0].op_id);
            memcpy(nodes[jnode].versions[0].x25519_pk, join_payload->x25519_pk, 32);
            nodes[jnode].versions[0].author_leaf = join_payload->join_leaf;
            nodes[jnode].versions[0].covered_mask = static_cast<uint16_t>(1u << jleaf);
            if (mode_is_pq(mode)) {
                if (!nodes[jnode].versions[0].set_owned_mlkem_ek(join_payload->mlkem_ek)) return 0;
            }
        }

        // Heap-allocated transient workspace so FreeRTOS loopTask stack stays < 450 B!
        struct CreateScratch {
            uint8_t path_secrets[MAX_DEPTH][32] = {};
            uint8_t internal_seeds[MAX_DEPTH][32] = {};
            uint8_t root_secret[32] = {};
            uint8_t pk_nodes[MAX_DEPTH + 1] = {};
            uint8_t pk_vals[MAX_DEPTH + 1][32] = {};
            uint8_t pk_mlkem_eks[MAX_DEPTH][MlKem512::EK_BYTES] = {}; // non-root entries [0..d-1]
            ~CreateScratch() {
                wipe(path_secrets, sizeof(path_secrets));
                wipe(internal_seeds, sizeof(internal_seeds));
                wipe(root_secret, sizeof(root_secret));
            }
        };
        struct ScratchGuard {
            CreateScratch* p;
            ~ScratchGuard() { delete p; }
        };
        CreateScratch* sc = new (std::nothrow) CreateScratch();
        if (!sc) return 0;
        ScratchGuard guard{sc};

        uint32_t new_lamport = lamport + 1;
        uint8_t n_parents = num_heads;
        uint8_t parents_copy[MAX_PARENTS][OP_ID_LEN];
        for (uint8_t i = 0; i < n_parents; ++i) memcpy(parents_copy[i], heads[i], OP_ID_LEN);

        size_t d = tree_depth(num_leaves);
        size_t rnode = root_node(num_leaves);
        size_t my_ln = leaf_to_node(leaf_idx);
        size_t dpath[MAX_DEPTH], cpath[MAX_DEPTH];
        direct_path(leaf_idx, num_leaves, dpath);
        copath(leaf_idx, num_leaves, cpath);

        // 1. Fresh leaf seed & path secrets up to root
        uint8_t xsk_u[32], new_leaf_xpk[32];
        derive_x25519_from_seed(rand_leaf_seed, xsk_u, new_leaf_xpk);
        wipe(xsk_u, sizeof(xsk_u));
        if (mode_is_pq(mode)) {
            if (!derive_mlkem_ek_from_seed(rand_leaf_seed, sc->pk_mlkem_eks[0])) return 0;
        }

        hkdf_expand_32(rand_leaf_seed, reinterpret_cast<const uint8_t*>("BEEKEM-PATH"), 11, sc->path_secrets[0]);
        for (size_t i = 1; i < d; ++i) {
            hkdf_expand_32(sc->path_secrets[i - 1], reinterpret_cast<const uint8_t*>("BEEKEM-PATH"), 11, sc->path_secrets[i]);
        }
        hkdf_expand_32(sc->path_secrets[d - 1], reinterpret_cast<const uint8_t*>("BEEKEM-ROOT-SECRET"), 18, sc->root_secret);

        // 2. Public keys along direct_path (Rootless mlkem_ek at dpath[d-1]!)
        const uint8_t* pk_ek_ptrs[MAX_DEPTH + 1] = {};
        size_t n_pks = 0;
        sc->pk_nodes[n_pks] = static_cast<uint8_t>(my_ln);
        memcpy(sc->pk_vals[n_pks], new_leaf_xpk, 32);
        pk_ek_ptrs[n_pks] = mode_is_pq(mode) ? sc->pk_mlkem_eks[0] : nullptr;
        n_pks++;
        for (size_t i = 0; i < d; ++i) {
            hkdf_expand_32(sc->path_secrets[i], reinterpret_cast<const uint8_t*>("BEEKEM-NODE"), 11, sc->internal_seeds[i]);
            derive_x25519_from_seed(sc->internal_seeds[i], xsk_u, sc->pk_vals[n_pks]);
            wipe(xsk_u, sizeof(xsk_u));
            sc->pk_nodes[n_pks] = static_cast<uint8_t>(dpath[i]);
            if (mode_is_pq(mode) && dpath[i] != rnode) {
                if (!derive_mlkem_ek_from_seed(sc->internal_seeds[i], sc->pk_mlkem_eks[n_pks])) return 0;
                pk_ek_ptrs[n_pks] = sc->pk_mlkem_eks[n_pks];
            } else {
                pk_ek_ptrs[n_pks] = nullptr;
            }
            n_pks++;
        }

        // 3. Resolve copath targets and count ciphertexts
        struct PendingCt {
            uint8_t        target_node;
            uint8_t        path_level;
            uint8_t        target_op_prefix[KEY_ID_LEN];
            const uint8_t* target_xpk;
            const uint8_t* target_mlkem_ek;
        };
        PendingCt pct[MAX_LEAVES];
        size_t n_cts = 0;
        for (size_t i = 0; i < d; ++i) {
            ResolvedTarget rt[MAX_LEAVES];
            size_t rcnt = 0;
            resolve_node(cpath[i], target_mask, rt, &rcnt, MAX_LEAVES);
            for (size_t j = 0; j < rcnt && n_cts < MAX_LEAVES; ++j) {
                const uint8_t* full_ek = rt[j].ver->full_mlkem_ek();
                if (mode_is_pq(mode) && full_ek == nullptr) return 0;
                pct[n_cts].target_node = rt[j].node_idx;
                pct[n_cts].path_level = static_cast<uint8_t>(i);
                memcpy(pct[n_cts].target_op_prefix, rt[j].ver->op_id, KEY_ID_LEN);
                pct[n_cts].target_xpk = rt[j].ver->x25519_pk;
                pct[n_cts].target_mlkem_ek = full_ek;
                n_cts++;
            }
        }

        size_t eph_bytes = (n_cts > 0) ? 32u : 0u;
        size_t pks_bytes = mode_is_pq(mode)
                               ? ((n_pks - 1) * PQ_HYBRID_PK_NONROOT + PQ_HYBRID_PK_ROOT)
                               : (n_pks * CLASSICAL_PK_LEN);
        size_t cts_bytes = mode_is_pq(mode)
                               ? (n_cts * PQ_HYBRID_CT_LEN)
                               : (n_cts * CLASSICAL_CT_LEN);
        size_t join_bytes = 0;
        if (is_join) {
            join_bytes = mode_is_dual_tier(mode) ? JOIN_PAYLOAD_PQ_DUAL_LEN
                         : (mode_is_pq(mode) ? JOIN_PAYLOAD_PQ_HYBRID_LEN : JOIN_PAYLOAD_CLASSICAL_LEN);
        }
        size_t extra_auth_bytes = 0;
        if ((op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0) extra_auth_bytes = PQ_HMAC_LEN;
        else if ((op_flags & OP_FLAG_AUTH_MLDSA) != 0) extra_auth_bytes = MlDsa44::SIG_BYTES;

        size_t body_len = 20 + n_parents * OP_ID_LEN + pks_bytes + eph_bytes + cts_bytes + join_bytes;
        if (body_len + 64 + extra_auth_bytes > max_wire) return 0;

        // 4. Serialize BKO1 body
        memcpy(out_wire, "BKO1", 4);
        put_u16_be(out_wire + 4, group_id);
        out_wire[6] = static_cast<uint8_t>(mode);
        out_wire[7] = op_flags;
        out_wire[8] = static_cast<uint8_t>(leaf_idx);
        put_u32_be(out_wire + 9, new_lamport);
        put_u16_be(out_wire + 13, wire_absent_mask);
        put_u16_be(out_wire + 15, new_rev);
        out_wire[17] = n_parents;
        out_wire[18] = static_cast<uint8_t>(n_pks);
        out_wire[19] = static_cast<uint8_t>(n_cts);

        size_t pos = 20;
        for (uint8_t i = 0; i < n_parents; ++i) {
            memcpy(out_wire + pos, parents_copy[i], OP_ID_LEN);
            pos += OP_ID_LEN;
        }
        for (size_t i = 0; i < n_pks; ++i) {
            out_wire[pos++] = sc->pk_nodes[i];
            memcpy(out_wire + pos, sc->pk_vals[i], 32);
            pos += 32;
            if (pk_ek_ptrs[i] != nullptr) {
                memcpy(out_wire + pos, pk_ek_ptrs[i], MlKem512::EK_BYTES);
                pos += MlKem512::EK_BYTES;
            }
        }
        if (n_cts > 0) {
            // Generate ONE shared ephemeral X25519 keypair for the entire BKO1 op!
            uint8_t op_eph_sk[32], esk_c[32];
            for (int w = 0; w < 8; ++w) {
                uint32_t r = esp_random();
                memcpy(op_eph_sk + w * 4, &r, 4);
            }
            op_eph_sk[0]  &= 248;
            op_eph_sk[31] &= 127;
            op_eph_sk[31] |= 64;
            memcpy(esk_c, op_eph_sk, 32);
            Curve25519::eval(out_wire + pos, esk_c, nullptr);
            wipe(esk_c, sizeof(esk_c));
            pos += 32;

            for (size_t i = 0; i < n_cts; ++i) {
                out_wire[pos++] = pct[i].target_node;
                out_wire[pos++] = pct[i].path_level;
                memcpy(out_wire + pos, pct[i].target_op_prefix, KEY_ID_LEN);
                pos += KEY_ID_LEN;
                if (mode_is_pq(mode)) {
                    uint8_t mlkem_m[32];
                    for (int w = 0; w < 8; ++w) {
                        uint32_t r = esp_random();
                        memcpy(mlkem_m + w * 4, &r, 4);
                    }
                    bool sok = seal_hybrid_secret_shared_eph(
                        group_id, pct[i].target_node, pct[i].target_op_prefix,
                        pct[i].target_xpk, pct[i].target_mlkem_ek,
                        sc->path_secrets[pct[i].path_level], op_eph_sk, mlkem_m,
                        out_wire + pos, out_wire + pos + MlKem512::CT_BYTES
                    );
                    wipe(mlkem_m, sizeof(mlkem_m));
                    if (!sok) { wipe(op_eph_sk, sizeof(op_eph_sk)); return 0; }
                    pos += MlKem512::CT_BYTES + 32;
                } else {
                    bool sok = seal_x25519_secret_shared_eph(
                        group_id, pct[i].target_node, pct[i].target_op_prefix,
                        pct[i].target_xpk, sc->path_secrets[pct[i].path_level], op_eph_sk,
                        out_wire + pos
                    );
                    if (!sok) { wipe(op_eph_sk, sizeof(op_eph_sk)); return 0; }
                    pos += 32;
                }
            }
            wipe(op_eph_sk, sizeof(op_eph_sk));
        }
        if (join_payload) {
            out_wire[pos++] = join_payload->join_leaf;
            memcpy(out_wire + pos, join_payload->ed25519_pk, 32); pos += 32;
            memcpy(out_wire + pos, join_payload->x25519_pk, 32);  pos += 32;
            if (mode_is_pq(mode)) {
                memcpy(out_wire + pos, join_payload->mlkem_ek, MlKem512::EK_BYTES);
                pos += MlKem512::EK_BYTES;
            }
            if (mode_is_dual_tier(mode)) {
                memcpy(out_wire + pos, join_payload->mldsa_pk, MlDsa44::PK_BYTES);
                pos += MlDsa44::PK_BYTES;
            }
        }

        uint8_t op_id[OP_ID_LEN];
        compute_op_id(out_wire, body_len, op_id);

        // Sign with Ed25519 seed + Risk-Adaptive Tier-1 PQ-HMAC or Tier-2 ML-DSA-44 (ephemeral seed expansion)
        uint8_t ed_seed[32], sig_dig[32];
        if (!ed25519_seed.copy_out(ed_seed)) return 0;
        sha256_two(reinterpret_cast<const uint8_t*>("BEEKEM-SIGN-V1"), 14, out_wire, body_len, sig_dig);
        Ed25519::sign(out_wire + body_len, ed_seed, leaf_ed_pks[leaf_idx], sig_dig, 32);
        wipe(ed_seed, sizeof(ed_seed));

        if ((op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0) {
            compute_pq_hmac(reunion_auth_key, out_wire, body_len, out_wire + body_len + 64);
        } else if ((op_flags & OP_FLAG_AUTH_MLDSA) != 0) {
            uint8_t dsa_xi[MlDsa44::SEED_BYTES];
            if (!mldsa_seed.copy_out(dsa_xi)) return 0;
            bool dsa_ok = sign_mldsa_from_seed(dsa_xi, sig_dig, 32, out_wire + body_len + 64);
            wipe(dsa_xi, sizeof(dsa_xi));
            if (!dsa_ok) return 0;
        }

        size_t total_len = body_len + 64 + extra_auth_bytes;

        // 5. Commit locally to public tree, DAG, vaulted direct path, and traffic key ring
        const uint8_t* pk_x_ptrs[MAX_DEPTH + 1];
        for (size_t i = 0; i < n_pks; ++i) pk_x_ptrs[i] = sc->pk_vals[i];

        uint64_t anc_mask = causal_ancestors_of_parents(parents_copy, n_parents);
        apply_public_state_update(
            op_id, static_cast<uint8_t>(leaf_idx), new_lamport,
            wire_absent_mask, new_rev, parents_copy, n_parents,
            sc->pk_nodes, pk_x_ptrs, pk_ek_ptrs, n_pks, join_payload,
            anc_mask, out_wire, total_len
        );

        bool strict_prune = (add_revoked_mask != 0) || (eff_abs != 0);
        level_secrets[0].push_secret(static_cast<uint8_t>(my_ln), op_id, rand_leaf_seed, strict_prune);
        for (size_t i = 0; i + 1 < d; ++i) {
            level_secrets[i + 1].push_secret(static_cast<uint8_t>(dpath[i]), op_id, sc->internal_seeds[i], strict_prune);
        }

        uint8_t data_key[32], salt[3];
        uint16_t obf_gid = 0;
        derive_root_traffic_key(group_id, op_id, sc->root_secret, data_key, salt, &obf_gid);
        install_traffic_key(op_id, new_lamport, data_key, salt, obf_gid, strict_prune);
        wipe(data_key, sizeof(data_key));

        // Save pre-rotation filter key so broadcasting this op uses the exact key receivers hold!
        last_op_tx_filter = cur_filter;
        bool mem_changed = (add_revoked_mask != 0) || is_join;
        if (mem_changed && (eff_abs != 0 || root_is_conflicted())) {
            filter_dirty = true;
        } else if (eff_abs == 0 && !root_is_conflicted() &&
                   (mem_changed || (is_merge && filter_dirty) || !has_synced_filter)) {
            rotate_filter_from_root(op_id, sc->root_secret);
            filter_dirty = false;
        }

        if (mode_is_dual_tier(mode)) {
            if (add_revoked_mask != 0 && eff_abs != 0) {
                has_reunion_key = false;
                wipe(reunion_auth_key, sizeof(reunion_auth_key));
                reunion_dirty = true;
            } else if (is_join && eff_abs != 0) {
                reunion_dirty = true;
            } else if (use_tier2_mldsa && eff_abs == 0 && !root_is_conflicted()) {
                derive_reunion_key_from_root(group_id, op_id, sc->root_secret, reunion_auth_key);
                has_reunion_key = true;
                reunion_dirty = false;
            }
        }

        if (out_op_id) memcpy(out_op_id, op_id, OP_ID_LEN);
        last_create_op_us = now_us() - t0;
        return total_len;
    }

    // ------------------------------------------------------------------------
    // PROCESS INCOMING BKO1 CAUSAL OP (WITH DUAL-TIER AUTH & OUT-OF-ORDER BUFFERING)
    // ------------------------------------------------------------------------
    bool compute_bko1_body_len(const uint8_t* wire, size_t len, size_t* out_body_len, size_t* out_extra_auth) const {
        if (len < 20 + 64 || memcmp(wire, "BKO1", 4) != 0) return false;
        uint16_t gid = get_u16_be(wire + 4);
        uint8_t  m   = wire[6];
        uint8_t  op_flags = wire[7];
        uint8_t  author = wire[8];
        uint8_t  n_parents = wire[17];
        uint8_t  n_pks     = wire[18];
        uint8_t  n_cts     = wire[19];

        if (gid != group_id || m != static_cast<uint8_t>(mode) || author >= num_leaves ||
            n_parents == 0 || n_parents > MAX_PARENTS || n_pks < 2 || n_pks > MAX_DEPTH + 1 || n_cts > MAX_LEAVES) {
            return false;
        }
        bool has_join  = (op_flags & OP_FLAG_JOIN) != 0;
        bool has_hmac  = (op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0;
        bool has_mldsa = (op_flags & OP_FLAG_AUTH_MLDSA) != 0;
        if (has_hmac && has_mldsa) return false;
        if (!mode_is_dual_tier(mode) && (has_hmac || has_mldsa)) return false;

        size_t eph_bytes = (n_cts > 0) ? 32u : 0u;
        size_t pks_bytes = mode_is_pq(mode)
                               ? (static_cast<size_t>(n_pks - 1) * PQ_HYBRID_PK_NONROOT + PQ_HYBRID_PK_ROOT)
                               : (static_cast<size_t>(n_pks) * CLASSICAL_PK_LEN);
        size_t cts_bytes = mode_is_pq(mode)
                               ? (static_cast<size_t>(n_cts) * PQ_HYBRID_CT_LEN)
                               : (static_cast<size_t>(n_cts) * CLASSICAL_CT_LEN);
        size_t join_bytes = 0;
        if (has_join) {
            join_bytes = mode_is_dual_tier(mode) ? JOIN_PAYLOAD_PQ_DUAL_LEN
                         : (mode_is_pq(mode) ? JOIN_PAYLOAD_PQ_HYBRID_LEN : JOIN_PAYLOAD_CLASSICAL_LEN);
        }
        size_t extra_auth = has_hmac ? PQ_HMAC_LEN : (has_mldsa ? MlDsa44::SIG_BYTES : 0u);
        size_t body_len = 20 + n_parents * OP_ID_LEN + pks_bytes + eph_bytes + cts_bytes + join_bytes;
        if (len != body_len + 64 + extra_auth) return false;
        *out_body_len = body_len;
        *out_extra_auth = extra_auth;
        return true;
    }

    bool verify_op_auth(const uint8_t* wire, size_t body_len, bool check_pq_hmac) {
        uint8_t  op_flags = wire[7];
        uint8_t  author   = wire[8];
        uint16_t rev_mask = get_u16_be(wire + 15);

        uint32_t tv = now_us();
        uint8_t sig_dig[32];
        sha256_two(reinterpret_cast<const uint8_t*>("BEEKEM-SIGN-V1"), 14, wire, body_len, sig_dig);
        bool ok = Ed25519::verify(wire + body_len, leaf_ed_pks[author], sig_dig, 32);

        if (ok && mode_is_dual_tier(mode)) {
            bool has_hmac  = (op_flags & OP_FLAG_AUTH_PQ_HMAC) != 0;
            bool has_mldsa = (op_flags & OP_FLAG_AUTH_MLDSA) != 0;
            bool adds_new_revoke = (rev_mask & static_cast<uint16_t>(~revoked_mask)) != 0;
            uint8_t n_parents = wire[17];
            bool is_structural_merge = ((op_flags & OP_FLAG_MERGE) != 0) ||
                                       (n_parents > 1) || root_is_conflicted();
            bool is_high_stakes = ((op_flags & (OP_FLAG_REVOKE | OP_FLAG_JOIN)) != 0) ||
                                  adds_new_revoke ||
                                  (is_structural_merge && reunion_dirty);
            if (is_high_stakes && !has_mldsa) {
                ok = false;
            } else if (!has_hmac && !has_mldsa) {
                ok = false;
            } else if (has_mldsa) {
                const uint8_t* dpk = leaf_mldsa_pks[author];
                ok = (dpk != nullptr) && MlDsa44::verify(dpk, sig_dig, 32, wire + body_len + 64);
            } else if (has_hmac && check_pq_hmac && has_reunion_key) {
                uint8_t expected[PQ_HMAC_LEN];
                compute_pq_hmac(reunion_auth_key, wire, body_len, expected);
                ok = ct_equal_32(wire + body_len + 64, expected);
                wipe(expected, sizeof(expected));
            }
        }
        last_op_verify_us = now_us() - tv;
        return ok;
    }

    ApplyStatus process_op(const uint8_t* wire, size_t len, uint8_t out_op_id[OP_ID_LEN] = nullptr) {
        if (!initialized) return APPLY_ERR;
        uint32_t t0 = now_us();
        last_op_verify_us = 0;
        last_op_kem_us = 0;
        last_missing_count = 0;

        size_t body_len = 0, extra_auth = 0;
        if (!compute_bko1_body_len(wire, len, &body_len, &extra_auth)) return APPLY_ERR;
        uint8_t author = wire[8];
        last_op_author = author;
        uint8_t n_parents = wire[17];

        uint8_t op_id[OP_ID_LEN];
        compute_op_id(wire, body_len, op_id);
        if (out_op_id) memcpy(out_op_id, op_id, OP_ID_LEN);
        if (has_op(op_id)) {
            last_op_total_us = now_us() - t0;
            return APPLY_DUPLICATE;
        }
        // Strict Revoked-Author DAG Quarantine
        if ((revoked_mask & (1u << author)) != 0) {
            last_op_total_us = now_us() - t0;
            return APPLY_ERR;
        }

        // Check causal parents
        uint8_t parents[MAX_PARENTS][OP_ID_LEN];
        for (uint8_t i = 0; i < n_parents; ++i) {
            memcpy(parents[i], wire + 20 + i * OP_ID_LEN, OP_ID_LEN);
            if (!has_op(parents[i]) && last_missing_count < MAX_PARENTS) {
                memcpy(last_missing_parents[last_missing_count++], parents[i], OP_ID_LEN);
            }
        }
        if (last_missing_count > 0) {
            if ((joined_mask & (1u << author)) != 0) {
                if (!verify_op_auth(wire, body_len, false)) return APPLY_ERR;
            }
            buffer_pending_op(op_id, wire, len);
            last_op_total_us = now_us() - t0;
            return APPLY_MISSING_PARENTS;
        }

        if ((joined_mask & (1u << author)) == 0) return APPLY_ERR;
        if (!verify_op_auth(wire, body_len, true)) return APPLY_ERR;

        ApplyStatus st = apply_verified_ready_op(op_id, wire, body_len, len);
        drain_pending_ops();
        last_op_total_us = now_us() - t0;
        return st;
    }

    // ------------------------------------------------------------------------
    // ROLLING WIRE_GID & 32-BIT FAST-REJECT L2 ADMISSION FILTER
    // ------------------------------------------------------------------------
    void rotate_filter_from_root(const uint8_t op_id[OP_ID_LEN], const uint8_t root_secret[32]) {
        prev_filter = cur_filter;
        cur_filter.set_from_root(group_id, op_id, root_secret);
        has_synced_filter = true;
    }

    bool match_filter_tag(uint16_t wgid, const char domain13[14],
                          const uint8_t* p1, size_t l1,
                          const uint8_t* p2, size_t l2,
                          const uint8_t tag[FILTER_TAG_LEN],
                          SwarmFilterSlot* out_matched = nullptr) const {
        const SwarmFilterSlot* cands[2] = {&cur_filter, &prev_filter};
        for (int c = 0; c < 2; ++c) {
            if (cands[c]->valid && cands[c]->wire_gid == wgid) {
                uint8_t exp_tag[FILTER_TAG_LEN];
                compute_filter_tag(cands[c]->key, domain13, p1, l1, p2, l2, exp_tag);
                bool ok = ct_equal_4(exp_tag, tag);
                wipe(exp_tag, sizeof(exp_tag));
                if (ok) {
                    if (out_matched) *out_matched = *cands[c];
                    return true;
                }
            }
        }
        return false;
    }

    bool strict_l2_filter_enabled() const {
        return has_synced_filter || ((revoked_mask & (1u << leaf_idx)) != 0);
    }

    // ------------------------------------------------------------------------
    // SIGNED BKB1 BEACON, BKQ1 SYNC REQUEST & BKN1 NACK (AUTHENTICATED L2 GATE)
    // ------------------------------------------------------------------------
    size_t create_beacon(uint16_t active_mask, uint8_t out_pkt[250]) {
        if (!initialized || num_heads == 0 || !cur_filter.valid) return 0;
        uint32_t t0 = now_us();
        size_t body_len = 16 + num_heads * OP_ID_LEN;
        if (body_len + 64 + FILTER_TAG_LEN > 250) return 0;
        memcpy(out_pkt, "BKB1", 4);
        put_u16_be(out_pkt + 4, cur_filter.wire_gid);
        out_pkt[6] = static_cast<uint8_t>(leaf_idx);
        out_pkt[7] = num_heads;
        put_u32_be(out_pkt + 8, lamport);
        put_u16_be(out_pkt + 12, active_mask);
        put_u16_be(out_pkt + 14, revoked_mask);
        for (uint8_t i = 0; i < num_heads; ++i) {
            memcpy(out_pkt + 16 + i * OP_ID_LEN, heads[i], OP_ID_LEN);
        }
        uint8_t ed_seed[32], dig[32];
        if (!ed25519_seed.copy_out(ed_seed)) return 0;
        sha256_two(reinterpret_cast<const uint8_t*>("BEEKEM-BEACON-V1"), 16, out_pkt, body_len, dig);
        Ed25519::sign(out_pkt + body_len, ed_seed, leaf_ed_pks[leaf_idx], dig, 32);
        wipe(ed_seed, sizeof(ed_seed));
        compute_filter_tag(cur_filter.key, "BEEKEM-F-BKB1", out_pkt, body_len + 64, nullptr, 0,
                           out_pkt + body_len + 64);
        last_beacon_us = now_us() - t0;
        return body_len + 64 + FILTER_TAG_LEN;
    }

    // Verify BKB1 beacon: fast-reject via rolling wire_gid + 32-bit HMAC (~25 us) BEFORE Ed25519 (~96 ms)!
    bool process_beacon(
        const uint8_t* wire, size_t len,
        uint8_t* out_sender, uint32_t* out_lamport, uint16_t* out_active_mask, uint16_t* out_revoked_mask,
        uint8_t out_unknown_heads[MAX_PARENTS][OP_ID_LEN], uint8_t* out_unknown_cnt
    ) const {
        uint32_t t0 = now_us();
        if (!initialized || len < 16 + 64 + FILTER_TAG_LEN || memcmp(wire, "BKB1", 4) != 0) return false;
        uint16_t wgid = get_u16_be(wire + 4);
        uint8_t sender = wire[6];
        uint8_t n_h = wire[7];
        if (sender >= num_leaves || ((revoked_mask & (1u << sender)) != 0) ||
            n_h == 0 || n_h > MAX_PARENTS || len != 16 + n_h * OP_ID_LEN + 64 + FILTER_TAG_LEN) {
            last_filter_reject_us = now_us() - t0;
            return false;
        }
        size_t signed_len = len - FILTER_TAG_LEN;
        if (!match_filter_tag(wgid, "BEEKEM-F-BKB1", wire, signed_len, nullptr, 0, wire + signed_len)) {
            last_filter_reject_us = now_us() - t0;
            return false;
        }
        size_t body_len = signed_len - 64;
        uint8_t dig[32];
        sha256_two(reinterpret_cast<const uint8_t*>("BEEKEM-BEACON-V1"), 16, wire, body_len, dig);
        if (!Ed25519::verify(wire + body_len, leaf_ed_pks[sender], dig, 32)) return false;

        if (out_sender)      *out_sender = sender;
        if (out_lamport)     *out_lamport = get_u32_be(wire + 8);
        if (out_active_mask) *out_active_mask = get_u16_be(wire + 12);
        if (out_revoked_mask)*out_revoked_mask = get_u16_be(wire + 14);
        uint8_t unk = 0;
        for (uint8_t i = 0; i < n_h; ++i) {
            const uint8_t* hid = wire + 16 + i * OP_ID_LEN;
            if (!has_op(hid) && unk < MAX_PARENTS) {
                memcpy(out_unknown_heads[unk++], hid, OP_ID_LEN);
            }
        }
        if (out_unknown_cnt) *out_unknown_cnt = unk;
        return true;
    }

    size_t build_sync_request(const uint8_t wanted_op_id[OP_ID_LEN], uint8_t out[SYNC_REQ_LEN]) const {
        if (!cur_filter.valid) return 0;
        memcpy(out, "BKQ1", 4);
        put_u16_be(out + 4, cur_filter.wire_gid);
        out[6] = static_cast<uint8_t>(leaf_idx);
        out[7] = 0;
        memcpy(out + 8, wanted_op_id, OP_ID_LEN);
        compute_filter_tag(cur_filter.key, "BEEKEM-F-BKQ1", out, 24, nullptr, 0, out + 24);
        return SYNC_REQ_LEN;
    }

    bool verify_sync_request(const uint8_t* wire, size_t len,
                             SwarmFilterSlot* out_matched, uint8_t* out_req_leaf,
                             uint8_t out_wanted[OP_ID_LEN]) const {
        uint32_t t0 = now_us();
        if (!initialized || len != SYNC_REQ_LEN || memcmp(wire, "BKQ1", 4) != 0) return false;
        uint16_t wgid = get_u16_be(wire + 4);
        uint8_t req_leaf = wire[6];
        if (req_leaf >= num_leaves || ((revoked_mask & (1u << req_leaf)) != 0)) {
            last_filter_reject_us = now_us() - t0;
            return false;
        }
        if (!match_filter_tag(wgid, "BEEKEM-F-BKQ1", wire, 24, nullptr, 0, wire + 24, out_matched)) {
            last_filter_reject_us = now_us() - t0;
            return false;
        }
        if (out_req_leaf) *out_req_leaf = req_leaf;
        if (out_wanted) memcpy(out_wanted, wire + 8, OP_ID_LEN);
        return true;
    }

    bool verify_chunk_nack(const uint8_t* wire, size_t len,
                           SwarmFilterSlot* out_matched, uint8_t* out_ftag,
                           uint8_t* out_total, uint64_t* out_missing) const {
        uint32_t t0 = now_us();
        if (!initialized || len != NACK_LEN || memcmp(wire, "BKN1", 4) != 0) return false;
        uint16_t wgid = get_u16_be(wire + 4);
        uint8_t total = wire[7];
        if (total < 2 || total > MAX_CHUNKS) return false;
        uint64_t miss = 0;
        for (int i = 0; i < 8; ++i) miss = (miss << 8) | wire[8 + i];
        if (miss == 0) return false;
        if (!match_filter_tag(wgid, "BEEKEM-F-BKN1", wire, 16, nullptr, 0, wire + 16, out_matched)) {
            last_filter_reject_us = now_us() - t0;
            return false;
        }
        if (out_ftag)    *out_ftag = wire[6];
        if (out_total)   *out_total = total;
        if (out_missing) *out_missing = miss;
        return true;
    }

    void wipe_group_state() {
        in_group = false;
        has_reunion_key = false;
        wipe(reunion_auth_key, sizeof(reunion_auth_key));
        has_synced_filter = false;
        filter_dirty = false;
        cur_filter.clear();
        prev_filter.clear();
        last_op_tx_filter.clear();
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) key_ring[i].wipe_slot();
        for (size_t i = 0; i < MAX_DEPTH; ++i) level_secrets[i].clear();
    }

    // ------------------------------------------------------------------------
    // GROUP SMEP-BK MAVLINK V2 ENCRYPT / DECRYPT (+35 B, KEY_ID-TAGGED)
    // ------------------------------------------------------------------------
    size_t encrypt_group_mavlink(
        uint8_t sysid, uint8_t compid, uint32_t inner_msgid,
        const uint8_t* inner_payload, size_t inner_len, uint8_t* wire_out
    ) {
        if (!initialized || !in_group || inner_len > 220) return 0;
        CausalKeySlot* slot = find_key_slot(active_tx_op_id);
        if (!slot) return 0;

        tx_counter++;
        uint8_t seq = tx_seq++;
        uint8_t sender = static_cast<uint8_t>(leaf_idx);

        uint8_t gh[BK_GROUP_HDR_LEN];
        put_u16_be(gh, slot->obf_gid);
        memcpy(gh + 2, slot->key_id, KEY_ID_LEN);
        gh[6] = static_cast<uint8_t>(cipher_suite) & 0x03;
        gh[7] = sender;
        for (int i = 0; i < 8; ++i) gh[8 + i] = static_cast<uint8_t>((tx_counter >> (56 - i * 8)) & 0xFF);

        uint8_t aad[6 + BK_GROUP_HDR_LEN];
        aad[0] = SMEP_MAGIC_V2;
        aad[1] = SMEP_INCOMPAT_FLAG;
        aad[2] = 0;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        memcpy(aad + 6, gh, BK_GROUP_HDR_LEN);

        uint8_t inner_pt[225];
        inner_pt[0] = static_cast<uint8_t>(inner_msgid & 0xFF);
        inner_pt[1] = static_cast<uint8_t>((inner_msgid >> 8) & 0xFF);
        inner_pt[2] = static_cast<uint8_t>((inner_msgid >> 16) & 0xFF);
        memcpy(inner_pt + 3, inner_payload, inner_len);
        size_t pt_len = 3 + inner_len;

        uint8_t ct_tag[245];
        if (!aead_encrypt_with_slot(*slot, sender, tx_counter, aad, sizeof(aad), inner_pt, pt_len, ct_tag)) {
            return 0;
        }
        size_t ct_tag_len = pt_len + 16;
        uint8_t sec_plen = static_cast<uint8_t>(BK_GROUP_HDR_LEN + ct_tag_len);

        wire_out[0] = SMEP_MAGIC_V2;
        wire_out[1] = sec_plen;
        wire_out[2] = SMEP_INCOMPAT_FLAG;
        wire_out[3] = 0;
        wire_out[4] = seq;
        wire_out[5] = sysid;
        wire_out[6] = compid;
        wire_out[7] = static_cast<uint8_t>(SMEP_CONTAINER_ID & 0xFF);
        wire_out[8] = static_cast<uint8_t>((SMEP_CONTAINER_ID >> 8) & 0xFF);
        wire_out[9] = static_cast<uint8_t>((SMEP_CONTAINER_ID >> 16) & 0xFF);
        memcpy(wire_out + 10, gh, BK_GROUP_HDR_LEN);
        memcpy(wire_out + 10 + BK_GROUP_HDR_LEN, ct_tag, ct_tag_len);

        uint16_t crc = 0xFFFF;
        size_t before_crc = 10 + sec_plen;
        for (size_t i = 1; i < before_crc; ++i) crc = mav_crc_accum(wire_out[i], crc);
        wire_out[before_crc]     = static_cast<uint8_t>(crc & 0xFF);
        wire_out[before_crc + 1] = static_cast<uint8_t>((crc >> 8) & 0xFF);
        return before_crc + 2;
    }

    DecryptCode decrypt_group_mavlink(
        const uint8_t* wire, size_t wire_len,
        uint8_t* out_sender, uint8_t out_key_id[KEY_ID_LEN],
        uint8_t* out_sysid, uint8_t* out_compid, uint64_t* out_counter,
        uint32_t* out_inner_msgid, uint8_t* out_payload, size_t* out_payload_len
    ) {
        if (!initialized || !in_group || wire_len < 10 + BK_GROUP_HDR_LEN + 19 + 2 || wire[0] != SMEP_MAGIC_V2) {
            return DEC_REJECTED;
        }
        size_t sec_plen = wire[1];
        if (wire_len != 10 + sec_plen + 2 || sec_plen < BK_GROUP_HDR_LEN + 19) return DEC_REJECTED;
        uint8_t incompat = wire[2], compat = wire[3], seq = wire[4], sysid = wire[5], compid = wire[6];
        uint32_t outer_msgid = (uint32_t)wire[7] | ((uint32_t)wire[8] << 8) | ((uint32_t)wire[9] << 16);
        if (outer_msgid != SMEP_CONTAINER_ID || (incompat & SMEP_INCOMPAT_FLAG) == 0) return DEC_REJECTED;

        uint16_t exp_crc = (uint16_t)wire[10 + sec_plen] | ((uint16_t)wire[10 + sec_plen + 1] << 8);
        uint16_t calc_crc = 0xFFFF;
        for (size_t i = 1; i < 10 + sec_plen; ++i) calc_crc = mav_crc_accum(wire[i], calc_crc);
        if (calc_crc != exp_crc) return DEC_REJECTED;

        const uint8_t* gh = wire + 10;
        uint16_t gid_wire = get_u16_be(gh);
        const uint8_t* kid = gh + 2;
        uint8_t pkt_cipher = gh[6] & 0x03;
        uint8_t sender = gh[7];
        uint64_t counter = 0;
        for (int i = 0; i < 8; ++i) counter = (counter << 8) | gh[8 + i];

        if (sender >= num_leaves || pkt_cipher != static_cast<uint8_t>(cipher_suite)) {
            return DEC_REJECTED;
        }
        if ((revoked_mask & (1u << sender)) != 0) return DEC_REJECTED;
        if (out_sender) *out_sender = sender;
        if (out_key_id) memcpy(out_key_id, kid, KEY_ID_LEN);

        CausalKeySlot* slot = find_key_slot_by_kid(kid);
        if (!slot) return DEC_UNKNOWN_KEY;
        if (gid_wire != slot->obf_gid) return DEC_REJECTED;
        if (!slot->sender_replay[sender].check(counter)) return DEC_REJECTED;

        uint8_t aad[6 + BK_GROUP_HDR_LEN];
        aad[0] = SMEP_MAGIC_V2;
        aad[1] = incompat;
        aad[2] = compat;
        aad[3] = seq;
        aad[4] = sysid;
        aad[5] = compid;
        memcpy(aad + 6, gh, BK_GROUP_HDR_LEN);

        uint8_t pt[240];
        size_t pt_len = 0;
        size_t ct_tag_len = sec_plen - BK_GROUP_HDR_LEN;
        if (!aead_decrypt_with_slot(*slot, sender, counter, aad, sizeof(aad),
                                    wire + 10 + BK_GROUP_HDR_LEN, ct_tag_len, pt, &pt_len)) {
            return DEC_REJECTED;
        }
        if (pt_len < 3) return DEC_REJECTED;
        if (!slot->sender_replay[sender].check_and_update(counter)) return DEC_REJECTED;

        if (out_sysid)       *out_sysid = sysid;
        if (out_compid)      *out_compid = compid;
        if (out_counter)     *out_counter = counter;
        if (out_inner_msgid) *out_inner_msgid = (uint32_t)pt[0] | ((uint32_t)pt[1] << 8) | ((uint32_t)pt[2] << 16);
        if (out_payload && out_payload_len) {
            size_t plen = pt_len - 3;
            memcpy(out_payload, pt + 3, plen);
            *out_payload_len = plen;
        }
        return DEC_OK;
    }

private:
    static inline uint16_t mav_crc_accum(uint8_t b, uint16_t crc) {
        uint8_t tmp = b ^ static_cast<uint8_t>(crc & 0xFF);
        tmp ^= static_cast<uint8_t>(tmp << 4);
        return static_cast<uint16_t>((crc >> 8) ^ (static_cast<uint16_t>(tmp) << 8) ^
                                     (static_cast<uint16_t>(tmp) << 3) ^ (tmp >> 4));
    }

    CausalKeySlot* find_key_slot(const uint8_t op_id[OP_ID_LEN]) {
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) {
            if (key_ring[i].valid && memcmp(key_ring[i].op_id, op_id, OP_ID_LEN) == 0) {
                return &key_ring[i];
            }
        }
        return nullptr;
    }

    CausalKeySlot* find_key_slot_by_kid(const uint8_t kid[KEY_ID_LEN]) {
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) {
            if (key_ring[i].valid && memcmp(key_ring[i].key_id, kid, KEY_ID_LEN) == 0) {
                return &key_ring[i];
            }
        }
        return nullptr;
    }

    void install_traffic_key(const uint8_t op_id[OP_ID_LEN], uint32_t op_lamport,
                             const uint8_t data_key[32], const uint8_t salt[3],
                             uint16_t obf_gid, bool wipe_others) {
        if (wipe_others) {
            for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) key_ring[i].wipe_slot();
        }
        size_t chosen = 0;
        bool found = false;
        for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) {
            if (!key_ring[i].valid || memcmp(key_ring[i].op_id, op_id, OP_ID_LEN) == 0) {
                chosen = i;
                found = true;
                break;
            }
        }
        if (!found) {
            uint32_t min_l = 0xFFFFFFFFu;
            for (size_t i = 0; i < MAX_ACTIVE_KEYS; ++i) {
                if (key_ring[i].lamport <= min_l) {
                    min_l = key_ring[i].lamport;
                    chosen = i;
                }
            }
        }
        key_ring[chosen].wipe_slot();
        key_ring[chosen].valid = true;
        memcpy(key_ring[chosen].op_id, op_id, OP_ID_LEN);
        memcpy(key_ring[chosen].key_id, op_id, KEY_ID_LEN);
        key_ring[chosen].lamport = op_lamport;
        memcpy(key_ring[chosen].key_salt, salt, 3);
        key_ring[chosen].obf_gid = obf_gid;
        key_ring[chosen].key.set(data_key);

        memcpy(active_tx_op_id, op_id, OP_ID_LEN);
        tx_counter = 0;
    }

    void apply_public_state_update(
        const uint8_t op_id[OP_ID_LEN], uint8_t author, uint32_t op_lamport,
        uint16_t absent_mask, uint16_t op_revoked_mask,
        const uint8_t parents[][OP_ID_LEN], uint8_t n_parents,
        const uint8_t* pk_nodes, const uint8_t* const* pk_x_ptrs,
        const uint8_t* const* pk_ek_ptrs, size_t n_pks,
        const JoinPayloadRef* join_payload,
        uint64_t anc_mask, const uint8_t* raw, size_t raw_len
    ) {
        uint16_t all_m = all_leaves_mask(num_leaves);
        if (join_payload && join_payload->join_leaf < num_leaves &&
            (revoked_mask & (1u << join_payload->join_leaf)) == 0) {
            size_t jleaf = join_payload->join_leaf;
            size_t jnode = leaf_to_node(jleaf);
            joined_mask |= static_cast<uint16_t>(1u << jleaf);
            memcpy(leaf_ed_pks[jleaf], join_payload->ed25519_pk, 32);
            if (mode_is_dual_tier(mode) && join_payload->mldsa_pk != nullptr) {
                set_leaf_mldsa_pk_owned(jleaf, join_payload->mldsa_pk);
            }
            if (nodes[jnode].num_versions == 0) {
                nodes[jnode].num_versions = 1;
                compute_join_leaf_init_op_id(group_id, join_payload->join_leaf, nodes[jnode].versions[0].op_id);
                memcpy(nodes[jnode].versions[0].x25519_pk, join_payload->x25519_pk, 32);
                nodes[jnode].versions[0].author_leaf = join_payload->join_leaf;
                nodes[jnode].versions[0].covered_mask = static_cast<uint16_t>(1u << jleaf);
                if (mode_is_pq(mode) && join_payload->mlkem_ek != nullptr) {
                    if (is_on_self_path(jnode)) {
                        nodes[jnode].versions[0].set_self_path_ek_hash(join_payload->mlkem_ek);
                    } else {
                        nodes[jnode].versions[0].set_owned_mlkem_ek(join_payload->mlkem_ek);
                    }
                }
            }
        }
        revoked_mask |= (op_revoked_mask & all_m);
        if (op_lamport > lamport) lamport = op_lamport;

        for (size_t r = 0; r < num_leaves; ++r) {
            if ((revoked_mask & (1u << r)) != 0) nodes[leaf_to_node(r)].clear_all();
        }
        // Order-independent op target mask (CRDT commutative across concurrent joins!)
        uint16_t target_mask = all_m & static_cast<uint16_t>(~(op_revoked_mask | absent_mask));

        size_t nn = node_count(num_leaves);
        for (size_t i = 0; i < n_pks; ++i) {
            size_t nidx = pk_nodes[i];
            if (nidx >= nn) continue;
            PublicNode& nd = nodes[nidx];

            // Prune causally superseded versions (frees 800-B mlkem_ek immediately!), retain Conflict Keys!
            uint8_t keep = 0;
            for (uint8_t j = 0; j < nd.num_versions; ++j) {
                if (!is_in_ancestor_mask(nd.versions[j].op_id, anc_mask)) {
                    if (keep != j) nd.versions[keep].move_from(nd.versions[j]);
                    keep++;
                } else {
                    nd.versions[j].clear();
                }
            }
            nd.num_versions = keep;

            bool exists = false;
            for (uint8_t j = 0; j < nd.num_versions; ++j) {
                if (memcmp(nd.versions[j].op_id, op_id, OP_ID_LEN) == 0) { exists = true; break; }
            }
            if (!exists) {
                if (nd.num_versions >= MAX_CONFLICTS) {
                    nd.versions[0].clear();
                    for (uint8_t j = 0; j + 1 < MAX_CONFLICTS; ++j) {
                        nd.versions[j].move_from(nd.versions[j + 1]);
                    }
                    nd.num_versions = MAX_CONFLICTS - 1;
                }
                NodeVersion& v = nd.versions[nd.num_versions++];
                v.clear();
                memcpy(v.op_id, op_id, OP_ID_LEN);
                memcpy(v.x25519_pk, pk_x_ptrs[i], 32);
                const uint8_t* ek_in = pk_ek_ptrs ? pk_ek_ptrs[i] : nullptr;
                if (ek_in != nullptr) {
                    if (is_on_self_path(nidx)) {
                        v.set_self_path_ek_hash(ek_in); // 32 B hash instead of 800 B!
                    } else {
                        v.set_owned_mlkem_ek(ek_in);
                    }
                }
                v.author_leaf = author;
                v.covered_mask = target_mask & subtree_leaf_mask(nidx);
                nd.sort_canonical();
            }
        }

        insert_dag_and_update_heads(op_id, parents, n_parents, author, op_lamport, raw, raw_len);
        refresh_tree_hash();
    }

    ApplyStatus apply_verified_ready_op(const uint8_t op_id[OP_ID_LEN],
                                        const uint8_t* wire, size_t body_len, size_t full_len) {
        (void)body_len;
        uint8_t  op_flags  = wire[7];
        uint8_t  author    = wire[8];
        uint32_t op_lamp   = get_u32_be(wire + 9);
        uint16_t abs_mask  = get_u16_be(wire + 13);
        uint16_t rev_mask  = get_u16_be(wire + 15);
        uint8_t  n_parents = wire[17];
        uint8_t  n_pks     = wire[18];
        uint8_t  n_cts     = wire[19];

        size_t d = tree_depth(num_leaves);
        size_t rnode = root_node(num_leaves);
        if (n_pks != d + 1) return APPLY_ERR;

        size_t author_dp[MAX_DEPTH], my_dp[MAX_DEPTH];
        direct_path(author, num_leaves, author_dp);
        direct_path(leaf_idx, num_leaves, my_dp);

        size_t pos = 20;
        uint8_t parents[MAX_PARENTS][OP_ID_LEN];
        for (uint8_t i = 0; i < n_parents; ++i) {
            memcpy(parents[i], wire + pos, OP_ID_LEN);
            pos += OP_ID_LEN;
        }
        uint8_t        pk_nodes[MAX_DEPTH + 1];
        const uint8_t* pk_x_ptrs[MAX_DEPTH + 1] = {};
        const uint8_t* pk_ek_ptrs[MAX_DEPTH + 1] = {};
        for (uint8_t i = 0; i < n_pks; ++i) {
            pk_nodes[i] = wire[pos++];
            pk_x_ptrs[i] = wire + pos;
            pos += 32;
            if (mode_is_pq(mode) && static_cast<size_t>(i + 1) < static_cast<size_t>(n_pks)) {
                if (!is_valid_mlkem_ek(wire + pos)) return APPLY_ERR;
                pk_ek_ptrs[i] = wire + pos;
                pos += MlKem512::EK_BYTES;
            } else {
                pk_ek_ptrs[i] = nullptr;
            }
        }
        // Strictly validate BKO1 direct-path pubkey topology!
        if (pk_nodes[0] != leaf_to_node(author)) return APPLY_ERR;
        for (size_t lvl = 0; lvl < d; ++lvl) {
            if (pk_nodes[lvl + 1] != author_dp[lvl]) return APPLY_ERR;
        }

        const uint8_t* op_eph_pk = nullptr;
        if (n_cts > 0) {
            op_eph_pk = wire + pos;
            pos += 32;
        }
        const uint8_t* ct_base = wire + pos;
        size_t ct_entry_len = mode_is_pq(mode) ? PQ_HYBRID_CT_LEN : CLASSICAL_CT_LEN;
        pos += static_cast<size_t>(n_cts) * ct_entry_len;

        JoinPayloadRef join_ref;
        const JoinPayloadRef* join_ptr = nullptr;
        if ((op_flags & OP_FLAG_JOIN) != 0) {
            join_ref.join_leaf = wire[pos++];
            join_ref.ed25519_pk = wire + pos; pos += 32;
            join_ref.x25519_pk  = wire + pos; pos += 32;
            if (mode_is_pq(mode)) {
                join_ref.mlkem_ek = wire + pos;
                if (!is_valid_mlkem_ek(join_ref.mlkem_ek)) return APPLY_ERR;
                pos += MlKem512::EK_BYTES;
            }
            if (mode_is_dual_tier(mode)) {
                join_ref.mldsa_pk = wire + pos;
                if (!is_valid_mldsa_pk(join_ref.mldsa_pk)) return APPLY_ERR;
                pos += MlDsa44::PK_BYTES;
            }
            if (join_ref.join_leaf >= num_leaves ||
                (revoked_mask & (1u << join_ref.join_leaf)) != 0 ||
                (joined_mask & (1u << join_ref.join_leaf)) != 0) {
                return APPLY_ERR;
            }
            join_ptr = &join_ref;
        }

        uint64_t anc_mask = causal_ancestors_of_parents(parents, n_parents);
        uint16_t prev_rev = revoked_mask;
        uint16_t eff_rev = revoked_mask | (rev_mask & all_leaves_mask(num_leaves));
        bool revoked_self = ((eff_rev & (1u << leaf_idx)) != 0);
        bool joined_self = (join_ptr != nullptr && join_ptr->join_leaf == leaf_idx);
        bool membership_changed = (eff_rev != prev_rev) || (join_ptr != nullptr);

        bool decrypted_root = false;
        uint8_t derived_root[32] = {};

        uint8_t new_anc_lvl[MAX_DEPTH];
        uint8_t new_anc_node[MAX_DEPTH];
        uint8_t new_anc_seed[MAX_DEPTH][32];
        size_t new_anc_cnt = 0;

        if (!revoked_self && ((abs_mask & (1u << leaf_idx)) == 0) && op_eph_pk != nullptr) {
            uint32_t tk = now_us();
            for (uint8_t i = 0; i < n_cts; ++i) {
                const uint8_t* c = ct_base + static_cast<size_t>(i) * ct_entry_len;
                uint8_t tnode = c[0];
                uint8_t plvl  = c[1];
                const uint8_t* op_pref = c + 2;

                uint8_t my_seed[32];
                bool matched = false;
                for (size_t l = 0; l < d; ++l) {
                    if (level_secrets[l].find_and_extract(tnode, op_pref, my_seed)) {
                        matched = true;
                        break;
                    }
                }
                if (!matched) continue;

                uint8_t cur_psec[32];
                bool uok = false;
                if (mode_is_pq(mode)) {
                    const uint8_t* mlkem_ct = c + 6;
                    const uint8_t* masked   = c + 6 + MlKem512::CT_BYTES;
                    uok = unseal_hybrid_secret(group_id, tnode, op_pref, my_seed, op_eph_pk, mlkem_ct, masked, cur_psec);
                } else {
                    const uint8_t* masked   = c + 6;
                    uok = unseal_x25519_secret(group_id, tnode, op_pref, my_seed, op_eph_pk, masked, cur_psec);
                }
                wipe(my_seed, sizeof(my_seed));
                if (!uok || plvl >= d) {
                    wipe(cur_psec, sizeof(cur_psec));
                    return APPLY_ERR;
                }

                uint8_t* calc_ek = mode_is_pq(mode)
                                       ? new (std::nothrow) uint8_t[MlKem512::EK_BYTES]
                                       : nullptr;
                if (mode_is_pq(mode) && !calc_ek) {
                    wipe(cur_psec, sizeof(cur_psec));
                    return APPLY_ERR;
                }

                for (size_t lvl = plvl; lvl < d; ++lvl) {
                    size_t p_node = author_dp[lvl];
                    uint8_t nseed[32], xsk_u[32], calc_xpk[32];
                    hkdf_expand_32(cur_psec, reinterpret_cast<const uint8_t*>("BEEKEM-NODE"), 11, nseed);
                    derive_x25519_from_seed(nseed, xsk_u, calc_xpk);
                    wipe(xsk_u, sizeof(xsk_u));

                    bool pk_match = (memcmp(pk_x_ptrs[lvl + 1], calc_xpk, 32) == 0);
                    if (pk_match && mode_is_pq(mode) && p_node != rnode) {
                        pk_match = (pk_ek_ptrs[lvl + 1] != nullptr) &&
                                   derive_mlkem_ek_from_seed(nseed, calc_ek) &&
                                   (memcmp(pk_ek_ptrs[lvl + 1], calc_ek, MlKem512::EK_BYTES) == 0);
                    }
                    if (!pk_match) {
                        delete[] calc_ek;
                        wipe(nseed, sizeof(nseed));
                        wipe(cur_psec, sizeof(cur_psec));
                        return APPLY_ERR;
                    }

                    if (lvl + 1 < d) {
                        for (size_t mp = 0; mp + 1 < d; ++mp) {
                            if (my_dp[mp] == p_node && new_anc_cnt < MAX_DEPTH) {
                                new_anc_lvl[new_anc_cnt] = static_cast<uint8_t>(mp + 1);
                                new_anc_node[new_anc_cnt] = static_cast<uint8_t>(p_node);
                                memcpy(new_anc_seed[new_anc_cnt], nseed, 32);
                                new_anc_cnt++;
                                break;
                            }
                        }
                        uint8_t next_psec[32];
                        hkdf_expand_32(cur_psec, reinterpret_cast<const uint8_t*>("BEEKEM-PATH"), 11, next_psec);
                        memcpy(cur_psec, next_psec, 32);
                        wipe(next_psec, sizeof(next_psec));
                    } else {
                        hkdf_expand_32(cur_psec, reinterpret_cast<const uint8_t*>("BEEKEM-ROOT-SECRET"), 18, derived_root);
                    }
                    wipe(nseed, sizeof(nseed));
                }
                delete[] calc_ek;
                wipe(cur_psec, sizeof(cur_psec));
                decrypted_root = true;
                break;
            }
            last_op_kem_us = now_us() - tk;
        }

        // Anti-ghosting check: reject ops that claim we are active yet omit a decodable ciphertext!
        if (!revoked_self && (in_group || joined_self) &&
            ((abs_mask & (1u << leaf_idx)) == 0) && author != leaf_idx && !decrypted_root) {
            wipe(derived_root, sizeof(derived_root));
            wipe(new_anc_seed, sizeof(new_anc_seed));
            return APPLY_ERR;
        }

        apply_public_state_update(
            op_id, author, op_lamp, abs_mask, rev_mask,
            parents, n_parents, pk_nodes, pk_x_ptrs, pk_ek_ptrs, n_pks, join_ptr,
            anc_mask, wire, full_len
        );

        if (revoked_self) {
            wipe(derived_root, sizeof(derived_root));
            wipe(new_anc_seed, sizeof(new_anc_seed));
            wipe_group_state();
            return APPLY_REVOKED_SELF;
        }

        if (decrypted_root) {
            if (joined_self) in_group = true;
            bool newly_revoked = (eff_rev != prev_rev);
            uint16_t active_absent = abs_mask & joined_mask & static_cast<uint16_t>(~revoked_mask);
            bool strict_prune = newly_revoked || (active_absent != 0);
            for (size_t i = 0; i < new_anc_cnt; ++i) {
                level_secrets[new_anc_lvl[i]].push_secret(new_anc_node[i], op_id, new_anc_seed[i], strict_prune);
            }
            uint8_t data_key[32], salt[3];
            uint16_t obf_gid = 0;
            derive_root_traffic_key(group_id, op_id, derived_root, data_key, salt, &obf_gid);
            bool is_merge_op = (n_parents > 1) || ((op_flags & OP_FLAG_MERGE) != 0);
            if (membership_changed && (active_absent != 0 || root_is_conflicted())) {
                filter_dirty = true;
            } else if (active_absent == 0 && !root_is_conflicted() &&
                       (membership_changed || (is_merge_op && filter_dirty) || !has_synced_filter)) {
                rotate_filter_from_root(op_id, derived_root);
                filter_dirty = false;
            }
            if (mode_is_dual_tier(mode)) {
                if (newly_revoked && (active_absent != 0 || root_is_conflicted())) {
                    has_reunion_key = false;
                    wipe(reunion_auth_key, sizeof(reunion_auth_key));
                    reunion_dirty = true;
                } else if (membership_changed && active_absent != 0) {
                    reunion_dirty = true;
                } else if ((op_flags & OP_FLAG_AUTH_MLDSA) != 0 && active_absent == 0 && !root_is_conflicted()) {
                    derive_reunion_key_from_root(group_id, op_id, derived_root, reunion_auth_key);
                    has_reunion_key = true;
                    reunion_dirty = false;
                }
            }
            install_traffic_key(op_id, op_lamp, data_key, salt, obf_gid, strict_prune);
            wipe(data_key, sizeof(data_key));
        } else if (membership_changed) {
            filter_dirty = true;
            if (mode_is_dual_tier(mode)) {
                if (eff_rev != prev_rev) {
                    has_reunion_key = false;
                    wipe(reunion_auth_key, sizeof(reunion_auth_key));
                }
                reunion_dirty = true;
            }
        }
        wipe(derived_root, sizeof(derived_root));
        wipe(new_anc_seed, sizeof(new_anc_seed));
        return decrypted_root ? APPLY_OK_DECRYPTED : APPLY_OK_NO_KEY;
    }

    void buffer_pending_op(const uint8_t op_id[OP_ID_LEN], const uint8_t* wire, size_t len) {
        for (size_t i = 0; i < MAX_PENDING_OPS; ++i) {
            if (pending[i].valid && memcmp(pending[i].op_id, op_id, OP_ID_LEN) == 0) return;
        }
        size_t slot = 0;
        for (size_t i = 0; i < MAX_PENDING_OPS; ++i) {
            if (!pending[i].valid) { slot = i; break; }
        }
        pending[slot].clear();
        pending[slot].data = new (std::nothrow) uint8_t[len];
        if (pending[slot].data) {
            memcpy(pending[slot].data, wire, len);
            pending[slot].len = len;
            memcpy(pending[slot].op_id, op_id, OP_ID_LEN);
            pending[slot].valid = true;
        }
    }

    void drain_pending_ops() {
        bool progressed = true;
        while (progressed) {
            progressed = false;
            for (size_t i = 0; i < MAX_PENDING_OPS; ++i) {
                if (!pending[i].valid) continue;
                if (has_op(pending[i].op_id)) {
                    pending[i].clear();
                    continue;
                }
                const uint8_t* w = pending[i].data;
                uint8_t np = w[17];
                bool ready = true;
                for (uint8_t p = 0; p < np; ++p) {
                    if (!has_op(w + 20 + p * OP_ID_LEN)) { ready = false; break; }
                }
                if (ready) {
                    uint8_t oid[OP_ID_LEN];
                    memcpy(oid, pending[i].op_id, OP_ID_LEN);
                    uint8_t* raw_copy = pending[i].data;
                    size_t raw_len = pending[i].len;
                    pending[i].data = nullptr;
                    pending[i].valid = false;
                    pending[i].len = 0;
                    size_t blen = 0, ex = 0;
                    if (compute_bko1_body_len(raw_copy, raw_len, &blen, &ex)) {
                        uint8_t auth = raw_copy[8];
                        if ((revoked_mask & (1u << auth)) == 0 &&
                            (joined_mask & (1u << auth)) != 0 &&
                            verify_op_auth(raw_copy, blen, true)) {
                            apply_verified_ready_op(oid, raw_copy, blen, raw_len);
                            progressed = true;
                        }
                    }
                    delete[] raw_copy;
                }
            }
        }
    }

    // ------------------------------------------------------------------------
    // AEAD DATA PLANE BACKED BY 4-SLOT CAUSAL TRAFFIC KEY RING
    // ------------------------------------------------------------------------
    static void build_nonce(const uint8_t key_salt[3], uint8_t sender, uint64_t counter, uint8_t out[12]) {
        out[0] = key_salt[0];
        out[1] = key_salt[1];
        out[2] = key_salt[2];
        out[3] = sender;
        for (int i = 0; i < 8; ++i) out[4 + i] = static_cast<uint8_t>((counter >> (56 - i * 8)) & 0xFF);
    }

    bool aead_encrypt_with_slot(CausalKeySlot& slot, uint8_t sender, uint64_t counter,
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* pt, size_t pt_len, uint8_t* ct_tag_out) {
        if (!slot.key.valid) return false;
        uint8_t nonce[12];
        build_nonce(slot.key_salt, sender, counter, nonce);
        uint8_t* tag = ct_tag_out + pt_len;
        uint32_t t0 = now_us();
        bool ok = false;
        if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
            if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                mbedtls_gcm_context ctx;
                mbedtls_gcm_init(&ctx);
                if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, slot.key.bytes, 128) == 0) {
                    ok = (mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, pt_len,
                                                    nonce, 12, aad, aad_len, pt, ct_tag_out, 16, tag) == 0);
                }
                mbedtls_gcm_free(&ctx);
            } else {
                ok = SwAes128Gcm::crypt_and_tag(slot.key.bytes, nonce, aad, aad_len, pt, pt_len, ct_tag_out, tag);
            }
        } else {
            ok = SwChaCha20Poly1305::encrypt_and_tag(slot.key.bytes, nonce, aad, aad_len, pt, pt_len, ct_tag_out, tag);
        }
        last_encrypt_us = now_us() - t0;
        return ok;
    }

    bool aead_decrypt_with_slot(CausalKeySlot& slot, uint8_t sender, uint64_t counter,
                                const uint8_t* aad, size_t aad_len,
                                const uint8_t* ct_tag, size_t ct_tag_len,
                                uint8_t* pt_out, size_t* pt_len_out) {
        if (!slot.key.valid || ct_tag_len < 16) return false;
        size_t clen = ct_tag_len - 16;
        const uint8_t* tag = ct_tag + clen;
        uint8_t nonce[12];
        build_nonce(slot.key_salt, sender, counter, nonce);
        uint32_t t0 = now_us();
        bool ok = false;
        if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
            if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                mbedtls_gcm_context ctx;
                mbedtls_gcm_init(&ctx);
                if (mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, slot.key.bytes, 128) == 0) {
                    ok = (mbedtls_gcm_auth_decrypt(&ctx, clen, nonce, 12,
                                                   aad, aad_len, tag, 16, ct_tag, pt_out) == 0);
                }
                mbedtls_gcm_free(&ctx);
            } else {
                ok = SwAes128Gcm::auth_decrypt(slot.key.bytes, nonce, aad, aad_len, ct_tag, clen, tag, pt_out);
            }
        } else {
            ok = SwChaCha20Poly1305::auth_decrypt(slot.key.bytes, nonce, aad, aad_len, ct_tag, clen, tag, pt_out);
        }
        *pt_len_out = ok ? clen : 0;
        if (!ok) wipe(pt_out, clen);
        last_decrypt_us = now_us() - t0;
        return ok;
    }
};

} // namespace BeeKem
