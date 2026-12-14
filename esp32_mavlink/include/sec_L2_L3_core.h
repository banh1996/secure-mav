#pragma once

#include <Arduino.h>
#include <stdint.h>
#include <string.h>
#include "esp_timer.h"
#include "mbedtls/gcm.h"
#include "mbedtls/sha256.h"
#include "esp32_whitebox_vault.h"
#include "mbedtls/platform_util.h"

// Clear transient raw keys and schedules on every return path.
struct SmepScopedWipe {
    void* data; size_t size;
    SmepScopedWipe(void* p, size_t n) : data(p), size(n) {}
    ~SmepScopedWipe() { mbedtls_platform_zeroize(data,size); }
    SmepScopedWipe(const SmepScopedWipe&) = delete;
    SmepScopedWipe& operator=(const SmepScopedWipe&) = delete;
};

// ============================================================================
// PROTOCOL-AGNOSTIC SECURITY CORE CONSTANTS (LAYER 2 / LAYER 3 / LAYER 7)
// ============================================================================
static const size_t SEC_CORE_TAG_LEN        = 16; // 128-bit Poly1305 / AES-GCM Tag
static const size_t SEC_CORE_HEADER_LEN     = 10; // SessionID (2B BE) + Counter (8B BE)
static const size_t SEC_CORE_MAX_AAD_LEN    = 64; // Flexible AAD size for L2 MAC / L3 IP / L7 MAVLink

// Cryptographic Execution & Key-Protection Modes on ESP32:
enum CryptoExecMode : uint8_t {
    CRYPTO_EXEC_SOFTWARE = 0, // Software path with transient extracted key
    CRYPTO_EXEC_HARDWARE = 1, // ESP32 On-Chip Hardware Accelerator (DPORT_AES)
    CRYPTO_EXEC_WHITEBOX = 2  // Experimental distributed key shares and masked AES
};

// Supported AEAD Cipher Suites (Applicable across Layer 2, Layer 3, and Layer 7):
enum SmepCipherSuite : uint8_t {
    SMEP_CIPHER_CHACHA20_POLY1305 = 1, // ChaCha20-Poly1305 (IETF RFC 8439 32-bit ARX)
    SMEP_CIPHER_AES_128_GCM       = 2  // AES-128-GCM (NIST SP 800-38D)
};

// ============================================================================
// 1A. CHACHA20-POLY1305 ENGINE (STANDARD RAM & 6-LAYER WHITE-BOX)
// ============================================================================
namespace SwChaCha20Poly1305 {

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static inline uint32_t load32_le(const uint8_t s[4]) {
    return (uint32_t)s[0] | ((uint32_t)s[1] << 8) | ((uint32_t)s[2] << 16) | ((uint32_t)s[3] << 24);
}

static inline void store32_le(uint8_t dst[4], uint32_t w) {
    dst[0] = (uint8_t)(w & 0xFF);
    dst[1] = (uint8_t)((w >> 8) & 0xFF);
    dst[2] = (uint8_t)((w >> 16) & 0xFF);
    dst[3] = (uint8_t)((w >> 24) & 0xFF);
}

#define CHACHA20_QR(a, b, c, d) \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);

static void chacha20_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t st[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        load32_le(key + 0),  load32_le(key + 4),  load32_le(key + 8),  load32_le(key + 12),
        load32_le(key + 16), load32_le(key + 20), load32_le(key + 24), load32_le(key + 28),
        counter,
        load32_le(nonce + 0), load32_le(nonce + 4), load32_le(nonce + 8)
    };
    SmepScopedWipe wipe_st(st,sizeof(st));
    uint32_t x[16];
    SmepScopedWipe wipe_x(x,sizeof(x));
    memcpy(x, st, sizeof(x));

    for (int i = 0; i < 10; i++) {
        CHACHA20_QR(x[0], x[4], x[8],  x[12]);
        CHACHA20_QR(x[1], x[5], x[9],  x[13]);
        CHACHA20_QR(x[2], x[6], x[10], x[14]);
        CHACHA20_QR(x[3], x[7], x[11], x[15]);
        CHACHA20_QR(x[0], x[5], x[10], x[15]);
        CHACHA20_QR(x[1], x[6], x[11], x[12]);
        CHACHA20_QR(x[2], x[7], x[8],  x[13]);
        CHACHA20_QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + st[i]);
    }
}

// Experimental ChaCha20 path: shuffled shares reconstruct transient state words.
// State arrays are cleared on return; register-only placement is not guaranteed.
static void chacha20_block_whitebox(
    const Esp32WhiteBoxVault& vault,
    uint32_t counter,
    const uint8_t nonce[12],
    uint8_t out[64]
) {
    uint32_t st[16];
    SmepScopedWipe wipe_st(st,sizeof(st));
    st[0]  = 0x61707865;
    st[1]  = 0x3320646e;
    st[2]  = 0x79622d32;
    st[3]  = 0x6b206574;
    st[12] = counter;
    st[13] = load32_le(nonce + 0);
    st[14] = load32_le(nonce + 4);
    st[15] = load32_le(nonce + 8);

    uint32_t blind[8];
    uint8_t exec_order[8] = {0, 1, 2, 3, 4, 5, 6, 7};
    Esp32WhiteBoxVault::trng_shuffle_8(exec_order);
    uint32_t b_seed = Esp32WhiteBoxVault::hw_trng_u32();

    for (int i = 0; i < 8; i++) {
        uint8_t w = exec_order[i];
        uint32_t b = b_seed ^ ((uint32_t)w * 0x85EBCA6BU);
        blind[w] = b;
        st[4 + w] = b ^ vault.get_share_word(0, w) ^ vault.get_share_word(2, w);
    }

    Esp32WhiteBoxVault::trng_shuffle_8(exec_order);
    uint32_t base_hw = vault.compute_silicon_and_code_base();
    uint32_t x[16];
    SmepScopedWipe wipe_x(x,sizeof(x));
    x[0] = st[0]; x[1] = st[1]; x[2] = st[2]; x[3] = st[3];
    x[12] = st[12]; x[13] = st[13]; x[14] = st[14]; x[15] = st[15];

    for (int i = 0; i < 8; i++) {
        uint8_t w = exec_order[i];
        uint32_t s1_s3_hw = vault.get_share_word(1, w) ^
                            vault.get_share_word(3, w) ^
                            Esp32WhiteBoxVault::derive_word_binding(base_hw, w);
        uint32_t unblinded_word = (st[4 + w] ^ s1_s3_hw) ^ blind[w];
        st[4 + w] = unblinded_word;
        x[4 + w]  = unblinded_word;
    }

    for (int i = 0; i < 10; i++) {
        CHACHA20_QR(x[0], x[4], x[8],  x[12]);
        CHACHA20_QR(x[1], x[5], x[9],  x[13]);
        CHACHA20_QR(x[2], x[6], x[10], x[14]);
        CHACHA20_QR(x[3], x[7], x[11], x[15]);
        CHACHA20_QR(x[0], x[5], x[10], x[15]);
        CHACHA20_QR(x[1], x[6], x[11], x[12]);
        CHACHA20_QR(x[2], x[7], x[8],  x[13]);
        CHACHA20_QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + st[i]);
    }

    volatile uint32_t* vst = (volatile uint32_t*)st;
    volatile uint32_t* vx  = (volatile uint32_t*)x;
    for (int i = 0; i < 16; i++) {
        vst[i] = 0;
        vx[i]  = 0;
    }
}

static void chacha20_xor(const uint8_t key[32], uint32_t initial_counter, const uint8_t nonce[12],
                         const uint8_t* in, size_t len, uint8_t* out) {
    uint8_t block[64];
    uint32_t cnt = initial_counter;
    size_t offset = 0;
    while (offset < len) {
        chacha20_block(key, cnt++, nonce, block);
        size_t chunk = (len - offset < 64) ? (len - offset) : 64;
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = in[offset + i] ^ block[i];
        }
        offset += chunk;
    }
}

static void chacha20_xor_whitebox(
    const Esp32WhiteBoxVault& vault,
    uint32_t initial_counter,
    const uint8_t nonce[12],
    const uint8_t* in,
    size_t len,
    uint8_t* out
) {
    uint8_t block[64];
    uint32_t cnt = initial_counter;
    size_t offset = 0;
    while (offset < len) {
        chacha20_block_whitebox(vault, cnt++, nonce, block);
        size_t chunk = (len - offset < 64) ? (len - offset) : 64;
        for (size_t i = 0; i < chunk; i++) {
            out[offset + i] = in[offset + i] ^ block[i];
        }
        offset += chunk;
    }
    volatile uint8_t* vb = (volatile uint8_t*)block;
    for (int i = 0; i < 64; i++) vb[i] = 0;
}

// Poly1305 (26-bit limb radix-2^26 implementation per RFC 8439)
struct Poly1305State {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
};

static void poly1305_init(Poly1305State* st, const uint8_t key[32]) {
    st->r[0] = (load32_le(key +  0)     ) & 0x3ffffff;
    st->r[1] = (load32_le(key +  3) >> 2) & 0x3ffff03;
    st->r[2] = (load32_le(key +  6) >> 4) & 0x3ffc0ff;
    st->r[3] = (load32_le(key +  9) >> 6) & 0x3f03fff;
    st->r[4] = (load32_le(key + 12) >> 8) & 0x00fffff;

    for (int i = 0; i < 5; i++) st->h[i] = 0;
    for (int i = 0; i < 4; i++) st->pad[i] = load32_le(key + 16 + i * 4);
}

static void poly1305_blocks(Poly1305State* st, const uint8_t* m, size_t bytes) {
    const uint32_t hibit = (1U << 24);
    uint32_t r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];

    while (bytes >= 16) {
        h0 += (load32_le(m +  0)     ) & 0x3ffffff;
        h1 += (load32_le(m +  3) >> 2) & 0x3ffffff;
        h2 += (load32_le(m +  6) >> 4) & 0x3ffffff;
        h3 += (load32_le(m +  9) >> 6) & 0x3ffffff;
        h4 += (load32_le(m + 12) >> 8) | hibit;

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff; h0 += c * 5;
        c = (h0 >> 26);           h0 = h0 & 0x3ffffff;           h1 += c;

        m += 16;
        bytes -= 16;
    }
    st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly1305_update_padded(Poly1305State* st, const uint8_t* data, size_t len) {
    size_t full_len = (len / 16) * 16;
    if (full_len > 0) {
        poly1305_blocks(st, data, full_len);
    }
    size_t rem = len - full_len;
    if (rem > 0) {
        uint8_t pad_block[16] = {0};
        memcpy(pad_block, data + full_len, rem);
        poly1305_blocks(st, pad_block, 16);
    }
}

static void poly1305_finish(Poly1305State* st, uint8_t mac[16]) {
    uint32_t h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = ((h0      ) | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >>  6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 <<  8)) & 0xffffffff;

    uint64_t f;
    f = (uint64_t)h0 + st->pad[0];             h0 = (uint32_t)f;
    f = (uint64_t)h1 + st->pad[1] + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + st->pad[2] + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + st->pad[3] + (f >> 32); h3 = (uint32_t)f;

    store32_le(mac +  0, h0);
    store32_le(mac +  4, h1);
    store32_le(mac +  8, h2);
    store32_le(mac + 12, h3);
}

static bool encrypt_and_tag(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    uint8_t* output,
    uint8_t tag[16]
) {
    uint8_t poly_key[64];
    SmepScopedWipe wipe_poly_key(poly_key,sizeof(poly_key));
    chacha20_block(key, 0, nonce, poly_key);

    chacha20_xor(key, 1, nonce, input, length, output);

    Poly1305State st;
    poly1305_init(&st, poly_key);
    poly1305_update_padded(&st, aad, aad_len);
    poly1305_update_padded(&st, output, length);

    uint8_t len_block[16] = {0};
    store32_le(len_block + 0, (uint32_t)aad_len);
    store32_le(len_block + 8, (uint32_t)length);
    poly1305_blocks(&st, len_block, 16);
    poly1305_finish(&st, tag);
    return true;
}

static bool auth_decrypt(
    const uint8_t key[32],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    const uint8_t tag[16],
    uint8_t* output
) {
    uint8_t poly_key[64];
    SmepScopedWipe wipe_poly_key(poly_key,sizeof(poly_key));
    chacha20_block(key, 0, nonce, poly_key);

    Poly1305State st;
    poly1305_init(&st, poly_key);
    poly1305_update_padded(&st, aad, aad_len);
    poly1305_update_padded(&st, input, length);

    uint8_t len_block[16] = {0};
    store32_le(len_block + 0, (uint32_t)aad_len);
    store32_le(len_block + 8, (uint32_t)length);
    poly1305_blocks(&st, len_block, 16);

    uint8_t calc_tag[16];
    poly1305_finish(&st, calc_tag);

    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (calc_tag[i] ^ tag[i]);
    if (diff != 0) return false;

    chacha20_xor(key, 1, nonce, input, length, output);
    return true;
}

static bool encrypt_and_tag_whitebox(
    Esp32WhiteBoxVault& vault,
    const uint8_t sbox_ref[256],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    uint8_t* output,
    uint8_t tag[16]
) {
    uint8_t poly_key[64];
    SmepScopedWipe wipe_poly_key(poly_key,sizeof(poly_key));
    chacha20_block_whitebox(vault, 0, nonce, poly_key);

    chacha20_xor_whitebox(vault, 1, nonce, input, length, output);

    Poly1305State st;
    poly1305_init(&st, poly_key);
    poly1305_update_padded(&st, aad, aad_len);
    poly1305_update_padded(&st, output, length);

    uint8_t len_block[16] = {0};
    store32_le(len_block + 0, (uint32_t)aad_len);
    store32_le(len_block + 8, (uint32_t)length);
    poly1305_blocks(&st, len_block, 16);
    poly1305_finish(&st, tag);

    volatile uint8_t* vp = (volatile uint8_t*)poly_key;
    for (int i = 0; i < 64; i++) vp[i] = 0;
    (void)sbox_ref;
    vault.remask_key_shares_fast();
    return true;
}

static bool auth_decrypt_whitebox(
    Esp32WhiteBoxVault& vault,
    const uint8_t sbox_ref[256],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    const uint8_t tag[16],
    uint8_t* output
) {
    uint8_t poly_key[64];
    SmepScopedWipe wipe_poly_key(poly_key,sizeof(poly_key));
    chacha20_block_whitebox(vault, 0, nonce, poly_key);

    Poly1305State st;
    poly1305_init(&st, poly_key);
    poly1305_update_padded(&st, aad, aad_len);
    poly1305_update_padded(&st, input, length);

    uint8_t len_block[16] = {0};
    store32_le(len_block + 0, (uint32_t)aad_len);
    store32_le(len_block + 8, (uint32_t)length);
    poly1305_blocks(&st, len_block, 16);

    uint8_t calc_tag[16];
    poly1305_finish(&st, calc_tag);

    volatile uint8_t* vp = (volatile uint8_t*)poly_key;
    for (int i = 0; i < 64; i++) vp[i] = 0;
    (void)sbox_ref;

    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) diff |= (calc_tag[i] ^ tag[i]);
    if (diff != 0) {
        vault.remask_key_shares_fast();
        return false;
    }

    chacha20_xor_whitebox(vault, 1, nonce, input, length, output);
    vault.remask_key_shares_fast();
    return true;
}

} // namespace SwChaCha20Poly1305

// ============================================================================
// 1B. AES-128-GCM ENGINE (STANDARD SW, HW DPORT_AES & 6-LAYER WHITE-BOX)
// ============================================================================
namespace SwAes128Gcm {

static const uint8_t SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static const uint8_t RCON[11] = {
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36
};

static inline uint8_t xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static void key_expansion(const uint8_t key[16], uint8_t round_keys[176]) {
    memcpy(round_keys, key, 16);
    uint8_t temp[4];
    for (int i = 4; i < 44; i++) {
        for (int j = 0; j < 4; j++) temp[j] = round_keys[(i - 1) * 4 + j];
        if (i % 4 == 0) {
            uint8_t k = temp[0];
            temp[0] = SBOX[temp[1]] ^ RCON[i / 4];
            temp[1] = SBOX[temp[2]];
            temp[2] = SBOX[temp[3]];
            temp[3] = SBOX[k];
        }
        for (int j = 0; j < 4; j++) {
            round_keys[i * 4 + j] = round_keys[(i - 4) * 4 + j] ^ temp[j];
        }
    }
}

static void aes128_encrypt_block_sw(const uint8_t round_keys[176], const uint8_t in[16], uint8_t out[16]) {
    uint8_t state[16];
    for (int i = 0; i < 16; i++) state[i] = in[i] ^ round_keys[i];

    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) state[i] = SBOX[state[i]];

        uint8_t t;
        t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
        t = state[2]; state[2] = state[10]; state[10] = t;
        t = state[6]; state[6] = state[14]; state[14] = t;
        t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = state[idx], a1 = state[idx+1], a2 = state[idx+2], a3 = state[idx+3];
                uint8_t tm = a0 ^ a1 ^ a2 ^ a3;
                uint8_t u  = a0;
                state[idx]   ^= tm ^ xtime(a0 ^ a1);
                state[idx+1] ^= tm ^ xtime(a1 ^ a2);
                state[idx+2] ^= tm ^ xtime(a2 ^ a3);
                state[idx+3] ^= tm ^ xtime(a3 ^ u);
            }
        }

        const uint8_t* rk = &round_keys[round * 16];
        for (int i = 0; i < 16; i++) state[i] ^= rk[i];
    }
    memcpy(out, state, 16);
}

// 6-Layer White-Box AES-128 Block Cipher (2-Share Masked Round Keys + Dynamic RAM S-Box)
// State remains masked throughout all 10 rounds; RK^(0) and RK^(1) are never combined!
static void aes128_encrypt_block_whitebox(
    const Esp32WhiteBoxVault& vault,
    const uint8_t in[16],
    uint8_t out[16]
) {
    uint8_t state[16];
    const uint8_t m_in  = vault.sbox_mask_in;
    const uint8_t m_out = vault.sbox_mask_out;
    const uint8_t m_transition = m_out ^ m_in;

    for (int i = 0; i < 16; i++) {
        state[i] = ((in[i] ^ m_in) ^ vault.aes_rk_share0[i]) ^ vault.aes_rk_share1[i];
    }

    for (int round = 1; round <= 10; round++) {
        for (int i = 0; i < 16; i++) {
            state[i] = vault.masked_sbox[state[i]];
        }

        uint8_t t;
        t = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = t;
        t = state[2]; state[2] = state[10]; state[10] = t;
        t = state[6]; state[6] = state[14]; state[14] = t;
        t = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = t;

        if (round < 10) {
            for (int c = 0; c < 4; c++) {
                int idx = c * 4;
                uint8_t a0 = state[idx], a1 = state[idx+1], a2 = state[idx+2], a3 = state[idx+3];
                uint8_t tm = a0 ^ a1 ^ a2 ^ a3;
                uint8_t u  = a0;
                state[idx]   ^= tm ^ xtime(a0 ^ a1);
                state[idx+1] ^= tm ^ xtime(a1 ^ a2);
                state[idx+2] ^= tm ^ xtime(a2 ^ a3);
                state[idx+3] ^= tm ^ xtime(a3 ^ u);
            }
        }

        const uint8_t* rk0 = &vault.aes_rk_share0[round * 16];
        const uint8_t* rk1 = &vault.aes_rk_share1[round * 16];
        uint8_t mask_corr = (round < 10) ? m_transition : m_out;
        for (int i = 0; i < 16; i++) {
            state[i] = ((state[i] ^ rk0[i]) ^ mask_corr) ^ rk1[i];
        }
    }

    memcpy(out, state, 16);
    volatile uint8_t* vs = (volatile uint8_t*)state;
    for (int i = 0; i < 16; i++) vs[i] = 0;
}

static void gf128_mul(const uint8_t x[16], const uint8_t y[16], uint8_t z[16]) {
    uint8_t v[16];
    memset(z, 0, 16);
    memcpy(v, y, 16);

    for (int i = 0; i < 16; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            if ((x[i] >> bit) & 1) {
                for (int k = 0; k < 16; k++) z[k] ^= v[k];
            }
            uint8_t lsb = v[15] & 1;
            for (int k = 15; k > 0; k--) {
                v[k] = (v[k] >> 1) | ((v[k - 1] & 1) << 7);
            }
            v[0] >>= 1;
            if (lsb) v[0] ^= 0xe1;
        }
    }
}

static void ghash_update(const uint8_t h[16], const uint8_t* data, size_t len, uint8_t y[16]) {
    uint8_t block[16];
    uint8_t prod[16];
    while (len >= 16) {
        for (int i = 0; i < 16; i++) y[i] ^= data[i];
        gf128_mul(y, h, prod);
        memcpy(y, prod, 16);
        data += 16;
        len -= 16;
    }
    if (len > 0) {
        memset(block, 0, 16);
        memcpy(block, data, len);
        for (int i = 0; i < 16; i++) y[i] ^= block[i];
        gf128_mul(y, h, prod);
        memcpy(y, prod, 16);
    }
}

static void inc32(uint8_t counter_block[16]) {
    for (int i = 15; i >= 12; i--) {
        if (++counter_block[i] != 0) break;
    }
}

static bool crypt_and_tag(
    const uint8_t key[16],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    uint8_t* output,
    uint8_t tag[16]
) {
    uint8_t round_keys[176];
    SmepScopedWipe wipe_round_keys(round_keys,sizeof(round_keys));
    key_expansion(key, round_keys);

    uint8_t zero_block[16] = {0};
    uint8_t h[16];
    aes128_encrypt_block_sw(round_keys, zero_block, h);

    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;

    uint8_t cb[16];
    memcpy(cb, j0, 16);
    uint8_t ek[16];
    size_t offset = 0;
    while (offset < length) {
        inc32(cb);
        aes128_encrypt_block_sw(round_keys, cb, ek);
        size_t chunk = (length - offset < 16) ? (length - offset) : 16;
        for (size_t i = 0; i < chunk; i++) {
            output[offset + i] = input[offset + i] ^ ek[i];
        }
        offset += chunk;
    }

    uint8_t y[16] = {0};
    ghash_update(h, aad, aad_len, y);
    ghash_update(h, output, length, y);

    uint8_t len_block[16] = {0};
    uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
    uint64_t ct_bits  = (uint64_t)length * 8ULL;
    for (int i = 0; i < 8; i++) {
        len_block[7 - i]  = (uint8_t)(aad_bits >> (i * 8));
        len_block[15 - i] = (uint8_t)(ct_bits >> (i * 8));
    }
    ghash_update(h, len_block, 16, y);

    uint8_t ej0[16];
    aes128_encrypt_block_sw(round_keys, j0, ej0);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ej0[i];
    return true;
}

static bool auth_decrypt(
    const uint8_t key[16],
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    const uint8_t tag[16],
    uint8_t* output
) {
    uint8_t round_keys[176];
    SmepScopedWipe wipe_round_keys(round_keys,sizeof(round_keys));
    key_expansion(key, round_keys);

    uint8_t zero_block[16] = {0};
    uint8_t h[16];
    aes128_encrypt_block_sw(round_keys, zero_block, h);

    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;

    uint8_t y[16] = {0};
    ghash_update(h, aad, aad_len, y);
    ghash_update(h, input, length, y);

    uint8_t len_block[16] = {0};
    uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
    uint64_t ct_bits  = (uint64_t)length * 8ULL;
    for (int i = 0; i < 8; i++) {
        len_block[7 - i]  = (uint8_t)(aad_bits >> (i * 8));
        len_block[15 - i] = (uint8_t)(ct_bits >> (i * 8));
    }
    ghash_update(h, len_block, 16, y);

    uint8_t ej0[16];
    aes128_encrypt_block_sw(round_keys, j0, ej0);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (uint8_t)((y[i] ^ ej0[i]) ^ tag[i]);
    }
    if (diff != 0) return false;

    uint8_t cb[16];
    memcpy(cb, j0, 16);
    uint8_t ek[16];
    size_t offset = 0;
    while (offset < length) {
        inc32(cb);
        aes128_encrypt_block_sw(round_keys, cb, ek);
        size_t chunk = (length - offset < 16) ? (length - offset) : 16;
        for (size_t i = 0; i < chunk; i++) {
            output[offset + i] = input[offset + i] ^ ek[i];
        }
        offset += chunk;
    }
    return true;
}

static bool crypt_and_tag_whitebox(
    Esp32WhiteBoxVault& vault,
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    uint8_t* output,
    uint8_t tag[16]
) {
    uint8_t zero_block[16] = {0};
    uint8_t h[16];
    aes128_encrypt_block_whitebox(vault, zero_block, h);

    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;

    uint8_t cb[16];
    memcpy(cb, j0, 16);
    uint8_t ek[16];
    size_t offset = 0;
    while (offset < length) {
        inc32(cb);
        aes128_encrypt_block_whitebox(vault, cb, ek);
        size_t chunk = (length - offset < 16) ? (length - offset) : 16;
        for (size_t i = 0; i < chunk; i++) {
            output[offset + i] = input[offset + i] ^ ek[i];
        }
        offset += chunk;
    }

    uint8_t y[16] = {0};
    ghash_update(h, aad, aad_len, y);
    ghash_update(h, output, length, y);

    uint8_t len_block[16] = {0};
    uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
    uint64_t ct_bits  = (uint64_t)length * 8ULL;
    for (int i = 0; i < 8; i++) {
        len_block[7 - i]  = (uint8_t)(aad_bits >> (i * 8));
        len_block[15 - i] = (uint8_t)(ct_bits >> (i * 8));
    }
    ghash_update(h, len_block, 16, y);

    uint8_t ej0[16];
    aes128_encrypt_block_whitebox(vault, j0, ej0);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ej0[i];

    vault.remask_aes_and_shares(SBOX);
    return true;
}

static bool auth_decrypt_whitebox(
    Esp32WhiteBoxVault& vault,
    const uint8_t nonce[12],
    const uint8_t* aad, size_t aad_len,
    const uint8_t* input, size_t length,
    const uint8_t tag[16],
    uint8_t* output
) {
    uint8_t zero_block[16] = {0};
    uint8_t h[16];
    aes128_encrypt_block_whitebox(vault, zero_block, h);

    uint8_t j0[16] = {0};
    memcpy(j0, nonce, 12);
    j0[15] = 1;

    uint8_t y[16] = {0};
    ghash_update(h, aad, aad_len, y);
    ghash_update(h, input, length, y);

    uint8_t len_block[16] = {0};
    uint64_t aad_bits = (uint64_t)aad_len * 8ULL;
    uint64_t ct_bits  = (uint64_t)length * 8ULL;
    for (int i = 0; i < 8; i++) {
        len_block[7 - i]  = (uint8_t)(aad_bits >> (i * 8));
        len_block[15 - i] = (uint8_t)(ct_bits >> (i * 8));
    }
    ghash_update(h, len_block, 16, y);

    uint8_t ej0[16];
    aes128_encrypt_block_whitebox(vault, j0, ej0);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= (uint8_t)((y[i] ^ ej0[i]) ^ tag[i]);
    }
    if (diff != 0) {
        vault.remask_aes_and_shares(SBOX);
        return false;
    }

    uint8_t cb[16];
    memcpy(cb, j0, 16);
    uint8_t ek[16];
    size_t offset = 0;
    while (offset < length) {
        inc32(cb);
        aes128_encrypt_block_whitebox(vault, cb, ek);
        size_t chunk = (length - offset < 16) ? (length - offset) : 16;
        for (size_t i = 0; i < chunk; i++) {
            output[offset + i] = input[offset + i] ^ ek[i];
        }
        offset += chunk;
    }

    vault.remask_aes_and_shares(SBOX);
    return true;
}

} // namespace SwAes128Gcm

// ============================================================================
// 2. 64-PACKET SLIDING WINDOW ANTI-REPLAY FILTER (SHARED ACROSS L2 / L3 / L7)
// ============================================================================
class SmepAntiReplay {
public:
    uint64_t highest_counter = 0;
    uint64_t bitmap          = 0;
    bool     initialized     = false;

    void reset() {
        highest_counter = 0;
        bitmap          = 0;
        initialized     = false;
    }

    bool check(uint64_t counter) const {
        if (!initialized || counter > highest_counter) return true;
        uint64_t diff = highest_counter - counter;
        return diff < 64 && (bitmap & (1ULL << diff)) == 0;
    }
    // Only call after successful authentication.
    bool check_and_update(uint64_t counter) {
        if (!initialized) {
            highest_counter = counter;
            bitmap          = 1ULL;
            initialized     = true;
            return true;
        }
        if (counter > highest_counter) {
            uint64_t diff = counter - highest_counter;
            if (diff < 64) {
                bitmap = (bitmap << diff) | 1ULL;
            } else {
                bitmap = 1ULL;
            }
            highest_counter = counter;
            return true;
        } else {
            uint64_t diff = highest_counter - counter;
            if (diff >= 64) return false;
            uint64_t mask = (1ULL << diff);
            if ((bitmap & mask) != 0) return false;
            bitmap |= mask;
            return true;
        }
    }
};

// ============================================================================
// 3. PROTOCOL-AGNOSTIC LAYER-2 / LAYER-3 / LAYER-7 SECURITY CORE (SecProtocolCore)
// ============================================================================
// Zero MAVLink dependency: directly protects IEEE 802.3 Ethernet, IEEE 802.11,
// ESP-NOW, CAN-FD, Raw LoRa MAC (Layer 2), IPv4/IPv6, 6LoWPAN, UAV Swarm Mesh
// Routing (Layer 3), or MAVLink v2 / ROS 2 DDS (Layer 7).
class SecProtocolCore {
public:
    CryptoExecMode      exec_mode    = CRYPTO_EXEC_WHITEBOX;
    SmepCipherSuite     cipher_suite = SMEP_CIPHER_AES_128_GCM;
    uint16_t            session_id   = 0;
    uint32_t            session_salt = 0;
    uint64_t            tx_counter   = 0;

    Esp32WhiteBoxVault  wb_vault{0}; // UAV -> GCS
    Esp32WhiteBoxVault  rx_vault{1}; // GCS -> UAV
    SmepAntiReplay      rx_replay_filter;
    bool session_active = false;
    bool benchmark_only = false;
    uint32_t last_encrypt_us = 0;
    uint32_t last_decrypt_us = 0;

    SecProtocolCore() = default;
    SecProtocolCore(const SecProtocolCore&) = delete;
    SecProtocolCore& operator=(const SecProtocolCore&) = delete;

    void clear_session() {
        session_active = false;
        wb_vault.clear(); rx_vault.clear();
        rx_replay_filter.reset();
        tx_counter = 0; session_id = 0; session_salt = 0;
    }
    void install_session(const uint8_t tx_key[32], const uint8_t rx_key[32],
                         uint16_t sid, uint32_t salt, SmepCipherSuite suite) {
        clear_session();
        wb_vault.seal_key(tx_key, SwAes128Gcm::SBOX, SwAes128Gcm::RCON);
        rx_vault.seal_key(rx_key, SwAes128Gcm::SBOX, SwAes128Gcm::RCON);
        session_id = sid; session_salt = salt; cipher_suite = suite;
        session_active = true;
    }
    // Local loopback tests only. Never transmitted; fresh key for every run.
    void begin_benchmark() {
        uint8_t key[32]; esp_fill_random(key, sizeof(key));
        install_session(key, key, 1, esp_random(), cipher_suite);
        mbedtls_platform_zeroize(key, sizeof(key));
        benchmark_only = true;
    }

    const char* mode_name() const {
        switch (exec_mode) {
            case CRYPTO_EXEC_HARDWARE: return "HARDWARE (ESP32 DPORT_AES)";
            case CRYPTO_EXEC_WHITEBOX: return "WHITEBOX-6L (4-Bank RAM Vault)";
            default:                   return "SOFTWARE (Transient Key)";
        }
    }

    const char* cipher_name() const {
        return (cipher_suite == SMEP_CIPHER_AES_128_GCM) ? "AES-128-GCM" : "ChaCha20-Poly1305";
    }

    static void construct_nonce(uint32_t salt, uint64_t counter, uint8_t nonce[12]) {
        nonce[0] = (uint8_t)((salt >> 24) & 0xFF);
        nonce[1] = (uint8_t)((salt >> 16) & 0xFF);
        nonce[2] = (uint8_t)((salt >> 8) & 0xFF);
        nonce[3] = (uint8_t)(salt & 0xFF);

        for (int i = 0; i < 8; i++) {
            nonce[4 + i] = (uint8_t)((counter >> ((7 - i) * 8)) & 0xFF);
        }
    }

    bool aead_encrypt_any(
        uint64_t counter,
        const uint8_t* aad,
        size_t aad_len,
        const uint8_t* plaintext,
        size_t pt_len,
        uint8_t* ciphertext_and_tag
    ) {
        if (!session_active) return false;
        uint64_t t0 = esp_timer_get_time();
        uint8_t transient_key[32] = {};
        mbedtls_gcm_context hw_gcm_ctx;
        mbedtls_gcm_init(&hw_gcm_ctx);
        if (exec_mode != CRYPTO_EXEC_WHITEBOX) {
            wb_vault.export_key(transient_key);
            if (exec_mode == CRYPTO_EXEC_HARDWARE && cipher_suite == SMEP_CIPHER_AES_128_GCM &&
                mbedtls_gcm_setkey(&hw_gcm_ctx, MBEDTLS_CIPHER_ID_AES, transient_key, 128) != 0) {
                mbedtls_platform_zeroize(transient_key, sizeof(transient_key));
                mbedtls_gcm_free(&hw_gcm_ctx);
                return false;
            }
        }
        uint8_t nonce[12];
        construct_nonce(session_salt, counter, nonce);
        uint8_t* tag_ptr = ciphertext_and_tag + pt_len;

        bool ok = false;

        if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
            if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                ok = (mbedtls_gcm_crypt_and_tag(
                          &hw_gcm_ctx, MBEDTLS_GCM_ENCRYPT, pt_len,
                          nonce, 12, aad, aad_len,
                          plaintext, ciphertext_and_tag,
                          SEC_CORE_TAG_LEN, tag_ptr) == 0);
            } else if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
                ok = SwAes128Gcm::crypt_and_tag_whitebox(
                    wb_vault, nonce, aad, aad_len,
                    plaintext, pt_len, ciphertext_and_tag, tag_ptr
                );
            } else {
                ok = SwAes128Gcm::crypt_and_tag(
                    transient_key, nonce, aad, aad_len,
                    plaintext, pt_len, ciphertext_and_tag, tag_ptr
                );
            }
        } else {
            if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
                ok = SwChaCha20Poly1305::encrypt_and_tag_whitebox(
                    wb_vault, SwAes128Gcm::SBOX, nonce, aad, aad_len,
                    plaintext, pt_len, ciphertext_and_tag, tag_ptr
                );
            } else {
                ok = SwChaCha20Poly1305::encrypt_and_tag(
                    transient_key, nonce, aad, aad_len,
                    plaintext, pt_len, ciphertext_and_tag, tag_ptr
                );
            }
        }

        mbedtls_platform_zeroize(transient_key, sizeof(transient_key));
        mbedtls_gcm_free(&hw_gcm_ctx);
        last_encrypt_us = (uint32_t)(esp_timer_get_time() - t0);
        return ok;
    }

    bool aead_decrypt_any(
        uint64_t counter,
        const uint8_t* aad,
        size_t aad_len,
        const uint8_t* ciphertext_and_tag,
        size_t ct_and_tag_len,
        uint8_t* plaintext_out,
        size_t* pt_len_out
    ) {
        if (ct_and_tag_len < SEC_CORE_TAG_LEN) return false;
        size_t pt_len = ct_and_tag_len - SEC_CORE_TAG_LEN;
        const uint8_t* tag_ptr = ciphertext_and_tag + pt_len;

        if (!session_active) return false;
        uint64_t t0 = esp_timer_get_time();
        uint8_t transient_key[32] = {};
        mbedtls_gcm_context hw_gcm_ctx;
        mbedtls_gcm_init(&hw_gcm_ctx);
        if (exec_mode != CRYPTO_EXEC_WHITEBOX) {
            rx_vault.export_key(transient_key);
            if (exec_mode == CRYPTO_EXEC_HARDWARE && cipher_suite == SMEP_CIPHER_AES_128_GCM &&
                mbedtls_gcm_setkey(&hw_gcm_ctx, MBEDTLS_CIPHER_ID_AES, transient_key, 128) != 0) {
                mbedtls_platform_zeroize(transient_key, sizeof(transient_key));
                mbedtls_gcm_free(&hw_gcm_ctx);
                return false;
            }
        }
        uint8_t nonce[12];
        construct_nonce(session_salt, counter, nonce);

        bool ok = false;

        if (cipher_suite == SMEP_CIPHER_AES_128_GCM) {
            if (exec_mode == CRYPTO_EXEC_HARDWARE) {
                ok = (mbedtls_gcm_auth_decrypt(
                          &hw_gcm_ctx, pt_len, nonce, 12,
                          aad, aad_len, tag_ptr, SEC_CORE_TAG_LEN,
                          ciphertext_and_tag, plaintext_out) == 0);
            } else if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
                ok = SwAes128Gcm::auth_decrypt_whitebox(
                    rx_vault, nonce, aad, aad_len,
                    ciphertext_and_tag, pt_len, tag_ptr, plaintext_out
                );
            } else {
                ok = SwAes128Gcm::auth_decrypt(
                    transient_key, nonce, aad, aad_len,
                    ciphertext_and_tag, pt_len, tag_ptr, plaintext_out
                );
            }
        } else {
            if (exec_mode == CRYPTO_EXEC_WHITEBOX) {
                ok = SwChaCha20Poly1305::auth_decrypt_whitebox(
                    rx_vault, SwAes128Gcm::SBOX, nonce, aad, aad_len,
                    ciphertext_and_tag, pt_len, tag_ptr, plaintext_out
                );
            } else {
                ok = SwChaCha20Poly1305::auth_decrypt(
                    transient_key, nonce, aad, aad_len,
                    ciphertext_and_tag, pt_len, tag_ptr, plaintext_out
                );
            }
        }

        *pt_len_out = ok ? pt_len : 0;
        if (!ok) mbedtls_platform_zeroize(plaintext_out, pt_len);
        mbedtls_platform_zeroize(transient_key, sizeof(transient_key));
        mbedtls_gcm_free(&hw_gcm_ctx);
        last_decrypt_us = (uint32_t)(esp_timer_get_time() - t0);
        return ok;
    }

    // Generic Layer-2 / Layer-3 Secure Envelope Codec:
    // Wire Layout: [ Cleartext L2/L3 Routing Header (hdr_len B) ]
    //              [ Security Header: SessionID (2B BE) + Counter (8B BE) = 10B ]
    //              [ Encrypted Inner PDU (pdu_len B) ]
    //              [ AEAD Authentication Tag (16B) ]
    size_t wrap_l2_l3_frame(
        const uint8_t* l2_l3_hdr,
        size_t hdr_len,
        const uint8_t* inner_pdu,
        size_t pdu_len,
        uint8_t* wire_out
    ) {
        if (hdr_len > SEC_CORE_MAX_AAD_LEN - SEC_CORE_HEADER_LEN) return 0;

        if (!session_active || tx_counter == UINT64_MAX) return 0;
        tx_counter++;
        uint64_t pkt_cnt = tx_counter;

        if (hdr_len > 0 && l2_l3_hdr != nullptr) {
            memcpy(wire_out, l2_l3_hdr, hdr_len);
        }

        uint8_t* sec_hdr = wire_out + hdr_len;
        sec_hdr[0] = (uint8_t)((session_id >> 8) & 0xFF);
        sec_hdr[1] = (uint8_t)(session_id & 0xFF);
        for (int i = 0; i < 8; i++) {
            sec_hdr[2 + i] = (uint8_t)((pkt_cnt >> ((7 - i) * 8)) & 0xFF);
        }

        size_t aad_len = hdr_len + SEC_CORE_HEADER_LEN;
        uint8_t* ct_and_tag_out = wire_out + aad_len;

        if (!aead_encrypt_any(pkt_cnt, wire_out, aad_len, inner_pdu, pdu_len, ct_and_tag_out)) {
            return 0;
        }

        return aad_len + pdu_len + SEC_CORE_TAG_LEN;
    }

    bool unwrap_l2_l3_frame(
        const uint8_t* wire_in,
        size_t wire_len,
        size_t hdr_len,
        uint16_t* out_session_id,
        uint64_t* out_counter,
        uint8_t* pdu_out,
        size_t* pdu_len_out
    ) {
        if (hdr_len > SEC_CORE_MAX_AAD_LEN - SEC_CORE_HEADER_LEN) return false;
        size_t min_len = hdr_len + SEC_CORE_HEADER_LEN + SEC_CORE_TAG_LEN;
        if (wire_len < min_len || (hdr_len + SEC_CORE_HEADER_LEN) > SEC_CORE_MAX_AAD_LEN) {
            return false;
        }

        const uint8_t* sec_hdr = wire_in + hdr_len;
        uint16_t rx_sess_id = ((uint16_t)sec_hdr[0] << 8) | (uint16_t)sec_hdr[1];
        uint64_t rx_cnt = 0;
        for (int i = 0; i < 8; i++) {
            rx_cnt = (rx_cnt << 8) | sec_hdr[2 + i];
        }

        if (!session_active || rx_sess_id != session_id || !rx_replay_filter.check(rx_cnt)) {
            return false;
        }

        size_t aad_len = hdr_len + SEC_CORE_HEADER_LEN;
        const uint8_t* ct_and_tag = wire_in + aad_len;
        size_t ct_and_tag_len = wire_len - aad_len;

        if (!aead_decrypt_any(rx_cnt, wire_in, aad_len, ct_and_tag, ct_and_tag_len, pdu_out, pdu_len_out)) {
            return false;
        }

        if (!rx_replay_filter.check_and_update(rx_cnt)) return false;
        if (out_session_id) *out_session_id = rx_sess_id;
        if (out_counter)    *out_counter    = rx_cnt;
        return true;
    }
};
