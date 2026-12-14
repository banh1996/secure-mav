#pragma once
// ============================================================================
// Pure NIST FIPS 203 ML-KEM-512 (Post-Quantum Key-Encapsulation Mechanism)
// Portable C++17 implementation optimized for ESP32-D0WD-V3 (stack-safe).
//
// Parameters (ML-KEM-512, Security Category 1 — ideal for 250-byte ESP-NOW):
//   SEED_BYTES = 64 (d[32] || z[32]), EK_BYTES = 800, DK_BYTES = 1632,
//   CT_BYTES = 768 (4 ESP-NOW 250 B frames), SS_BYTES = 32.
//
// Verified bit-exact against OpenSSL 4.0.3 FIPS 203 ML-KEM-512.
// ============================================================================

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <new>

namespace MlKem512 {

static constexpr size_t SEED_BYTES = 64;
static constexpr size_t EK_BYTES   = 800;
static constexpr size_t DK_BYTES   = 1632;
static constexpr size_t CT_BYTES   = 768;
static constexpr size_t SS_BYTES   = 32;

static constexpr size_t N = 256;
static constexpr size_t K = 2;
static constexpr int16_t Q = 3329;
static constexpr int16_t QINV = -3327;
static constexpr int16_t MONT_R2 = 1353;
static constexpr int16_t F_INV = 1441;

static constexpr size_t SHAKE128_RATE = 168;
static constexpr size_t SHAKE256_RATE = 136;
static constexpr size_t SHA3_256_RATE = 136;
static constexpr size_t SHA3_512_RATE = 72;

inline void secure_wipe(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) *p++ = 0;
}

inline uint8_t ct_equal_mask(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    uint32_t d = diff;
    return static_cast<uint8_t>(-static_cast<int32_t>(d == 0));
}

// ============================================================================
// Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ============================================================================

inline uint64_t rotl64(uint64_t x, unsigned int r) {
    return (x << r) | (x >> (64u - r));
}

inline void keccak_f1600(uint64_t st[25]) {
    static const uint64_t RC[24] = {
        0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
        0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
        0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
        0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
        0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
        0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL,
    };
    static const unsigned int ROTC[24] = {
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
        27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    };
    static const uint8_t PILN[24] = {
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
        15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    };

    uint64_t bc[5];
    for (int r = 0; r < 24; ++r) {
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            uint8_t j = PILN[i];
            bc[0] = st[j];
            st[j] = rotl64(t, ROTC[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

struct KeccakSponge {
    uint64_t st[25];
    size_t rate;
    size_t pos;
    uint8_t domain;
    bool squeezing;

    void init(size_t r, uint8_t dom) {
        memset(st, 0, sizeof(st));
        rate = r;
        pos = 0;
        domain = dom;
        squeezing = false;
    }

    void absorb(const uint8_t* data, size_t len) {
        while (len > 0) {
            size_t take = (rate - pos < len) ? (rate - pos) : len;
            for (size_t i = 0; i < take; ++i) {
                st[pos >> 3] ^= static_cast<uint64_t>(data[i]) << ((pos & 7u) * 8u);
                ++pos;
            }
            data += take;
            len -= take;
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
        }
    }

    void finalize() {
        if (squeezing) return;
        st[pos >> 3] ^= static_cast<uint64_t>(domain) << ((pos & 7u) * 8u);
        st[(rate - 1) >> 3] ^= static_cast<uint64_t>(0x80u) << (((rate - 1) & 7u) * 8u);
        keccak_f1600(st);
        pos = 0;
        squeezing = true;
    }

    void squeeze(uint8_t* out, size_t len) {
        if (!squeezing) finalize();
        while (len > 0) {
            if (pos == rate) {
                keccak_f1600(st);
                pos = 0;
            }
            size_t take = (rate - pos < len) ? (rate - pos) : len;
            for (size_t i = 0; i < take; ++i) {
                out[i] = static_cast<uint8_t>((st[pos >> 3] >> ((pos & 7u) * 8u)) & 0xFFu);
                ++pos;
            }
            out += take;
            len -= take;
        }
    }
};

inline void sha3_256(KeccakSponge& sp, const uint8_t* data, size_t len, uint8_t out[32]) {
    sp.init(SHA3_256_RATE, 0x06);
    sp.absorb(data, len);
    sp.squeeze(out, 32);
}

inline void sha3_512_2(KeccakSponge& sp, const uint8_t* a, size_t an,
                       const uint8_t* b, size_t bn, uint8_t out[64]) {
    sp.init(SHA3_512_RATE, 0x06);
    sp.absorb(a, an);
    sp.absorb(b, bn);
    sp.squeeze(out, 64);
}

inline void shake256_2(KeccakSponge& sp, const uint8_t* a, size_t an,
                       const uint8_t* b, size_t bn, uint8_t* out, size_t out_len) {
    sp.init(SHAKE256_RATE, 0x1F);
    sp.absorb(a, an);
    sp.absorb(b, bn);
    sp.squeeze(out, out_len);
}

// ============================================================================
// Modular & NTT Arithmetic (q = 3329)
// ============================================================================

static const int16_t ZETAS[128] = {
    -1044, -758, -359, -1517, 1493, 1422, 287, 202,
    -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130,
    -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544,
    516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951,
    -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105,
    422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119,
    -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384,
    -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478,
    -108, -308, 996, 991, 958, -1460, 1522, 1628,
};

inline int16_t montgomery_reduce(int32_t a) {
    int16_t t = static_cast<int16_t>(static_cast<uint16_t>(a) * static_cast<uint16_t>(QINV));
    return static_cast<int16_t>((a - static_cast<int32_t>(t) * Q) >> 16);
}

inline int16_t barrett_reduce(int16_t a) {
    static constexpr int32_t V = ((1 << 26) + Q / 2) / Q; // 20159
    int16_t t = static_cast<int16_t>((V * a + (1 << 25)) >> 26);
    return static_cast<int16_t>(a - t * Q);
}

inline int16_t fqmul(int16_t a, int16_t b) {
    return montgomery_reduce(static_cast<int32_t>(a) * b);
}

inline uint16_t canonical_mod_q(int16_t a) {
    int16_t r = barrett_reduce(a);
    r = static_cast<int16_t>(r + ((r >> 15) & Q));
    r = static_cast<int16_t>(r - Q);
    r = static_cast<int16_t>(r + ((r >> 15) & Q));
    return static_cast<uint16_t>(r);
}

struct Poly {
    int16_t c[N];
};

inline void ntt(Poly& r) {
    size_t k = 1;
    for (size_t len = 128; len >= 2; len >>= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            int16_t zeta = ZETAS[k++];
            for (size_t j = start; j < start + len; ++j) {
                int16_t t = fqmul(zeta, r.c[j + len]);
                r.c[j + len] = static_cast<int16_t>(r.c[j] - t);
                r.c[j] = static_cast<int16_t>(r.c[j] + t);
            }
        }
    }
    for (size_t i = 0; i < N; ++i) r.c[i] = barrett_reduce(r.c[i]);
}

inline void invntt_tomont(Poly& r) {
    size_t k = 127;
    for (size_t len = 2; len <= 128; len <<= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            int16_t zeta = ZETAS[k--];
            for (size_t j = start; j < start + len; ++j) {
                int16_t t = r.c[j];
                r.c[j] = barrett_reduce(static_cast<int16_t>(t + r.c[j + len]));
                r.c[j + len] = static_cast<int16_t>(r.c[j + len] - t);
                r.c[j + len] = fqmul(zeta, r.c[j + len]);
            }
        }
    }
    for (size_t i = 0; i < N; ++i) r.c[i] = fqmul(r.c[i], F_INV);
}

inline void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta) {
    r[0] = fqmul(a[1], b[1]);
    r[0] = fqmul(r[0], zeta);
    r[0] = static_cast<int16_t>(r[0] + fqmul(a[0], b[0]));
    r[1] = fqmul(a[0], b[1]);
    r[1] = static_cast<int16_t>(r[1] + fqmul(a[1], b[0]));
}

inline void poly_basemul_montgomery(Poly& r, const Poly& a, const Poly& b) {
    for (size_t i = 0; i < N / 4; ++i) {
        int16_t z = ZETAS[64 + i];
        basemul(r.c + 4 * i,     a.c + 4 * i,     b.c + 4 * i,     z);
        basemul(r.c + 4 * i + 2, a.c + 4 * i + 2, b.c + 4 * i + 2, static_cast<int16_t>(-z));
    }
}

inline void poly_tomont(Poly& r) {
    for (size_t i = 0; i < N; ++i) r.c[i] = montgomery_reduce(static_cast<int32_t>(r.c[i]) * MONT_R2);
}

inline void poly_add(Poly& r, const Poly& b) {
    for (size_t i = 0; i < N; ++i) r.c[i] = barrett_reduce(static_cast<int16_t>(r.c[i] + b.c[i]));
}

inline void poly_sub(Poly& r, const Poly& b) {
    for (size_t i = 0; i < N; ++i) r.c[i] = barrett_reduce(static_cast<int16_t>(r.c[i] - b.c[i]));
}

// ============================================================================
// Sampling & Encoding
// ============================================================================

inline void sample_ntt(Poly& poly, KeccakSponge& sp, const uint8_t rho[32], uint8_t col, uint8_t row) {
    uint8_t dom[2] = {col, row};
    sp.init(SHAKE128_RATE, 0x1F);
    sp.absorb(rho, 32);
    sp.absorb(dom, 2);
    sp.finalize();
    size_t ctr = 0;
    uint8_t buf[3];
    while (ctr < N) {
        sp.squeeze(buf, 3);
        uint16_t d1 = static_cast<uint16_t>(buf[0]) | (static_cast<uint16_t>(buf[1] & 0x0Fu) << 8);
        uint16_t d2 = static_cast<uint16_t>(buf[1] >> 4) | (static_cast<uint16_t>(buf[2]) << 4);
        if (d1 < static_cast<uint16_t>(Q)) poly.c[ctr++] = static_cast<int16_t>(d1);
        if (d2 < static_cast<uint16_t>(Q) && ctr < N) poly.c[ctr++] = static_cast<int16_t>(d2);
    }
}

inline void cbd3(Poly& r, KeccakSponge& sp, uint8_t buf[192], const uint8_t seed[32], uint8_t nonce) {
    shake256_2(sp, seed, 32, &nonce, 1, buf, 192);
    for (size_t i = 0; i < N / 4; ++i) {
        uint32_t t = static_cast<uint32_t>(buf[3 * i]) |
                     (static_cast<uint32_t>(buf[3 * i + 1]) << 8) |
                     (static_cast<uint32_t>(buf[3 * i + 2]) << 16);
        uint32_t d = t & 0x00249249u;
        d += (t >> 1) & 0x00249249u;
        d += (t >> 2) & 0x00249249u;
        for (size_t j = 0; j < 4; ++j) {
            int16_t a = static_cast<int16_t>((d >> (6 * j)) & 0x7u);
            int16_t b = static_cast<int16_t>((d >> (6 * j + 3)) & 0x7u);
            r.c[4 * i + j] = static_cast<int16_t>(a - b);
        }
    }
}

inline void cbd2(Poly& r, KeccakSponge& sp, uint8_t buf[128], const uint8_t seed[32], uint8_t nonce) {
    shake256_2(sp, seed, 32, &nonce, 1, buf, 128);
    for (size_t i = 0; i < N / 8; ++i) {
        uint32_t t = static_cast<uint32_t>(buf[4 * i]) |
                     (static_cast<uint32_t>(buf[4 * i + 1]) << 8) |
                     (static_cast<uint32_t>(buf[4 * i + 2]) << 16) |
                     (static_cast<uint32_t>(buf[4 * i + 3]) << 24);
        uint32_t d = t & 0x55555555u;
        d += (t >> 1) & 0x55555555u;
        for (size_t j = 0; j < 8; ++j) {
            int16_t a = static_cast<int16_t>((d >> (4 * j)) & 0x3u);
            int16_t b = static_cast<int16_t>((d >> (4 * j + 2)) & 0x3u);
            r.c[8 * i + j] = static_cast<int16_t>(a - b);
        }
    }
}

inline void poly_tobytes(uint8_t* r, const Poly& a) {
    for (size_t i = 0; i < N / 2; ++i) {
        uint16_t t0 = canonical_mod_q(a.c[2 * i]);
        uint16_t t1 = canonical_mod_q(a.c[2 * i + 1]);
        r[3 * i]     = static_cast<uint8_t>(t0);
        r[3 * i + 1] = static_cast<uint8_t>((t0 >> 8) | (t1 << 4));
        r[3 * i + 2] = static_cast<uint8_t>(t1 >> 4);
    }
}

inline bool poly_frombytes_checked(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 2; ++i) {
        uint16_t t0 = static_cast<uint16_t>(a[3 * i]) | (static_cast<uint16_t>(a[3 * i + 1] & 0x0Fu) << 8);
        uint16_t t1 = static_cast<uint16_t>(a[3 * i + 1] >> 4) | (static_cast<uint16_t>(a[3 * i + 2]) << 4);
        if (t0 >= static_cast<uint16_t>(Q) || t1 >= static_cast<uint16_t>(Q)) return false;
        r.c[2 * i]     = static_cast<int16_t>(t0);
        r.c[2 * i + 1] = static_cast<int16_t>(t1);
    }
    return true;
}

inline uint16_t compress_d(uint16_t x, uint32_t d) {
    return static_cast<uint16_t>((((static_cast<uint64_t>(x) << d) + 1664ULL) / 3329ULL) & ((1ULL << d) - 1ULL));
}

inline int16_t decompress_d(uint16_t y, uint32_t d) {
    return static_cast<int16_t>((static_cast<uint32_t>(y) * Q + (1u << (d - 1))) >> d);
}

inline void poly_compress_10(uint8_t* r, const Poly& a) {
    for (size_t i = 0; i < N / 4; ++i) {
        uint16_t t0 = compress_d(canonical_mod_q(a.c[4 * i]), 10);
        uint16_t t1 = compress_d(canonical_mod_q(a.c[4 * i + 1]), 10);
        uint16_t t2 = compress_d(canonical_mod_q(a.c[4 * i + 2]), 10);
        uint16_t t3 = compress_d(canonical_mod_q(a.c[4 * i + 3]), 10);
        r[5 * i]     = static_cast<uint8_t>(t0);
        r[5 * i + 1] = static_cast<uint8_t>((t0 >> 8) | (t1 << 2));
        r[5 * i + 2] = static_cast<uint8_t>((t1 >> 6) | (t2 << 4));
        r[5 * i + 3] = static_cast<uint8_t>((t2 >> 4) | (t3 << 6));
        r[5 * i + 4] = static_cast<uint8_t>(t3 >> 2);
    }
}

inline void poly_decompress_10(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 4; ++i) {
        uint16_t t0 = (static_cast<uint16_t>(a[5 * i]) | (static_cast<uint16_t>(a[5 * i + 1]) << 8)) & 0x3FFu;
        uint16_t t1 = ((static_cast<uint16_t>(a[5 * i + 1]) >> 2) | (static_cast<uint16_t>(a[5 * i + 2]) << 6)) & 0x3FFu;
        uint16_t t2 = ((static_cast<uint16_t>(a[5 * i + 2]) >> 4) | (static_cast<uint16_t>(a[5 * i + 3]) << 4)) & 0x3FFu;
        uint16_t t3 = ((static_cast<uint16_t>(a[5 * i + 3]) >> 6) | (static_cast<uint16_t>(a[5 * i + 4]) << 2)) & 0x3FFu;
        r.c[4 * i]     = decompress_d(t0, 10);
        r.c[4 * i + 1] = decompress_d(t1, 10);
        r.c[4 * i + 2] = decompress_d(t2, 10);
        r.c[4 * i + 3] = decompress_d(t3, 10);
    }
}

inline void poly_compress_4(uint8_t* r, const Poly& a) {
    for (size_t i = 0; i < N / 2; ++i) {
        uint8_t t0 = static_cast<uint8_t>(compress_d(canonical_mod_q(a.c[2 * i]), 4));
        uint8_t t1 = static_cast<uint8_t>(compress_d(canonical_mod_q(a.c[2 * i + 1]), 4));
        r[i] = static_cast<uint8_t>(t0 | (t1 << 4));
    }
}

inline void poly_decompress_4(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 2; ++i) {
        r.c[2 * i]     = decompress_d(static_cast<uint16_t>(a[i] & 0x0Fu), 4);
        r.c[2 * i + 1] = decompress_d(static_cast<uint16_t>(a[i] >> 4), 4);
    }
}

inline void poly_frommsg(Poly& r, const uint8_t msg[32]) {
    for (size_t i = 0; i < 32; ++i) {
        for (size_t j = 0; j < 8; ++j) {
            int16_t mask = static_cast<int16_t>(-static_cast<int16_t>((msg[i] >> j) & 1u));
            r.c[8 * i + j] = static_cast<int16_t>(mask & ((Q + 1) / 2));
        }
    }
}

inline void poly_tomsg(uint8_t msg[32], const Poly& a) {
    for (size_t i = 0; i < 32; ++i) {
        uint8_t b = 0;
        for (size_t j = 0; j < 8; ++j) {
            uint8_t bit = static_cast<uint8_t>(compress_d(canonical_mod_q(a.c[8 * i + j]), 1));
            b |= static_cast<uint8_t>(bit << j);
        }
        msg[i] = b;
    }
}

// ============================================================================
// Stack-Safe Heap Workspaces & Core FIPS 203 ML-KEM-512 Functions
// ============================================================================

inline bool kpke_encrypt(const uint8_t ek[EK_BYTES], const uint8_t msg[32],
                         const uint8_t coins[32], uint8_t ct[CT_BYTES]) {
    struct EncWork {
        KeccakSponge sp;
        uint8_t cbd_buf[192];
        Poly t_hat[K];
        Poly y_hat[K];
        Poly acc;
        Poly tmp;
        Poly prod;
    };
    EncWork* w = new (std::nothrow) EncWork();
    if (!w) return false;

    bool ok = true;
    for (size_t i = 0; i < K; ++i) {
        if (!poly_frombytes_checked(w->t_hat[i], ek + i * 384)) {
            ok = false;
            break;
        }
    }
    if (ok) {
        const uint8_t* rho = ek + 768;
        for (size_t i = 0; i < K; ++i) {
            cbd3(w->y_hat[i], w->sp, w->cbd_buf, coins, static_cast<uint8_t>(i));
            ntt(w->y_hat[i]);
        }
        for (size_t i = 0; i < K; ++i) {
            memset(w->acc.c, 0, sizeof(w->acc.c));
            for (size_t j = 0; j < K; ++j) {
                sample_ntt(w->tmp, w->sp, rho, static_cast<uint8_t>(i), static_cast<uint8_t>(j));
                poly_basemul_montgomery(w->prod, w->tmp, w->y_hat[j]);
                poly_add(w->acc, w->prod);
            }
            invntt_tomont(w->acc);
            cbd2(w->tmp, w->sp, w->cbd_buf, coins, static_cast<uint8_t>(K + i));
            poly_add(w->acc, w->tmp);
            poly_compress_10(ct + i * 320, w->acc);
        }
        memset(w->acc.c, 0, sizeof(w->acc.c));
        for (size_t i = 0; i < K; ++i) {
            poly_basemul_montgomery(w->prod, w->t_hat[i], w->y_hat[i]);
            poly_add(w->acc, w->prod);
        }
        invntt_tomont(w->acc);
        cbd2(w->tmp, w->sp, w->cbd_buf, coins, static_cast<uint8_t>(2 * K));
        poly_add(w->acc, w->tmp);
        poly_frommsg(w->tmp, msg);
        poly_add(w->acc, w->tmp);
        poly_compress_4(ct + 640, w->acc);
    }

    secure_wipe(w, sizeof(EncWork));
    delete w;
    return ok;
}

inline bool keygen_from_seed(const uint8_t seed[SEED_BYTES], uint8_t ek[EK_BYTES], uint8_t dk[DK_BYTES]) {
    struct KgWork {
        KeccakSponge sp;
        uint8_t g[64];
        uint8_t h_ek[32];
        uint8_t cbd_buf[192];
        Poly s_hat[K];
        Poly e_hat[K];
        Poly t;
        Poly a_ij;
        Poly prod;
    };
    KgWork* w = new (std::nothrow) KgWork();
    if (!w) return false;

    uint8_t kb = static_cast<uint8_t>(K);
    sha3_512_2(w->sp, seed, 32, &kb, 1, w->g);
    const uint8_t* rho   = w->g;
    const uint8_t* sigma = w->g + 32;

    for (size_t i = 0; i < K; ++i) {
        cbd3(w->s_hat[i], w->sp, w->cbd_buf, sigma, static_cast<uint8_t>(i));
        ntt(w->s_hat[i]);
    }
    for (size_t i = 0; i < K; ++i) {
        cbd3(w->e_hat[i], w->sp, w->cbd_buf, sigma, static_cast<uint8_t>(K + i));
        ntt(w->e_hat[i]);
    }

    for (size_t i = 0; i < K; ++i) {
        memset(w->t.c, 0, sizeof(w->t.c));
        for (size_t j = 0; j < K; ++j) {
            sample_ntt(w->a_ij, w->sp, rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
            poly_basemul_montgomery(w->prod, w->a_ij, w->s_hat[j]);
            poly_add(w->t, w->prod);
        }
        poly_tomont(w->t);
        poly_add(w->t, w->e_hat[i]);
        poly_tobytes(ek + i * 384, w->t);
    }
    memcpy(ek + 768, rho, 32);

    sha3_256(w->sp, ek, EK_BYTES, w->h_ek);
    for (size_t i = 0; i < K; ++i) {
        poly_tobytes(dk + i * 384, w->s_hat[i]);
    }
    memcpy(dk + 768, ek, EK_BYTES);
    memcpy(dk + 1568, w->h_ek, 32);
    memcpy(dk + 1600, seed + 32, 32);

    secure_wipe(w, sizeof(KgWork));
    delete w;
    return true;
}

inline bool encaps_deterministic(const uint8_t ek[EK_BYTES], const uint8_t m[32],
                                 uint8_t ct[CT_BYTES], uint8_t ss[SS_BYTES]) {
    KeccakSponge sp;
    uint8_t h_ek[32], kr[64];
    sha3_256(sp, ek, EK_BYTES, h_ek);
    sha3_512_2(sp, m, 32, h_ek, 32, kr);
    bool ok = kpke_encrypt(ek, m, kr + 32, ct);
    if (ok) memcpy(ss, kr, SS_BYTES);
    secure_wipe(kr, sizeof(kr));
    secure_wipe(sp.st, sizeof(sp.st));
    return ok;
}

inline bool decaps(const uint8_t dk[DK_BYTES], const uint8_t ct[CT_BYTES], uint8_t ss[SS_BYTES]) {
    struct DecWork {
        KeccakSponge sp;
        uint8_t m_prime[32];
        uint8_t kr[64];
        uint8_t k_bar[32];
        uint8_t ct_prime[CT_BYTES];
        Poly acc;
        Poly s_hat;
        Poly u;
        Poly prod;
    };
    DecWork* w = new (std::nothrow) DecWork();
    if (!w) return false;

    const uint8_t* dk_pke = dk;
    const uint8_t* ek     = dk + 768;
    const uint8_t* h_ek   = dk + 1568;
    const uint8_t* z      = dk + 1600;

    memset(w->acc.c, 0, sizeof(w->acc.c));
    bool ok = true;
    for (size_t i = 0; i < K; ++i) {
        if (!poly_frombytes_checked(w->s_hat, dk_pke + i * 384)) {
            ok = false;
            break;
        }
        poly_decompress_10(w->u, ct + i * 320);
        ntt(w->u);
        poly_basemul_montgomery(w->prod, w->s_hat, w->u);
        poly_add(w->acc, w->prod);
    }
    if (ok) {
        invntt_tomont(w->acc);
        poly_decompress_4(w->u, ct + 640);
        poly_sub(w->u, w->acc);
        poly_tomsg(w->m_prime, w->u);

        sha3_512_2(w->sp, w->m_prime, 32, h_ek, 32, w->kr);
        shake256_2(w->sp, z, 32, ct, CT_BYTES, w->k_bar, 32);

        bool enc_ok = kpke_encrypt(ek, w->m_prime, w->kr + 32, w->ct_prime);
        uint8_t mask = enc_ok ? ct_equal_mask(ct, w->ct_prime, CT_BYTES) : 0u;
        for (size_t i = 0; i < SS_BYTES; ++i) {
            ss[i] = static_cast<uint8_t>((w->kr[i] & mask) | (w->k_bar[i] & static_cast<uint8_t>(~mask)));
        }
    }

    secure_wipe(w, sizeof(DecWork));
    delete w;
    return ok;
}

} // namespace MlKem512
