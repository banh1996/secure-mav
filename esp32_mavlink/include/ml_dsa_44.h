#pragma once
// ============================================================================
// Pure NIST FIPS 204 ML-DSA-44 (Post-Quantum Digital Signature Standard)
// Portable C++17 implementation optimized for ESP32-D0WD-V3 (stack-safe).
//
// Parameters (ML-DSA-44, Security Category 2):
//   SEED_BYTES = 32, PK_BYTES = 1312, SK_BYTES = 2560, SIG_BYTES = 2420
//   Pure ML-DSA with empty context ctx = "" (M' = 0x00 || 0x00 || M).
//
// All polynomial scratch buffers are heap-allocated transiently and wiped via
// volatile zeroization before freeing so ESP32's 8 KB loopTask stack is safe.
// ============================================================================

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <new>

namespace MlDsa44 {

static constexpr size_t SEED_BYTES = 32;
static constexpr size_t PK_BYTES   = 1312;
static constexpr size_t SK_BYTES   = 2560;
static constexpr size_t SIG_BYTES  = 2420;

static constexpr int32_t Q      = 8380417;
static constexpr uint32_t QINV  = 58728449u; // q^-1 mod 2^32
static constexpr size_t N       = 256;
static constexpr size_t K       = 4;
static constexpr size_t L       = 4;
static constexpr uint32_t D     = 13;
static constexpr size_t TAU     = 39;
static constexpr int32_t BETA   = 78;
static constexpr int32_t GAMMA1 = (1 << 17);
static constexpr int32_t GAMMA2 = (Q - 1) / 88; // 95232
static constexpr int32_t ETA    = 2;
static constexpr size_t OMEGA   = 80;
static constexpr size_t CTILDE_BYTES        = 32;
static constexpr size_t TR_BYTES            = 64;
static constexpr size_t POLYT1_PACKED_BYTES = 320;
static constexpr size_t POLYT0_PACKED_BYTES = 416;
static constexpr size_t POLYETA_PACKED_BYTES = 96;
static constexpr size_t POLYZ_PACKED_BYTES  = 576;
static constexpr size_t POLYW1_PACKED_BYTES = 192;

static constexpr size_t SHAKE128_RATE = 168;
static constexpr size_t SHAKE256_RATE = 136;

inline void secure_wipe(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (len--) {
        *p++ = 0;
    }
}

inline bool ct_equal(const uint8_t* a, const uint8_t* b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

// ============================================================================
// Keccak-f[1600] & SHAKE128 / SHAKE256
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
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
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
            for (int i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= RC[r];
    }
}

struct ShakeState {
    uint64_t st[25];
    size_t rate;
    size_t pos;
    bool squeezing;

    void init(size_t r) {
        memset(st, 0, sizeof(st));
        rate = r;
        pos = 0;
        squeezing = false;
    }

    void init128() { init(SHAKE128_RATE); }
    void init256() { init(SHAKE256_RATE); }

    void wipe() { secure_wipe(st, sizeof(st)); }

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
        st[pos >> 3] ^= static_cast<uint64_t>(0x1Fu) << ((pos & 7u) * 8u);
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

// ============================================================================
// Modular & NTT Arithmetic (q = 8380417)
// ============================================================================

static const int32_t ZETAS[256] = {
    0, 25847, -2608894, -518909, 237124, -777960, -876248, 466468,
    1826347, 2353451, -359251, -2091905, 3119733, -2884855, 3111497, 2680103,
    2725464, 1024112, -1079900, 3585928, -549488, -1119584, 2619752, -2108549,
    -2118186, -3859737, -1399561, -3277672, 1757237, -19422, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, -1661693, -3592148, -2537516, 3915439,
    -3861115, -3043716, 3574422, -2867647, 3539968, -300467, 2348700, -539299,
    -1699267, -1643818, 3505694, -3821735, 3507263, -2140649, -1600420, 3699596,
    811944, 531354, 954230, 3881043, 3900724, -2556880, 2071892, -2797779,
    -3930395, -1528703, -3677745, -3041255, -1452451, 3475950, 2176455, -1585221,
    -1257611, 1939314, -4083598, -1000202, -3190144, -3157330, -3632928, 126922,
    3412210, -983419, 2147896, 2715295, -2967645, -3693493, -411027, -2477047,
    -671102, -1228525, -22981, -1308169, -381987, 1349076, 1852771, -1430430,
    -3343383, 264944, 508951, 3097992, 44288, -1100098, 904516, 3958618,
    -3724342, -8578, 1653064, -3249728, 2389356, -210977, 759969, -1316856,
    189548, -3553272, 3159746, -1851402, -2409325, -177440, 1315589, 1341330,
    1285669, -1584928, -812732, -1439742, -3019102, -3881060, -3628969, 3839961,
    2091667, 3407706, 2316500, 3817976, -3342478, 2244091, -2446433, -3562462,
    266997, 2434439, -1235728, 3513181, -3520352, -3759364, -1197226, -3193378,
    900702, 1859098, 909542, 819034, 495491, -1613174, -43260, -522500,
    -655327, -3122442, 2031748, 3207046, -3556995, -525098, -768622, -3595838,
    342297, 286988, -2437823, 4108315, 3437287, -3342277, 1735879, 203044,
    2842341, 2691481, -2590150, 1265009, 4055324, 1247620, 2486353, 1595974,
    -3767016, 1250494, 2635921, -3548272, -2994039, 1869119, 1903435, -1050970,
    -1333058, 1237275, -3318210, -1430225, -451100, 1312455, 3306115, -1962642,
    -1279661, 1917081, -2546312, -1374803, 1500165, 777191, 2235880, 3406031,
    -542412, -2831860, -1671176, -1846953, -2584293, -3724270, 594136, -3776993,
    -2013608, 2432395, 2454455, -164721, 1957272, 3369112, 185531, -1207385,
    -3183426, 162844, 1616392, 3014001, 810149, 1652634, -3694233, -1799107,
    -3038916, 3523897, 3866901, 269760, 2213111, -975884, 1717735, 472078,
    -426683, 1723600, -1803090, 1910376, -1667432, -1104333, -260646, -3833893,
    -2939036, -2235985, -420899, -2286327, 183443, -976891, 1612842, -3545687,
    -554416, 3919660, -48306, -1362209, 3937738, 1400424, -846154, 1976782,
};

inline int32_t montgomery_reduce(int64_t a) {
    int32_t t = static_cast<int32_t>(static_cast<uint32_t>(a) * QINV);
    return static_cast<int32_t>((a - static_cast<int64_t>(t) * Q) >> 32);
}

inline int32_t reduce32(int32_t a) {
    int32_t t = (a + (1 << 22)) >> 23;
    return a - t * Q;
}

inline int32_t caddq(int32_t a) {
    return a + ((a >> 31) & Q);
}

inline int32_t freeze(int32_t a) {
    return caddq(reduce32(a));
}

inline int32_t power2round(int32_t a, int32_t* a0) {
    int32_t a1 = (a + (1 << (D - 1)) - 1) >> D;
    *a0 = a - (a1 << D);
    return a1;
}

inline int32_t decompose(int32_t a, int32_t* a0) {
    int32_t a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    a1 ^= ((43 - a1) >> 31) & a1;
    int32_t r0 = a - a1 * 2 * GAMMA2;
    r0 -= (((Q - 1) / 2 - r0) >> 31) & Q;
    *a0 = r0;
    return a1;
}

inline int32_t high_bits(int32_t a) {
    int32_t a0 = 0;
    return decompose(freeze(a), &a0);
}

inline uint8_t make_hint_coeff(int32_t z, int32_t r) {
    int32_t r1 = high_bits(r);
    int32_t v1 = high_bits(r + z);
    return (r1 != v1) ? 1u : 0u;
}

inline int32_t use_hint_coeff(uint8_t h, int32_t r) {
    int32_t a0 = 0;
    int32_t a1 = decompose(freeze(r), &a0);
    if (h == 0) return a1;
    if (a0 > 0) return (a1 == 43) ? 0 : (a1 + 1);
    return (a1 == 0) ? 43 : (a1 - 1);
}

struct Poly {
    int32_t c[N];
};

inline void ntt(Poly& a) {
    size_t k = 0;
    for (size_t len = 128; len > 0; len >>= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            int64_t zeta = ZETAS[++k];
            for (size_t j = start; j < start + len; ++j) {
                int32_t t = montgomery_reduce(zeta * a.c[j + len]);
                a.c[j + len] = a.c[j] - t;
                a.c[j] = a.c[j] + t;
            }
        }
    }
}

inline void invntt_tomont(Poly& a) {
    size_t k = 256;
    for (size_t len = 1; len < N; len <<= 1) {
        for (size_t start = 0; start < N; start += 2 * len) {
            int64_t zeta = -static_cast<int64_t>(ZETAS[--k]);
            for (size_t j = start; j < start + len; ++j) {
                int32_t t = a.c[j];
                a.c[j] = t + a.c[j + len];
                a.c[j + len] = t - a.c[j + len];
                a.c[j + len] = montgomery_reduce(zeta * a.c[j + len]);
            }
        }
    }
    static constexpr int64_t F = 41978; // 256^-1 * 2^64 mod Q
    for (size_t i = 0; i < N; ++i) {
        a.c[i] = montgomery_reduce(F * a.c[i]);
    }
}

inline void poly_pointwise_montgomery(Poly& dst, const Poly& a, const Poly& b) {
    for (size_t i = 0; i < N; ++i) {
        dst.c[i] = montgomery_reduce(static_cast<int64_t>(a.c[i]) * b.c[i]);
    }
}

inline void poly_pointwise_acc_montgomery(Poly& acc, const Poly& a, const Poly& b) {
    for (size_t i = 0; i < N; ++i) {
        acc.c[i] += montgomery_reduce(static_cast<int64_t>(a.c[i]) * b.c[i]);
    }
}

inline void poly_reduce(Poly& a) {
    for (size_t i = 0; i < N; ++i) a.c[i] = reduce32(a.c[i]);
}

inline void poly_freeze(Poly& a) {
    for (size_t i = 0; i < N; ++i) a.c[i] = freeze(a.c[i]);
}

inline bool poly_chknorm(const Poly& a, int32_t bound) {
    if (bound > (Q - 1) / 8) return true;
    for (size_t i = 0; i < N; ++i) {
        int32_t c = a.c[i];
        int32_t t = c >> 31;
        t = c - (t & (2 * c));
        if (t >= bound) return true;
    }
    return false;
}

// ============================================================================
// Bit Packing / Unpacking
// ============================================================================

inline void polyt1_pack(uint8_t* r, const Poly& a) {
    for (size_t i = 0; i < N / 4; ++i) {
        uint32_t a0 = static_cast<uint32_t>(a.c[4 * i]);
        uint32_t a1 = static_cast<uint32_t>(a.c[4 * i + 1]);
        uint32_t a2 = static_cast<uint32_t>(a.c[4 * i + 2]);
        uint32_t a3 = static_cast<uint32_t>(a.c[4 * i + 3]);
        r[5 * i]     = static_cast<uint8_t>(a0);
        r[5 * i + 1] = static_cast<uint8_t>((a0 >> 8) | (a1 << 2));
        r[5 * i + 2] = static_cast<uint8_t>((a1 >> 6) | (a2 << 4));
        r[5 * i + 3] = static_cast<uint8_t>((a2 >> 4) | (a3 << 6));
        r[5 * i + 4] = static_cast<uint8_t>(a3 >> 2);
    }
}

inline void polyt1_unpack(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 4; ++i) {
        r.c[4 * i]     = static_cast<int32_t>((static_cast<uint32_t>(a[5 * i]) | (static_cast<uint32_t>(a[5 * i + 1]) << 8)) & 0x3FFu);
        r.c[4 * i + 1] = static_cast<int32_t>(((static_cast<uint32_t>(a[5 * i + 1]) >> 2) | (static_cast<uint32_t>(a[5 * i + 2]) << 6)) & 0x3FFu);
        r.c[4 * i + 2] = static_cast<int32_t>(((static_cast<uint32_t>(a[5 * i + 2]) >> 4) | (static_cast<uint32_t>(a[5 * i + 3]) << 4)) & 0x3FFu);
        r.c[4 * i + 3] = static_cast<int32_t>(((static_cast<uint32_t>(a[5 * i + 3]) >> 6) | (static_cast<uint32_t>(a[5 * i + 4]) << 2)) & 0x3FFu);
    }
}

inline void polyt0_pack(uint8_t* r, const Poly& a) {
    uint32_t t[8];
    const int32_t half = 1 << (D - 1);
    for (size_t i = 0; i < N / 8; ++i) {
        for (size_t j = 0; j < 8; ++j) t[j] = static_cast<uint32_t>(half - a.c[8 * i + j]);
        r[13 * i]      = static_cast<uint8_t>(t[0]);
        r[13 * i + 1]  = static_cast<uint8_t>((t[0] >> 8) | (t[1] << 5));
        r[13 * i + 2]  = static_cast<uint8_t>(t[1] >> 3);
        r[13 * i + 3]  = static_cast<uint8_t>((t[1] >> 11) | (t[2] << 2));
        r[13 * i + 4]  = static_cast<uint8_t>((t[2] >> 6) | (t[3] << 7));
        r[13 * i + 5]  = static_cast<uint8_t>(t[3] >> 1);
        r[13 * i + 6]  = static_cast<uint8_t>((t[3] >> 9) | (t[4] << 4));
        r[13 * i + 7]  = static_cast<uint8_t>(t[4] >> 4);
        r[13 * i + 8]  = static_cast<uint8_t>((t[4] >> 12) | (t[5] << 1));
        r[13 * i + 9]  = static_cast<uint8_t>((t[5] >> 7) | (t[6] << 6));
        r[13 * i + 10] = static_cast<uint8_t>(t[6] >> 2);
        r[13 * i + 11] = static_cast<uint8_t>((t[6] >> 10) | (t[7] << 3));
        r[13 * i + 12] = static_cast<uint8_t>(t[7] >> 5);
    }
}

inline void polyt0_unpack(Poly& r, const uint8_t* a) {
    const int32_t half = 1 << (D - 1);
    for (size_t i = 0; i < N / 8; ++i) {
        const uint8_t* b = a + 13 * i;
        r.c[8 * i]     = half - static_cast<int32_t>((static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8)) & 0x1FFFu);
        r.c[8 * i + 1] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[1]) >> 5) | (static_cast<uint32_t>(b[2]) << 3) | (static_cast<uint32_t>(b[3]) << 11)) & 0x1FFFu);
        r.c[8 * i + 2] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[3]) >> 2) | (static_cast<uint32_t>(b[4]) << 6)) & 0x1FFFu);
        r.c[8 * i + 3] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[4]) >> 7) | (static_cast<uint32_t>(b[5]) << 1) | (static_cast<uint32_t>(b[6]) << 9)) & 0x1FFFu);
        r.c[8 * i + 4] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[6]) >> 4) | (static_cast<uint32_t>(b[7]) << 4) | (static_cast<uint32_t>(b[8]) << 12)) & 0x1FFFu);
        r.c[8 * i + 5] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[8]) >> 1) | (static_cast<uint32_t>(b[9]) << 7)) & 0x1FFFu);
        r.c[8 * i + 6] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[9]) >> 6) | (static_cast<uint32_t>(b[10]) << 2) | (static_cast<uint32_t>(b[11]) << 10)) & 0x1FFFu);
        r.c[8 * i + 7] = half - static_cast<int32_t>(((static_cast<uint32_t>(b[11]) >> 3) | (static_cast<uint32_t>(b[12]) << 5)) & 0x1FFFu);
    }
}

inline void polyeta_pack(uint8_t* r, const Poly& a) {
    uint8_t t[8];
    for (size_t i = 0; i < N / 8; ++i) {
        for (size_t j = 0; j < 8; ++j) t[j] = static_cast<uint8_t>(ETA - a.c[8 * i + j]);
        r[3 * i]     = static_cast<uint8_t>(t[0] | (t[1] << 3) | (t[2] << 6));
        r[3 * i + 1] = static_cast<uint8_t>((t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7));
        r[3 * i + 2] = static_cast<uint8_t>((t[5] >> 1) | (t[6] << 2) | (t[7] << 5));
    }
}

inline void polyeta_unpack(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 8; ++i) {
        uint32_t b0 = a[3 * i], b1 = a[3 * i + 1], b2 = a[3 * i + 2];
        r.c[8 * i]     = ETA - static_cast<int32_t>(b0 & 7u);
        r.c[8 * i + 1] = ETA - static_cast<int32_t>((b0 >> 3) & 7u);
        r.c[8 * i + 2] = ETA - static_cast<int32_t>(((b0 >> 6) | (b1 << 2)) & 7u);
        r.c[8 * i + 3] = ETA - static_cast<int32_t>((b1 >> 1) & 7u);
        r.c[8 * i + 4] = ETA - static_cast<int32_t>((b1 >> 4) & 7u);
        r.c[8 * i + 5] = ETA - static_cast<int32_t>(((b1 >> 7) | (b2 << 1)) & 7u);
        r.c[8 * i + 6] = ETA - static_cast<int32_t>((b2 >> 2) & 7u);
        r.c[8 * i + 7] = ETA - static_cast<int32_t>((b2 >> 5) & 7u);
    }
}

inline void polyz_pack(uint8_t* r, const Poly& a) {
    uint32_t t[4];
    for (size_t i = 0; i < N / 4; ++i) {
        for (size_t j = 0; j < 4; ++j) t[j] = static_cast<uint32_t>(GAMMA1 - a.c[4 * i + j]);
        r[9 * i]     = static_cast<uint8_t>(t[0]);
        r[9 * i + 1] = static_cast<uint8_t>(t[0] >> 8);
        r[9 * i + 2] = static_cast<uint8_t>((t[0] >> 16) | (t[1] << 2));
        r[9 * i + 3] = static_cast<uint8_t>(t[1] >> 6);
        r[9 * i + 4] = static_cast<uint8_t>((t[1] >> 14) | (t[2] << 4));
        r[9 * i + 5] = static_cast<uint8_t>(t[2] >> 4);
        r[9 * i + 6] = static_cast<uint8_t>((t[2] >> 12) | (t[3] << 6));
        r[9 * i + 7] = static_cast<uint8_t>(t[3] >> 2);
        r[9 * i + 8] = static_cast<uint8_t>(t[3] >> 10);
    }
}

inline void polyz_unpack(Poly& r, const uint8_t* a) {
    for (size_t i = 0; i < N / 4; ++i) {
        const uint8_t* b = a + 9 * i;
        uint32_t t0 = (static_cast<uint32_t>(b[0]) | (static_cast<uint32_t>(b[1]) << 8) | (static_cast<uint32_t>(b[2]) << 16)) & 0x3FFFFu;
        uint32_t t1 = ((static_cast<uint32_t>(b[2]) >> 2) | (static_cast<uint32_t>(b[3]) << 6) | (static_cast<uint32_t>(b[4]) << 14)) & 0x3FFFFu;
        uint32_t t2 = ((static_cast<uint32_t>(b[4]) >> 4) | (static_cast<uint32_t>(b[5]) << 4) | (static_cast<uint32_t>(b[6]) << 12)) & 0x3FFFFu;
        uint32_t t3 = ((static_cast<uint32_t>(b[6]) >> 6) | (static_cast<uint32_t>(b[7]) << 2) | (static_cast<uint32_t>(b[8]) << 10)) & 0x3FFFFu;
        r.c[4 * i]     = GAMMA1 - static_cast<int32_t>(t0);
        r.c[4 * i + 1] = GAMMA1 - static_cast<int32_t>(t1);
        r.c[4 * i + 2] = GAMMA1 - static_cast<int32_t>(t2);
        r.c[4 * i + 3] = GAMMA1 - static_cast<int32_t>(t3);
    }
}

inline void polyw1_pack(uint8_t* r, const Poly& a) {
    for (size_t i = 0; i < N / 4; ++i) {
        uint32_t a0 = static_cast<uint32_t>(a.c[4 * i]);
        uint32_t a1 = static_cast<uint32_t>(a.c[4 * i + 1]);
        uint32_t a2 = static_cast<uint32_t>(a.c[4 * i + 2]);
        uint32_t a3 = static_cast<uint32_t>(a.c[4 * i + 3]);
        r[3 * i]     = static_cast<uint8_t>(a0 | (a1 << 6));
        r[3 * i + 1] = static_cast<uint8_t>((a1 >> 2) | (a2 << 4));
        r[3 * i + 2] = static_cast<uint8_t>((a2 >> 4) | (a3 << 2));
    }
}

// ============================================================================
// Sampling (FIPS 204 Algorithms 29-34)
// ============================================================================

inline void rej_ntt_poly(Poly& out, ShakeState& st, const uint8_t rho[32], uint8_t col, uint8_t row) {
    uint8_t dom[2] = {col, row};
    st.init128();
    st.absorb(rho, 32);
    st.absorb(dom, 2);
    st.finalize();
    size_t ctr = 0;
    uint8_t buf[3];
    while (ctr < N) {
        st.squeeze(buf, 3);
        int32_t t = static_cast<int32_t>(buf[0]) |
                    (static_cast<int32_t>(buf[1]) << 8) |
                    (static_cast<int32_t>(buf[2] & 0x7Fu) << 16);
        if (t < Q) {
            out.c[ctr++] = t;
        }
    }
}

inline void rej_bounded_poly(Poly& out, ShakeState& st, const uint8_t rho_prime[64], uint16_t nonce) {
    uint8_t nle[2] = {static_cast<uint8_t>(nonce & 0xFFu), static_cast<uint8_t>(nonce >> 8)};
    st.init256();
    st.absorb(rho_prime, 64);
    st.absorb(nle, 2);
    st.finalize();
    size_t ctr = 0;
    uint8_t b = 0;
    while (ctr < N) {
        st.squeeze(&b, 1);
        int32_t t0 = static_cast<int32_t>(b & 0x0Fu);
        int32_t t1 = static_cast<int32_t>(b >> 4);
        if (t0 < 15) out.c[ctr++] = ETA - (t0 % 5);
        if (t1 < 15 && ctr < N) out.c[ctr++] = ETA - (t1 % 5);
    }
}

inline void sample_in_ball(Poly& c, ShakeState& st, const uint8_t c_tilde[CTILDE_BYTES]) {
    st.init256();
    st.absorb(c_tilde, CTILDE_BYTES);
    st.finalize();
    uint8_t sb[8];
    st.squeeze(sb, 8);
    uint64_t signs = 0;
    for (int i = 0; i < 8; ++i) signs |= static_cast<uint64_t>(sb[i]) << (8 * i);
    memset(c.c, 0, sizeof(c.c));
    for (size_t i = N - TAU; i < N; ++i) {
        uint8_t j = 0;
        do {
            st.squeeze(&j, 1);
        } while (j > i);
        c.c[i] = c.c[j];
        c.c[j] = 1 - 2 * static_cast<int32_t>(signs & 1ULL);
        signs >>= 1;
    }
}

inline void expand_mask_poly(Poly& out, ShakeState& st, uint8_t tmp_buf[POLYZ_PACKED_BYTES],
                             const uint8_t rho_pp[64], uint16_t nonce) {
    uint8_t nle[2] = {static_cast<uint8_t>(nonce & 0xFFu), static_cast<uint8_t>(nonce >> 8)};
    st.init256();
    st.absorb(rho_pp, 64);
    st.absorb(nle, 2);
    st.squeeze(tmp_buf, POLYZ_PACKED_BYTES);
    polyz_unpack(out, tmp_buf);
}

// ============================================================================
// Heap-Allocated Stack-Safe Workspaces & Core Algorithms
// ============================================================================

inline bool keygen_from_seed(const uint8_t seed[SEED_BYTES], uint8_t pk[PK_BYTES], uint8_t sk[SK_BYTES]) {
    struct KeyGenWork {
        ShakeState st;
        uint8_t seedbuf[128];
        uint8_t tr[TR_BYTES];
        Poly s1[L];
        Poly s1_hat[L];
        Poly s2[K];
        Poly t1[K];
        Poly t0[K];
        Poly t;
        Poly a_ij;
    };
    KeyGenWork* w = new (std::nothrow) KeyGenWork();
    if (!w) return false;

    uint8_t kl[2] = {static_cast<uint8_t>(K), static_cast<uint8_t>(L)};
    w->st.init256();
    w->st.absorb(seed, SEED_BYTES);
    w->st.absorb(kl, 2);
    w->st.squeeze(w->seedbuf, 128);

    const uint8_t* rho       = w->seedbuf;
    const uint8_t* rho_prime = w->seedbuf + 32;
    const uint8_t* key       = w->seedbuf + 96;

    for (size_t j = 0; j < L; ++j) {
        rej_bounded_poly(w->s1[j], w->st, rho_prime, static_cast<uint16_t>(j));
        w->s1_hat[j] = w->s1[j];
        ntt(w->s1_hat[j]);
    }
    for (size_t i = 0; i < K; ++i) {
        rej_bounded_poly(w->s2[i], w->st, rho_prime, static_cast<uint16_t>(L + i));
    }

    for (size_t i = 0; i < K; ++i) {
        memset(w->t.c, 0, sizeof(w->t.c));
        for (size_t j = 0; j < L; ++j) {
            rej_ntt_poly(w->a_ij, w->st, rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
            poly_pointwise_acc_montgomery(w->t, w->a_ij, w->s1_hat[j]);
        }
        poly_reduce(w->t);
        invntt_tomont(w->t);
        for (size_t idx = 0; idx < N; ++idx) {
            int32_t v = freeze(w->t.c[idx] + w->s2[i].c[idx]);
            int32_t lo = 0;
            w->t1[i].c[idx] = power2round(v, &lo);
            w->t0[i].c[idx] = lo;
        }
    }

    memcpy(pk, rho, 32);
    for (size_t i = 0; i < K; ++i) {
        polyt1_pack(pk + 32 + i * POLYT1_PACKED_BYTES, w->t1[i]);
    }

    w->st.init256();
    w->st.absorb(pk, PK_BYTES);
    w->st.squeeze(w->tr, TR_BYTES);

    memcpy(sk, rho, 32);
    memcpy(sk + 32, key, 32);
    memcpy(sk + 64, w->tr, TR_BYTES);
    size_t off = 128;
    for (size_t j = 0; j < L; ++j) {
        polyeta_pack(sk + off, w->s1[j]);
        off += POLYETA_PACKED_BYTES;
    }
    for (size_t i = 0; i < K; ++i) {
        polyeta_pack(sk + off, w->s2[i]);
        off += POLYETA_PACKED_BYTES;
    }
    for (size_t i = 0; i < K; ++i) {
        polyt0_pack(sk + off, w->t0[i]);
        off += POLYT0_PACKED_BYTES;
    }

    secure_wipe(w, sizeof(KeyGenWork));
    delete w;
    return true;
}

// Pure FIPS 204 ML-DSA.Sign (ctx = "") with caller-supplied 32-byte rnd
// (pass 32 zero bytes for deterministic mode, or 32 TRNG bytes for hedged mode).
inline bool sign_with_rnd(const uint8_t sk[SK_BYTES], const uint8_t* msg, size_t msg_len,
                          const uint8_t rnd[32], uint8_t sig[SIG_BYTES]) {
    struct SignWork {
        ShakeState st;
        uint8_t mu[64];
        uint8_t rho_pp[64];
        uint8_t w1_packed[K * POLYW1_PACKED_BYTES];
        uint8_t mask_buf[POLYZ_PACKED_BYTES];
        uint8_t c_tilde[CTILDE_BYTES];
        uint8_t hints[K][N];
        Poly a_hat[K][L];
        Poly s1_hat[L];
        Poly s2_hat[K];
        Poly t0_hat[K];
        Poly y[L];
        Poly y_hat[L];
        Poly w[K];
        Poly z[L];
        Poly w_minus_cs2[K];
        Poly c_hat;
        Poly tmp;
    };
    SignWork* wk = new (std::nothrow) SignWork();
    if (!wk) return false;

    const uint8_t* rho = sk;
    const uint8_t* key = sk + 32;
    const uint8_t* tr  = sk + 64;

    size_t off = 128;
    for (size_t j = 0; j < L; ++j) {
        polyeta_unpack(wk->s1_hat[j], sk + off);
        ntt(wk->s1_hat[j]);
        off += POLYETA_PACKED_BYTES;
    }
    for (size_t i = 0; i < K; ++i) {
        polyeta_unpack(wk->s2_hat[i], sk + off);
        ntt(wk->s2_hat[i]);
        off += POLYETA_PACKED_BYTES;
    }
    for (size_t i = 0; i < K; ++i) {
        polyt0_unpack(wk->t0_hat[i], sk + off);
        ntt(wk->t0_hat[i]);
        off += POLYT0_PACKED_BYTES;
    }

    // mu = SHAKE256(tr || 0x00 || 0x00 || msg, 64)
    uint8_t dom[2] = {0u, 0u};
    wk->st.init256();
    wk->st.absorb(tr, TR_BYTES);
    wk->st.absorb(dom, 2);
    if (msg_len > 0) wk->st.absorb(msg, msg_len);
    wk->st.squeeze(wk->mu, 64);

    // rho'' = SHAKE256(K || rnd || mu, 64)
    wk->st.init256();
    wk->st.absorb(key, 32);
    wk->st.absorb(rnd, 32);
    wk->st.absorb(wk->mu, 64);
    wk->st.squeeze(wk->rho_pp, 64);

    // Precompute A_hat once (16 KB) across rejection iterations
    for (size_t i = 0; i < K; ++i) {
        for (size_t j = 0; j < L; ++j) {
            rej_ntt_poly(wk->a_hat[i][j], wk->st, rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
        }
    }

    uint16_t kappa = 0;
    for (;;) {
        for (size_t j = 0; j < L; ++j) {
            expand_mask_poly(wk->y[j], wk->st, wk->mask_buf, wk->rho_pp, static_cast<uint16_t>(kappa + j));
            wk->y_hat[j] = wk->y[j];
            ntt(wk->y_hat[j]);
        }
        kappa = static_cast<uint16_t>(kappa + L);

        for (size_t i = 0; i < K; ++i) {
            memset(wk->w[i].c, 0, sizeof(wk->w[i].c));
            for (size_t j = 0; j < L; ++j) {
                poly_pointwise_acc_montgomery(wk->w[i], wk->a_hat[i][j], wk->y_hat[j]);
            }
            poly_reduce(wk->w[i]);
            invntt_tomont(wk->w[i]);
            poly_freeze(wk->w[i]);
            for (size_t idx = 0; idx < N; ++idx) {
                int32_t a0 = 0;
                wk->tmp.c[idx] = decompose(wk->w[i].c[idx], &a0);
            }
            polyw1_pack(wk->w1_packed + i * POLYW1_PACKED_BYTES, wk->tmp);
        }

        wk->st.init256();
        wk->st.absorb(wk->mu, 64);
        wk->st.absorb(wk->w1_packed, K * POLYW1_PACKED_BYTES);
        wk->st.squeeze(wk->c_tilde, CTILDE_BYTES);

        sample_in_ball(wk->c_hat, wk->st, wk->c_tilde);
        ntt(wk->c_hat);

        bool rejected = false;
        for (size_t j = 0; j < L; ++j) {
            poly_pointwise_montgomery(wk->tmp, wk->c_hat, wk->s1_hat[j]);
            invntt_tomont(wk->tmp);
            for (size_t idx = 0; idx < N; ++idx) {
                wk->z[j].c[idx] = reduce32(wk->y[j].c[idx] + wk->tmp.c[idx]);
            }
            if (poly_chknorm(wk->z[j], GAMMA1 - BETA)) {
                rejected = true;
                break;
            }
        }
        if (rejected) continue;

        for (size_t i = 0; i < K; ++i) {
            poly_pointwise_montgomery(wk->tmp, wk->c_hat, wk->s2_hat[i]);
            invntt_tomont(wk->tmp);
            for (size_t idx = 0; idx < N; ++idx) {
                int32_t v = freeze(wk->w[i].c[idx] - wk->tmp.c[idx]);
                wk->w_minus_cs2[i].c[idx] = v;
                int32_t r0 = 0;
                decompose(v, &r0);
                wk->tmp.c[idx] = r0;
            }
            if (poly_chknorm(wk->tmp, GAMMA2 - BETA)) {
                rejected = true;
                break;
            }
        }
        if (rejected) continue;

        size_t hint_weight = 0;
        for (size_t i = 0; i < K; ++i) {
            poly_pointwise_montgomery(wk->tmp, wk->c_hat, wk->t0_hat[i]);
            invntt_tomont(wk->tmp);
            poly_reduce(wk->tmp);
            if (poly_chknorm(wk->tmp, GAMMA2)) {
                rejected = true;
                break;
            }
            for (size_t idx = 0; idx < N; ++idx) {
                uint8_t h = make_hint_coeff(-wk->tmp.c[idx], wk->w_minus_cs2[i].c[idx] + wk->tmp.c[idx]);
                wk->hints[i][idx] = h;
                hint_weight += h;
            }
            if (hint_weight > OMEGA) {
                rejected = true;
                break;
            }
        }
        if (rejected) continue;

        memcpy(sig, wk->c_tilde, CTILDE_BYTES);
        size_t pos = CTILDE_BYTES;
        for (size_t j = 0; j < L; ++j) {
            polyz_pack(sig + pos, wk->z[j]);
            pos += POLYZ_PACKED_BYTES;
        }
        uint8_t* hint_out = sig + pos;
        memset(hint_out, 0, OMEGA + K);
        size_t k_idx = 0;
        for (size_t i = 0; i < K; ++i) {
            for (size_t idx = 0; idx < N; ++idx) {
                if (wk->hints[i][idx] != 0) {
                    hint_out[k_idx++] = static_cast<uint8_t>(idx);
                }
            }
            hint_out[OMEGA + i] = static_cast<uint8_t>(k_idx);
        }
        break;
    }

    secure_wipe(wk, sizeof(SignWork));
    delete wk;
    return true;
}

// Pure FIPS 204 ML-DSA.Verify (ctx = "")
inline bool verify(const uint8_t pk[PK_BYTES], const uint8_t* msg, size_t msg_len,
                   const uint8_t sig[SIG_BYTES]) {
    struct VerifyWork {
        ShakeState st;
        uint8_t tr[TR_BYTES];
        uint8_t mu[64];
        uint8_t w1_packed[K * POLYW1_PACKED_BYTES];
        uint8_t c_tilde_prime[CTILDE_BYTES];
        uint8_t hints[K][N];
        Poly t1[K];
        Poly z_hat[L];
        Poly c_hat;
        Poly w_approx;
        Poly a_ij;
        Poly t1_shifted;
        Poly ct1;
        Poly w1;
    };
    VerifyWork* wk = new (std::nothrow) VerifyWork();
    if (!wk) return false;

    bool ok = false;
    do {
        const uint8_t* rho = pk;
        for (size_t i = 0; i < K; ++i) {
            polyt1_unpack(wk->t1[i], pk + 32 + i * POLYT1_PACKED_BYTES);
        }

        const uint8_t* c_tilde = sig;
        size_t pos = CTILDE_BYTES;
        bool norm_bad = false;
        for (size_t j = 0; j < L; ++j) {
            polyz_unpack(wk->z_hat[j], sig + pos);
            if (poly_chknorm(wk->z_hat[j], GAMMA1 - BETA)) {
                norm_bad = true;
                break;
            }
            ntt(wk->z_hat[j]);
            pos += POLYZ_PACKED_BYTES;
        }
        if (norm_bad) break;

        // HintBitUnpack (FIPS 204 Algorithm 21)
        const uint8_t* hint_in = sig + pos;
        memset(wk->hints, 0, sizeof(wk->hints));
        size_t k_idx = 0;
        bool hint_bad = false;
        for (size_t i = 0; i < K; ++i) {
            size_t limit = hint_in[OMEGA + i];
            if (limit < k_idx || limit > OMEGA) {
                hint_bad = true;
                break;
            }
            size_t first = k_idx;
            while (k_idx < limit) {
                if (k_idx > first && hint_in[k_idx] <= hint_in[k_idx - 1]) {
                    hint_bad = true;
                    break;
                }
                wk->hints[i][hint_in[k_idx]] = 1;
                ++k_idx;
            }
            if (hint_bad) break;
        }
        if (hint_bad) break;
        for (size_t i = k_idx; i < OMEGA; ++i) {
            if (hint_in[i] != 0) {
                hint_bad = true;
                break;
            }
        }
        if (hint_bad) break;

        wk->st.init256();
        wk->st.absorb(pk, PK_BYTES);
        wk->st.squeeze(wk->tr, TR_BYTES);

        uint8_t dom[2] = {0u, 0u};
        wk->st.init256();
        wk->st.absorb(wk->tr, TR_BYTES);
        wk->st.absorb(dom, 2);
        if (msg_len > 0) wk->st.absorb(msg, msg_len);
        wk->st.squeeze(wk->mu, 64);

        sample_in_ball(wk->c_hat, wk->st, c_tilde);
        ntt(wk->c_hat);

        for (size_t i = 0; i < K; ++i) {
            memset(wk->w_approx.c, 0, sizeof(wk->w_approx.c));
            for (size_t j = 0; j < L; ++j) {
                rej_ntt_poly(wk->a_ij, wk->st, rho, static_cast<uint8_t>(j), static_cast<uint8_t>(i));
                poly_pointwise_acc_montgomery(wk->w_approx, wk->a_ij, wk->z_hat[j]);
            }
            for (size_t idx = 0; idx < N; ++idx) {
                wk->t1_shifted.c[idx] = static_cast<int32_t>(static_cast<uint32_t>(wk->t1[i].c[idx]) << D);
            }
            ntt(wk->t1_shifted);
            poly_pointwise_montgomery(wk->ct1, wk->c_hat, wk->t1_shifted);
            for (size_t idx = 0; idx < N; ++idx) {
                wk->w_approx.c[idx] = reduce32(wk->w_approx.c[idx] - wk->ct1.c[idx]);
            }
            invntt_tomont(wk->w_approx);
            poly_freeze(wk->w_approx);
            for (size_t idx = 0; idx < N; ++idx) {
                wk->w1.c[idx] = use_hint_coeff(wk->hints[i][idx], wk->w_approx.c[idx]);
            }
            polyw1_pack(wk->w1_packed + i * POLYW1_PACKED_BYTES, wk->w1);
        }

        wk->st.init256();
        wk->st.absorb(wk->mu, 64);
        wk->st.absorb(wk->w1_packed, K * POLYW1_PACKED_BYTES);
        wk->st.squeeze(wk->c_tilde_prime, CTILDE_BYTES);

        ok = ct_equal(c_tilde, wk->c_tilde_prime, CTILDE_BYTES);
    } while (false);

    secure_wipe(wk, sizeof(VerifyWork));
    delete wk;
    return ok;
}

} // namespace MlDsa44
