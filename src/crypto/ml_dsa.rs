//! Pure NIST FIPS 204 ML-DSA-44 (Module-Lattice-Based Digital Signature Standard).
//!
//! Security category 2 (post-quantum lattice signature):
//! - Seed size: 32 bytes
//! - Public key size: 1,312 bytes
//! - Secret key size: 2,560 bytes
//! - Signature size: 2,420 bytes
//!
//! Implements FIPS 204 Algorithms 2, 3, 6, 7, 8 (`ML-DSA.KeyGen_internal`,
//! `ML-DSA.Sign` / `Sign_internal`, `ML-DSA.Verify` / `Verify_internal`) with
//! empty context `ctx = ""` (`M' = 0x00 || 0x00 || M`).

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SEED_BYTES: usize = 32;
pub const PK_BYTES: usize = 1312;
pub const SK_BYTES: usize = 2560;
pub const SIG_BYTES: usize = 2420;

const Q: i32 = 8_380_417;
const QINV: i32 = 58_728_449; // q^-1 mod 2^32
const N: usize = 256;
const K: usize = 4;
const L: usize = 4;
const D: u32 = 13;
const TAU: usize = 39;
const BETA: i32 = 78;
const GAMMA1: i32 = 1 << 17;
const GAMMA2: i32 = (Q - 1) / 88; // 95232
const ETA: i32 = 2;
const OMEGA: usize = 80;
const CTILDE_BYTES: usize = 32;
const TR_BYTES: usize = 64;
const POLYT1_PACKED_BYTES: usize = 320;
const POLYT0_PACKED_BYTES: usize = 416;
const POLYETA_PACKED_BYTES: usize = 96;
const POLYZ_PACKED_BYTES: usize = 576;
const POLYW1_PACKED_BYTES: usize = 192;

const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;

// ============================================================================
// Keccak-f[1600] & SHAKE128 / SHAKE256
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const KECCAK_ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for &rc in &KECCAK_RC {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        // Rho and Pi
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = bc[0];
        }
        // Chi
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        // Iota
        st[0] ^= rc;
    }
}

#[derive(Clone)]
struct ShakeState {
    st: [u64; 25],
    rate: usize,
    pos: usize,
    squeezing: bool,
}

impl Drop for ShakeState {
    fn drop(&mut self) {
        self.st.zeroize();
    }
}

impl ShakeState {
    fn new(rate: usize) -> Self {
        Self {
            st: [0u64; 25],
            rate,
            pos: 0,
            squeezing: false,
        }
    }

    fn new_128() -> Self {
        Self::new(SHAKE128_RATE)
    }

    fn new_256() -> Self {
        Self::new(SHAKE256_RATE)
    }

    fn absorb(&mut self, mut input: &[u8]) {
        debug_assert!(!self.squeezing);
        while !input.is_empty() {
            let take = (self.rate - self.pos).min(input.len());
            for &b in &input[..take] {
                let lane = self.pos / 8;
                let shift = (self.pos % 8) * 8;
                self.st[lane] ^= (b as u64) << shift;
                self.pos += 1;
            }
            input = &input[take..];
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        if self.squeezing {
            return;
        }
        let lane = self.pos / 8;
        let shift = (self.pos % 8) * 8;
        self.st[lane] ^= 0x1Fu64 << shift;
        let end_lane = (self.rate - 1) / 8;
        let end_shift = ((self.rate - 1) % 8) * 8;
        self.st[end_lane] ^= 0x80u64 << end_shift;
        keccak_f1600(&mut self.st);
        self.pos = 0;
        self.squeezing = true;
    }

    fn squeeze(&mut self, mut out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        while !out.is_empty() {
            if self.pos == self.rate {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            let take = (self.rate - self.pos).min(out.len());
            for dst in &mut out[..take] {
                let lane = self.pos / 8;
                let shift = (self.pos % 8) * 8;
                *dst = ((self.st[lane] >> shift) & 0xFF) as u8;
                self.pos += 1;
            }
            out = &mut out[take..];
        }
    }
}

// ============================================================================
// Modular & NTT Arithmetic (q = 8380417)
// ============================================================================

const ZETAS: [i32; 256] = [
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
];

#[inline(always)]
fn montgomery_reduce(a: i64) -> i32 {
    let t = (a as i32).wrapping_mul(QINV);
    ((a - (t as i64) * (Q as i64)) >> 32) as i32
}

#[inline(always)]
fn reduce32(a: i32) -> i32 {
    let t = (a + (1 << 22)) >> 23;
    a - t * Q
}

#[inline(always)]
fn caddq(a: i32) -> i32 {
    a + ((a >> 31) & Q)
}

#[inline(always)]
fn freeze(a: i32) -> i32 {
    caddq(reduce32(a))
}

#[inline(always)]
fn power2round(a: i32) -> (i32, i32) {
    let a1 = (a + (1 << (D - 1)) - 1) >> D;
    let a0 = a - (a1 << D);
    (a1, a0)
}

#[inline(always)]
fn decompose(a: i32) -> (i32, i32) {
    let mut a1 = (a + 127) >> 7;
    a1 = (a1 * 11275 + (1 << 23)) >> 24;
    a1 ^= ((43 - a1) >> 31) & a1;
    let mut a0 = a - a1 * 2 * GAMMA2;
    a0 -= (((Q - 1) / 2 - a0) >> 31) & Q;
    (a1, a0)
}

#[inline(always)]
fn high_bits(a: i32) -> i32 {
    decompose(freeze(a)).0
}

#[inline(always)]
fn make_hint_coeff(z: i32, r: i32) -> i32 {
    let r1 = high_bits(r);
    let v1 = high_bits(r + z);
    i32::from(r1 != v1)
}

#[inline(always)]
fn use_hint_coeff(h: i32, r: i32) -> i32 {
    let (a1, a0) = decompose(freeze(r));
    if h == 0 {
        return a1;
    }
    if a0 > 0 {
        if a1 == 43 {
            0
        } else {
            a1 + 1
        }
    } else if a1 == 0 {
        43
    } else {
        a1 - 1
    }
}

type Poly = [i32; N];

fn ntt(a: &mut Poly) {
    let mut k = 0usize;
    let mut len = 128usize;
    while len > 0 {
        let mut start = 0usize;
        while start < N {
            k += 1;
            let zeta = ZETAS[k] as i64;
            for j in start..(start + len) {
                let t = montgomery_reduce(zeta * (a[j + len] as i64));
                a[j + len] = a[j] - t;
                a[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

fn invntt_tomont(a: &mut Poly) {
    let mut k = 256usize;
    let mut len = 1usize;
    while len < N {
        let mut start = 0usize;
        while start < N {
            k -= 1;
            let zeta = -(ZETAS[k] as i64);
            for j in start..(start + len) {
                let t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montgomery_reduce(zeta * (a[j + len] as i64));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    const F: i64 = 41978; // 256^-1 * 2^64 mod Q
    for coeff in a.iter_mut() {
        *coeff = montgomery_reduce(F * (*coeff as i64));
    }
}

fn poly_pointwise_montgomery(c: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        c[i] = montgomery_reduce((a[i] as i64) * (b[i] as i64));
    }
}

fn poly_pointwise_acc_montgomery(acc: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..N {
        acc[i] += montgomery_reduce((a[i] as i64) * (b[i] as i64));
    }
}

fn poly_reduce(a: &mut Poly) {
    for coeff in a.iter_mut() {
        *coeff = reduce32(*coeff);
    }
}

fn poly_freeze(a: &mut Poly) {
    for coeff in a.iter_mut() {
        *coeff = freeze(*coeff);
    }
}

fn poly_chknorm(a: &Poly, bound: i32) -> bool {
    if bound > (Q - 1) / 8 {
        return true;
    }
    for &c in a.iter() {
        let mut t = c >> 31;
        t = c - (t & (2 * c));
        if t >= bound {
            return true;
        }
    }
    false
}

// ============================================================================
// Sampling (FIPS 204 Algorithms 29-34)
// ============================================================================

fn rej_ntt_poly(rho: &[u8; 32], col: u8, row: u8) -> Poly {
    let mut st = ShakeState::new_128();
    st.absorb(rho);
    st.absorb(&[col, row]);
    st.finalize();
    let mut poly = [0i32; N];
    let mut ctr = 0usize;
    let mut buf = [0u8; 3];
    while ctr < N {
        st.squeeze(&mut buf);
        let t = (buf[0] as i32) | ((buf[1] as i32) << 8) | (((buf[2] & 0x7F) as i32) << 16);
        if t < Q {
            poly[ctr] = t;
            ctr += 1;
        }
    }
    poly
}

fn rej_bounded_poly(rho_prime: &[u8; 64], nonce: u16) -> Poly {
    let mut st = ShakeState::new_256();
    st.absorb(rho_prime);
    st.absorb(&nonce.to_le_bytes());
    st.finalize();
    let mut poly = [0i32; N];
    let mut ctr = 0usize;
    let mut byte = [0u8; 1];
    while ctr < N {
        st.squeeze(&mut byte);
        let t0 = (byte[0] & 0x0F) as i32;
        let t1 = (byte[0] >> 4) as i32;
        if t0 < 15 {
            poly[ctr] = ETA - (t0 % 5);
            ctr += 1;
        }
        if t1 < 15 && ctr < N {
            poly[ctr] = ETA - (t1 % 5);
            ctr += 1;
        }
    }
    poly
}

fn sample_in_ball(c_tilde: &[u8; CTILDE_BYTES]) -> Poly {
    let mut st = ShakeState::new_256();
    st.absorb(c_tilde);
    st.finalize();
    let mut sign_bytes = [0u8; 8];
    st.squeeze(&mut sign_bytes);
    let mut signs = u64::from_le_bytes(sign_bytes);
    let mut c = [0i32; N];
    let mut b = [0u8; 1];
    for i in (N - TAU)..N {
        let j = loop {
            st.squeeze(&mut b);
            if (b[0] as usize) <= i {
                break b[0] as usize;
            }
        };
        c[i] = c[j];
        c[j] = 1 - 2 * ((signs & 1) as i32);
        signs >>= 1;
    }
    c
}

fn expand_mask_poly(rho_pp: &[u8; 64], nonce: u16) -> Poly {
    let mut st = ShakeState::new_256();
    st.absorb(rho_pp);
    st.absorb(&nonce.to_le_bytes());
    st.finalize();
    let mut buf = [0u8; POLYZ_PACKED_BYTES];
    st.squeeze(&mut buf);
    polyz_unpack(&buf)
}

// ============================================================================
// Bit Packing / Unpacking (FIPS 204 Algorithms 16-28)
// ============================================================================

fn polyt1_pack(r: &mut [u8], a: &Poly) {
    for i in 0..(N / 4) {
        r[5 * i] = a[4 * i] as u8;
        r[5 * i + 1] = ((a[4 * i] >> 8) | (a[4 * i + 1] << 2)) as u8;
        r[5 * i + 2] = ((a[4 * i + 1] >> 6) | (a[4 * i + 2] << 4)) as u8;
        r[5 * i + 3] = ((a[4 * i + 2] >> 4) | (a[4 * i + 3] << 6)) as u8;
        r[5 * i + 4] = (a[4 * i + 3] >> 2) as u8;
    }
}

fn polyt1_unpack(a: &[u8]) -> Poly {
    let mut r = [0i32; N];
    for i in 0..(N / 4) {
        r[4 * i] = ((a[5 * i] as i32) | ((a[5 * i + 1] as i32) << 8)) & 0x3FF;
        r[4 * i + 1] = (((a[5 * i + 1] as i32) >> 2) | ((a[5 * i + 2] as i32) << 6)) & 0x3FF;
        r[4 * i + 2] = (((a[5 * i + 2] as i32) >> 4) | ((a[5 * i + 3] as i32) << 4)) & 0x3FF;
        r[4 * i + 3] = (((a[5 * i + 3] as i32) >> 6) | ((a[5 * i + 4] as i32) << 2)) & 0x3FF;
    }
    r
}

fn polyt0_pack(r: &mut [u8], a: &Poly) {
    let mut t = [0u32; 8];
    for i in 0..(N / 8) {
        for j in 0..8 {
            t[j] = ((1 << (D - 1)) - a[8 * i + j]) as u32;
        }
        r[13 * i] = t[0] as u8;
        r[13 * i + 1] = ((t[0] >> 8) | (t[1] << 5)) as u8;
        r[13 * i + 2] = (t[1] >> 3) as u8;
        r[13 * i + 3] = ((t[1] >> 11) | (t[2] << 2)) as u8;
        r[13 * i + 4] = ((t[2] >> 6) | (t[3] << 7)) as u8;
        r[13 * i + 5] = (t[3] >> 1) as u8;
        r[13 * i + 6] = ((t[3] >> 9) | (t[4] << 4)) as u8;
        r[13 * i + 7] = (t[4] >> 4) as u8;
        r[13 * i + 8] = ((t[4] >> 12) | (t[5] << 1)) as u8;
        r[13 * i + 9] = ((t[5] >> 7) | (t[6] << 6)) as u8;
        r[13 * i + 10] = (t[6] >> 2) as u8;
        r[13 * i + 11] = ((t[6] >> 10) | (t[7] << 3)) as u8;
        r[13 * i + 12] = (t[7] >> 5) as u8;
    }
}

fn polyt0_unpack(a: &[u8]) -> Poly {
    let mut r = [0i32; N];
    let half = 1i32 << (D - 1);
    for i in 0..(N / 8) {
        let b = &a[13 * i..13 * i + 13];
        r[8 * i] = ((b[0] as i32) | ((b[1] as i32) << 8)) & 0x1FFF;
        r[8 * i + 1] =
            (((b[1] as i32) >> 5) | ((b[2] as i32) << 3) | ((b[3] as i32) << 11)) & 0x1FFF;
        r[8 * i + 2] = (((b[3] as i32) >> 2) | ((b[4] as i32) << 6)) & 0x1FFF;
        r[8 * i + 3] =
            (((b[4] as i32) >> 7) | ((b[5] as i32) << 1) | ((b[6] as i32) << 9)) & 0x1FFF;
        r[8 * i + 4] =
            (((b[6] as i32) >> 4) | ((b[7] as i32) << 4) | ((b[8] as i32) << 12)) & 0x1FFF;
        r[8 * i + 5] = (((b[8] as i32) >> 1) | ((b[9] as i32) << 7)) & 0x1FFF;
        r[8 * i + 6] =
            (((b[9] as i32) >> 6) | ((b[10] as i32) << 2) | ((b[11] as i32) << 10)) & 0x1FFF;
        r[8 * i + 7] = (((b[11] as i32) >> 3) | ((b[12] as i32) << 5)) & 0x1FFF;
        for j in 0..8 {
            r[8 * i + j] = half - r[8 * i + j];
        }
    }
    r
}

fn polyeta_pack(r: &mut [u8], a: &Poly) {
    let mut t = [0u8; 8];
    for i in 0..(N / 8) {
        for j in 0..8 {
            t[j] = (ETA - a[8 * i + j]) as u8;
        }
        r[3 * i] = t[0] | (t[1] << 3) | (t[2] << 6);
        r[3 * i + 1] = (t[2] >> 2) | (t[3] << 1) | (t[4] << 4) | (t[5] << 7);
        r[3 * i + 2] = (t[5] >> 1) | (t[6] << 2) | (t[7] << 5);
    }
}

fn polyeta_unpack(a: &[u8]) -> Poly {
    let mut r = [0i32; N];
    for i in 0..(N / 8) {
        let b0 = a[3 * i] as i32;
        let b1 = a[3 * i + 1] as i32;
        let b2 = a[3 * i + 2] as i32;
        r[8 * i] = ETA - (b0 & 7);
        r[8 * i + 1] = ETA - ((b0 >> 3) & 7);
        r[8 * i + 2] = ETA - (((b0 >> 6) | (b1 << 2)) & 7);
        r[8 * i + 3] = ETA - ((b1 >> 1) & 7);
        r[8 * i + 4] = ETA - ((b1 >> 4) & 7);
        r[8 * i + 5] = ETA - (((b1 >> 7) | (b2 << 1)) & 7);
        r[8 * i + 6] = ETA - ((b2 >> 2) & 7);
        r[8 * i + 7] = ETA - ((b2 >> 5) & 7);
    }
    r
}

fn polyz_pack(r: &mut [u8], a: &Poly) {
    let mut t = [0u32; 4];
    for i in 0..(N / 4) {
        for j in 0..4 {
            t[j] = (GAMMA1 - a[4 * i + j]) as u32;
        }
        r[9 * i] = t[0] as u8;
        r[9 * i + 1] = (t[0] >> 8) as u8;
        r[9 * i + 2] = ((t[0] >> 16) | (t[1] << 2)) as u8;
        r[9 * i + 3] = (t[1] >> 6) as u8;
        r[9 * i + 4] = ((t[1] >> 14) | (t[2] << 4)) as u8;
        r[9 * i + 5] = (t[2] >> 4) as u8;
        r[9 * i + 6] = ((t[2] >> 12) | (t[3] << 6)) as u8;
        r[9 * i + 7] = (t[3] >> 2) as u8;
        r[9 * i + 8] = (t[3] >> 10) as u8;
    }
}

fn polyz_unpack(a: &[u8]) -> Poly {
    let mut r = [0i32; N];
    for i in 0..(N / 4) {
        let b = &a[9 * i..9 * i + 9];
        let t0 = ((b[0] as i32) | ((b[1] as i32) << 8) | ((b[2] as i32) << 16)) & 0x3FFFF;
        let t1 = (((b[2] as i32) >> 2) | ((b[3] as i32) << 6) | ((b[4] as i32) << 14)) & 0x3FFFF;
        let t2 = (((b[4] as i32) >> 4) | ((b[5] as i32) << 4) | ((b[6] as i32) << 12)) & 0x3FFFF;
        let t3 = (((b[6] as i32) >> 6) | ((b[7] as i32) << 2) | ((b[8] as i32) << 10)) & 0x3FFFF;
        r[4 * i] = GAMMA1 - t0;
        r[4 * i + 1] = GAMMA1 - t1;
        r[4 * i + 2] = GAMMA1 - t2;
        r[4 * i + 3] = GAMMA1 - t3;
    }
    r
}

fn polyw1_pack(r: &mut [u8], a: &Poly) {
    for i in 0..(N / 4) {
        r[3 * i] = ((a[4 * i] as u8) | ((a[4 * i + 1] as u8) << 6)) as u8;
        r[3 * i + 1] = (((a[4 * i + 1] >> 2) as u8) | ((a[4 * i + 2] as u8) << 4)) as u8;
        r[3 * i + 2] = (((a[4 * i + 2] >> 4) as u8) | ((a[4 * i + 3] as u8) << 2)) as u8;
    }
}

// ============================================================================
// Core FIPS 204 ML-DSA-44 Algorithms (Algorithms 6, 7, 8)
// ============================================================================

/// FIPS 204 Algorithm 6: `ML-DSA.KeyGen_internal(xi)`.
pub fn keygen_from_seed(seed: &[u8; SEED_BYTES]) -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
    let mut seedbuf = [0u8; 128];
    {
        let mut st = ShakeState::new_256();
        st.absorb(seed);
        st.absorb(&[K as u8, L as u8]);
        st.squeeze(&mut seedbuf);
    }
    let mut rho = [0u8; 32];
    let mut rho_prime = [0u8; 64];
    let mut key = [0u8; 32];
    rho.copy_from_slice(&seedbuf[0..32]);
    rho_prime.copy_from_slice(&seedbuf[32..96]);
    key.copy_from_slice(&seedbuf[96..128]);
    seedbuf.zeroize();

    let mut s1 = [[0i32; N]; L];
    let mut s1_hat = [[0i32; N]; L];
    for j in 0..L {
        s1[j] = rej_bounded_poly(&rho_prime, j as u16);
        s1_hat[j] = s1[j];
        ntt(&mut s1_hat[j]);
    }
    let mut s2 = [[0i32; N]; K];
    for i in 0..K {
        s2[i] = rej_bounded_poly(&rho_prime, (L + i) as u16);
    }
    rho_prime.zeroize();

    let mut t1 = [[0i32; N]; K];
    let mut t0 = [[0i32; N]; K];
    for i in 0..K {
        let mut t = [0i32; N];
        for j in 0..L {
            let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
            poly_pointwise_acc_montgomery(&mut t, &a_ij, &s1_hat[j]);
        }
        poly_reduce(&mut t);
        invntt_tomont(&mut t);
        for c in 0..N {
            t[c] = freeze(t[c] + s2[i][c]);
            let (hi, lo) = power2round(t[c]);
            t1[i][c] = hi;
            t0[i][c] = lo;
        }
    }

    // Encode pk = rho || t1
    let mut pk = [0u8; PK_BYTES];
    pk[0..32].copy_from_slice(&rho);
    for i in 0..K {
        let off = 32 + i * POLYT1_PACKED_BYTES;
        polyt1_pack(&mut pk[off..off + POLYT1_PACKED_BYTES], &t1[i]);
    }

    // tr = SHAKE256(pk, 64)
    let mut tr = [0u8; TR_BYTES];
    {
        let mut st = ShakeState::new_256();
        st.absorb(&pk);
        st.squeeze(&mut tr);
    }

    // Encode sk = rho || K || tr || s1 || s2 || t0
    let mut sk = [0u8; SK_BYTES];
    sk[0..32].copy_from_slice(&rho);
    sk[32..64].copy_from_slice(&key);
    sk[64..128].copy_from_slice(&tr);
    let mut off = 128;
    for j in 0..L {
        polyeta_pack(&mut sk[off..off + POLYETA_PACKED_BYTES], &s1[j]);
        off += POLYETA_PACKED_BYTES;
    }
    for i in 0..K {
        polyeta_pack(&mut sk[off..off + POLYETA_PACKED_BYTES], &s2[i]);
        off += POLYETA_PACKED_BYTES;
    }
    for i in 0..K {
        polyt0_pack(&mut sk[off..off + POLYT0_PACKED_BYTES], &t0[i]);
        off += POLYT0_PACKED_BYTES;
    }

    key.zeroize();
    for p in &mut s1 {
        p.zeroize();
    }
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2 {
        p.zeroize();
    }
    for p in &mut t0 {
        p.zeroize();
    }

    (pk, sk)
}

/// FIPS 204 Algorithm 2 + Algorithm 7: Pure `ML-DSA.Sign` with `ctx = ""`.
/// Pass `rnd = [0u8; 32]` for deterministic signing, or 32 random bytes for hedged signing.
pub fn sign_with_rnd(
    sk: &[u8; SK_BYTES],
    message: &[u8],
    rnd: &[u8; 32],
) -> [u8; SIG_BYTES] {
    let mut rho = [0u8; 32];
    let mut key = [0u8; 32];
    let mut tr = [0u8; TR_BYTES];
    rho.copy_from_slice(&sk[0..32]);
    key.copy_from_slice(&sk[32..64]);
    tr.copy_from_slice(&sk[64..128]);

    let mut off = 128;
    let mut s1_hat = [[0i32; N]; L];
    for j in 0..L {
        s1_hat[j] = polyeta_unpack(&sk[off..off + POLYETA_PACKED_BYTES]);
        ntt(&mut s1_hat[j]);
        off += POLYETA_PACKED_BYTES;
    }
    let mut s2_hat = [[0i32; N]; K];
    for i in 0..K {
        s2_hat[i] = polyeta_unpack(&sk[off..off + POLYETA_PACKED_BYTES]);
        ntt(&mut s2_hat[i]);
        off += POLYETA_PACKED_BYTES;
    }
    let mut t0_hat = [[0i32; N]; K];
    for i in 0..K {
        t0_hat[i] = polyt0_unpack(&sk[off..off + POLYT0_PACKED_BYTES]);
        ntt(&mut t0_hat[i]);
        off += POLYT0_PACKED_BYTES;
    }

    // mu = SHAKE256(tr || 0x00 || 0x00 || message, 64)
    let mut mu = [0u8; 64];
    {
        let mut st = ShakeState::new_256();
        st.absorb(&tr);
        st.absorb(&[0u8, 0u8]); // pure ML-DSA, empty context
        st.absorb(message);
        st.squeeze(&mut mu);
    }

    // rho'' = SHAKE256(K || rnd || mu, 64)
    let mut rho_pp = [0u8; 64];
    {
        let mut st = ShakeState::new_256();
        st.absorb(&key);
        st.absorb(rnd);
        st.absorb(&mu);
        st.squeeze(&mut rho_pp);
    }

    // Precompute A_hat (4x4 polynomials = 16 KB) so rejection loop does not repeat SHAKE128
    let mut a_hat = [[[0i32; N]; L]; K];
    for i in 0..K {
        for j in 0..L {
            a_hat[i][j] = rej_ntt_poly(&rho, j as u8, i as u8);
        }
    }

    let mut sig = [0u8; SIG_BYTES];
    let mut kappa: u16 = 0;

    loop {
        let mut y = [[0i32; N]; L];
        let mut y_hat = [[0i32; N]; L];
        for j in 0..L {
            y[j] = expand_mask_poly(&rho_pp, kappa + (j as u16));
            y_hat[j] = y[j];
            ntt(&mut y_hat[j]);
        }
        kappa = kappa.wrapping_add(L as u16);

        let mut w = [[0i32; N]; K];
        let mut w1 = [[0i32; N]; K];
        let mut w1_packed = [0u8; K * POLYW1_PACKED_BYTES];
        for i in 0..K {
            for j in 0..L {
                poly_pointwise_acc_montgomery(&mut w[i], &a_hat[i][j], &y_hat[j]);
            }
            poly_reduce(&mut w[i]);
            invntt_tomont(&mut w[i]);
            poly_freeze(&mut w[i]);
            for c in 0..N {
                w1[i][c] = decompose(w[i][c]).0;
            }
            polyw1_pack(
                &mut w1_packed[i * POLYW1_PACKED_BYTES..(i + 1) * POLYW1_PACKED_BYTES],
                &w1[i],
            );
        }

        // c_tilde = SHAKE256(mu || w1Encode(w1), 32)
        let mut c_tilde = [0u8; CTILDE_BYTES];
        {
            let mut st = ShakeState::new_256();
            st.absorb(&mu);
            st.absorb(&w1_packed);
            st.squeeze(&mut c_tilde);
        }

        let mut c_hat = sample_in_ball(&c_tilde);
        ntt(&mut c_hat);

        // z = y + c * s1; check ||z||_inf < GAMMA1 - BETA
        let mut z = [[0i32; N]; L];
        let mut rejected = false;
        for j in 0..L {
            let mut cs1 = [0i32; N];
            poly_pointwise_montgomery(&mut cs1, &c_hat, &s1_hat[j]);
            invntt_tomont(&mut cs1);
            for idx in 0..N {
                z[j][idx] = reduce32(y[j][idx] + cs1[idx]);
            }
            if poly_chknorm(&z[j], GAMMA1 - BETA) {
                rejected = true;
                break;
            }
        }
        if rejected {
            continue;
        }

        // w - c * s2; check ||LowBits(w - cs2)||_inf < GAMMA2 - BETA
        let mut w_minus_cs2 = [[0i32; N]; K];
        for i in 0..K {
            let mut cs2 = [0i32; N];
            poly_pointwise_montgomery(&mut cs2, &c_hat, &s2_hat[i]);
            invntt_tomont(&mut cs2);
            let mut r0 = [0i32; N];
            for idx in 0..N {
                let v = freeze(w[i][idx] - cs2[idx]);
                w_minus_cs2[i][idx] = v;
                r0[idx] = decompose(v).1;
            }
            if poly_chknorm(&r0, GAMMA2 - BETA) {
                rejected = true;
                break;
            }
        }
        if rejected {
            continue;
        }

        // ct0 = c * t0; check ||ct0||_inf < GAMMA2 and weight(h) <= OMEGA
        let mut hints = [[0i32; N]; K];
        let mut hint_weight = 0usize;
        for i in 0..K {
            let mut ct0 = [0i32; N];
            poly_pointwise_montgomery(&mut ct0, &c_hat, &t0_hat[i]);
            invntt_tomont(&mut ct0);
            poly_reduce(&mut ct0);
            if poly_chknorm(&ct0, GAMMA2) {
                rejected = true;
                break;
            }
            for idx in 0..N {
                let h = make_hint_coeff(-ct0[idx], w_minus_cs2[i][idx] + ct0[idx]);
                hints[i][idx] = h;
                hint_weight += h as usize;
            }
            if hint_weight > OMEGA {
                rejected = true;
                break;
            }
        }
        if rejected {
            continue;
        }

        // Pack signature: c_tilde (32) || z (4*576) || h (84)
        sig[0..CTILDE_BYTES].copy_from_slice(&c_tilde);
        let mut pos = CTILDE_BYTES;
        for j in 0..L {
            polyz_pack(&mut sig[pos..pos + POLYZ_PACKED_BYTES], &z[j]);
            pos += POLYZ_PACKED_BYTES;
        }
        let hint_out = &mut sig[pos..pos + OMEGA + K];
        hint_out.fill(0);
        let mut k_idx = 0usize;
        for i in 0..K {
            for idx in 0..N {
                if hints[i][idx] != 0 {
                    hint_out[k_idx] = idx as u8;
                    k_idx += 1;
                }
            }
            hint_out[OMEGA + i] = k_idx as u8;
        }
        break;
    }

    key.zeroize();
    rho_pp.zeroize();
    for p in &mut s1_hat {
        p.zeroize();
    }
    for p in &mut s2_hat {
        p.zeroize();
    }
    for p in &mut t0_hat {
        p.zeroize();
    }

    sig
}

/// FIPS 204 Algorithm 3 + Algorithm 8: Pure `ML-DSA.Verify` with `ctx = ""`.
pub fn verify(pk: &[u8; PK_BYTES], message: &[u8], sig: &[u8; SIG_BYTES]) -> bool {
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&pk[0..32]);
    let mut t1 = [[0i32; N]; K];
    for i in 0..K {
        let off = 32 + i * POLYT1_PACKED_BYTES;
        t1[i] = polyt1_unpack(&pk[off..off + POLYT1_PACKED_BYTES]);
    }

    // Unpack signature: c_tilde || z || h
    let mut c_tilde = [0u8; CTILDE_BYTES];
    c_tilde.copy_from_slice(&sig[0..CTILDE_BYTES]);

    let mut pos = CTILDE_BYTES;
    let mut z_hat = [[0i32; N]; L];
    for j in 0..L {
        let z = polyz_unpack(&sig[pos..pos + POLYZ_PACKED_BYTES]);
        if poly_chknorm(&z, GAMMA1 - BETA) {
            return false;
        }
        z_hat[j] = z;
        ntt(&mut z_hat[j]);
        pos += POLYZ_PACKED_BYTES;
    }

    // HintBitUnpack (FIPS 204 Algorithm 21)
    let hint_in = &sig[pos..pos + OMEGA + K];
    let mut hints = [[0i32; N]; K];
    let mut k_idx = 0usize;
    for i in 0..K {
        let limit = hint_in[OMEGA + i] as usize;
        if limit < k_idx || limit > OMEGA {
            return false;
        }
        let first = k_idx;
        while k_idx < limit {
            if k_idx > first && hint_in[k_idx] <= hint_in[k_idx - 1] {
                return false;
            }
            hints[i][hint_in[k_idx] as usize] = 1;
            k_idx += 1;
        }
    }
    for &pad in &hint_in[k_idx..OMEGA] {
        if pad != 0 {
            return false;
        }
    }

    // tr = SHAKE256(pk, 64), mu = SHAKE256(tr || 0x00 || 0x00 || message, 64)
    let mut tr = [0u8; TR_BYTES];
    {
        let mut st = ShakeState::new_256();
        st.absorb(pk);
        st.squeeze(&mut tr);
    }
    let mut mu = [0u8; 64];
    {
        let mut st = ShakeState::new_256();
        st.absorb(&tr);
        st.absorb(&[0u8, 0u8]);
        st.absorb(message);
        st.squeeze(&mut mu);
    }

    let mut c_hat = sample_in_ball(&c_tilde);
    ntt(&mut c_hat);

    // w'_approx = INTT(A_hat * z_hat - c_hat * NTT(t1 * 2^d))
    let mut w1_packed = [0u8; K * POLYW1_PACKED_BYTES];
    for i in 0..K {
        let mut w_approx = [0i32; N];
        for j in 0..L {
            let a_ij = rej_ntt_poly(&rho, j as u8, i as u8);
            poly_pointwise_acc_montgomery(&mut w_approx, &a_ij, &z_hat[j]);
        }
        let mut t1_shifted = [0i32; N];
        for idx in 0..N {
            t1_shifted[idx] = t1[i][idx] << D;
        }
        ntt(&mut t1_shifted);
        let mut ct1 = [0i32; N];
        poly_pointwise_montgomery(&mut ct1, &c_hat, &t1_shifted);
        for idx in 0..N {
            w_approx[idx] = reduce32(w_approx[idx] - ct1[idx]);
        }
        invntt_tomont(&mut w_approx);
        poly_freeze(&mut w_approx);

        let mut w1 = [0i32; N];
        for idx in 0..N {
            w1[idx] = use_hint_coeff(hints[i][idx], w_approx[idx]);
        }
        polyw1_pack(
            &mut w1_packed[i * POLYW1_PACKED_BYTES..(i + 1) * POLYW1_PACKED_BYTES],
            &w1,
        );
    }

    let mut c_tilde_prime = [0u8; CTILDE_BYTES];
    {
        let mut st = ShakeState::new_256();
        st.absorb(&mu);
        st.absorb(&w1_packed);
        st.squeeze(&mut c_tilde_prime);
    }

    bool::from(c_tilde.ct_eq(&c_tilde_prime))
}

// ============================================================================
// High-Level Zeroizing Wrapper Types
// ============================================================================

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlDsaSigningKey {
    seed: [u8; SEED_BYTES],
    #[zeroize(skip)]
    public_key: [u8; PK_BYTES],
    secret_key: [u8; SK_BYTES],
}

impl MlDsaSigningKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; SEED_BYTES];
        rng.fill_bytes(&mut seed);
        let key = Self::from_seed(&seed);
        seed.zeroize();
        key
    }

    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let (public_key, secret_key) = keygen_from_seed(seed);
        Self {
            seed: *seed,
            public_key,
            secret_key,
        }
    }

    pub fn seed(&self) -> &[u8; SEED_BYTES] {
        &self.seed
    }

    pub fn verifying_key(&self) -> MlDsaVerifyingKey {
        MlDsaVerifyingKey(self.public_key)
    }

    /// Hedged FIPS 204 signing using OS randomness.
    pub fn sign<R: RngCore + CryptoRng>(&self, message: &[u8], rng: &mut R) -> [u8; SIG_BYTES] {
        let mut rnd = [0u8; 32];
        rng.fill_bytes(&mut rnd);
        let sig = sign_with_rnd(&self.secret_key, message, &rnd);
        rnd.zeroize();
        sig
    }

    /// Deterministic FIPS 204 signing (`rnd = 0^32`).
    pub fn sign_deterministic(&self, message: &[u8]) -> [u8; SIG_BYTES] {
        sign_with_rnd(&self.secret_key, message, &[0u8; 32])
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlDsaVerifyingKey([u8; PK_BYTES]);

impl MlDsaVerifyingKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PK_BYTES {
            return None;
        }
        let mut arr = [0u8; PK_BYTES];
        arr.copy_from_slice(bytes);
        // Reject all-zero degenerate keys
        if arr.iter().all(|&b| b == 0) {
            return None;
        }
        Some(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; PK_BYTES] {
        &self.0
    }

    pub fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIG_BYTES {
            return false;
        }
        let sig_arr: &[u8; SIG_BYTES] = sig.try_into().unwrap();
        verify(&self.0, message, sig_arr)
    }
}

impl std::fmt::Debug for MlDsaVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlDsaVerifyingKey({:02x}{:02x}..{:02x}{:02x})",
            self.0[0],
            self.0[1],
            self.0[PK_BYTES - 2],
            self.0[PK_BYTES - 1]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn shake128_and_shake256_match_nist_empty_vectors() {
        let mut out128 = [0u8; 16];
        let mut s128 = ShakeState::new_128();
        s128.squeeze(&mut out128);
        assert_eq!(
            out128,
            [
                0x7f, 0x9c, 0x2b, 0xa4, 0xe8, 0x8f, 0x82, 0x7d, 0x61, 0x60, 0x45, 0x50, 0x76, 0x05,
                0x85, 0x3e
            ]
        );

        let mut out256 = [0u8; 16];
        let mut s256 = ShakeState::new_256();
        s256.squeeze(&mut out256);
        assert_eq!(
            out256,
            [
                0x46, 0xb9, 0xdd, 0x2b, 0x0b, 0xa8, 0x8d, 0x13, 0x23, 0x3b, 0x3f, 0xeb, 0x74, 0x3e,
                0xeb, 0x24
            ]
        );
    }

    #[test]
    fn ntt_matches_schoolbook_negacyclic_multiplication() {
        let mut a = [0i32; N];
        let mut b = [0i32; N];
        for i in 0..N {
            a[i] = ((i as i32 * 12345 + 7) % Q) - Q / 2;
            b[i] = ((i as i32 * 54321 + 13) % Q) - Q / 2;
        }
        // Schoolbook mod (X^256 + 1, Q)
        let mut expected = [0i64; N];
        for i in 0..N {
            for j in 0..N {
                let prod = (a[i] as i64) * (b[j] as i64);
                if i + j < N {
                    expected[i + j] += prod;
                } else {
                    expected[i + j - N] -= prod;
                }
            }
        }
        let mut a_hat = a;
        let mut b_hat = b;
        ntt(&mut a_hat);
        ntt(&mut b_hat);
        let mut c = [0i32; N];
        poly_pointwise_montgomery(&mut c, &a_hat, &b_hat);
        invntt_tomont(&mut c);
        poly_freeze(&mut c);
        for i in 0..N {
            let exp = ((expected[i] % (Q as i64)) + (Q as i64)) % (Q as i64);
            assert_eq!(c[i] as i64, exp, "mismatch at coeff {i}");
        }
    }

    #[test]
    fn mldsa44_keygen_sign_verify_and_tamper_rejection() {
        let sk = MlDsaSigningKey::from_seed(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        let msg = b"SMEP-v3 post-quantum MAVLink authentication test";

        let det_sig = sk.sign_deterministic(msg);
        assert!(vk.verify(msg, &det_sig));

        let hedged_sig = sk.sign(msg, &mut OsRng);
        assert!(vk.verify(msg, &hedged_sig));

        // Message tamper
        assert!(!vk.verify(b"SMEP-v3 post-quantum MAVLink authentication tesT", &det_sig));

        // Signature tamper at key regions (c_tilde, z, hints)
        for &pos in &[0usize, 15, 31, 32, 500, 2335, 2336, 2419] {
            let mut bad = det_sig;
            bad[pos] ^= 1;
            assert!(!vk.verify(msg, &bad), "tampered sig accepted at byte {pos}");
        }

        // Wrong key
        let other = MlDsaSigningKey::from_seed(&[0x99u8; 32]);
        assert!(!other.verifying_key().verify(msg, &det_sig));
    }

    #[test]
    fn matches_openssl_4_fips204_mldsa44_kat_bit_exact() {
        use sha2::{Digest, Sha256};

        // Official FIPS 204 ML-DSA-44 KAT generated by OpenSSL 4.0.3 (-pkeyopt deterministic:1)
        let seed: [u8; 32] = [
            0x28, 0xf9, 0x98, 0xfd, 0xac, 0xc1, 0x8c, 0xba, 0x6e, 0xaa, 0xfe, 0x85, 0xaf, 0xdd,
            0x6a, 0xe9, 0x68, 0xb1, 0x6f, 0x26, 0xc6, 0x0a, 0x53, 0x88, 0x3a, 0x15, 0x56, 0x60,
            0xe4, 0x50, 0xec, 0x28,
        ];
        let (pk, sk) = keygen_from_seed(&seed);
        let sig = sign_with_rnd(&sk, b"SMEP-v3 FIPS-204 KAT", &[0u8; 32]);

        let hex = |d: &[u8]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(&Sha256::digest(&pk)),
            "b30c3aca624670ba7981c99f2c1b375f72bf5389568594d8116081e4862b23a7",
            "ML-DSA-44 public key mismatch vs OpenSSL 4.0.3 FIPS 204"
        );
        assert_eq!(
            hex(&Sha256::digest(&sk)),
            "c1279c74d3eb0bac8028cd8c2924dba7a502a0838ffa3a3976b9b28570374561",
            "ML-DSA-44 secret key mismatch vs OpenSSL 4.0.3 FIPS 204"
        );
        assert_eq!(
            hex(&Sha256::digest(&sig)),
            "f9bcdc3adab916991e4f6e89412bee9b60aeb90488992d69cf3d1157a827c028",
            "ML-DSA-44 deterministic signature mismatch vs OpenSSL 4.0.3 FIPS 204"
        );
        assert!(verify(&pk, b"SMEP-v3 FIPS-204 KAT", &sig));
    }
}
