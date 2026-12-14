//! Pure NIST FIPS 203 ML-KEM-512 (Module-Lattice-Based Key-Encapsulation Mechanism).
//!
//! Security category 1 (post-quantum lattice KEM, ideal for 250-byte ESP-NOW MTU):
//! - Seed size: 64 bytes (`d[32] || z[32]`)
//! - Encapsulation (public) key size: 800 bytes
//! - Decapsulation (secret) key size: 1,632 bytes
//! - Ciphertext size: 768 bytes (4 ESP-NOW 250-byte chunks!)
//! - Shared secret size: 32 bytes
//!
//! Verified bit-exact against OpenSSL 4.0.3 FIPS 203 ML-KEM-512.

use rand_core::{CryptoRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SEED_BYTES: usize = 64;
pub const EK_BYTES: usize = 800;
pub const DK_BYTES: usize = 1632;
pub const CT_BYTES: usize = 768;
pub const SS_BYTES: usize = 32;

const N: usize = 256;
const K: usize = 2;
const Q: i16 = 3329;
const QINV: i16 = -3327; // q^-1 mod 2^16
const MONT_R2: i16 = 1353; // 2^32 mod q
const F_INV: i16 = 1441; // 128^-1 * 2^32 mod q

const SHAKE128_RATE: usize = 168;
const SHAKE256_RATE: usize = 136;
const SHA3_256_RATE: usize = 136;
const SHA3_512_RATE: usize = 72;

// ============================================================================
// Keccak-f[1600] (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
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
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            for j in (0..25).step_by(5) {
                st[j + i] ^= t;
            }
        }
        let mut t = st[1];
        for i in 0..24 {
            let j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = t.rotate_left(KECCAK_ROTC[i]);
            t = bc[0];
        }
        for j in (0..25).step_by(5) {
            for i in 0..5 {
                bc[i] = st[j + i];
            }
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

struct KeccakSponge {
    st: [u64; 25],
    rate: usize,
    pos: usize,
    domain: u8,
    squeezing: bool,
}

impl Drop for KeccakSponge {
    fn drop(&mut self) {
        self.st.zeroize();
    }
}

impl KeccakSponge {
    fn new(rate: usize, domain: u8) -> Self {
        Self {
            st: [0u64; 25],
            rate,
            pos: 0,
            domain,
            squeezing: false,
        }
    }

    fn absorb(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let take = (self.rate - self.pos).min(input.len());
            for &b in &input[..take] {
                self.st[self.pos / 8] ^= (b as u64) << ((self.pos % 8) * 8);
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
        self.st[self.pos / 8] ^= (self.domain as u64) << ((self.pos % 8) * 8);
        self.st[(self.rate - 1) / 8] ^= 0x80u64 << (((self.rate - 1) % 8) * 8);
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
                *dst = ((self.st[self.pos / 8] >> ((self.pos % 8) * 8)) & 0xFF) as u8;
                self.pos += 1;
            }
            out = &mut out[take..];
        }
    }
}

fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut sp = KeccakSponge::new(SHA3_256_RATE, 0x06);
    sp.absorb(data);
    let mut out = [0u8; 32];
    sp.squeeze(&mut out);
    out
}

fn sha3_512_2(a: &[u8], b: &[u8]) -> [u8; 64] {
    let mut sp = KeccakSponge::new(SHA3_512_RATE, 0x06);
    sp.absorb(a);
    sp.absorb(b);
    let mut out = [0u8; 64];
    sp.squeeze(&mut out);
    out
}

fn shake256_2(a: &[u8], b: &[u8], out: &mut [u8]) {
    let mut sp = KeccakSponge::new(SHAKE256_RATE, 0x1F);
    sp.absorb(a);
    sp.absorb(b);
    sp.squeeze(out);
}

// ============================================================================
// Modular & NTT Arithmetic (q = 3329)
// ============================================================================

const ZETAS: [i16; 128] = [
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
];

#[inline(always)]
fn montgomery_reduce(a: i32) -> i16 {
    let t = (a as i16).wrapping_mul(QINV);
    ((a - (t as i32) * (Q as i32)) >> 16) as i16
}

#[inline(always)]
fn barrett_reduce(a: i16) -> i16 {
    const V: i32 = ((1 << 26) + (Q as i32) / 2) / (Q as i32); // 20159
    let t = ((V * (a as i32) + (1 << 25)) >> 26) as i16;
    a - t * Q
}

#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    montgomery_reduce((a as i32) * (b as i32))
}

#[inline(always)]
fn csubq(mut a: i16) -> i16 {
    a -= Q;
    a += (a >> 15) & Q;
    a
}

#[inline(always)]
fn canonical_mod_q(a: i16) -> u16 {
    let mut r = barrett_reduce(a);
    r += (r >> 15) & Q;
    csubq(r) as u16
}

type Poly = [i16; N];

fn ntt(r: &mut Poly) {
    let mut k = 1usize;
    let mut len = 128usize;
    while len >= 2 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            for j in start..(start + len) {
                let t = fqmul(zeta, r[j + len]);
                r[j + len] = r[j] - t;
                r[j] += t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for c in r.iter_mut() {
        *c = barrett_reduce(*c);
    }
}

fn invntt_tomont(r: &mut Poly) {
    let mut k = 127usize;
    let mut len = 2usize;
    while len <= 128 {
        let mut start = 0usize;
        while start < N {
            let zeta = ZETAS[k];
            k -= 1;
            for j in start..(start + len) {
                let t = r[j];
                r[j] = barrett_reduce(t + r[j + len]);
                r[j + len] = r[j + len] - t;
                r[j + len] = fqmul(zeta, r[j + len]);
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for c in r.iter_mut() {
        *c = fqmul(*c, F_INV);
    }
}

fn basemul(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    r[0] = fqmul(a[1], b[1]);
    r[0] = fqmul(r[0], zeta);
    r[0] += fqmul(a[0], b[0]);
    r[1] = fqmul(a[0], b[1]);
    r[1] += fqmul(a[1], b[0]);
}

fn poly_basemul_montgomery(r: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..(N / 4) {
        let z = ZETAS[64 + i];
        basemul(&mut r[4 * i..4 * i + 2], &a[4 * i..4 * i + 2], &b[4 * i..4 * i + 2], z);
        basemul(
            &mut r[4 * i + 2..4 * i + 4],
            &a[4 * i + 2..4 * i + 4],
            &b[4 * i + 2..4 * i + 4],
            -z,
        );
    }
}

fn poly_tomont(r: &mut Poly) {
    for c in r.iter_mut() {
        *c = montgomery_reduce((*c as i32) * (MONT_R2 as i32));
    }
}

fn poly_add(r: &mut Poly, b: &Poly) {
    for i in 0..N {
        r[i] = barrett_reduce(r[i] + b[i]);
    }
}

fn poly_sub(r: &mut Poly, b: &Poly) {
    for i in 0..N {
        r[i] = barrett_reduce(r[i] - b[i]);
    }
}

// ============================================================================
// Sampling & Encoding (FIPS 203 Algorithms 4-8)
// ============================================================================

fn sample_ntt(rho: &[u8; 32], col: u8, row: u8) -> Poly {
    let mut sp = KeccakSponge::new(SHAKE128_RATE, 0x1F);
    sp.absorb(rho);
    sp.absorb(&[col, row]);
    sp.finalize();
    let mut poly = [0i16; N];
    let mut ctr = 0usize;
    let mut buf = [0u8; 3];
    while ctr < N {
        sp.squeeze(&mut buf);
        let d1 = (buf[0] as u16) | (((buf[1] & 0x0F) as u16) << 8);
        let d2 = ((buf[1] >> 4) as u16) | ((buf[2] as u16) << 4);
        if d1 < Q as u16 {
            poly[ctr] = d1 as i16;
            ctr += 1;
        }
        if d2 < Q as u16 && ctr < N {
            poly[ctr] = d2 as i16;
            ctr += 1;
        }
    }
    poly
}

fn cbd3(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut buf = [0u8; 192];
    shake256_2(seed, &[nonce], &mut buf);
    let mut r = [0i16; N];
    for i in 0..(N / 4) {
        let t = (buf[3 * i] as u32)
            | ((buf[3 * i + 1] as u32) << 8)
            | ((buf[3 * i + 2] as u32) << 16);
        let mut d = t & 0x0024_9249;
        d += (t >> 1) & 0x0024_9249;
        d += (t >> 2) & 0x0024_9249;
        for j in 0..4 {
            let a = ((d >> (6 * j)) & 0x7) as i16;
            let b = ((d >> (6 * j + 3)) & 0x7) as i16;
            r[4 * i + j] = a - b;
        }
    }
    buf.zeroize();
    r
}

fn cbd2(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut buf = [0u8; 128];
    shake256_2(seed, &[nonce], &mut buf);
    let mut r = [0i16; N];
    for i in 0..(N / 8) {
        let t = u32::from_le_bytes([
            buf[4 * i],
            buf[4 * i + 1],
            buf[4 * i + 2],
            buf[4 * i + 3],
        ]);
        let mut d = t & 0x5555_5555;
        d += (t >> 1) & 0x5555_5555;
        for j in 0..8 {
            let a = ((d >> (4 * j)) & 0x3) as i16;
            let b = ((d >> (4 * j + 2)) & 0x3) as i16;
            r[8 * i + j] = a - b;
        }
    }
    buf.zeroize();
    r
}

fn poly_tobytes(r: &mut [u8], a: &Poly) {
    for i in 0..(N / 2) {
        let t0 = canonical_mod_q(a[2 * i]);
        let t1 = canonical_mod_q(a[2 * i + 1]);
        r[3 * i] = t0 as u8;
        r[3 * i + 1] = ((t0 >> 8) | (t1 << 4)) as u8;
        r[3 * i + 2] = (t1 >> 4) as u8;
    }
}

fn poly_frombytes_checked(a: &[u8]) -> Option<Poly> {
    let mut r = [0i16; N];
    for i in 0..(N / 2) {
        let t0 = (a[3 * i] as u16) | (((a[3 * i + 1] & 0x0F) as u16) << 8);
        let t1 = ((a[3 * i + 1] >> 4) as u16) | ((a[3 * i + 2] as u16) << 4);
        if t0 >= Q as u16 || t1 >= Q as u16 {
            return None;
        }
        r[2 * i] = t0 as i16;
        r[2 * i + 1] = t1 as i16;
    }
    Some(r)
}

#[inline(always)]
fn compress_d(x: u16, d: u32) -> u16 {
    ((((x as u64) << d) + 1664) / 3329) as u16 & ((1u16 << d) - 1)
}

#[inline(always)]
fn decompress_d(y: u16, d: u32) -> i16 {
    ((((y as u32) * (Q as u32)) + (1u32 << (d - 1))) >> d) as i16
}

fn poly_compress_10(r: &mut [u8], a: &Poly) {
    for i in 0..(N / 4) {
        let t0 = compress_d(canonical_mod_q(a[4 * i]), 10);
        let t1 = compress_d(canonical_mod_q(a[4 * i + 1]), 10);
        let t2 = compress_d(canonical_mod_q(a[4 * i + 2]), 10);
        let t3 = compress_d(canonical_mod_q(a[4 * i + 3]), 10);
        r[5 * i] = t0 as u8;
        r[5 * i + 1] = ((t0 >> 8) | (t1 << 2)) as u8;
        r[5 * i + 2] = ((t1 >> 6) | (t2 << 4)) as u8;
        r[5 * i + 3] = ((t2 >> 4) | (t3 << 6)) as u8;
        r[5 * i + 4] = (t3 >> 2) as u8;
    }
}

fn poly_decompress_10(a: &[u8]) -> Poly {
    let mut r = [0i16; N];
    for i in 0..(N / 4) {
        let t0 = ((a[5 * i] as u16) | ((a[5 * i + 1] as u16) << 8)) & 0x3FF;
        let t1 = (((a[5 * i + 1] as u16) >> 2) | ((a[5 * i + 2] as u16) << 6)) & 0x3FF;
        let t2 = (((a[5 * i + 2] as u16) >> 4) | ((a[5 * i + 3] as u16) << 4)) & 0x3FF;
        let t3 = (((a[5 * i + 3] as u16) >> 6) | ((a[5 * i + 4] as u16) << 2)) & 0x3FF;
        r[4 * i] = decompress_d(t0, 10);
        r[4 * i + 1] = decompress_d(t1, 10);
        r[4 * i + 2] = decompress_d(t2, 10);
        r[4 * i + 3] = decompress_d(t3, 10);
    }
    r
}

fn poly_compress_4(r: &mut [u8], a: &Poly) {
    for i in 0..(N / 2) {
        let t0 = compress_d(canonical_mod_q(a[2 * i]), 4) as u8;
        let t1 = compress_d(canonical_mod_q(a[2 * i + 1]), 4) as u8;
        r[i] = t0 | (t1 << 4);
    }
}

fn poly_decompress_4(a: &[u8]) -> Poly {
    let mut r = [0i16; N];
    for i in 0..(N / 2) {
        r[2 * i] = decompress_d((a[i] & 0x0F) as u16, 4);
        r[2 * i + 1] = decompress_d((a[i] >> 4) as u16, 4);
    }
    r
}

fn poly_frommsg(msg: &[u8; 32]) -> Poly {
    let mut r = [0i16; N];
    for i in 0..32 {
        for j in 0..8 {
            let mask = -(((msg[i] >> j) & 1) as i16);
            r[8 * i + j] = mask & ((Q + 1) / 2);
        }
    }
    r
}

fn poly_tomsg(a: &Poly) -> [u8; 32] {
    let mut msg = [0u8; 32];
    for i in 0..32 {
        let mut byte = 0u8;
        for j in 0..8 {
            let bit = compress_d(canonical_mod_q(a[8 * i + j]), 1) as u8;
            byte |= bit << j;
        }
        msg[i] = byte;
    }
    msg
}

// ============================================================================
// Core FIPS 203 ML-KEM-512 Algorithms (Algorithms 13-18)
// ============================================================================

fn kpke_encrypt(ek: &[u8; EK_BYTES], msg: &[u8; 32], coins: &[u8; 32]) -> Option<[u8; CT_BYTES]> {
    let mut t_hat = [[0i16; N]; K];
    for i in 0..K {
        t_hat[i] = poly_frombytes_checked(&ek[i * 384..(i + 1) * 384])?;
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&ek[768..800]);

    let mut y_hat = [[0i16; N]; K];
    for i in 0..K {
        y_hat[i] = cbd3(coins, i as u8);
        ntt(&mut y_hat[i]);
    }

    let mut ct = [0u8; CT_BYTES];
    for i in 0..K {
        let mut u = [0i16; N];
        for j in 0..K {
            let a_t_ij = sample_ntt(&rho, i as u8, j as u8); // transpose
            let mut prod = [0i16; N];
            poly_basemul_montgomery(&mut prod, &a_t_ij, &y_hat[j]);
            poly_add(&mut u, &prod);
        }
        invntt_tomont(&mut u);
        let e1 = cbd2(coins, (K + i) as u8);
        poly_add(&mut u, &e1);
        poly_compress_10(&mut ct[i * 320..(i + 1) * 320], &u);
    }

    let mut v = [0i16; N];
    for i in 0..K {
        let mut prod = [0i16; N];
        poly_basemul_montgomery(&mut prod, &t_hat[i], &y_hat[i]);
        poly_add(&mut v, &prod);
    }
    invntt_tomont(&mut v);
    let e2 = cbd2(coins, (2 * K) as u8);
    let mu = poly_frommsg(msg);
    poly_add(&mut v, &e2);
    poly_add(&mut v, &mu);
    poly_compress_4(&mut ct[640..768], &v);

    Some(ct)
}

fn kpke_decrypt(dk_pke: &[u8], ct: &[u8; CT_BYTES]) -> [u8; 32] {
    let mut acc = [0i16; N];
    for i in 0..K {
        let s_hat = poly_frombytes_checked(&dk_pke[i * 384..(i + 1) * 384]).unwrap();
        let mut u = poly_decompress_10(&ct[i * 320..(i + 1) * 320]);
        ntt(&mut u);
        let mut prod = [0i16; N];
        poly_basemul_montgomery(&mut prod, &s_hat, &u);
        poly_add(&mut acc, &prod);
    }
    invntt_tomont(&mut acc);
    let mut v = poly_decompress_4(&ct[640..768]);
    poly_sub(&mut v, &acc);
    poly_tomsg(&v)
}

/// FIPS 203 Algorithm 16: `ML-KEM.KeyGen_internal(d, z)`.
pub fn keygen_from_seed(seed: &[u8; SEED_BYTES]) -> ([u8; EK_BYTES], [u8; DK_BYTES]) {
    let d = &seed[0..32];
    let z = &seed[32..64];
    let mut g = sha3_512_2(d, &[K as u8]);
    let mut rho = [0u8; 32];
    let mut sigma = [0u8; 32];
    rho.copy_from_slice(&g[0..32]);
    sigma.copy_from_slice(&g[32..64]);
    g.zeroize();

    let mut s_hat = [[0i16; N]; K];
    let mut e_hat = [[0i16; N]; K];
    for i in 0..K {
        s_hat[i] = cbd3(&sigma, i as u8);
        ntt(&mut s_hat[i]);
    }
    for i in 0..K {
        e_hat[i] = cbd3(&sigma, (K + i) as u8);
        ntt(&mut e_hat[i]);
    }
    sigma.zeroize();

    let mut ek = [0u8; EK_BYTES];
    for i in 0..K {
        let mut t = [0i16; N];
        for j in 0..K {
            let a_ij = sample_ntt(&rho, j as u8, i as u8);
            let mut prod = [0i16; N];
            poly_basemul_montgomery(&mut prod, &a_ij, &s_hat[j]);
            poly_add(&mut t, &prod);
        }
        poly_tomont(&mut t);
        poly_add(&mut t, &e_hat[i]);
        poly_tobytes(&mut ek[i * 384..(i + 1) * 384], &t);
    }
    ek[768..800].copy_from_slice(&rho);

    let h_ek = sha3_256(&ek);
    let mut dk = [0u8; DK_BYTES];
    for i in 0..K {
        poly_tobytes(&mut dk[i * 384..(i + 1) * 384], &s_hat[i]);
    }
    dk[768..1568].copy_from_slice(&ek);
    dk[1568..1600].copy_from_slice(&h_ek);
    dk[1600..1632].copy_from_slice(z);

    for p in &mut s_hat {
        p.zeroize();
    }
    for p in &mut e_hat {
        p.zeroize();
    }
    (ek, dk)
}

/// FIPS 203 Algorithm 17: `ML-KEM.Encaps_internal(ek, m)`.
/// Returns `None` if `ek` fails the FIPS 203 modulus validation check.
pub fn encaps_deterministic(
    ek: &[u8; EK_BYTES],
    m: &[u8; 32],
) -> Option<([u8; CT_BYTES], [u8; SS_BYTES])> {
    let h_ek = sha3_256(ek);
    let mut kr = sha3_512_2(m, &h_ek);
    let mut ss = [0u8; SS_BYTES];
    let mut coins = [0u8; 32];
    ss.copy_from_slice(&kr[0..32]);
    coins.copy_from_slice(&kr[32..64]);
    kr.zeroize();

    let ct = kpke_encrypt(ek, m, &coins)?;
    coins.zeroize();
    Some((ct, ss))
}

/// FIPS 203 Algorithm 18: `ML-KEM.Decaps_internal(dk, ct)` with constant-time implicit rejection.
pub fn decaps(dk: &[u8; DK_BYTES], ct: &[u8; CT_BYTES]) -> [u8; SS_BYTES] {
    let dk_pke = &dk[0..768];
    let ek: &[u8; EK_BYTES] = dk[768..1568].try_into().unwrap();
    let h_ek = &dk[1568..1600];
    let z = &dk[1600..1632];

    let mut m_prime = kpke_decrypt(dk_pke, ct);
    let mut kr = sha3_512_2(&m_prime, h_ek);
    let mut k_prime = [0u8; SS_BYTES];
    let mut coins = [0u8; 32];
    k_prime.copy_from_slice(&kr[0..32]);
    coins.copy_from_slice(&kr[32..64]);
    kr.zeroize();

    let mut k_bar = [0u8; SS_BYTES];
    shake256_2(z, ct, &mut k_bar);

    let ct_prime = kpke_encrypt(ek, &m_prime, &coins).unwrap_or([0u8; CT_BYTES]);
    m_prime.zeroize();
    coins.zeroize();

    let eq = ct.ct_eq(&ct_prime);
    let mask = if bool::from(eq) { 0xFFu8 } else { 0x00u8 };
    let mut ss = [0u8; SS_BYTES];
    for i in 0..SS_BYTES {
        ss[i] = (k_prime[i] & mask) | (k_bar[i] & !mask);
    }
    k_prime.zeroize();
    k_bar.zeroize();
    ss
}

// ============================================================================
// High-Level Zeroizing Wrapper Types
// ============================================================================

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MlKemKeypair {
    seed: [u8; SEED_BYTES],
    #[zeroize(skip)]
    ek: [u8; EK_BYTES],
    dk: [u8; DK_BYTES],
}

impl MlKemKeypair {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; SEED_BYTES];
        rng.fill_bytes(&mut seed);
        let kp = Self::from_seed(&seed);
        seed.zeroize();
        kp
    }

    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        let (ek, dk) = keygen_from_seed(seed);
        Self {
            seed: *seed,
            ek,
            dk,
        }
    }

    pub fn seed(&self) -> &[u8; SEED_BYTES] {
        &self.seed
    }

    pub fn encapsulation_key(&self) -> MlKemEncapsulationKey {
        MlKemEncapsulationKey(self.ek)
    }

    pub fn decapsulate(&self, ct: &[u8; CT_BYTES]) -> [u8; SS_BYTES] {
        decaps(&self.dk, ct)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MlKemEncapsulationKey([u8; EK_BYTES]);

impl MlKemEncapsulationKey {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != EK_BYTES {
            return None;
        }
        // Validate FIPS 203 modulus check on all 12-bit coefficients
        for i in 0..K {
            poly_frombytes_checked(&bytes[i * 384..(i + 1) * 384])?;
        }
        let mut arr = [0u8; EK_BYTES];
        arr.copy_from_slice(bytes);
        Some(Self(arr))
    }

    pub fn as_bytes(&self) -> &[u8; EK_BYTES] {
        &self.0
    }

    pub fn encapsulate_deterministic(&self, m: &[u8; 32]) -> ([u8; CT_BYTES], [u8; SS_BYTES]) {
        encaps_deterministic(&self.0, m).expect("Validated ML-KEM-512 ek")
    }

    pub fn encapsulate<R: RngCore + CryptoRng>(&self, rng: &mut R) -> ([u8; CT_BYTES], [u8; SS_BYTES]) {
        let mut m = [0u8; 32];
        rng.fill_bytes(&mut m);
        let res = self.encapsulate_deterministic(&m);
        m.zeroize();
        res
    }
}

impl std::fmt::Debug for MlKemEncapsulationKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MlKemEncapsulationKey({:02x}{:02x}..{:02x}{:02x})",
            self.0[0],
            self.0[1],
            self.0[EK_BYTES - 2],
            self.0[EK_BYTES - 1]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn matches_openssl_4_fips203_mlkem512_kat_bit_exact() {
        use sha2::{Digest, Sha256};

        // Official FIPS 203 ML-KEM-512 KAT generated by OpenSSL 4.0.3
        let seed_hex = "6ff9ae0546e59e4c52c021d648d9a82c859be29d535f7b22bd3b54eb9bbf7e97\
                        f51d43e10d217de3d88945a7c48d8ef8923b5101898eb24d7823c9e2c8b82ef9";
        let mut seed = [0u8; 64];
        for i in 0..64 {
            seed[i] = u8::from_str_radix(&seed_hex[2 * i..2 * i + 2], 16).unwrap();
        }
        let (ek, dk) = keygen_from_seed(&seed);
        let (ct, ss_enc) = encaps_deterministic(&ek, &[0x11u8; 32]).unwrap();
        let ss_dec = decaps(&dk, &ct);

        let hex = |d: &[u8]| -> String { d.iter().map(|b| format!("{b:02x}")).collect() };
        assert_eq!(
            hex(&Sha256::digest(&ek)),
            "50d0ad8e6624d30abc53165e518a996751c919ca3b263e963083bf9bad16151a"
        );
        assert_eq!(
            hex(&Sha256::digest(&dk)),
            "b89ab65a21b52dbd53117b610b0480ccf9d12847a9866741e81966791e565f2e"
        );
        assert_eq!(
            hex(&Sha256::digest(&ct)),
            "574c269dd17d3b667b7c09f4569c629cb835ad8fbbe59070d1665c0cf2a19be0"
        );
        assert_eq!(
            hex(&ss_enc),
            "adbeba9ad1dbd71e027791d376526f441175d05634f2d1f1b1ea92208d85885e"
        );
        assert_eq!(ss_enc, ss_dec);

        // Implicit rejection on tampered ciphertext
        let mut bad_ct = ct;
        bad_ct[10] ^= 1;
        let ss_bad = decaps(&dk, &bad_ct);
        assert_ne!(ss_bad, ss_enc);
    }

    #[test]
    fn random_mlkem512_roundtrip() {
        let kp = MlKemKeypair::generate(&mut OsRng);
        let ek = kp.encapsulation_key();
        let (ct, ss1) = ek.encapsulate(&mut OsRng);
        let ss2 = kp.decapsulate(&ct);
        assert_eq!(ss1, ss2);
    }
}
