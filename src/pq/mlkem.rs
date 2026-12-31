//! ML-KEM-768 (FIPS 203), the receiving side only: the key pair from its 64-byte seed, and
//! decapsulation. [`DecapKey`] keeps the expanded key (the matrix, both halves of the key
//! pair in NTT form, the public key's hash), so the expansion is paid once per process and
//! not once per scope.
//!
//! Only reading uses this file. Making keys and writing store files stay with the `age`
//! crate, so a fault here could fail a read and could not produce a bad key or a bad file.
//!
//! Constant time: no branch and no index depends on a secret. The arithmetic is 16-bit
//! Montgomery and Barrett multiplication, there is no division, and the two places where a
//! compiler could turn a secret bit back into a branch go through `black_box`. The rejection
//! sampling branches on the matrix seed, which is part of the public key. `crates/assurance`
//! holds the NIST and Wycheproof vectors, the cross-checks and the timing test of this file.
//!
//! Sums use plain `+` and `-`: a debug build stops on an overflow, so the tests also check
//! the ranges. The largest value is an NTT input below 3329 plus seven steps below 3329.
//!
//! This file is compiled into the reader, the core crate and the assurance crate, so it
//! uses no `crate::` path.

use std::hint::black_box;

use sha3::{Digest, Sha3_256, Sha3_512};
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::{Zeroize, Zeroizing};

/// Bytes of a public key, of a ciphertext, of the seed (`d` then `z`), of a shared secret.
pub const PUBLIC_KEY: usize = 1184;
pub const CIPHERTEXT: usize = 1088;
pub const SEED: usize = 64;
pub const SHARED: usize = 32;

const Q: i16 = 3329;
/// q^-1 mod 2^16.
const Q_INV: i16 = -3327;
/// 2^32 mod q: one `fqmul` by it puts a value into Montgomery form.
const TO_MONT: i16 = 1353;
/// 2^32 / 128 mod q: the last step of the inverse NTT.
const INV_128: i16 = 1441;

type Poly = [i16; 256];
type Vec3 = [Poly; 3];

/// 17^bitrev7(i) * 2^16 mod q, between -q/2 and q/2.
const ZETAS: [i16; 128] = {
    let mut z = [0i16; 128];
    let mut i = 0;
    while i < 128 {
        let mut v = 2285i32; // 2^16 mod q
        let mut n = (i as u8).reverse_bits() >> 1;
        while n > 0 {
            v = v * 17 % Q as i32;
            n -= 1;
        }
        z[i] = (if v > Q as i32 / 2 { v - Q as i32 } else { v }) as i16;
        i += 1;
    }
    z
};

/// a * b / 2^16 mod q, between -q and q, for |a * b| < q * 2^15.
#[inline(always)]
fn fqmul(a: i16, b: i16) -> i16 {
    let p = a as i32 * b as i32;
    let m = (p as i16).wrapping_mul(Q_INV);
    (p >> 16) as i16 - ((m as i32 * Q as i32) >> 16) as i16
}

/// a mod q, between -q/2 and q/2.
#[inline(always)]
fn barrett(a: i16) -> i16 {
    let t = ((20159 * a as i32 + (1 << 25)) >> 26) as i16;
    a.wrapping_sub(t.wrapping_mul(Q))
}

/// From between -q and q to between 0 and q.
#[inline(always)]
fn positive(a: i16) -> u32 {
    (a + ((a >> 15) & Q)) as u32
}

fn reduce(r: &mut Poly) {
    for x in r {
        *x = barrett(*x);
    }
}

fn add(r: &mut Poly, a: &Poly) {
    for (x, y) in r.iter_mut().zip(a) {
        *x += y;
    }
}

/// FIPS 203 algorithm 9.
fn ntt(r: &mut Poly) {
    let mut zetas = ZETAS[1..].iter();
    let mut len = 128;
    while len >= 2 {
        for (block, &z) in r.chunks_exact_mut(2 * len).zip(&mut zetas) {
            let (lo, hi) = block.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = fqmul(z, *b);
                *b = *a - t;
                *a += t;
            }
        }
        len /= 2;
    }
    reduce(r);
}

/// FIPS 203 algorithm 10. The result carries a factor 2^16, which undoes the 2^-16 the
/// products of `mul_add` leave.
fn inverse_ntt(r: &mut Poly) {
    let mut zetas = ZETAS[1..].iter().rev();
    let mut len = 2;
    while len <= 128 {
        for (block, &z) in r.chunks_exact_mut(2 * len).zip(&mut zetas) {
            let (lo, hi) = block.split_at_mut(len);
            for (a, b) in lo.iter_mut().zip(hi) {
                let t = *a;
                *a = barrett(t + *b);
                *b = fqmul(z, *b - t);
            }
        }
        len *= 2;
    }
    for x in r {
        *x = fqmul(*x, INV_128);
    }
}

/// r += a * b in the NTT domain (FIPS 203 algorithms 11 and 12), times 2^-16. Three calls
/// on one `r` stay in range.
fn mul_add(r: &mut Poly, a: &Poly, b: &Poly) {
    let pairs = a.chunks_exact(4).zip(b.chunks_exact(4));
    for ((r, (a, b)), &z) in r.chunks_exact_mut(4).zip(pairs).zip(&ZETAS[64..]) {
        r[0] += fqmul(fqmul(a[1], b[1]), z) + fqmul(a[0], b[0]);
        r[1] += fqmul(a[0], b[1]) + fqmul(a[1], b[0]);
        r[2] += fqmul(a[2], b[2]) - fqmul(fqmul(a[3], b[3]), z);
        r[3] += fqmul(a[2], b[3]) + fqmul(a[3], b[2]);
    }
}

/// The inner product of two vectors in the NTT domain, times 2^-16.
fn dot<'a>(r: &mut Poly, a: impl IntoIterator<Item = &'a Poly>, b: &Vec3) {
    r.fill(0);
    for (a, b) in a.into_iter().zip(b) {
        mul_add(r, a, b);
    }
    reduce(r);
}

/// One entry of the public matrix (algorithm 7). Three blocks are enough most of the time.
fn sample_matrix(rho: &[u8], j: u8, i: u8, r: &mut Poly) {
    let mut h = Shake128::default();
    h.update(rho);
    h.update(&[j, i]);
    let mut h = h.finalize_xof();
    let mut buf = [0u8; 504];
    h.read(&mut buf);
    let mut n = 0;
    let mut fresh = buf.len();
    loop {
        for b in buf[..fresh].chunks_exact(3) {
            let d1 = b[0] as i16 | ((b[1] as i16 & 15) << 8);
            let d2 = (b[1] >> 4) as i16 | ((b[2] as i16) << 4);
            for d in [d1, d2] {
                if d < Q && n < 256 {
                    r[n] = d;
                    n += 1;
                }
            }
        }
        if n == 256 {
            return;
        }
        fresh = 168;
        h.read(&mut buf[..fresh]);
    }
}

/// A small polynomial, each coefficient between -2 and 2 (algorithm 8 with eta = 2).
fn sample_noise(key: &[u8], n: u8, r: &mut Poly) {
    let mut h = Shake256::default();
    h.update(key);
    h.update(&[n]);
    let mut buf = Zeroizing::new([0u8; 128]);
    h.finalize_xof().read(&mut buf[..]);
    for (r, &b) in r.chunks_exact_mut(2).zip(buf.iter()) {
        let d = (b & 0x55) + ((b >> 1) & 0x55);
        r[0] = (d & 3) as i16 - ((d >> 2) & 3) as i16;
        r[1] = ((d >> 4) & 3) as i16 - (d >> 6) as i16;
    }
}

/// 12 bits per coefficient (algorithm 5).
fn encode12(r: &Poly, out: &mut [u8]) {
    for (r, out) in r.chunks_exact(2).zip(out.chunks_exact_mut(3)) {
        let (a, b) = (positive(barrett(r[0])), positive(barrett(r[1])));
        out[0] = a as u8;
        out[1] = ((a >> 8) | (b << 4)) as u8;
        out[2] = (b >> 4) as u8;
    }
}

/// round(1024 x / q) mod 1024, as a multiplication: a division's time could depend on x.
#[inline(always)]
fn compress10(x: i16) -> u32 {
    ((((positive(x) as u64) << 10) + 1665) * 1_290_167 >> 32) as u32 & 1023
}

/// round(16 x / q) mod 16.
#[inline(always)]
fn compress4(x: i16) -> u32 {
    (((positive(x) << 4) + 1665).wrapping_mul(80_635) >> 28) & 15
}

/// round(2 x / q) mod 2.
#[inline(always)]
fn compress1(x: i16) -> u32 {
    (((positive(x) << 1) + 1665).wrapping_mul(80_635) >> 28) & 1
}

fn pack10(r: &Poly, out: &mut [u8]) {
    for (r, out) in r.chunks_exact(4).zip(out.chunks_exact_mut(5)) {
        let (a, b, c, d) = (compress10(r[0]), compress10(r[1]), compress10(r[2]), compress10(r[3]));
        out[0] = a as u8;
        out[1] = ((a >> 8) | (b << 2)) as u8;
        out[2] = ((b >> 6) | (c << 4)) as u8;
        out[3] = ((c >> 4) | (d << 6)) as u8;
        out[4] = (d >> 2) as u8;
    }
}

fn unpack10(bytes: &[u8], r: &mut Poly) {
    let decompress = |v: u32| (((v & 1023) * Q as u32 + 512) >> 10) as i16;
    for (r, b) in r.chunks_exact_mut(4).zip(bytes.chunks_exact(5)) {
        let b = [b[0] as u32, b[1] as u32, b[2] as u32, b[3] as u32, b[4] as u32];
        r[0] = decompress(b[0] | (b[1] << 8));
        r[1] = decompress((b[1] >> 2) | (b[2] << 6));
        r[2] = decompress((b[2] >> 4) | (b[3] << 4));
        r[3] = decompress((b[3] >> 6) | (b[4] << 2));
    }
}

/// An ML-KEM-768 key pair, expanded. The secret parts are wiped on drop.
pub struct DecapKey {
    /// The public key as it is encoded, and its SHA3-256.
    public: [u8; PUBLIC_KEY],
    public_hash: [u8; 32],
    matrix: [Vec3; 3],
    t: Vec3,
    /// Secret: the vector s in the NTT domain, and the implicit-rejection key.
    s: Vec3,
    z: [u8; 32],
}

impl Drop for DecapKey {
    fn drop(&mut self) {
        self.s.zeroize();
        self.z.zeroize();
    }
}

impl DecapKey {
    /// The key pair of a seed (algorithm 16). Boxed before any secret is written, so a move
    /// of the key leaves no copy behind.
    pub fn from_seed(seed: &[u8; SEED]) -> Box<DecapKey> {
        let mut k = Box::new(DecapKey {
            public: [0; PUBLIC_KEY],
            public_hash: [0; 32],
            matrix: [[[0; 256]; 3]; 3],
            t: [[0; 256]; 3],
            s: [[0; 256]; 3],
            z: [0; 32],
        });
        let (d, z) = seed.split_at(32);
        k.z.copy_from_slice(z);
        let mut g = Sha3_512::new();
        Digest::update(&mut g, d);
        Digest::update(&mut g, [3u8]);
        let mut both = Zeroizing::new([0u8; 64]);
        g.finalize_into((&mut *both).into());
        let (rho, sigma) = both.split_at(32);

        let mut e = Zeroizing::new([[0i16; 256]; 3]);
        for i in 0..3 {
            for j in 0..3 {
                sample_matrix(rho, j as u8, i as u8, &mut k.matrix[i][j]);
            }
            sample_noise(sigma, i as u8, &mut k.s[i]);
            sample_noise(sigma, 3 + i as u8, &mut e[i]);
            ntt(&mut k.s[i]);
            ntt(&mut e[i]);
        }
        let DecapKey { public, public_hash, matrix, t, s, .. } = &mut *k;
        for i in 0..3 {
            dot(&mut t[i], &matrix[i], s);
            for (t, e) in t[i].iter_mut().zip(&e[i]) {
                *t = barrett(fqmul(*t, TO_MONT) + e);
            }
            encode12(&t[i], &mut public[384 * i..384 * (i + 1)]);
        }
        public[1152..].copy_from_slice(rho);
        *public_hash = Sha3_256::digest(&public[..]).into();
        k
    }

    /// The public key as FIPS 203 encodes it. For the known answers in `crates/assurance`:
    /// the reader itself takes a recipient from the age crate.
    #[allow(dead_code)]
    pub fn public(&self) -> &[u8; PUBLIC_KEY] {
        &self.public
    }

    /// A key from the 2400-byte expanded form (s, public key, its hash, z), unchecked. Only
    /// for the test vectors in `crates/assurance` that come with no seed.
    #[cfg(test)]
    #[allow(dead_code)]
    pub fn from_expanded(dk: &[u8; 2400]) -> Box<DecapKey> {
        let decode = |bytes: &[u8], r: &mut Poly| {
            for (r, b) in r.chunks_exact_mut(2).zip(bytes.chunks_exact(3)) {
                r[0] = b[0] as i16 | ((b[1] as i16 & 15) << 8);
                r[1] = (b[1] >> 4) as i16 | ((b[2] as i16) << 4);
            }
            reduce(r);
        };
        let mut k = DecapKey::from_seed(&[0; SEED]);
        k.public.copy_from_slice(&dk[1152..2336]);
        k.public_hash.copy_from_slice(&dk[2336..2368]);
        k.z.copy_from_slice(&dk[2368..]);
        for i in 0..3 {
            decode(&dk[384 * i..384 * (i + 1)], &mut k.s[i]);
            decode(&dk[1152 + 384 * i..1152 + 384 * (i + 1)], &mut k.t[i]);
            for j in 0..3 {
                sample_matrix(&dk[2304..2336], j as u8, i as u8, &mut k.matrix[i][j]);
            }
        }
        k
    }

    /// The shared secret of a ciphertext (algorithm 18). A ciphertext this key did not get
    /// gives a pseudorandom secret instead (implicit rejection), in the same time.
    pub fn decaps(&self, ct: &[u8; CIPHERTEXT]) -> Zeroizing<[u8; SHARED]> {
        let mut m = Zeroizing::new([0u8; 32]);
        self.decrypt(ct, &mut m);
        let mut g = Sha3_512::new();
        Digest::update(&mut g, &m[..]);
        Digest::update(&mut g, self.public_hash);
        let mut both = Zeroizing::new([0u8; 64]);
        g.finalize_into((&mut *both).into());
        let (shared, coins) = both.split_at(32);

        let mut again = Zeroizing::new([0u8; CIPHERTEXT]);
        self.encrypt(&m, coins, &mut again);

        let mut h = Shake256::default();
        h.update(&self.z);
        h.update(ct);
        let mut out = Zeroizing::new([0u8; SHARED]);
        h.finalize_xof().read(&mut out[..]);

        let differ = again.iter().zip(ct).fold(0u8, |d, (a, b)| d | (a ^ b));
        // All ones when the two ciphertexts are equal, else zero. Both steps are behind
        // `black_box`: the compiler sees neither where `differ` comes from nor that `same`
        // has only two values, so the choice below stays a mask.
        let same = black_box(((black_box(differ) as u16).wrapping_sub(1) >> 8) as u8);
        for (out, shared) in out.iter_mut().zip(shared) {
            *out = (*out & !same) | (shared & same);
        }
        out
    }

    /// K-PKE.Decrypt (algorithm 15).
    fn decrypt(&self, ct: &[u8; CIPHERTEXT], m: &mut [u8; 32]) {
        let (c1, c2) = ct.split_at(960);
        let mut u = [[0i16; 256]; 3];
        for (u, c) in u.iter_mut().zip(c1.chunks_exact(320)) {
            unpack10(c, u);
            ntt(u);
        }
        let mut w = Zeroizing::new([0i16; 256]);
        dot(&mut w, &self.s, &u);
        inverse_ntt(&mut w);
        for (m, (w, c)) in m.iter_mut().zip(w.chunks_exact(8).zip(c2.chunks_exact(4))) {
            for (i, w) in w.iter().enumerate() {
                let c = (c[i / 2] >> (i % 2 * 4)) as i32 & 15;
                let v = ((c * Q as i32 + 8) >> 4) as i16;
                *m |= (compress1(barrett(v - w)) << i) as u8;
            }
        }
    }

    /// K-PKE.Encrypt (algorithm 14) to this key itself, the re-encryption of `decaps`.
    fn encrypt(&self, m: &[u8; 32], coins: &[u8], ct: &mut [u8; CIPHERTEXT]) {
        let (c1, c2) = ct.split_at_mut(960);
        let mut y = Zeroizing::new([[0i16; 256]; 3]);
        for (n, y) in y.iter_mut().enumerate() {
            sample_noise(coins, n as u8, y);
            ntt(y);
        }
        let mut e = Zeroizing::new([0i16; 256]);
        let mut p = Zeroizing::new([0i16; 256]);
        for (j, c) in c1.chunks_exact_mut(320).enumerate() {
            dot(&mut p, self.matrix.iter().map(|row| &row[j]), &y);
            inverse_ntt(&mut p);
            sample_noise(coins, 3 + j as u8, &mut e);
            add(&mut p, &e);
            reduce(&mut p);
            pack10(&p, c);
        }
        dot(&mut p, &self.t, &y);
        inverse_ntt(&mut p);
        sample_noise(coins, 6, &mut e);
        // The message bits, opened up into whole numbers behind `black_box`: the compiler
        // cannot tell they are only 0 or 1, so the product below stays a multiplication.
        let mut bits = Zeroizing::new([0i16; 256]);
        for (i, b) in bits.iter_mut().enumerate() {
            *b = ((m[i / 8] >> (i % 8)) & 1) as i16;
        }
        black_box(&mut *bits);
        for ((p, e), bit) in p.iter_mut().zip(e.iter()).zip(bits.iter()) {
            *p = barrett(*p + e + bit.wrapping_mul((Q + 1) / 2));
        }
        for (c, p) in c2.iter_mut().zip(p.chunks_exact(2)) {
            *c = (compress4(p[0]) | (compress4(p[1]) << 4)) as u8;
        }
    }
}
