//! HPKE building blocks of the age-plugin-se v0.3.0 identity side (HPKE.swift
//! `dhkemDecap` and `context`): DHKEM(P-256) decapsulation from a raw ECDH output, the
//! HPKE key schedule, and the ChaCha20-Poly1305 open of an entry body. The post-quantum
//! chip entry (`chip.rs`, `mlkem768p256tagv2`) uses the labeled steps, the open,
//! `share_point` and the `Ecdh` trait; `unwrap_body` (the classic types) is still unused.
//!
//! The `hpke` crate cannot be used here: its decapsulation needs the private scalar, and
//! with a chip key the ECDH happens inside the Secure Enclave. So the key schedule is
//! written out below and checked in the test against a file made by the Go age CLI 1.4.0.
//! The private-key operation sits behind [`Ecdh`] so tests can use a software P-256 key.

// `let _ = timing::Guard::enter();` would drop the guard at once, and no test could see it.
#![deny(let_underscore_drop)]

use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::pq::timing;

const KEM_SUITE: &[u8] = b"KEM\x00\x10";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x03";

/// Why a P-256 key could not be loaded or used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EcdhError {
    /// The key needs Touch ID or a passcode, and a prompt is never shown (plan 5.2 item 4).
    NeedsPrompt,
    /// Any other failure. The text is for tests only: it never reaches a message.
    Failed(String),
}

impl From<String> for EcdhError {
    fn from(s: String) -> Self {
        EcdhError::Failed(s)
    }
}

impl From<&str> for EcdhError {
    fn from(s: &str) -> Self {
        EcdhError::Failed(s.to_string())
    }
}

/// The one private-key operation: ECDH of our P-256 key with a peer point.
pub trait Ecdh {
    /// Our public key in x9.63 form (65 bytes), as the key itself reports it.
    fn public_x963(&self) -> Result<[u8; 65], EcdhError>;
    /// x-coordinate of our scalar times `peer` (x9.63). Must reject invalid points.
    fn ecdh(&self, peer_x963: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, EcdhError>;
}

/// An entry's P-256 share as a point, in the one encoding the plugin's CryptoKit call
/// takes for the tag types (`x963Representation`: 04 only). None for any other encoding
/// or a point not on P-256: the plugin then skips that entry.
pub fn share_point(share: &[u8]) -> Option<[u8; 65]> {
    if share.first() != Some(&4) {
        return None;
    }
    let pk = p256::PublicKey::from_sec1_bytes(share).ok()?;
    pk.to_sec1_point(false).as_bytes().try_into().ok()
}

// The four functions below work on the ECDH output and the keys derived from it, outside
// `src/pq/`, so each takes the data-independent-timing guard itself (`pq/timing.rs`).

pub fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let _timing = timing::Guard::enter();
    let mut l = Zeroizing::new(Vec::with_capacity(7 + suite.len() + label.len() + ikm.len()));
    l.extend_from_slice(b"HPKE-v1");
    l.extend_from_slice(suite);
    l.extend_from_slice(label);
    l.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &l);
    Zeroizing::new(prk.into())
}

pub fn labeled_expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let _timing = timing::Guard::enter();
    let mut l = Vec::with_capacity(9 + suite.len() + label.len() + info.len());
    l.extend_from_slice(&(out.len() as u16).to_be_bytes());
    l.extend_from_slice(b"HPKE-v1");
    l.extend_from_slice(suite);
    l.extend_from_slice(label);
    l.extend_from_slice(info);
    Hkdf::<Sha256>::from_prk(prk).expect("32-byte prk").expand(&l, out).expect("short output");
}

/// ChaCha20-Poly1305 open of the 32-byte stanza body (16-byte file key + tag), empty AAD.
pub fn open_body(key: &[u8; 32], nonce: &[u8; 12], body: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let _timing = timing::Guard::enter();
    if body.len() != 32 {
        return None;
    }
    let mut buf = Zeroizing::new([0u8; 16]);
    buf.copy_from_slice(&body[..16]);
    let tag = chacha20poly1305::Tag::try_from(&body[16..]).ok()?;
    ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(nonce.into(), b"", (&mut buf[..]).into(), &tag)
        .ok()?;
    Some(buf)
}

/// HPKE base mode for `p256tag` / `p256tagv2`: DHKEM(P-256) Decap given the raw DH output,
/// then the key schedule with `info` (the stanza type's label), then the open. None when
/// the open fails.
pub fn unwrap_body(
    dh: &[u8; 32],
    share65: &[u8],
    pub_x963: &[u8; 65],
    body: &[u8],
    info: &[u8],
) -> Option<Zeroizing<[u8; 16]>> {
    let _timing = timing::Guard::enter();
    let eae = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh);
    let mut kem_ctx = Vec::with_capacity(130);
    kem_ctx.extend_from_slice(share65);
    kem_ctx.extend_from_slice(pub_x963);
    let mut shared = Zeroizing::new([0u8; 32]);
    labeled_expand(KEM_SUITE, &eae, b"shared_secret", &kem_ctx, &mut shared[..]);

    let psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info);
    let mut ks = Vec::with_capacity(65);
    ks.push(0u8);
    ks.extend_from_slice(&psk_id_hash[..]);
    ks.extend_from_slice(&info_hash[..]);
    let secret = labeled_extract(HPKE_SUITE, &shared[..], b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    labeled_expand(HPKE_SUITE, &secret, b"key", &ks, &mut key[..]);
    labeled_expand(HPKE_SUITE, &secret, b"base_nonce", &ks, &mut nonce);
    open_body(&key, &nonce, body)
}

/// Compressed SEC1 form of an x9.63 (uncompressed) point: 02/03 by the parity of y, then x.
/// Enough to compare the key's reported point with the comment's; no curve math needed.
pub fn compress(x963: &[u8; 65]) -> Option<[u8; 33]> {
    if x963[0] != 4 {
        return None;
    }
    let mut c = [0u8; 33];
    c[0] = 2 | (x963[64] & 1);
    c[1..].copy_from_slice(&x963[1..33]);
    Some(c)
}

/// Software stand-in for the Secure Enclave, for tests: a P-256 scalar held in memory.
#[cfg(test)]
pub struct SoftEcdh(pub p256::SecretKey);

#[cfg(test)]
impl Ecdh for SoftEcdh {
    fn public_x963(&self) -> Result<[u8; 65], EcdhError> {
        Ok(self.0.public_key().to_sec1_point(false).as_bytes().try_into().unwrap())
    }
    fn ecdh(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, EcdhError> {
        let pk = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| EcdhError::from("invalid point"))?;
        let p = (pk.to_projective() * *self.0.to_nonzero_scalar()).to_affine();
        let x = p.to_sec1_point(false);
        Ok(Zeroizing::new(x.x().unwrap().as_slice().try_into().unwrap()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
    use hkdf::hmac::{Hmac, Mac};

    /// Fixed dummy scalar for the test key (not a secret: it protects only test data).
    const TEST_SCALAR: [u8; 32] = [
        0x51, 0x1e, 0x0c, 0x9a, 0x3b, 0x27, 0x84, 0x66, 0x0d, 0xf1, 0x2a, 0x93, 0x5c, 0x48, 0x7e,
        0x01, 0xb2, 0x6f, 0x19, 0xc4, 0x8d, 0x30, 0x75, 0xe2, 0x4a, 0x9f, 0x06, 0xd8, 0x13, 0x6b,
        0xa7, 0x2c,
    ];
    const V2_INFO: &[u8] = b"age-encryption.org/p256tagv2";

    /// Each function that works on the ECDH output takes the timing guard. The count exists
    /// in test builds, so this holds on a machine without the mode too.
    #[test]
    fn secret_functions_take_the_timing_guard() {
        use crate::pq::timing::entered;
        let n = entered();
        let prk = labeled_extract(KEM_SUITE, b"", b"eae_prk", &[1u8; 32]);
        assert_eq!(entered(), n + 1, "labeled_extract");
        let n = entered();
        labeled_expand(KEM_SUITE, &prk, b"shared_secret", b"", &mut [0u8; 32]);
        assert_eq!(entered(), n + 1, "labeled_expand");
        let n = entered();
        assert!(open_body(&[0u8; 32], &[0u8; 12], &[0u8; 32]).is_none());
        assert_eq!(entered(), n + 1, "open_body");
        let n = entered();
        assert!(unwrap_body(&[1u8; 32], &[4u8; 65], &[4u8; 65], &[0u8; 32], V2_INFO).is_none());
        // Its own guard, then one for each of the eight steps it calls (four extracts,
        // three expands, one open): counted exactly, so a missing guard in unwrap_body
        // itself shows.
        assert_eq!(entered(), n + 1 + 8, "unwrap_body");
    }

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
    }

    /// Known answer from a committed file that the Go age CLI 1.4.0 wrote to the test
    /// key's tag recipient (tests/fixtures). The entry is decoded by hand, the ECDH done in
    /// software with the fixed scalar, and `unwrap_body` must return the file key under
    /// which the header's own MAC verifies. No classic age type is used. Exercises
    /// `share_point`, `compress`, `labeled_extract`, `labeled_expand`, `open_body`,
    /// `unwrap_body` and `SoftEcdh`.
    #[test]
    fn hpke_unwrap_against_a_go_age_file() {
        let file = fixture("p256tagv2-go-age-1.4.0.age");
        let lines: Vec<&[u8]> = file.split(|&b| b == b'\n').collect();
        let entry: Vec<&str> = std::str::from_utf8(lines[1]).unwrap().split(' ').collect();
        assert_eq!(entry[..2], ["->", "p256tagv2"]);
        let share = B64.decode(entry[3]).unwrap();
        let body = B64.decode(lines[2]).unwrap();
        assert!(lines[3].starts_with(b"--- "), "one entry, then the MAC line");

        let soft = SoftEcdh(p256::SecretKey::from_slice(&TEST_SCALAR).unwrap());
        let pub_x963 = soft.public_x963().unwrap();
        // The test key is the recipient the file was made for (the comment-check step).
        let recipient = String::from_utf8(fixture("p256tag-go-age-1.3.2.recipient")).unwrap();
        let (_, p33) = crate::bech32::decode(recipient.trim()).unwrap();
        assert!(compress(&pub_x963).unwrap()[..] == p33[..]);
        let mut other = pub_x963;
        other[0] = 6;
        assert!(compress(&other).is_none());

        let point = share_point(&share).unwrap();
        let dh = soft.ecdh(&point).unwrap();
        let fk = unwrap_body(&dh, &share, &pub_x963, &body, V2_INFO).unwrap();

        // The header MAC: HMAC-SHA256 under HKDF(file key, "header") over the header
        // through "---".
        let mac_at = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
        let mac_line_end = mac_at + file[mac_at..].iter().position(|&b| b == b'\n').unwrap();
        let want = B64.decode(&file[mac_at + 4..mac_line_end]).unwrap();
        let mut mk = [0u8; 32];
        Hkdf::<Sha256>::new(None, &fk[..]).expand(b"header", &mut mk).unwrap();
        let mut mac = <Hmac<Sha256> as hkdf::hmac::KeyInit>::new_from_slice(&mk).unwrap();
        mac.update(&file[..mac_at + 3]);
        assert!(mac.finalize().into_bytes()[..] == want[..], "the header MAC verifies under the unwrapped file key");

        // The other label, a changed body, a changed share: nothing opens.
        assert!(unwrap_body(&dh, &share, &pub_x963, &body, b"age-encryption.org/p256tag").is_none());
        let mut b2 = body.clone();
        b2[0] ^= 1;
        assert!(unwrap_body(&dh, &share, &pub_x963, &b2, V2_INFO).is_none());
        assert!(open_body(&[0u8; 32], &[0u8; 12], &body[..31]).is_none(), "a body that is not 32 bytes");
        // Encodings the plugin does not take: compressed, hybrid, off the curve.
        let mut off = point;
        off[64] ^= 1;
        let mut hybrid = point;
        hybrid[0] = 6;
        for bad in [&compress(&point).unwrap()[..], &hybrid[..], &off[..], &[][..]] {
            assert!(share_point(bad).is_none());
        }
        // labeled_extract and labeled_expand on their own: the KEM's eae_prk step changes
        // with the DH input and with the label.
        let a = labeled_extract(KEM_SUITE, b"", b"eae_prk", &dh[..]);
        assert!(a[..] != labeled_extract(KEM_SUITE, b"", b"eae_prK", &dh[..])[..]);
        let (mut x, mut y) = ([0u8; 32], [0u8; 12]);
        labeled_expand(HPKE_SUITE, &a, b"key", b"", &mut x);
        labeled_expand(HPKE_SUITE, &a, b"key", b"", &mut y);
        assert!(x[..12] != y[..], "the output length is part of the label");
    }
}
