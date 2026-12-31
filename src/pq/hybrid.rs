//! The reading side of the `mlkem768x25519` entry (a post-quantum file key), with the key
//! expanded once and kept: X-Wing decapsulation (ML-KEM-768 from the `ml-kem` crate, and X25519),
//! then HPKE base mode open (RFC 9180, HKDF-SHA256, ChaCha20-Poly1305).
//! https://c2sp.org/age#mlkem768x25519-recipient-stanza
//!
//! It accepts and refuses exactly what `age::pq::Identity` does, which the tests check on
//! the same entries, good and damaged. The age crate expands the 32-byte key again for
//! every entry it tries, which was most of the time of a read across several scopes.
//!
//! No function here takes the timing guard: the two that reach this file
//! (`parse_key_file`, `decrypt`) hold it for the whole of their work.

use age_core::format::{FileKey, Stanza};
use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use ml_kem::{kem::Decapsulate, ml_kem_768::DecapsulationKey, FromSeed, MlKem768, Seed, SharedKey};
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const TAG: &str = "mlkem768x25519";
const INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
const XWING_LABEL: &[u8; 6] = br"\.//^\";
/// HPKE suite: X-Wing (0x647a), HKDF-SHA256, ChaCha20-Poly1305.
const SUITE: &[u8; 10] = b"HPKE\x64\x7a\x00\x01\x00\x03";
const X25519: usize = 32;
const MLKEM_SEED: usize = 64;
const MLKEM_CIPHERTEXT: usize = 1088;
const ENC: usize = MLKEM_CIPHERTEXT + X25519;
const FILE_KEY: usize = 16;
const BODY: usize = FILE_KEY + 16;

/// A post-quantum file key, ready to open entries. The secret parts are wiped on drop.
pub struct Identity {
    mlkem: DecapsulationKey,
    x25519: Box<StaticSecret>,
    x25519_public: PublicKey,
    /// The HPKE key schedule context: the same for every entry.
    context: [u8; 65],
}

impl Identity {
    pub(super) fn from_seed(seed: &[u8; 32]) -> Identity {
        let mut h = Shake256::default();
        h.update(seed);
        let mut h = h.finalize_xof();
        let mut m = Zeroizing::new([0u8; MLKEM_SEED]);
        h.read(&mut m[..]);
        let m = Zeroizing::new(Seed::from(*m));
        let mut x = Zeroizing::new([0u8; X25519]);
        h.read(&mut x[..]);
        let x25519 = Box::new(StaticSecret::from(*x));
        let mut context = [0u8; 65]; // mode 0 (base), then the two hashes
        context[1..33].copy_from_slice(&extract(b"", b"psk_id_hash", b"")[..]);
        context[33..].copy_from_slice(&extract(b"", b"info_hash", INFO)[..]);
        Identity { mlkem: MlKem768::from_seed(&m).0, x25519_public: PublicKey::from(&*x25519), x25519, context }
    }

    /// The X-Wing shared secret; None for an X25519 share that gives an all-zero secret.
    fn decaps(&self, enc: &[u8; ENC]) -> Option<Zeroizing<[u8; 32]>> {
        let (ct_m, ct_x) = enc.split_first_chunk::<MLKEM_CIPHERTEXT>()?;
        let ct_x: [u8; X25519] = ct_x.try_into().ok()?;
        let ss_m: Zeroizing<SharedKey> = Zeroizing::new(self.mlkem.decapsulate(ct_m.into()));
        let ss_x = self.x25519.diffie_hellman(&PublicKey::from(ct_x));
        if !ss_x.was_contributory() {
            return None;
        }
        let mut h = Sha3_256::new();
        Digest::update(&mut h, &ss_m[..]);
        Digest::update(&mut h, ss_x.as_bytes());
        Digest::update(&mut h, ct_x);
        Digest::update(&mut h, self.x25519_public.as_bytes());
        Digest::update(&mut h, XWING_LABEL);
        let mut out = Zeroizing::new([0u8; 32]);
        h.finalize_into((&mut *out).into());
        Some(out)
    }

    /// The HPKE key schedule and open. None when the body is not for this key.
    fn open(&self, shared: &[u8; 32], body: &[u8; BODY]) -> Option<FileKey> {
        let secret = extract(shared, b"secret", b"");
        let mut key = Zeroizing::new([0u8; 32]);
        let mut nonce = Zeroizing::new([0u8; 12]);
        expand(&secret, b"key", &self.context, &mut key[..]);
        expand(&secret, b"base_nonce", &self.context, &mut nonce[..]);
        let mut buf = Zeroizing::new([0u8; FILE_KEY]);
        buf.copy_from_slice(&body[..FILE_KEY]);
        let tag = chacha20poly1305::Tag::try_from(&body[FILE_KEY..]).ok()?;
        ChaCha20Poly1305::new((&*key).into())
            .decrypt_inout_detached((&*nonce).into(), b"", (&mut buf[..]).into(), &tag)
            .ok()?;
        Some(FileKey::init_with_mut(|k| k.copy_from_slice(&buf[..])))
    }
}

impl age::Identity for Identity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        if stanza.tag != TAG {
            return None;
        }
        let bad = Some(Err(age::DecryptError::InvalidHeader));
        let [arg] = &stanza.args[..] else { return bad };
        let mut enc = [0u8; ENC];
        // Canonical base64 without padding, of exactly this length.
        if !matches!(BASE64_STANDARD_NO_PAD.decode_slice(arg, &mut enc), Ok(ENC)) {
            return bad;
        }
        let Ok(body) = <&[u8; BODY]>::try_from(&stanza.body[..]) else { return bad };
        // An all-zero X25519 secret is the entry's fault, whoever reads it. A body that does
        // not open is an entry for another key.
        let Some(shared) = self.decaps(&enc) else { return bad };
        self.open(&shared, body).map(Ok)
    }
}

/// LabeledExtract of RFC 9180, section 4.
fn extract(salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut h = hkdf::HkdfExtract::<Sha256>::new(Some(salt));
    for part in [b"HPKE-v1", &SUITE[..], label, ikm] {
        h.input_ikm(part);
    }
    Zeroizing::new(h.finalize().0.into())
}

/// LabeledExpand of RFC 9180, section 4.
fn expand(prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    Hkdf::<Sha256>::from_prk(prk)
        .expect("a 32-byte key")
        .expand_multi_info(&[&len, b"HPKE-v1", SUITE, label, info], out)
        .expect("a short output");
}
