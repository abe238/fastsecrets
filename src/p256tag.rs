//! Native port of the age-plugin-se v0.3.0 identity side (Plugin.swift `runIdentityV1`,
//! HPKE.swift `dhkemDecap` and `context`) for a classic (not post-quantum) Secure Enclave
//! key. Three stanza types are unwrapped:
//!
//!   `p256tagv2`  what age 1.4.0 and the age crate 0.13 write for an `age1tag1` recipient
//!   `p256tag`    what age 1.3.x wrote for it (kept so both work during a transition)
//!   `piv-p256`   what the plugin writes for an `age1se1` recipient
//!
//! The two tag types are HPKE base mode (DHKEM(P-256), HKDF-SHA256, ChaCha20-Poly1305)
//! and differ only in the label (HPKE info and tag salt) and in how much of the recipient
//! hash enters the tag. The `hpke` crate cannot be used for them: its decapsulation needs
//! the private scalar, and here the ECDH happens inside the Secure Enclave. So the key
//! schedule is written out below and checked in the tests against the age crate's own tag
//! recipient and against files made by the Go age CLI 1.3.2 and 1.4.0.
//!
//! The private-key operation sits behind [`Ecdh`] so tests can use a software P-256 key.
//! [`SeIdentity`] implements `age::Identity`, so the age crate itself still verifies the
//! header MAC and the payload.

use std::cell::{Cell, OnceCell};

use age_core::format::{FileKey, Stanza};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToSec1Point;
use sha2::Sha256;
use zeroize::Zeroizing;

const KEM_SUITE: &[u8] = b"KEM\x00\x10";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x03";
const PIV_INFO: &[u8] = b"piv-p256";

/// The stanza types age-plugin-se 0.3.0 recognizes (`RecipientStanzaType`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Piv,
    TagV1,
    TagV2,
    /// `mlkem768p256tag`: needs a post-quantum Secure Enclave key, never ours.
    PqTagV1,
    /// `mlkem768p256tagv2`: as above.
    PqTagV2,
}

impl Kind {
    pub fn of(stanza_type: &str) -> Option<Kind> {
        Some(match stanza_type {
            "piv-p256" => Kind::Piv,
            "p256tag" => Kind::TagV1,
            "p256tagv2" => Kind::TagV2,
            "mlkem768p256tag" => Kind::PqTagV1,
            "mlkem768p256tagv2" => Kind::PqTagV2,
            _ => return None,
        })
    }

    /// Size of the encapsulated key (or ephemeral share).
    fn share_len(self) -> usize {
        match self {
            Kind::Piv => 33,
            Kind::TagV1 | Kind::TagV2 => 65,
            Kind::PqTagV1 | Kind::PqTagV2 => 1088 + 65,
        }
    }

    /// Domain separation label: the HPKE info and the salt of the tag.
    pub fn label(self) -> &'static [u8] {
        match self {
            Kind::Piv => PIV_INFO,
            Kind::TagV1 => b"age-encryption.org/p256tag",
            Kind::TagV2 => b"age-encryption.org/p256tagv2",
            Kind::PqTagV1 => b"age-encryption.org/mlkem768p256tag",
            Kind::PqTagV2 => b"age-encryption.org/mlkem768p256tagv2",
        }
    }

    /// True for the types a classic Secure Enclave key can open.
    fn classic(self) -> bool {
        matches!(self, Kind::Piv | Kind::TagV1 | Kind::TagV2)
    }
}

/// The one private-key operation: ECDH of our P-256 key with a peer point.
pub trait Ecdh {
    /// Our public key in x9.63 form (65 bytes), as the key itself reports it.
    fn public_x963(&self) -> Result<[u8; 65], String>;
    /// x-coordinate of our scalar times `peer` (x9.63). Must reject invalid points.
    fn ecdh(&self, peer_x963: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, String>;
}

/// Why the native path gave no answer for a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stop {
    /// A recognized stanza is malformed. The plugin refuses the whole file, so `age -d`
    /// fails and bash skips the scope: the file is unreadable.
    Malformed(&'static str),
    /// The key could not be loaded or used. The file may well be ours, so nothing is
    /// answered from it (fail closed).
    KeyFailure(&'static str),
}

/// Structural check of every recognized stanza, as Plugin.swift does before unwrapping
/// (v0.3.0, which insists on canonical base64): 2 arguments (the plugin's 4 include file
/// index and type), unpadded canonical base64, a tag of 4 bytes, a share of 33/65/1153
/// bytes, a body of 32 bytes.
pub fn prepass(stanzas: &[Stanza]) -> Result<(), &'static str> {
    for s in stanzas {
        let Some(kind) = Kind::of(&s.tag) else { continue };
        if s.args.len() != 2 {
            return Err("malformed stanza: argument count");
        }
        match STANDARD_NO_PAD.decode(&s.args[0]) {
            Ok(t) if t.len() == 4 => {}
            _ => return Err("malformed stanza: tag"),
        }
        match STANDARD_NO_PAD.decode(&s.args[1]) {
            Ok(sh) if sh.len() == kind.share_len() => {}
            _ => return Err("malformed stanza: share"),
        }
        if s.body.len() != 32 {
            return Err("malformed stanza: body");
        }
    }
    Ok(())
}

/// The 4-byte tag a stanza of this kind carries when it is addressed to `pub33`:
///   piv-p256   `SHA256(pub33)[0..4]`
///   p256tag    `HKDF-Extract(salt = label, ikm = share || SHA256(pub33)[0..4])[0..4]`
///   p256tagv2  `HKDF-Extract(salt = label, ikm = share || SHA256(pub33))[0..4]`
pub fn stanza_tag(kind: Kind, share: &[u8], pub33: &[u8; 33]) -> [u8; 4] {
    let rh = crate::util::sha256(pub33);
    let rh: &[u8] = match kind {
        Kind::Piv => return rh[..4].try_into().unwrap(),
        Kind::TagV2 | Kind::PqTagV2 => &rh,
        Kind::TagV1 | Kind::PqTagV1 => &rh[..4],
    };
    let mut ikm = Vec::with_capacity(share.len() + rh.len());
    ikm.extend_from_slice(share);
    ikm.extend_from_slice(rh);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(kind.label()), &ikm);
    prk[..4].try_into().unwrap()
}

/// The share as an uncompressed point, in the encoding the plugin's CryptoKit calls take
/// (`x963Representation`: 04 only, for the tag types; `compressedRepresentation`: 02/03,
/// for piv-p256). None when it is another encoding or not a point on P-256: the plugin
/// then reports an error for that stanza and moves on.
pub fn share_point(kind: Kind, share: &[u8]) -> Option<[u8; 65]> {
    let ok = match kind {
        Kind::Piv => matches!(share.first(), Some(2 | 3)),
        _ => share.first() == Some(&4),
    };
    if !ok {
        return None;
    }
    let pk = p256::PublicKey::from_sec1_bytes(share).ok()?;
    pk.to_sec1_point(false).as_bytes().try_into().ok()
}

fn labeled_extract(suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut l = Zeroizing::new(Vec::with_capacity(7 + suite.len() + label.len() + ikm.len()));
    l.extend_from_slice(b"HPKE-v1");
    l.extend_from_slice(suite);
    l.extend_from_slice(label);
    l.extend_from_slice(ikm);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), &l);
    Zeroizing::new(prk.into())
}

fn labeled_expand(suite: &[u8], prk: &[u8; 32], label: &[u8], info: &[u8], out: &mut [u8]) {
    let mut l = Vec::with_capacity(9 + suite.len() + label.len() + info.len());
    l.extend_from_slice(&(out.len() as u16).to_be_bytes());
    l.extend_from_slice(b"HPKE-v1");
    l.extend_from_slice(suite);
    l.extend_from_slice(label);
    l.extend_from_slice(info);
    Hkdf::<Sha256>::from_prk(prk).expect("32-byte prk").expand(&l, out).expect("short output");
}

/// ChaCha20-Poly1305 open of the 32-byte stanza body (16-byte file key + tag), empty AAD.
fn open_body(key: &[u8; 32], nonce: &[u8; 12], body: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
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

/// `piv-p256` (age-plugin-yubikey's stanza, also written by age-plugin-se for `age1se1`):
/// key = HKDF-SHA256(ikm = dh, salt = share33 || pub33, info = "piv-p256"), zero nonce.
pub fn unwrap_piv(dh: &[u8; 32], share33: &[u8], pub33: &[u8; 33], body: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let mut salt = Vec::with_capacity(66);
    salt.extend_from_slice(share33);
    salt.extend_from_slice(pub33);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), dh).expand(PIV_INFO, &mut key[..]).expect("short output");
    open_body(&key, &[0u8; 12], body)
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

/// The most stanzas with our tag that are tried in one file: the first ones. The tag is
/// public, so a planted header can carry any number, each a Secure Enclave key exchange
/// per read. An honest writer makes one stanza per mention of the recipient and each of
/// them opens, so the first one already yields the file key.
/// Ceiling: a stanza of ours that comes after this many others with our tag that do not
/// open is not reached (the plugin would reach it). No writer makes such a file; a tag is
/// 4 bytes, so a chance match with another recipient's stanza is 1 in 2^32 per stanza.
pub const MAX_STANZAS_FOR_US: usize = 4;

/// What one file's unwrap attempt did, for routing and for the index-write rule.
#[derive(Clone, Copy, Default, Debug)]
pub struct Report {
    pub stop: Option<Stop>,
    pub se_requests: u32,
    /// A tag matched but the share was not a usable point or the body did not open: not
    /// cached as a definitive "not ours".
    pub open_failed: bool,
}

/// A loader for the private key, called at most once per process, on the first file
/// that has a stanza a classic Secure Enclave key can open.
pub type Loader<'a> = Box<dyn Fn() -> Result<Box<dyn Ecdh>, String> + 'a>;

pub struct SeIdentity<'a> {
    pub33: [u8; 33],
    loader: Loader<'a>,
    key: OnceCell<Result<(Box<dyn Ecdh>, [u8; 65]), String>>,
    pub report: Cell<Report>,
    /// Pause before the single ECDH retry (30 ms in production).
    retry_pause: std::time::Duration,
}

impl<'a> SeIdentity<'a> {
    pub fn new(pub33: [u8; 33], loader: Loader<'a>) -> Self {
        SeIdentity {
            pub33,
            loader,
            key: OnceCell::new(),
            report: Cell::new(Report::default()),
            retry_pause: std::time::Duration::from_millis(30),
        }
    }

    /// Load the key and require that the point it reports equals the point in the
    /// `# public key:` comment. Otherwise a wrong comment would make every tag miss and
    /// a readable scope would look like "not ours".
    fn key(&self) -> Result<&(Box<dyn Ecdh>, [u8; 65]), &str> {
        self.key
            .get_or_init(|| {
                let k = (self.loader)()?;
                crate::trace::mark("SE key loaded");
                let reported = k.public_x963()?;
                crate::trace::mark("SE public key read");
                match compress(&reported) {
                    Some(c) if c == self.pub33 => Ok((k, reported)),
                    _ => Err("SE public key does not match the key file comment".into()),
                }
            })
            .as_ref()
            .map_err(|e| e.as_str())
    }

    fn update(&self, f: impl FnOnce(&mut Report)) {
        let mut r = self.report.get();
        f(&mut r);
        self.report.set(r);
    }

    fn stop(&self, why: Stop) -> Option<Result<FileKey, age::DecryptError>> {
        self.update(|r| r.stop = Some(why));
        Some(Err(age::DecryptError::KeyDecryptionFailed))
    }
}

impl age::Identity for SeIdentity<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        if let Err(why) = prepass(stanzas) {
            return self.stop(Stop::Malformed(why));
        }
        let ours = |s: &&Stanza| Kind::of(&s.tag).is_some_and(Kind::classic);
        if !stanzas.iter().any(|s| ours(&s)) {
            return None;
        }
        let (key, pub_x963) = match self.key() {
            Ok(k) => k,
            Err(_) => return self.stop(Stop::KeyFailure("Secure Enclave key load or public key check failed")),
        };
        // The stanzas that carry our tag, found before any key exchange.
        let mut for_us = Vec::new();
        for s in stanzas.iter().filter(ours) {
            let kind = Kind::of(&s.tag)?;
            // Both decode: prepass checked them.
            let tag = STANDARD_NO_PAD.decode(&s.args[0]).ok()?;
            let share = STANDARD_NO_PAD.decode(&s.args[1]).ok()?;
            if tag[..] == stanza_tag(kind, &share, &self.pub33) {
                for_us.push((s, kind, share));
            }
        }
        for_us.truncate(MAX_STANZAS_FOR_US);
        // Like the plugin, every stanza (up to the limit) is tried and the last one that
        // opens wins.
        let mut found = None;
        for (s, kind, share) in for_us {
            let Some(point) = share_point(kind, &share) else {
                self.update(|r| r.open_failed = true);
                continue;
            };
            self.update(|r| r.se_requests += 1);
            let dh = match key.ecdh(&point) {
                Ok(d) => {
                    crate::trace::mark("SE ECDH");
                    d
                }
                Err(_) => {
                    std::thread::sleep(self.retry_pause);
                    self.update(|r| r.se_requests += 1);
                    match key.ecdh(&point) {
                        Ok(d) => d,
                        Err(_) => return self.stop(Stop::KeyFailure("Secure Enclave key exchange failed twice")),
                    }
                }
            };
            let fk = match kind {
                Kind::Piv => unwrap_piv(&dh, &share, &self.pub33, &s.body),
                _ => unwrap_body(&dh, &share, pub_x963, &s.body, kind.label()),
            };
            match fk {
                Some(fk) => found = Some(fk),
                None => self.update(|r| r.open_failed = true),
            }
        }
        found.map(|fk| Ok(FileKey::init_with_mut(|k| k.copy_from_slice(&fk[..]))))
    }
}

/// Software stand-in for the Secure Enclave, for tests: a P-256 scalar held in memory.
#[cfg(test)]
pub struct SoftEcdh(pub p256::SecretKey);

#[cfg(test)]
impl Ecdh for SoftEcdh {
    fn public_x963(&self) -> Result<[u8; 65], String> {
        Ok(self.0.public_key().to_sec1_point(false).as_bytes().try_into().unwrap())
    }
    fn ecdh(&self, peer: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, String> {
        let pk = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| "invalid point".to_string())?;
        let p = (pk.to_projective() * *self.0.to_nonzero_scalar()).to_affine();
        let x = p.to_sec1_point(false);
        Ok(Zeroizing::new(x.x().unwrap().as_slice().try_into().unwrap()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Read;

    /// Fixed dummy scalar for the test key (not a secret: it protects only test data).
    pub(crate) const TEST_SCALAR: [u8; 32] = [
        0x51, 0x1e, 0x0c, 0x9a, 0x3b, 0x27, 0x84, 0x66, 0x0d, 0xf1, 0x2a, 0x93, 0x5c, 0x48, 0x7e,
        0x01, 0xb2, 0x6f, 0x19, 0xc4, 0x8d, 0x30, 0x75, 0xe2, 0x4a, 0x9f, 0x06, 0xd8, 0x13, 0x6b,
        0xa7, 0x2c,
    ];
    /// What the vector file holds once decrypted.
    pub(crate) const VECTOR_PLAIN: &[u8] = b"DUMMY_A=alpha\nDUMMY_B=beta\n";

    pub(crate) fn test_key() -> (SoftEcdh, [u8; 33]) {
        let sk = p256::SecretKey::from_slice(&TEST_SCALAR).unwrap();
        let p33: [u8; 33] = sk.public_key().to_sec1_point(true).as_bytes().try_into().unwrap();
        (SoftEcdh(sk), p33)
    }

    fn identity(p33: [u8; 33], sk: SoftEcdh) -> SeIdentity<'static> {
        let cell = std::cell::RefCell::new(Some(sk));
        SeIdentity::new(
            p33,
            Box::new(move || Ok(Box::new(cell.borrow_mut().take().expect("loaded once")) as Box<dyn Ecdh>)),
        )
    }

    fn decrypt_with(id: &dyn age::Identity, ct: &[u8]) -> Result<Vec<u8>, age::DecryptError> {
        let d = age::Decryptor::new_buffered(ct)?;
        let mut r = d.decrypt(std::iter::once(id))?;
        let mut out = Vec::new();
        r.read_to_end(&mut out).map_err(age::DecryptError::Io)?;
        Ok(out)
    }

    pub(crate) fn vector_path() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/p256tag-go-age-1.3.2.age")
    }

    #[test]
    fn recipient_string_of_the_test_key() {
        let (_, p33) = test_key();
        let r = crate::bech32::encode("age1tag", &p33);
        // The vector fixture was made with: age -r <this recipient>
        assert_eq!(
            std::fs::read_to_string(vector_path().with_extension("recipient")).unwrap().trim(),
            r
        );
    }

    #[test]
    fn hpke_decap_against_go_age_vector() {
        let ct = std::fs::read(vector_path()).unwrap();
        let (sk, p33) = test_key();
        let id = identity(p33, sk);
        assert_eq!(decrypt_with(&id, &ct).unwrap(), VECTOR_PLAIN);
        let r = id.report.get();
        assert_eq!(r.se_requests, 1);
        assert!(r.stop.is_none() && !r.open_failed);
    }

    #[test]
    fn hpke_decap_against_live_go_age() {
        // Re-made on every run when the Go age CLI is installed, so the vector is not stale.
        let Some(age_bin) = ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            eprintln!("skipped: no age CLI");
            return;
        };
        let (sk, p33) = test_key();
        let d = crate::testutil::TempDir::new("vec");
        let out = d.path().join("v.age");
        let mut child = std::process::Command::new(age_bin)
            .args(["-r", &crate::bech32::encode("age1tag", &p33), "-o"])
            .arg(&out)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        use std::io::Write;
        child.stdin.take().unwrap().write_all(b"FRESH=1\n").unwrap();
        assert!(child.wait().unwrap().success());
        let id = identity(p33, sk);
        assert_eq!(decrypt_with(&id, &std::fs::read(out).unwrap()).unwrap(), b"FRESH=1\n");
    }

    #[test]
    fn tag_derivation_matches_vector_stanza() {
        let ct = std::fs::read(vector_path()).unwrap();
        let line = ct.split(|&b| b == b'\n').nth(1).unwrap();
        let parts: Vec<&str> = std::str::from_utf8(line).unwrap().split(' ').collect();
        assert_eq!(parts[..2], ["->", "p256tag"]);
        let share = STANDARD_NO_PAD.decode(parts[3]).unwrap();
        let (_, p33) = test_key();
        assert_eq!(STANDARD_NO_PAD.decode(parts[2]).unwrap(), stanza_tag(Kind::TagV1, &share, &p33));
        // a different recipient gets a different tag
        let mut other = p33;
        other[5] ^= 1;
        assert_ne!(STANDARD_NO_PAD.decode(parts[2]).unwrap(), stanza_tag(Kind::TagV1, &share, &other));
    }

    #[test]
    fn wrong_key_is_not_ours_without_se_request() {
        let ct = std::fs::read(vector_path()).unwrap();
        let mut s2 = TEST_SCALAR;
        s2[31] ^= 0x55;
        let sk = p256::SecretKey::from_slice(&s2).unwrap();
        let p33: [u8; 33] = sk.public_key().to_sec1_point(true).as_bytes().try_into().unwrap();
        let id = identity(p33, SoftEcdh(sk));
        assert!(matches!(decrypt_with(&id, &ct), Err(age::DecryptError::NoMatchingKeys)));
        assert_eq!(id.report.get().se_requests, 0);
    }

    #[test]
    fn comment_point_must_match_the_key() {
        let ct = std::fs::read(vector_path()).unwrap();
        let (sk, mut p33) = test_key();
        p33[0] ^= 1; // 02 <-> 03: the other point with the same x
        let id = identity(p33, sk);
        assert!(decrypt_with(&id, &ct).is_err());
        assert!(matches!(id.report.get().stop, Some(Stop::KeyFailure(_))));
    }

    #[test]
    fn ecdh_retries_once_then_falls_back() {
        struct Flaky(SoftEcdh, Cell<u32>, u32);
        impl Ecdh for Flaky {
            fn public_x963(&self) -> Result<[u8; 65], String> {
                self.0.public_x963()
            }
            fn ecdh(&self, p: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, String> {
                self.1.set(self.1.get() + 1);
                if self.1.get() <= self.2 { Err("busy".into()) } else { self.0.ecdh(p) }
            }
        }
        let ct = std::fs::read(vector_path()).unwrap();
        for (failures, ok) in [(1u32, true), (2, false)] {
            let (sk, p33) = test_key();
            let cell = std::cell::RefCell::new(Some(Flaky(sk, Cell::new(0), failures)));
            let mut id = SeIdentity::new(
                p33,
                Box::new(move || Ok(Box::new(cell.borrow_mut().take().unwrap()) as Box<dyn Ecdh>)),
            );
            id.retry_pause = std::time::Duration::from_millis(1);
            let r = decrypt_with(&id, &ct);
            assert_eq!(r.is_ok(), ok);
            assert_eq!(matches!(id.report.get().stop, Some(Stop::KeyFailure(_))), !ok);
            assert_eq!(id.report.get().se_requests, 2);
        }
    }

    /// The first stanza of a fixture file.
    fn vector_stanza(file: &str) -> Stanza {
        let ct = std::fs::read(vector_path().with_file_name(file)).unwrap();
        let lines: Vec<&[u8]> = ct.split(|&b| b == b'\n').collect();
        let parts: Vec<&str> = std::str::from_utf8(lines[1]).unwrap().split(' ').collect();
        Stanza {
            tag: parts[1].into(),
            args: parts[2..].iter().map(|s| s.to_string()).collect(),
            body: STANDARD_NO_PAD.decode(lines[2]).unwrap(),
        }
    }

    /// The p256tagv2 tag example of C2SP pull request 402 (also in the age crate 0.13.0
    /// tests). The published spec's p256tag example does not say which recipient it is
    /// for, so v1 is pinned by the Go age 1.3.2 files instead.
    #[test]
    fn c2sp_tag_v2_example() {
        let (_, data) = crate::bech32::decode("age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e").unwrap();
        let p33: [u8; 33] = data.try_into().unwrap();
        let d = |s: &str| STANDARD_NO_PAD.decode(s).unwrap();
        let v2 = d("BAoYvFAw3baxRfVmEsGXFQQDTWXQm+AoP36r8PPxWojy6MfRmVhDt8bnCCD7sq28S8RPaMzeILpNFwUHtjFygSo");
        assert_eq!(STANDARD_NO_PAD.encode(stanza_tag(Kind::TagV2, &v2, &p33)), "idJmVA");
        assert_ne!(stanza_tag(Kind::TagV1, &v2, &p33), stanza_tag(Kind::TagV2, &v2, &p33));
    }

    /// anyone who knows the public key can write a header
    /// with any number of stanzas that carry the right tag and a valid point. Each one
    /// used to cost a Secure Enclave key exchange on every read, forever (such a file is
    /// never cached). Now at most `MAX_STANZAS_FOR_US` are tried per file, and the answer
    /// for a file where none opens is what it was: not ours, not cached.
    #[test]
    fn stanzas_with_our_tag_cost_a_bounded_number_of_key_exchanges() {
        let (sk, p33) = test_key();
        let x963 = sk.public_x963().unwrap();
        let planted = |name: &str, kind: Kind| {
            let share: &[u8] = if kind == Kind::Piv { &p33 } else { &x963 };
            Stanza {
                tag: name.into(),
                args: vec![STANDARD_NO_PAD.encode(stanza_tag(kind, share, &p33)), STANDARD_NO_PAD.encode(share)],
                body: vec![0u8; 32],
            }
        };
        let tried = |stanzas: &[Stanza]| {
            let (sk, _) = test_key();
            let id = identity(p33, sk);
            let opened = match age::Identity::unwrap_stanzas(&id, stanzas) {
                None => false,
                Some(r) => r.is_ok(),
            };
            let r = id.report.get();
            assert!(r.stop.is_none(), "{:?}", r.stop);
            (opened, r.se_requests as usize, r.open_failed)
        };
        for (name, kind) in [("p256tag", Kind::TagV1), ("p256tagv2", Kind::TagV2), ("piv-p256", Kind::Piv)] {
            for n in [1, MAX_STANZAS_FOR_US, MAX_STANZAS_FOR_US + 1, 100, 1000] {
                let stanzas: Vec<Stanza> = (0..n).map(|_| planted(name, kind)).collect();
                assert_eq!(tried(&stanzas), (false, n.min(MAX_STANZAS_FOR_US), true), "{name} x {n}");
            }
        }
        // Stanzas for other keys do not count: 1000 of them next to ours still read.
        let real = || vector_stanza("p256tag-go-age-1.3.2.age");
        let mut stanzas: Vec<Stanza> = (0..1000)
            .map(|_| {
                let mut s = planted("p256tagv2", Kind::TagV2);
                s.args[0] = STANDARD_NO_PAD.encode([9u8, 9, 9, 9]);
                s
            })
            .collect();
        stanzas.extend((1..MAX_STANZAS_FOR_US).map(|_| planted("p256tag", Kind::TagV1)));
        stanzas.push(real());
        assert_eq!(tried(&stanzas), (true, MAX_STANZAS_FOR_US, true));
        // An honest file to the same recipient several times (age writes one stanza per
        // mention, and every one opens): read, whatever the count.
        for n in [2, MAX_STANZAS_FOR_US + 1, 50] {
            let stanzas: Vec<Stanza> = (0..n).map(|_| real()).collect();
            assert_eq!(tried(&stanzas), (true, n.min(MAX_STANZAS_FOR_US), false), "honest x {n}");
        }
        // Ceiling, stated in the code: our stanza after the limit is not reached.
        let mut late: Vec<Stanza> = (0..MAX_STANZAS_FOR_US).map(|_| planted("p256tag", Kind::TagV1)).collect();
        late.push(real());
        assert_eq!(tried(&late), (false, MAX_STANZAS_FOR_US, true));
    }

    /// A stanza whose tag is right for us (anyone who knows the public key can make one)
    /// but whose share is not a usable point: skipped like the plugin does, with no
    /// Secure Enclave request and no key failure.
    #[test]
    fn matching_tag_with_an_unusable_share_costs_no_key_operation() {
        let (sk, p33) = test_key();
        let x963 = sk.public_x963().unwrap();
        let mut off_curve = x963;
        off_curve[64] ^= 1;
        let mut hybrid = x963;
        hybrid[0] = 6;
        let mut bad_x = [0xffu8; 33];
        bad_x[0] = 3;
        let cases: [(&str, Kind, &[u8]); 5] = [
            ("p256tag", Kind::TagV1, &off_curve),
            ("p256tagv2", Kind::TagV2, &off_curve),
            ("p256tag", Kind::TagV1, &hybrid),
            ("p256tagv2", Kind::TagV2, &hybrid),
            ("piv-p256", Kind::Piv, &bad_x),
        ];
        for (name, kind, share) in cases {
            let id = identity(p33, SoftEcdh(p256::SecretKey::from_slice(&TEST_SCALAR).unwrap()));
            let s = Stanza {
                tag: name.into(),
                args: vec![STANDARD_NO_PAD.encode(stanza_tag(kind, share, &p33)), STANDARD_NO_PAD.encode(share)],
                body: vec![0; 32],
            };
            assert!(age::Identity::unwrap_stanzas(&id, &[s]).is_none(), "{name}");
            let r = id.report.get();
            assert_eq!((r.se_requests, r.open_failed, r.stop), (0, true, None), "{name}");
        }
    }

    /// A malformed stanza of a recognized type stops the file before any key operation,
    /// even next to a valid stanza for us (the plugin answers with an error for the file).
    #[test]
    fn malformed_recognized_stanza_stops_the_file() {
        let t4 = STANDARD_NO_PAD.encode([1u8; 4]);
        let s65 = STANDARD_NO_PAD.encode([4u8; 65]);
        for bad in [st("mlkem768p256tagv2", &[&t4, &s65], 32), st("piv-p256", &[&t4], 32), st("p256tag", &[&t4, &s65], 16)] {
            let (sk, p33) = test_key();
            let id = identity(p33, sk);
            let r = age::Identity::unwrap_stanzas(&id, &[vector_stanza("p256tagv2-go-age-1.4.0.age"), bad]);
            assert!(matches!(r, Some(Err(_))));
            let rep = id.report.get();
            assert!(matches!(rep.stop, Some(Stop::Malformed(_))));
            assert_eq!(rep.se_requests, 0);
        }
    }

    /// Like the plugin, every stanza for us is tried and the last one that opens wins.
    #[test]
    fn last_stanza_that_opens_wins() {
        use age::secrecy::ExposeSecret;
        let files = ["p256tag-go-age-1.3.2.age", "p256tagv2-go-age-1.4.0.age", "piv-p256-age-1.4.0-plugin-0.3.0.age"];
        let key_of = |stanzas: &[Stanza]| {
            let (sk, p33) = test_key();
            let id = identity(p33, sk);
            let fk = age::Identity::unwrap_stanzas(&id, stanzas).unwrap().unwrap();
            (fk.expose_secret().to_vec(), id.report.get().se_requests)
        };
        let alone: Vec<Vec<u8>> = files.iter().map(|f| key_of(&[vector_stanza(f)]).0).collect();
        assert!(alone[0] != alone[1] && alone[1] != alone[2]);
        for (a, b) in [(0, 1), (1, 0), (2, 0), (1, 2)] {
            let (fk, requests) = key_of(&[vector_stanza(files[a]), vector_stanza(files[b])]);
            assert_eq!(fk, alone[b]);
            assert_eq!(requests, 2);
        }
    }

    fn st(tag: &str, args: &[&str], body: usize) -> Stanza {
        Stanza { tag: tag.into(), args: args.iter().map(|s| s.to_string()).collect(), body: vec![0; body] }
    }

    #[test]
    fn stanza_prepass() {
        let t4 = STANDARD_NO_PAD.encode([1u8; 4]);
        let s65 = STANDARD_NO_PAD.encode([4u8; 65]);
        let s33 = STANDARD_NO_PAD.encode([2u8; 33]);
        let s1153 = STANDARD_NO_PAD.encode(vec![4u8; 1153]);
        for tag in ["p256tag", "p256tagv2"] {
            let ok = || st(tag, &[&t4, &s65], 32);
            // every recognized type, well formed, next to types that are none of our business
            assert!(prepass(&[
                ok(),
                st("piv-p256", &[&t4, &s33], 32),
                st("mlkem768p256tag", &[&t4, &s1153], 32),
                st("mlkem768p256tagv2", &[&t4, &s1153], 32),
                st("X25519", &["junk"], 3),
                st("mlkem768x25519", &["junk"], 3),
                st("other", &[], 0),
            ])
            .is_ok());
            let bad = [
                st(tag, &[&t4], 32),
                st(tag, &[&t4, &s65, "x"], 32),
                st(tag, &[&STANDARD_NO_PAD.encode([1u8; 5]), &s65], 32),
                st(tag, &[&format!("{t4}=="), &s65], 32),
                st(tag, &[&t4, &s33], 32),
                st(tag, &[&t4, "!!!"], 32),
                st(tag, &[&t4, &s65], 31),
                st(tag, &[&t4, &s65], 33),
                // non-canonical base64 (non-zero trailing bits): "AAAAAA" is 4 zero bytes, "AAAAAB" is not canonical
                st(tag, &["AAAAAB", &s65], 32),
                st("piv-p256", &[&t4, &s65], 32),
                st("piv-p256", &[&t4, &s33], 31),
                st("mlkem768p256tag", &[&t4, &s65], 32),
                st("mlkem768p256tagv2", &[&t4, &s1153, "x"], 32),
            ];
            for b in bad {
                let what = format!("{:?} {:?}", b.tag, b.args.iter().map(|a| a.len()).collect::<Vec<_>>());
                assert!(prepass(&[ok(), b]).is_err(), "{what}");
            }
        }
    }

    /// The plugin imports a tag share with CryptoKit `x963Representation` (04 only) and a
    /// piv-p256 share with `compressedRepresentation` (02/03 only); anything else, and any
    /// point not on the curve, is skipped there and here.
    #[test]
    fn share_point_accepts_only_what_the_plugin_accepts() {
        let (sk, p33) = test_key();
        let x963 = sk.public_x963().unwrap();
        assert_eq!(share_point(Kind::TagV1, &x963), Some(x963));
        assert_eq!(share_point(Kind::TagV2, &x963), Some(x963));
        assert_eq!(share_point(Kind::Piv, &p33), Some(x963));
        assert_eq!(share_point(Kind::Piv, &x963), None);
        assert_eq!(share_point(Kind::TagV2, &p33), None);
        // hybrid encodings (06/07) of a valid point, the identity, and an off-curve point
        for first in [6u8, 7, 0, 5] {
            let mut h = x963;
            h[0] = first;
            assert_eq!(share_point(Kind::TagV1, &h), None, "{first}");
        }
        let mut off = x963;
        off[64] ^= 1;
        assert_eq!(share_point(Kind::TagV2, &off), None);
        assert_eq!(share_point(Kind::Piv, &[2u8; 33]).is_some(), p256::PublicKey::from_sec1_bytes(&[2u8; 33]).is_ok());
        assert_eq!(share_point(Kind::Piv, &[]), None);
    }

    #[test]
    fn malformed_p256tag_next_to_x25519_needs_no_prepass_without_se_identity() {
        // An X25519-only key file never consults the SE rules: a broken p256tag stanza in
        // the same header is ignored, exactly like Go age without the plugin.
        let id = age::x25519::Identity::generate();
        let ct = crate::testutil::encrypt(&id.to_public(), b"K=v\n");
        // Splice a malformed p256tag stanza in before the MAC line. The MAC then fails,
        // so check only that the X25519 identity is not refused by a pre-pass.
        let text = ct.clone();
        let pos = text.windows(4).position(|w| w == b"\n---").unwrap() + 1;
        let mut spliced = text[..pos].to_vec();
        spliced.extend_from_slice(b"-> p256tag AAAA !!!\nAAAA\n");
        spliced.extend_from_slice(&text[pos..]);
        let hdr = age::Decryptor::new_buffered(&spliced[..]).unwrap();
        let r = hdr.decrypt(std::iter::once(&id as &dyn age::Identity));
        // InvalidMac proves the X25519 stanza unwrapped (the file key was found); no
        // native SE rule fired because there is no SE identity in the list.
        assert!(matches!(r, Err(age::DecryptError::InvalidMac)));
        assert!(decrypt_with(&id, &ct).is_ok());
    }
}
