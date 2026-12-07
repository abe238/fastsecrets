//! The post-quantum chip entry, `mlkem768p256tagv2` (age-plugin-se 0.3.0, the age crate's
//! `tagpq`): which entries carry this Mac's tag, the joining of the two shared secrets, and
//! the opening of the entry. Pure Rust on every Unix target, so its tests run on Linux too.
//! The chip itself (the helper program for the ML-KEM step, Security.framework for the
//! P-256 step) is reached through `chip_macos.rs`, on a Mac only.
//!
//! The formulas, from the plugin's source at v0.3.0 (file and line in the plan's
//! `plugin-facts.md` for W4b):
//!   tag    = HKDF-SHA256-Extract(salt = "age-encryption.org/mlkem768p256tagv2",
//!            ikm = share || SHA-256(ML-KEM public key || P-256 x9.63 point))[0..4]
//!            (Plugin.swift 589-598, 610-615)
//!   joined = SHA3-256(ss_pq || ss_t || share_t || our P-256 x9.63 point || "MLKEM768-P256")
//!            (HPKE.swift 113-138)
//!   then HPKE base mode with the suite HPKE 0x0050 / HKDF-SHA256 / ChaCha20-Poly1305 and
//!   info = the label above, and the open of the 32-byte body (HPKE.swift 26-49).

// `let _ = timing::Guard::enter();` would drop the guard at once, and no test could see it.
#![deny(let_underscore_drop)]

use age_core::format::Stanza;
use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
use hkdf::Hkdf;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::chipkey::RECIPIENT_BYTES;
use crate::p256tag;
use crate::pq::timing;

/// The entry type, as it stands in a header.
pub const ENTRY_TYPE: &str = "mlkem768p256tagv2";
const LABEL: &[u8] = b"age-encryption.org/mlkem768p256tagv2";
const KEM_LABEL: &[u8] = b"MLKEM768-P256";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x50\x00\x01\x00\x03";

/// Bytes of the ML-KEM-768 ciphertext at the start of an entry's share.
pub const CT_PQ: usize = 1088;
/// Bytes of a whole share: the ML-KEM-768 ciphertext, then the P-256 point (x9.63).
pub const SHARE: usize = CT_PQ + 65;

/// The most entries with this Mac's tag tried in one file: the first ones in file order,
/// all in one helper start. The tag is public, so a planted header can carry any number of
/// them; an honest writer makes one per mention of the recipient, and each of those opens.
/// Ceiling, as in 0.6.0: an entry of ours after this many others with our tag is not
/// reached (the plugin would reach it). No writer makes such a file.
pub const MAX_ENTRIES_TRIED: usize = 4;

/// This Mac's 4-byte tag for an entry whose share is `share`. Public data only: the share
/// and the recipient's bytes (the ML-KEM-768 public key, then the P-256 point).
pub fn tag(share: &[u8], recipient: &[u8; RECIPIENT_BYTES]) -> [u8; 4] {
    let rh = crate::util::sha256(recipient);
    let mut ikm = Vec::with_capacity(share.len() + rh.len());
    ikm.extend_from_slice(share);
    ikm.extend_from_slice(&rh);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(LABEL), &ikm);
    prk[..4].try_into().expect("4 of 32 bytes")
}

/// One entry that carries this Mac's tag and whose P-256 share passed
/// `p256tag::share_point`: only such an entry ever reaches the chip.
pub struct Entry {
    /// The ML-KEM-768 ciphertext, for the helper.
    pub ct_pq: Box<[u8; CT_PQ]>,
    /// The P-256 share as `share_point` returned it (04 only, on the curve).
    pub point: [u8; 65],
    /// The wrapped file key and its tag (32 bytes).
    pub body: [u8; 32],
}

/// The entries of this type that carry this Mac's tag and whose share is a usable point, in
/// file order, at most `MAX_ENTRIES_TRIED`. An entry that is malformed (not two arguments,
/// a tag or share that is not canonical base64 of 4 or 1,153 bytes, a body that is not 32
/// bytes) cannot be ours and is passed over. None of this asks the chip.
pub fn entries_for_us(stanzas: &[Stanza], recipient: &[u8; RECIPIENT_BYTES]) -> Vec<Entry> {
    let mut out = Vec::new();
    for s in stanzas.iter().filter(|s| s.tag == ENTRY_TYPE) {
        if out.len() == MAX_ENTRIES_TRIED {
            break;
        }
        let [t, sh] = s.args.as_slice() else { continue };
        let (Ok(t), Ok(share)) = (B64.decode(t), B64.decode(sh)) else { continue };
        if t.len() != 4 || share.len() != SHARE || s.body.len() != 32 || t[..] != tag(&share, recipient) {
            continue;
        }
        // The gate before the chip: se_macos.rs `ecdh` would also take the hybrid (06/07)
        // encodings, so only a point `share_point` took may ever reach it.
        let Some(point) = p256tag::share_point(&share[CT_PQ..]) else { continue };
        let mut ct_pq = Box::new([0u8; CT_PQ]);
        ct_pq.copy_from_slice(&share[..CT_PQ]);
        out.push(Entry { ct_pq, point, body: s.body[..].try_into().expect("32 bytes") });
    }
    out
}

/// The joining step: one shared secret from the ML-KEM-768 one (`ss_pq`, from the helper)
/// and the P-256 one (`ss_t`, the x-coordinate from the chip's key exchange), bound to the
/// entry's P-256 share and our own P-256 point.
pub fn join(ss_pq: &[u8; 32], ss_t: &[u8; 32], share_t: &[u8; 65], ours_x963: &[u8; 65]) -> Zeroizing<[u8; 32]> {
    let _timing = timing::Guard::enter();
    let mut h = Sha3_256::new();
    h.update(ss_pq);
    h.update(ss_t);
    h.update(share_t);
    h.update(ours_x963);
    h.update(KEM_LABEL);
    let mut out = Zeroizing::new([0u8; 32]);
    h.finalize_into((&mut *out).into());
    out
}

/// HPKE base mode on the joined secret, then the open of the entry's body: the file key,
/// or None when it does not open.
pub fn open_entry(joined: &[u8; 32], body: &[u8]) -> Option<Zeroizing<[u8; 16]>> {
    let _timing = timing::Guard::enter();
    let psk_id_hash = p256tag::labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"");
    let info_hash = p256tag::labeled_extract(HPKE_SUITE, b"", b"info_hash", LABEL);
    let mut ks = Vec::with_capacity(65);
    ks.push(0u8);
    ks.extend_from_slice(&psk_id_hash[..]);
    ks.extend_from_slice(&info_hash[..]);
    let secret = p256tag::labeled_extract(HPKE_SUITE, joined, b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    p256tag::labeled_expand(HPKE_SUITE, &secret, b"key", &ks, &mut key[..]);
    p256tag::labeled_expand(HPKE_SUITE, &secret, b"base_nonce", &ks, &mut nonce);
    p256tag::open_body(&key, &nonce, body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bech32;
    use crate::chipkey::{MLKEM_PUBLIC, RECIPIENT_BYTES};
    use crate::p256tag::Ecdh;
    use hkdf::hmac::{Hmac, Mac};

    pub(crate) fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)).unwrap()
    }

    fn hex32(s: &str) -> [u8; 32] {
        crate::util::unhex(s.trim().as_bytes()).unwrap().try_into().unwrap()
    }

    /// `key=value` lines of a vectors file (`#` comments skipped).
    pub(crate) fn vectors(name: &str) -> Vec<(String, String)> {
        String::from_utf8(fixture(name))
            .unwrap()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                let (k, v) = l.split_once('=').unwrap();
                (k.trim().to_string(), v.trim().to_string())
            })
            .collect()
    }

    pub(crate) fn get<'a>(v: &'a [(String, String)], k: &str) -> &'a str {
        &v.iter().find(|(kk, _)| kk == k).unwrap_or_else(|| panic!("no {k} in the vectors")).1
    }

    pub(crate) fn recipient_of(r: &str) -> Box<[u8; RECIPIENT_BYTES]> {
        let (hrp, d) = bech32::decode(r).unwrap();
        assert_eq!(hrp, "age1tagpq");
        Box::new(d.try_into().unwrap())
    }

    /// The header of a binary age file, as the age crate would hand its entries to an
    /// identity, plus the bytes the MAC covers and the MAC.
    pub(crate) fn header(file: &[u8]) -> (Vec<Stanza>, Vec<u8>, Vec<u8>) {
        let mac_at = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
        let text = std::str::from_utf8(&file[..mac_at]).unwrap();
        let mut stanzas: Vec<Stanza> = Vec::new();
        for line in text.lines().skip(1) {
            if let Some(rest) = line.strip_prefix("-> ") {
                let mut parts = rest.split(' ');
                let tag = parts.next().unwrap().to_string();
                stanzas.push(Stanza { tag, args: parts.map(str::to_string).collect(), body: Vec::new() });
            } else {
                stanzas.last_mut().unwrap().body.extend(B64.decode(line).unwrap());
            }
        }
        let end = mac_at + file[mac_at..].iter().position(|&b| b == b'\n').unwrap();
        (stanzas, file[..mac_at + 3].to_vec(), B64.decode(&file[mac_at + 4..end]).unwrap())
    }

    pub(crate) fn mac_ok(file_key: &[u8], covered: &[u8], mac: &[u8]) -> bool {
        let mut mk = [0u8; 32];
        Hkdf::<Sha256>::new(None, file_key).expand(b"header", &mut mk).unwrap();
        let mut m = <Hmac<Sha256> as hkdf::hmac::KeyInit>::new_from_slice(&mk).unwrap();
        m.update(covered);
        m.finalize().into_bytes()[..] == mac[..]
    }

    /// The published tag vector for this entry type: c2sp.org/age as updated by
    /// C2SP/C2SP pull request 402, the same one the age crate 0.13.0
    /// (`tagpq::tests::c2sp_tag_v2_vector`) and age-plugin-se 0.3.0
    /// (`testRecipientMLKEM768P256TagV2`) check.
    #[test]
    fn tag_matches_the_c2sp_vector() {
        let v = vectors("chip-vectors/c2sp-tag.txt");
        let r = recipient_of(get(&v, "recipient"));
        let enc = B64.decode(get(&v, "enc")).unwrap();
        assert_eq!(enc.len(), SHARE);
        assert_eq!(B64.encode(tag(&enc, &r)), get(&v, "tag"));
        // Any changed byte of the share or of the recipient gives another tag.
        let mut e2 = enc.clone();
        e2[SHARE - 1] ^= 1;
        assert_ne!(tag(&e2, &r), tag(&enc, &r));
        let mut r2 = r.clone();
        r2[0] ^= 1;
        assert_ne!(tag(&enc, &r2), tag(&enc, &r));
    }

    /// One vector, read whole: the tag, the gate, the joining and the opening, against a
    /// file whose own MAC must verify under the file key that comes out.
    fn check_vector(file: &[u8], recipient: &str, ss_pq: [u8; 32], ss_t: [u8; 32]) -> Zeroizing<[u8; 16]> {
        let r = recipient_of(recipient);
        let (stanzas, covered, mac) = header(file);
        let ours = entries_for_us(&stanzas, &r);
        assert_eq!(ours.len(), 1, "one entry carries the tag");
        let e = &ours[0];
        let mut x963 = [0u8; 65];
        x963.copy_from_slice(&r[MLKEM_PUBLIC..]);
        let joined = join(&ss_pq, &ss_t, &e.point, &x963);
        let fk = open_entry(&joined, &e.body).expect("the entry opens");
        assert!(mac_ok(&fk[..], &covered, &mac), "the header MAC verifies under the file key");
        // A changed secret, share, public half or label opens nothing. Each change flips
        // one bit, so it can never be a no-op.
        let flip = |mut a: [u8; 32]| {
            a[7] ^= 1;
            a
        };
        assert!(open_entry(&join(&flip(ss_pq), &ss_t, &e.point, &x963), &e.body).is_none(), "changed ML-KEM secret");
        assert!(open_entry(&join(&ss_pq, &flip(ss_t), &e.point, &x963), &e.body).is_none(), "changed P-256 secret");
        let mut p2 = e.point;
        p2[20] ^= 1;
        assert!(open_entry(&join(&ss_pq, &ss_t, &p2, &x963), &e.body).is_none(), "changed share");
        let mut x2 = x963;
        x2[20] ^= 1;
        assert!(open_entry(&join(&ss_pq, &ss_t, &e.point, &x2), &e.body).is_none(), "changed public half");
        let mut j2 = Sha3_256::new();
        for part in [&ss_pq[..], &ss_t[..], &e.point[..], &x963[..], b"MLKEM768-P256-"] {
            j2.update(part);
        }
        let j2: [u8; 32] = j2.finalize().into();
        assert!(open_entry(&j2, &e.body).is_none(), "changed KEM label");
        let mut b2 = e.body;
        b2[0] ^= 1;
        assert!(open_entry(&joined, &b2).is_none(), "changed body");
        fk
    }

    /// The vectors whose secrets came from tools other than the joining step (T19):
    /// - a file that stock age 1.4.0 (Go) wrote to a made-up software key pair, with the
    ///   two secrets computed by Apple CryptoKit (`MLKEM768.PrivateKey.decapsulate`,
    ///   `P256.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement`);
    /// - the entry of age-plugin-se 0.3.0's own test `testRecipientStanza_MLKEM768P256TagV2`
    ///   ("Stanza generated by age 1.4.0"), whose expected file key is the plugin's, with
    ///   the secrets computed by CryptoKit from the plugin's dummy test keys.
    /// tests/fixtures/chip-vectors/make.sh made both; the keys are test data that protect
    /// nothing. The P-256 secret is also recomputed here with the `p256` crate.
    #[test]
    fn independent_vectors_open() {
        let v = vectors("chip-vectors/go-age-1.4.0.txt");
        let file = fixture("chip-vectors/mlkem768p256tagv2-go-age-1.4.0.age");
        let ss_t = hex32(get(&v, "ss_t"));
        let scalar = hex32(get(&v, "p256_scalar"));
        let soft = p256tag::SoftEcdh(p256::SecretKey::from_slice(&scalar).unwrap());
        let r = recipient_of(get(&v, "recipient"));
        assert!(soft.public_x963().unwrap()[..] == r[MLKEM_PUBLIC..], "the scalar is the recipient's P-256 half");
        let (stanzas, _, _) = header(&file);
        let e = &entries_for_us(&stanzas, &r)[0];
        assert!(soft.ecdh(&e.point).unwrap()[..] == ss_t[..], "CryptoKit and the p256 crate agree on the P-256 secret");
        let fk = check_vector(&file, get(&v, "recipient"), hex32(get(&v, "ss_pq")), ss_t);
        let plain = fixture("vector.plain");
        assert!(!plain.is_empty() && fk.len() == 16);

        let v = vectors("chip-vectors/plugin-0.3.0-test.txt");
        let r = recipient_of(get(&v, "recipient"));
        let stanza = Stanza {
            tag: ENTRY_TYPE.into(),
            args: vec![get(&v, "tag").into(), get(&v, "share").into()],
            body: B64.decode(get(&v, "body")).unwrap(),
        };
        let ours = entries_for_us(&[stanza], &r);
        assert_eq!(ours.len(), 1);
        let mut x963 = [0u8; 65];
        x963.copy_from_slice(&r[MLKEM_PUBLIC..]);
        let joined = join(&hex32(get(&v, "ss_pq")), &hex32(get(&v, "ss_t")), &ours[0].point, &x963);
        let fk = open_entry(&joined, &ours[0].body).expect("the plugin's own entry opens");
        // Not assert_eq: a failure must not print a file key.
        assert!(B64.encode(&fk[..]) == get(&v, "file_key"), "the plugin's expected file key");
    }

    /// `Stanza` is not `Clone`.
    fn dup(s: &Stanza) -> Stanza {
        Stanza { tag: s.tag.clone(), args: s.args.clone(), body: s.body.clone() }
    }

    /// The gate: only entries with our tag and a share `share_point` takes are kept, at
    /// most four, in file order. A share in the hybrid encoding of a valid point carries
    /// our tag (the tag is computed over those very bytes) and is still passed over.
    #[test]
    fn the_gate_before_the_chip() {
        let v = vectors("chip-vectors/go-age-1.4.0.txt");
        let file = fixture("chip-vectors/mlkem768p256tagv2-go-age-1.4.0.age");
        let r = recipient_of(get(&v, "recipient"));
        let (stanzas, _, _) = header(&file);
        let real = dup(stanzas.iter().find(|s| s.tag == ENTRY_TYPE).unwrap());
        let share = B64.decode(&real.args[1]).unwrap();
        // The same share with its point in the hybrid (06/07) encoding, tagged for us.
        let mut hybrid = share.clone();
        hybrid[CT_PQ] = 6 | (share[SHARE - 1] & 1);
        let planted_hybrid = Stanza { tag: ENTRY_TYPE.into(), args: vec![B64.encode(tag(&hybrid, &r)), B64.encode(&hybrid)], body: real.body.clone() };
        assert_eq!(B64.decode(&planted_hybrid.args[0]).unwrap(), tag(&hybrid, &r), "the planted entry carries our tag");
        assert!(entries_for_us(&[dup(&planted_hybrid)], &r).is_empty());
        // Malformed entries with our type: passed over.
        let mut three_args = dup(&real);
        three_args.args.push("x".into());
        let mut short_body = dup(&real);
        short_body.body.pop();
        let mut not_ours = dup(&real);
        let mut t = B64.decode(&real.args[0]).unwrap();
        t[0] ^= 1;
        not_ours.args[0] = B64.encode(&t);
        let mut other_type = dup(&real);
        other_type.tag = "mlkem768p256tag".into();
        for s in [&three_args, &short_body, &not_ours, &other_type] {
            assert!(entries_for_us(&[dup(s)], &r).is_empty());
        }
        // Four kept of five, the first ones; passed-over entries do not count.
        let mut many = vec![dup(&planted_hybrid), dup(&not_ours)];
        for i in 0..5u8 {
            let mut s = dup(&real);
            s.body[0] ^= i;
            many.push(s);
        }
        let kept = entries_for_us(&many, &r);
        assert_eq!(kept.len(), MAX_ENTRIES_TRIED);
        for (i, e) in kept.iter().enumerate() {
            assert_eq!(e.body[0], real.body[0] ^ i as u8);
        }
    }

    /// Each function that handles a secret takes the timing guard.
    #[test]
    fn secret_functions_take_the_timing_guard() {
        use crate::pq::timing::entered;
        let n = entered();
        let j = join(&[1u8; 32], &[2u8; 32], &[4u8; 65], &[4u8; 65]);
        assert_eq!(entered(), n + 1, "join");
        let n = entered();
        assert!(open_entry(&j, &[0u8; 32]).is_none());
        // Its own guard, then one for each step it calls (three extracts, two expands,
        // one open).
        assert_eq!(entered(), n + 1 + 6, "open_entry");
    }
}
