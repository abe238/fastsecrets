//! Known-answer, rejection and mutation tests against files written by the real Go age
//! CLIs (1.3.2 and 1.4.0, with age-plugin-se 0.2.1 and 0.3.0). The files live in
//! tests/fixtures and were made by tests-sh/make-vectors.sh; every one holds the same dummy
//! plaintext. The Secure Enclave is replaced by a software P-256 key (the fixed test
//! scalar), so the whole unwrap runs on any platform.

use std::ffi::OsStr;
use std::path::PathBuf;

use zeroize::Zeroizing;

use crate::decrypt::{Decrypter, Outcome, ScopeResult};
use crate::keyfile::{Ident, KeyFile, SeKey};
use crate::p256tag::{tests as pt, Ecdh, Loader, SoftEcdh};

const PLAIN: &[u8] = pt::VECTOR_PLAIN;

fn fixture(name: &str) -> Vec<u8> {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests/fixtures", name].iter().collect();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Which identities read a file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    /// The software stand-in for a classic Secure Enclave key.
    Se,
    X25519,
    Pq,
    /// Secure Enclave line first, then X25519, in one identity file.
    SeAndX25519,
    /// Another Secure Enclave key (wrong recipient).
    OtherSe,
}

fn soft(scalar: [u8; 32]) -> p256::SecretKey {
    p256::SecretKey::from_slice(&scalar).unwrap()
}

fn other_scalar() -> [u8; 32] {
    let mut s = pt::TEST_SCALAR;
    s[31] ^= 0x55;
    s
}

fn x25519() -> Ident {
    match crate::keyfile::parse(&fixture("x25519-test.identity")).order.pop() {
        Some(i @ Ident::X25519(_)) => i,
        _ => panic!("x25519-test.identity"),
    }
}

fn keyfile(key: Key) -> (KeyFile, Option<[u8; 32]>) {
    let se = |scalar: [u8; 32], mut order: Vec<Ident>| {
        let pub33 = crate::p256tag::compress(&SoftEcdh(soft(scalar)).public_x963().unwrap()).unwrap();
        order.insert(0, Ident::Se);
        let kf = KeyFile { order, se: Some(SeKey { handle: Zeroizing::new(vec![]), pub33 }), unsupported: None };
        (kf, Some(scalar))
    };
    match key {
        Key::Se => se(pt::TEST_SCALAR, vec![]),
        Key::OtherSe => se(other_scalar(), vec![]),
        Key::SeAndX25519 => se(pt::TEST_SCALAR, vec![x25519()]),
        Key::X25519 => (KeyFile { order: vec![x25519()], se: None, unsupported: None }, None),
        Key::Pq => {
            let kf = crate::keyfile::parse(&fixture("pq-test.identity"));
            assert!(kf.unsupported.is_none() && matches!(kf.order[..], [Ident::Pq(_)]));
            (kf, None)
        }
    }
}

/// Decrypts `ct` with the identities of `key`, with no SECRETS_FAST_AGE.
fn read(key: Key, ct: &[u8]) -> ScopeResult {
    let (kf, scalar) = keyfile(key);
    let loader = scalar.map(|s| -> Loader<'static> { Box::new(move || Ok(Box::new(SoftEcdh(soft(s))) as _)) });
    let r = Decrypter::new(&kf, OsStr::new("/nonexistent"), loader, None).decrypt(ct);
    r
}

fn is_plain(r: &ScopeResult) -> bool {
    matches!(&r.outcome, Outcome::Plain(p) if &p[..] == PLAIN)
}

/// (file, the identities that must read it, the stanza types the writer produced)
const VECTORS: &[(&str, &[Key], &str)] = &[
    ("p256tag-go-age-1.3.2.age", &[Key::Se, Key::SeAndX25519], "p256tag"),
    ("p256tagv2-go-age-1.4.0.age", &[Key::Se, Key::SeAndX25519], "p256tagv2"),
    ("piv-p256-age-1.3.2-plugin-0.2.1.age", &[Key::Se, Key::SeAndX25519], "piv-p256"),
    ("piv-p256-age-1.4.0-plugin-0.3.0.age", &[Key::Se, Key::SeAndX25519], "piv-p256"),
    ("x25519-go-age-1.3.2.age", &[Key::X25519, Key::SeAndX25519], "X25519"),
    ("x25519-go-age-1.4.0.age", &[Key::X25519, Key::SeAndX25519], "X25519"),
    ("pq-go-age-1.3.2.age", &[Key::Pq], "mlkem768x25519"),
    ("pq-go-age-1.4.0.age", &[Key::Pq], "mlkem768x25519"),
    ("p256tag-x25519-go-age-1.3.2.age", &[Key::Se, Key::X25519, Key::SeAndX25519], "p256tag+X25519"),
    ("p256tagv2-x25519-go-age-1.4.0.age", &[Key::Se, Key::X25519, Key::SeAndX25519], "p256tagv2+X25519"),
];
const ARMORED: &str = "p256tagv2-armored-go-age-1.4.0.age";
const ALL_KEYS: &[Key] = &[Key::Se, Key::X25519, Key::Pq, Key::SeAndX25519, Key::OtherSe];

fn stanza_types(ct: &[u8]) -> String {
    let mut out = Vec::new();
    for line in ct.split(|&b| b == b'\n') {
        if line.starts_with(b"---") {
            break;
        }
        if let Some(rest) = line.strip_prefix(b"-> ") {
            out.push(String::from_utf8_lossy(rest.split(|&b| b == b' ').next().unwrap()).into_owned());
        }
    }
    out.join("+")
}

#[test]
fn known_answers_from_both_go_age_versions() {
    for (file, readers, types) in VECTORS {
        let ct = fixture(file);
        assert_eq!(&stanza_types(&ct), types, "{file}: what the writer produced");
        for key in ALL_KEYS {
            let r = read(*key, &ct);
            if readers.contains(key) {
                assert!(is_plain(&r), "{file} with {key:?}");
                assert!(r.clean && r.undecided.is_none() && !r.delegated, "{file} with {key:?}");
            } else {
                // wrong recipient: definitively not ours, nothing printed
                assert!(matches!(r.outcome, Outcome::NotOurs), "{file} with {key:?}");
                assert!(r.clean, "{file} with {key:?}");
            }
        }
    }
    // an armored file reads like the binary one, as with `age -d`
    assert!(is_plain(&read(Key::Se, &fixture(ARMORED))));
    assert!(matches!(read(Key::OtherSe, &fixture(ARMORED)).outcome, Outcome::NotOurs));
}

/// The age crate's own tag recipient (it writes p256tagv2) against the hand-written
/// unwrap, with a fresh ephemeral key on every run and a payload of several chunks.
#[test]
fn files_written_by_the_age_crate_tag_recipient() {
    use std::io::Write;
    let recipient: age::tag::Recipient =
        String::from_utf8(fixture("p256tag-go-age-1.3.2.recipient")).unwrap().trim().parse().unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let enc = age::Encryptor::with_recipients(std::iter::once(&recipient as _)).unwrap();
    let mut ct = Vec::new();
    let mut w = enc.wrap_output(&mut ct).unwrap();
    w.write_all(&big).unwrap();
    w.finish().unwrap();
    // (the crate may add a random "grease" stanza after it)
    assert!(stanza_types(&ct).split('+').next() == Some("p256tagv2"));
    assert!(matches!(&read(Key::Se, &ct).outcome, Outcome::Plain(p) if p[..] == big[..]));
    assert!(matches!(read(Key::OtherSe, &ct).outcome, Outcome::NotOurs));
    // every truncation point class of a multi-chunk payload: nothing comes out
    let hdr = ct.windows(5).position(|w| w == b"\n--- ").unwrap();
    let payload = hdr + 1 + ct[hdr + 1..].iter().position(|&b| b == b'\n').unwrap() + 1;
    for cut in [payload, payload + 15, payload + 16, payload + 17, payload + 16 + 65536, payload + 16 + 65536 + 16, ct.len() - 16, ct.len() - 1] {
        let r = read(Key::Se, &ct[..cut]);
        assert!(matches!(r.outcome, Outcome::Unreadable), "cut at {cut} of {}", ct.len());
        assert!(!r.clean);
    }
    let mut longer = ct.clone();
    longer.push(0);
    assert!(matches!(read(Key::Se, &longer).outcome, Outcome::Unreadable));
}

/// The two tag versions are separate: relabeling a stanza never opens it.
#[test]
fn v1_and_v2_stanzas_are_not_interchangeable() {
    for (file, from, to) in [
        ("p256tag-go-age-1.3.2.age", &b"-> p256tag "[..], &b"-> p256tagv2 "[..]),
        ("p256tagv2-go-age-1.4.0.age", b"-> p256tagv2 ", b"-> p256tag "),
    ] {
        let ct = fixture(file);
        assert!(ct[22..].starts_with(from), "{file}");
        let relabeled = [&ct[..22], to, &ct[22 + from.len()..]].concat();
        let r = read(Key::Se, &relabeled);
        assert!(matches!(r.outcome, Outcome::NotOurs), "{file}");
    }
}

/// Splits a binary age file into header lines and the rest (from the `---` line on).
fn split_header(ct: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let end = ct.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
    (ct[..end].split(|&b| b == b'\n').filter(|l| !l.is_empty()).map(|l| l.to_vec()).collect(), ct[end..].to_vec())
}

fn join(lines: &[Vec<u8>], rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    out.extend_from_slice(rest);
    out
}

/// Malformed stanzas in otherwise real files: wrong argument count, non-canonical or
/// wrong-size tag and share, wrong body size, a stanza line cut short.
#[test]
fn malformed_stanzas_are_rejected() {
    for file in ["p256tag-go-age-1.3.2.age", "p256tagv2-go-age-1.4.0.age", "piv-p256-age-1.4.0-plugin-0.3.0.age"] {
        let (lines, rest) = split_header(&fixture(file));
        let stanza: Vec<Vec<u8>> = lines[1].split(|&b| b == b' ').map(|p| p.to_vec()).collect();
        assert_eq!(stanza.len(), 4, "{file}");
        let edit = |f: &dyn Fn(&mut Vec<Vec<u8>>, &mut Vec<u8>)| {
            let (mut st, mut body) = (stanza.clone(), lines[2].clone());
            f(&mut st, &mut body);
            let mut l = lines.clone();
            l[1] = st.join(&b' ');
            l[2] = body;
            join(&l, &rest)
        };
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("share removed", edit(&|s, _| { s.pop(); })),
            ("extra argument", edit(&|s, _| s.push(b"AAAA".to_vec()))),
            ("tag of 3 bytes", edit(&|s, _| s[2] = b"AAAA".to_vec())),
            ("tag of 5 bytes", edit(&|s, _| s[2] = b"AAAAAAA".to_vec())),
            ("tag not canonical base64", edit(&|s, _| s[2] = b"AAAAAB".to_vec())),
            ("tag padded", edit(&|s, _| s[2].extend_from_slice(b"=="))),
            ("share 3 bytes short", edit(&|s, _| { let n = s[3].len(); s[3].truncate(n - 4); })),
            ("share 3 bytes long", edit(&|s, _| s[3].extend_from_slice(b"AAAA"))),
            ("share not base64", edit(&|s, _| s[3][5] = b'!')),
            ("body 3 bytes short", edit(&|_, b| { let n = b.len(); b.truncate(n - 4); })),
            ("body 3 bytes long", edit(&|_, b| b.extend_from_slice(b"AAAA"))),
            ("body emptied", edit(&|_, b| b.clear())),
            ("stanza type in upper case", edit(&|s, _| s[1].make_ascii_uppercase())),
            ("share swapped with the tag", edit(&|s, _| s.swap(2, 3))),
        ];
        for (what, ct) in cases {
            for key in [Key::Se, Key::SeAndX25519] {
                let r = read(key, &ct);
                assert!(!matches!(r.outcome, Outcome::Plain(_) | Outcome::Refused(_)), "{file}: {what} with {key:?}");
            }
        }
    }
}

/// Every single-byte change anywhere in the header (stanza, MAC line, version line) and
/// in the payload nonce and first bytes is rejected, for every vector and every key.
#[test]
fn altered_headers_and_payloads_are_rejected() {
    for (file, readers, _) in VECTORS {
        let ct = fixture(file);
        // The post-quantum header is 1.5 kB: step through it; the others byte by byte.
        let step = if ct.len() > 1000 { 7 } else { 1 };
        for key in *readers {
            for i in (0..ct.len()).step_by(step) {
                for flip in [0x01u8, 0x80] {
                    let mut m = ct.clone();
                    m[i] ^= flip;
                    let r = read(*key, &m);
                    assert!(!matches!(r.outcome, Outcome::Plain(_)), "{file} with {key:?}: byte {i} ^ {flip:#x} still decrypts");
                }
            }
            // truncated at every length, and extended
            for cut in (0..ct.len()).step_by(step) {
                assert!(!matches!(read(*key, &ct[..cut]).outcome, Outcome::Plain(_)), "{file} with {key:?}: cut at {cut}");
            }
            let longer = [&ct[..], b"\n"].concat();
            assert!(!matches!(read(*key, &longer).outcome, Outcome::Plain(_)), "{file} with {key:?}: extended");
        }
    }
}

/// xorshift64*: a fixed seed, so a failure reproduces.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// Random mutations of valid files (bit flips, deleted, inserted and overwritten bytes,
/// cuts, a duplicated or dropped line, a splice from another vector) for a bounded number
/// of rounds. Asserts: no panic; a changed binary file never decrypts; and whatever does
/// decrypt (mutations that cancelled out, harmless armor whitespace) is exactly the
/// original plaintext. Never other bytes, never a part of them.
/// SECRETS_FAST_FUZZ_ITERS raises the round count.
#[test]
fn random_mutations_never_yield_other_plaintext() {
    let iters: usize = std::env::var("SECRETS_FAST_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(4000);
    let mut files: Vec<(Vec<u8>, &[Key])> = VECTORS.iter().map(|(f, k, _)| (fixture(f), *k)).collect();
    files.push((fixture(ARMORED), &[Key::Se]));
    let mut rng = Rng(0x5EC2_E75F_A57F_0002);
    let (mut rejected, mut unchanged) = (0usize, 0usize);
    for round in 0..iters {
        let (orig, keys) = &files[rng.below(files.len())];
        let mut m = orig.clone();
        for _ in 0..1 + rng.below(3) {
            if m.is_empty() {
                break;
            }
            let i = rng.below(m.len());
            match rng.below(8) {
                0 => m[i] ^= 1 << rng.below(8),
                1 => { m.remove(i); }
                2 => m.insert(i, rng.next() as u8),
                3 => m[i] = rng.next() as u8,
                4 => m.truncate(i),
                5 => {
                    // duplicate the line holding byte i
                    let s = m[..i].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
                    let e = m[i..].iter().position(|&b| b == b'\n').map_or(m.len(), |p| i + p + 1);
                    let line = m[s..e].to_vec();
                    m.splice(s..s, line);
                }
                6 => {
                    // drop the line holding byte i
                    let s = m[..i].iter().rposition(|&b| b == b'\n').map_or(0, |p| p + 1);
                    let e = m[i..].iter().position(|&b| b == b'\n').map_or(m.len(), |p| i + p + 1);
                    m.drain(s..e);
                }
                _ => {
                    // splice in the tail of another vector
                    let other = &files[rng.below(files.len())].0;
                    let j = rng.below(other.len());
                    m.truncate(i);
                    m.extend_from_slice(&other[j..]);
                }
            }
        }
        let key = keys[rng.below(keys.len())];
        let r = read(key, &m);
        match &r.outcome {
            Outcome::Plain(p) => {
                assert!(&p[..] == PLAIN, "round {round}: a mutated file decrypted to other bytes");
                unchanged += 1;
                // A binary age file has no slack: only a mutation that cancelled itself
                // out may still decrypt. (Armor tolerates some whitespace.)
                assert!(m == *orig || orig.starts_with(b"-----BEGIN"), "round {round}: a changed binary file still decrypts");
            }
            Outcome::Refused(_) => panic!("round {round}: a mutated file must be unreadable or not ours, not a refusal"),
            Outcome::NotOurs | Outcome::Unreadable => rejected += 1,
        }
    }
    eprintln!("mutation rounds: {iters}, rejected {rejected}, still the original plaintext {unchanged}");
    assert!(rejected * 10 >= iters * 9, "the mutations are too weak: only {rejected} of {iters} rejected");
}
