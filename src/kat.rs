//! Random mutations of the post-quantum files the real Go age CLIs wrote (1.3.2 and 1.4.0,
//! tests/fixtures, made by tests/harness/make-vectors.sh), read through the reader's own
//! decrypt layer with the committed test key. The core's tests cover single byte flips and
//! cuts of the same files; this adds deleted, inserted and duplicated bytes and lines and
//! splices, at reader level.

use std::io::Write;

use crate::decrypt::{Decrypter, Outcome};
use crate::pq;
use crate::testutil::fixture;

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

fn armored(bin: &[u8]) -> Vec<u8> {
    use age::armor::{ArmoredWriter, Format};
    let mut out = Vec::new();
    let mut w = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor).unwrap();
    w.write_all(bin).unwrap();
    w.finish().unwrap();
    out
}

/// Random mutations of valid files (bit flips, deleted, inserted and overwritten bytes,
/// cuts, a duplicated or dropped line, a splice from another file) for a bounded number
/// of rounds. Asserts: no panic; a changed binary file never decrypts; and whatever does
/// decrypt (mutations that cancelled out, harmless armor whitespace) is exactly the
/// original plaintext. Never other bytes, never a part of them. A mutation may now also
/// be refused by the store file policy (a changed entry type, a dropped entry).
/// FASTSECRETS_FUZZ_ITERS raises the round count.
#[test]
fn random_mutations_never_yield_other_plaintext() {
    let iters: usize = std::env::var("FASTSECRETS_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(4000);
    let plain = fixture("vector.plain");
    let key = pq::parse_key_file(&fixture("pq-test.identity")).unwrap();
    let d = Decrypter::new(&key);
    let mut files: Vec<Vec<u8>> = ["pq-go-age-1.3.2.age", "pq-go-age-1.4.0.age"].iter().map(|f| fixture(f)).collect();
    let armored_files: Vec<Vec<u8>> = files.iter().map(|f| armored(f)).collect();
    files.extend(armored_files);
    for f in &files {
        assert!(matches!(&d.decrypt(f).outcome, Outcome::Plain(p) if p[..] == plain[..]), "control");
    }
    let mut rng = Rng(0x5EC2_E75F_A57F_0002);
    let (mut rejected, mut unchanged) = (0usize, 0usize);
    for round in 0..iters {
        let orig = &files[rng.below(files.len())];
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
                    // splice in the tail of another file
                    let other = &files[rng.below(files.len())];
                    let j = rng.below(other.len());
                    m.truncate(i);
                    m.extend_from_slice(&other[j..]);
                }
            }
        }
        match &d.decrypt(&m).outcome {
            Outcome::Plain(p) => {
                assert!(p[..] == plain[..], "round {round}: a mutated file decrypted to other bytes");
                unchanged += 1;
                // A binary age file has no slack: only a mutation that cancelled itself
                // out may still decrypt. (Armor tolerates some whitespace.)
                assert!(m == *orig || orig.starts_with(b"-----BEGIN"), "round {round}: a changed binary file still decrypts");
            }
            Outcome::NotOurs | Outcome::Unreadable | Outcome::Refused(_) | Outcome::ChipFailed(_) => rejected += 1,
        }
    }
    eprintln!("mutation rounds: {iters}, rejected {rejected}, still the original plaintext {unchanged}");
    assert!(rejected * 10 >= iters * 9, "the mutations are too weak: only {rejected} of {iters} rejected");
}
