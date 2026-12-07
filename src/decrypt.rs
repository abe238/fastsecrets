//! Decrypts one scope's ciphertext (already in memory) through the post-quantum core
//! (`pq::decrypt`) and nothing else. The core checks the store file policy on the same
//! bytes it then opens; this layer only says what each of its results means for a read.

use std::time::Instant;

use zeroize::Zeroizing;

use crate::chipread;
use crate::pq;

pub enum Outcome {
    /// Plaintext bytes, NUL bytes not yet removed.
    Plain(Zeroizing<Vec<u8>>),
    /// The file has no entry for this key: a normal, quiet case.
    NotOurs,
    /// Not a readable age file (garbage, cut, a MAC or payload that does not check out):
    /// skipped, as bash skips a scope `age -d` fails on.
    Unreadable,
    /// An age file that breaks the store file policy (a classic or unknown entry type,
    /// filler only, two fillers, over the header limit, a passphrase file): the whole
    /// command stops. This is the downgrade the policy exists to stop.
    Refused(String),
    /// A read with a chip key failed (the helper, the chip, or an entry for this key that
    /// did not open): the whole command stops at this file, and nothing of it is cached.
    /// Never "not for this key" (chipread.rs says why).
    ChipFailed(chipread::Fault),
}

pub struct ScopeResult {
    pub outcome: Outcome,
    /// True when this result may be cached in the index as definitive.
    pub clean: bool,
    /// Set for a refused or unreadable file, with the reason (logged in fast.log).
    pub undecided: Option<String>,
    pub ms: f64,
}

pub struct Decrypter<'a> {
    id: &'a dyn age::Identity,
    /// Set for a chip key: asked after any result that is not plain text.
    chip: Option<&'a dyn chipread::Failure>,
}

impl<'a> Decrypter<'a> {
    pub fn new(key: &'a pq::FileKey) -> Self {
        Decrypter { id: key.identity(), chip: None }
    }

    pub fn chip<I: age::Identity + chipread::Failure>(id: &'a I) -> Self {
        Decrypter { id, chip: Some(id) }
    }

    /// The reasons are the core's own fixed text: `pq::check` limits what a file can put
    /// into a refusal, and `pq::decrypt` never passes the age crate's error text on.
    pub fn decrypt(&self, ct: &[u8]) -> ScopeResult {
        let t0 = Instant::now();
        let done = |outcome, clean, undecided| ScopeResult { outcome, clean, undecided, ms: 0.0 };
        let opened = pq::decrypt(ct, &[self.id]);
        let failed = match &opened {
            pq::Opened::Plain(_) => None,
            _ => self.chip.and_then(|c| c.failure()),
        };
        let mut r = match (opened, failed) {
            (_, Some(f)) => done(Outcome::ChipFailed(f), false, Some(f.reason().to_string())),
            (pq::Opened::Plain(p), None) => {
                crate::trace::mark("age payload decrypted");
                done(Outcome::Plain(p), true, None)
            }
            (pq::Opened::NotForThisKey, None) => done(Outcome::NotOurs, true, None),
            (pq::Opened::Refused(why), None) => done(Outcome::Refused(why.clone()), false, Some(why)),
            (pq::Opened::Error(why), None) => done(Outcome::Unreadable, false, Some(why.to_string())),
        };
        r.ms = t0.elapsed().as_secs_f64() * 1000.0;
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{encrypt, fixture};

    fn test_key() -> pq::FileKey {
        pq::parse_key_file(&fixture("pq-test.identity")).unwrap()
    }

    /// The four core results and what the reader makes of each.
    #[test]
    fn each_core_result_maps_to_one_reader_outcome() {
        let key = test_key();
        let d = Decrypter::new(&key);
        let me: age::pq::Recipient = key.recipient().parse().unwrap();
        let r = d.decrypt(&encrypt(&me, b"A=1\n"));
        assert!(matches!(&r.outcome, Outcome::Plain(p) if &p[..] == b"A=1\n"));
        assert!(r.clean && r.undecided.is_none());
        let other = age::pq::Identity::generate().to_public();
        let r = d.decrypt(&encrypt(&other, b"A=1\n"));
        assert!(matches!(r.outcome, Outcome::NotOurs) && r.clean && r.undecided.is_none());
        // A committed classic file (tests/fixtures, made by stock age): refused, never clean.
        let r = d.decrypt(&fixture("x25519-go-age-1.4.0.age"));
        assert!(matches!(&r.outcome, Outcome::Refused(w) if w.contains("not an allowed post-quantum type")));
        assert!(!r.clean && r.undecided.is_some());
        let r = d.decrypt(b"not an age file");
        assert!(matches!(r.outcome, Outcome::Unreadable) && !r.clean && r.undecided.as_deref() == Some("not an age file"));
    }

    /// The decision this step records: a file that is no readable age file at all is
    /// skipped (as 0.6.0 skips a file that does not decrypt), a file that is an age file
    /// but breaks the policy stops the command. Which damaged files land where, today.
    #[test]
    fn damaged_files_are_unreadable_and_policy_breaks_are_refused() {
        let key = test_key();
        let d = Decrypter::new(&key);
        let good = fixture("pq-go-age-1.4.0.age");
        let hdr = good.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
        let mac_end = hdr + good[hdr..].iter().position(|&b| b == b'\n').unwrap() + 1;
        let mut wrong_mac = good.clone();
        wrong_mac[hdr + 5] = if wrong_mac[hdr + 5] == b'A' { b'B' } else { b'A' };
        let mut bad_payload = good.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 1;
        let lines: Vec<&[u8]> = good[..hdr].split(|&b| b == b'\n').collect();
        let dup = [&good[..22], lines[1], b"\n", &good[22..]].concat();
        let mut random = vec![0u8; 4096];
        crate::util::random_bytes(&mut random);
        let unreadable: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("random bytes", random),
            ("header cut inside an entry", good[..60].to_vec()),
            ("header cut before the MAC line", good[..hdr].to_vec()),
            ("wrong MAC", wrong_mac),
            ("damaged payload", bad_payload),
            ("no payload", good[..mac_end].to_vec()),
            // Two entries of an allowed type pass the policy; the first has no body, which
            // the age crate rejects as a damaged header.
            ("entry line duplicated", dup),
        ];
        for (what, ct) in &unreadable {
            let r = d.decrypt(ct);
            assert!(matches!(r.outcome, Outcome::Unreadable), "{what}: {:?}", r.undecided);
            assert!(!r.clean, "{what}");
        }
        // A changed byte in the entry type, a dropped entry: the header is still an age
        // header, and what it says breaks the policy, so these stop a command.
        let type_at = 22 + 3;
        let mut type_flip = good.clone();
        type_flip[type_at] ^= 1;
        let entry_end = 22 + good[22..].windows(4).position(|w| w == b"\n---").unwrap() + 1;
        let dropped = [&good[..22], &good[entry_end..]].concat();
        let refused: Vec<(&str, Vec<u8>, &str)> = vec![
            ("entry type changed", type_flip, "not an allowed"),
            ("entry dropped", dropped, "no post-quantum entry"),
        ];
        for (what, ct, why) in &refused {
            let r = d.decrypt(ct);
            assert!(matches!(&r.outcome, Outcome::Refused(w) if w.contains(why)), "{what}: {:?}", r.undecided);
            assert!(!r.clean, "{what}");
        }
    }
}
