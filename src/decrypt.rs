//! Decrypts one scope's ciphertext (already in memory), natively. There is no search for
//! an `age` binary: what the native path cannot decide either fails closed or, only when
//! SECRETS_FAST_AGE names an age binary by absolute path, is handed to exactly that binary
//! (DESIGN section 4). Both paths see the same bytes.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use zeroize::Zeroizing;

use crate::keyfile::{Ident, KeyFile};
use crate::p256tag::{Loader, Report, SeIdentity, Stop};

/// The only way to delegate: an absolute path to an age binary.
pub const AGE_ENV: &str = "SECRETS_FAST_AGE";

/// The largest age header this tool hands to the age crate. The crate parses a header
/// again from its first byte for every line it reads, so the cost grows with the square
/// of the size: 1.2 MB of stanzas took 5.6 s per read (Apple silicon Mac), and a planted scope is read
/// on every call. The test below reads a file to 501 X25519 recipients under the limit.
/// Past the limit the file is unreadable, like any file that is not an age file.
/// Ceiling: `age -d` reads a larger header, so a scope with that many recipients would be
/// skipped here. Upgrade path: a header parser that is linear in the size.
pub const MAX_HEADER: usize = 64 * 1024;

/// Bytes before the end-of-header line (`---`), or the whole file when there is none.
fn header_len(file: &[u8]) -> usize {
    file.windows(4).position(|w| w == b"\n---").unwrap_or(file.len())
}

pub enum Outcome {
    /// Plaintext bytes, NUL bytes not yet removed.
    Plain(Zeroizing<Vec<u8>>),
    /// The file has no stanza for our identities.
    NotOurs,
    /// Could not be decrypted (bash: `_decrypt` failed, scope skipped).
    Unreadable,
    /// The file may be ours but this tool cannot tell (an identity it does not support, a
    /// Secure Enclave failure, a bad SECRETS_FAST_AGE): the whole read fails closed.
    Refused(String),
}

pub struct ScopeResult {
    pub outcome: Outcome,
    /// True when this result may be cached in the index as definitive.
    pub clean: bool,
    /// Set when the native path gave no answer, with the reason (logged in fast.log).
    pub undecided: Option<String>,
    /// True when the file went to the SECRETS_FAST_AGE binary.
    pub delegated: bool,
    pub ms: f64,
}

pub struct Decrypter<'a> {
    keyfile: &'a KeyFile,
    se: Option<SeIdentity<'a>>,
    age_key: &'a OsStr,
    /// SECRETS_FAST_AGE, when set and not empty.
    age_bin: Option<OsString>,
}

impl<'a> Decrypter<'a> {
    /// `loader` makes the SE key on first use (None off macOS or in tests without one).
    /// `age_bin` is the value of SECRETS_FAST_AGE (None when unset or empty).
    pub fn new(keyfile: &'a KeyFile, age_key: &'a OsStr, loader: Option<Loader<'a>>, age_bin: Option<OsString>) -> Self {
        let se = match (&keyfile.se, loader) {
            (Some(k), Some(l)) => Some(SeIdentity::new(k.pub33, l)),
            _ => None,
        };
        Decrypter { keyfile, se, age_key, age_bin }
    }

    /// Some(reason) when no scope can be answered natively with this identity file.
    pub fn unsupported(&self) -> Option<&'static str> {
        self.keyfile.unsupported.or((self.keyfile.se.is_some() && self.se.is_none()).then_some("no native Secure Enclave access"))
    }

    pub fn delegates(&self) -> bool {
        self.age_bin.is_some()
    }

    pub fn decrypt(&self, ct: &[u8]) -> ScopeResult {
        let t0 = Instant::now();
        let mut r = match self.unsupported() {
            Some(why) => self.undecided(ct, why, true),
            None => self.native(ct),
        };
        r.ms = t0.elapsed().as_secs_f64() * 1000.0;
        r
    }

    fn native(&self, ct: &[u8]) -> ScopeResult {
        if let Some(se) = &self.se {
            se.report.set(Report::default());
        }
        // Go age's decryptHdr stable-sorts native identities (X25519, post-quantum) before
        // plugin ones, and the first identity that yields a file key wins: the native ones
        // in file order, then the SE.
        let ids: Vec<&dyn age::Identity> = self
            .keyfile
            .order
            .iter()
            .filter_map(|i| match i {
                Ident::X25519(x) => Some(x as &dyn age::Identity),
                Ident::Pq(p) => Some(p as &dyn age::Identity),
                Ident::Se => None,
            })
            .chain(self.se.as_ref().map(|s| s as &dyn age::Identity))
            .collect();
        // Like `age -d`, an ASCII-armored file is read too, by Go age's rules (armor.rs).
        let dearmored;
        let file = if crate::armor::is_armored(ct) {
            match crate::armor::decode(ct) {
                Some(bin) => {
                    dearmored = bin;
                    &dearmored[..]
                }
                None => return self.undecided(ct, "native decrypt error", false),
            }
        } else {
            ct
        };
        if header_len(file) > MAX_HEADER {
            return self.undecided(ct, "age header over 64 KiB", false);
        }
        let res = age::Decryptor::new_buffered(file).and_then(|d| d.decrypt(ids.into_iter()));
        crate::trace::mark("age header unwrapped");
        let rep = self.se.as_ref().map(|s| s.report.get()).unwrap_or_default();
        let done = |outcome, clean| ScopeResult { outcome, clean, undecided: None, delegated: false, ms: 0.0 };
        match res {
            Ok(mut reader) => {
                let mut buf = Zeroizing::new(Vec::with_capacity(ct.len()));
                match reader.read_to_end(&mut buf) {
                    Ok(_) => {
                        crate::trace::mark("age payload decrypted");
                        done(Outcome::Plain(buf), true)
                    }
                    Err(_) => self.undecided(ct, "native payload error", false),
                }
            }
            // A stanza with our tag that does not open: no honest writer makes one. Not
            // ours, as before, and now named in fast.log (a planted file costs up to
            // MAX_STANZAS_FOR_US key exchanges on every read and is never cached).
            Err(age::DecryptError::NoMatchingKeys) if rep.stop.is_none() && rep.open_failed => ScopeResult {
                undecided: Some("a stanza with this key's tag does not open".to_string()),
                ..done(Outcome::NotOurs, false)
            },
            Err(age::DecryptError::NoMatchingKeys) if rep.stop.is_none() => done(Outcome::NotOurs, true),
            Err(_) => match rep.stop {
                Some(Stop::KeyFailure(why)) => self.undecided(ct, why, true),
                Some(Stop::Malformed(why)) => self.undecided(ct, why, false),
                None => self.undecided(ct, "native decrypt error", false),
            },
        }
    }

    /// The native path gave no answer. With SECRETS_FAST_AGE: that binary decides (not
    /// zero exit: unreadable, as in bash). Without it: `refuse` says whether the file may
    /// still be ours (fail closed) or is unreadable for every implementation (skipped,
    /// as bash skips a scope `age -d` fails on).
    fn undecided(&self, ct: &[u8], why: &str, refuse: bool) -> ScopeResult {
        let (outcome, delegated) = match &self.age_bin {
            Some(bin) => match checked_age(bin) {
                Ok(exe) => (run_age(exe, self.age_key, ct).map(Outcome::Plain).unwrap_or(Outcome::Unreadable), true),
                Err(e) => (Outcome::Refused(format!("{why}; {e}")), false),
            },
            None if refuse => (Outcome::Refused(why.to_string()), false),
            None => (Outcome::Unreadable, false),
        };
        ScopeResult { outcome, clean: false, undecided: Some(why.to_string()), delegated, ms: 0.0 }
    }
}

/// SECRETS_FAST_AGE must be an absolute path to an executable regular file. Nothing is
/// ever looked up on PATH.
pub fn checked_age(bin: &OsStr) -> Result<&Path, String> {
    let p = Path::new(bin);
    if !p.is_absolute() {
        return Err(format!("{AGE_ENV} must be an absolute path"));
    }
    match std::fs::metadata(p) {
        Ok(m) if m.is_file() && m.permissions().mode() & 0o111 != 0 => Ok(p),
        _ => Err(format!("{AGE_ENV} is not an executable file")),
    }
}

/// `EXE -d -i "$AGE_KEY"`. The ciphertext goes in on stdin (the bytes already read and
/// hashed, never a second read of the file). The child's PATH is the directory of EXE and
/// nothing else, so age finds a plugin (age-plugin-se) only when it sits next to it.
fn run_age(exe: &Path, age_key: &OsStr, ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut child = Command::new(exe)
        .arg("-d")
        .arg("-i")
        .arg(age_key)
        .env("PATH", exe.parent().map(|d| d.as_os_str()).unwrap_or(OsStr::from_bytes(b"/nonexistent")))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let mut stdout = child.stdout.take()?;
    // Feed stdin from a thread so a large file cannot deadlock against a full stdout pipe.
    let out = std::thread::scope(|s| {
        s.spawn(move || {
            let _ = stdin.write_all(ct);
        });
        let mut buf = Zeroizing::new(Vec::with_capacity(ct.len()));
        let ok = stdout.read_to_end(&mut buf).is_ok();
        ok.then_some(buf)
    });
    let status = child.wait().ok()?;
    if status.success() {
        out
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::encrypt;
    use age::secrecy::ExposeSecret;

    #[test]
    fn native_x25519_and_not_ours() {
        let me = age::x25519::Identity::generate();
        let other = age::x25519::Identity::generate();
        let kf = crate::keyfile::parse(me.to_string().expose_secret().as_bytes());
        let d = Decrypter::new(&kf, OsStr::new("/nonexistent"), None, None);
        let r = d.decrypt(&encrypt(&me.to_public(), b"A=1\n"));
        assert!(matches!(&r.outcome, Outcome::Plain(p) if &p[..] == b"A=1\n"));
        assert!(r.clean && r.undecided.is_none());
        let r = d.decrypt(&encrypt(&other.to_public(), b"A=1\n"));
        assert!(matches!(r.outcome, Outcome::NotOurs));
        assert!(r.clean);
        // garbage is unreadable and never clean
        let r = d.decrypt(b"not an age file");
        assert!(matches!(r.outcome, Outcome::Unreadable));
        assert!(!r.clean && r.undecided.is_some() && !r.delegated);
    }

    /// `age -d` skips blank lines before the BEGIN line of an
    /// armored file, so the scope is readable. Skipping it instead would be a wrong "not
    /// found" and would let a duplicate through.
    #[test]
    fn armored_file_with_blank_lines_around_it_is_read_as_age_reads_it() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let me = age::x25519::Identity::generate();
        let kf = crate::keyfile::parse(me.to_string().expose_secret().as_bytes());
        let d = Decrypter::new(&kf, OsStr::new("/nonexistent"), None, None);
        let bin = encrypt(&me.to_public(), b"A=1\n");
        let mut armored = String::from("-----BEGIN AGE ENCRYPTED FILE-----\n");
        for line in STANDARD.encode(&bin).as_bytes().chunks(64) {
            armored += std::str::from_utf8(line).unwrap();
            armored.push('\n');
        }
        armored += "-----END AGE ENCRYPTED FILE-----\n";
        let reads = |pre: &str, post: &str| {
            let r = d.decrypt(format!("{pre}{armored}{post}").as_bytes());
            let plain = matches!(&r.outcome, Outcome::Plain(p) if &p[..] == b"A=1\n");
            assert!(plain == r.clean && plain != matches!(r.outcome, Outcome::Unreadable), "{pre:?} {post:?}");
            plain
        };
        assert!(reads("", ""), "control: as age -a writes it");
        for pre in ["\n", "\r\n", "\t\n", "  \n\n", "\u{b}\n\u{a0}\n"] {
            assert!(reads(pre, "\n\n"), "{pre:?}");
        }
        assert!(reads("", "\u{a0}\n"), "Unicode white space after the END line");
        // What age rejects stays unreadable.
        for (pre, post) in [(" ", ""), ("x\n", ""), ("", "x\n"), ("\u{200b}\n", "")] {
            assert!(!reads(pre, post), "{pre:?} {post:?}");
        }
        assert!(!reads(&"\n".repeat(1025), ""), "more than 1024 bytes of blank lines");
        assert!(!reads("", &"\n".repeat(1024)), "1024 bytes or more after the END line");
        // White space before a binary file is not skipped (age: not an age file).
        let r = d.decrypt(&[b"\n", &bin[..]].concat());
        assert!(matches!(r.outcome, Outcome::Unreadable));
    }

    /// the age crate parses a header again from
    /// its first byte for every line it reads, so the cost grows with the square of the
    /// header size (measured: 1.2 MB of stanzas, 5.6 s per read). A header past the limit
    /// is unreadable before the crate sees it.
    #[test]
    fn a_header_past_the_size_limit_is_unreadable_before_it_is_parsed() {
        use std::io::Write;
        let me = age::x25519::Identity::generate();
        let kf = crate::keyfile::parse(me.to_string().expose_secret().as_bytes());
        let d = Decrypter::new(&kf, OsStr::new("/nonexistent"), None, None);
        let to_many = |others: usize| {
            let mut all: Vec<Box<dyn age::Recipient>> = vec![Box::new(me.to_public())];
            all.extend((0..others).map(|_| Box::new(age::x25519::Identity::generate().to_public()) as Box<dyn age::Recipient>));
            let enc = age::Encryptor::with_recipients(all.iter().map(|r| r.as_ref() as &dyn age::Recipient)).unwrap();
            let mut out = Vec::new();
            let mut w = enc.wrap_output(&mut out).unwrap();
            w.write_all(b"A=1\n").unwrap();
            w.finish().unwrap();
            out
        };
        let under = to_many(500);
        assert!(header_len(&under) < MAX_HEADER && header_len(&under) > MAX_HEADER / 2, "{}", header_len(&under));
        assert!(matches!(&d.decrypt(&under).outcome, Outcome::Plain(p) if &p[..] == b"A=1\n"), "control: under the limit");
        let over = to_many(700);
        assert!(header_len(&over) > MAX_HEADER, "{}", header_len(&over));
        let r = d.decrypt(&over);
        assert!(matches!(r.outcome, Outcome::Unreadable) && !r.clean && r.undecided.is_some());
        // A large file that is not an age file is unreadable too, as it always was.
        let r = d.decrypt(&vec![b'x'; 100_000]);
        assert!(matches!(r.outcome, Outcome::Unreadable) && !r.clean);
        // No end-of-header line at all: the whole file counts.
        let no_end = b"age-encryption.org/v1\n-> X25519 abc\n";
        assert_eq!(header_len(no_end), no_end.len());
    }

    /// Go age (decryptHdr) stable-sorts native identities before plugin identities, and
    /// the first identity that yields a file key wins (a later MAC failure is fatal). A
    /// header whose X25519 stanza wraps a different file key than its p256tag stanza must
    /// therefore fail even when the SE line comes first in the key file.
    #[test]
    fn x25519_identities_are_tried_before_the_se_identity() {
        use crate::p256tag::{tests as pt, SeIdentity, SoftEcdh};
        use age_core::format::Stanza;
        use base64::{engine::general_purpose::STANDARD_NO_PAD as B64, Engine};
        use hkdf::hmac::{Hmac, KeyInit, Mac};

        let vector = std::fs::read(pt::vector_path()).unwrap();
        let (_, p33) = pt::test_key();
        let sk = || p256::SecretKey::from_slice(&pt::TEST_SCALAR).unwrap();
        // The vector's file key, as the SE side unwraps it.
        let lines: Vec<&[u8]> = vector.split(|&b| b == b'\n').collect();
        let args: Vec<String> =
            std::str::from_utf8(lines[1]).unwrap().split(' ').skip(2).map(String::from).collect();
        let stanza = Stanza { tag: "p256tag".into(), args, body: B64.decode(lines[2]).unwrap() };
        let se = SeIdentity::new(p33, Box::new(move || Ok(Box::new(SoftEcdh(sk())) as _)));
        let fk = age::Identity::unwrap_stanza(&se, &stanza).unwrap().unwrap();
        // Header = vector stanzas + an X25519 stanza (another file key), MAC'd with the
        // vector's key, so only the SE identity yields a key that passes the MAC.
        let x = age::x25519::Identity::generate();
        let other = encrypt(&x.to_public(), b"other");
        let end = |b: &[u8]| b.windows(4).position(|w| w == b"\n---").unwrap() + 1;
        let first_nl = other.iter().position(|&b| b == b'\n').unwrap() + 1;
        let (ve, oe) = (end(&vector), end(&other));
        let mut hdr = vector[..ve].to_vec();
        hdr.extend_from_slice(&other[first_nl..oe]);
        hdr.extend_from_slice(b"---");
        let mut mk = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(None, fk.expose_secret()).expand(b"header", &mut mk).unwrap();
        let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&mk).unwrap();
        mac.update(&hdr);
        let mut file = hdr;
        file.push(b' ');
        file.extend_from_slice(B64.encode(mac.finalize().into_bytes()).as_bytes());
        let payload = ve + vector[ve..].iter().position(|&b| b == b'\n').unwrap();
        file.extend_from_slice(&vector[payload..]);

        let kf_with = |order: Vec<Ident>| KeyFile {
            order,
            se: Some(crate::keyfile::SeKey { handle: Zeroizing::new(vec![]), pub33: p33 }),
            unsupported: None,
        };
        let loader = || -> Loader<'static> { Box::new(move || Ok(Box::new(SoftEcdh(sk())) as _)) };
        // Control: the SE identity alone decrypts the crafted file (the MAC is right).
        let only_se = kf_with(vec![Ident::Se]);
        let r = Decrypter::new(&only_se, OsStr::new("/nonexistent"), Some(loader()), None).decrypt(&file);
        assert!(matches!(&r.outcome, Outcome::Plain(p) if &p[..] == pt::VECTOR_PLAIN));
        // With an X25519 identity in either line order, X25519 is tried first: its key
        // fails the MAC, which is fatal in Go age too: unreadable.
        for se_first in [true, false] {
            let xi = Ident::X25519(x.clone());
            let kf = kf_with(if se_first { vec![Ident::Se, xi] } else { vec![xi, Ident::Se] });
            let r = Decrypter::new(&kf, OsStr::new("/nonexistent"), Some(loader()), None).decrypt(&file);
            assert!(matches!(r.outcome, Outcome::Unreadable), "se_first={se_first}");
            assert!(r.undecided.is_some() && !r.clean, "se_first={se_first}");
        }
    }

    /// An identity type this tool does not support: nothing is answered (fail closed)
    /// unless SECRETS_FAST_AGE names an age binary by absolute path. PATH is never used.
    #[test]
    fn unsupported_identity_fails_closed_or_delegates_to_the_named_binary() {
        let dir = crate::testutil::TempDir::new("fb");
        let me = age::x25519::Identity::generate();
        let key = dir.path().join("key.txt");
        std::fs::write(&key, format!("{}\n", me.to_string().expose_secret())).unwrap();
        let mut kf = crate::keyfile::parse(&std::fs::read(&key).unwrap());
        kf.unsupported = Some("test");
        let ct = encrypt(&me.to_public(), b"A=1\n");
        let with = |bin: Option<&str>| Decrypter::new(&kf, key.as_os_str(), None, bin.map(OsString::from)).decrypt(&ct);

        let r = with(None);
        assert!(matches!(&r.outcome, Outcome::Refused(w) if w == "test"));
        assert!(!r.clean && !r.delegated);
        // not absolute, missing, a directory, not executable: refused, never looked up on PATH
        let plain_file = dir.path().join("age");
        std::fs::write(&plain_file, b"#!/bin/sh\n").unwrap();
        let dir_s = dir.path().to_str().unwrap().to_string();
        for bad in ["age", "./age", "bin/age", "/nonexistent/age", dir_s.as_str(), plain_file.to_str().unwrap()] {
            let r = with(Some(bad));
            assert!(matches!(&r.outcome, Outcome::Refused(w) if w.contains(AGE_ENV)), "{bad}");
            assert!(!r.delegated, "{bad}");
        }

        let Some(age_bin) = ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
        else {
            eprintln!("skipped the delegated half: no age CLI");
            return;
        };
        let r = with(Some(age_bin));
        assert!(matches!(&r.outcome, Outcome::Plain(p) if &p[..] == b"A=1\n"));
        assert!(!r.clean && r.delegated);
        assert_eq!(r.undecided.as_deref(), Some("test"));
        // large input: no deadlock against a full stdout pipe
        let big: Vec<u8> = (0..3_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let d = Decrypter::new(&kf, key.as_os_str(), None, Some(age_bin.into()));
        let r = d.decrypt(&encrypt(&me.to_public(), &big));
        assert!(matches!(&r.outcome, Outcome::Plain(p) if p[..] == big[..]));
        // a file for someone else: age exits non-zero, so unreadable (as in bash)
        let r = d.decrypt(&encrypt(&age::x25519::Identity::generate().to_public(), b"x"));
        assert!(matches!(r.outcome, Outcome::Unreadable));
        assert!(r.delegated);
    }
}
