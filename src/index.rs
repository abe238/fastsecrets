//! Scope index (DESIGN section 5): which readable scope holds which NAMEs, bound to the
//! exact store directory, identity bytes and every scope's ciphertext. No values, no expiry.
//!
//! Format (text, every free-form field hex-encoded):
//!   fastsecrets-index 3        (1 was written by 0.1.x, which recorded a file with only
//!                                `p256tagv2` or `piv-p256` stanzas for us as "not ours";
//!                                2 by the later 0.x readers, which recorded classic files for other
//!                                keys as "not ours", where 1.0.0 refuses them. An index
//!                                of either older version is never trusted)
//!   dir <hex canonical FASTSECRETS_DIR>
//!   key <hex sha256 of FASTSECRETS_KEY bytes>
//!   scope <hex filename> <hex sha256 of ciphertext>     (byte-sorted, one per scope)
//!   body
//!   names <hex filename> [NAME ...]                     (one per readable scope)
//!   end

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::store::valid_name;
use crate::util::{hex, random_bytes, unhex};

pub const FILE: &str = "fast-index";

pub fn header(canon_dir: &[u8], key_hash: &[u8; 32], scopes: &[(Vec<u8>, [u8; 32])]) -> Vec<u8> {
    let mut h = format!("fastsecrets-index 3\ndir {}\nkey {}\n", hex(canon_dir), hex(key_hash));
    for (name, sum) in scopes {
        h.push_str(&format!("scope {} {}\n", hex(name), hex(sum)));
    }
    h.push_str("body\n");
    h.into_bytes()
}

/// Per readable scope (filename bytes), its set of names.
pub type Body = Vec<(Vec<u8>, BTreeSet<Vec<u8>>)>;

pub fn render(header: &[u8], body: &Body) -> Vec<u8> {
    let mut out = header.to_vec();
    for (scope, names) in body {
        out.extend_from_slice(b"names ");
        out.extend_from_slice(hex(scope).as_bytes());
        for n in names {
            out.push(b' ');
            out.extend_from_slice(n);
        }
        out.push(b'\n');
    }
    out.extend_from_slice(b"end\n");
    out
}

/// The index file's bytes. None when it is missing or not a regular file: a FIFO there
/// would block the open (hence O_NONBLOCK) or the read for ever.
pub fn read(dir: &Path) -> Option<Vec<u8>> {
    let mut f = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(dir.join(FILE)).ok()?;
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    io::Read::read_to_end(&mut f, &mut buf).ok()?;
    Some(buf)
}

/// The body, only if the file's header is byte-identical to `expected_header` and the
/// rest parses completely. Anything else: None (full scan).
pub fn parse(file: &[u8], expected_header: &[u8]) -> Option<Body> {
    let rest = file.strip_prefix(expected_header)?;
    let rest = rest.strip_suffix(b"end\n")?;
    let mut body = Vec::new();
    if rest.is_empty() {
        return Some(body);
    }
    let rest = rest.strip_suffix(b"\n")?;
    for line in rest.split(|&b| b == b'\n') {
        let mut parts = line.split(|&b| b == b' ');
        if parts.next()? != b"names" {
            return None;
        }
        let scope = unhex(parts.next()?)?;
        let mut names = BTreeSet::new();
        for n in parts {
            if !valid_name(n) {
                return None;
            }
            names.insert(n.to_vec());
        }
        body.push((scope, names));
    }
    Some(body)
}

/// Readable scopes (by position in `body`) whose set contains `name`.
pub fn lookup<'b>(body: &'b Body, name: &[u8]) -> Vec<&'b [u8]> {
    body.iter().filter(|(_, n)| n.contains(name)).map(|(s, _)| s.as_slice()).collect()
}

/// Writes `contents` to `dir/fast-index` through a unique temp file
/// (`fast-index.tmp.<pid>.<random>`, O_CREAT|O_EXCL|O_NOFOLLOW, 0600) and `rename`.
pub fn write(dir: &Path, contents: &[u8]) -> io::Result<()> {
    let (tmp, mut f) = create_unique(dir)?;
    let res = f.write_all(contents).and_then(|_| {
        drop(f);
        std::fs::rename(&tmp, dir.join(FILE))
    });
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// A freshly created (empty, 0600) unique temp file, open for writing, and its path.
pub fn create_unique(dir: &Path) -> io::Result<(PathBuf, File)> {
    for _ in 0..8 {
        let mut r = [0u8; 8];
        random_bytes(&mut r);
        let p = dir.join(format!("{FILE}.tmp.{}.{}", std::process::id(), hex(&r)));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&p)
        {
            Ok(f) => return Ok((p, f)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "no unique temp name"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn sample() -> (Vec<u8>, Body) {
        let h = header(
            b"/x/secrets",
            &[1; 32],
            &[(b"a.env.age".to_vec(), [2; 32]), (b"b\n.env.age".to_vec(), [3; 32])],
        );
        let body: Body = vec![
            (b"a.env.age".to_vec(), [b"FOO".to_vec(), b"BAR".to_vec()].into()),
            (b"b\n.env.age".to_vec(), BTreeSet::new()),
        ];
        (h, body)
    }

    #[test]
    fn round_trip_and_lookup() {
        let (h, body) = sample();
        let got = parse(&render(&h, &body), &h).unwrap();
        assert_eq!(got, body);
        assert_eq!(lookup(&got, b"FOO"), vec![b"a.env.age".as_slice()]);
        assert!(lookup(&got, b"NOPE").is_empty());
        assert_eq!(parse(&render(&h, &vec![]), &h), Some(vec![]));
    }

    #[test]
    fn invalidated_by_any_header_change_or_damage() {
        let (h, body) = sample();
        let file = render(&h, &body);
        for other in [
            header(b"/x/other", &[1; 32], &[(b"a.env.age".to_vec(), [2; 32]), (b"b\n.env.age".to_vec(), [3; 32])]),
            header(b"/x/secrets", &[9; 32], &[(b"a.env.age".to_vec(), [2; 32]), (b"b\n.env.age".to_vec(), [3; 32])]),
            // ciphertext changed
            header(b"/x/secrets", &[1; 32], &[(b"a.env.age".to_vec(), [7; 32]), (b"b\n.env.age".to_vec(), [3; 32])]),
            // scope removed / added
            header(b"/x/secrets", &[1; 32], &[(b"a.env.age".to_vec(), [2; 32])]),
            header(
                b"/x/secrets",
                &[1; 32],
                &[(b"a.env.age".to_vec(), [2; 32]), (b"b\n.env.age".to_vec(), [3; 32]), (b"c.env.age".to_vec(), [4; 32])],
            ),
        ] {
            assert_eq!(parse(&file, &other), None);
        }
        // truncated, tampered, garbage
        assert_eq!(parse(&file[..file.len() - 2], &h), None);
        let mut t = file.clone();
        let i = t.len() - 6;
        t[i] = b'-';
        assert_eq!(parse(&t, &h), None);
        assert_eq!(parse(b"", &h), None);
        let mut extra = h.clone();
        extra.extend_from_slice(b"bogus line\nend\n");
        assert_eq!(parse(&extra, &h), None);
    }

    #[test]
    fn write_is_atomic_private_and_unique() {
        let d = crate::testutil::TempDir::new("index");
        write(d.path(), b"one").unwrap();
        write(d.path(), b"two").unwrap();
        let p = d.path().join(FILE);
        assert_eq!(std::fs::read(&p).unwrap(), b"two");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
        // no temp files left behind
        let left: Vec<_> = std::fs::read_dir(d.path()).unwrap().collect();
        assert_eq!(left.len(), 1);
        // unique temp names never collide and never follow a planted symlink
        let a = create_unique(d.path()).unwrap();
        let b = create_unique(d.path()).unwrap();
        assert_ne!(a.0, b.0);
        assert_eq!(a.1.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        assert!(a.0.file_name().unwrap().to_string_lossy().starts_with(&format!("fast-index.tmp.{}.", std::process::id())));
        let target = d.path().join("target");
        std::os::unix::fs::symlink(&target, d.path().join("planted")).unwrap();
        let e = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(d.path().join("planted"));
        assert!(e.is_err());
        assert!(!target.exists());
    }
}
