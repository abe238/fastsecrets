//! Store layout and plaintext rules, byte for byte as `libexec/fastsecrets/fastsecrets-get` `_from_store`.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use zeroize::Zeroizing;

/// NAME: non-empty, bytes in [A-Za-z0-9_], first byte not a digit.
pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name[0].is_ascii_digit()
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Scope files: entries of `dir` whose name ends in `.env.age` and does not start with `.`,
/// byte-sorted (bash glob order in the C locale). Directories match too, as with the glob;
/// they then fail to read and count as unreadable.
pub fn list_scopes(store_dir: &Path) -> io::Result<Vec<OsString>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(store_dir)? {
        let name = entry?.file_name();
        let b = name.as_bytes();
        if b.ends_with(b".env.age") && !b.starts_with(b".") {
            out.push(name);
        }
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(out)
}

/// The scope's display name, as bash prints it: `basename "$f" .env.age`.
pub fn scope_label(file: &OsString) -> String {
    let b = file.as_bytes();
    let b = b.strip_suffix(b".env.age").unwrap_or(b);
    String::from_utf8_lossy(b).into_owned()
}

/// Bash reads the plaintext through command substitution, which drops every NUL byte
/// before awk sees any line. Doing the same to the whole plaintext (not only the value)
/// keeps matching, expiry and value identical to the oracle.
pub fn strip_nul(buf: &mut Vec<u8>) {
    if buf.contains(&0) {
        buf.retain(|&b| b != 0);
    }
}

fn lines(plain: &[u8]) -> impl Iterator<Item = &[u8]> {
    plain.split(|&b| b == b'\n')
}

/// Value of the FIRST line that starts with `NAME=`: the rest of that line (`\r` kept).
pub fn find_value<'a>(plain: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    lines(plain).find_map(|l| {
        if l.len() > name.len() && l.starts_with(name) && l[name.len()] == b'=' {
            Some(&l[name.len() + 1..])
        } else {
            None
        }
    })
}

/// awk default field splitting: runs of space or tab, leading ones ignored.
fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty())
}

/// What a scope says about NAME besides its value, from ONE pass over its lines.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Expiry: the FIRST line with `$1 == "#@expires"` and `$2 == NAME` decides.
    /// Some(t) only when its `$3` is all digits and fits in i64 (bash's `[ -ge ]` fails as
    /// false on overflow, so a huge value never expires). A non-numeric `$3` means no
    /// expiry, even if a later matching line is numeric.
    pub expires: Option<i64>,
    /// Run-only: any line with `$1 == "#@runonly"` and `$2 == NAME` (awk fields, as for
    /// expiry; extra fields ignored). In an AI agent's shell the value is then handed only
    /// to `run`, never printed (a guardrail, never a security boundary).
    pub run_only: bool,
}

/// Expiry and run-only flag for NAME, in the one scan the expiry check always did.
pub fn find_meta(plain: &[u8], name: &[u8]) -> Meta {
    let mut m = Meta::default();
    let mut expiry_seen = false;
    for l in lines(plain) {
        let mut f = fields(l);
        let tag = f.next();
        if tag != Some(b"#@expires".as_slice()) && tag != Some(b"#@runonly".as_slice()) {
            continue;
        }
        if f.next() != Some(name) {
            continue;
        }
        if tag == Some(b"#@runonly".as_slice()) {
            m.run_only = true;
        } else if !expiry_seen {
            expiry_seen = true;
            m.expires = f
                .next()
                .filter(|t| t.iter().all(u8::is_ascii_digit))
                .and_then(|t| std::str::from_utf8(t).ok()?.parse::<i64>().ok());
        }
    }
    m
}

/// The de-duplicated set of valid NAMEs that have a `NAME=` line (empty values included).
/// For a valid NAME (which has no `=`), "a line starts with NAME=" is the same as "the
/// bytes before the line's first `=` are NAME".
pub fn names_in(plain: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut set = BTreeSet::new();
    for l in lines(plain) {
        if let Some(eq) = l.iter().position(|&b| b == b'=') {
            let n = &l[..eq];
            if valid_name(n) {
                set.insert(n.to_vec());
            }
        }
    }
    set
}

/// What a lookup of one NAME across the readable scopes concluded.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The value (NUL bytes already gone), never empty, and whether the scope marks it
    /// run-only. Zeroized on drop.
    Found(Zeroizing<Vec<u8>>, bool),
    Missing { readable: usize },
    Duplicate(Vec<String>),
    Empty,
    Expired(i64),
}

/// Resolves NAME across `readable` (label, plaintext) pairs in scope order, with the
/// oracle's precedence: duplicate, then empty/missing, then expiry.
pub fn resolve(name: &[u8], readable: &[(&str, &[u8])], now: i64) -> Answer {
    let mut hits: Vec<(&str, &[u8], &[u8])> = Vec::new();
    for &(label, plain) in readable {
        if let Some(v) = find_value(plain, name) {
            hits.push((label, v, plain));
        }
    }
    match hits.len() {
        0 => Answer::Missing { readable: readable.len() },
        1 => {
            let (_, v, plain) = hits[0];
            if v.is_empty() {
                return Answer::Empty;
            }
            let meta = find_meta(plain, name);
            if let Some(t) = meta.expires {
                if now >= t {
                    return Answer::Expired(t);
                }
            }
            Answer::Found(Zeroizing::new(v.to_vec()), meta.run_only)
        }
        _ => Answer::Duplicate(hits.iter().map(|h| h.0.to_string()).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_check() {
        for ok in ["A", "_", "a_b9", "FOO_BAR", "_1"] {
            assert!(valid_name(ok.as_bytes()), "{ok}");
        }
        for bad in ["", "1A", "9", "A-B", "A B", "A=B", "Straße", "A\\102", "a.b", "-x"] {
            assert!(!valid_name(bad.as_bytes()), "{bad}");
        }
        assert!(!valid_name(b"A\x00"));
        assert!(!valid_name(b"A\xff"));
    }

    #[test]
    fn first_line_wins_and_bytes_are_kept() {
        let p = b"#comment\nFOOBAR=no\nFOO=a=b c\r\nFOO=second\n";
        assert_eq!(find_value(p, b"FOO"), Some(b"a=b c\r".as_slice()));
        assert_eq!(find_value(p, b"FO"), None);
        assert_eq!(find_value(p, b"FOOBAR"), Some(b"no".as_slice()));
        assert_eq!(find_value(b" FOO=x\n", b"FOO"), None);
        assert_eq!(find_value(b"FOO=\xff\xfe\n", b"FOO"), Some(b"\xff\xfe".as_slice()));
        assert_eq!(find_value(b"FOO=", b"FOO"), Some(b"".as_slice()));
    }

    #[test]
    fn nul_bytes_are_removed_before_matching() {
        let mut p = b"F\x00OO=a\x00b\n".to_vec();
        strip_nul(&mut p);
        assert_eq!(find_value(&p, b"FOO"), Some(b"ab".as_slice()));
    }

    fn find_expiry(plain: &[u8], name: &[u8]) -> Option<i64> {
        find_meta(plain, name).expires
    }

    #[test]
    fn expiry_parsing() {
        assert_eq!(find_expiry(b"#@expires FOO 123\n", b"FOO"), Some(123));
        assert_eq!(find_expiry(b" \t#@expires\tFOO  0042 extra\n", b"FOO"), Some(42));
        // first matching line decides, even if non-numeric
        assert_eq!(find_expiry(b"#@expires FOO soon\n#@expires FOO 5\n", b"FOO"), None);
        // non-matching lines are skipped
        assert_eq!(find_expiry(b"#@expires BAR 1\n#@expires FOO 7\n", b"FOO"), Some(7));
        assert_eq!(find_expiry(b"#@expires FOO\n#@expires FOO 7\n", b"FOO"), None);
        assert_eq!(find_expiry(b"#@expiresX FOO 1\n", b"FOO"), None);
        assert_eq!(find_expiry(b"# @expires FOO 1\n", b"FOO"), None);
        // \r is not a field separator for awk: "5\r" is not all digits
        assert_eq!(find_expiry(b"#@expires FOO 5\r\n", b"FOO"), None);
        // overflow is "no expiry", as bash's [ -ge ] errors out as false
        assert_eq!(find_expiry(b"#@expires FOO 99999999999999999999\n", b"FOO"), None);
    }

    #[test]
    fn run_only_parsing() {
        let ro = |p: &[u8], n: &[u8]| find_meta(p, n).run_only;
        assert!(ro(b"#@runonly FOO\nFOO=1\n", b"FOO"));
        // awk fields: leading blanks, tabs and extra fields are fine; anywhere in the scope
        assert!(ro(b"FOO=1\n \t#@runonly\tFOO extra\n", b"FOO"));
        assert!(!ro(b"#@runonly FOOBAR\n", b"FOO"));
        assert!(!ro(b"#@runonly FOO\n", b"FO"));
        assert!(!ro(b"#@runonlyX FOO\n", b"FOO"));
        assert!(!ro(b"# @runonly FOO\n", b"FOO"));
        assert!(!ro(b"#@runonly\n", b"FOO"));
        // \r is not a field separator for awk: "FOO\r" is not FOO
        assert!(!ro(b"#@runonly FOO\r\n", b"FOO"));
        // the flag never changes how the expiry line is read, in either order
        let m = find_meta(b"#@runonly FOO\n#@expires FOO 7\n#@expires FOO 9\n", b"FOO");
        assert_eq!(m, Meta { expires: Some(7), run_only: true });
        let m = find_meta(b"#@expires FOO soon\n#@runonly FOO\n#@expires FOO 9\n", b"FOO");
        assert_eq!(m, Meta { expires: None, run_only: true });
    }

    #[test]
    fn resolve_precedence() {
        let a: &[u8] = b"FOO=1\nE=\n#@expires X 10\nX=v\n";
        let b: &[u8] = b"FOO=2\nE=\n";
        let r = |n: &[u8], s: &[(&str, &[u8])], now| resolve(n, s, now);
        let both = [("a", a), ("b", b)];
        assert_eq!(r(b"FOO", &both, 0), Answer::Duplicate(vec!["a".into(), "b".into()]));
        // empty-valued duplicates still count as duplicates
        assert_eq!(r(b"E", &both, 0), Answer::Duplicate(vec!["a".into(), "b".into()]));
        let one = [("a", a)];
        assert_eq!(r(b"E", &one, 0), Answer::Empty);
        assert_eq!(r(b"X", &one, 9), Answer::Found(Zeroizing::new(b"v".to_vec()), false));
        assert_eq!(r(b"X", &one, 10), Answer::Expired(10));
        assert_eq!(r(b"NOPE", &one, 0), Answer::Missing { readable: 1 });
        assert_eq!(r(b"NOPE", &[], 0), Answer::Missing { readable: 0 });
        // run-only: found with the flag; expiry still wins over it
        let ro: &[u8] = b"#@runonly R\nR=v\n#@runonly OLD\n#@expires OLD 10\nOLD=x\n";
        let one = [("a", ro)];
        assert_eq!(r(b"R", &one, 0), Answer::Found(Zeroizing::new(b"v".to_vec()), true));
        assert_eq!(r(b"OLD", &one, 10), Answer::Expired(10));
    }

    #[test]
    fn index_names() {
        let s = names_in(b"A=1\nB=\n#C=x\n1D=x\nA=2\n  E=3\nF\n");
        let v: Vec<&[u8]> = s.iter().map(|x| x.as_slice()).collect();
        assert_eq!(v, vec![b"A".as_slice(), b"B"]);
    }

    #[test]
    fn scope_listing() {
        let d = crate::testutil::TempDir::new("scopes");
        for n in ["b.env.age", "a.env.age", ".hidden.env.age", "x.env", "Z.env.age", "c.env.age.bak"] {
            std::fs::write(d.path().join(n), b"").unwrap();
        }
        let got: Vec<String> = list_scopes(d.path())
            .unwrap()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        // byte order: uppercase sorts before lowercase
        assert_eq!(got, vec!["Z.env.age", "a.env.age", "b.env.age"]);
        assert_eq!(scope_label(&OsString::from("a.env.age")), "a");
    }
}
