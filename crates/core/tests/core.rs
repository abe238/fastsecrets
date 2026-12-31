//! The core against the repository's committed age files (tests/fixtures, written by stock
//! Go age and age-plugin-se) and against files built here: refusals (T3), recipients (T4),
//! the shared vectors (T6), the header limit (T13), keys, and the atomic write.
//!
//! Plain text and key text are compared with `assert!(a == b)`, never `assert_eq!`, so a
//! failure message never prints them.

use std::cell::RefCell;
use std::io::Write;
use std::path::PathBuf;

use fastsecrets_core::{
    check, decrypt, encrypt, generate_key, inspect, parse_key_file, parse_recipients, timing, write_file, FileKey,
    Opened, MAX_HEADER,
};

fn fixture(name: &str) -> Vec<u8> {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "tests", "fixtures", name].iter().collect();
    std::fs::read(&p).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn chip_example() -> String {
    include_str!("chip-example.recipient").trim().to_string()
}

fn plain() -> Vec<u8> {
    fixture("vector.plain")
}

fn test_key() -> FileKey {
    parse_key_file(&fixture("pq-test.identity")).unwrap()
}

fn new_key() -> FileKey {
    parse_key_file(generate_key().0.as_bytes()).unwrap()
}

fn open(file: &[u8], key: &FileKey) -> Opened {
    decrypt(file, &[key.identity() as &dyn age::Identity])
}

fn is_plain(o: &Opened, want: &[u8]) -> bool {
    matches!(o, Opened::Plain(p) if p[..] == *want)
}

fn armored(bin: &[u8]) -> Vec<u8> {
    use age::armor::{ArmoredWriter, Format};
    let mut out = Vec::new();
    let mut w = ArmoredWriter::wrap_output(&mut out, Format::AsciiArmor).unwrap();
    w.write_all(bin).unwrap();
    w.finish().unwrap();
    out
}

/// A binary file split into its header lines (without newlines) and the rest (from the
/// MAC line on).
fn split(ct: &[u8]) -> (Vec<Vec<u8>>, Vec<u8>) {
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

/// The entries of a header as (stanza line, body lines).
fn entries(lines: &[Vec<u8>]) -> Vec<Vec<Vec<u8>>> {
    let mut out: Vec<Vec<Vec<u8>>> = Vec::new();
    for l in &lines[1..] {
        if l.starts_with(b"-> ") {
            out.push(vec![l.clone()]);
        } else {
            out.last_mut().unwrap().push(l.clone());
        }
    }
    out
}

/// The Go age 1.4.0 PQ file rebuilt with other entries (MAC no longer valid: the policy
/// must refuse before any key is tried, so the MAC is never reached).
fn pq_with(f: impl Fn(&mut Vec<Vec<Vec<u8>>>)) -> Vec<u8> {
    let (lines, rest) = split(&fixture("pq-go-age-1.4.0.age"));
    let mut e = entries(&lines);
    f(&mut e);
    let mut out = vec![lines[0].clone()];
    // age writes an empty last body line as a bare newline: keep it.
    for entry in e {
        out.extend(entry);
    }
    join(&out, &rest)
}

fn x25519_entry() -> Vec<Vec<u8>> {
    let (lines, _) = split(&fixture("x25519-go-age-1.4.0.age"));
    entries(&lines).remove(0)
}

fn grease(tag: &str) -> Vec<Vec<u8>> {
    vec![format!("-> {tag}-grease").into_bytes(), Vec::new()]
}

fn passphrase_file() -> Vec<u8> {
    let mut r = age::scrypt::Recipient::new("not a secret".to_string().into());
    r.set_work_factor(2);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(&plain()).unwrap();
    w.finish().unwrap();
    out
}

/// T3: every bad file is refused, with the test key (which opens the PQ entry in the
/// rebuilt files) offered, and no plain text comes out. Armored forms too.
#[test]
fn bad_files_are_refused() {
    let key = test_key();
    let mut cases: Vec<(String, Vec<u8>, &str)> = Vec::new();
    for f in [
        "x25519-go-age-1.3.2.age",
        "x25519-go-age-1.4.0.age",
        "p256tag-go-age-1.3.2.age",
        "p256tagv2-go-age-1.4.0.age",
        "piv-p256-age-1.3.2-plugin-0.2.1.age",
        "piv-p256-age-1.4.0-plugin-0.3.0.age",
        "p256tag-x25519-go-age-1.3.2.age",
        "p256tagv2-x25519-go-age-1.4.0.age",
        "p256tagv2-armored-go-age-1.4.0.age",
    ] {
        cases.push((format!("classic: {f}"), fixture(f), "not an allowed post-quantum type"));
    }
    cases.push(("mixed: X25519 after PQ".into(), pq_with(|e| e.push(x25519_entry())), "not an allowed"));
    cases.push(("mixed: X25519 before PQ".into(), pq_with(|e| e.insert(0, x25519_entry())), "not an allowed"));
    let renamed = |to: &'static str| {
        pq_with(move |e| {
            let l = &mut e[0][0];
            *l = [format!("-> {to}").as_bytes(), &l[b"-> mlkem768x25519".len()..]].concat();
        })
    };
    cases.push(("unknown type".into(), renamed("mlkem1024x448"), "not an allowed"));
    cases.push(("type in upper case".into(), renamed("MLKEM768X25519"), "not an allowed"));
    cases.push(("old chip PQ type v1".into(), renamed("mlkem768p256tag"), "not an allowed"));
    cases.push(("type with an escape and a direction mark".into(), renamed("x\u{1b}[2J\u{202e}y"), "not an allowed"));
    cases.push(("filler only".into(), pq_with(|e| *e = vec![grease("a")]), "no post-quantum entry"));
    cases.push(("no entry at all".into(), pq_with(|e| e.clear()), "no post-quantum entry"));
    cases.push(("two fillers".into(), pq_with(|e| e.extend([grease("a"), grease("b")])), "2 filler entries"));
    cases.push(("over the limit".into(), pq_with(|e| { let first = e[0].clone(); *e = vec![first; 43]; }), "over the limit"));
    cases.push(("passphrase file".into(), passphrase_file(), "passphrase"));
    let armored_cases: Vec<_> = cases
        .iter()
        .filter(|(_, ct, _)| ct.starts_with(b"age-encryption.org/v1\n"))
        .map(|(what, ct, why)| (format!("armored {what}"), armored(ct), *why))
        .collect();
    cases.extend(armored_cases);
    for (what, ct, why) in &cases {
        match open(ct, &key) {
            Opened::Refused(r) => {
                assert!(r.contains(why), "{what}: {r}");
                assert!(r.chars().all(|c| c.is_ascii_graphic() || c == ' '), "{what}: one line of printable ASCII");
                assert_eq!(check(&inspect(ct).unwrap()), Err(r), "{what}: inspect agrees");
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    // The rebuilt files hold a PQ entry the test key opens: refused only by the policy.
    let control = pq_with(|_| {});
    assert!(is_plain(&open(&control, &key), &plain()));
}

/// The limit is on bytes: a header of exactly 65,536 bytes passes the policy, one more is
/// refused. (The padded entry breaks the MAC, so the first is an error, not plain text.)
#[test]
fn header_limit_is_exact() {
    let padded = |k: usize| pq_with(move |e| e.push(vec![format!("-> a-grease {}", "x".repeat(k)).into_bytes(), Vec::new()]));
    let base = inspect(&padded(0)).unwrap().len;
    let at = padded(MAX_HEADER - base);
    assert_eq!(inspect(&at).unwrap().len, MAX_HEADER);
    assert!(check(&inspect(&at).unwrap()).is_ok());
    assert!(matches!(open(&at, &test_key()), Opened::Error(_)));
    let over = padded(MAX_HEADER - base + 1);
    assert!(matches!(open(&over, &test_key()), Opened::Refused(r) if r.contains("65537 bytes")));
}

/// What `inspect` reports is what age itself parsed: an identity that records every
/// stanza age hands it, on every committed binary file.
#[test]
fn inspect_matches_what_age_parses() {
    struct Recorder(RefCell<Vec<String>>);
    impl age::Identity for Recorder {
        fn unwrap_stanza(
            &self,
            s: &age_core::format::Stanza,
        ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
            self.0.borrow_mut().push(s.tag.clone());
            None
        }
    }
    let mut files: Vec<Vec<u8>> = [
        "x25519-go-age-1.3.2.age",
        "x25519-go-age-1.4.0.age",
        "p256tag-go-age-1.3.2.age",
        "p256tagv2-go-age-1.4.0.age",
        "piv-p256-age-1.3.2-plugin-0.2.1.age",
        "piv-p256-age-1.4.0-plugin-0.3.0.age",
        "p256tag-x25519-go-age-1.3.2.age",
        "p256tagv2-x25519-go-age-1.4.0.age",
        "pq-go-age-1.3.2.age",
        "pq-go-age-1.4.0.age",
    ]
    .iter()
    .map(|f| fixture(f))
    .collect();
    let r = parse_recipients(format!("{}\n{}\n", test_key().recipient(), chip_example()).as_bytes()).unwrap();
    files.push(encrypt(&plain(), &r).unwrap());
    for ct in &files {
        let rec = Recorder(RefCell::new(Vec::new()));
        let d = age::Decryptor::new_buffered(&ct[..]).unwrap();
        assert!(matches!(d.decrypt(std::iter::once(&rec as &dyn age::Identity)), Err(age::DecryptError::NoMatchingKeys)));
        assert_eq!(inspect(ct).unwrap().types, rec.0.into_inner());
    }
}

/// T6 and the round trip with stock Go age: the PQ vectors from Go age 1.3.2 and 1.4.0
/// open with the committed test key and nothing else; changed and cut copies never open.
#[test]
fn go_age_vectors() {
    let key = test_key();
    for f in ["pq-go-age-1.3.2.age", "pq-go-age-1.4.0.age"] {
        let ct = fixture(f);
        let h = inspect(&ct).unwrap();
        assert_eq!((h.types.clone(), h.real, h.filler), (vec!["mlkem768x25519".to_string()], 1, 0), "{f}");
        assert!(is_plain(&open(&ct, &key), &plain()), "{f}");
        assert!(is_plain(&open(&armored(&ct), &key), &plain()), "{f} armored");
        assert!(matches!(open(&ct, &new_key()), Opened::NotForThisKey), "{f}");
        for i in (0..ct.len()).step_by(7) {
            for flip in [0x01u8, 0x80] {
                let mut m = ct.clone();
                m[i] ^= flip;
                assert!(!matches!(open(&m, &key), Opened::Plain(_)), "{f}: byte {i} ^ {flip:#x} still opens");
            }
        }
        for cut in (0..ct.len()).step_by(7) {
            assert!(!matches!(open(&ct[..cut], &key), Opened::Plain(_)), "{f}: cut at {cut}");
        }
        assert!(matches!(open(&[&ct[..], b"\n"].concat(), &key), Opened::Error(_)), "{f}: extended");
    }
    // The committed key's recipient is the one in its own comment line.
    let text = String::from_utf8(fixture("pq-test.identity")).unwrap();
    assert!(text.lines().any(|l| l == format!("# public key: {}", key.recipient())));
}

/// Files this crate writes open with the key and match what a store needs: one real
/// entry per recipient, one filler, the policy passes; a multi-chunk payload cut anywhere
/// gives no plain text.
#[test]
fn round_trip() {
    let key = test_key();
    let r = parse_recipients(format!("# a comment\n\n{}\r\n", key.recipient()).as_bytes()).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    for p in [Vec::new(), plain(), big.clone()] {
        let p = &p[..];
        let ct = encrypt(p, &r).unwrap();
        let h = inspect(&ct).unwrap();
        assert_eq!((h.real, h.filler), (1, 1));
        assert!(is_plain(&open(&ct, &key), p));
        assert!(is_plain(&open(&armored(&ct), &key), p));
        assert!(matches!(open(&ct, &new_key()), Opened::NotForThisKey));
    }
    let ct = encrypt(&big, &r).unwrap();
    let payload = inspect(&ct).unwrap().len;
    for cut in [payload, payload + 16, payload + 16 + 65536, payload + 16 + 65536 + 16, ct.len() - 16, ct.len() - 1] {
        assert!(matches!(open(&ct[..cut], &key), Opened::Error(_)), "cut at {cut}");
    }
    assert!(matches!(open(b"not an age file", &key), Opened::Error(_)));
    assert!(matches!(open(b"-----BEGIN AGE ENCRYPTED FILE-----\n!!\n", &key), Opened::Error(_)));
    // No plain text in a Debug of the result.
    let shown = format!("{:?}", open(&ct, &key));
    assert!(shown == format!("Plain({} bytes)", big.len()));
}

/// T13: 41 file keys write and read; one more is refused before anything is written.
/// A chip recipient mixed in, on both sides of the limit.
#[test]
fn recipient_limit() {
    let keys: Vec<FileKey> = (0..42).map(|_| new_key()).collect();
    let list = |n: usize, chip: bool| {
        let mut s: String = keys[..n].iter().map(|k| format!("{}\n", k.recipient())).collect();
        if chip {
            s += &chip_example();
        }
        parse_recipients(s.as_bytes()).unwrap()
    };
    let ok = |n: usize, chip: bool| {
        let r = list(n, chip);
        assert!(r.header_bytes() <= MAX_HEADER, "{n} file keys, chip {chip}");
        let ct = encrypt(&plain(), &r).unwrap();
        let h = inspect(&ct).unwrap();
        assert_eq!((h.real, h.filler), (n + chip as usize, 1));
        assert!(h.len <= r.header_bytes() && h.len <= MAX_HEADER);
        for k in [&keys[0], &keys[n / 2], &keys[n - 1]] {
            assert!(is_plain(&open(&ct, k), &plain()), "{n} file keys, chip {chip}");
        }
        assert!(matches!(open(&ct, &keys[41]), Opened::NotForThisKey) || n == 42);
    };
    let refused = |n: usize, chip: bool| {
        let e = encrypt(&plain(), &list(n, chip)).unwrap_err();
        assert!(e.contains("over the limit"), "{n} file keys, chip {chip}: {e}");
    };
    ok(41, false);
    refused(42, false);
    ok(40, true);
    refused(41, true);
    // A chip entry alone: written, and a file key is not for it.
    let ct = encrypt(&plain(), &parse_recipients(chip_example().as_bytes()).unwrap()).unwrap();
    assert_eq!(inspect(&ct).unwrap().types[0], "mlkem768p256tagv2");
    assert!(matches!(open(&ct, &keys[0]), Opened::NotForThisKey));
}

/// T4: a classic key, a repeated key, anything not post-quantum stops the list and names
/// the line, showing no more than its first 12 characters.
#[test]
fn recipients_file() {
    let (a, b) = (new_key(), new_key());
    let (a, b) = (a.recipient(), b.recipient());
    let chip = chip_example();
    let r = parse_recipients(format!("# machines\n{a}\n\n  {b}  \r\n# chip\n{chip}\n").as_bytes()).unwrap();
    assert_eq!(r.len(), 3);
    // The recipient of the committed classic test key (a key that protects nothing).
    let classic_key = String::from_utf8(fixture("x25519-test.identity")).unwrap();
    let x25519 = classic_key.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap();
    let ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHsKLqeplhpW+uObz5dvMgjz1OxfM/XXUB+VHtZ6isGN";
    let secret = generate_key().0;
    let secret_line = secret.lines().last().unwrap().to_string();
    let cases: Vec<(&str, String, &str, &str)> = vec![
        ("classic X25519", format!("{a}\n# old\n{x25519}\n"), "line 3:", x25519),
        ("ssh key", format!("{ssh}\n"), "line 1:", ssh),
        ("repeated", format!("{a}\n{b}\n\n{a}\n"), "line 4: the same recipient as line 1", a),
        ("repeated chip", format!("{chip}\n{chip}\n"), "line 2: the same recipient as line 1", chip.as_str()),
        ("upper case repeat", format!("{a}\n{}\n", a.to_uppercase()), "line 2:", a),
        // A last character that differs from the one there: about one key in 32 ends in x.
        ("damaged", format!("{}{}\n", &a[..a.len() - 1], if a.ends_with('x') { "q" } else { "x" }), "line 1: not a valid", a),
        ("a secret key pasted", format!("{a}\n{secret_line}\n"), "line 2:", secret_line.as_str()),
        // The classic tag recipient of the age crate's own tests (public test data).
        ("old chip key", "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e\n".into(), "line 1:", "age1tag1qt8lw0ual6avlwmwatk888"),
        ("only comments", "# none\n\n".into(), "no recipients", ""),
    ];
    for (what, text, want, line) in &cases {
        let e = parse_recipients(text.as_bytes()).unwrap_err();
        assert!(e.contains(want), "{what}: {e}");
        if line.len() > 12 {
            // never more than the first 12 characters of the line
            assert!(!e.contains(&line[..13]), "{what}");
        }
    }
    // Not UTF-8: named, nothing shown.
    assert_eq!(parse_recipients(b"\xff\xfe\n").unwrap_err(), "line 1: not text");
    // A comment may hold any bytes, as with stock age: it is skipped before the text check.
    let r = parse_recipients(&[&b"# Jos\xe9\n \t# \xff\n"[..], a.as_bytes(), &b"\n"[..]].concat()).unwrap();
    assert_eq!(r.len(), 1);
}

/// Keys: a new key is in the standard format and reads back; key text never appears in
/// Debug output or an error.
#[test]
fn keys() {
    let (text, recipient) = generate_key();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("# created: ") && lines[0].ends_with('Z'));
    assert!(lines[1] == format!("# public key: {recipient}"));
    assert!(lines[2].starts_with("AGE-SECRET-KEY-PQ-1"));
    assert!(recipient.starts_with("age1pq1"));
    let k = parse_key_file(text.as_bytes()).unwrap();
    assert!(k.recipient() == recipient);
    let shown = format!("{k:?}");
    assert!(shown.contains(&recipient) && !shown.contains("SECRET"));
    // an encrypted file to the new recipient opens with the parsed key
    let ct = encrypt(b"v", &parse_recipients(recipient.as_bytes()).unwrap()).unwrap();
    assert!(is_plain(&open(&ct, &k), b"v"));

    let secret = lines[2];
    let swap = if &secret[30..31] == "Q" { "P" } else { "Q" };
    let damaged = format!("{}{swap}{}", &secret[..30], &secret[31..]);
    // Made up: the classic key prefix and filler letters, no key inside.
    let classic = "AGE-SECRET-KEY-1MADEUPLINEFORTHISTESTNOKEYINSIDE";
    for (what, file, want) in [
        ("damaged", format!("# c\n{damaged}\n"), "line 2: a damaged"),
        ("two keys", format!("{secret}\n{secret}\n"), "line 2: a second key"),
        ("classic key", format!("{classic}\n"), "line 1: not a post-quantum file key"),
        // Made up: the chip key prefix and filler letters, no key inside.
        ("chip identity", "AGE-PLUGIN-SE-1MADEUPLINEFORTHISTESTNOKEYINSIDE\n".into(), "line 1: not a post-quantum file key"),
        ("empty", "# nothing\n".into(), "no key in the key file"),
    ] {
        let e = parse_key_file(file.as_bytes()).unwrap_err();
        assert!(e.contains(want), "{what}: {e}");
        assert!(!e.contains("SECRET-KEY") && !e.contains("PLUGIN-SE"), "{what}: key text in the error");
    }

    // The line rules, row for row what stock age 1.3.2 and 1.4.0 do with the same key file
    // (what comes before the key, what comes after it, whether the file reads).
    let rows: [(&str, &[u8], &[u8], bool); 12] = [
        ("the key and a newline", b"", b"\n", true),
        ("CRLF line ends", b"# c\r\n\r\n", b"\r\n", true),
        ("no newline at the end", b"", b"", true),
        ("a comment that is not UTF-8", b"# Jos\xe9\n", b"\n", true),
        ("a NUL byte in a comment", b"# a\x00b\n", b"\n", true),
        ("a space after the key", b"", b" \n", false),
        ("a tab after the key", b"", b"\t\n", false),
        ("a space before the key", b" ", b"\n", false),
        ("a line of spaces", b"", b"\n   \n", false),
        ("a space before a comment", b" # c\n", b"\n", false),
        ("a byte-order mark", b"\xef\xbb\xbf", b"\n", false),
        ("two carriage returns", b"", b"\r\r\n", false),
    ];
    for (what, before, after, reads) in rows {
        let got = parse_key_file(&[before, secret.as_bytes(), after].concat());
        assert_eq!(got.is_ok(), reads, "{what}");
        if let Err(e) = got {
            assert!(!e.contains("SECRET-KEY"), "{what}: key text in the error");
        }
    }
}

/// B4: the write goes to a temp name in the same folder and is renamed; it replaces an
/// existing file and leaves nothing else behind, also when it fails.
#[test]
fn atomic_write() {
    let dir = std::env::temp_dir().join(format!("fastsecrets-core-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("scope.env.age");
    write_file(&path, b"first").unwrap();
    write_file(&path, b"second").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"second");
    let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(names, vec![std::ffi::OsString::from("scope.env.age")]);
    assert!(write_file(&dir.join("missing").join("x.age"), b"x").is_err());
    // a target that is a folder: the rename fails and the temp file is removed
    std::fs::create_dir(dir.join("taken")).unwrap();
    std::fs::write(dir.join("taken").join("keep"), b"k").unwrap();
    assert!(write_file(&dir.join("taken"), b"x").is_err());
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, vec![std::ffi::OsString::from("scope.env.age"), "taken".into()]);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The data-independent-timing mode is on during the unwrap itself, not only at the edges
/// of `decrypt`: an identity around the real key records the bit when age hands it the
/// entry, then unwraps with the real key. Afterwards the bit is what it was before.
#[test]
fn timing_mode_is_on_during_the_unwrap() {
    struct Probe<'a> {
        key: &'a fastsecrets_core::Identity,
        seen: std::cell::Cell<Option<bool>>,
    }
    impl age::Identity for Probe<'_> {
        fn unwrap_stanza(
            &self,
            s: &age_core::format::Stanza,
        ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
            self.seen.set(Some(timing::is_on()));
            self.key.unwrap_stanza(s)
        }
    }
    println!("timing mode (DIT) available here: {}", timing::available());
    let key = test_key();
    let probe = Probe { key: key.identity(), seen: std::cell::Cell::new(None) };
    let before = timing::is_on();
    let opened = decrypt(&fixture("pq-go-age-1.4.0.age"), &[&probe as &dyn age::Identity]);
    assert!(is_plain(&opened, &plain()), "the probe identity opens the file");
    // Some: the probe was called at all, so a machine without the mode cannot pass blind.
    assert_eq!(probe.seen.get(), Some(timing::available()));
    assert_eq!(timing::is_on(), before);
}
