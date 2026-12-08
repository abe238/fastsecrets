//! The four hidden operations for the bash helpers (plan 5.4): `_encrypt`, `_decrypt`,
//! `_inspect`, `_pubkey`, in a sandbox, with post-quantum keys generated here and the
//! committed files under tests/fixtures. Stock age is called by an explicit path only.
//!
//! Plain text is compared with `assert!(a == b)`, never `assert_eq!`, so a failure
//! message never prints it.

mod common;
use common::{code, fixture, read, Sandbox};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Runs `fastsecrets ARGS...` in the sandbox with `stdin` on standard input.
fn op(s: &Sandbox, args: &[&std::ffi::OsStr], stdin: &[u8]) -> Output {
    let mut c = s.cmd().args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut w = c.stdin.take().unwrap();
    let input = stdin.to_vec();
    // From a thread, so a large input cannot deadlock against a full output pipe.
    let feeder = std::thread::spawn(move || {
        let _ = w.write_all(&input);
    });
    let o = c.wait_with_output().unwrap();
    feeder.join().unwrap();
    o
}

fn os(p: &Path) -> &std::ffi::OsStr {
    p.as_os_str()
}

fn stock_age() -> Option<PathBuf> {
    ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"].iter().map(PathBuf::from).find(|p| p.is_file())
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

/// Neither log is ever written by a hidden operation.
fn no_logs(s: &Sandbox) {
    assert!(!s.state().join("access.log").exists() && !s.state().join("fast.log").exists());
}

/// Values used in the round trips: short, with NUL bytes, and 1 MB.
fn values() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("short", b"A=dummy-1\n".to_vec()),
        ("with NUL bytes", b"A=a\x00b\x00\nB=\x00\n".to_vec()),
        ("1 MB", (0..1_000_000u32).map(|i| b'a' + (i % 26) as u8).collect()),
    ]
}

/// T7 in small: `_encrypt` then stock `age -d`, and stock `age -R` then `_decrypt`, give
/// the plain text back, byte for byte (no byte stripped).
#[test]
fn encrypt_and_decrypt_round_trip_with_stock_age() {
    let s = Sandbox::new("hop-rt");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let rcpt = dir.join("all.txt");
    std::fs::write(&rcpt, format!("# this machine\n{}\n", s.recipient)).unwrap();
    let age = stock_age();
    if age.is_none() {
        println!("stock age not found at an explicit path: the stock-age half was skipped");
    }
    for (what, plain) in values() {
        let out = dir.join("all.env.age");
        let o = op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&out)], &plain);
        assert_eq!(code(&o), 0, "{what}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(o.stdout.is_empty() && o.stderr.is_empty(), "{what}");
        let o = op(&s, &[os(Path::new("_decrypt")), os(&out)], b"");
        assert_eq!(code(&o), 0, "{what}");
        assert!(o.stdout == plain, "{what}: _decrypt gave other bytes");
        let Some(age) = &age else { continue };
        let o = Command::new(age).arg("-d").arg("-i").arg(s.key()).arg(&out).env_clear().output().unwrap();
        assert_eq!(code(&o), 0, "{what}: stock age -d");
        assert!(o.stdout == plain, "{what}: stock age -d gave other bytes");
        let theirs = dir.join("theirs.env.age");
        let mut c = Command::new(age).arg("-R").arg(&rcpt).arg("-o").arg(&theirs).env_clear().stdin(Stdio::piped()).spawn().unwrap();
        c.stdin.take().unwrap().write_all(&plain).unwrap();
        assert!(c.wait().unwrap().success(), "{what}: stock age -R");
        let o = op(&s, &[os(Path::new("_decrypt")), os(&theirs)], b"");
        assert_eq!(code(&o), 0, "{what}: _decrypt of a stock age file");
        assert!(o.stdout == plain, "{what}: _decrypt of a stock age file gave other bytes");
    }
    no_logs(&s);
}

/// D4, B4: a recipients file with a classic recipient or a repeated one is refused with
/// the line named; nothing is written, no temp file is left, and an existing OUT_FILE is
/// left as it was. A good write replaces OUT_FILE.
#[test]
fn encrypt_refuses_a_bad_recipients_list_and_writes_nothing() {
    let s = Sandbox::new("hop-rcpt");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let rcpt = dir.join("r.txt");
    let out = dir.join("scope.env.age");
    // The classic recipient of the committed test key (tests/fixtures, protects nothing).
    let classic_key = String::from_utf8(fixture("x25519-test.identity")).unwrap();
    let classic = classic_key.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap().to_string();
    let me = s.recipient.to_string();
    let enc = |plain: &[u8]| op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&out)], plain);
    for (what, list, want) in [
        ("classic recipient", format!("{me}\n# old\n{classic}\n"), "line 3: not a post-quantum recipient"),
        ("repeated recipient", format!("{me}\n\n{me}\n"), "line 3: the same recipient as line 1"),
        ("no recipient", "# none\n".to_string(), "no recipients"),
    ] {
        std::fs::write(&rcpt, list).unwrap();
        let o = enc(b"A=1\n");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (1, 0, 1), "{what}: {err}");
        assert!(err.contains(want), "{what}: {err}");
        assert_eq!(names_in(&dir), ["r.txt"], "{what}: something was written");
    }
    // A good list writes; a second good write replaces the file.
    std::fs::write(&rcpt, format!("{me}\n")).unwrap();
    assert_eq!(code(&enc(b"A=first\n")), 0);
    assert_eq!(code(&enc(b"A=second\n")), 0);
    let o = op(&s, &[os(Path::new("_decrypt")), os(&out)], b"");
    assert!(code(&o) == 0 && o.stdout == b"A=second\n");
    assert_eq!(names_in(&dir), ["r.txt", "scope.env.age"]);
    // A refusal leaves the existing file as it was.
    let before = read(&out);
    std::fs::write(&rcpt, format!("{me}\n{classic}\n")).unwrap();
    assert_eq!(code(&enc(b"A=third\n")), 1);
    assert!(read(&out) == before, "a refused write changed OUT_FILE");
    assert_eq!(names_in(&dir), ["r.txt", "scope.env.age"]);
    // Usage: two paths, no more, no less.
    for args in [&["_encrypt"][..], &["_encrypt", "r.txt"], &["_encrypt", "a", "b", "c"]] {
        let o = s.cmd().args(args).output().unwrap();
        assert_eq!(code(&o), 2, "{args:?}");
    }
    no_logs(&s);
}

/// D14, T13: 41 file keys write and read back; 42 stop before anything is written.
#[test]
fn encrypt_checks_the_header_limit_before_writing() {
    let s = Sandbox::new("hop-limit");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let rcpt = dir.join("r.txt");
    let out = dir.join("scope.env.age");
    // Keys generated for this test only; the sandbox's own key is the first.
    let mut list = format!("{}\n", s.recipient);
    for _ in 1..41 {
        list += &format!("{}\n", fastsecrets::pq::generate_key().1);
    }
    std::fs::write(&rcpt, &list).unwrap();
    let o = op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&out)], b"A=1\n");
    assert_eq!(code(&o), 0, "41 keys: {}", String::from_utf8_lossy(&o.stderr));
    let o = op(&s, &[os(Path::new("_decrypt")), os(&out)], b"");
    assert!(code(&o) == 0 && o.stdout == b"A=1\n", "41 keys read back");
    let o = op(&s, &[os(Path::new("_inspect")), os(&out)], b"");
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("real 41\n"), "{}", String::from_utf8_lossy(&o.stdout));
    std::fs::remove_file(&out).unwrap();
    list += &format!("{}\n", fastsecrets::pq::generate_key().1);
    std::fs::write(&rcpt, &list).unwrap();
    let o = op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&out)], b"A=1\n");
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(code(&o), 1, "42 keys: {err}");
    assert!(err.contains("42 recipients") && err.contains("over the limit of 65536"), "{err}");
    assert_eq!(names_in(&dir), ["r.txt"], "42 keys: something was written");
}

/// Plan 5.5 item 5: with a `recovery.pub` in the store, `_encrypt` writes only to a list
/// that holds the recorded key; a `recovery.pub` that is not exactly one post-quantum
/// file-key recipient stops every write. Without one, nothing changes. A refusal is one
/// line, exit 1, and nothing written.
#[test]
fn encrypt_keeps_the_recorded_recovery_key_on_every_list() {
    let s = Sandbox::new("hop-recov");
    let top = s.home().join(".fastsecrets/store");
    std::fs::create_dir(top.join("recipients")).unwrap();
    let rcpt = top.join("recipients/work.txt");
    let out = s.store().join("work.env.age");
    let pubf = top.join("recovery.pub");
    let me = s.recipient.to_string();
    let (_, recovery) = fastsecrets::pq::generate_key();
    let (_, other) = fastsecrets::pq::generate_key();
    let enc = || op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&out)], b"A=1\n");
    let refused = |what: &str, want: &str| {
        let o = enc();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (1, 0, 1), "{what}: {err}");
        assert!(err.contains(want), "{what}: {err}");
        assert!(names_in(&s.store()).is_empty(), "{what}: something was written");
    };
    // No recovery.pub: a list without the key writes, as before.
    std::fs::write(&rcpt, format!("{me}\n")).unwrap();
    assert_eq!(code(&enc()), 0);
    std::fs::remove_file(&out).unwrap();
    // Recorded: a list without it is refused and names the fix for this scope.
    std::fs::write(&pubf, format!("{recovery}\n")).unwrap();
    refused("list without the key", "work.txt lacks the recovery key recorded in");
    refused("list without the key", "run: fastsecrets edit --reencrypt work");
    // The list holds it, under the comment line `recovery init` writes: it writes, and the
    // file still opens with this machine's key.
    std::fs::write(&rcpt, format!("{me}\n# recovery (offline key in a passphrase-locked file)\n{recovery}\n")).unwrap();
    assert_eq!(code(&enc()), 0);
    let o = op(&s, &[os(Path::new("_decrypt")), os(&out)], b"");
    assert!(code(&o) == 0 && o.stdout == b"A=1\n");
    std::fs::remove_file(&out).unwrap();
    // A recovery.pub that is not one post-quantum file-key recipient stops every write,
    // even to a list that holds every key it names.
    let chip = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/crates/core/tests/chip-example.recipient")).unwrap();
    std::fs::write(&rcpt, format!("{me}\n{recovery}\n{other}\n")).unwrap();
    for (what, text, want) in [
        ("two recipients", format!("{recovery}\n{other}\n"), "2 recipients"),
        ("a chip key", chip.clone(), "a chip key"),
        ("empty", String::new(), "no recipients"),
        ("not a recipient", "hello\n".to_string(), "not a post-quantum recipient"),
    ] {
        std::fs::write(&pubf, text).unwrap();
        refused(what, "recovery.pub is refused");
        refused(what, want);
    }
    std::fs::write(&pubf, vec![b'#'; 64 * 1024 + 1]).unwrap();
    refused("too large", "cannot read");
    std::fs::remove_file(&pubf).unwrap();
    std::fs::create_dir(&pubf).unwrap();
    refused("a folder", "cannot read");
    std::fs::remove_dir(&pubf).unwrap();
    std::os::unix::fs::symlink(s.root.join("nowhere"), &pubf).unwrap();
    refused("a link that leads nowhere", "cannot read");
    no_logs(&s);
}

/// Each result code of `_decrypt` once, and nothing on standard output unless it is 0.
#[test]
fn decrypt_result_codes() {
    let s = Sandbox::new("hop-dec");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let mine = dir.join("mine.age");
    std::fs::write(&mine, common::encrypt(&s.recipient, b"A=1\n")).unwrap();
    let other = dir.join("other.age");
    std::fs::write(&other, common::encrypt(&age::pq::Identity::generate().to_public(), b"A=2\n")).unwrap();
    let garbage = dir.join("garbage.age");
    std::fs::write(&garbage, b"not an age file").unwrap();
    let classic = dir.join("classic.age");
    std::fs::write(&classic, fixture("x25519-go-age-1.4.0.age")).unwrap();
    let dec = |f: &Path| op(&s, &[os(Path::new("_decrypt")), os(f)], b"");
    let o = dec(&mine);
    assert!(code(&o) == 0 && o.stdout == b"A=1\n");
    for (f, want, why) in [
        (&other, 3, "not for this key"),
        (&classic, 4, "refused: entry type \"X25519\" is not an allowed post-quantum type"),
        (&garbage, 1, "not an age file"),
        (&dir.join("missing.age"), 1, "cannot read"),
    ] {
        let o = dec(f);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (want, 0, 1), "{}: {err}", f.display());
        assert!(err.contains(why), "{err}");
    }
    // A 1 MB file cut inside its payload: nothing is written before the whole file has
    // checked out (plan 5.4), so standard output stays empty.
    let big: Vec<u8> = (0..1_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let whole = common::encrypt(&s.recipient, &big);
    let cut = dir.join("cut.age");
    std::fs::write(&cut, &whole[..whole.len() - 100_000]).unwrap();
    let o = dec(&cut);
    assert_eq!((code(&o), o.stdout.len()), (1, 0), "a file cut inside its payload");
    assert!(String::from_utf8_lossy(&o.stderr).contains("the payload does not check out"));
    // A key file the reader refuses: 1, before the file is looked at.
    std::fs::write(s.key(), fixture("x25519-test.identity")).unwrap();
    let o = dec(&mine);
    assert_eq!((code(&o), o.stdout.len()), (1, 0));
    assert!(String::from_utf8_lossy(&o.stderr).contains("a classic key"));
    assert_eq!(code(&s.cmd().arg("_decrypt").output().unwrap()), 2);
    no_logs(&s);
}

/// `_inspect` on the committed files, with no key file at all: counts, types and the
/// policy line; 0 only for a header that passes the policy.
#[test]
fn inspect_the_committed_files_without_a_key() {
    let s = Sandbox::new("hop-insp");
    std::fs::remove_file(s.key()).unwrap();
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    for (name, want_code, real, filler, types, policy) in [
        ("pq-go-age-1.4.0.age", 0, 1, 0, "mlkem768x25519", "policy ok"),
        ("pq-go-age-1.3.2.age", 0, 1, 0, "mlkem768x25519", "policy ok"),
        ("x25519-go-age-1.4.0.age", 1, 1, 0, "X25519", "policy refused: entry type \"X25519\" is not an allowed post-quantum type"),
        ("p256tagv2-x25519-go-age-1.4.0.age", 1, 2, 0, "p256tagv2 X25519", "policy refused: entry type \"p256tagv2\""),
        ("p256tagv2-armored-go-age-1.4.0.age", 1, 1, 0, "p256tagv2", "policy refused: entry type \"p256tagv2\""),
    ] {
        let bytes = fixture(name);
        let f = dir.join(name);
        std::fs::write(&f, &bytes).unwrap();
        let o = s.cmd().arg("_inspect").arg(&f).output().unwrap();
        let out = String::from_utf8(o.stdout.clone()).unwrap();
        assert_eq!(code(&o), want_code, "{name}: {out}");
        let len = fastsecrets::pq::inspect(&bytes).unwrap().len;
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 5, "{name}: {out}");
        assert_eq!(lines[..4], [format!("real {real}"), format!("filler {filler}"), format!("header-bytes {len}"), format!("types {types}")], "{name}");
        assert!(lines[4].starts_with(policy), "{name}: {out}");
    }
    // A file this tool writes: one real entry and one filler.
    let rcpt = dir.join("r.txt");
    std::fs::write(&rcpt, format!("{}\n", s.recipient)).unwrap();
    let mine = dir.join("mine.age");
    assert_eq!(code(&op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&mine)], b"A=1\n")), 0);
    let o = s.cmd().arg("_inspect").arg(&mine).output().unwrap();
    let out = String::from_utf8(o.stdout.clone()).unwrap();
    assert!(code(&o) == 0 && out.starts_with("real 1\nfiller 1\n") && out.ends_with("policy ok\n"), "{out}");
    // No readable age header: 1, one line on standard error, nothing on standard output.
    for bad in [&b"not an age file"[..], b""] {
        let f = dir.join("bad.age");
        std::fs::write(&f, bad).unwrap();
        let o = s.cmd().arg("_inspect").arg(&f).output().unwrap();
        assert_eq!((code(&o), o.stdout.len(), String::from_utf8_lossy(&o.stderr).lines().count()), (1, 0, 1));
    }
    // A type with control characters is shown with them replaced.
    let f = dir.join("odd.age");
    std::fs::write(&f, b"age-encryption.org/v1\n-> x\x1b[2Jy\n\n--- AAAA\n").unwrap();
    let o = s.cmd().arg("_inspect").arg(&f).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("types x?[2Jy\n") && code(&o) == 1);
    assert_eq!(code(&s.cmd().args(["_inspect", "a", "b"]).output().unwrap()), 2);
    no_logs(&s);
}

/// `_pubkey` equals the key file's own `# public key:` comment, for the configured key
/// and for one named by path; a key file the reader refuses is 1.
#[test]
fn pubkey_matches_the_key_files_comment() {
    let s = Sandbox::new("hop-pub");
    let comment = |p: &Path| {
        let text = String::from_utf8(read(p)).unwrap();
        text.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap().to_string()
    };
    let o = s.cmd().arg("_pubkey").output().unwrap();
    assert_eq!((code(&o), String::from_utf8(o.stdout).unwrap()), (0, format!("{}\n", comment(&s.key()))));
    // A second key, generated here, named by path.
    let other = s.root.join("other.txt");
    std::fs::write(&other, &*fastsecrets::pq::generate_key().0).unwrap();
    let o = s.cmd().arg("_pubkey").arg(&other).output().unwrap();
    assert_eq!((code(&o), String::from_utf8(o.stdout).unwrap()), (0, format!("{}\n", comment(&other))));
    let classic = s.root.join("classic.txt");
    std::fs::write(&classic, fixture("x25519-test.identity")).unwrap();
    let o = s.cmd().arg("_pubkey").arg(&classic).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (1, 0, 1), "{err}");
    assert!(!err.contains("SECRET-KEY"), "{err}");
    assert_eq!(code(&s.cmd().args(["_pubkey", "a", "b"]).output().unwrap()), 2);
    no_logs(&s);
}

/// None of the four names reaches the hand-off (next to the test binary there are no
/// helper scripts, so a hand-off would say so); an unknown word that starts with `_`
/// still gets the hand-off's "no such command" and exit 2.
#[test]
fn hidden_names_never_reach_the_hand_off() {
    let s = Sandbox::new("hop-hand");
    for name in ["_encrypt", "_decrypt", "_inspect", "_pubkey"] {
        let o = s.cmd().args([name, "x", "y", "z"]).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 2, "{name}: {err}");
        assert!(err.starts_with(&format!("usage: fastsecrets {name}")), "{name}: {err}");
    }
    let o = s.cmd().arg("_nope").output().unwrap();
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no such command: _nope"));
    // Not in the help text.
    let o = s.cmd().arg("--help").output().unwrap();
    assert!(!String::from_utf8_lossy(&o.stdout).contains("_encrypt"));
}
