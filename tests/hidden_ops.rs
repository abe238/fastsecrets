//! The hidden operations for the bash helpers (plan 5.4 and W5): `_encrypt`, `_decrypt`,
//! `_check`, `_recipients`, `_add_recovery`, `_inspect`, `_pubkey`, in a sandbox, with
//! post-quantum keys generated here and the committed files under tests/fixtures. Stock age
//! is called by an explicit path only.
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
        // CI's test job installs stock age on every leg (as for the stock drill of
        // tests/recovery.rs), so there a missing one is a broken job, not a skip.
        assert!(std::env::var_os("CI").is_none(), "stock age not found at an explicit path, in CI");
        println!("!!! stock age not found at an explicit path: THE STOCK-AGE HALF DID NOT RUN !!!");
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

/// Each result code of `_decrypt` once, and nothing on standard output unless it is 0. A
/// file that cannot be read or does not open is 5 (W5); a key file the reader refuses is 1.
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
        (&garbage, 5, "not an age file"),
        (&dir.join("missing.age"), 5, "cannot read"),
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
    assert_eq!((code(&o), o.stdout.len()), (5, 0), "a file cut inside its payload");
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

/// None of the hidden names reaches the hand-off (next to the test binary there are no
/// helper scripts, so a hand-off would say so); an unknown word that starts with `_`
/// still gets the hand-off's "no such command" and exit 2.
#[test]
fn hidden_names_never_reach_the_hand_off() {
    let s = Sandbox::new("hop-hand");
    for name in ["_encrypt", "_decrypt", "_inspect", "_pubkey", "_recipients", "_add_recovery", "_store"] {
        let o = s.cmd().args([name, "x", "y", "z"]).output().unwrap();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 2, "{name}: {err}");
        assert!(err.starts_with(&format!("usage: fastsecrets {name}")), "{name}: {err}");
    }
    // `_check` takes any number of files; three that do not exist refuse nothing.
    let o = s.cmd().args(["_check", "x", "y", "z"]).output().unwrap();
    assert_eq!((code(&o), o.stdout.len()), (0, 0), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = s.cmd().arg("_nope").output().unwrap();
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no such command: _nope"));
    // Not in the help text.
    let o = s.cmd().arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&o.stdout);
    for name in ["_encrypt", "_check", "_recipients", "_add_recovery"] {
        assert!(!help.contains(name), "{name}");
    }
}

/// `_store` (plan D9): the store's format check for the bash helpers. One case per code:
/// 0 fine, 3 no store yet (nothing printed), 4 no format file, 5 a format this version does
/// not read or a store path that is not a folder (one line each), 2 usage. It never prints
/// the 0.x notice: the sandbox's HOME holds a 0.x store folder (the T9 trap) throughout.
#[test]
fn store_answers_one_code_per_state() {
    let s = Sandbox::new("hop-store");
    assert!(s.home().join(".config/fastsecrets").is_dir(), "the 0.x folder the notice would name");
    let at = |dir: &Path| {
        let o = s.cmd().arg("_store").env("FASTSECRETS_DIR", dir).output().unwrap();
        assert!(o.stdout.is_empty(), "{}", String::from_utf8_lossy(&o.stdout));
        (code(&o), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    // 0: the sandbox's store.
    assert_eq!(at(&s.home().join(".fastsecrets/store")), (0, String::new()));
    // 3: nothing there, or an empty folder.
    let missing = s.root.join("missing");
    assert_eq!(at(&missing), (3, String::new()));
    std::fs::create_dir(&missing).unwrap();
    assert_eq!(at(&missing), (3, String::new()));
    // 4: a folder with something in it (.git alone counts) and no format.
    std::fs::create_dir(missing.join(".git")).unwrap();
    let want = format!(
        "fastsecrets: {} has no format file, so fastsecrets 1.0 does not read it (a new store: run fastsecrets init; a cloned store: restore format with git)\n",
        missing.display()
    );
    assert_eq!(at(&missing), (4, want));
    // 5: a format of another version, or a store path that is a file.
    std::fs::write(missing.join("format"), "2\n").unwrap();
    let want = format!(
        "fastsecrets: {}/format is not one this version reads (a newer fastsecrets made it, or it is damaged)\n",
        missing.display()
    );
    assert_eq!(at(&missing), (5, want));
    let file = s.root.join("a-file");
    std::fs::write(&file, "x").unwrap();
    assert_eq!(at(&file), (5, format!("fastsecrets: {} is not a folder\n", file.display())));
    // 2: any argument.
    let o = s.cmd().args(["_store", "x"]).output().unwrap();
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("usage: fastsecrets _store"));
    // Not in the help text.
    let o = s.cmd().arg("--help").output().unwrap();
    assert!(!String::from_utf8_lossy(&o.stdout).contains("_store"));
    assert_eq!(s.traps_now(), s.traps_at_start(), "plan T9");
}

/// `bin` in age's ASCII armor, as `age -a` writes it.
fn armored(bin: &[u8]) -> Vec<u8> {
    let mut w = age::armor::ArmoredWriter::wrap_output(Vec::new(), age::armor::Format::AsciiArmor).unwrap();
    w.write_all(bin).unwrap();
    w.finish().unwrap()
}

/// W5 D1: `_check` refuses a file exactly when `_decrypt` returns 4 for it, with the
/// reason `_decrypt` gives, for every committed fixture, every bad file of T3 (binary and
/// armored) and files the policy passes or cannot read. One call for all of them gives the
/// same lines, in argument order.
#[test]
fn check_refuses_exactly_what_decrypt_refuses() {
    let s = Sandbox::new("hop-check");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let mut files: Vec<PathBuf> = Vec::new();
    // Every committed age file.
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for d in [fixtures.clone(), fixtures.join("chip-vectors")] {
        let mut v: Vec<PathBuf> =
            std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "age")).collect();
        v.sort();
        files.extend(v);
    }
    let committed = files.len();
    assert!(committed >= 12, "{committed} committed age files");
    // Every bad file of T3, and its armored form, each with the reason it is refused for.
    let mut bad: Vec<(PathBuf, &str)> = Vec::new();
    for (i, (_, bytes, reason)) in common::bad_files().into_iter().enumerate() {
        let f = dir.join(format!("bad-{i}.age"));
        std::fs::write(&f, &bytes).unwrap();
        bad.push((f, reason));
        if !bytes.starts_with(b"-----BEGIN") {
            let f = dir.join(format!("bad-{i}-armored.age"));
            std::fs::write(&f, armored(&bytes)).unwrap();
            bad.push((f, reason));
        }
    }
    files.extend(bad.iter().map(|(f, _)| f.clone()));
    // Files the policy passes, and files with no readable age header.
    let mine = common::encrypt(&s.recipient, b"A=1\n");
    for (name, bytes) in [
        ("mine.age", mine.clone()),
        ("mine-armored.age", armored(&mine)),
        ("other.age", common::encrypt(&age::pq::Identity::generate().to_public(), b"A=2\n")),
        ("cut.age", mine[..mine.len() - 10].to_vec()),
        ("garbage.age", b"not an age file".to_vec()),
        ("empty.age", Vec::new()),
        ("damaged-armor.age", b"-----BEGIN AGE ENCRYPTED FILE-----\n!!!!\n-----END AGE ENCRYPTED FILE-----\n".to_vec()),
    ] {
        let f = dir.join(name);
        std::fs::write(&f, bytes).unwrap();
        files.push(f);
    }
    // A file this tool writes (one filler entry), a missing file and a folder.
    let rcpt = s.root.join("r.txt");
    std::fs::write(&rcpt, format!("{}\n", s.recipient)).unwrap();
    let ours = dir.join("ours.age");
    assert_eq!(code(&op(&s, &[os(Path::new("_encrypt")), os(&rcpt), os(&ours)], b"A=1\n")), 0);
    files.extend([ours, dir.join("missing.age"), s.root.join("r.d")]);
    std::fs::create_dir(s.root.join("r.d")).unwrap();
    let mut want = String::new();
    for f in &files {
        let d = op(&s, &[os(Path::new("_decrypt")), os(f)], b"");
        let c = op(&s, &[os(Path::new("_check")), os(f)], b"");
        let derr = String::from_utf8_lossy(&d.stderr).into_owned();
        assert!(c.stderr.is_empty(), "{}: {}", f.display(), String::from_utf8_lossy(&c.stderr));
        if code(&d) == 4 {
            let why = derr.trim_end().split_once(": refused: ").unwrap().1;
            if let Some((_, reason)) = bad.iter().find(|(b, _)| b == f) {
                assert!(why.contains(reason), "{}: refused for {why:?}, not {reason:?}", f.display());
            }
            let line = format!("{}: refused: {why}\n", f.display());
            assert_eq!((code(&c), String::from_utf8_lossy(&c.stdout).into_owned()), (4, line.clone()), "{}", f.display());
            want += &line;
        } else {
            assert_eq!((code(&c), c.stdout.len()), (0, 0), "{}: _decrypt gave {}: {derr}", f.display(), code(&d));
            assert!(!bad.iter().any(|(b, _)| b == f), "{}: a bad file of T3 that _decrypt did not refuse: {derr}", f.display());
        }
    }
    assert!(want.lines().count() > bad.len(), "{want}");
    let mut args = vec![os(Path::new("_check"))];
    args.extend(files.iter().map(|f| os(f)));
    let o = op(&s, &args, b"");
    assert_eq!((code(&o), String::from_utf8_lossy(&o.stdout).into_owned()), (4, want), "one call for all");
    assert!(o.stderr.is_empty());
    no_logs(&s);
}

/// W5 D1: `_check` reads no key (there is none here), names a file as given with control
/// bytes replaced, skips what it cannot read, and prints nothing for no file. A refused
/// file with nowhere to write its line is 1.
#[test]
fn check_needs_no_key_and_cleans_names() {
    let s = Sandbox::new("hop-check2");
    std::fs::remove_file(s.key()).unwrap();
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let odd = dir.join("a\x1b[2J\nb\x7f.age");
    std::fs::write(&odd, fixture("x25519-go-age-1.4.0.age")).unwrap();
    let o = s.cmd().arg("_check").arg(&odd).output().unwrap();
    let want = format!("{}/a?[2J?b?.age: refused: entry type \"X25519\" is not an allowed post-quantum type\n", dir.display());
    assert_eq!((code(&o), String::from_utf8_lossy(&o.stdout).into_owned()), (4, want));
    assert!(o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
    // The folder part is the caller's and keeps its letters; in the file name each byte
    // outside printable ASCII is `?` (U+009B, U+202E: a name can come with a pull).
    let cafe = s.root.join("caf\u{e9}");
    std::fs::create_dir(&cafe).unwrap();
    let c1 = cafe.join("x\u{9b}31m\u{202e}.age");
    std::fs::write(&c1, fixture("x25519-go-age-1.4.0.age")).unwrap();
    let o = s.cmd().arg("_check").arg(&c1).output().unwrap();
    let want = format!("{}/x??31m???.age: refused: entry type \"X25519\" is not an allowed post-quantum type\n", cafe.display());
    assert_eq!((code(&o), String::from_utf8_lossy(&o.stdout).into_owned()), (4, want));
    // No file (a glob that matched nothing), a missing file, a folder: 0 and nothing printed.
    for args in [vec![], vec![dir.join("missing.age")], vec![dir.clone()]] {
        let o = s.cmd().arg("_check").args(&args).output().unwrap();
        assert_eq!((code(&o), o.stdout.len(), o.stderr.len()), (0, 0, 0), "{args:?}");
    }
    // Standard output gone: 1 when there is a line to write, 0 when there is none.
    let o = s.cmd().arg("_check").arg(&odd).stdout(common::dead_pipe()).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!((code(&o), err.lines().count()), (1, 1), "{err}");
    let o = s.cmd().arg("_check").arg(dir.join("missing.age")).stdout(common::dead_pipe()).output().unwrap();
    assert_eq!(code(&o), 0);
    no_logs(&s);
}

/// W5 D1: `_recipients` lists each key in file order, in the form `_pubkey` prints, and
/// marks the one `recovery.pub` records, wherever it is in the list. The list may be any
/// path (`edit` passes a scratch copy).
#[test]
fn recipients_lists_each_key_in_the_form_pubkey_prints() {
    let s = Sandbox::new("hop-rcpts");
    let top = s.home().join(".fastsecrets/store");
    let list = s.root.join("all.txt");
    let other_key = s.root.join("other.txt");
    let (text, _) = fastsecrets::pq::generate_key();
    std::fs::write(&other_key, &*text).unwrap();
    let (_, recovery) = fastsecrets::pq::generate_key();
    let pubkey = |args: &[&std::ffi::OsStr]| {
        let o = op(&s, args, b"");
        assert_eq!(code(&o), 0);
        String::from_utf8(o.stdout).unwrap()
    };
    let mine = pubkey(&[os(Path::new("_pubkey"))]);
    let theirs = pubkey(&[os(Path::new("_pubkey")), os(&other_key)]);
    let rcpts = || {
        let o = op(&s, &[os(Path::new("_recipients")), os(&list)], b"");
        assert_eq!((code(&o), o.stderr.len()), (0, 0), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    std::fs::write(&list, format!("# me\n{mine}\n  # other\n{theirs}# recovery (test)\n{recovery}")).unwrap();
    // Nothing recorded: every one is a key.
    assert_eq!(rcpts(), format!("key {mine}key {theirs}key {recovery}\n"));
    // Recorded: that one is the recovery key, first or last.
    std::fs::write(top.join("recovery.pub"), format!("# recovery\n{recovery}\n")).unwrap();
    assert_eq!(rcpts(), format!("key {mine}key {theirs}recovery {recovery}\n"));
    std::fs::write(&list, format!("{recovery}\n{mine}")).unwrap();
    assert_eq!(rcpts(), format!("recovery {recovery}\nkey {mine}"));
    no_logs(&s);
}

/// W5 D1: a list that cannot be read or does not parse, or a `recovery.pub` that cannot be
/// read or is refused: exit 1, one line on standard error (the text `_encrypt` gives),
/// nothing on standard output.
#[test]
fn recipients_failures_are_one_line() {
    let s = Sandbox::new("hop-rcptf");
    let pubf = s.home().join(".fastsecrets/store/recovery.pub");
    let list = s.root.join("all.txt");
    let me = s.recipient.to_string();
    let (_, recovery) = fastsecrets::pq::generate_key();
    let (_, other) = fastsecrets::pq::generate_key();
    let failed = |what: &str, want: &str| {
        let o = op(&s, &[os(Path::new("_recipients")), os(&list)], b"");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (1, 0, 1), "{what}: {err}");
        assert!(err.contains(want), "{what}: {err}");
    };
    failed("no list", "cannot read the recipients file");
    let classic_key = String::from_utf8(fixture("x25519-test.identity")).unwrap();
    let classic = classic_key.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap().to_string();
    for (what, text, want) in [
        ("a classic recipient", format!("{me}\n{classic}\n"), "line 2: not a post-quantum recipient"),
        ("a repeated recipient", format!("{me}\n{me}\n"), "line 2: the same recipient as line 1"),
        ("no recipient", "# none\n".to_string(), "no recipients"),
    ] {
        std::fs::write(&list, text).unwrap();
        failed(what, want);
    }
    std::fs::write(&list, format!("{me}\n{recovery}\n")).unwrap();
    for (what, text, want) in [
        ("two recipients", format!("{recovery}\n{other}\n"), "2 recipients"),
        ("not a recipient", "hello\n".to_string(), "not a post-quantum recipient"),
    ] {
        std::fs::write(&pubf, text).unwrap();
        failed(what, "recovery.pub is refused");
        failed(what, want);
    }
    std::fs::remove_file(&pubf).unwrap();
    std::fs::create_dir(&pubf).unwrap();
    failed("recovery.pub is a folder", "cannot read");
    for args in [&["_recipients"][..], &["_recipients", "a", "b"]] {
        assert_eq!(code(&s.cmd().args(args).output().unwrap()), 2, "{args:?}");
    }
    no_logs(&s);
}

/// W7: `_recipients --chip FILE` prints the list's chip-key recipients only, one per line
/// in the form `_recipients` prints them, and nothing for a list with none (the binary
/// decides chip or file, never bash). `recovery.pub` is not read, so a damaged one does not
/// stop it. The plain output stays as it was. A list that does not parse: exit 1, one line.
#[test]
fn recipients_chip_prints_the_chip_keys_only() {
    let s = Sandbox::new("hop-rcptc");
    let pubf = s.home().join(".fastsecrets/store/recovery.pub");
    let list = s.root.join("all.txt");
    let me = s.recipient.to_string();
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chip-vectors/go-age-1.4.0.txt");
    let v = std::fs::read_to_string(vectors).unwrap();
    let chip = v.lines().find_map(|l| l.strip_prefix("recipient=")).unwrap().to_string();
    let run = |args: &[&std::ffi::OsStr]| {
        let o = op(&s, args, b"");
        (code(&o), String::from_utf8(o.stdout).unwrap(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let chips = || run(&[os(Path::new("_recipients")), os(Path::new("--chip")), os(&list)]);
    let plain = || run(&[os(Path::new("_recipients")), os(&list)]);
    std::fs::write(&list, format!("# me\n{me}\n")).unwrap();
    assert_eq!(chips(), (0, String::new(), String::new()), "a list with no chip key");
    std::fs::write(&list, format!("# me\n{me}\n# a Mac\n{chip}\n")).unwrap();
    assert_eq!(chips(), (0, format!("{chip}\n"), String::new()));
    assert_eq!(plain(), (0, format!("key {me}\nkey {chip}\n"), String::new()), "the plain output");
    std::fs::write(&list, format!("{chip}\n{me}\n")).unwrap();
    assert_eq!(chips(), (0, format!("{chip}\n"), String::new()), "first in the list");
    // A damaged recovery.pub stops the plain form, not this one.
    std::fs::write(&pubf, "hello\n").unwrap();
    assert_eq!(chips(), (0, format!("{chip}\n"), String::new()));
    assert_eq!(plain().0, 1);
    std::fs::remove_file(&pubf).unwrap();
    std::fs::write(&list, "hello\n").unwrap();
    let (c, out, err) = chips();
    assert_eq!((c, out.as_str(), err.lines().count()), (1, "", 1), "{err}");
    assert!(err.contains("not a post-quantum recipient"), "{err}");
    for args in [&["_recipients", "--chip"][..], &["_recipients", "--chip", "a", "b"], &["_recipients", "--other", "a"]] {
        assert_eq!(code(&s.cmd().args(args).output().unwrap()), 2, "{args:?}");
    }
    no_logs(&s);
}

/// W5 D1: `_add_recovery` adds the recorded key once, under the comment line `recovery
/// init` writes, and says `added`; with nothing recorded, or the key already listed, it
/// prints and changes nothing. Any failure (a damaged `recovery.pub`, a list that does not
/// parse, a list the key would take over the header limit, nowhere to write `added`) is
/// exit 1, one line, and the list as it was.
#[test]
fn add_recovery_adds_once_or_changes_nothing() {
    let s = Sandbox::new("hop-addrec");
    let pubf = s.home().join(".fastsecrets/store/recovery.pub");
    let list = s.root.join("scratch-copy.txt");
    let me = s.recipient.to_string();
    let (_, recovery) = fastsecrets::pq::generate_key();
    let (_, other) = fastsecrets::pq::generate_key();
    let add = || op(&s, &[os(Path::new("_add_recovery")), os(&list)], b"");
    let quiet = |what: &str, before: &[u8]| {
        let o = add();
        assert_eq!((code(&o), o.stdout.len(), o.stderr.len()), (0, 0, 0), "{what}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(read(&list) == before, "{what}: the list changed");
    };
    let failed = |what: &str, want: &str, before: &[u8]| {
        let o = add();
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len(), err.lines().count()), (1, 0, 1), "{what}: {err}");
        assert!(err.contains(want), "{what}: {err}");
        assert!(read(&list) == before, "{what}: the list changed");
    };
    let original = format!("# me\n{me}\n").into_bytes();
    std::fs::write(&list, &original).unwrap();
    quiet("nothing recorded", &original);
    // Recorded and not listed: added once, under the comment line.
    std::fs::write(&pubf, format!("{recovery}\n")).unwrap();
    let o = add();
    assert_eq!((code(&o), String::from_utf8_lossy(&o.stdout).into_owned()), (0, "added\n".to_string()), "{}", String::from_utf8_lossy(&o.stderr));
    let after = read(&list);
    let tail = String::from_utf8(after[original.len()..].to_vec()).unwrap();
    assert!(after.starts_with(&original) && tail.starts_with("# recovery") && tail.ends_with(&format!("\n{recovery}\n")), "{tail}");
    assert_eq!(tail.lines().count(), 2, "{tail}");
    let o = op(&s, &[os(Path::new("_recipients")), os(&list)], b"");
    assert_eq!(String::from_utf8(o.stdout).unwrap(), format!("key {me}\nrecovery {recovery}\n"));
    quiet("already listed", &after);
    // Failures, each with a list that lacks the key.
    std::fs::write(&list, &original).unwrap();
    for (what, text, want) in [
        ("two recipients", format!("{recovery}\n{other}\n"), "2 recipients"),
        ("empty", String::new(), "no recipients"),
    ] {
        std::fs::write(&pubf, text).unwrap();
        failed(what, "recovery.pub is refused", &original);
        failed(what, want, &original);
    }
    std::fs::remove_file(&pubf).unwrap();
    std::fs::create_dir(&pubf).unwrap();
    failed("recovery.pub is a folder", "cannot read", &original);
    std::fs::remove_dir(&pubf).unwrap();
    std::fs::write(&pubf, format!("{recovery}\n")).unwrap();
    let bad = format!("{me}\nhello\n").into_bytes();
    std::fs::write(&list, &bad).unwrap();
    failed("a list that does not parse", "line 2: not a post-quantum recipient", &bad);
    std::fs::remove_file(&list).unwrap();
    let o = add();
    assert_eq!((code(&o), o.stdout.len()), (1, 0));
    assert!(!list.exists());
    // D14: a list of 40 file keys takes the recovery key, one of 41 does not (41 fit, 42 do not).
    let mut forty = format!("{me}\n");
    for _ in 1..40 {
        forty += &format!("{}\n", fastsecrets::pq::generate_key().1);
    }
    std::fs::write(&list, &forty).unwrap();
    let o = add();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, &b"added\n"[..]), "40 keys: {}", String::from_utf8_lossy(&o.stderr));
    let forty_one = format!("{forty}{}\n", fastsecrets::pq::generate_key().1).into_bytes();
    std::fs::write(&list, &forty_one).unwrap();
    failed("41 keys", "over the limit of 65536", &forty_one);
    failed("41 keys", "its list was put back", &forty_one);
    // Nowhere to write `added`: the list is put back.
    std::fs::write(&list, &original).unwrap();
    let o = s.cmd().arg("_add_recovery").arg(&list).stdout(common::dead_pipe()).output().unwrap();
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!((code(&o), err.lines().count()), (1, 1), "{err}");
    assert!(err.contains("was put back"), "{err}");
    assert!(read(&list) == original, "a failed 'added' left the key in the list");
    for args in [&["_add_recovery"][..], &["_add_recovery", "a", "b"]] {
        assert_eq!(code(&s.cmd().args(args).output().unwrap()), 2, "{args:?}");
    }
    no_logs(&s);
}

/// The bad files of T3 the bash suite puts in a store (tests/bash/test-refused.sh), as
/// committed under tests/fixtures/bad: each of `common::bad_files()` (deterministic: the
/// committed classic files, and edits of the header lines of a committed post-quantum file)
/// and, for each one not already armored, its ASCII-armored form, with the reason it is
/// refused for.
fn bad_fixtures() -> Vec<(String, Vec<u8>, &'static str)> {
    let mut v = Vec::new();
    for (what, bytes, reason) in common::bad_files() {
        let slug: String = what.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect();
        if !bytes.starts_with(b"-----BEGIN") {
            v.push((format!("{slug}-armored.age"), armored(&bytes), reason));
        }
        v.push((format!("{slug}.age"), bytes, reason));
    }
    v.sort();
    v
}

/// W5: tests/fixtures/bad holds exactly `bad_fixtures()`, byte for byte, and `_decrypt`
/// refuses each (4) for its reason. With FASTSECRETS_WRITE_BAD_FIXTURES set to an existing
/// folder, the test writes the files there and then fails, so a run that wrote them is
/// never read as a pass (how they were made: tests/fixtures/bad/README).
#[test]
fn the_bad_fixtures_are_the_bad_files() {
    let want = bad_fixtures();
    if let Some(out) = std::env::var_os("FASTSECRETS_WRITE_BAD_FIXTURES") {
        for (name, bytes, _) in &want {
            std::fs::write(Path::new(&out).join(name), bytes).unwrap();
        }
        panic!("written; rerun without the variable");
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bad");
    let mut names = names_in(&dir);
    names.retain(|n| n != "README");
    assert_eq!(names, want.iter().map(|(n, _, _)| n.clone()).collect::<Vec<_>>());
    let s = Sandbox::new("hop-badfix");
    for (name, bytes, reason) in &want {
        let f = dir.join(name);
        assert!(read(&f) == *bytes, "{name} is not what bad_files() makes");
        let o = op(&s, &[os(Path::new("_decrypt")), os(&f)], b"");
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 4, "{name}: {err}");
        assert!(err.contains(reason), "{name}: refused, but not for {reason:?}: {err}");
    }
    no_logs(&s);
}

/// A recipient that gives the post-quantum entry of `to`, then an entry of each tag in
/// `extra` (with the same labels, so age takes the mix): a file this machine's key opens,
/// with a header the policy refuses.
struct WithExtra {
    to: age::pq::Recipient,
    extra: &'static [&'static str],
}

impl age::Recipient for WithExtra {
    fn wrap_file_key(
        &self,
        file_key: &age_core::format::FileKey,
    ) -> Result<(Vec<age_core::format::Stanza>, std::collections::HashSet<String>), age::EncryptError> {
        let (mut stanzas, labels) = age::Recipient::wrap_file_key(&self.to, file_key)?;
        for tag in self.extra {
            stanzas.push(age_core::format::Stanza { tag: (*tag).into(), args: vec!["AAAA".into()], body: vec![7; 32] });
        }
        Ok((stanzas, labels))
    }
}

/// W5 fix round 1: a file this machine's key opens, with a header the policy refuses (its
/// post-quantum entry next to one of an unknown type, or next to two filler entries), is
/// refused before any key is tried: `pq::decrypt` gives Refused, `_decrypt` 4 with nothing
/// on standard output, `_check` 4. age itself opens each one, so the refusal is the policy's.
#[test]
fn a_refused_file_this_key_opens_is_refused() {
    use std::io::Read as _;
    let s = Sandbox::new("hop-mixopen");
    let dir = s.root.join("w");
    std::fs::create_dir(&dir).unwrap();
    let key = fastsecrets::pq::parse_key_file(&read(&s.key())).unwrap();
    let plain = b"A=refused-but-it-opens\n";
    for (what, extra, reason) in [
        ("an unknown entry type", &["mlkem1024x448"][..], "entry type \"mlkem1024x448\" is not an allowed post-quantum type"),
        ("two filler entries", &["a-grease", "b-grease"][..], "filler entries, at most one is allowed"),
    ] {
        let r = WithExtra { to: s.recipient.clone(), extra };
        let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
        let mut bytes = Vec::new();
        let mut w = enc.wrap_output(&mut bytes).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap();
        // The control: age opens it with this machine's key.
        let mut opened = Vec::new();
        let ids = [key.identity() as &dyn age::Identity];
        match age::Decryptor::new_buffered(&bytes[..]).and_then(|d| d.decrypt(ids.iter().copied())) {
            Ok(mut reader) => {
                reader.read_to_end(&mut opened).unwrap();
            }
            Err(e) => panic!("{what}: age does not open it: {e}"),
        }
        assert!(opened == plain, "{what}: age gave other bytes");
        match fastsecrets::pq::decrypt(&bytes, &ids) {
            fastsecrets::pq::Opened::Refused(why) => assert!(why.contains(reason), "{what}: {why}"),
            other => panic!("{what}: {other:?}"),
        }
        let f = dir.join("opens.age");
        std::fs::write(&f, &bytes).unwrap();
        let o = op(&s, &[os(Path::new("_decrypt")), os(&f)], b"");
        assert_eq!((code(&o), o.stdout.len()), (4, 0), "{what}: {}", String::from_utf8_lossy(&o.stderr));
        let o = op(&s, &[os(Path::new("_check")), os(&f)], b"");
        assert_eq!(code(&o), 4, "{what}: {}", String::from_utf8_lossy(&o.stderr));
    }
    no_logs(&s);
}
