//! Set A, the part with decoy helper files (plain suite, macOS): a prefix in a temp dir
//! holds a copy of the built binary and decoy `_fastsecrets-chip` scripts that log each
//! start. No chip key is made and the real helper is never started. The chip key here has
//! made-up blobs around a public test recipient: a read with it ends before any chip call
//! (the helper is missing), so the Secure Enclave is never asked.
#![cfg(target_os = "macos")]

mod chip_common;
use chip_common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

/// The go-age-1.4.0 vector's recipient (a made-up software key, tests/fixtures/chip-vectors)
/// as a chip key file with made-up blobs, and the stock age file written to it.
fn vector_key() -> (String, Vec<u8>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chip-vectors");
    let v = std::fs::read_to_string(dir.join("go-age-1.4.0.txt")).unwrap();
    let r = v.lines().find_map(|l| l.strip_prefix("recipient=")).unwrap();
    let (_, d) = fastsecrets::bech32::decode(r).unwrap();
    let (text, _) = fastsecrets::chipkey::render(&[1u8; 324], &[2u8; 1489], &d[..1184], &d[1184..], 0).unwrap();
    (text.to_string(), std::fs::read(dir.join("mlkem768p256tagv2-go-age-1.4.0.age")).unwrap())
}

fn decoy(p: &Path, log: &Path, body: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, format!("#!/bin/bash\necho start >> '{}'\n{body}\n", log.display())).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A file-key read never starts the helper: get (cold and warm), two names, run, _decrypt.
#[test]
fn a_file_key_read_starts_no_helper() {
    let b = ChipBox::new("filekey");
    decoy(&b.helper_path(), &b.log(), "exit 1");
    let (key, recipient) = fastsecrets::pq::generate_key();
    let r: age::pq::Recipient = recipient.parse().unwrap();
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut file = Vec::new();
    let mut w = enc.wrap_output(&mut file).unwrap();
    std::io::Write::write_all(&mut w, PLAIN).unwrap();
    w.finish().unwrap();
    b.scope("a.env.age", &file);
    let f = b.store().join("a.env.age");
    for args in [
        vec!["get", "CHIP_DUMMY"],
        vec!["get", "CHIP_DUMMY"],
        vec!["get", "CHIP_DUMMY", "OTHER_DUMMY"],
        vec!["run", "CHIP_DUMMY", "--", "/usr/bin/true"],
        vec!["_decrypt", f.to_str().unwrap()],
        vec!["_pubkey"],
    ] {
        let (o, _) = b.run(&args, &key);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", s(&o.stderr));
    }
    assert!(b.index().exists());
    assert_eq!(b.starts(), 0, "a file-key read started the helper");
}

/// A chip key with no helper in the binary's own version folder: a helper in another
/// version's folder or in the flat folder is never used. The read stops with the fixed
/// line naming the expected path, before any chip call. `_pubkey` needs no helper.
#[test]
fn a_helper_elsewhere_is_never_used() {
    let b = ChipBox::new("elsewhere");
    let (key, file) = vector_key();
    b.scope("a.env.age", &file);
    let flat = b.root.join("libexec/fastsecrets/_fastsecrets-chip");
    let other = b.root.join("libexec/fastsecrets/0.0.1/_fastsecrets-chip");
    let on_bin = b.root.join("bin/_fastsecrets-chip");
    for p in [&flat, &other, &on_bin] {
        decoy(p, &b.log(), "exit 1");
    }
    let f = b.store().join("a.env.age");
    for args in [vec!["get", "CHIP_DUMMY"], vec!["run", "CHIP_DUMMY", "--", "/usr/bin/true"], vec!["_decrypt", f.to_str().unwrap()]] {
        let (o, _) = b.run(&args, &key);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", s(&o.stderr));
        let err = s(&o.stderr);
        assert!(err.contains("the chip helper is not installed"), "{args:?}: {err}");
        assert!(err.contains(&format!("(helper: {})", b.helper_path().display())), "{args:?}: {err}");
        assert!(o.stdout.is_empty());
    }
    assert!(!b.index().exists(), "an index was written");
    assert_eq!(b.starts(), 0, "a helper outside the version folder ran");
    let (o, _) = b.run(&["_pubkey"], &key);
    assert_eq!(o.status.code(), Some(0));
    assert!(s(&o.stdout).starts_with("age1tagpq1"));
    let (o, _) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(s(&o.stdout), format!("no: no helper installed at {}\n", b.helper_path().display()));
    assert_eq!(b.starts(), 0);
}

/// The binary's own version folder cannot be resolved (its file is removed while it runs):
/// the helper is "not installed", and no path relative to the current folder is ever
/// tested or started, even with a decoy at the old fallback path
/// `<libexec>/fastsecrets/<version>/_fastsecrets-chip` under the current folder. Race-free:
/// the binary opens the key (`/dev/stdin`, a descriptor beyond 0 to 2) and reads it before
/// it looks for the helper; the file is removed once that descriptor is seen, and the key
/// is written only after that. (Removed before the binary is running, the system kills it
/// with SIGKILL, hence the wait for the descriptor rather than removing at once.)
#[test]
fn an_unresolved_version_folder_is_not_installed() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let b = ChipBox::new("unresolved");
    let (key, file) = vector_key();
    b.scope("a.env.age", &file);
    let cwd = b.root.join("cwd");
    let rel = cwd.join("<libexec>/fastsecrets").join(env!("CARGO_PKG_VERSION")).join("_fastsecrets-chip");
    decoy(&rel, &b.log(), "exit 1");
    let bin = b.root.join("bin/fastsecrets");
    let mut c = Command::new(&bin)
        .args(["get", "CHIP_DUMMY"])
        .env_clear()
        .env("HOME", b.root.join("home"))
        .env("FASTSECRETS_DIR", b.root.join("home/.fastsecrets/store"))
        .env("FASTSECRETS_KEY", "/dev/stdin")
        .env("FASTSECRETS_STATE_DIR", b.state())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The binary has opened the key: it is now reading it (or about to), and stays there
    // until the key is written. Bounded: 10 seconds, then the test fails.
    let t0 = std::time::Instant::now();
    while !has_fd_beyond_stdio(c.id() as i32) {
        assert!(t0.elapsed() < Duration::from_secs(10), "the binary never opened the key");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::fs::remove_file(&bin).unwrap();
    let mut w = c.stdin.take().unwrap();
    w.write_all(key.as_bytes()).unwrap();
    drop(w);
    let o = c.wait_with_output().unwrap();
    let err = s(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{:?} {err}", o.status);
    assert!(o.stdout.is_empty());
    assert!(err.contains("the chip helper is not installed"), "{err}");
    assert_eq!(b.starts(), 0, "the decoy under the current folder was started");
}

/// True when process `pid` has a descriptor other than 0, 1 and 2 open.
fn has_fd_beyond_stdio(pid: i32) -> bool {
    let mut fds = vec![libc::proc_fdinfo { proc_fd: 0, proc_fdtype: 0 }; 64];
    let size = (fds.len() * std::mem::size_of::<libc::proc_fdinfo>()) as i32;
    // SAFETY: a buffer of `size` bytes for the call to fill.
    let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, fds.as_mut_ptr().cast(), size) };
    let n = n.max(0) as usize / std::mem::size_of::<libc::proc_fdinfo>();
    fds[..n].iter().any(|f| f.proc_fd > 2)
}

/// A chip key and a store with a refused file: the policy check of every scope comes
/// before any chip call, so the (decoy) helper is never started.
#[test]
fn a_refused_file_stops_before_any_chip_call() {
    let b = ChipBox::new("policy");
    let (key, file) = vector_key();
    decoy(&b.helper_path(), &b.log(), "exit 1");
    for n in ["a", "b", "c"] {
        b.scope(&format!("{n}.env.age"), &file);
    }
    b.scope("z.env.age", &std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x25519-go-age-1.4.0.age")).unwrap());
    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("not read: scope z: "), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 0);
}

/// `_chip` with decoy helpers: the four answers, and a failure (exit 1) for anything else,
/// never a "no".
#[test]
fn chip_answers_and_failures() {
    let b = ChipBox::new("probe");
    let ans = b.root.join("probe-answer.bin");
    let me = expected_build();
    let other = me ^ 3;
    let cat = format!("/bin/cat > /dev/null\n/bin/cat '{}'", ans.display());
    let cat_then_3 = format!("{cat}\nexit 3");
    let rows: Vec<(&str, Vec<u8>, &str, Option<&str>)> = vec![
        ("yes", vec![me, 1, 0], &cat, Some("yes")),
        ("old macOS", vec![me, 1, 1], &cat, Some("no: macOS older than 26")),
        ("no Secure Enclave", vec![me, 1, 2], &cat, Some("no: no Secure Enclave")),
        ("an unknown answer", vec![me, 1, 9], &cat, None),
        ("the other build", vec![other, 1, 0], &cat, None),
        ("the wrong kind", vec![me, 4, 0], &cat, None),
        ("exits with an error", vec![], "exit 1", None),
        ("exits 3 after a good answer", vec![me, 1, 0], &cat_then_3, None),
    ];
    for (what, a, body, want) in rows {
        std::fs::write(&ans, [&b"FSC1"[..], &a].concat()).unwrap();
        decoy(&b.helper_path(), &b.log(), body);
        let (o, took) = b.run(&["_chip"], "");
        match want {
            Some(line) => {
                assert_eq!(o.status.code(), Some(0), "{what}: {}", s(&o.stderr));
                assert_eq!(s(&o.stdout), format!("{line}\n"), "{what}");
            }
            None => {
                assert_eq!(o.status.code(), Some(1), "{what}");
                assert!(o.stdout.is_empty(), "{what}: a failure is never a no");
                assert_eq!(s(&o.stderr).lines().filter(|l| l.starts_with("fastsecrets _chip: ") && l.contains("(helper: ")).count(), 1, "{what}: {}", s(&o.stderr));
            }
        }
        assert!(took < Duration::from_secs(3), "{what}");
    }
    // Never answers: a failure within the time limit, and the helper is gone after.
    decoy(&b.helper_path(), &b.log(), &format!("echo $$ > '{}'\nexec /bin/sleep 60", b.pidfile().display()));
    let (o, took) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("did not answer within 5 seconds"), "{}", s(&o.stderr));
    assert!(took >= Duration::from_secs(5) && took < Duration::from_secs(7), "{took:?}");
    let pid: i32 = std::fs::read_to_string(b.pidfile()).unwrap().trim().parse().unwrap();
    assert!(gone(pid), "the helper was left running");
}

/// D19 for `key new`, with decoys in the box's version folder (no key is ever made: no
/// decoy answers "make a key" with a key, so the chip is never asked). Each "no" is a key
/// file and the line that says which; `--file` starts no helper; a failure at the question
/// or at "make a key" is exit 1, one line with the helper's path and `--file`, no file and
/// no folder.
#[test]
fn key_new_asks_the_helper_and_never_falls_back_silently() {
    let b = ChipBox::new("keynew");
    let hp = b.helper_path();
    let me = expected_build();
    let other = me ^ 3;
    let req = b.root.join("request.bin");
    let probe_req = b.root.join("probe-request.bin");
    std::fs::write(&probe_req, b"FSC1\x01").unwrap();
    // A file per answer, so a body can name two of them.
    let answer = |name: &str, a: &[u8]| {
        let p = b.root.join(format!("{name}.bin"));
        std::fs::write(&p, [&b"FSC1"[..], a].concat()).unwrap();
        format!("/bin/cat '{}'", p.display())
    };
    // Answers the question with `yes_or_no`; anything else (the "make a key" request) gets
    // `then`. Absolute paths and builtins only: the helper's environment holds no PATH.
    let two_step = |yes_or_no: &str, then: &str| {
        format!(
            "/bin/cat > '{r}'\nif /usr/bin/cmp -s '{r}' '{p}'; then {yes_or_no}; exit 0; fi\n{then}",
            r = req.display(),
            p = probe_req.display()
        )
    };
    let hangs = format!("echo $$ > '{}'\nexec /bin/sleep 60", b.pidfile().display());
    let yes = answer("yes", &[me, 1, 0]);

    // The three "no" answers: a key file, and the line that says which.
    for (what, body, no) in [
        ("old macOS", Some(two_step(&answer("old", &[me, 1, 1]), "exit 1")), "no: macOS older than 26".to_string()),
        ("no Secure Enclave", Some(two_step(&answer("noenclave", &[me, 1, 2]), "exit 1")), "no: no Secure Enclave".into()),
        ("no helper installed", None, format!("no: no helper installed at {}", hp.display())),
    ] {
        let _ = std::fs::remove_file(&hp);
        if let Some(body) = &body {
            decoy(&hp, &b.log(), body);
        }
        b.clear_starts();
        let key_path = b.root.join(format!("keys/{}.txt", what.replace(' ', "-")));
        let (o, _) = b.run_at(&["key", "new"], &key_path);
        let err = s(&o.stderr);
        assert_eq!(o.status.code(), Some(0), "{what}: {err}");
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines[0], format!("fastsecrets key new: Secure Enclave key: {no}; making a key file instead"), "{what}");
        assert_eq!(lines[1], format!("fastsecrets key new: created a file key at {}", key_path.display()), "{what}");
        assert!(s(&o.stdout).starts_with("age1pq1"), "{what}: a file key recipient");
        let k = fastsecrets::keyfile::parse(&std::fs::read(&key_path).unwrap()).unwrap();
        assert!(k.file().is_some(), "{what}: not a key file");
        assert_eq!(b.starts(), usize::from(body.is_some()), "{what}: helper starts");
    }

    // `--file` asks nothing, even with a helper that would say yes.
    decoy(&hp, &b.log(), &two_step(&yes, "exit 1"));
    b.clear_starts();
    let key_path = b.root.join("keys/file.txt");
    let (o, _) = b.run_at(&["key", "new", "--file"], &key_path);
    assert_eq!(o.status.code(), Some(0), "--file: {}", s(&o.stderr));
    assert!(!s(&o.stderr).contains("Secure Enclave"), "--file: {}", s(&o.stderr));
    assert!(fastsecrets::keyfile::parse(&std::fs::read(&key_path).unwrap()).unwrap().file().is_some());
    assert_eq!(b.starts(), 0, "--file started the helper");

    // Failures, at the question and at "make a key": never a key file.
    const ASK: &str = "cannot ask whether this Mac can hold a Secure Enclave key";
    const MAKE: &str = "cannot make a Secure Enclave key";
    const ERROR: &str = "the chip helper exited with an error";
    const MALFORMED: &str = "the chip helper gave a malformed answer";
    const BUILD: &str = "the chip helper and this binary are built for different keys (chip or test)";
    const TIMEOUT: &str = "the chip helper did not answer within 5 seconds";
    const CANNOT_START: &str = "the chip helper could not be started";
    // Installed, and will not start: a helper file that is not executable.
    const NOT_EXECUTABLE: &str = "is there and will not start";
    // Something at the helper's path that nothing can start, which `probe` calls "not
    // installed": a link that leads nowhere, a folder, a version folder that cannot be
    // looked into. A stop as well, never a key file.
    const DANGLING: &str = "a link that leads nowhere";
    const FOLDER: &str = "a folder";
    const UNSEARCHABLE: &str = "a version folder it cannot look into";
    let rows: Vec<(&str, String, &str, &str, usize)> = vec![
        (NOT_EXECUTABLE, "exit 0".into(), ASK, CANNOT_START, 0),
        (DANGLING, String::new(), ASK, CANNOT_START, 0),
        (FOLDER, String::new(), ASK, CANNOT_START, 0),
        (UNSEARCHABLE, String::new(), ASK, CANNOT_START, 0),
        ("exits with an error", "exit 1".into(), ASK, ERROR, 1),
        ("answers something else", two_step(&answer("unknown", &[me, 1, 9]), "exit 1"), ASK, MALFORMED, 1),
        ("the other build", two_step(&answer("otherbuild", &[other, 1, 0]), "exit 1"), ASK, BUILD, 1),
        ("exits 3 after a yes", format!("/bin/cat > /dev/null\n{yes}\nexit 3"), ASK, ERROR, 1),
        ("never answers", hangs.clone(), ASK, TIMEOUT, 1),
        ("yes, then exits with an error", two_step(&yes, "exit 1"), MAKE, ERROR, 2),
        ("yes, then a short answer", two_step(&yes, &answer("short", &[me, 2, 0, 40])), MAKE, MALFORMED, 2),
        ("yes, then the other build", two_step(&yes, &answer("make-other", &[other, 2])), MAKE, BUILD, 2),
        ("yes, then never answers", two_step(&yes, &hangs), MAKE, TIMEOUT, 2),
    ];
    for (what, body, at, reason, starts) in rows {
        // Whatever the row before left at the path (a write would follow a dangling link).
        let _ = std::fs::remove_file(&hp);
        let _ = std::fs::remove_dir(&hp);
        match what {
            DANGLING => std::os::unix::fs::symlink(b.root.join("nowhere"), &hp).unwrap(),
            FOLDER => std::fs::create_dir(&hp).unwrap(),
            UNSEARCHABLE => std::fs::set_permissions(b.libexec(), std::fs::Permissions::from_mode(0o600)).unwrap(),
            _ => decoy(&hp, &b.log(), &body),
        }
        if what == NOT_EXECUTABLE {
            std::fs::set_permissions(&hp, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        b.clear_starts();
        let _ = std::fs::remove_file(b.pidfile());
        let key_path = b.root.join("keys-not-made/key.txt");
        let (o, took) = b.run_at(&["key", "new"], &key_path);
        if what == UNSEARCHABLE {
            std::fs::set_permissions(b.libexec(), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(o.status.code(), Some(1), "{what}: {}", s(&o.stderr));
        assert!(o.stdout.is_empty(), "{what}: stdout");
        assert_eq!(
            s(&o.stderr),
            format!(
                "fastsecrets key new: {at}: {reason} (helper: {}); nothing was made; for a key file instead: fastsecrets key new --file\n",
                hp.display()
            ),
            "{what}"
        );
        assert!(!b.root.join("keys-not-made").exists(), "{what}: a folder or a key was made");
        assert_eq!(b.starts(), starts, "{what}: helper starts");
        assert!(took < Duration::from_secs(7), "{what}: took {took:?}");
        if let Ok(pid) = std::fs::read_to_string(b.pidfile()) {
            assert!(gone(pid.trim().parse().unwrap()), "{what}: the helper was left running");
        }
    }
}

/// What the helper's environment and descriptors are: exactly one variable, and nothing
/// but 0, 1 and 2 open (the decoy writes what it sees to files, then answers "yes").
#[test]
fn the_helper_gets_one_variable_and_three_descriptors() {
    let b = ChipBox::new("env");
    let ans = b.root.join("probe-answer.bin");
    std::fs::write(&ans, [&b"FSC1"[..], &[expected_build(), 1, 0]].concat()).unwrap();
    let env_out = b.root.join("env.txt");
    let fds_out = b.root.join("fds.txt");
    let body = format!(
        "/usr/bin/env > '{}'\n/bin/ls /dev/fd > '{}'\n/bin/cat > /dev/null\n/bin/cat '{}'",
        env_out.display(),
        fds_out.display(),
        ans.display()
    );
    decoy(&b.helper_path(), &b.log(), &body);
    let (o, _) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let env = std::fs::read_to_string(&env_out).unwrap();
    let vars: Vec<&str> = env.lines().filter(|l| !l.starts_with("_=") && !l.starts_with("PWD=") && !l.starts_with("SHLVL=") && !l.starts_with("OLDPWD=")).collect();
    assert_eq!(vars.len(), 1, "{env}");
    assert!(vars[0].starts_with("__CF_USER_TEXT_ENCODING=0x"), "{env}");
    // ls opens its own descriptor for the listing, and bash its script's: 0, 1, 2 and the
    // ones `ls` and bash hold, never one of ours.
    let fds: Vec<i32> = std::fs::read_to_string(&fds_out).unwrap().split_whitespace().map(|f| f.parse().unwrap()).collect();
    assert!(fds.contains(&0) && fds.contains(&1) && fds.contains(&2), "{fds:?}");
    assert!(fds.len() <= 5, "descriptors the helper got: {fds:?}");
}

/// A build without the test feature refuses a helper built with test keys. Needs the
/// test-keys helper: FASTSECRETS_TEST_KEYS_HELPER (test-commands.md).
#[test]
#[ignore = "needs the test-keys helper built by scripts/build-chip-helper.sh --test-keys"]
fn a_test_keys_helper_is_refused_without_the_feature() {
    assert!(!cfg!(feature = "insecure-test-keys-never-ship"), "run this one without the test feature");
    let helper = helper_from("FASTSECRETS_TEST_KEYS_HELPER");
    let b = ChipBox::new("refuse-test-keys");
    b.install(Helper::Good(&helper));
    let (o, _) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stdout));
    assert!(s(&o.stderr).contains("built for different keys"), "{}", s(&o.stderr));
    assert!(!s(&o.stderr).contains("FASTSECRETS-TEST-KEYS-BUILD"));
    // And a read with a software test key (made by that helper) is refused before the chip.
    let made = make_key(&helper, 2);
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    b.clear_starts();
    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &made.key_file());
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("a software test key"), "{}", s(&o.stderr));
}
