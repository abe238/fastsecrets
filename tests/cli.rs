//! CLI contract (DESIGN sections 1, 2 and 5) with post-quantum keys, in a sandbox.

mod common;
use common::{code, fixture, read, Sandbox};

#[test]
fn single_name_found_prints_raw_value_and_logs_access() {
    let s = Sandbox::new("found");
    s.scope("app.env.age", b"#@expires OTHER 1\nFOO=a=b c\r\nFOO=second\n");
    let o = s.cmd().arg("get").arg("FOO").env("_FASTSECRETS_AUDIT_OP", "run").output().unwrap();
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.stdout, b"a=b c\r");
    let log = String::from_utf8(read(&s.state().join("access.log"))).unwrap();
    let f: Vec<&str> = log.trim_end_matches('\n').split('\t').collect();
    assert_eq!(f.len(), 6, "{log}");
    assert!(f[0].ends_with('Z') && f[0].len() == 20);
    assert_eq!(&f[1..4], ["run", "FOO", "-"]);
    assert!(f[4].contains(':'));
    // getcwd() reports the resolved path; on macOS $TMPDIR is under the /var -> /private/var symlink.
    assert_eq!(f[5], s.root.canonicalize().unwrap().to_str().unwrap());
    let m = std::fs::metadata(s.state()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(m.permissions().mode() & 0o777, 0o700);
}

#[test]
fn raw_bytes_nul_and_agent_tag() {
    let s = Sandbox::new("bytes");
    s.scope("a.env.age", b"BIN=\xff\xfe\x00z\nUTF=\xc3\xa9t\xc3\xa9\n");
    let o = s.get(&["BIN"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"\xff\xfez".as_slice()));
    let o = s.cmd().args(["get", "UTF"]).env("CLAUDECODE", "1").env("CLAUDE_CODE_SESSION_ID", "0123456789ab").output().unwrap();
    assert_eq!(o.stdout, "été".as_bytes());
    let log = String::from_utf8_lossy(&read(&s.state().join("access.log"))).into_owned();
    assert!(log.lines().last().unwrap().contains("\tUTF\tclaude:01234567\t"), "{log}");
}

#[test]
fn missing_empty_expired_and_usage() {
    let s = Sandbox::new("fail");
    let future = fastsecrets::util::now_secs() + 3600;
    s.scope(
        "a.env.age",
        format!("E=\nOLD=x\n#@expires OLD 100\nNEW=y\n  #@expires NEW {future}\nODD=z\n#@expires ODD soon\n#@expires ODD 1\n").as_bytes(),
    );
    for (name, want) in [("NOPE", 1), ("E", 1), ("OLD", 1), ("NEW", 0), ("ODD", 0)] {
        let o = s.get(&[name]);
        assert_eq!(code(&o), want, "{name}: {}", String::from_utf8_lossy(&o.stderr));
        if want != 0 {
            assert!(o.stdout.is_empty());
        }
    }
    for bad in [&["1A"][..], &["A-B"], &["A", "B C"], &[""]] {
        assert_eq!(code(&s.get(bad)), 2, "{bad:?}");
    }
    let run = |args: &[&str]| code(&s.cmd().args(args).output().unwrap());
    assert_eq!(run(&["get"]), 2);
    // `list` and `get --copy` are handed to the bash side (tests/frontdoor.rs); next to
    // the test binary there is none, which is exit 1, never a native answer. Help (no
    // arguments, -h) falls back to the native usage there, exit 0.
    assert_eq!(run(&[]), 0);
    assert_eq!(run(&["list"]), 1);
    assert_eq!(run(&["get", "--copy", "NEW"]), 1);
    assert_eq!(run(&["get", "NEW", "--deadline-ms", "x"]), 2);
    assert_eq!(run(&["get", "NEW", "--deadline-ms", "5000"]), 0);
    assert_eq!(run(&["-h"]), 0, "-h without the bash help: the native usage");
    assert_eq!(run(&["help", "get"]), 0);
    assert_eq!(run(&["get", "-V"]), 0);
    // nothing printed and no access logged for failures
    let log = String::from_utf8_lossy(&read(&s.state().join("access.log"))).into_owned();
    assert!(!log.contains("\tOLD\t") && !log.contains("\tNOPE\t"));
}

#[test]
fn duplicates_across_scopes_including_empty_values() {
    let s = Sandbox::new("dup");
    s.scope("a.env.age", b"D=1\nE=\nONLY_A=a\n");
    s.scope("b.env.age", b"D=2\nE=\n");
    for n in ["D", "E"] {
        let o = s.get(&[n]);
        assert_eq!(code(&o), 1);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("a b") || err.contains("a, b") || (err.contains(" a") && err.contains(" b")), "{err}");
    }
    assert_eq!(s.get(&["ONLY_A"]).stdout, b"a");
}

#[test]
fn scopes_not_ours_dotfiles_and_missing_store() {
    let s = Sandbox::new("scopes");
    s.scope_for_other("other.env.age", b"X=1\n");
    s.scope(".hidden.env.age", b"X=2\n");
    let o = s.get(&["X"]);
    assert_eq!(code(&o), 1, "no readable scope");
    s.scope("mine.env.age", b"X=3\n");
    assert_eq!(s.get(&["X"]).stdout, b"3");
    std::fs::remove_dir_all(s.store()).unwrap();
    assert_eq!(code(&s.get(&["X"])), 1, "missing store");
    std::fs::create_dir_all(s.store()).unwrap();
    assert_eq!(code(&s.get(&["X"])), 1, "empty store");
}

#[test]
fn multi_name_all_or_nothing() {
    let s = Sandbox::new("multi");
    s.scope("a.env.age", b"A=1\nB=two words\n");
    let o = s.get(&["B", "A", "B"]);
    assert_eq!(code(&o), 0);
    assert_eq!(o.stdout, b"B=two words\nA=1\nB=two words\n");
    let o = s.get(&["A", "MISSING"]);
    assert_eq!(code(&o), 1);
    assert!(o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("MISSING"));
    let o = s.get(&["A", "9bad"]);
    assert_eq!(code(&o), 2);
    assert!(o.stdout.is_empty());
}

#[test]
fn empty_env_vars_mean_unset() {
    let s = Sandbox::new("emptyenv");
    s.scope("a.env.age", b"V=ok\n");
    let o = s
        .cmd()
        .args(["get", "V"])
        .env("FASTSECRETS_DIR", "")
        .env("FASTSECRETS_KEY", "")
        .env("FASTSECRETS_STATE_DIR", "")
        .output()
        .unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"ok".as_slice()));
    assert!(s.home().join(".fastsecrets/state/access.log").exists());
    // The default state dir is in the new home folder, made private.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(s.home().join(".fastsecrets/state")).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn large_value() {
    let s = Sandbox::new("large");
    let v: Vec<u8> = (0..1_000_000u32).map(|i| b'a' + (i % 26) as u8).collect();
    let mut plain = b"BIG=".to_vec();
    plain.extend_from_slice(&v);
    plain.push(b'\n');
    s.scope("a.env.age", &plain);
    let o = s.get(&["BIG"]);
    assert_eq!(code(&o), 0);
    assert!(o.stdout == v);
}

#[test]
fn missing_identity_file() {
    let s = Sandbox::new("nokey");
    s.scope("a.env.age", b"V=1\n");
    std::fs::remove_file(s.key()).unwrap();
    assert_eq!(code(&s.get(&["V"])), 1);
}

#[test]
fn identity_from_a_pipe() {
    // FASTSECRETS_KEY=/dev/stdin, as when a passphrase-wrapped key is decrypted on the fly: `age -d k.age | FASTSECRETS_KEY=/dev/stdin ...`
    use std::io::Write;
    let s = Sandbox::new("pipekey");
    s.scope("a.env.age", b"V=piped\n");
    let key = read(&s.key());
    let mut c = s.cmd();
    c.arg("get").arg("V").env("FASTSECRETS_KEY", "/dev/stdin")
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut ch = c.spawn().unwrap();
    ch.stdin.take().unwrap().write_all(&key).unwrap();
    let o = ch.wait_with_output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"piped".as_slice()), "{}", String::from_utf8_lossy(&o.stderr));
    // a directory is still not an identity
    let o = s.cmd().arg("get").arg("V").env("FASTSECRETS_KEY", s.home()).output().unwrap();
    assert_eq!(code(&o), 1);
}

/// The key path is opened first and looked at through the open file; each message stays
/// what it was when the path was looked at by name first: nothing there or a folder is "no
/// age identity", a file that does not open is "cannot read".
#[test]
fn key_path_messages() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new("keymsg");
    s.scope("a.env.age", b"V=1\n");
    let err = |path: &std::path::Path| {
        let o = s.cmd().arg("get").arg("V").env("FASTSECRETS_KEY", path).output().unwrap();
        assert_eq!(code(&o), 1, "{}", path.display());
        String::from_utf8_lossy(&o.stderr).into_owned()
    };
    let missing = s.home().join("no-such-key");
    assert!(err(&missing).contains(&format!("no age identity at {}", missing.display())));
    assert!(err(&s.home()).contains(&format!("no age identity at {}", s.home().display())));
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(s.key(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let e = err(&s.key());
        std::fs::set_permissions(s.key(), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(e.contains(&format!("cannot read the age identity at {}", s.key().display())), "{e}");
    }
}

#[cfg(target_os = "macos")]
mod index {
    use super::*;
    use fastsecrets::index;

    fn idx(s: &Sandbox) -> std::path::PathBuf {
        s.state().join(index::FILE)
    }

    #[test]
    fn written_after_clean_scan_then_used_and_invalidated() {
        let s = Sandbox::new("idx");
        s.scope("a.env.age", b"A=1\nE=\n");
        s.scope("b.env.age", b"B=2\n");
        s.scope_for_other("c.env.age", b"C=3\n");
        assert_eq!(s.get(&["A"]).stdout, b"1");
        let body = String::from_utf8(read(&idx(&s))).unwrap();
        assert!(body.contains("names ") && body.contains(" A E\n") && !body.contains("=1"), "{body}");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(idx(&s)).unwrap().permissions().mode() & 0o777, 0o600);
        // warm reads
        assert_eq!(s.get(&["B"]).stdout, b"2");
        assert_eq!(code(&s.get(&["C"])), 1);
        assert_eq!(code(&s.get(&["E"])), 1);
        // store change: stale index ignored, answer correct, index rewritten
        s.scope("b.env.age", b"B=changed\n");
        assert_eq!(s.get(&["B"]).stdout, b"changed");
        // scope added with a duplicate
        s.scope("d.env.age", b"A=dup\n");
        assert_eq!(code(&s.get(&["A"])), 1);
        // scope removed
        std::fs::remove_file(s.store().join("d.env.age")).unwrap();
        assert_eq!(s.get(&["A"]).stdout, b"1");
        // tampered and deleted index
        std::fs::write(idx(&s), b"garbage").unwrap();
        assert_eq!(s.get(&["A"]).stdout, b"1");
        std::fs::remove_file(idx(&s)).unwrap();
        assert_eq!(s.get(&["B"]).stdout, b"changed");
        assert!(idx(&s).exists());
    }

    #[test]
    fn wrong_scope_in_index_falls_back_to_full_scan() {
        let s = Sandbox::new("idxlie");
        s.scope("a.env.age", b"A=1\n");
        s.scope("b.env.age", b"B=2\n");
        assert_eq!(s.get(&["A"]).stdout, b"1");
        // Keep the valid header, swap the bodies: the index now claims A lives in b.
        let file = read(&idx(&s));
        let text = String::from_utf8(file).unwrap();
        let swapped = text.replace(" A\n", " TMPX\n").replace(" B\n", " A\n").replace(" TMPX\n", " B\n");
        assert_ne!(swapped, text);
        std::fs::write(idx(&s), swapped).unwrap();
        assert_eq!(s.get(&["A"]).stdout, b"1");
        assert_eq!(s.get(&["B"]).stdout, b"2");
    }

    #[test]
    fn transient_failure_does_not_poison_the_index() {
        let s = Sandbox::new("idxtransient");
        s.scope("a.env.age", b"A=1\n");
        s.scope("b.env.age", b"B=2\n");
        // b unreadable (a directory with the scope's name is a read error)
        std::fs::remove_file(s.store().join("b.env.age")).unwrap();
        std::fs::create_dir(s.store().join("b.env.age")).unwrap();
        assert_eq!(code(&s.get(&["B"])), 1);
        assert!(!idx(&s).exists(), "an I/O error must not be cached");
        std::fs::remove_dir(s.store().join("b.env.age")).unwrap();
        s.scope("b.env.age", b"B=2\n");
        assert_eq!(s.get(&["B"]).stdout, b"2");
        assert!(idx(&s).exists());
    }
}

#[test]
fn deadline_fires_before_output() {
    let s = Sandbox::new("deadline");
    s.scope("a.env.age", b"V=1\n");
    // The key file is a pipe nobody writes to, held open by this test: the read hangs
    // before any output, as a stuck read would.
    let t = std::time::Instant::now();
    let mut c = s
        .cmd()
        .args(["get", "V", "--deadline-ms", "200"])
        .env("FASTSECRETS_KEY", "/dev/stdin")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let held = c.stdin.take();
    let o = c.wait_with_output().unwrap();
    drop(held);
    assert_eq!(code(&o), 1);
    assert!(o.stdout.is_empty());
    assert!(String::from_utf8_lossy(&o.stderr).contains("deadline exceeded"));
    assert!(t.elapsed() < std::time::Duration::from_millis(2500), "{:?}", t.elapsed());
}

/// `get NAME >&-`: bash's printf fails and the oracle exits 1. The Rust runtime reopens a
/// closed fd 1 on /dev/null before main, so without a check the value would vanish with
/// exit 0 and an access-log line claiming a read.
#[test]
fn closed_stdout_fails_and_logs_nothing() {
    use std::os::unix::process::CommandExt;
    let s = Sandbox::new("closed");
    s.scope("a.env.age", b"FOO=bar\n");
    let mut c = s.cmd();
    c.args(["get", "FOO"]);
    // SAFETY: close(2) only, between fork and exec.
    unsafe {
        c.pre_exec(|| {
            libc::close(1);
            Ok(())
        });
    }
    let o = c.output().unwrap();
    assert_eq!(code(&o), 1, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!s.state().join("access.log").exists());
    // control: an open stdout still works
    assert_eq!(code(&s.get(&["FOO"])), 0);
}

/// a stderr or stdout whose reader is gone must not turn
/// the documented exit code into an abort (and a crash report per failed read).
#[test]
fn a_reader_that_went_away_does_not_change_the_exit_code() {
    use common::{code_or_signal, dead_pipe};
    let s = Sandbox::new("epipe");
    s.scope("a.env.age", b"FOO=bar\nEMPTY=\nOLD=x\n#@expires OLD 100\n");
    s.scope("b.env.age", b"DUP=1\n");
    s.scope("c.env.age", b"DUP=2\n");
    let gone_err = |args: &[&str]| code_or_signal(&s.cmd().args(args).stderr(dead_pipe()).output().unwrap());
    for (args, want) in [
        (&["get", "MISSING"][..], 1),
        (&["get", "EMPTY"], 1),
        (&["get", "OLD"], 1),
        (&["get", "DUP"], 1),
        (&["get", "FOO", "MISSING"], 1),
        (&["get", "1BAD"], 2),
        (&["get"], 2),
        (&["frobnicate"], 2),
        (&["get", "FOO", "--deadline-ms", "x"], 2),
        (&["get", "FOO"], 0),
    ] {
        assert_eq!(gone_err(args), want, "stderr gone: {args:?}");
    }
    let o = s.cmd().args(["get", "FOO"]).env("FASTSECRETS_KEY", "/nonexistent/key").stderr(dead_pipe()).output().unwrap();
    assert_eq!(code_or_signal(&o), 1, "stderr gone: no identity");
    for args in [&["help", "get"][..], &["--version"], &["get", "--help"]] {
        let o = s.cmd().args(args).stdout(dead_pipe()).output().unwrap();
        assert_eq!(code_or_signal(&o), 0, "stdout gone: {args:?}");
    }
    let o = s.cmd().args(["get", "FOO"]).stdout(dead_pipe()).output().unwrap();
    assert_eq!(code_or_signal(&o), 1, "stdout gone: the value could not be written");
}

#[test]
fn trace_prints_phase_names_only_and_leaves_stdout_alone() {
    let s = Sandbox::new("trace");
    s.scope("a.env.age", b"TRACED=dummy-trace-value\n");
    let plain = s.get(&["TRACED"]);
    let o = s.cmd().args(["get", "TRACED"]).env("FASTSECRETS_TRACE", "1").output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, plain.stdout.as_slice()));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.lines().count() > 5 && err.lines().all(|l| l.starts_with("trace: ")), "{err}");
    assert!(err.contains("[main] begin") && err.contains("value written") && err.contains("[main] end"), "{err}");
    assert!(!err.contains("dummy-trace-value"), "{err}");
    // only "1" turns it on
    let o = s.cmd().args(["get", "TRACED"]).env("FASTSECRETS_TRACE", "yes").output().unwrap();
    assert!(o.stderr.is_empty());
}

// ---- the key file and the store file policy (plan 5.2, 5.3) -----------------------------

fn encrypt_to(recipient: &dyn age::Recipient, plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let enc = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    out
}

/// A shell script named `age` that records that it ran (and with what PATH and
/// arguments) and prints a dummy scope.
fn fake_age(dir: &std::path::Path, record: &std::path::Path, plain: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join("age");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n%s\\n' \"$PATH\" \"$*\" >> '{}'\n/bin/cat >/dev/null\nprintf '{}'\n",
        record.display(),
        plain
    );
    std::fs::write(&p, script).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    p
}

/// Nothing was refused or unreadable. A "slow read" line (a read over 50 ms on a busy
/// machine) is allowed in fast.log, so the file existing proves nothing.
fn no_undecided(s: &Sandbox) {
    let log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(!["refused", "unreadable"].iter().any(|w| log.contains(w)), "{log}");
}

#[test]
fn post_quantum_identity_reads_natively() {
    use age::secrecy::ExposeSecret;
    let s = Sandbox::new("pq");
    s.scope("x.env.age", b"PQ_X=old-key\n"); // for the sandbox's first key, replaced below
    let pq = age::pq::Identity::generate();
    std::fs::write(s.key(), format!("# pq test key\n{}\n", pq.to_string().expose_secret())).unwrap();
    std::fs::write(s.store().join("a.env.age"), encrypt_to(&pq.to_public(), b"PQ_A=alpha\nPQ_B=beta\n")).unwrap();
    let o = s.get(&["PQ_A"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"alpha".as_slice()), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(s.get(&["PQ_B", "PQ_A"]).stdout, b"PQ_B=beta\nPQ_A=alpha\n");
    assert_eq!(code(&s.get(&["PQ_X"])), 1);
    no_undecided(&s);
}

/// Someone else's post-quantum scope next to ours: it is not ours, and reads of our scope
/// keep working.
#[test]
fn a_scope_for_another_key_type_does_not_break_reads() {
    let s = Sandbox::new("otherpq");
    s.scope("mine.env.age", b"MINE=1\n");
    let theirs = age::pq::Identity::generate().to_public();
    std::fs::write(s.store().join("theirs.env.age"), encrypt_to(&theirs, b"MINE=2\nTHEIRS=3\n")).unwrap();
    let o = s.get(&["MINE"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"1".as_slice()), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(code(&s.get(&["THEIRS"])), 1);
    no_undecided(&s);
}

/// The key file table (plan 5.2, step W2c): only one post-quantum file key is read. Any
/// other key file reads nothing, before any store file is read: exit 1, nothing on
/// stdout, one line per requested name, never any part of the key file in a message, and
/// no `age` found on PATH is ever run.
#[test]
fn a_key_file_with_anything_but_one_post_quantum_key_reads_nothing() {
    let s = Sandbox::new("keyrows");
    s.scope("a.env.age", b"FOO=zq-dummy-9\n");
    let good = read(&s.key());
    let decoy_record = s.root.join("decoy-ran");
    let decoy_dir = s.root.join("decoy");
    fake_age(&decoy_dir, &decoy_record, "FOO=decoy\\n");
    let path = format!("{}:/usr/bin:/bin", decoy_dir.display());
    // The classic key is the committed test key (tests/fixtures, protects nothing).
    let classic = fixture("x25519-test.identity");
    // Made up: chip lines (bech32) around the handle bytes 00 02 09 09 00 01 05 (the
    // post-quantum layout, two length-prefixed parts) and 30 82 01 .. 09 (the classic
    // layout). No chip key inside.
    let pq_chip = b"AGE-PLUGIN-SE-1QQPQJZGQQYZS7VYMGJ\n".to_vec();
    let classic_chip = b"AGE-PLUGIN-SE-1XZPQZQSRQSZSVPCGPY2EE5CF\n".to_vec();
    let second = fastsecrets::pq::generate_key().0;
    let mut big = good.clone();
    big.resize((1 << 24) + 1, b'\n');
    let rows: Vec<(&str, Vec<u8>, &str)> = vec![
        ("a classic key", classic.clone(), "line 3: a classic key; this version reads post-quantum keys only"),
        // On a Mac the chip key parser refuses its made-up 2-byte halves.
        (
            "a post-quantum chip key",
            pq_chip,
            if cfg!(target_os = "macos") {
                "line 1: the chip key's wrapped P-256 key is 2 bytes, outside 32 to 4096"
            } else {
                "line 1: a chip key works only on the Mac that made it"
            },
        ),
        ("a classic chip key", classic_chip, "line 1: a classic chip key; this version reads post-quantum keys only"),
        ("two keys", [&good[..], second.as_bytes()].concat(), "a second key; a key file holds one key"),
        ("a classic key next to ours", [&good[..], &classic[..]].concat(), "a second key; a key file holds one key"),
        ("something else", b"-----BEGIN OPENSSH PRIVATE KEY-----\n".to_vec(), "line 1: not a post-quantum file key"),
        ("over 16 MiB", big, "the key file is over 16 MiB"),
    ];
    for (what, key, why) in &rows {
        std::fs::write(s.key(), key).unwrap();
        for names in [&["FOO"][..], &["FOO", "NOPE"]] {
            let o = s.cmd().arg("get").args(names).env("PATH", &path).output().unwrap();
            assert_eq!(code(&o), 1, "{what}");
            assert!(o.stdout.is_empty(), "{what}: nothing on stdout");
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(err.lines().count(), names.len(), "{what}: {err}");
            for (line, n) in err.lines().zip(names.iter()) {
                assert!(line.starts_with(&format!("fastsecrets get: '{n}': not read: the key file ")), "{what}: {line}");
                assert!(line.ends_with(why), "{what}: {line}");
            }
            assert!(!err.contains("zq-dummy") && !err.contains("SECRET-KEY") && !err.contains("PLUGIN"), "{what}: {err}");
        }
    }
    assert!(!decoy_record.exists(), "an age binary found on PATH was run");
    assert!(!s.state().join("access.log").exists(), "nothing was read, nothing is logged as read");
    let log = String::from_utf8(read(&s.state().join("fast.log"))).unwrap();
    assert!(log.contains("refused: line 3: a classic key"), "{log}");
    assert!(!s.state().join("fast-index").exists());
    // The one row that reads: one post-quantum key, with comments and blank lines.
    std::fs::write(s.key(), [&b"# a comment\n\n"[..], &good[..]].concat()).unwrap();
    let o = s.cmd().args(["get", "FOO"]).env("PATH", &path).output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"zq-dummy-9".as_slice()));
}

/// The key is checked before the store: with a refused key file, a store that is missing
/// gets the key file's reason, not the store's.
#[test]
fn the_key_is_checked_before_the_store() {
    let s = Sandbox::new("keyfirst");
    std::fs::write(s.key(), fixture("x25519-test.identity")).unwrap();
    std::fs::remove_dir_all(s.store()).unwrap();
    let o = s.get(&["FOO"]);
    assert_eq!(code(&o), 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("a classic key"), "{}", String::from_utf8_lossy(&o.stderr));
}

/// T3 at reader level: each file the policy refuses, next to a good post-quantum scope,
/// stops `get` of a name in the good scope: exit 1, nothing printed, every requested name
/// reported with the scope and the reason, no index written. Twice: with the index of the
/// clean store still in place (macOS), which the new file makes stale, so it is not
/// trusted, every file is checked again and the index is left as it was; and with no
/// index. (A warm read that meets a refused file: the unit test in src/lib.rs.)
#[test]
fn a_file_the_policy_refuses_stops_get_with_a_stale_index_and_with_none() {
    for (what, bad, why) in common::bad_files() {
        let s = Sandbox::new("refuse");
        s.scope("good.env.age", b"GOOD=g-dummy-1\n");
        let idx = s.state().join(fastsecrets::index::FILE);
        assert_eq!(s.get(&["GOOD"]).stdout, b"g-dummy-1", "{what}: control");
        let index_before = read(&idx);
        assert_eq!(!index_before.is_empty(), cfg!(target_os = "macos"), "{what}");
        std::fs::write(s.store().join("bad.env.age"), &bad).unwrap();
        for pass in ["stale index", "no index"] {
            if pass == "no index" {
                let _ = std::fs::remove_file(&idx);
            }
            for names in [&["GOOD"][..], &["GOOD", "NOPE"]] {
                let o = s.get(names);
                let err = String::from_utf8_lossy(&o.stderr);
                assert_eq!(code(&o), 1, "{what} {pass}: {err}");
                assert!(o.stdout.is_empty(), "{what} {pass}: printed something");
                assert_eq!(err.lines().count(), names.len(), "{what} {pass}: {err}");
                for (line, n) in err.lines().zip(names.iter()) {
                    let want = format!("fastsecrets get: '{n}': not read: scope bad: ");
                    assert!(line.starts_with(&want) && line.contains(why), "{what} {pass}: {line}");
                    assert!(line.ends_with(". Nothing is answered from a store that holds a file this tool refuses"), "{line}");
                }
                assert!(!err.contains("g-dummy"), "{what}: a value in the message");
            }
            if pass == "stale index" {
                assert!(read(&idx) == index_before, "{what}: the index changed");
            } else {
                assert!(!idx.exists(), "{what}: an index was written");
            }
        }
        assert_eq!(read(&s.state().join("access.log")).iter().filter(|&&b| b == b'\n').count(), 1, "{what}: only the control was logged");
        let log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
        assert!(log.lines().any(|l| l.contains(&format!("\trefused bad: ")) && l.contains(why)), "{what}: {log}");
        if what == "classic X25519" {
            let line = log.lines().find(|l| l.contains("refused bad: ")).unwrap();
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f[1], "refused bad: entry type \"X25519\" is not an allowed post-quantum type", "{line}");
            assert_eq!(f[3], "GOOD", "{line}");
        }
        // Removing the bad file: reads work again.
        std::fs::remove_file(s.store().join("bad.env.age")).unwrap();
        assert_eq!(s.get(&["GOOD"]).stdout, b"g-dummy-1", "{what}: after removing it");
    }
}

/// The name of a refused file goes into the message with its control bytes replaced: a
/// file name cannot put an escape sequence on the terminal.
#[test]
fn a_refused_file_name_is_shown_without_its_control_bytes() {
    let s = Sandbox::new("esc");
    s.scope("good.env.age", b"GOOD=g-dummy-1\n");
    std::fs::write(s.store().join("b\x1b[31m.env.age"), fixture("x25519-go-age-1.4.0.age")).unwrap();
    let o = s.get(&["GOOD"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!((code(&o), o.stdout.len()), (1, 0), "{err}");
    assert!(!o.stderr.contains(&0x1b), "an escape byte on stderr");
    assert!(err.contains("'GOOD': not read: scope b?[31m: entry type \"X25519\""), "{err}");
}

/// an armored scope with a blank line before the BEGIN line
/// is a scope `age -d` reads. Its own name is found, and a second copy of a name in it is
/// refused as a duplicate, cold and warm.
#[test]
fn armored_scope_with_a_leading_blank_line_is_read_and_its_duplicates_are_refused() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let s = Sandbox::new("armor");
    s.scope("a.env.age", b"FOO=one\n");
    let bin = common::encrypt(&s.recipient, b"FOO=two\nOWN=three\n");
    let mut armored = String::from("\n-----BEGIN AGE ENCRYPTED FILE-----\n");
    for line in STANDARD.encode(&bin).as_bytes().chunks(64) {
        armored += std::str::from_utf8(line).unwrap();
        armored.push('\n');
    }
    armored += "-----END AGE ENCRYPTED FILE-----\n";
    std::fs::write(s.store().join("arm.env.age"), armored).unwrap();
    for pass in ["cold", "warm"] {
        let own = s.get(&["OWN"]);
        assert!(code(&own) == 0 && own.stdout == b"three", "{pass}: exit {}", code(&own));
        let dup = s.get(&["FOO"]);
        assert!(code(&dup) == 1 && dup.stdout.is_empty(), "{pass}: exit {}", code(&dup));
        assert!(String::from_utf8_lossy(&dup.stderr).contains("more than one readable scope"), "{pass}");
    }
    no_undecided(&s);
}

/// Corrupt and truncated scopes at the CLI: nothing on stdout, exit 1, even when the
/// first chunks of a large payload are intact. A good scope next to a corrupt one is still
/// read (bash skips a scope `age -d` fails on).
#[test]
fn corrupt_or_truncated_scope_prints_nothing() {
    let s = Sandbox::new("trunc");
    let big = "x".repeat(300_000);
    let ct = common::encrypt(&s.recipient, format!("FIRST=early\nBIG={big}\nLAST=late\n").as_bytes());
    let hdr = ct.windows(5).position(|w| w == b"\n--- ").unwrap();
    let mut flipped_mac = ct.clone();
    flipped_mac[hdr + 8] ^= 1;
    let mut flipped_tail = ct.clone();
    let n = flipped_tail.len();
    flipped_tail[n - 20] ^= 1;
    let mut flipped_stanza = ct.clone();
    flipped_stanza[40] ^= 1;
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("cut inside the last chunk", ct[..ct.len() - 1000].to_vec()),
        ("cut after the first chunk", ct[..hdr + 100 + 65536 + 16].to_vec()),
        ("cut in the header", ct[..hdr - 3].to_vec()),
        ("last byte missing", ct[..ct.len() - 1].to_vec()),
        ("a byte appended", [&ct[..], b"z"].concat()),
        ("MAC changed", flipped_mac),
        ("last chunk changed", flipped_tail),
        ("empty file", Vec::new()),
        ("not an age file", b"FIRST=plain\n".to_vec()),
    ];
    for (what, bytes) in &cases {
        std::fs::write(s.store().join("a.env.age"), bytes).unwrap();
        for names in [&["FIRST"][..], &["LAST"], &["FIRST", "LAST"]] {
            let o = s.get(names);
            assert_eq!(code(&o), 1, "{what} {names:?}");
            assert!(o.stdout.is_empty(), "{what} {names:?}: stdout must be empty");
            assert!(!String::from_utf8_lossy(&o.stderr).contains("early"), "{what}");
        }
    }
    assert!(!s.state().join("access.log").exists());
    assert!(!s.state().join("fast-index").exists(), "a store with an unreadable scope is never indexed");
    // A changed first character of the encapsulated key: a stanza for some other key (not
    // ours), or, when the flipped character is not base64, a damaged header (unreadable).
    // The file is freshly encrypted, so which one varies by run; both are exit 1.
    std::fs::write(s.store().join("a.env.age"), &flipped_stanza).unwrap();
    let o = s.get(&["FIRST"]);
    assert_eq!((code(&o), o.stdout.len()), (1, 0));
    s.scope("good.env.age", b"OK=1\n");
    let o = s.get(&["OK"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"1".as_slice()));
    std::fs::write(s.store().join("a.env.age"), &ct).unwrap();
    assert_eq!(s.get(&["FIRST"]).stdout, b"early");
}

/// A large file that is not an age file next to a good scope: skipped like any
/// unreadable scope, and the good scope still answers. (An age header past the size
/// limit is a policy refusal now: `a_file_the_policy_refuses_stops_get_with_a_stale_index_and_with_none`.)
#[test]
fn a_large_junk_scope_is_skipped() {
    let s = Sandbox::new("bigjunk");
    s.scope("a.env.age", b"FOO=1\n");
    std::fs::write(s.store().join("junk.env.age"), vec![b'x'; 100_000]).unwrap();
    for pass in ["cold", "again"] {
        let o = s.get(&["FOO"]);
        assert!(code(&o) == 0 && o.stdout == b"1", "{pass}: exit {}", code(&o));
        assert_eq!(code(&s.get(&["NOPE"])), 1, "{pass}");
    }
    let log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(log.contains("unreadable junk: not an age file"), "{log}");
    assert!(!log.contains("refused"), "{log}");
    assert!(!s.state().join("fast-index").exists(), "a store with an unreadable scope is never indexed");
}

/// An index of an older format is never trusted: format 1 (0.1.x) recorded a file with
/// only p256tagv2 or piv-p256 stanzas for us as "not ours", format 2 (the later 0.x
/// readers) recorded classic files for other keys as "not ours", where 1.0.0 refuses them.
#[cfg(target_os = "macos")]
#[test]
fn index_from_the_previous_version_is_ignored() {
    let s = Sandbox::new("idxv1");
    s.scope("a.env.age", b"FOO=1\n");
    assert_eq!(s.get(&["FOO"]).stdout, b"1");
    let idx = s.state().join(fastsecrets::index::FILE);
    let text = String::from_utf8(read(&idx)).unwrap();
    assert!(text.starts_with("fastsecrets-index 3\n"), "{text}");
    // What an older version would have left for the same store and key had it found the
    // scope "not ours".
    let hdr_end = text.find("body\n").unwrap() + 5;
    for older in ["fastsecrets-index 1", "fastsecrets-index 2"] {
        let old = format!("{}end\n", text[..hdr_end].replacen("fastsecrets-index 3", older, 1));
        std::fs::write(&idx, old).unwrap();
        let o = s.get(&["FOO"]);
        assert_eq!((code(&o), o.stdout.as_slice()), (0, b"1".as_slice()), "{older}");
        assert!(String::from_utf8(read(&idx)).unwrap().starts_with("fastsecrets-index 3\n"), "{older}: rewritten in the new format");
    }
    // The same body under the current header IS trusted (so the check above is not vacuous).
    let lie = format!("{}end\n", &text[..hdr_end]);
    std::fs::write(&idx, lie).unwrap();
    assert_eq!(code(&s.get(&["FOO"])), 1);
}

/// an index that is not a regular file (a FIFO blocks an
/// open or a read for ever) is ignored like any other unusable index: full scan.
#[cfg(target_os = "macos")]
#[test]
fn an_index_that_is_not_a_regular_file_is_ignored() {
    use std::process::Stdio;
    let s = Sandbox::new("idxfifo");
    s.scope("a.env.age", b"FOO=1\n");
    std::fs::create_dir_all(s.state()).unwrap();
    let idx = std::ffi::CString::new(s.state().join(fastsecrets::index::FILE).to_str().unwrap()).unwrap();
    // SAFETY: mkfifo with a NUL-terminated path inside the sandbox.
    assert_eq!(unsafe { libc::mkfifo(idx.as_ptr(), 0o600) }, 0);
    for args in [&["get", "FOO"][..], &["run", "FOO", "--", "/usr/bin/true"]] {
        let mut c = s.cmd().args(args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let t = std::time::Instant::now();
        let status = loop {
            if let Some(st) = c.try_wait().unwrap() {
                break st.code();
            }
            if t.elapsed() > std::time::Duration::from_secs(5) {
                let _ = c.kill();
                let _ = c.wait();
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert_eq!(status, Some(0), "{args:?} (None: still blocked after 5 s)");
    }
}

/// macOS: which libraries a software-key read loads. The default build links
/// Security.framework and CoreFoundation at launch (this is also the detector's positive
/// control); built with `--no-default-features` a software-key read loads neither.
#[cfg(target_os = "macos")]
#[test]
fn software_key_read_loads_the_frameworks_only_in_the_default_build() {
    let s = Sandbox::new("dyld");
    s.scope("a.env.age", b"FOO=1\n");
    let o = s.cmd().args(["get", "FOO"]).env("DYLD_PRINT_LIBRARIES", "1").output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"1".as_slice()));
    let libs = String::from_utf8_lossy(&o.stderr);
    assert!(libs.contains("/usr/lib/libSystem.B.dylib"), "the loader listed nothing: {libs}");
    for lib in ["CoreFoundation.framework", "Security.framework"] {
        assert_eq!(libs.contains(lib), cfg!(feature = "prelink-frameworks"), "{lib}");
    }
}

/// Run-only (`#@runonly NAME`): in an AI agent's shell get refuses it, one name or
/// several, all or nothing, with exit 1 and nothing on stdout. A person's shell reads it.
#[test]
fn run_only_is_never_printed_in_an_agent_shell() {
    let s = Sandbox::new("runonly");
    s.scope("a.env.age", b"#@runonly RO\nRO=ro-value\nPLAIN=plain-value\n#@runonly OLD\n#@expires OLD 100\nOLD=x\n");
    let o = s.get(&["RO"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"ro-value".as_slice()), "a person reads it");
    // SECRETS_AGENT alone is a marker too: the `secrets` CLI's opt-in, read and never set (D6).
    for var in ["FASTSECRETS_AGENT", "SECRETS_AGENT", "CLAUDECODE", "CODEX_THREAD_ID"] {
        for names in [&["RO"][..], &["PLAIN", "RO"], &["RO", "PLAIN"]] {
            let o = s.cmd().arg("get").args(names).env(var, "1").output().unwrap();
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(code(&o), 1, "{var} {names:?}: {err}");
            assert!(o.stdout.is_empty(), "{var} {names:?}: printed something");
            assert!(err.contains("use 'fastsecrets run RO -- COMMAND'"), "{err}");
            assert!(!err.contains("PLAIN"), "only the run-only name is reported: {err}");
        }
    }
    let agent = |names: &[&str]| s.cmd().arg("get").args(names).env("FASTSECRETS_AGENT", "1").output().unwrap();
    let o = agent(&["PLAIN"]);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"plain-value".as_slice()), "other names are unaffected");
    // expiry is decided first: an expired run-only secret says expired
    let o = agent(&["OLD"]);
    assert_eq!(code(&o), 1);
    assert!(String::from_utf8_lossy(&o.stderr).contains("expired"));
    // a refusal is no access: only the person's read of RO is logged
    let log = String::from_utf8_lossy(&read(&s.state().join("access.log"))).into_owned();
    assert_eq!(log.matches("\tRO\t").count(), 1, "{log}");
    assert!(!log.contains("\tRO\tagent"), "{log}");
}

/// The trap check itself (plan T9): a changed decoy and a new file in a trap folder are
/// both seen, and a sandbox dropped with them fails its test.
#[test]
fn the_trap_check_sees_a_change() {
    let s = Sandbox::new("trapcheck");
    assert_eq!(s.traps_now(), s.traps_at_start());
    std::fs::write(s.home().join(".config/age/key.txt"), "changed").unwrap();
    assert_ne!(s.traps_now(), s.traps_at_start());
    let s2 = Sandbox::new("trapcheck2");
    std::fs::write(s2.root.join("trap/old-state/new-file"), "x").unwrap();
    assert_ne!(s2.traps_now(), s2.traps_at_start());
    for s in [s, s2] {
        let dropped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(s)));
        assert!(dropped.is_err(), "a changed trap went unnoticed");
    }
}
