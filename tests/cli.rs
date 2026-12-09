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

/// A store file name with bytes outside printable ASCII: U+009B (a C1 control some
/// terminals take as the start of an escape) and U+202E (it turns the text after it
/// around). Each such byte is shown as `?`, one per byte, as bash shows it: in the
/// scope-name refusal, and in the policy refusal of a file whose name breaks the rule too.
/// fast.log keeps its own rule (control bytes only).
#[test]
fn a_file_name_outside_printable_ascii_is_shown_with_a_question_mark_per_byte() {
    for (tag, name, shown) in [("c1", "x\u{9b}31m", "x??31m"), ("bidi", "a\u{202e}b", "a???b")] {
        let s = Sandbox::new(&format!("name-{tag}"));
        s.scope("good.env.age", b"GOOD=g-dummy-1\n");
        let f = s.store().join(format!("{name}.env.age"));
        std::fs::copy(s.store().join("good.env.age"), &f).unwrap();
        let o = s.get(&["GOOD"]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!((code(&o), o.stdout.len()), (1, 0), "{tag}: {err}");
        assert!(err.contains(&format!("'GOOD': not read: store/{shown}.env.age: not a scope name")), "{tag}: {err}");
        assert!(!err.contains(name), "{tag}: the name as it is reached the terminal");
        let log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
        assert!(log.contains(&format!("refused store/{name}.env.age: ")), "{tag}: {log}");
        std::fs::write(&f, fixture("x25519-go-age-1.4.0.age")).unwrap();
        let o = s.get(&["GOOD"]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains(&format!("'GOOD': not read: scope {shown}: entry type \"X25519\"")), "{tag}: {err}");
        assert!(!err.contains(name), "{tag}: the name as it is reached the terminal");
    }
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

/// macOS: which libraries a software-key read loads. Built with `--features
/// prelink-frameworks` it links Security.framework and CoreFoundation at launch (this is also
/// the detector's positive control, run by CI's macOS test legs); the default build links
/// neither, and its software-key read loads neither.
/// Two halves. The launch-time links, from the binary's load commands (`otool -L`), hold
/// everywhere. The loader's own list (`DYLD_PRINT_LIBRARIES`) shows what a read loads at run
/// time, but GitHub's macOS runners load CoreFoundation and Security into every process, a
/// C program that links only libSystem included (seen on macos-15 and macos-26). Where
/// `--version` already lists a framework, the run-time half cannot see this binary's own
/// loads: it is skipped there on CI only (`CI` set), and fails anywhere else.
#[cfg(target_os = "macos")]
#[test]
fn software_key_read_loads_the_frameworks_only_in_the_prelinked_build() {
    let prelinked = cfg!(feature = "prelink-frameworks");
    let bin = env!("CARGO_BIN_EXE_fastsecrets");
    let otool = std::process::Command::new("/usr/bin/otool").args(["-L", bin]).output().unwrap();
    assert!(otool.status.success(), "otool -L failed: {}", String::from_utf8_lossy(&otool.stderr));
    let linked = String::from_utf8_lossy(&otool.stdout);
    assert!(linked.contains("/usr/lib/libSystem.B.dylib"), "otool listed nothing: {linked}");

    let s = Sandbox::new("dyld");
    s.scope("a.env.age", b"FOO=1\n");
    let base = s.cmd().arg("--version").env("DYLD_PRINT_LIBRARIES", "1").output().unwrap();
    let base = String::from_utf8_lossy(&base.stderr);
    let o = s.cmd().args(["get", "FOO"]).env("DYLD_PRINT_LIBRARIES", "1").output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"1".as_slice()));
    let libs = String::from_utf8_lossy(&o.stderr);
    assert!(libs.contains("/usr/lib/libSystem.B.dylib"), "the loader listed nothing: {libs}");
    for lib in ["CoreFoundation.framework", "Security.framework"] {
        assert_eq!(linked.contains(lib), prelinked, "{lib} in the load commands");
        if prelinked {
            assert!(libs.contains(lib), "{lib} linked but not loaded");
        } else if base.contains(lib) {
            assert!(
                std::env::var_os("CI").is_some(),
                "this machine loads {lib} into every process (--version lists it): the run-time check cannot run here"
            );
            eprintln!("NOTE: {lib} is loaded into every process here (CI runner); run-time half skipped, load commands checked");
        } else {
            assert!(!libs.contains(lib), "{lib} loaded by a software-key read");
        }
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

// ---- chip-helper on|off|status (plan 5.9, T24) ---------------------------------------
// Every run here is in the sandbox: HOME, the state folder and the key are temp paths.

const OFF_LINE: &str = "Fast chip reads are off: each chip read starts its own helper again.\n";
const OFF_TEXT: [&str; 2] = [
    "With it on, a small helper program stays running for your user so chip reads are faster, and exits after 10 minutes without a read.",
    "Turn it on: fastsecrets chip-helper on",
];
/// Plan 5.9's "on" text, its "Why" lines with T16's numbers (chiphelper::MEASURED).
#[cfg(target_os = "macos")]
const ON_TEXT: &str = "Fast chip reads are on.
A small helper program now stays running for your user while you use fastsecrets.
Why: a chip read takes about 12 ms this way and about 16 ms without it
(measured on an Apple M5 Pro, back to back, method: docs/pqc/evidence/t16-rc).
What it costs: one background process for your user. It starts with your next chip
read, answers only your own user on a local socket, and exits after 10 minutes
without a read. While it runs it keeps this Mac's chip key loaded. The key still
cannot leave the chip.
It adds no protection. Anything running as you can already ask the chip to decrypt.
Turn it off: fastsecrets chip-helper off
";
const AGENT_REFUSAL: &str = "refused in an AI agent's shell; the owner runs it in their own Terminal\n";
/// `status`'s first line with a chip key.
const STATUS_ON: &str = "Fast chip reads are on (the default).";
const STATUS_OFF: &str = "Fast chip reads are off (turned off with fastsecrets chip-helper off).";
/// The end of `status`'s line for something at the off marker's path that `off` did not make.
#[cfg(target_os = "macos")]
const FIX: &str = "run fastsecrets chip-helper on, or remove it yourself if that fails.";
#[cfg(target_os = "macos")]
const AS_OFF: &str = ", so fast chip reads behave as off.";

/// A chip key file with made-up blobs around the committed vector's recipient (test values
/// that protect nothing). `keyfile::parse` takes it on a Mac; no helper is asked about it.
fn made_up_chip_key() -> String {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chip-vectors");
    let v = std::fs::read_to_string(dir.join("go-age-1.4.0.txt")).unwrap();
    let r = v.lines().find_map(|l| l.strip_prefix("recipient=")).unwrap();
    let (_, d) = fastsecrets::bech32::decode(r).unwrap();
    fastsecrets::chipkey::render(&[1u8; 324], &[2u8; 1489], &d[..1184], &d[1184..], 0).unwrap().0.to_string()
}

/// `fastsecrets chip-helper ARGS` in the sandbox; with `key`, the key file goes in on
/// standard input (FASTSECRETS_KEY=/dev/stdin).
fn chip_helper(s: &Sandbox, args: &[&str], key: Option<&str>, env: &[(&str, &str)]) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut c = s.cmd();
    c.arg("chip-helper").args(args).envs(env.iter().copied()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if key.is_some() {
        c.env("FASTSECRETS_KEY", "/dev/stdin").stdin(Stdio::piped());
    } else {
        c.stdin(Stdio::null());
    }
    let mut child = c.spawn().unwrap();
    let feeder = key.map(|k| {
        let mut w = child.stdin.take().unwrap();
        let k = k.as_bytes().to_vec();
        // A command that refuses before it reads the key closes the pipe: ignored.
        std::thread::spawn(move || {
            let _ = w.write_all(&k);
        })
    });
    let o = child.wait_with_output().unwrap();
    if let Some(f) = feeder {
        f.join().unwrap();
    }
    for t in [&o.stdout, &o.stderr] {
        let t = String::from_utf8_lossy(t);
        assert!(!t.contains("AGE-PLUGIN-") && !t.contains("SECRET-KEY"), "key text in the output of chip-helper {args:?}");
    }
    o
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Usage errors exit 2 with the usage on standard error and change nothing: no word, an
/// unknown word, any extra argument. `--help`, `-h` and `help chip-helper` print it on
/// standard output, exit 0.
#[test]
fn chip_helper_usage() {
    let s = Sandbox::new("ch-usage");
    for args in [&[][..], &["bogus"], &["ON"], &["status", "extra"], &["on", "--help"], &["off", "off"]] {
        let o = chip_helper(&s, args, None, &[]);
        let e = text(&o.stderr);
        assert_eq!(code(&o), 2, "{args:?}: {e}");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert!(e.starts_with("fastsecrets chip-helper: ") && e.contains("\nusage: fastsecrets chip-helper on|off|status\n"), "{args:?}: {e}");
    }
    for args in [&["chip-helper", "--help"][..], &["chip-helper", "-h"], &["help", "chip-helper"]] {
        let o = s.cmd().args(args).output().unwrap();
        assert_eq!(code(&o), 0, "{args:?}");
        assert!(text(&o.stdout).starts_with("usage: fastsecrets chip-helper on|off|status\n"), "{args:?}");
    }
    assert!(!s.state().exists(), "the state folder was made");
}

/// With no chip key (the sandbox's file key; off a Mac, every key), `status` says fast chip
/// reads do not apply here, shows neither the on nor the off text, and makes nothing. `off`
/// makes the state folder (0700) and the off marker, a regular file of mode 600, and
/// nothing else, on every system and with any key; off twice is fine.
#[test]
fn chip_helper_off_makes_the_marker_and_status_makes_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new("ch-off");
    let marker = s.state().join("chip-helper.off");
    #[cfg(target_os = "macos")]
    let why = format!("the key at {} is a file key, not a chip key", s.key().display());
    #[cfg(not(target_os = "macos"))]
    let why = "fast chip reads need a Mac".to_string();
    for round in ["no state folder", "the off marker"] {
        let o = chip_helper(&s, &["status"], None, &[]);
        assert_eq!(code(&o), 0, "{round}: {}", text(&o.stderr));
        assert!(o.stderr.is_empty(), "{round}");
        let out = text(&o.stdout);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], format!("Fast chip reads do not apply here ({why})."), "{round}: {out}");
        let on_or_off = out.contains(STATUS_ON) || out.contains(STATUS_OFF) || OFF_TEXT.iter().any(|t| out.contains(t)) || out.contains("Turn it off");
        assert!(!on_or_off, "{round}: the on or the off text: {out}");
        // Then only a folder line a long temp path adds, and on a Mac that no helper runs.
        #[cfg(target_os = "macos")]
        assert_eq!(lines[1..].iter().filter(|l| !l.ends_with(AS_OFF)).collect::<Vec<_>>(), [&"No helper is running."], "{round}: {out}");
        #[cfg(not(target_os = "macos"))]
        assert_eq!(lines.len(), 1, "{round}: {out}");
        println!("chip-helper status, a file key, {round}:\n{out}");
        if round == "no state folder" {
            assert!(!s.state().exists(), "status made the state folder");
        } else {
            assert_eq!(std::fs::read_dir(s.state()).unwrap().count(), 1, "status made something");
        }
        for again in ["", " again"] {
            let o = chip_helper(&s, &["off"], None, &[]);
            assert_eq!((code(&o), text(&o.stdout).as_str(), text(&o.stderr).as_str()), (0, OFF_LINE, ""), "{round}: off{again}");
            let m = std::fs::symlink_metadata(&marker).unwrap();
            assert!(m.file_type().is_file() && m.permissions().mode() & 0o777 == 0o600 && m.len() == 0, "{round}: off{again}: the marker");
            assert_eq!(std::fs::metadata(s.state()).unwrap().permissions().mode() & 0o777, 0o700, "{round}: the state folder's mode");
            assert_eq!(std::fs::read_dir(s.state()).unwrap().count(), 1, "{round}: off{again} made more than the marker");
        }
    }
}

/// `off` that cannot make the state folder (its parent is a file) or the marker (a state
/// folder this user cannot write): exit 1, one line that names the path and says fast chip
/// reads were not turned off, nothing on standard output, nothing changed.
#[test]
fn chip_helper_off_that_cannot_make_the_marker() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new("ch-offfail");
    let file = s.root.join("a-file");
    std::fs::write(&file, b"kept").unwrap();
    let state = file.join("state");
    let o = chip_helper(&s, &["off"], None, &[("FASTSECRETS_STATE_DIR", state.to_str().unwrap())]);
    let e = text(&o.stderr);
    assert_eq!((code(&o), o.stdout.len()), (1, 0), "{e}");
    assert_eq!(e, format!("fastsecrets chip-helper off: cannot make the state folder {}; fast chip reads were not turned off\n", state.display()));
    assert_eq!(std::fs::read(&file).unwrap(), b"kept", "off changed the file");
    println!("chip-helper off, no state folder can be made: {e}");
    // A state folder this user cannot write (skipped as root, who writes in any folder).
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    std::fs::create_dir(s.state()).unwrap();
    std::fs::set_permissions(s.state(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let o = chip_helper(&s, &["off"], None, &[]);
    std::fs::set_permissions(s.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let e = text(&o.stderr);
    assert_eq!((code(&o), o.stdout.len()), (1, 0), "{e}");
    let marker = s.state().join("chip-helper.off");
    assert_eq!(e, format!("fastsecrets chip-helper off: cannot make {}: permission denied; fast chip reads were not turned off\n", marker.display()));
    assert_eq!(std::fs::read_dir(s.state()).unwrap().count(), 0, "off changed the state folder");
    println!("chip-helper off, the marker cannot be made: {e}");
}

/// `on` with a file key, a missing key or a folder at the key path says there is no chip
/// key here, on one line, and makes nothing. Off a Mac every key gets that line, a chip
/// key's too. The refusal comes first: an off marker stays.
#[test]
fn chip_helper_on_with_no_chip_key_makes_nothing() {
    let s = Sandbox::new("ch-nochip");
    let missing = s.root.join("no-key-here");
    let folder = s.root.join("key-folder");
    std::fs::create_dir(&folder).unwrap();
    let rows: Vec<(&str, Vec<(&str, &str)>)> = vec![
        ("a file key", vec![]),
        ("no key file", vec![("FASTSECRETS_KEY", missing.to_str().unwrap())]),
        ("a folder", vec![("FASTSECRETS_KEY", folder.to_str().unwrap())]),
    ];
    for (what, env) in rows {
        let o = chip_helper(&s, &["on"], None, &env);
        let e = text(&o.stderr);
        assert_eq!(code(&o), 1, "{what}: {e}");
        assert!(o.stdout.is_empty(), "{what}");
        assert!(e.starts_with("fastsecrets chip-helper on: there is no chip key here (") && e.ends_with("), so nothing changes\n"), "{what}: {e}");
        assert_eq!(e.lines().count(), 1, "{what}: {e}");
        #[cfg(target_os = "macos")]
        assert!(e.contains(if what == "a file key" { "is a file key, not a chip key" } else { "cannot read the key file" }), "{what}: {e}");
        #[cfg(not(target_os = "macos"))]
        assert!(e.contains("fast chip reads need a Mac"), "{what}: {e}");
        println!("chip-helper on, {what}: {e}");
        assert!(!s.state().exists(), "{what}: the state folder was made");
    }
    #[cfg(not(target_os = "macos"))]
    {
        let o = chip_helper(&s, &["on"], Some(&made_up_chip_key()), &[]);
        assert_eq!(code(&o), 1);
        assert!(text(&o.stderr).contains("there is no chip key here (fast chip reads need a Mac)"), "{}", text(&o.stderr));
        assert!(!s.state().exists());
    }
    std::fs::create_dir(s.state()).unwrap();
    std::fs::write(s.state().join("chip-helper.off"), b"").unwrap();
    let o = chip_helper(&s, &["on"], None, &[]);
    assert_eq!(code(&o), 1, "{}", text(&o.stderr));
    assert!(s.state().join("chip-helper.off").is_file(), "on with no chip key removed the off marker");
}

/// In an AI agent's shell (each marker the bash side knows) `on` and `off` refuse with one
/// line and change nothing: `off` makes no state folder or marker, `on` removes no marker.
/// `status` answers.
#[test]
fn chip_helper_in_an_agent_shell() {
    let s = Sandbox::new("ch-agent");
    let key = made_up_chip_key();
    let marker = s.state().join("chip-helper.off");
    for m in fastsecrets::audit::AGENT_MARKERS {
        let agent = [(*m, "1")];
        for word in ["on", "off"] {
            let o = chip_helper(&s, &[word], Some(&key), &agent);
            assert_eq!((code(&o), text(&o.stderr)), (1, format!("fastsecrets chip-helper {word}: {AGENT_REFUSAL}")), "{m} {word}");
            assert!(o.stdout.is_empty() && !s.state().exists(), "{m}: {word} changed something");
        }
    }
    std::fs::create_dir(s.state()).unwrap();
    std::fs::write(&marker, b"").unwrap();
    for m in fastsecrets::audit::AGENT_MARKERS {
        let agent = [(*m, "1")];
        for word in ["on", "off"] {
            let o = chip_helper(&s, &[word], Some(&key), &agent);
            assert_eq!((code(&o), text(&o.stderr)), (1, format!("fastsecrets chip-helper {word}: {AGENT_REFUSAL}")), "{m} {word}");
            assert!(o.stdout.is_empty() && marker.is_file(), "{m}: {word} changed something");
        }
        let o = chip_helper(&s, &["status"], Some(&key), &agent);
        assert_eq!(code(&o), 0, "{m}");
        #[cfg(target_os = "macos")]
        assert!(text(&o.stdout).starts_with(&format!("{STATUS_OFF}\n")), "{m}: {}", text(&o.stdout));
        #[cfg(not(target_os = "macos"))]
        assert!(text(&o.stdout).starts_with("Fast chip reads do not apply here (fast chip reads need a Mac).\n"), "{m}: {}", text(&o.stdout));
    }
    assert_eq!(std::fs::read_dir(s.state()).unwrap().count(), 1, "status made something");
}

/// Anything at the off marker's path means off, a link included, and it is never followed:
/// `off` takes it as made (exit 0, its line) and leaves it; with a chip key `status` says
/// off, names the path and how to clear it, and `on` removes the link, never what it points
/// to. Off a Mac `on` refuses before it looks and leaves the link.
#[test]
fn chip_helper_marker_that_is_a_link() {
    let s = Sandbox::new("ch-link");
    std::fs::create_dir(s.state()).unwrap();
    let target = s.root.join("elsewhere");
    std::fs::write(&target, b"kept").unwrap();
    let nothing = s.root.join("nothing");
    let marker = s.state().join("chip-helper.off");
    let key = made_up_chip_key();
    let is_link = || std::fs::symlink_metadata(&marker).is_ok_and(|m| m.file_type().is_symlink());
    for to in [&target, &nothing] {
        std::os::unix::fs::symlink(to, &marker).unwrap();
        let o = chip_helper(&s, &["off"], None, &[]);
        assert_eq!((code(&o), text(&o.stdout).as_str()), (0, OFF_LINE), "{}", text(&o.stderr));
        assert!(is_link() && std::fs::read(&target).unwrap() == b"kept" && !nothing.exists(), "off changed the link or made something through it");
        let o = chip_helper(&s, &["status"], Some(&key), &[]);
        let out = text(&o.stdout);
        assert_eq!(code(&o), 0, "{}", text(&o.stderr));
        let o = chip_helper(&s, &["on"], Some(&key), &[]);
        let e = text(&o.stderr);
        #[cfg(target_os = "macos")]
        {
            let lines: Vec<&str> = out.lines().collect();
            let odd = format!("{} is there and is not a regular file, so fast chip reads are off; {FIX}", marker.display());
            assert_eq!(lines[..2], [STATUS_OFF, odd.as_str()], "{out}");
            assert!(out.ends_with(&format!("{}\n{}\n", OFF_TEXT[0], OFF_TEXT[1])), "{out}");
            println!("chip-helper status, the marker a link to {}:\n{out}", to.display());
            assert_eq!(code(&o), 0, "{e}");
            assert!(text(&o.stdout).starts_with(ON_TEXT), "{}", text(&o.stdout));
            assert!(std::fs::symlink_metadata(&marker).is_err(), "on left the link");
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(out.starts_with("Fast chip reads do not apply here (fast chip reads need a Mac).\n"), "{out}");
            assert_eq!(code(&o), 1, "{e}");
            assert!(is_link(), "on removed the link off a Mac");
            std::fs::remove_file(&marker).unwrap();
        }
        assert_eq!(std::fs::read(&target).unwrap(), b"kept", "on changed what the link points to");
    }
}

/// With a chip key (made-up blobs: no helper is asked, none is started): `status` says on
/// (the default), with the on text, and makes nothing; `on` with no marker changes nothing
/// and prints the on text; `off` makes the marker and `status` then says off, with the off
/// text; `on` removes the marker and prints the on text (on twice is fine). An empty folder
/// at the marker's path: `status` says off and how to clear it, `off` leaves it, `on`
/// removes it. A folder that is not empty: `on` refuses on one line and leaves it. A state
/// folder this user cannot search: `status` says off and why, and `on` refuses.
#[cfg(target_os = "macos")]
#[test]
fn chip_helper_on_status_off_with_a_chip_key() {
    use std::os::unix::fs::PermissionsExt;
    let s = Sandbox::new("ch-chipkey");
    let key = made_up_chip_key();
    let marker = s.state().join("chip-helper.off");
    let on_rest = ON_TEXT.split_once('\n').unwrap().1;
    // The folder lines a long temp path adds ("the socket path is longer..."), left out.
    let plain = |out: &str| out.lines().filter(|l| !l.ends_with(AS_OFF)).map(|l| format!("{l}\n")).collect::<String>();
    let status = || {
        let o = chip_helper(&s, &["status"], Some(&key), &[]);
        assert_eq!(code(&o), 0, "{}", text(&o.stderr));
        assert!(o.stderr.is_empty(), "status: {}", text(&o.stderr));
        text(&o.stdout)
    };
    let on = || chip_helper(&s, &["on"], Some(&key), &[]);
    let on_ok = |what: &str| {
        let o = on();
        assert_eq!(code(&o), 0, "on, {what}: {}", text(&o.stderr));
        assert!(o.stderr.is_empty(), "on, {what}");
        let out = text(&o.stdout);
        let rest = out.strip_prefix(ON_TEXT).unwrap_or_else(|| panic!("on, {what}: not the on text: {out}"));
        assert!(rest.lines().all(|l| l.ends_with(AS_OFF)), "on, {what}: {rest}");
        println!("chip-helper on, {what}:\n{out}");
        assert!(std::fs::symlink_metadata(&marker).is_err(), "on, {what}: the marker is still there");
    };

    let out = status();
    assert_eq!(plain(&out), format!("{STATUS_ON}\nNo helper is running.\n{on_rest}"), "{out}");
    println!("chip-helper status, on (the default):\n{out}");
    assert!(!s.state().exists(), "status made the state folder");
    on_ok("no marker");
    assert!(!s.state().exists(), "on made the state folder");
    let o = chip_helper(&s, &["off"], None, &[]);
    assert_eq!((code(&o), text(&o.stdout).as_str()), (0, OFF_LINE), "{}", text(&o.stderr));
    assert!(marker.is_file(), "off made no marker");
    let out = status();
    assert_eq!(plain(&out), format!("{STATUS_OFF}\nNo helper is running.\n{}\n{}\n", OFF_TEXT[0], OFF_TEXT[1]), "{out}");
    println!("chip-helper status, off:\n{out}");
    for round in ["the marker", "again"] {
        on_ok(round);
        assert_eq!(std::fs::read_dir(s.state()).unwrap().count(), 0, "on, {round}: the state folder holds something");
    }

    std::fs::create_dir(&marker).unwrap();
    let out = status();
    let odd = format!("{} is there and is not a regular file, so fast chip reads are off; {FIX}", marker.display());
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[..2], [STATUS_OFF, odd.as_str()], "{out}");
    println!("chip-helper status, a folder at the marker's path:\n{out}");
    let o = chip_helper(&s, &["off"], None, &[]);
    assert_eq!((code(&o), text(&o.stdout).as_str()), (0, OFF_LINE), "{}", text(&o.stderr));
    assert!(marker.is_dir(), "off removed the folder");
    on_ok("an empty folder at the marker's path");

    std::fs::create_dir(&marker).unwrap();
    std::fs::write(marker.join("kept"), b"kept").unwrap();
    let o = on();
    let e = text(&o.stderr);
    assert_eq!((code(&o), o.stdout.len()), (1, 0), "{e}");
    assert_eq!(e, format!("fastsecrets chip-helper on: cannot remove {}: directory not empty; fast chip reads stay off\n", marker.display()));
    println!("chip-helper on, a folder that is not empty: {e}");
    assert_eq!(std::fs::read(marker.join("kept")).unwrap(), b"kept", "on changed the folder");
    std::fs::remove_dir_all(&marker).unwrap();

    // A state folder this user cannot search (skipped as root, who searches any).
    // SAFETY: plain syscall.
    if unsafe { libc::geteuid() } != 0 {
        std::fs::set_permissions(s.state(), std::fs::Permissions::from_mode(0o000)).unwrap();
        let out = status();
        let o = on();
        std::fs::set_permissions(s.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let odd = format!("{} cannot be looked at (permission denied), so fast chip reads are off; {FIX}", marker.display());
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[..2], [STATUS_OFF, odd.as_str()], "{out}");
        println!("chip-helper status, a state folder this user cannot search:\n{out}");
        let e = text(&o.stderr);
        assert_eq!((code(&o), o.stdout.len()), (1, 0), "{e}");
        assert_eq!(e, format!("fastsecrets chip-helper on: cannot remove {}: permission denied; fast chip reads stay off\n", marker.display()));
        println!("chip-helper on, a state folder this user cannot search: {e}");
    }
}

/// A lock path that is not a lock (here a folder): `status` says so and never that a helper
/// runs; `off` does not wait for it, leaves it and `run`, and says why. A state "folder"
/// that is a file: `status` says no helper is running.
#[cfg(target_os = "macos")]
#[test]
fn chip_helper_with_a_lock_path_that_is_not_a_lock() {
    use std::os::unix::fs::DirBuilderExt;
    let s = Sandbox::new("ch-notalock");
    let run = s.state().join("run");
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&run).unwrap();
    let lock = run.join(format!("chip-{}.lock", env!("CARGO_PKG_VERSION")));
    std::fs::create_dir(&lock).unwrap();
    let why = format!("The lock file {} is not a regular file this user can read", lock.display());
    let o = chip_helper(&s, &["status"], None, &[]);
    let out = text(&o.stdout);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(out.lines().any(|l| l == format!("{why}, so no new helper can start.")), "{out}");
    assert!(!out.contains("helper is running"), "{out}");
    println!("chip-helper status, a lock path that is a folder:\n{out}");
    let t = std::time::Instant::now();
    let o = chip_helper(&s, &["off"], None, &[]);
    let took = t.elapsed();
    let want = format!("{} Note: {why}, so it and the run folder were left as they are.\n", OFF_LINE.trim_end());
    assert_eq!((code(&o), text(&o.stdout)), (0, want), "{}", text(&o.stderr));
    assert!(took < std::time::Duration::from_secs(1), "off waited {took:?} for a lock no helper can hold");
    assert!(lock.is_dir() && run.is_dir(), "off removed the lock path or run");

    let s = Sandbox::new("ch-statefile");
    std::fs::write(s.state(), b"").unwrap();
    let o = chip_helper(&s, &["status"], None, &[]);
    let out = text(&o.stdout);
    assert_eq!(code(&o), 0, "{}", text(&o.stderr));
    assert!(out.lines().any(|l| l == "No helper is running.") && !out.contains("helper is running since"), "{out}");
    assert!(std::fs::metadata(s.state()).unwrap().is_file(), "status changed the state path");
}
