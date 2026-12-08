//! Set B: reads with a post-quantum chip key against the test-keys helper, for machines
//! with or without a Secure Enclave. Built only with the test feature:
//!
//!   scripts/build-chip-helper.sh <dir>/_fastsecrets-chip --test-keys
//!   FASTSECRETS_TEST_KEYS_HELPER=<dir>/_fastsecrets-chip \
//!     cargo test --features insecure-test-keys-never-ship --test chip_testkeys
//!
//! No chip key is made: the helper makes software keys. They are still kept in memory only,
//! as the chip keys of set C must be.
#![cfg(all(target_os = "macos", feature = "insecure-test-keys-never-ship"))]

mod chip_common;
use chip_common::*;

const VAR: &str = "FASTSECRETS_TEST_KEYS_HELPER";

fn setup(tag: &str) -> (ChipBox, std::path::PathBuf, Made) {
    let helper = helper_from(VAR);
    let made = make_key(&helper, 2);
    assert_eq!(made.p256_blob.len(), 97, "a software P-256 key in its x9.63 private form");
    (ChipBox::new(tag), helper, made)
}

fn scalar(made: &Made) -> [u8; 32] {
    made.p256_blob[65..].try_into().unwrap()
}

#[test]
fn the_feature_build_says_so_and_the_helper_answers() {
    let (b, helper, made) = setup("says");
    b.install(Helper::Good(&helper));
    let (o, _) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(s(&o.stdout), "yes\n");
    assert!(s(&o.stderr).contains("FASTSECRETS-TEST-KEYS-BUILD"), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 1);
    // The public halves request gives the halves of the key that was made.
    let mut req = b"FSC1\x03".to_vec();
    for blob in [&made.p256_blob, &made.mlkem_blob] {
        req.extend_from_slice(&(blob.len() as u16).to_be_bytes());
        req.extend_from_slice(blob);
    }
    let (rc, a) = ask(&helper, &req);
    assert_eq!(rc, 0);
    assert!(a[6..71] == made.p256_public[..] && a[71..] == made.mlkem_public[..], "public halves");
    // Not installed: one of the four answers.
    std::fs::remove_file(b.helper_path()).unwrap();
    let (o, _) = b.run(&["_chip"], "");
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(s(&o.stdout), format!("no: no helper installed at {}\n", b.helper_path().display()));
}

#[test]
fn round_trip_binary_and_armored() {
    let (b, helper, made) = setup("rt");
    b.install(Helper::Good(&helper));
    let key = made.key_file();
    round_trip(&b, &key, &encrypt_to(&[&made.recipient()], PLAIN, false));
    round_trip(&b, &key, &encrypt_to(&[&made.recipient()], PLAIN, true));
    // With a file key as a second recipient (the binary's own _encrypt writes it).
    let (_, file_recipient) = fastsecrets::pq::generate_key();
    let rcpt = b.root.join("all.txt");
    std::fs::write(&rcpt, format!("{}\n{file_recipient}\n", made.recipient())).unwrap();
    let out = b.root.join("enc.age");
    let mut c = std::process::Command::new(b.root.join("bin/fastsecrets"))
        .args(["_encrypt", rcpt.to_str().unwrap(), out.to_str().unwrap()])
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut c.stdin.take().unwrap(), PLAIN).unwrap();
    assert!(c.wait().unwrap().success());
    round_trip(&b, &key, &std::fs::read(&out).unwrap());
    // A store file for another chip key only: not for this key, no helper start.
    let other = make_key(&helper, 2);
    b.scope("a.env.age", &encrypt_to(&[&other.recipient()], PLAIN, false));
    b.clear_starts();
    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("decrypts none of the 1 scope(s)"), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 0, "another key's file: the tag does not match, no helper start");
}

#[test]
fn the_four_failing_helpers() {
    let (b, helper, made) = setup("fail");
    failing_helpers(&b, &helper, &made);
}

#[test]
fn the_public_halves_are_checked() {
    let (b, helper, made) = setup("halves");
    let other = make_key(&helper, 2);
    public_halves_disagree(&b, &helper, &made, &other);
}

#[test]
fn a_refused_file_starts_no_helper() {
    let (b, helper, made) = setup("refused");
    refused_file_starts_no_helper(&b, &helper, &made);
}

#[test]
fn four_entries_and_the_fifth() {
    let (b, helper, made) = setup("four");
    four_entries_one_start(&b, &helper, &made, Some(&scalar(&made)));
}

/// `key new` end to end with the test-keys helper (software keys stand in for the chip):
/// the question says yes, the helper makes the key, the file W4b's parser reads is written
/// after the self-test, then `key` shows it and `get` reads with it. The key file is in the
/// box's temp folder; the helper sits in the box's version folder, the only place
/// `key new` looks.
#[test]
fn key_new_makes_a_chip_key_end_to_end() {
    let helper = helper_from(VAR);
    let b = ChipBox::new("keynew");
    b.install(Helper::Good(&helper));
    let key_path = b.root.join("keys/key.txt");
    key_new_chip_end_to_end(&b, &key_path);
    // Never replaced in place: a second run stops at the path rule, before the helper.
    b.clear_starts();
    let (o, _) = b.run_at(&["key", "new"], &key_path);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("a key is never replaced in place"), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 0, "the second run asked the helper");
}

/// A chip key whose self-test fails (the helper fails from its third start on, the
/// self-test's start and its one second try) is never written: exit 1, the reason and the
/// helper's path in one line, no file, no folder made.
#[test]
fn key_new_writes_nothing_when_the_self_test_fails() {
    let helper = helper_from(VAR);
    let b = ChipBox::new("keynew-selftest");
    let real = b.root.join("real-helper");
    std::fs::copy(&helper, &real).unwrap();
    // Builtins only: the helper's environment holds no PATH.
    let script = format!(
        "#!/bin/bash\necho start >> '{log}'\nn=0\nwhile IFS= read -r _; do n=$((n+1)); done < '{log}'\n\
         if [ \"$n\" -ge 3 ]; then exit 1; fi\nexec '{real}'\n",
        log = b.log().display(),
        real = real.display()
    );
    std::fs::write(b.helper_path(), script).unwrap();
    std::fs::set_permissions(b.helper_path(), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let key_path = b.root.join("keys/key.txt");
    let (o, _) = b.run_at(&["key", "new"], &key_path);
    let err = s(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{err}");
    assert!(o.stdout.is_empty());
    assert_eq!(
        err,
        format!(
            "fastsecrets key new: the new key did not decrypt its own test message: the chip helper exited with an error \
             (helper: {}); nothing was written\n",
            b.helper_path().display()
        )
    );
    assert_eq!(b.starts(), 4, "the question, the key, the self-test and its second try");
    assert!(!b.root.join("keys").exists(), "a folder was made for a key that was not written");
}

/// A key file with access control other than "none": refused before any helper start.
#[test]
fn access_control_other_than_none_starts_no_helper() {
    let (b, helper, made) = setup("access");
    b.install(Helper::Good(&helper));
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    let key = made.key_file().replace("# access control: none", "# access control: passcode");
    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("access control other than 'none'"), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 0);
}

/// The test-keys binary refuses a helper built for the chip (the build byte).
#[test]
fn a_chip_build_helper_is_refused() {
    let (b, _, made) = setup("build");
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    // A stand-in that answers like a chip-build helper would: build byte 1.
    let mut a = b"FSC1\x01\x04".to_vec();
    a.extend_from_slice(&made.mlkem_public);
    a.extend_from_slice(&[0u8; 32]);
    let ans = b.root.join("chip-answer.bin");
    std::fs::write(&ans, &a).unwrap();
    let script = format!("#!/bin/bash\necho start >> '{}'\n/bin/cat > /dev/null\n/bin/cat '{}'\n", b.log().display(), ans.display());
    std::fs::write(b.helper_path(), script).unwrap();
    std::fs::set_permissions(b.helper_path(), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &made.key_file());
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("built for different keys"), "{}", s(&o.stderr));
    assert_eq!(b.starts(), 1, "no second try for the wrong build");
}

/// `--deadline-ms` while the helper hangs: exit 1 at the deadline, and the helper does not
/// outlive the reader.
#[test]
fn the_deadline_kills_a_hung_helper() {
    let (b, _, made) = setup("deadline");
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    b.install(Helper::Hangs);
    let (o, took) = b.run(&["get", "CHIP_DUMMY", "--deadline-ms", "800"], &made.key_file());
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("deadline exceeded"), "{}", s(&o.stderr));
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    let pid: i32 = std::fs::read_to_string(b.pidfile()).unwrap().trim().parse().unwrap();
    // SIGKILL is sent before the reader exits; give the system a moment to remove it.
    let t0 = std::time::Instant::now();
    while !gone(pid) && t0.elapsed() < std::time::Duration::from_secs(2) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(gone(pid), "the helper outlived the reader");
}
