//! Set B for the helper that stays running (W4c, plan 5.9, T24), against the test-keys
//! helper. Built only with the test feature, like chip_testkeys.rs:
//!
//!   scripts/build-chip-helper.sh <dir>/_fastsecrets-chip --test-keys
//!   FASTSECRETS_TEST_KEYS_HELPER=<dir>/_fastsecrets-chip \
//!     cargo test --features insecure-test-keys-never-ship --test chip_served -- --test-threads=1
//!
//! One at a time (as CI runs them): several time a read or a helper's exit, and two at once
//! would make each other's reads slow.
//!
//! The cases set C also runs with the real chip are in chip_common/served.rs; the ones that
//! need a test-only serve argument (a slow, hung, lying or idle helper, the handle count)
//! are here only. Every test's state folder is a fresh short folder under /tmp, removed by
//! its drop with every helper it started; `end` checks that none is left.
#![cfg(all(target_os = "macos", feature = "insecure-test-keys-never-ship"))]

mod chip_common;
use chip_common::served::*;
use chip_common::*;
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

const VAR: &str = "FASTSECRETS_TEST_KEYS_HELPER";

/// A served box with the logging wrapper, one store file for a fresh test key, the key file.
fn setup(tag: &str) -> (ChipBox, PathBuf, Made, Zeroizing<String>) {
    let helper = helper_from(VAR);
    let made = make_key(&helper, 2);
    let mut b = ChipBox::new_served(tag);
    // Each read's trace in the output of a test that fails (see `ChipBox::trace`).
    b.trace = true;
    b.install_serving(&helper);
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    let key = made.key_file();
    (b, helper, made, key)
}

/// Runs `get` until `last-fallback` holds `want` (a busy machine can make any read slow
/// first); at most `tries`.
fn until_word(b: &ChipBox, key: &str, want: &str, tries: usize) -> bool {
    for _ in 0..tries {
        b.clear_fallback();
        b.get_ok(key);
        if b.fallback().as_deref() == Some(want) {
            return true;
        }
    }
    false
}

/// T24 "off", and the file-key path: with the off marker no command makes a `run` folder,
/// a socket, a lock or a process, and every chip read is one per-read start. With fast chip
/// reads on (no marker), a file-key read makes nothing either (it never builds the chip
/// identity, the only code that looks at the marker).
#[test]
fn the_off_marker_makes_nothing() {
    let (b, _, _, key) = setup("off");
    let f = b.store().join("a.env.age");
    for args in [
        vec!["get", "CHIP_DUMMY"],
        vec!["get", "CHIP_DUMMY"],
        vec!["get", "CHIP_DUMMY", "OTHER_DUMMY"],
        vec!["run", "CHIP_DUMMY", "--", "/usr/bin/true"],
        vec!["_decrypt", f.to_str().unwrap()],
    ] {
        let before = b.per_read_starts();
        let (o, _) = b.run(&args, &key);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", s(&o.stderr));
        assert_eq!(b.per_read_starts(), before + 1, "{args:?}: one per-read start");
    }
    assert_eq!(b.serve_starts(), 0);
    assert!(!b.run_dir().exists() && b.marker().is_file(), "a run folder was made, or the marker went");
    assert!(b.helper_pids().is_empty());

    let (file_key, recipient) = fastsecrets::pq::generate_key();
    let r: age::pq::Recipient = recipient.parse().unwrap();
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut file = Vec::new();
    let mut w = enc.wrap_output(&mut file).unwrap();
    std::io::Write::write_all(&mut w, b"FILE_DUMMY=made-up-value-3\n").unwrap();
    w.finish().unwrap();
    b.scope("b.env.age", &file);
    b.turn_on();
    let (o, _) = b.run(&["get", "FILE_DUMMY"], &file_key);
    assert_eq!(o.status.code(), Some(0), "file key: {}", s(&o.stderr));
    assert!(o.stdout == b"made-up-value-3");
    assert!(!b.run_dir().exists() && b.helper_pids().is_empty(), "a file-key read made something");
    assert_eq!(b.serve_starts() + b.per_read_starts(), 5, "a file-key read started a helper");
    b.end();
}

/// Fast chip reads on by default (plan 5.9, the owner's choice A): a hidden operation
/// (`_decrypt`, which the sync job, `load`, `list` and the other bash commands use) never
/// starts a helper and makes nothing. On a new Mac's state folder (not made yet, no
/// marker), a cold `_decrypt` leaves no state folder, so no `run`, no lock file, and no
/// helper. A cold native `get` makes the state folder and `run` and starts exactly one
/// helper; with it running, `_decrypt` is served.
#[test]
fn a_hidden_read_starts_nothing_and_a_native_read_starts_the_helper() {
    let helper = helper_from(VAR);
    let made = make_key(&helper, 2);
    let mut b = ChipBox::new_served_fresh("fresh");
    b.trace = true;
    b.install_serving(&helper);
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    let key = made.key_file();
    let f = b.store().join("a.env.age");
    let f = f.to_str().unwrap();
    let (o, _) = b.run(&["_decrypt", f], &key);
    assert_eq!(o.status.code(), Some(0), "_decrypt: {}", s(&o.stderr));
    assert!(o.stdout == PLAIN, "_decrypt: other bytes");
    assert_eq!((b.serve_starts(), b.per_read_starts()), (0, 1), "a cold _decrypt: one per-read start");
    assert!(std::fs::symlink_metadata(b.state()).is_err(), "a cold _decrypt made the state folder");
    assert!(b.helper_pids().is_empty(), "a cold _decrypt started a helper");

    b.get_ok(&key);
    assert!(b.state().is_dir() && b.run_dir().is_dir(), "a cold get made no state folder or no run");
    assert!(b.wait_serving(), "a cold get started no helper that serves");
    assert_eq!(b.serve_starts(), 1, "a cold get: exactly one helper");
    assert_eq!(b.helper_pids().len(), 1);
    // Served: no new per-read start, once in 10 tries (a busy machine can make one slow).
    let served = (0..10).any(|_| {
        let before = b.per_read_starts();
        let (o, _) = b.run(&["_decrypt", f], &key);
        assert_eq!(o.status.code(), Some(0), "_decrypt: {}", s(&o.stderr));
        assert!(o.stdout == PLAIN, "_decrypt: other bytes");
        b.per_read_starts() == before
    });
    assert!(served, "_decrypt was never served by the running helper");
    assert_eq!(b.serve_starts(), 1, "_decrypt started a helper");
    b.end();
}

/// A hidden operation uses a socket only as it finds it: with a dead socket (the lock
/// free), and with a helper that answers garbage or fails a check, `_decrypt` reads
/// per-read, leaves the socket where it is, makes no lock file, writes no
/// `last-fallback` and starts no helper. (A native read removes such a socket:
/// `stale_and_refused_sockets`, `garbage_and_lying_helpers_lose_their_socket`.)
#[test]
fn a_hidden_read_removes_and_writes_nothing() {
    let (b, _, _, key) = setup("hidden");
    b.turn_on();
    let f = b.store().join("a.env.age");
    let f = f.to_str().unwrap();
    let hidden = |what: &str| {
        let before = b.per_read_starts();
        let (o, _) = b.run(&["_decrypt", f], &key);
        assert_eq!(o.status.code(), Some(0), "{what}: {}", s(&o.stderr));
        assert!(o.stdout == PLAIN, "{what}: other bytes");
        assert_eq!(b.per_read_starts(), before + 1, "{what}: not per-read");
        assert_eq!(b.fallback(), None, "{what}: last-fallback was written");
    };
    b.make_run_dir();
    dead_socket(&b.sock());
    let id = b.sock_id();
    hidden("a dead socket");
    assert_eq!(b.sock_id(), id, "a dead socket was removed");
    assert!(std::fs::symlink_metadata(b.lock_file()).is_err(), "the lock file was made");
    assert_eq!(b.serve_starts(), 0, "a helper was started");
    std::fs::remove_file(b.sock()).unwrap();
    for (what, mode) in [("garbage", "bytes"), ("check failed", "secrets")] {
        let mut h = b.start_test_helper(&["--garbage", mode]);
        let id = b.sock_id();
        hidden(what);
        assert_eq!(b.sock_id(), id, "{what}: the socket was removed");
        assert!(h.try_wait().unwrap().is_none(), "{what}: the helper exited");
        b.kill_helpers();
        let _ = h.wait();
        let _ = std::fs::remove_file(b.sock());
    }
    assert_eq!(b.serve_starts(), 0, "a helper was started");
    b.end();
}

/// T24 "on": the first read starts exactly one helper; every command (warm and cold, get,
/// run, _decrypt) gives the same bytes, exit code and standard error as off, and each is
/// served at least once.
#[test]
fn on_reads_as_off_and_is_served() {
    let (b, _, _, key) = setup("on");
    same_bytes_on_and_off(&b, &key);
    b.end();
}

#[test]
fn twenty_first_reads_start_one_helper() {
    let (b, _, _, key) = setup("twenty");
    twenty_first_reads(&b, &key);
    b.end();
}

#[test]
fn fifty_reads_on_a_warm_helper() {
    let (b, _, _, key) = setup("fifty");
    fifty_warm_reads(&b, &key);
    b.end();
}

/// T24: a `run` folder that is a link (to a good folder) or open to group: the option
/// behaves as off; nothing is made in it or where it points, its mode is left alone, and
/// nothing is written (`folder` is traced only). Another owner: the unit test
/// `chipserve::tests::the_run_folder_check`.
#[test]
fn a_run_folder_that_is_a_link_or_open_is_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let (b, _, _, key) = setup("folder");
    b.turn_on();
    let target = b.state().join("elsewhere");
    std::fs::DirBuilder::new().recursive(true).create(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&target, b.run_dir()).unwrap();
    let before = b.per_read_starts();
    b.get_ok(&key);
    assert_eq!((b.serve_starts(), b.per_read_starts()), (0, before + 1), "a linked run folder was used");
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0, "something was made where the link points");
    std::fs::remove_file(b.run_dir()).unwrap();
    std::fs::create_dir(b.run_dir()).unwrap();
    std::fs::set_permissions(b.run_dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
    b.get_ok(&key);
    assert_eq!((b.serve_starts(), b.per_read_starts()), (0, before + 2), "a run folder open to group was used");
    assert_eq!(std::fs::read_dir(b.run_dir()).unwrap().count(), 0, "something was made in it");
    let mode = std::fs::metadata(b.run_dir()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o750, "its mode was changed");
    b.end();
}

/// T24: kinds 1 to 3, a request without the wrapped key, and anything malformed are
/// declined on the socket (closed with no byte); the helper stays and still answers a good
/// request. A connection from another user is closed with no answer: the helper is told to
/// take another uid as its own (`--peer-uid`, test-keys build only); the uid comparison
/// itself is the unit test `chipserve::tests::only_the_same_user_is_served_or_used`.
#[test]
fn requests_the_helper_declines() {
    let (b, _, made, _) = setup("declines");
    let mut h = b.start_test_helper(&[]);
    let mut kind3 = b"FSC1\x03".to_vec();
    for blob in [&made.p256_blob, &made.mlkem_blob] {
        kind3.extend_from_slice(&(blob.len() as u16).to_be_bytes());
        kind3.extend_from_slice(blob);
    }
    let mut no_key = b"FSC1\x04\x00\x00\x01".to_vec();
    no_key.extend_from_slice(&[7u8; 1088]);
    let mut no_ct = b"FSC1\x04".to_vec();
    no_ct.extend_from_slice(&(made.mlkem_blob.len() as u16).to_be_bytes());
    no_ct.extend_from_slice(&made.mlkem_blob);
    no_ct.push(0);
    let mut long = mlkem_request(&made, 1);
    long.push(0);
    let rows: Vec<(&str, Vec<u8>)> = vec![
        ("kind 1", b"FSC1\x01".to_vec()),
        ("kind 2", b"FSC1\x02".to_vec()),
        ("kind 3", kind3),
        ("kind 4 without the wrapped key", no_key),
        ("kind 4 with no ciphertext", no_ct),
        ("kind 4 with a byte more", long),
        ("exit with a byte more", b"FSC1\x08\x00".to_vec()),
        ("kind 9 with a byte more", b"FSC1\x09\x00".to_vec()),
        ("not a request", b"XXXX\x04".to_vec()),
        ("nothing", Vec::new()),
    ];
    for (what, req) in rows {
        assert!(ask_socket(&b.sock(), &req).is_empty(), "{what}: answered");
        assert!(h.try_wait().unwrap().is_none(), "{what}: the helper exited");
    }
    assert!(is_answer(&ask_socket(&b.sock(), &mlkem_request(&made, 2)), &made, 2, 2), "a good request after them");
    b.kill_helpers();
    let _ = h.wait();

    // SAFETY: plain syscall.
    let me = unsafe { libc::geteuid() };
    let other = if me == 12345 { "12346" } else { "12345" };
    let mut h = b.start_test_helper(&["--peer-uid", other]);
    assert!(ask_socket(&b.sock(), &mlkem_request(&made, 1)).is_empty(), "another user got an answer");
    assert!(h.try_wait().unwrap().is_none(), "the helper exited");
    b.kill_helpers();
    let _ = h.wait();
    b.end();
}

/// The exit request (kind 8), which `chip-helper off` uses: the answer is "FSC1", the build
/// byte and 8; the socket is gone by the time the answer arrives; the helper exits and its
/// lock is free. Per read, kind 8 is declined like any unknown kind: exit 1, no output.
#[test]
fn the_exit_request() {
    use std::io::{Read, Write};
    let (b, _, _, _) = setup("exit");
    let mut h = b.start_test_helper(&[]);
    let a = ask_socket(&b.sock(), b"FSC1\x08");
    assert_eq!(&a[..], b"FSC1\x02\x08", "the answer to the exit request");
    assert!(b.sock_id().is_none(), "the socket is still there after the answer");
    assert!(wait_gone(h.id() as i32, Duration::from_secs(3)), "the helper did not exit");
    let _ = h.wait();
    assert!(b.take_lock().is_some(), "it left its lock held");

    let mut c = std::process::Command::new(b.real_copy())
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(b"FSC1\x08").unwrap();
    let mut out = Vec::new();
    c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let st = c.wait().unwrap();
    assert!(!st.success() && out.is_empty(), "per read, kind 8 was answered: exit {st:?}");
    b.end();
}

/// T24: a helper that answers after 300 ms: the read succeeds per-read (`slow`), and the
/// helper and its socket are still there afterwards.
#[test]
fn a_slow_helper_is_left_alone() {
    let (b, _, _, key) = setup("slow");
    b.turn_on();
    let mut h = b.start_test_helper(&["--delay-ms", "300"]);
    let (pids, id) = (b.helper_pids(), b.sock_id());
    let before = b.per_read_starts();
    b.get_ok(&key);
    assert_eq!(b.per_read_starts(), before + 1, "the read did not go per-read");
    assert_eq!(b.fallback().as_deref(), Some("slow"));
    assert!(h.try_wait().unwrap().is_none() && b.helper_pids() == pids, "the slow helper is gone");
    assert_eq!(b.sock_id(), id, "the slow helper's socket was removed");
    b.kill_helpers();
    let _ = h.wait();
    b.end();
}

/// T24: a helper that answers garbage, and served answers that fail a check in `attempt`
/// (right lengths and wrong secrets; another key's public half): the read succeeds
/// per-read and the socket is removed. `last-fallback` holds the row's word and no byte
/// from the helper (the garbage is 0x5A bytes; the word check allows fixed words only).
#[test]
fn garbage_and_lying_helpers_lose_their_socket() {
    let (b, _, _, key) = setup("garbage");
    b.turn_on();
    for (mode, word) in [("bytes", "garbage"), ("secrets", "check failed"), ("public", "check failed")] {
        let mut h = b.start_test_helper(&["--garbage", mode]);
        let id = b.sock_id();
        assert!(until_word(&b, &key, word, 5), "--garbage {mode}: last-fallback never said {word}");
        assert!(b.sock_id() != id, "--garbage {mode}: the socket was not removed");
        b.kill_helpers();
        let _ = h.wait();
        let _ = std::fs::remove_file(b.sock());
    }
    b.end();
}

/// T24: a socket nobody listens on, the lock free (a stale socket): the read succeeds
/// per-read, the socket is removed (`stale`) and a fresh helper started. The same socket
/// with the lock held (a live helper between bind and listen, or its backlog full): left
/// alone (`refused while running`), nothing started.
#[test]
fn stale_and_refused_sockets() {
    let (b, _, _, key) = setup("stale");
    b.turn_on();
    b.make_run_dir();
    dead_socket(&b.sock());
    let id = b.sock_id();
    let held = b.take_lock().unwrap();
    b.get_ok(&key);
    assert_eq!(b.fallback().as_deref(), Some("refused while running"));
    assert_eq!(b.sock_id(), id, "the socket of a live helper was removed");
    assert_eq!(b.serve_starts(), 0, "a helper was started while the lock is held");
    // No socket at all, the lock held (a helper that lost its socket and has not seen it
    // yet): nothing is started and nothing written.
    std::fs::remove_file(b.sock()).unwrap();
    b.clear_fallback();
    b.get_ok(&key);
    assert_eq!(b.serve_starts(), 0, "a helper was started while the lock is held");
    assert_eq!(b.fallback(), None);
    dead_socket(&b.sock());
    let id = b.sock_id();
    drop(held);
    b.get_ok(&key);
    assert_eq!(b.fallback().as_deref(), Some("stale"));
    assert!(b.wait_serving(), "no helper serves after a stale socket");
    assert_eq!(b.serve_starts(), 1, "no fresh helper after a stale socket");
    assert!(b.sock_id() != id, "the stale socket is still there");
    b.end();
}

/// T24: a helper whose socket file was removed exits (the real 10-second check: the binary
/// never passes the shorter test interval), no second one starts meanwhile, and the next
/// read starts a fresh one.
#[test]
fn a_removed_socket_ends_the_helper() {
    let (b, _, _, key) = setup("removed");
    removed_socket_ends_the_helper(&b, &key, Duration::from_secs(11));
    b.end();
}

/// T24: the same at the shorter test interval (`--check-ms`, a helper started by the test):
/// it exits within the interval of the removal and frees its lock, and the next read starts
/// a fresh helper. (No read while it lives here: `stale_and_refused_sockets` shows a held
/// lock starts nothing.)
#[test]
fn a_removed_socket_ends_the_helper_at_the_test_interval() {
    let (b, _, _, key) = setup("removed-fast");
    b.turn_on();
    let mut h = b.start_test_helper(&["--check-ms", "500"]);
    std::fs::remove_file(b.sock()).unwrap();
    let t0 = std::time::Instant::now();
    assert!(wait_gone(h.id() as i32, Duration::from_secs(3)), "the helper did not exit");
    let took = t0.elapsed();
    let _ = h.wait();
    assert!(took < Duration::from_millis(1500), "the helper took {took:?} to exit");
    assert!(b.take_lock().is_some(), "it left its lock held");
    println!("exited {took:?} after its socket was removed");
    b.get_ok(&key);
    assert!(b.wait_serving());
    assert_eq!(b.serve_starts(), 1);
    b.end();
}

/// T24: idle exit, with a short idle time from the test.
#[test]
fn an_idle_helper_exits() {
    let (b, _, _, _) = setup("idle");
    let mut h = b.start_test_helper(&["--idle-ms", "400"]);
    assert!(wait_gone(h.id() as i32, Duration::from_secs(3)), "the idle helper did not exit");
    let _ = h.wait();
    assert!(b.sock_id().is_none(), "the idle helper left its socket");
    assert!(b.take_lock().is_some(), "the idle helper left its lock held");
    b.end();
}

/// T24: a live helper on another version's socket is never used: its listener gets no
/// connection, and the read starts this version's helper.
#[test]
fn another_versions_socket_is_never_used() {
    let (b, _, _, key) = setup("version");
    b.turn_on();
    b.make_run_dir();
    let other = FakeListener::bind(&b.run_dir().join("chip-0.0.1.sock"));
    b.get_ok(&key);
    assert!(b.wait_serving());
    for _ in 0..3 {
        b.get_ok(&key);
    }
    assert!(!other.queued(), "a read connected to another version's socket");
    assert_eq!(b.serve_starts(), 1);
    drop(other);
    std::fs::remove_file(b.run_dir().join("chip-0.0.1.sock")).unwrap();
    b.end();
}

#[test]
fn sigterm_ends_the_helper_and_its_socket() {
    let (b, _, _, key) = setup("term");
    sigterm_removes_the_socket(&b, &key);
    b.end();
}

/// T24 "the start": `v="$(fastsecrets get NAME)"` returns in under 2 seconds with the
/// helper it started alive; a helper started from inside `run` has only
/// `__CF_USER_TEXT_ENCODING` in its environment and is no child of the command.
#[test]
fn the_start_is_detached() {
    let (b, helper, _, key) = setup("detached");
    command_substitution_returns(&b, &key);
    started_from_run(&b, &key, &helper);
    b.end();
}

#[test]
fn signal_9_leaves_no_lock() {
    let (b, _, _, key) = setup("kill9");
    kill_9_then_fresh(&b, &key);
    b.end();
}

/// T24: a helper whose program file was replaced exits at its next request (the read is
/// declined and goes per-read), and removes its socket. A busy machine can make that read
/// `slow` instead (the helper exits all the same): then the case runs again, 3 tries.
#[test]
fn a_replaced_program_file_ends_the_helper() {
    let (b, _, _, key) = setup("replaced");
    b.turn_on();
    let mut words = Vec::new();
    for _ in 0..3 {
        let mut h = b.start_test_helper(&[]);
        let new = b.root.join("real/new");
        std::fs::copy(b.real_copy(), &new).unwrap();
        std::fs::rename(&new, b.real_copy()).unwrap();
        assert!(h.try_wait().unwrap().is_none(), "the helper exited before a request");
        b.clear_fallback();
        b.get_ok(&key);
        assert!(wait_gone(h.id() as i32, Duration::from_secs(3)), "the helper outlived its program file");
        let _ = h.wait();
        assert!(b.sock_id().is_none(), "it left its socket");
        let word = b.fallback();
        words.push(word.clone());
        if word.as_deref() == Some("declined") {
            break;
        }
    }
    assert!(words.iter().any(|w| w.as_deref() == Some("declined")), "never declined: {words:?}");
    b.end();
}

/// T24: a request longer than the request limit (a peer that trickles bytes, each well
/// within the 1-second receive time) makes the helper exit by its own timer.
#[test]
fn a_request_over_the_limit_ends_the_helper() {
    use std::io::Write;
    let (b, _, _, _) = setup("limit");
    let mut h = b.start_test_helper(&["--request-limit-ms", "300"]);
    let mut c = std::os::unix::net::UnixStream::connect(b.sock()).unwrap();
    let t0 = std::time::Instant::now();
    for _ in 0..10 {
        if c.write_all(b"F").is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(wait_gone(h.id() as i32, Duration::from_secs(3)), "the helper did not end the long request");
    println!("the helper exited {:?} after the request began", t0.elapsed());
    let _ = h.wait();
    assert!(b.sock_id().is_none(), "it left its socket");
    b.end();
}

/// T24: a fifth key is served, and at most 4 loaded keys are held (the test-keys build's
/// kind 9 reports the count); the first key, replaced, is served again.
#[test]
fn a_fifth_key_with_four_handles() {
    let (b, helper, made, _) = setup("fifth");
    let mut keys = vec![made];
    for _ in 0..4 {
        keys.push(make_key(&helper, 2));
    }
    let mut h = b.start_test_helper(&[]);
    let count = || {
        let a = ask_socket(&b.sock(), b"FSC1\x09");
        assert!(a.len() == 11 && &a[..6] == b"FSC1\x02\x09", "kind 9");
        a[6]
    };
    for (i, k) in keys.iter().enumerate() {
        assert!(is_answer(&ask_socket(&b.sock(), &mlkem_request(k, 1)), k, 1, 2), "key {i} not served");
        assert_eq!(count(), (i + 1).min(4) as u8, "loaded keys after key {i}");
    }
    assert!(is_answer(&ask_socket(&b.sock(), &mlkem_request(&keys[0], 3)), &keys[0], 3, 2), "the first key again");
    assert_eq!(count(), 4);
    assert!(h.try_wait().unwrap().is_none());
    b.kill_helpers();
    let _ = h.wait();
    b.end();
}

/// T24: a store file with our tag that does not open (a bad file, not a lying helper): the
/// read fails exactly as with the option off (exit, message, per-read starts), and the
/// healthy helper and its socket stay; nothing is written.
#[test]
fn a_bad_store_file_fails_as_off_and_the_helper_stays() {
    let (b, _, made, key) = setup("badfile");
    let good = encrypt_to(&[&made.recipient()], PLAIN, false);
    // The entry's body changed in its first base64 letter: the entry no longer opens, and
    // the header is still read (its MAC is never reached without a file key).
    let text = String::from_utf8_lossy(&good).into_owned();
    let at = text.find("-> mlkem768p256tagv2 ").unwrap();
    let body_at = at + text[at..].find('\n').unwrap() + 1;
    let mut bad = good.clone();
    bad[body_at] = if bad[body_at] == b'A' { b'B' } else { b'A' };
    b.scope("a.env.age", &bad);
    let run = |on: bool| {
        if on { b.turn_on() } else { b.turn_off() }
        let _ = std::fs::remove_file(b.index());
        let before = b.per_read_starts();
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
        no_secret_in("get", &o);
        (o.status.code(), o.stdout, o.stderr, b.per_read_starts() - before)
    };
    let off = run(false);
    assert_eq!(off.0, Some(1));
    assert!(s(&off.2).contains("an entry for this key did not open"), "{}", s(&off.2));
    // A healthy helper, started by a good read.
    b.scope("a.env.age", &good);
    b.turn_on();
    b.get_ok(&key);
    assert!(b.wait_serving());
    let (pids, id) = (b.helper_pids(), b.sock_id());
    b.scope("a.env.age", &bad);
    // Every try reads as off and leaves the helper; at least one of 5 writes nothing (a
    // busy machine can make a served attempt `slow`, which is written).
    let mut words = Vec::new();
    for _ in 0..5 {
        b.clear_fallback();
        let on = run(true);
        assert!(on == off, "a bad file reads otherwise with the option on");
        assert_eq!((b.helper_pids(), b.sock_id()), (pids.clone(), id), "the healthy helper or its socket is gone");
        let word = b.fallback();
        assert!(word.is_none() || word.as_deref() == Some("slow"), "a bad file was recorded as the helper's fault: {word:?}");
        words.push(word);
        if words.last().unwrap().is_none() {
            break;
        }
    }
    assert!(words.iter().any(Option::is_none), "every try was slow: {words:?}");
    b.end();
}

/// T24: a P-256 fault on the served path (the key file's P-256 blob is another key's: the
/// P-256 half of "disagree", the binary's own step): the same result as off, `p256`, the
/// socket stays. A key that needs a prompt and a test key in a chip build: the unit test
/// `chipread::tests::each_served_fallback_row_reads_exactly_as_off` (set B has no prompting
/// key; set C's prompt test makes one with the option off).
#[test]
fn a_p256_fault_on_the_served_path() {
    let (b, helper, made, key) = setup("p256");
    let other = make_key(&helper, 2);
    let wrong = made.with_p256_of(&other);
    let run = |on: bool| {
        if on { b.turn_on() } else { b.turn_off() }
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], &wrong);
        no_secret_in("get", &o);
        (o.status.code(), o.stdout, o.stderr)
    };
    let off = run(false);
    assert_eq!(off.0, Some(1));
    assert!(s(&off.2).contains("the key file and the chip disagree"), "{}", s(&off.2));
    b.turn_on();
    b.get_ok(&key);
    assert!(b.wait_serving());
    let (pids, id) = (b.helper_pids(), b.sock_id());
    // As above: every try reads as off and leaves the helper; at least one of 5 says
    // `p256` (a busy machine can make a served attempt `slow`).
    let mut words = Vec::new();
    for _ in 0..5 {
        b.clear_fallback();
        let on = run(true);
        assert!(on == off, "a P-256 fault reads otherwise with the option on");
        assert_eq!((b.helper_pids(), b.sock_id()), (pids.clone(), id), "the helper or its socket is gone");
        let word = b.fallback();
        assert!(matches!(word.as_deref(), Some("p256" | "slow")), "last-fallback: {word:?}");
        words.push(word);
        if words.last().unwrap().as_deref() == Some("p256") {
            break;
        }
    }
    assert!(words.iter().any(|w| w.as_deref() == Some("p256")), "never p256: {words:?}");
    b.end();
}

/// T24: `--deadline-ms` with a helper that never answers: the read succeeds per-read. The
/// deadline comes from the slowest of three reads with the option off, times 8/3, at least
/// 400 ms: the hung helper takes at most a quarter of it, so a read that meets it off has
/// the same margin on a slow machine as on a fast one (the quarter rule itself:
/// `chipserve::tests`). With a deadline under the skip bound (39 ms: a quarter is under
/// 10 ms whenever the read gets there) the served path is not tried: a listener on this
/// version's socket, with the lock held as a live helper holds it, gets no connection;
/// with 3 seconds it gets one.
#[test]
fn the_deadline_with_a_hung_helper_and_the_skip() {
    let (b, _, _, key) = setup("deadline");
    let slowest = (0..3)
        .map(|_| {
            let (o, took) = b.run(&["get", "CHIP_DUMMY"], &key);
            assert_eq!(o.status.code(), Some(0), "off: {}", s(&o.stderr));
            took
        })
        .max()
        .unwrap();
    let ms = (slowest.as_millis() as u64 * 8 / 3).clamp(400, 5000).to_string();
    b.turn_on();
    let mut h = b.start_test_helper(&["--hang"]);
    let (o, took) = b.run(&["get", "CHIP_DUMMY", "--deadline-ms", &ms], &key);
    assert_eq!(o.status.code(), Some(0), "--deadline-ms {ms} (off took {slowest:?} at most): {}", s(&o.stderr));
    assert!(o.stdout == VALUE);
    assert_eq!(b.fallback().as_deref(), Some("slow"));
    println!("get --deadline-ms {ms} with a hung helper took {took:?} (off: {slowest:?} at most)");
    b.kill_helpers();
    let _ = h.wait();

    let _ = std::fs::remove_file(b.sock());
    let held = b.take_lock().unwrap();
    let listener = FakeListener::bind(&b.sock());
    b.clear_fallback();
    let (o, _) = b.run(&["get", "CHIP_DUMMY", "--deadline-ms", "39"], &key);
    println!("get --deadline-ms 39: exit {:?}", o.status.code());
    assert!(!listener.queued(), "the served path was tried under the skip bound");
    assert_eq!(b.fallback(), None, "something was written under the skip bound");
    let (o, _) = b.run(&["get", "CHIP_DUMMY", "--deadline-ms", "3000"], &key);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(listener.queued(), "the control read did not try the served path");
    drop(listener);
    drop(held);
    let _ = std::fs::remove_file(b.sock());
    b.end();
}

/// T24: a socket path of 103 bytes (with its final zero, the most `sun_path` holds) is
/// served; one of 104 bytes behaves as off, `last-fallback` says `path too long` (its `run`
/// folder made by the test: the binary makes `run` only to start a helper, so in real use
/// this reason is never written, and `chip-helper status` must work it out itself), and no
/// helper is started.
#[test]
fn socket_path_length() {
    let helper = helper_from(VAR);
    let made = make_key(&helper, 2);
    let key = made.key_file();
    for (len, served) in [(103, true), (104, false)] {
        let mut b = ChipBox::new_served_with_socket_len("pathlen", len);
        b.trace = true;
        b.install_serving(&helper);
        b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
        b.turn_on();
        if !served {
            b.make_run_dir();
        }
        b.get_ok(&key);
        if served {
            assert!(b.wait_serving(), "{len}: no helper serves");
            assert_eq!(b.serve_starts(), 1, "{len}");
            // A read served at this length: no new per-read start, once in 5 tries (a busy
            // machine can make a served read slow).
            let served_once = (0..5).any(|_| {
                let before = b.per_read_starts();
                b.get_ok(&key);
                b.per_read_starts() == before
            });
            assert!(served_once, "{len}: no read was served");
        } else {
            assert_eq!(b.serve_starts(), 0, "{len}: a helper was started");
            assert!(b.sock_id().is_none(), "{len}: a socket");
            assert_eq!(b.fallback().as_deref(), Some("path too long"), "{len}");
        }
        b.end();
    }
}

/// The check set C runs on the chip build is not vacuous: the test-keys build takes the
/// test-only arguments, so the same check fails for it (each helper it starts is killed
/// within 3 seconds and the check's folder removed).
#[test]
fn the_set_c_argument_check_catches_a_build_that_takes_them() {
    let helper = helper_from(VAR);
    let r = std::panic::catch_unwind(|| chip_build_refuses_extra_serve_arguments(&helper));
    assert!(r.is_err(), "the check passed for the test-keys build");
}

/// The test-keys build refuses an unknown serve argument and a relative run folder, before
/// any lock or socket.
#[test]
fn the_test_keys_build_checks_its_serve_arguments() {
    let (b, _, _, _) = setup("args");
    b.make_run_dir();
    for args in [vec!["serve".to_string(), b.run_dir().display().to_string(), "--bogus".into()], vec!["serve".into(), "run".into()]] {
        let st = std::process::Command::new(b.real_copy())
            .args(&args)
            .env_clear()
            .current_dir(b.state())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!st.success(), "{args:?} was taken");
        assert_eq!(std::fs::read_dir(b.run_dir()).unwrap().count(), 0, "{args:?} made a file");
    }
    b.end();
}

// ---- chip-helper on|off|status (plan 5.9, T24) ---------------------------------------
// Every run is in the box: HOME, the state folder (/tmp/fsc.*) and the key (on standard
// input) are the test's own. Each output form is printed for the report (--nocapture).

const OFF_LINE: &str = "Fast chip reads are off: each chip read starts its own helper again.";
const STILL_RUNNING: &str = " A helper that does not answer is still running; it exits once it can run again and sees its socket is gone. To remove what is left, run fastsecrets chip-helper off again later.";
const NO_ANSWER: &str = "It did not answer within 500 ms (busy, starting or stopped).";
const AS_OFF: &str = ", so fast chip reads behave as off.";
const STATUS_ON: &str = "Fast chip reads are on (the default).";
const STATUS_OFF: &str = "Fast chip reads are off (turned off with fastsecrets chip-helper off).";

/// `fastsecrets chip-helper WORD`, the key (when one is needed) on standard input.
fn chip_helper(b: &ChipBox, word: &str, key: &str) -> (std::process::Output, Duration) {
    let (o, took) = b.run(&["chip-helper", word], key);
    no_secret_in("chip-helper", &o);
    (o, took)
}

fn out_of(o: &std::process::Output) -> String {
    s(&o.stdout)
}

/// Every path under `dir` with its type and mode, links not followed: "nothing was made
/// and nothing was changed" is this listing unchanged.
fn listing(dir: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    fn walk(p: &std::path::Path, out: &mut Vec<String>) {
        let Ok(m) = std::fs::symlink_metadata(p) else { return };
        out.push(format!("{} {:o}", p.display(), m.mode()));
        if m.is_dir() {
            let mut kids: Vec<_> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().path()).collect();
            kids.sort();
            for k in kids {
                walk(&k, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out
}

/// The time in a file the helper or a read wrote ("... SECONDS\n"), as `status` shows it.
fn stamp_of(path: &std::path::Path) -> String {
    let t = std::fs::read_to_string(path).unwrap();
    let secs = t.trim_end().rsplit(' ').next().unwrap();
    fastsecrets::util::utc_stamp(secs.parse().unwrap())
}

/// `on` with a chip key removes the off marker and starts nothing; the next read starts a
/// helper; `status` then says on, running since the lock file's start time, and that it
/// answers (5 tries: a busy machine can make a helper slow to close).
#[test]
fn chip_helper_on_then_a_read_starts_the_helper() {
    let (b, _, _, key) = setup("ch-on");
    let (o, _) = chip_helper(&b, "on", &key);
    let out = out_of(&o);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(out.starts_with("Fast chip reads are on.\n") && out.ends_with("Turn it off: fastsecrets chip-helper off\n"), "{out}");
    assert!(!out.contains(AS_OFF), "a short state folder fails no check: {out}");
    println!("chip-helper on:\n{out}");
    assert!(std::fs::symlink_metadata(b.marker()).is_err(), "on left the off marker");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(b.serve_starts() + b.per_read_starts(), 0, "on started a helper");
    assert!(b.helper_pids().is_empty() && !b.run_dir().exists(), "on started or made something");

    let before = b.per_read_starts();
    b.get_ok(&key);
    assert_eq!(b.per_read_starts(), before + 1, "the first read is per-read");
    assert!(b.wait_serving(), "the read after on started no helper that serves");
    assert_eq!(b.serve_starts(), 1);
    let since = format!("A helper is running since {} (UTC).", stamp_of(&b.lock_file()));
    let mut last = String::new();
    let answered = (0..5).any(|_| {
        let (o, _) = chip_helper(&b, "status", &key);
        assert_eq!(o.status.code(), Some(0));
        last = out_of(&o);
        let lines: Vec<&str> = last.lines().collect();
        assert_eq!(lines[..2], [STATUS_ON, since.as_str()], "{last}");
        lines[2] == "It answers."
    });
    assert!(answered, "status never said the helper answers: {last}");
    println!("chip-helper status, on with a helper that answers:\n{last}");
    assert_eq!(b.serve_starts(), 1, "status started a helper");
    b.end();
}

/// The reason for the last fallback: a stale socket's `stale`, with its time.
#[test]
fn chip_helper_status_shows_the_last_fallback() {
    let (b, _, _, key) = setup("ch-fallback");
    b.turn_on();
    b.make_run_dir();
    dead_socket(&b.sock());
    b.get_ok(&key);
    assert_eq!(b.fallback().as_deref(), Some("stale"));
    let want = format!("Last fallback to the per-read helper: stale ({}).", stamp_of(&b.run_dir().join("last-fallback")));
    let (o, _) = chip_helper(&b, "status", &key);
    let out = out_of(&o);
    assert!(out.lines().any(|l| l == want), "{out}");
    println!("chip-helper status, after a stale socket:\n{out}");
    b.end();
}

/// `off` with a live helper: the helper is gone within 1 second of `off` returning, the
/// line says nothing is left running, the off marker is made, and the socket, the lock
/// file, the fallback file and `run` are gone; `status` then says off and no helper.
#[test]
fn chip_helper_off_stops_a_live_helper() {
    let (b, _, _, key) = setup("ch-off");
    let (o, _) = chip_helper(&b, "on", &key);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    b.get_ok(&key);
    assert!(b.wait_serving());
    std::fs::write(b.run_dir().join("last-fallback"), "slow 1765000000\n").unwrap();
    let pid = b.helper_pids()[0];
    let (o, took) = chip_helper(&b, "off", "");
    assert!(wait_gone(pid, Duration::from_secs(1)), "the helper outlived off by more than 1 second");
    assert_eq!((o.status.code(), out_of(&o)), (Some(0), format!("{OFF_LINE}\n")), "{}", s(&o.stderr));
    println!("chip-helper off, a live helper ({took:?}): {}", out_of(&o));
    assert!(b.marker().is_file(), "off made no off marker");
    for (what, p) in [("socket", b.sock()), ("lock file", b.lock_file()), ("fallback file", b.run_dir().join("last-fallback")), ("run folder", b.run_dir())] {
        assert!(std::fs::symlink_metadata(&p).is_err(), "off left the {what}");
    }
    let (o, _) = chip_helper(&b, "status", &key);
    let out = out_of(&o);
    assert!(out.starts_with(&format!("{STATUS_OFF}\nNo helper is running.\n")), "{out}");
    println!("chip-helper status, after off:\n{out}");
    assert!(b.helper_pids().is_empty());
    b.end();
}

/// A helper stopped as a whole process (SIGSTOP; started by the test with `--check-ms 500`):
/// `status` says it did not answer, within 3 seconds; `off` returns within 6 seconds,
/// makes the off marker, removes the socket and the fallback file, leaves the lock file and
/// `run`, and says a helper is still running. Continued, the helper exits within 5 seconds
/// (its socket is gone), and a second `off` removes the lock file and `run`.
#[test]
fn chip_helper_with_a_stopped_helper() {
    let (b, _, _, key) = setup("ch-stopped");
    b.turn_on();
    let mut h = b.start_test_helper(&["--check-ms", "500"]);
    std::fs::write(b.run_dir().join("last-fallback"), "slow 1765000000\n").unwrap();
    let pid = h.id() as i32;
    // SAFETY: the helper this test started.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGSTOP) }, 0);
    let (o, took) = chip_helper(&b, "status", &key);
    let out = out_of(&o);
    assert!(took < Duration::from_secs(3), "status took {took:?}");
    let lines: Vec<&str> = out.lines().collect();
    assert!(lines[1].starts_with("A helper is running since ") && lines[2] == NO_ANSWER, "{out}");
    println!("chip-helper status, a stopped helper ({took:?}):\n{out}");
    let (o, took) = chip_helper(&b, "off", "");
    assert!(took < Duration::from_secs(6), "off took {took:?}");
    assert_eq!((o.status.code(), out_of(&o)), (Some(0), format!("{OFF_LINE}{STILL_RUNNING}\n")), "{}", s(&o.stderr));
    println!("chip-helper off, a stopped helper ({took:?}): {}", out_of(&o));
    assert!(b.marker().is_file(), "off made no off marker");
    for (what, p) in [("socket", b.sock()), ("fallback file", b.run_dir().join("last-fallback"))] {
        assert!(std::fs::symlink_metadata(&p).is_err(), "off left the {what}");
    }
    assert!(b.lock_file().is_file() && b.run_dir().is_dir(), "off removed the lock file or run of a helper still alive");
    assert!(!gone(pid), "the stopped helper is gone");
    // SAFETY: as above.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    assert!(wait_gone(pid, Duration::from_secs(5)), "the continued helper did not exit");
    let _ = h.wait();
    let (o, _) = chip_helper(&b, "off", "");
    assert_eq!((o.status.code(), out_of(&o)), (Some(0), format!("{OFF_LINE}\n")), "{}", s(&o.stderr));
    assert!(std::fs::symlink_metadata(b.run_dir()).is_err(), "the second off left run");
    b.end();
}

/// `status` says why a `run` folder is not used: a link, one open to group, and a socket
/// path of 104 bytes; it changes nothing (no folder made, no mode changed).
#[test]
fn chip_helper_status_says_why_a_folder_is_not_used() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let (b, _, _, key) = setup("ch-why");
    b.turn_on();
    let target = b.state().join("elsewhere");
    std::fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
    std::os::unix::fs::symlink(&target, b.run_dir()).unwrap();
    let cases: [(&str, String); 2] = [
        ("a link", format!("The run folder {} is a link{AS_OFF}", b.run_dir().display())),
        ("open to group", format!("The run folder {} is open to group or others{AS_OFF}", b.run_dir().display())),
    ];
    for (what, want) in cases {
        if what == "open to group" {
            std::fs::remove_file(b.run_dir()).unwrap();
            std::fs::create_dir(b.run_dir()).unwrap();
            std::fs::set_permissions(b.run_dir(), std::fs::Permissions::from_mode(0o750)).unwrap();
        }
        let before = listing(&b.state());
        let (o, _) = chip_helper(&b, "status", &key);
        let out = out_of(&o);
        assert_eq!(o.status.code(), Some(0));
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[..2], [STATUS_ON, want.as_str()], "{what}: {out}");
        assert!(!out.contains("helper is running") && !out.contains("Last fallback"), "{what}: helper lines for a run not used: {out}");
        assert_eq!(listing(&b.state()), before, "{what}: status changed something");
        println!("chip-helper status, a run folder {what}:\n{out}");
    }
    b.end();

    let b = ChipBox::new_served_with_socket_len("ch-why-len", 104);
    b.turn_on();
    let before = listing(&b.state());
    let (o, _) = chip_helper(&b, "status", &key);
    let out = out_of(&o);
    let want = format!("The socket path {} is longer than this system allows{AS_OFF}", b.sock().display());
    assert!(out.lines().any(|l| l == want), "{out}");
    assert_eq!(listing(&b.state()), before, "status changed something");
    println!("chip-helper status, a socket path of 104 bytes:\n{out}");
    b.end();
}

/// `off` in `run`: an unknown file stays, and so does `run`; another version's socket and
/// its free lock file go; another version's lock file held by its helper stays.
#[test]
fn chip_helper_off_and_other_files_in_run() {
    let (b, _, _, _) = setup("ch-others");
    b.turn_on();
    b.make_run_dir();
    let unknown = b.run_dir().join("notes.txt");
    let (other_sock, other_lock) = (b.run_dir().join("chip-0.0.1.sock"), b.run_dir().join("chip-0.0.1.lock"));
    std::fs::write(&unknown, b"kept").unwrap();
    dead_socket(&other_sock);
    std::fs::write(&other_lock, b"").unwrap();
    let (o, _) = chip_helper(&b, "off", "");
    assert_eq!((o.status.code(), out_of(&o)), (Some(0), format!("{OFF_LINE}\n")), "{}", s(&o.stderr));
    assert!(std::fs::symlink_metadata(&other_sock).is_err() && std::fs::symlink_metadata(&other_lock).is_err(), "another version's files stayed");
    assert!(unknown.is_file() && b.run_dir().is_dir() && b.marker().is_file(), "off removed an unknown file or run, or made no marker");

    std::fs::write(&other_lock, b"").unwrap();
    let held = std::fs::OpenOptions::new().read(true).open(&other_lock).unwrap();
    // SAFETY: our own descriptor.
    assert_eq!(unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&held), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let (o, _) = chip_helper(&b, "off", "");
    assert_eq!(o.status.code(), Some(0));
    assert!(other_lock.is_file(), "off removed a lock file another version's helper holds");
    drop(held);
    for p in [&unknown, &other_lock] {
        std::fs::remove_file(p).unwrap();
    }
    b.end();
}

/// A `run` that is a link: `off` makes the off marker, touches nothing where the link points
/// (files named as this version's and another's included), and says why.
#[test]
fn chip_helper_off_with_a_run_folder_that_is_a_link() {
    use std::os::unix::fs::DirBuilderExt;
    let (b, _, _, _) = setup("ch-runlink");
    b.turn_on();
    let target = b.state().join("elsewhere");
    std::fs::DirBuilder::new().mode(0o700).create(&target).unwrap();
    for n in [format!("chip-{VERSION}.lock"), "last-fallback".into(), "chip-0.0.1.lock".into()] {
        std::fs::write(target.join(n), b"").unwrap();
    }
    dead_socket(&target.join(format!("chip-{VERSION}.sock")));
    dead_socket(&target.join("chip-0.0.1.sock"));
    std::os::unix::fs::symlink(&target, b.run_dir()).unwrap();
    let before = listing(&target);
    let (o, _) = chip_helper(&b, "off", "");
    let want = format!("{OFF_LINE} Note: {} is a link, so it was left as it is.\n", b.run_dir().display());
    assert_eq!((o.status.code(), out_of(&o)), (Some(0), want), "{}", s(&o.stderr));
    println!("chip-helper off, a run folder that is a link: {}", out_of(&o));
    assert!(b.marker().is_file(), "off made no off marker");
    assert!(std::fs::symlink_metadata(b.run_dir()).unwrap().file_type().is_symlink(), "off removed the link");
    assert_eq!(listing(&target), before, "off changed something where the link points");
    std::fs::remove_file(b.run_dir()).unwrap();
    b.end();
}

/// The idle clock restarts only for a read: a helper with an idle time of 1.5 seconds,
/// probed with an empty connection every 200 ms (as `status` probes it), still exits within
/// 3 seconds. (1.5 seconds, so a busy machine still gets several probes in first.)
#[test]
fn probes_do_not_keep_an_idle_helper_alive() {
    use std::io::Read;
    let (b, _, _, _) = setup("idle-probes");
    let mut h = b.start_test_helper(&["--idle-ms", "1500"]);
    let pid = h.id() as i32;
    let t0 = std::time::Instant::now();
    let mut probes = 0;
    // Bounded: 4 seconds of probes at most.
    while t0.elapsed() < Duration::from_secs(4) && !gone(pid) {
        let mut st = 0;
        // SAFETY: collects the helper only if it has exited; it is our child.
        unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        if let Ok(mut c) = std::os::unix::net::UnixStream::connect(b.sock()) {
            let _ = c.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = c.shutdown(std::net::Shutdown::Write);
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            assert!(out.is_empty(), "an empty request was answered");
            probes += 1;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let took = t0.elapsed();
    assert!(wait_gone(pid, Duration::from_millis(100)), "probes kept an idle helper alive for {took:?} ({probes} probes)");
    let _ = h.wait();
    assert!(took < Duration::from_secs(3), "the helper exited after {took:?} of probes");
    assert!(probes >= 2, "only {probes} probes reached the helper");
    println!("the probed helper exited after {took:?}, {probes} probes");
    b.end();
}

/// A read does restart the idle clock: a helper with an idle time of 1.5 seconds, sent a
/// kind 4 request every 300 ms for 4 seconds, answers each one and is still running at the
/// end; left alone, it then exits within 4 seconds.
#[test]
fn reads_keep_an_idle_helper_alive() {
    let (b, _, made, _) = setup("idle-reads");
    let mut h = b.start_test_helper(&["--idle-ms", "1500"]);
    let pid = h.id() as i32;
    let alive = || {
        let mut st = 0;
        // SAFETY: collects the helper only if it has exited; it is our child.
        unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        !gone(pid)
    };
    let t0 = std::time::Instant::now();
    let mut reads = 0;
    // Bounded: 4 seconds of reads.
    while t0.elapsed() < Duration::from_secs(4) {
        assert!(alive(), "the helper exited after {:?} and {reads} reads", t0.elapsed());
        assert!(is_answer(&ask_socket(&b.sock(), &mlkem_request(&made, 1)), &made, 1, 2), "read {reads} not answered");
        reads += 1;
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(alive(), "the helper exited at the end of {reads} reads");
    assert!(wait_gone(pid, Duration::from_secs(4)), "the helper outlived its idle time by more than 2.5 seconds");
    let _ = h.wait();
    println!("the helper stayed for {reads} reads over {:?}, then exited", t0.elapsed());
    b.end();
}
