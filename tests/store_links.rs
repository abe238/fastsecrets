//! Store files, recipients lists and `recovery.pub` that are not regular files: a link to a
//! FIFO in a folder outside the store, a FIFO itself, and a list linked to a file outside the
//! store. Each is opened without following a link and without waiting on a FIFO, and only a
//! regular file is read: a store file that is not one counts as unreadable and does not stop
//! the other scopes; a list or `recovery.pub` that is not one stops a write. Nothing is ever
//! written through a link.
//!
//! Each run is watched by a timer (`timed`): a read that waits on the FIFO is killed at the
//! limit and the test fails, never hangs. After a kill the FIFO is opened for writing and
//! closed, so a child still blocked on it ends.

mod common;
use common::repo::*;
use common::{read, Sandbox};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(20);

fn fifo(p: &Path) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    // SAFETY: mkfifo with a NUL-terminated path inside the sandbox.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
}

/// A reader blocked on `p` (an open, or a read) gets its end: the FIFO opened for writing
/// and closed, a few times, for each reader there may be.
fn release(p: &Path) {
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).unwrap();
    for _ in 0..20 {
        // SAFETY: open and close of a descriptor owned here.
        unsafe {
            let fd = libc::open(c.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK);
            if fd >= 0 {
                libc::close(fd);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `c` with standard input closed and its output in files under `dir`, for at most LIMIT:
/// its exit code (None: still running at the limit, so killed), standard output and error.
fn timed(mut c: Command, dir: &Path, fifos: &[&Path]) -> (Option<i32>, String, String) {
    let (out, err) = (dir.join("timed.out"), dir.join("timed.err"));
    let mut child = c
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).unwrap())
        .stderr(std::fs::File::create(&err).unwrap())
        .spawn()
        .unwrap();
    let t = Instant::now();
    let code = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st.code();
        }
        if t.elapsed() > LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            for f in fifos {
                release(f);
            }
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let text = |p: &Path| String::from_utf8_lossy(&read(p)).into_owned();
    (code, text(&out), text(&err))
}

/// `get` answers from a healthy scope while another scope's store file is a link to a FIFO
/// outside the store, or a FIFO itself: that file counts as unreadable.
#[test]
fn get_answers_beside_a_store_file_that_is_not_a_regular_file() {
    for how in ["a link to a FIFO", "a FIFO"] {
        let s = Sandbox::new("links-get");
        s.scope("good.env.age", b"GOOD=g-dummy-1\n");
        let away = s.root.join("away");
        std::fs::create_dir(&away).unwrap();
        let f = if how == "a FIFO" { s.store().join("pipe.env.age") } else { away.join("pipe") };
        fifo(&f);
        if how != "a FIFO" {
            std::os::unix::fs::symlink(&f, s.store().join("pipe.env.age")).unwrap();
        }
        let mut c = s.cmd();
        c.args(["get", "GOOD"]);
        let (code, out, err) = timed(c, &s.root, &[&f]);
        assert_eq!(code, Some(0), "{how}: {err} (None: still waiting after {LIMIT:?})");
        assert!(out == "g-dummy-1", "{how}: the value was not printed");
    }
}

/// `rekey` stops, never waits: a store file, a recipients list or `recovery.pub` that is a
/// link to a FIFO outside the store; a list linked to a file outside the store, whose file
/// is never written (the recovery key would be added to that list).
#[test]
fn rekey_refuses_what_is_not_a_regular_file_without_waiting() {
    for case in ["store file", "list", "recovery.pub", "list linked outside"] {
        let t = T::new("links-rekey");
        let rk = new_key().1;
        std::fs::write(t.list("bb"), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file("bb.env.age"), encrypt_to(&[&t.me], "BB=bb-value-1\n")).unwrap();
        if case == "list linked outside" {
            std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
            std::fs::write(t.list("bb"), format!("# this machine\n{}\n# recovery\n{rk}\n", t.me)).unwrap();
            std::fs::write(t.file("bb.env.age"), encrypt_to(&[&t.me, &rk], "BB=bb-value-1\n")).unwrap();
        }
        t.publish();
        let away = t.s.root.join("away");
        std::fs::create_dir(&away).unwrap();
        let pipe = away.join("pipe");
        fifo(&pipe);
        let outside = away.join("outside.txt");
        let outside_text = format!("# this machine\n{}\n", t.me);
        std::fs::write(&outside, &outside_text).unwrap();
        let (at, to) = match case {
            "store file" => (t.file("aa.env.age"), &pipe),
            "list" => (t.list("aa"), &pipe),
            "recovery.pub" => (t.dir().join("recovery.pub"), &pipe),
            _ => (t.list("aa"), &outside),
        };
        if case == "store file" {
            std::fs::write(t.list("aa"), format!("# this machine\n{}\n", t.me)).unwrap();
        }
        let _ = std::fs::remove_file(&at);
        std::os::unix::fs::symlink(to, &at).unwrap();
        let (code, out, err) = timed(t.cmd(&["rekey"]), &t.s.root, &[&pipe]);
        assert_eq!(code, Some(1), "{case}: {err} (None: still waiting after {LIMIT:?})");
        assert_eq!(out, "", "{case}");
        let want = match case {
            "store file" => "fastsecrets rekey: scope aa: failed".to_string(),
            "list" | "list linked outside" => format!("cannot read {}: not a regular file; no scope was touched", t.list("aa").display()),
            _ => format!("fastsecrets rekey: cannot read {}; no scope was touched", t.dir().join("recovery.pub").display()),
        };
        assert!(err.contains(&want), "{case}: wanted {want:?} in:\n{err}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), outside_text, "{case}: the file outside the store changed");
        assert!(std::fs::symlink_metadata(&at).unwrap().file_type().is_symlink(), "{case}: the link was replaced");
    }
}

/// The hidden operations the bash helpers call read only a regular file: a link to a FIFO
/// given as the store file, the list or `recovery.pub` is a failure, at once. `_add_recovery`
/// on a list linked to a file outside the store refuses it and leaves that file as it was.
#[test]
fn the_hidden_operations_read_only_a_regular_file() {
    let s = Sandbox::new("links-hidden");
    let away = s.root.join("away");
    std::fs::create_dir(&away).unwrap();
    let pipe = away.join("pipe");
    fifo(&pipe);
    let link = s.root.join("link.age");
    std::os::unix::fs::symlink(&pipe, &link).unwrap();
    let l = link.as_os_str().to_str().unwrap();
    for (args, want) in [
        (vec!["_decrypt", l], Some(5)),
        (vec!["_inspect", l], Some(1)),
        (vec!["_check", l], Some(0)),
        (vec!["_recipients", l], Some(1)),
    ] {
        let mut c = s.cmd();
        c.args(&args);
        let (code, _, err) = timed(c, &s.root, &[&pipe]);
        assert_eq!(code, want, "{args:?}: {err} (None: still waiting after {LIMIT:?})");
    }
    // recovery.pub as a link to the FIFO: the write rule cannot read it, so `_recipients` of
    // a sound list stops.
    let list = s.root.join("list.txt");
    std::fs::write(&list, format!("{}\n", s.recipient)).unwrap();
    let pubf = s.home().join(".fastsecrets/store/recovery.pub");
    std::os::unix::fs::symlink(&pipe, &pubf).unwrap();
    let mut c = s.cmd();
    c.arg("_recipients").arg(&list);
    let (code, _, err) = timed(c, &s.root, &[&pipe]);
    assert_eq!(code, Some(1), "recovery.pub a link to a FIFO: {err} (None: still waiting after {LIMIT:?})");
    assert!(err.contains("cannot read"), "{err}");
    // With a key recorded, `_add_recovery` reads the list: a link to the FIFO is a failure at
    // once; a list linked to a file outside is refused, that file as it was, the link still
    // a link.
    let (_, rk) = fastsecrets::pq::generate_key();
    std::fs::remove_file(&pubf).unwrap();
    std::fs::write(&pubf, format!("{rk}\n")).unwrap();
    let mut c = s.cmd();
    c.arg("_add_recovery").arg(&link);
    let (code, _, err) = timed(c, &s.root, &[&pipe]);
    assert_eq!(code, Some(1), "_add_recovery of a link to a FIFO: {err} (None: still waiting after {LIMIT:?})");
    let outside = away.join("outside.txt");
    let text = format!("# me\n{}\n", s.recipient);
    std::fs::write(&outside, &text).unwrap();
    let linked = s.root.join("linked.txt");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let mut c = s.cmd();
    c.arg("_add_recovery").arg(&linked);
    let (code, out, err) = timed(c, &s.root, &[]);
    assert_eq!((code, out.as_str()), (Some(1), ""), "{err}");
    assert!(err.contains("cannot read the recipients file"), "{err}");
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), text, "the file outside changed");
    assert!(std::fs::symlink_metadata(&linked).unwrap().file_type().is_symlink());
}
