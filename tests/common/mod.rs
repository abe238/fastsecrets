#![allow(dead_code)]
//! Shared helpers for the integration tests. Everything lives in a temp dir under
//! std::env::temp_dir() ($TMPDIR): HOME, store, key and state dir. Every spawn
//! clears the environment, so the real store, key and state dir are never touched.
//!
//! Traps (plan T9): every sandbox also holds a made-up 0.x store, key and state, at the
//! old default folders under its HOME and at trap folders that every old variable name
//! points to. 1.0.0 must never read an old name or open an old folder: when a sandbox is
//! dropped, every trap must be byte for byte as it was made (same listing, contents,
//! modes and modification times), or the test fails.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct Sandbox {
    pub root: PathBuf,
    pub recipient: age::pq::Recipient,
    traps: Vec<String>,
}

impl Sandbox {
    pub fn new(tag: &str) -> Sandbox {
        let base = std::env::temp_dir();
        let mut rnd = [0u8; 8];
        fastsecrets::util::random_bytes(&mut rnd);
        let root = base.join(format!("fastsecrets-it.{tag}.{}", fastsecrets::util::hex(&rnd)));
        std::fs::create_dir_all(root.join("home/.fastsecrets/store/store")).unwrap();
        // The store's format file, as init writes it (plan D9).
        std::fs::write(root.join("home/.fastsecrets/store/format"), "1\n").unwrap();
        // A post-quantum key generated for this test only.
        let (text, recipient) = fastsecrets::pq::generate_key();
        std::fs::write(root.join("home/.fastsecrets/key.txt"), format!("# test key\n{}", &*text)).unwrap();
        let traps = make_traps(&root, &root.join("home"));
        Sandbox { root, recipient: recipient.parse().unwrap(), traps }
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    pub fn store(&self) -> PathBuf {
        self.home().join(".fastsecrets/store/store")
    }
    pub fn key(&self) -> PathBuf {
        self.home().join(".fastsecrets/key.txt")
    }
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn scope(&self, name: &str, plain: &[u8]) {
        std::fs::write(self.store().join(name), encrypt(&self.recipient, plain)).unwrap();
    }

    pub fn scope_for_other(&self, name: &str, plain: &[u8]) {
        let other = age::pq::Identity::generate().to_public();
        std::fs::write(self.store().join(name), encrypt(&other, plain)).unwrap();
    }

    /// The base command: cleared environment, explicit temp paths, and every old name
    /// pointing at a trap.
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fastsecrets"));
        c.env_clear()
            .env("HOME", self.home())
            .env("FASTSECRETS_DIR", self.home().join(".fastsecrets/store"))
            .env("FASTSECRETS_KEY", self.key())
            .env("FASTSECRETS_STATE_DIR", self.state())
            .envs(old_names(&self.root))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.root);
        c
    }

    /// The traps as they are now; compare with `traps_at_start`.
    pub fn traps_now(&self) -> Vec<String> {
        trap_snapshot(&self.root, &self.home())
    }
    pub fn traps_at_start(&self) -> &[String] {
        &self.traps
    }

    pub fn get(&self, names: &[&str]) -> Output {
        self.cmd().arg("get").args(names).output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Not while a test is already failing: a second panic would abort the run.
        let now = (!std::thread::panicking()).then(|| (self.traps_now(), logs_mentioning(&self.root, "trap-op")));
        let _ = std::fs::remove_dir_all(&self.root);
        if let Some((now, hits)) = now {
            assert_eq!(now, self.traps, "an old variable or an old default folder was used (plan T9)");
            assert!(hits.is_empty(), "an old internal variable was read: trap-op in {hits:?}");
        }
    }
}

/// Every access log under `root` (access.log and its rotation) that contains `needle`. A
/// plain read of an old name leaves nothing in a trap snapshot, but `_SECRETS_AUDIT_OP`,
/// if it were read, would put its value in a log line.
pub fn logs_mentioning(root: &Path, needle: &str) -> Vec<PathBuf> {
    fn walk(p: &Path, needle: &str, out: &mut Vec<PathBuf>) {
        let Ok(m) = std::fs::symlink_metadata(p) else { return };
        if m.is_dir() {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), needle, out);
            }
        } else if m.is_file()
            && p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("access.log"))
            && String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).contains(needle)
        {
            out.push(p.to_path_buf());
        }
    }
    let mut out = Vec::new();
    walk(root, needle, &mut out);
    out
}

/// Every name 0.x read, pointing at a trap under `root` (the folders made by
/// `make_traps`) or holding a value that would change the outcome if it were read.
/// SECRETS_AGENT is not here: 1.0.0 reads it on purpose, as an agent marker (plan D6).
pub fn old_names(root: &Path) -> Vec<(&'static str, PathBuf)> {
    let t = root.join("trap");
    vec![
        ("SECRETS_DIR", t.join("old-store")),
        ("AGE_KEY", t.join("old-key.txt")),
        ("SECRETS_STATE_DIR", t.join("old-state")),
        ("XDG_STATE_HOME", t.join("xdg-state")),
        ("SECRETS_BACKEND", t.join("not-a-backend")),
        ("SECRETS_KEYCHAIN", t.join("old.keychain-db")),
        ("SECRETS_ALLOW_KEYCHAIN", "1".into()),
        ("SECRETS_PASTEBOARD", t.join("pasteboard")),
        ("SECRETS_COPY_SECONDS", "1".into()),
        ("SECRETS_LOCK_WAIT", "1".into()),
        ("SECRETS_FAST_TRACE", "1".into()),
        ("SECRETS_FAST_FUZZ_ITERS", "1".into()),
        ("_SECRETS_AUDIT_OP", "trap-op".into()),
        ("_SECRETS_LOCK_HELD", "1".into()),
        ("_SECRETS_RUN_MASKED", "1".into()),
    ]
}

/// A made-up 0.x store, key and state at the three old default folders under `home`, and
/// at the trap folders under `root`. The key is a fresh one that protects nothing, and the
/// store holds one decoy secret encrypted to it. Returns the snapshot to compare against.
pub fn make_traps(root: &Path, home: &Path) -> Vec<String> {
    let (key, recipient) = fastsecrets::pq::generate_key();
    let recipient: age::pq::Recipient = recipient.parse().unwrap();
    let store = encrypt(&recipient, b"DECOY_FROM_0X=made-up decoy value\n");
    let t = root.join("trap");
    let stores = [home.join(".config/fastsecrets"), t.join("old-store")];
    let keys = [home.join(".config/age/key.txt"), t.join("old-key.txt")];
    let states = [home.join(".local/state/fastsecrets"), t.join("old-state"), t.join("xdg-state/fastsecrets")];
    for s in &stores {
        std::fs::create_dir_all(s.join("store")).unwrap();
        std::fs::create_dir_all(s.join("recipients")).unwrap();
        std::fs::write(s.join("store/all.env.age"), &store).unwrap();
        std::fs::write(s.join("recipients/all.txt"), format!("# decoy\n{recipient}\n")).unwrap();
    }
    for k in &keys {
        std::fs::create_dir_all(k.parent().unwrap()).unwrap();
        std::fs::write(k, format!("# decoy key, protects nothing\n{}", &*key)).unwrap();
    }
    for s in &states {
        std::fs::create_dir_all(s).unwrap();
        std::fs::write(s.join("access.log"), "2020-01-01T00:00:00Z\tget\tDECOY_FROM_0X\t-\t1:decoy\t/decoy\n").unwrap();
        std::fs::write(s.join("fast-index"), "fastsecrets-index 2\ndecoy\n").unwrap();
    }
    trap_snapshot(root, home)
}

/// Every trap folder and file: path, type, mode, size, modification time and, for a file,
/// its sha256. A folder's modification time changes when anything is added to it or
/// removed from it.
pub fn trap_snapshot(root: &Path, home: &Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;
    fn walk(p: &Path, out: &mut Vec<String>) {
        let Ok(m) = std::fs::symlink_metadata(p) else {
            out.push(format!("{} missing", p.display()));
            return;
        };
        let sum = if m.is_file() { fastsecrets::util::hex(&fastsecrets::util::sha256(&std::fs::read(p).unwrap())) } else { String::new() };
        out.push(format!("{} {:o} {} {}.{} {sum}", p.display(), m.mode(), m.len(), m.mtime(), m.mtime_nsec()));
        if m.is_dir() {
            let mut kids: Vec<PathBuf> = std::fs::read_dir(p).unwrap().map(|e| e.unwrap().path()).collect();
            kids.sort();
            for k in kids {
                walk(&k, out);
            }
        }
    }
    let mut out = Vec::new();
    for p in [root.join("trap"), home.join(".config"), home.join(".local")] {
        walk(&p, &mut out);
    }
    out
}

pub fn encrypt(to: &age::pq::Recipient, plain: &[u8]) -> Vec<u8> {
    let enc = age::Encryptor::with_recipients(std::iter::once(to as _)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    out
}

/// The write end of a pipe whose reader is gone: every write to it fails (EPIPE).
pub fn dead_pipe() -> std::process::Stdio {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut p = [0 as libc::c_int; 2];
    // SAFETY: p has room for the two descriptors; each is closed or owned exactly once.
    unsafe {
        assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
        libc::fcntl(p[1], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::close(p[0]);
        OwnedFd::from_raw_fd(p[1]).into()
    }
}

/// Exit code, or minus the signal number when a signal ended the process.
pub fn code_or_signal(o: &Output) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    o.status.code().unwrap_or_else(|| -o.status.signal().unwrap_or(999))
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

pub fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}

/// A committed file under tests/fixtures (written by stock Go age; test keys only).
pub fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The committed Go age 1.4.0 post-quantum file with its entries rebuilt by `f`. The MAC
/// no longer verifies, which does not matter: the policy is checked before any key is
/// tried. Each entry is its stanza line, then its body lines.
fn pq_with(f: impl Fn(&mut Vec<Vec<Vec<u8>>>)) -> Vec<u8> {
    let ct = fixture("pq-go-age-1.4.0.age");
    let end = ct.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
    let lines: Vec<&[u8]> = ct[..end - 1].split(|&b| b == b'\n').collect();
    let mut entries: Vec<Vec<Vec<u8>>> = Vec::new();
    for l in &lines[1..] {
        if l.starts_with(b"-> ") {
            entries.push(vec![l.to_vec()]);
        } else {
            entries.last_mut().unwrap().push(l.to_vec());
        }
    }
    f(&mut entries);
    let mut out = lines[0].to_vec();
    out.push(b'\n');
    for line in entries.concat() {
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    out.extend_from_slice(&ct[end..]);
    out
}

/// Every kind of store file the policy refuses (T3), with a piece of the reason the
/// reader must give: the committed classic files as they are, and the rest made by
/// editing the header lines of a valid post-quantum file.
pub fn bad_files() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let x25519_entry = {
        let ct = fixture("x25519-go-age-1.4.0.age");
        let lines: Vec<Vec<u8>> = ct.split(|&b| b == b'\n').map(|l| l.to_vec()).collect();
        vec![lines[1].clone(), lines[2].clone()]
    };
    let filler = |tag: &str| vec![format!("-> {tag}-grease").into_bytes(), Vec::new()];
    vec![
        ("classic X25519", fixture("x25519-go-age-1.4.0.age"), "entry type \"X25519\" is not an allowed post-quantum type"),
        ("classic chip", fixture("p256tagv2-go-age-1.4.0.age"), "entry type \"p256tagv2\" is not an allowed"),
        ("mixed classic and post-quantum", pq_with(|e| e.push(x25519_entry.clone())), "\"X25519\" is not an allowed"),
        (
            "unknown entry type",
            pq_with(|e| {
                let l = &mut e[0][0];
                *l = [&b"-> mlkem1024x448"[..], &l[b"-> mlkem768x25519".len()..]].concat();
            }),
            "\"mlkem1024x448\" is not an allowed",
        ),
        ("filler only", pq_with(|e| *e = vec![filler("a")]), "no post-quantum entry"),
        ("two fillers", pq_with(|e| e.extend([filler("a"), filler("b")])), "2 filler entries"),
        ("header over the limit", pq_with(|e| *e = vec![e[0].clone(); 43]), "over the limit of 65536"),
        (
            "passphrase file",
            // The stanza line of an scrypt entry with a made-up salt; the body is the old one.
            pq_with(|e| e[0][0] = b"-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10".to_vec()),
            "a passphrase file is not a store file",
        ),
        ("armored classic chip", fixture("p256tagv2-armored-go-age-1.4.0.age"), "\"p256tagv2\" is not an allowed"),
    ]
}

/// Runs `c` on a new pseudo-terminal (its standard input, output and error), as a person at
/// a terminal would: in a session of its own, with the terminal as its controlling one.
/// After each piece of output, `answer` gets everything printed so far (carriage returns
/// removed) with `false`, to watch it; Some(keys) is typed as it is (Ctrl-C is [3]). When
/// the output then stays quiet for 100 ms and, right-trimmed, ends with ':' (the convention
/// of tests/bash/pty.py), it gets `true` once for that prompt, and Some(text) is typed,
/// followed by Enter. Waits up to `limit` for the command to end, then kills it and fails.
/// Returns the exit code (minus the signal number) and the output.
///
/// The output may hold what was typed or shown; callers check it with `contains` and print
/// it only through `scrubbed`.
pub fn on_pty(
    c: &mut Command,
    limit: std::time::Duration,
    mut answer: impl FnMut(&[u8], bool) -> Option<Vec<u8>>,
) -> (i32, Vec<u8>) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    let (mut m, mut s) = (0 as libc::c_int, 0 as libc::c_int);
    // SAFETY: openpty fills two descriptors, each owned once below; fcntl on them.
    let (master, slave) = unsafe {
        assert_eq!(libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()), 0);
        // So no other test's child keeps the terminal open (its end would never be seen).
        libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC);
        (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s))
    };
    c.stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave.try_clone().unwrap());
    // SAFETY: setsid and ioctl are async-signal-safe.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = (0..100)
        .find_map(|_| match c.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10));
                None
            }
            r => Some(r.unwrap()),
        })
        .expect("the executable stayed busy");
    drop(slave);
    let fd = master.as_raw_fd();
    let mut out: Vec<u8> = Vec::new();
    let mut answered = 0usize;
    let started = std::time::Instant::now();
    let mut exited = None;
    loop {
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one pollfd.
        let ready = unsafe { libc::poll(&mut p, 1, 100) };
        if ready > 0 {
            let mut buf = [0u8; 4096];
            // SAFETY: a read into a local buffer.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                out.extend(buf[..n as usize].iter().filter(|&&b| b != b'\r'));
                if let Some(keys) = answer(&out, false) {
                    // SAFETY: a write of a local buffer to the terminal.
                    assert_eq!(unsafe { libc::write(fd, keys.as_ptr().cast(), keys.len()) }, keys.len() as isize);
                }
                continue;
            }
        } else if ready == 0 && exited.is_none() {
            // Quiet for a moment, so what the output ends with is what is on the screen: a
            // line printed in pieces ("fastsecrets recovery init:" then the rest) is never
            // taken for a prompt. Each prompt is offered once; only new text that is not
            // blank makes a new one.
            if out[answered..].iter().any(|b| !b.is_ascii_whitespace()) && out.trim_ascii_end().ends_with(b":") {
                if let Some(text) = answer(&out, true) {
                    let line = [text.as_slice(), b"\n"].concat();
                    // SAFETY: a write of a local buffer to the terminal.
                    assert_eq!(unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) }, line.len() as isize);
                }
                answered = out.len();
            }
        }
        if let Some(st) = exited {
            // Exited, and nothing more to read.
            let st: std::process::ExitStatus = st;
            return (st.code().unwrap_or_else(|| -st.signal().unwrap_or(999)), out);
        }
        exited = child.try_wait().unwrap();
        if exited.is_none() && started.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out after {limit:?}; the output, scrubbed of anything typed, follows the caller's check");
        }
    }
}

/// `out` as text with each of `secrets` replaced, for a failure message.
pub fn scrubbed(out: &[u8], secrets: &[&[u8]]) -> String {
    let mut t = out.to_vec();
    for s in secrets.iter().filter(|s| !s.is_empty()) {
        while let Some(i) = t.windows(s.len()).position(|w| w == *s) {
            t.splice(i..i + s.len(), b"<typed>".iter().copied());
        }
    }
    String::from_utf8_lossy(&t).into_owned()
}
