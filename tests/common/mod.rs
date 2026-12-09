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

/// A store driven through a prefix of its own, for the commands that run the helper
/// scripts from the binary's version folder (`recovery init`, `rekey`): tests/recovery.rs
/// and tests/rekey.rs. `use common::repo::*;` brings `T` and the helpers.
pub mod repo {
    use super::{old_names, Sandbox};
    use std::ffi::OsStr;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    pub fn stock_age() -> Option<PathBuf> {
        ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"].iter().map(PathBuf::from).find(|p| p.is_file())
    }

    /// Every stock age to run the stock steps with: the installed one, and the one in
    /// FASTSECRETS_TEST_STOCK_BIN when it is set (so one run on a Mac covers 1.3.2 and 1.4.0;
    /// CI's test job covers each version in a leg of its own).
    pub fn stock_ages() -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = stock_age().into_iter().collect();
        if let Some(d) = std::env::var_os("FASTSECRETS_TEST_STOCK_BIN") {
            let p = PathBuf::from(d).join("age");
            assert!(p.is_file(), "FASTSECRETS_TEST_STOCK_BIN has no age");
            v.push(p);
        }
        v
    }

    pub fn no_stock_age(test: &str) -> bool {
        if stock_age().is_some() {
            return false;
        }
        // CI's test job installs stock age on every leg, so there a missing one is a broken
        // job, never a skip that passes.
        assert!(std::env::var_os("CI").is_none(), "{test}: stock age not found at an explicit path, in CI");
        println!("!!! {test}: stock age not found at an explicit path: THIS TEST DID NOT RUN !!!");
        true
    }

    /// stock_ages() for the part of a test that compares with stock age on purpose. None
    /// there: the loud line (a failure when CI is set), and the rest of the test still runs.
    pub fn stock_ages_or_say(test: &str) -> Vec<PathBuf> {
        let v = stock_ages();
        if v.is_empty() {
            no_stock_age(test);
        }
        v
    }

    pub fn real_git() -> PathBuf {
        ["/usr/bin/git", "/bin/git"].iter().map(PathBuf::from).find(|p| p.is_file()).expect("git")
    }

    pub fn exec_file(p: &Path, body: &str) {
        std::fs::write(p, body).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    pub struct T {
        pub s: Sandbox,
        pub me: String,
    }

    /// Every test that made a T: no decoy was started. Not while a test is already failing:
    /// a second panic would abort the run. Runs before the sandbox is removed.
    impl Drop for T {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                let starts = self.decoy_starts();
                assert!(starts.is_empty(), "stock age was run: {starts}");
            }
        }
    }

    impl T {
        pub fn new(tag: &str) -> T {
            let s = Sandbox::new(&format!("repo-{tag}"));
            let root = s.root.clone();
            // The prefix: the binary and every helper script of this version.
            let lib = root.join("prefix/libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"));
            std::fs::create_dir_all(&lib).unwrap();
            std::fs::create_dir_all(root.join("prefix/bin")).unwrap();
            std::fs::copy(env!("CARGO_BIN_EXE_fastsecrets"), root.join("prefix/bin/fastsecrets")).unwrap();
            let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("libexec/fastsecrets");
            for e in std::fs::read_dir(&src).unwrap() {
                let e = e.unwrap();
                if e.file_type().unwrap().is_file() {
                    std::fs::copy(e.path(), lib.join(e.file_name())).unwrap();
                }
            }
            // Programs that must never reach this Mac's keychain, scheduler, clipboard, Time
            // Machine settings or FileVault.
            std::fs::create_dir_all(root.join("stubs")).unwrap();
            for c in ["security", "osascript", "launchctl", "crontab", "sudo", "pbcopy", "pbpaste", "tmutil", "fdesetup"] {
                exec_file(&root.join("stubs").join(c), "#!/bin/sh\nexit 1\n");
            }
            // Decoys named age, age-keygen and age-plugin-se, first on PATH: each start writes
            // a line to decoys/decoys.log and fails, and the drop of T fails the test if there
            // is one. No helper runs stock age (W5), and the helpers add Homebrew's folders at
            // the end of PATH, where an installed age may be.
            std::fs::create_dir_all(root.join("decoys")).unwrap();
            for c in ["age", "age-keygen", "age-plugin-se"] {
                exec_file(
                    &root.join("decoys").join(c),
                    &format!("#!/bin/sh\nprintf '%s\\n' \"${{0##*/}} $*\" >>'{}'\nexit 1\n", root.join("decoys/decoys.log").display()),
                );
            }
            // git, except that a pull first runs gate/on-pull when that is there, and waits
            // while gate/block exists, until gate/go appears (at most two minutes); each
            // waiting pull leaves gate/waiting.<pid>.
            std::fs::create_dir_all(root.join("gate")).unwrap();
            std::fs::create_dir_all(root.join("gitwrap")).unwrap();
            exec_file(
                &root.join("gitwrap/git"),
                &format!(
                    "#!/bin/sh\ng='{}'\nsub=\"$1\"; [ \"$1\" = -C ] && sub=\"$3\"\n\
                     if [ \"$sub\" = pull ] && [ -x \"$g/on-pull\" ]; then \"$g/on-pull\"; fi\n\
                     if [ \"$sub\" = pull ] && [ -e \"$g/block\" ]; then\n  : >\"$g/waiting.$$\"\n  i=0\n  \
                     while [ ! -e \"$g/go\" ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i+1)); done\nfi\nexec '{}' \"$@\"\n",
                    root.join("gate").display(),
                    real_git().display()
                ),
            );
            std::fs::write(
                s.home().join(".gitconfig"),
                "[user]\n\tname = Test\n\temail = test@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n",
            )
            .unwrap();
            // As `key new` writes it: `verify` refuses a key file others can read.
            std::fs::set_permissions(s.key(), std::fs::Permissions::from_mode(0o600)).unwrap();
            let me = s.recipient.to_string();
            let t = T { s, me };
            std::fs::create_dir_all(t.dir().join("recipients")).unwrap();
            std::fs::write(t.dir().join(".gitignore"), ".edit.lock\n").unwrap();
            t
        }

        /// The lines the decoys of `new` wrote, one per start.
        pub fn decoy_starts(&self) -> String {
            std::fs::read_to_string(self.s.root.join("decoys/decoys.log")).unwrap_or_default()
        }

        /// FASTSECRETS_DIR: the store's top (recipients/, store/, recovery.pub).
        pub fn dir(&self) -> PathBuf {
            self.s.home().join(".fastsecrets/store")
        }
        pub fn file(&self, name: &str) -> PathBuf {
            self.dir().join("store").join(name)
        }
        pub fn list(&self, scope: &str) -> PathBuf {
            self.dir().join("recipients").join(format!("{scope}.txt"))
        }
        pub fn gate(&self) -> PathBuf {
            self.s.root.join("gate")
        }

        pub fn cmd(&self, args: &[&str]) -> Command {
            let root = &self.s.root;
            let mut c = Command::new(root.join("prefix/bin/fastsecrets"));
            c.args(args)
                .env_clear()
                .env("HOME", self.s.home())
                .env("FASTSECRETS_DIR", self.dir())
                .env("FASTSECRETS_KEY", self.s.key())
                .env("FASTSECRETS_STATE_DIR", self.s.state())
                .envs(old_names(root))
                .env("FASTSECRETS_BACKEND", "age")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env(
                    "PATH",
                    format!(
                        "{}:{}:{}:/usr/bin:/bin",
                        root.join("decoys").display(),
                        root.join("stubs").display(),
                        root.join("gitwrap").display()
                    ),
                )
                .current_dir(root);
            c
        }

        /// Stock git on the store, as the test (not through the wrapper).
        pub fn git(&self, args: &[&str]) -> String {
            let o = Command::new(real_git())
                .arg("-C")
                .arg(self.dir())
                .args(args)
                .env_clear()
                .env("HOME", self.s.home())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }

        /// The store as it is, committed and pushed to a bare origin next to it.
        pub fn publish(&self) {
            self.git(&["init", "-q"]);
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", "test store"]);
            let origin = self.s.root.join("origin.git");
            // Its HEAD names main, the branch pushed below, whatever git's own default branch
            // is (master on the Linux runners): a clone then checks main out.
            let o = Command::new(real_git())
                .args(["init", "-q", "--bare", "--initial-branch=main"])
                .arg(&origin)
                .env_clear()
                .output()
                .unwrap();
            assert!(o.status.success());
            self.git(&["remote", "add", "origin", origin.to_str().unwrap()]);
            self.git(&["push", "-q", "-u", "origin", "main"]);
        }

        /// Another machine: a clone of the origin, changed by `change`, committed and pushed.
        pub fn push_from_clone(&self, tag: &str, change: impl FnOnce(&Path)) {
            let d = self.s.root.join(format!("clone-{tag}"));
            let run = |args: &[&OsStr]| {
                let o = Command::new(real_git())
                    .args(args)
                    .env_clear()
                    .env("HOME", self.s.home())
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("PATH", "/usr/bin:/bin")
                    .output()
                    .unwrap();
                assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
            };
            let o: &OsStr = "-C".as_ref();
            run(&["clone".as_ref(), "-q".as_ref(), self.s.root.join("origin.git").as_os_str(), d.as_os_str()]);
            change(&d);
            run(&[o, d.as_os_str(), "add".as_ref(), "-A".as_ref()]);
            run(&[o, d.as_os_str(), "commit".as_ref(), "-q".as_ref(), "-m".as_ref(), "another machine".as_ref()]);
            run(&[o, d.as_os_str(), "push".as_ref(), "-q".as_ref(), "origin".as_ref(), "main".as_ref()]);
        }

        pub fn origin_head(&self) -> String {
            self.origin_file_or_rev(&["rev-parse", "main"])
        }

        /// A file as the origin's main holds it ("" when it does not).
        pub fn origin_file(&self, path: &str) -> String {
            self.origin_file_or_rev(&["show", &format!("main:{path}")])
        }

        pub fn origin_file_or_rev(&self, args: &[&str]) -> String {
            let o = Command::new(real_git()).arg("-C").arg(self.s.root.join("origin.git")).args(args).env_clear().output().unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        }

        /// HEAD, the origin's main and the working tree: one string to compare before and
        /// after. The lists in name order.
        pub fn state(&self) -> String {
            let mut lists: Vec<(String, String)> = std::fs::read_dir(self.dir().join("recipients"))
                .unwrap()
                .map(|e| {
                    let p = e.unwrap().path();
                    (p.display().to_string(), String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned())
                })
                .collect();
            lists.sort();
            format!(
                "head {} origin {} status [{}] recovery.pub {} lists {:?}",
                self.git(&["rev-parse", "HEAD"]),
                self.origin_head(),
                self.git(&["status", "--porcelain"]),
                self.dir().join("recovery.pub").exists(),
                lists
            )
        }
    }

    /// A key file text and its recipient, made here.
    pub fn new_key() -> (String, String) {
        let (text, r) = fastsecrets::pq::generate_key();
        (text.to_string(), r)
    }

    /// A store file encrypted to every one of `to`.
    pub fn encrypt_to(to: &[&str], plain: &str) -> Vec<u8> {
        let rs: Vec<age::pq::Recipient> = to.iter().map(|r| r.parse().unwrap()).collect();
        let enc = age::Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient)).unwrap();
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out).unwrap();
        w.write_all(plain.as_bytes()).unwrap();
        w.finish().unwrap();
        out
    }

    /// Does the store file open with the key in `key_text`.
    pub fn opens_with(file: &Path, key_text: &str) -> bool {
        let k = fastsecrets::pq::parse_key_file(key_text.as_bytes()).unwrap();
        matches!(
            fastsecrets::pq::decrypt(&std::fs::read(file).unwrap(), &[k.identity() as &dyn age::Identity]),
            fastsecrets::pq::Opened::Plain(_)
        )
    }

    /// The store's files as they are: name and bytes, to compare before and after.
    pub fn store_files(t: &T) -> Vec<(String, Vec<u8>)> {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(t.dir().join("store"))
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap())
            })
            .collect();
        v.sort();
        v
    }
}
