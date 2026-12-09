#![allow(dead_code)]
//! The helper that stays running (W4c, plan 5.9, T24): what set B (chip_served.rs, the
//! test-keys helper) and set C (chip_real.rs, the real chip) share, so the cases both sets
//! run are the same code.
//!
//! How a test proves the served path served a read: the helper in the box's version folder
//! is a wrapper that logs each start with its mode (`serve` or `per-read`) and passes every
//! argument on to the real or test-keys helper, a copy named `_fastsecrets-chip` in the
//! box's `real/` folder. A served read is the right bytes and no new per-read start; the
//! same log counts the `serve` starts ("exactly one helper"). A check that failed quietly
//! (the folder, the path length) would show as a per-read start every time.
//!
//! Socket and process hygiene: the state folder is a fresh `mkdtemp` folder under /tmp
//! (`/tmp/fsc.XXXXXX`, short enough for `sun_path`), removed by the box's drop, which also
//! kills every helper whose command line still holds the box's `run` folder. `end` checks
//! that none is left and lists the `run` folder.
//!
//! Fast chip reads are on by default (no off marker), so a box starts with the off marker
//! (`ChipBox::new`, `turn_off`): a test turns them on when it means a helper to start.

use super::*;
use std::io::ErrorKind;
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Child;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Barrier};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// What `get CHIP_DUMMY` prints.
pub const VALUE: &[u8] = b"made-up-value-1";
/// The fixed words of `last-fallback` (`folder` is traced only, never written).
pub const WORDS: [&str; 9] =
    ["path too long", "stale", "refused while running", "peer", "slow", "declined", "garbage", "check failed", "p256"];

/// A fresh folder under /tmp with a short name, mode 0700.
pub fn mkdtemp_short() -> PathBuf {
    let mut t = *b"/tmp/fsc.XXXXXX\0";
    // SAFETY: a writable NUL-terminated template.
    let p = unsafe { libc::mkdtemp(t.as_mut_ptr().cast()) };
    assert!(!p.is_null(), "mkdtemp under /tmp failed");
    PathBuf::from(std::str::from_utf8(&t[..t.len() - 1]).unwrap())
}

/// Pids of `_fastsecrets-chip serve RUN` processes for this `run` folder (the logging
/// wrapper execs the helper, so one pid each).
pub fn pids_for(run: &Path) -> Vec<i32> {
    let pattern = format!("serve {}", run.display()).replace('.', "\\.");
    let o = Command::new("/usr/bin/pgrep").args(["-f", &pattern]).output().unwrap();
    s(&o.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// The command line of `pid`, or "" when there is none.
pub fn command_line(pid: i32) -> String {
    let o = Command::new("/bin/ps").args(["-o", "command=", "-p", &pid.to_string()]).output().unwrap();
    s(&o.stdout).trim().to_string()
}

/// The parent of `pid`.
pub fn parent_of(pid: i32) -> i32 {
    let o = Command::new("/bin/ps").args(["-o", "ppid=", "-p", &pid.to_string()]).output().unwrap();
    s(&o.stdout).trim().parse().unwrap_or(-1)
}

/// Kills every helper of this `run` folder, only a process whose command line still holds
/// the path, and waits (bounded) until none is left. Collects the ones that are children of
/// this test process.
pub fn kill_for(run: &Path) {
    let want = run.display().to_string();
    for _ in 0..3 {
        for pid in pids_for(run) {
            if command_line(pid).contains(&want) {
                // SAFETY: a process checked just above.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        for _ in 0..200 {
            let left = pids_for(run);
            for &pid in &left {
                let mut st = 0;
                // SAFETY: collects it only if it is our child; harmless otherwise.
                unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
            }
            if left.is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Waits (bounded) until `pid` is gone, collecting it if it is our child. True if it went.
pub fn wait_gone(pid: i32, within: Duration) -> bool {
    let t0 = Instant::now();
    while t0.elapsed() < within {
        let mut st = 0;
        // SAFETY: as in `kill_for`.
        unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) };
        if gone(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Names (never values) of the environment `pid` was started with, from `sysctl
/// KERN_PROCARGS2`: after the exec path, its padding and `argc` arguments, the strings up
/// to the first empty one (the system's own strings follow it).
pub fn env_names(pid: i32) -> Vec<String> {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut buf = vec![0u8; 512 * 1024];
    let mut len = buf.len();
    // SAFETY: a valid name and buffer.
    let r = unsafe { libc::sysctl(mib.as_mut_ptr(), 3, buf.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    assert_eq!(r, 0, "KERN_PROCARGS2 of the helper");
    let b = &buf[..len];
    let argc = i32::from_ne_bytes(b[..4].try_into().unwrap()) as usize;
    let mut i = 4;
    while i < b.len() && b[i] != 0 {
        i += 1;
    }
    while i < b.len() && b[i] == 0 {
        i += 1;
    }
    for _ in 0..argc {
        while i < b.len() && b[i] != 0 {
            i += 1;
        }
        i += 1;
    }
    let mut names = Vec::new();
    while i < b.len() && b[i] != 0 {
        let start = i;
        while i < b.len() && b[i] != 0 {
            i += 1;
        }
        let name = b[start..i].split(|&c| c == b'=').next().unwrap();
        names.push(s(name));
        i += 1;
    }
    names
}

/// No value, key or secret in what a command printed on standard error.
pub fn no_secret_in(what: &str, o: &Output) {
    let e = s(&o.stderr);
    for bad in ["made-up-value", "SECRET-KEY", "AGE-PLUGIN-"] {
        assert!(!e.contains(bad), "{what}: standard error holds a value or key text");
    }
}

/// One request on the socket, the whole answer (empty: declined). The answer of a kind 4
/// request holds shared secrets: the caller never prints it.
pub fn ask_socket(sock: &Path, req: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut c = UnixStream::connect(sock).expect("connect to the helper");
    c.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let _ = c.write_all(req);
    let _ = c.shutdown(Shutdown::Write);
    let mut out = Zeroizing::new(Vec::new());
    let _ = c.read_to_end(&mut out);
    out
}

/// A kind 4 request for `made` with `n` made-up ciphertexts (ML-KEM answers any of them).
pub fn mlkem_request(made: &Made, n: usize) -> Vec<u8> {
    let cts: Vec<[u8; 1088]> = (0..n)
        .map(|_| {
            let mut c = [0u8; 1088];
            fastsecrets::util::random_bytes(&mut c);
            c
        })
        .collect();
    let refs: Vec<&[u8; 1088]> = cts.iter().collect();
    fastsecrets::chipread::mlkem_request(&made.mlkem_blob, &refs)
}

/// True when `a` is a whole kind 4 answer for `made` and `n` ciphertexts (never printed).
pub fn is_answer(a: &[u8], made: &Made, n: usize, build: u8) -> bool {
    a.len() == 6 + 1184 + 32 * n && &a[..4] == b"FSC1" && a[4] == build && a[5] == 4 && a[6..1190] == made.mlkem_public[..]
}

/// The output of `c` (standard output and error piped) within `limit`, or None (then `c`
/// is killed; a process that still holds its pipes is the box's to kill).
pub fn output_within(mut c: Child, limit: Duration) -> Option<Output> {
    let reader = |mut r: Box<dyn Read + Send>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = r.read_to_end(&mut v);
            let _ = tx.send(v);
        });
        rx
    };
    let out = reader(Box::new(c.stdout.take().unwrap()));
    let err = reader(Box::new(c.stderr.take().unwrap()));
    let t0 = Instant::now();
    let status = loop {
        if let Some(st) = c.try_wait().unwrap() {
            break st;
        }
        if t0.elapsed() > limit {
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let left = limit.saturating_sub(t0.elapsed()) + Duration::from_millis(100);
    let stdout = out.recv_timeout(left).ok()?;
    let stderr = err.recv_timeout(Duration::from_millis(500)).ok()?;
    Some(Output { status, stdout, stderr })
}

/// Counts helpers of a `run` folder every 10 ms in a thread: the most seen at once.
pub struct Sampler {
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<usize>,
}

impl Sampler {
    pub fn start(run: &Path) -> Sampler {
        let stop = Arc::new(AtomicBool::new(false));
        let (s2, run) = (stop.clone(), run.to_path_buf());
        let handle = std::thread::spawn(move || {
            let mut most = 0;
            // Bounded: 60 seconds at most.
            for _ in 0..6000 {
                most = most.max(pids_for(&run).len());
                if s2.load(Ordering::SeqCst) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            most
        });
        Sampler { stop, handle }
    }
    pub fn stop(self) -> usize {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.join().unwrap()
    }
}

/// The lock held by the test, as a live helper holds it.
pub struct HeldLock(std::fs::File);

impl ChipBox {
    /// A box whose state folder is a fresh short folder under /tmp, with the off marker.
    pub fn new_served(tag: &str) -> ChipBox {
        let mut b = ChipBox::new(tag);
        let tmp = mkdtemp_short();
        b.served = Some((tmp.clone(), tmp));
        b.turn_off();
        b
    }

    /// As a new user's Mac: a state folder not made yet (`state` in a fresh short folder
    /// under /tmp) and no off marker, so fast chip reads are on, the default.
    pub fn new_served_fresh(tag: &str) -> ChipBox {
        let mut b = ChipBox::new(tag);
        let tmp = mkdtemp_short();
        b.served = Some((tmp.clone(), tmp.join("state")));
        assert!(!b.state().exists());
        b
    }

    /// A box whose socket path is exactly `len` bytes long.
    pub fn new_served_with_socket_len(tag: &str, len: usize) -> ChipBox {
        let mut b = ChipBox::new(tag);
        let tmp = mkdtemp_short();
        let tail = format!("/run/chip-{VERSION}.sock").len();
        let base = tmp.as_os_str().len() + 1;
        assert!(len > base + tail, "a socket path of {len} bytes cannot be made here");
        let state = tmp.join("p".repeat(len - base - tail));
        std::fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        b.served = Some((tmp, state));
        assert_eq!(b.sock().as_os_str().len(), len);
        b.turn_off();
        b
    }

    pub fn run_dir(&self) -> PathBuf {
        self.state().join("run")
    }
    pub fn sock(&self) -> PathBuf {
        self.run_dir().join(format!("chip-{VERSION}.sock"))
    }
    pub fn lock_file(&self) -> PathBuf {
        self.run_dir().join(format!("chip-{VERSION}.lock"))
    }
    /// The off marker `chip-helper off` makes.
    pub fn marker(&self) -> PathBuf {
        self.state().join("chip-helper.off")
    }
    /// No off marker: fast chip reads on, the default.
    pub fn turn_on(&self) {
        let _ = std::fs::remove_file(self.marker());
        let _ = std::fs::remove_dir(self.marker());
        assert!(std::fs::symlink_metadata(self.marker()).is_err(), "the off marker is still there");
    }
    /// The off marker, a regular file, in the state folder (made 0700 if missing).
    pub fn turn_off(&self) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.state()).unwrap();
        std::fs::write(self.marker(), b"").unwrap();
    }
    /// `run`, 0700, as the binary makes it.
    pub fn make_run_dir(&self) {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.run_dir()).unwrap();
    }

    /// The copy of the real or test-keys helper the wrapper starts.
    pub fn real_copy(&self) -> PathBuf {
        self.root.join("real/_fastsecrets-chip")
    }

    /// The logging wrapper at the helper's path: one line per start, `serve` or `per-read`,
    /// then the copy with every argument. Builtins and absolute paths only: a helper's
    /// environment holds no PATH.
    pub fn install_serving(&self, real: &Path) {
        std::fs::create_dir_all(self.root.join("real")).unwrap();
        let _ = std::fs::remove_file(self.real_copy());
        std::fs::copy(real, self.real_copy()).unwrap();
        let script = format!(
            "#!/bin/bash\nif [ \"$1\" = serve ]; then echo serve >> '{log}'; else echo per-read >> '{log}'; fi\nexec '{copy}' \"$@\"\n",
            log = self.log().display(),
            copy = self.real_copy().display()
        );
        let p = self.helper_path();
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, script).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The helper itself at the helper's path, no wrapper (bash would add variables to the
    /// environment the start test reads). No start is logged.
    pub fn install_direct(&self, real: &Path) {
        let p = self.helper_path();
        let _ = std::fs::remove_file(&p);
        std::fs::copy(real, &p).unwrap();
    }

    fn starts_of(&self, mode: &str) -> usize {
        std::fs::read_to_string(self.log()).unwrap_or_default().lines().filter(|l| *l == mode).count()
    }
    /// Helper starts so far, once the count has held still for 250 ms (bounded, 3 s): a
    /// detached start is logged after the command that made it has returned, so a count
    /// read at once can miss it.
    pub fn serve_starts(&self) -> usize {
        let (mut last, mut still) = (self.starts_of("serve"), Instant::now());
        let t0 = Instant::now();
        while still.elapsed() < Duration::from_millis(250) && t0.elapsed() < Duration::from_secs(3) {
            std::thread::sleep(Duration::from_millis(25));
            let now = self.starts_of("serve");
            if now != last {
                (last, still) = (now, Instant::now());
            }
        }
        last
    }
    pub fn per_read_starts(&self) -> usize {
        self.starts_of("per-read")
    }

    pub fn helper_pids(&self) -> Vec<i32> {
        pids_for(&self.run_dir())
    }
    pub fn kill_helpers(&self) {
        kill_for(&self.run_dir());
    }

    /// The socket file's device and inode.
    pub fn sock_id(&self) -> Option<(u64, u64)> {
        std::fs::symlink_metadata(self.sock()).ok().map(|m| (m.dev(), m.ino()))
    }

    /// Waits (bounded, 5 s) until a helper is alive and has handled a whole (empty, so
    /// declined) request. A probe that only connected would leave a queued connection the
    /// helper handles later, after the test may have removed the socket.
    pub fn wait_serving(&self) -> bool {
        for _ in 0..500 {
            let is_sock = std::fs::symlink_metadata(self.sock()).is_ok_and(|m| m.file_type().is_socket());
            if is_sock && !self.helper_pids().is_empty() {
                if let Ok(mut c) = UnixStream::connect(self.sock()) {
                    let _ = c.set_read_timeout(Some(Duration::from_secs(4)));
                    let _ = c.shutdown(Shutdown::Write);
                    let mut out = Vec::new();
                    if c.read_to_end(&mut out).is_ok() && out.is_empty() {
                        return true;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    /// No helper and no socket: the next read is a first read.
    pub fn no_helper(&self) {
        self.kill_helpers();
        let _ = std::fs::remove_file(self.sock());
    }

    /// `_fastsecrets-chip serve RUN EXTRA...` started by the test itself (the only way a
    /// test-only argument reaches a helper: the binary never passes one). It opens its own
    /// lock. Waits until it serves.
    pub fn start_test_helper(&self, extra: &[&str]) -> Child {
        self.make_run_dir();
        let mut c = Command::new(self.real_copy())
            .arg("serve")
            .arg(self.run_dir())
            .args(extra)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        if !self.wait_serving() {
            let _ = c.kill();
            let _ = c.wait();
            panic!("the helper started by the test does not serve ({extra:?})");
        }
        c
    }

    /// The lock taken by the test with `LOCK_EX | LOCK_NB`; None when a helper holds it.
    pub fn take_lock(&self) -> Option<HeldLock> {
        self.make_run_dir();
        let f = std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).open(self.lock_file()).unwrap();
        // SAFETY: our own descriptor.
        let r = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX | libc::LOCK_NB) };
        (r == 0).then_some(HeldLock(f))
    }

    /// The word in `last-fallback`, checked to be one fixed line: a fixed word and the time.
    pub fn fallback(&self) -> Option<String> {
        let t = std::fs::read(self.run_dir().join("last-fallback")).ok()?;
        let t = String::from_utf8(t).expect("last-fallback is not text");
        let line = t.strip_suffix('\n').expect("last-fallback is not one line");
        assert!(!line.contains('\n'), "last-fallback holds more than one line");
        let (word, secs) = line.rsplit_once(' ').expect("last-fallback: a word and a time");
        assert!(!secs.is_empty() && secs.bytes().all(|c| c.is_ascii_digit()), "last-fallback: the time");
        assert!(WORDS.contains(&word), "last-fallback holds a word that is not a fixed one");
        Some(word.to_string())
    }
    pub fn clear_fallback(&self) {
        let _ = std::fs::remove_file(self.run_dir().join("last-fallback"));
    }

    /// `get CHIP_DUMMY`: the right bytes, exit 0, nothing secret on standard error.
    pub fn get_ok(&self, key: &str) -> Output {
        self.get_ok_with(&["get", "CHIP_DUMMY"], key)
    }
    pub fn get_ok_with(&self, args: &[&str], key: &str) -> Output {
        let (o, _) = self.run(args, key);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", s(&o.stderr));
        assert!(o.stdout == VALUE, "{args:?}: other bytes");
        no_secret_in("get", &o);
        o
    }

    /// The end of every served test: its helpers killed and none left; the `run` folder
    /// holds nothing but the socket, the lock and the fallback file; the lock file nothing
    /// but a start time; the fallback file one fixed line.
    pub fn end(&self) {
        self.kill_helpers();
        assert!(self.helper_pids().is_empty(), "a helper of this test was left running");
        let allowed = [format!("chip-{VERSION}.sock"), format!("chip-{VERSION}.lock"), "last-fallback".to_string()];
        if let Ok(rd) = std::fs::read_dir(self.run_dir()) {
            for e in rd {
                let n = e.unwrap().file_name().to_string_lossy().into_owned();
                assert!(allowed.contains(&n), "the run folder holds {n:?}");
            }
        }
        if let Ok(t) = std::fs::read(self.lock_file()) {
            assert!(t.iter().all(|&c| c.is_ascii_digit() || c == b'\n'), "the lock file holds more than a start time");
        }
        let _ = self.fallback();
    }
}

// ---- the cases set B and set C both run ----------------------------------------------

/// T24 "on": the first chip read starts exactly one helper and reads per-read; then every
/// command gives the same bytes, exit code and standard error as with the option off (warm
/// and cold, `get`, `run`, `_decrypt`), and each is served at least once in 10 tries.
pub fn same_bytes_on_and_off(b: &ChipBox, key: &str) {
    b.no_helper();
    let f = b.store().join("a.env.age");
    let f = f.to_str().unwrap();
    let cmds: Vec<(&str, Vec<&str>, bool)> = vec![
        ("get cold", vec!["get", "CHIP_DUMMY"], true),
        ("get warm", vec!["get", "CHIP_DUMMY"], false),
        ("get two", vec!["get", "CHIP_DUMMY", "OTHER_DUMMY"], false),
        ("run", vec!["run", "CHIP_DUMMY", "--", "/usr/bin/printenv", "CHIP_DUMMY"], false),
        ("_decrypt", vec!["_decrypt", f], false),
    ];
    b.turn_off();
    let mut off = Vec::new();
    for (what, args, cold) in &cmds {
        if *cold {
            let _ = std::fs::remove_file(b.index());
        }
        let before = b.per_read_starts();
        let (o, _) = b.run(args, key);
        assert_eq!(o.status.code(), Some(0), "{what} off: {}", s(&o.stderr));
        assert_eq!(b.per_read_starts(), before + 1, "{what} off: one per-read start");
        no_secret_in(what, &o);
        off.push((o.status.code(), o.stdout, o.stderr));
    }
    assert_eq!(b.serve_starts(), 0, "off: a helper was started");
    assert!(!b.run_dir().exists(), "off: the run folder was made");

    b.turn_on();
    let serve0 = b.serve_starts();
    let before = b.per_read_starts();
    b.get_ok(key);
    assert_eq!(b.per_read_starts(), before + 1, "the first read is per-read");
    assert!(b.wait_serving(), "the first read started no helper that serves");
    assert_eq!(b.serve_starts(), serve0 + 1, "the first read: exactly one helper");
    for ((what, args, cold), want) in cmds.iter().zip(&off) {
        let mut served = false;
        for _ in 0..10 {
            if *cold {
                let _ = std::fs::remove_file(b.index());
            }
            let before = b.per_read_starts();
            let (o, _) = b.run(args, key);
            assert!((o.status.code(), &o.stdout, &o.stderr) == (want.0, &want.1, &want.2), "{what} on: not as with the option off");
            if b.per_read_starts() == before {
                served = true;
                break;
            }
        }
        assert!(served, "{what}: not served once in 10 tries");
    }
    assert_eq!(b.serve_starts(), serve0 + 1, "one helper all along");
}

/// T24: 20 first reads at the same moment start exactly one helper (the start log over the
/// whole run, and a sampler that never sees two), and all 20 are right.
pub fn twenty_first_reads(b: &ChipBox, key: &str) {
    b.turn_on();
    b.no_helper();
    let serve0 = b.serve_starts();
    let sampler = Sampler::start(&b.run_dir());
    let barrier = Barrier::new(20);
    let outs: Vec<Output> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..20)
            .map(|_| {
                sc.spawn(|| {
                    barrier.wait();
                    b.run(&["get", "CHIP_DUMMY"], key).0
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (i, o) in outs.iter().enumerate() {
        assert_eq!(o.status.code(), Some(0), "read {i}: {}", s(&o.stderr));
        assert!(o.stdout == VALUE, "read {i}: other bytes");
        no_secret_in("get", o);
    }
    assert!(b.wait_serving(), "no helper serves after 20 first reads");
    let most = sampler.stop();
    assert_eq!(b.serve_starts(), serve0 + 1, "20 first reads: helper starts");
    assert!(most <= 1, "{most} helpers at once");
    assert_eq!(b.helper_pids().len(), 1);
}

/// T24: 50 reads at the same moment on a warm helper: all right, the same helper and socket
/// afterwards (some may fall back when the one helper is busy: right all the same).
pub fn fifty_warm_reads(b: &ChipBox, key: &str) {
    b.turn_on();
    if b.helper_pids().is_empty() {
        b.get_ok(key);
    }
    assert!(b.wait_serving());
    let (pids, id, serve0) = (b.helper_pids(), b.sock_id(), b.serve_starts());
    let barrier = Barrier::new(50);
    let outs: Vec<Output> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..50)
            .map(|_| {
                sc.spawn(|| {
                    barrier.wait();
                    b.run(&["get", "CHIP_DUMMY"], key).0
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for (i, o) in outs.iter().enumerate() {
        assert_eq!(o.status.code(), Some(0), "read {i}: {}", s(&o.stderr));
        assert!(o.stdout == VALUE, "read {i}: other bytes");
    }
    assert_eq!(b.helper_pids(), pids, "50 reads: another helper");
    assert_eq!(b.sock_id(), id, "50 reads: another socket");
    assert_eq!(b.serve_starts(), serve0);
}

/// T24: signal 9 leaves no lock behind (the socket stays: nobody removed it), and the next
/// read removes that stale socket and starts a fresh helper.
pub fn kill_9_then_fresh(b: &ChipBox, key: &str) {
    b.turn_on();
    if b.helper_pids().is_empty() {
        b.get_ok(key);
    }
    assert!(b.wait_serving());
    let pid = b.helper_pids()[0];
    let old = b.sock_id();
    // SAFETY: the helper of this box (its command line holds the run folder).
    assert!(command_line(pid).contains(&b.run_dir().display().to_string()));
    unsafe { libc::kill(pid, libc::SIGKILL) };
    assert!(wait_gone(pid, Duration::from_secs(3)), "signal 9 did not end the helper");
    assert!(b.take_lock().is_some(), "signal 9 left the lock held");
    assert!(b.sock_id().is_some(), "the socket of a killed helper is still there");
    b.clear_fallback();
    let serve0 = b.serve_starts();
    b.get_ok(key);
    assert_eq!(b.fallback().as_deref(), Some("stale"));
    assert!(b.wait_serving(), "no helper serves after the stale socket");
    assert_eq!(b.serve_starts(), serve0 + 1, "the read after signal 9 started a fresh helper");
    assert!(b.helper_pids() != vec![pid] && b.sock_id() != old, "the same helper or socket");
}

/// T24: a helper whose socket file was removed exits within `within` (its own check), a
/// read meanwhile starts no second one (the lock is held), the next read after the exit
/// starts a fresh one, and at no moment do two run. The helper's check can fall between
/// the removal and the read's look at the lock (a few ms of its 10 s): then a start is
/// right, and the case is run again (3 tries).
pub fn removed_socket_ends_the_helper(b: &ChipBox, key: &str, within: Duration) {
    b.turn_on();
    let sampler = Sampler::start(&b.run_dir());
    let mut judged = None;
    for _ in 0..3 {
        if b.helper_pids().is_empty() {
            b.get_ok(key);
        }
        assert!(b.wait_serving());
        let pid = b.helper_pids()[0];
        let serve0 = b.serve_starts();
        let t0 = Instant::now();
        std::fs::remove_file(b.sock()).unwrap();
        b.get_ok(key);
        if gone(pid) {
            println!("the helper's own check came before the read; again");
            b.kill_helpers();
            let _ = std::fs::remove_file(b.sock());
            continue;
        }
        assert_eq!(b.serve_starts(), serve0, "a read while the old helper lives started a second one");
        assert!(wait_gone(pid, within + Duration::from_secs(1)), "the helper did not exit after its socket was removed");
        judged = Some((t0.elapsed(), serve0));
        break;
    }
    let (took, serve0) = judged.expect("the helper's check came before the read 3 times");
    assert!(took <= within, "the helper took {took:?} to exit");
    b.get_ok(key);
    assert!(b.wait_serving(), "no helper serves after the exit");
    assert_eq!(b.serve_starts(), serve0 + 1, "the read after the exit started no fresh helper");
    let most = sampler.stop();
    assert!(most <= 1, "{most} helpers at once");
    println!("the helper exited {took:?} after its socket was removed");
}

/// T24: on SIGTERM the helper removes its socket and exits.
pub fn sigterm_removes_the_socket(b: &ChipBox, key: &str) {
    b.turn_on();
    if b.helper_pids().is_empty() {
        b.get_ok(key);
    }
    assert!(b.wait_serving());
    let pid = b.helper_pids()[0];
    assert!(command_line(pid).contains(&b.run_dir().display().to_string()));
    // SAFETY: the helper of this box.
    unsafe { libc::kill(pid, libc::SIGTERM) };
    assert!(wait_gone(pid, Duration::from_secs(3)), "SIGTERM did not end the helper");
    assert!(b.sock_id().is_none(), "SIGTERM left the socket");
}

/// T24 "the start": with no helper, `v="$(fastsecrets get NAME)"` returns in under 2
/// seconds while the helper it started stays alive (it holds no pipe of the command).
pub fn command_substitution_returns(b: &ChipBox, key: &str) {
    b.turn_on();
    b.no_helper();
    let mut c = b.command(Path::new("/bin/bash"));
    c.args(["-c", "v=\"$(\"$0\" get CHIP_DUMMY)\"; printf %s \"$v\""]).arg(b.root.join("bin/fastsecrets"));
    let mut c = c.spawn().unwrap();
    let t0 = Instant::now();
    c.stdin.take().unwrap().write_all(key.as_bytes()).unwrap();
    // Bounded: a helper that kept the substitution's pipe would hold it for 10 minutes.
    let o = output_within(c, Duration::from_secs(5)).expect("v=$(get) did not return within 5 seconds");
    let took = t0.elapsed();
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(o.stdout == VALUE, "v=$(get): other bytes");
    assert!(took < Duration::from_secs(2), "v=$(get) took {took:?}");
    assert!(b.wait_serving(), "the helper that read started is not alive");
    println!("v=$(get) with a helper start took {took:?}");
}

/// T24 "the start": a helper started from inside `fastsecrets run` (no masking: `run`
/// becomes the command) has no variable in its environment but `__CF_USER_TEXT_ENCODING`
/// (read with `sysctl KERN_PROCARGS2`) and is no child of the command. The helper sits at
/// the helper's path itself here (a bash wrapper would add variables), so no start is
/// logged; the wrapper is put back at the end.
pub fn started_from_run(b: &ChipBox, key: &str, real: &Path) {
    b.turn_on();
    b.no_helper();
    b.install_direct(real);
    let mut c = b.command(&b.root.join("bin/fastsecrets"));
    c.args(["run", "CHIP_DUMMY", "--", "/bin/sh", "-c", "echo $$; exec /bin/sleep 5"]);
    let mut c = c.spawn().unwrap();
    c.stdin.take().unwrap().write_all(key.as_bytes()).unwrap();
    let mut first = String::new();
    {
        use std::io::BufRead;
        let mut out = std::io::BufReader::new(c.stdout.take().unwrap());
        out.read_line(&mut first).unwrap();
    }
    let command: i32 = first.trim().parse().expect("the command's pid");
    assert!(b.wait_serving(), "run started no helper that serves");
    let pid = b.helper_pids()[0];
    let parent = parent_of(pid);
    let children = s(&Command::new("/usr/bin/pgrep").args(["-P", &command.to_string()]).output().unwrap().stdout);
    let env = env_names(pid);
    let _ = c.kill();
    let _ = c.wait();
    assert!(parent != command, "the helper is a child of the command");
    assert!(children.trim().is_empty(), "the command has a child: {children}");
    assert_eq!(env, vec!["__CF_USER_TEXT_ENCODING".to_string()], "the helper's environment (names)");
    println!("the helper started inside run: parent {parent}, environment {env:?}");
    b.kill_helpers();
    b.install_serving(real);
}

/// Set C: the chip build refuses every extra serve argument, at once, before any lock or
/// socket (`helper` is the chip build).
pub fn chip_build_refuses_extra_serve_arguments(helper: &Path) {
    let tmp = mkdtemp_short();
    let rows: [&[&str]; 9] = [
        &["--idle-ms", "5"],
        &["--delay-ms", "5"],
        &["--garbage", "bytes"],
        &["--hang"],
        &["--request-limit-ms", "5"],
        &["--check-ms", "5"],
        &["--peer-uid", "5"],
        &["extra"],
        &[""],
    ];
    let mut bad = Vec::new();
    for (i, extra) in rows.into_iter().enumerate() {
        // A fresh folder per row: what a row leaves is that row's.
        let run = tmp.join(i.to_string()).join("run");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&run).unwrap();
        let mut c = Command::new(helper)
            .arg("serve")
            .arg(&run)
            .args(extra)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let t0 = Instant::now();
        let st = loop {
            if let Some(st) = c.try_wait().unwrap() {
                break Some(st);
            }
            if t0.elapsed() > Duration::from_secs(3) {
                let _ = c.kill();
                let _ = c.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let left: Vec<_> = std::fs::read_dir(&run).unwrap().map(|e| e.unwrap().file_name()).collect();
        if !st.is_some_and(|st| !st.success()) || !left.is_empty() {
            bad.push(format!("{extra:?}: exit {st:?}, left {left:?}"));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(bad.is_empty(), "the chip build took a test-only serve argument: {bad:?}");
}

/// For set B: a socket file nobody listens on (bound, then the listener closed).
pub fn dead_socket(path: &Path) {
    let l = UnixListener::bind(path).unwrap();
    drop(l);
    assert!(std::fs::symlink_metadata(path).unwrap().file_type().is_socket());
}

/// For set B: a live listener at `path` that never accepts; `queued` says whether a
/// connection came.
pub struct FakeListener(UnixListener);

impl FakeListener {
    pub fn bind(path: &Path) -> FakeListener {
        let l = UnixListener::bind(path).unwrap();
        l.set_nonblocking(true).unwrap();
        FakeListener(l)
    }
    pub fn queued(&self) -> bool {
        match self.0.accept() {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::WouldBlock => false,
            Err(e) => panic!("accept: {e}"),
        }
    }
}

/// Set C (T24): `chip-helper status` and `off` against the chip build of the helper, with
/// the key the test already made (no further chip key). A read starts a helper; `status`
/// says it answers (5 tries: a busy machine can make it slow to close); `off` ends it with
/// the exit request, makes the off marker, and removes the socket, the lock file and `run`.
pub fn status_and_off(b: &ChipBox, key: &str) {
    b.turn_on();
    b.get_ok(key);
    assert!(b.wait_serving(), "no helper serves after a read");
    let pid = b.helper_pids()[0];
    let mut last = String::new();
    let answered = (0..5).any(|_| {
        // `status` reads the key: with no chip key, fast chip reads do not apply.
        let (o, _) = b.run(&["chip-helper", "status"], key);
        assert_eq!(o.status.code(), Some(0), "status: {}", s(&o.stderr));
        last = s(&o.stdout);
        last.lines().any(|l| l == "It answers.")
    });
    assert!(answered, "status never said the chip build answers: {last}");
    let (o, took) = b.run(&["chip-helper", "off"], "");
    assert_eq!(o.status.code(), Some(0), "off: {}", s(&o.stderr));
    assert_eq!(s(&o.stdout), "Fast chip reads are off: each chip read starts its own helper again.\n", "off took {took:?}");
    assert!(wait_gone(pid, Duration::from_secs(2)), "the chip build outlived off by 2 seconds");
    assert!(b.marker().is_file(), "off made no off marker");
    for p in [b.sock(), b.lock_file(), b.run_dir()] {
        assert!(std::fs::symlink_metadata(&p).is_err(), "off left {}", p.display());
    }
    println!("chip-helper status and off with the chip build: it answered, off took {took:?} and ended it");
}
