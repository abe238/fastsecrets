//! The system side of a chip read on a Mac: starting the helper (`_fastsecrets-chip`) and
//! the chip's P-256 step. The rules (what a fault means, the second try) are in
//! `chipread.rs`.
//!
//! The helper is started by its full path in this binary's own version folder (the same
//! function the hand-off uses), never through PATH, with no arguments, an environment of
//! exactly one variable (`__CF_USER_TEXT_ENCODING`), standard error on /dev/null, and no
//! descriptor but the three standard ones. It gets `TIME_LIMIT` from its start for the
//! whole answer and its exit; then it is killed and collected. No process is left behind.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Instant;

use crate::chip::CT_PQ;
use crate::chipread::{self, Backend, Fault, MadeKey, MlkemAnswer, Pending, Probe, TIME_LIMIT};
use crate::chipserve::Served;
use crate::chipserve_macos::ServedSys;
use crate::p256tag::Ecdh;
use crate::CF_ENCODING_AT_EXEC;
use zeroize::Zeroizing;

/// The pid of the helper while one runs, so the `--deadline-ms` watchdog can kill it
/// before it ends this process (`kill_running`). 0 when none runs.
static RUNNING: AtomicI32 = AtomicI32::new(0);

/// Kills a running helper. For the watchdog, just before `_exit`: the helper would
/// otherwise outlive this process for up to its own time limit.
///
/// Known limit: `run` and `Drop` clear the pid only after `waitpid` collected the helper,
/// so in the microseconds between the two the watchdog could signal a pid that was just
/// collected; that would harm another process only if the system reused the pid in that
/// window. The way out, not built: learn of the exit with `waitid(..., WNOWAIT)`, clear the
/// pid, then collect.
pub fn kill_running() {
    let pid = RUNNING.swap(0, Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: plain syscall on our own child.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
}

/// The real helper and chip.
pub struct System {
    /// Only an absolute path is ever tested or started (`Running::start`, `probe`). Empty
    /// when the version folder cannot be resolved: not installed.
    pub helper: PathBuf,
    /// The helper that stays running, for the reads whose state folder is known (`get`,
    /// `run`, `_decrypt`); used unless the user turned it off (`chip-helper off`).
    served: Option<ServedSys>,
}

impl System {
    /// Per-read only (`key new`'s self-test).
    pub fn new() -> System {
        System { helper: chipread::helper_path().unwrap_or_default(), served: None }
    }

    /// Served, unless `state_dir` holds the off marker: then per-read. `may_start`: this
    /// read may start a helper (native `get` and `run`); a hidden operation passes false and
    /// only uses one that is already running.
    pub fn with_state(state_dir: &Path, may_start: bool) -> System {
        let helper = chipread::helper_path().unwrap_or_default();
        System { served: Some(ServedSys::new(state_dir, helper.clone(), may_start)), helper }
    }
}

/// The caller's own `__CF_USER_TEXT_ENCODING` entry, or the default CoreFoundation would
/// set (se_macos.rs, the spike): the helper starts faster with it set. The whole
/// environment of every helper start, per-read and served.
pub(crate) fn cf_entry() -> CString {
    let own = CF_ENCODING_AT_EXEC.load(Ordering::Relaxed);
    if own.is_null() {
        // SAFETY: plain syscall.
        CString::new(format!("__CF_USER_TEXT_ENCODING=0x{:X}:0x0:0x0", unsafe { libc::getuid() })).expect("no NUL")
    } else {
        // SAFETY: a NUL-terminated string in the environment block from exec.
        unsafe { std::ffi::CStr::from_ptr(own) }.to_owned()
    }
}

impl Default for System {
    fn default() -> Self {
        System::new()
    }
}

/// A running helper: its pid, its two pipes, what of the request is still to be written.
struct Running {
    pid: libc::pid_t,
    stdin: libc::c_int,
    stdout: libc::c_int,
    request: Vec<u8>,
    written: usize,
    started: Instant,
    reaped: bool,
}

fn close(fd: &mut libc::c_int) {
    if *fd >= 0 {
        // SAFETY: a descriptor this struct owns, closed once.
        unsafe { libc::close(*fd) };
        *fd = -1;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        close(&mut self.stdin);
        close(&mut self.stdout);
        if !self.reaped {
            // SAFETY: our own child, not yet collected.
            unsafe {
                libc::kill(self.pid, libc::SIGKILL);
                let mut st = 0;
                while libc::waitpid(self.pid, &mut st, 0) < 0 && *libc::__error() == libc::EINTR {}
            }
            let _ = RUNNING.compare_exchange(self.pid, 0, Ordering::SeqCst, Ordering::SeqCst);
        }
    }
}

impl Running {
    /// Starts the helper and writes what of `request` fits now; the rest is written in
    /// `run`, under the same time limit.
    fn start(helper: &Path, request: Vec<u8>) -> Result<Running, Fault> {
        // A path that is not absolute would be resolved against the current folder: never
        // tested, never started.
        if !helper.is_absolute() || !helper.is_file() {
            return Err(Fault::NotInstalled);
        }
        let path = CString::new(helper.as_os_str().as_bytes()).map_err(|_| Fault::CannotStart)?;
        let cf = cf_entry();
        let argv = [path.as_ptr() as *mut libc::c_char, std::ptr::null_mut()];
        let envp = [cf.as_ptr() as *mut libc::c_char, std::ptr::null_mut()];
        // SAFETY: pipes, spawn attributes and file actions are set up and destroyed here;
        // every pointer passed lives until posix_spawn returns.
        unsafe {
            let mut p = [0; 2];
            if libc::pipe(p.as_mut_ptr()) != 0 {
                return Err(Fault::CannotStart);
            }
            let (mut in_r, mut in_w) = (p[0], p[1]);
            if libc::pipe(p.as_mut_ptr()) != 0 {
                close(&mut in_r);
                close(&mut in_w);
                return Err(Fault::CannotStart);
            }
            let (mut out_r, mut out_w) = (p[0], p[1]);
            // Our ends never reach any other child this process starts.
            for fd in [in_w, out_r] {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            // A helper that never reads must not block the write: it is waited for under
            // the time limit like the answer.
            libc::fcntl(in_w, libc::F_SETFL, libc::fcntl(in_w, libc::F_GETFL) | libc::O_NONBLOCK);
            let mut fa: libc::posix_spawn_file_actions_t = std::ptr::null_mut();
            let mut at: libc::posix_spawnattr_t = std::ptr::null_mut();
            let mut ok = libc::posix_spawn_file_actions_init(&mut fa) == 0;
            ok &= libc::posix_spawnattr_init(&mut at) == 0;
            if ok {
                ok &= libc::posix_spawn_file_actions_adddup2(&mut fa, in_r, 0) == 0;
                ok &= libc::posix_spawn_file_actions_adddup2(&mut fa, out_w, 1) == 0;
                ok &= libc::posix_spawn_file_actions_addopen(&mut fa, 2, c"/dev/null".as_ptr(), libc::O_WRONLY, 0) == 0;
                // Every descriptor but 0, 1 and 2 is closed in the child (macOS).
                ok &= libc::posix_spawnattr_setflags(
                    &mut at,
                    (libc::POSIX_SPAWN_CLOEXEC_DEFAULT | libc::POSIX_SPAWN_SETSIGDEF | libc::POSIX_SPAWN_SETSIGMASK) as _,
                ) == 0;
                // SIGPIPE at its default (the Rust runtime ignores it here), so a helper
                // whose output breaks ends; nothing else blocked.
                let mut def: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut def);
                libc::sigaddset(&mut def, libc::SIGPIPE);
                ok &= libc::posix_spawnattr_setsigdefault(&mut at, &def) == 0;
                let mut none: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut none);
                ok &= libc::posix_spawnattr_setsigmask(&mut at, &none) == 0;
            }
            let mut pid: libc::pid_t = 0;
            let spawned = ok
                && libc::posix_spawn(&mut pid, path.as_ptr(), &fa, &at, argv.as_ptr(), envp.as_ptr()) == 0;
            libc::posix_spawn_file_actions_destroy(&mut fa);
            libc::posix_spawnattr_destroy(&mut at);
            close(&mut in_r);
            close(&mut out_w);
            if !spawned {
                close(&mut in_w);
                close(&mut out_r);
                return Err(Fault::CannotStart);
            }
            RUNNING.store(pid, Ordering::SeqCst);
            let mut r = Running { pid, stdin: in_w, stdout: out_r, request, written: 0, started: Instant::now(), reaped: false };
            r.write_some();
            Ok(r)
        }
    }

    /// Writes what the pipe takes now; closes standard input once all is written (the
    /// helper reads to its end) or when the helper stopped reading.
    fn write_some(&mut self) {
        while self.stdin >= 0 && self.written < self.request.len() {
            let rest = &self.request[self.written..];
            // SAFETY: a valid buffer and our own descriptor.
            let n = unsafe { libc::write(self.stdin, rest.as_ptr().cast(), rest.len()) };
            if n > 0 {
                self.written += n as usize;
            } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            } else if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
                return;
            } else {
                // EPIPE or another error: the helper stopped reading; its answer decides.
                break;
            }
        }
        close(&mut self.stdin);
    }

    fn left_ms(&self) -> Option<libc::c_int> {
        let left = TIME_LIMIT.checked_sub(self.started.elapsed())?;
        Some(left.as_millis().clamp(1, 60_000) as libc::c_int)
    }

    /// The helper's whole output (at most `max` bytes, more is malformed) and its exit,
    /// within what is left of the time limit. The answer holds shared secrets: both the
    /// buffer and the output are zeroized on every path (`append_capped` never lets the
    /// output grow past its first size, so no copy is left behind).
    fn run(mut self, max: usize) -> Result<Zeroizing<Vec<u8>>, Fault> {
        let mut out = Zeroizing::new(Vec::with_capacity(max + 1));
        let mut buf = Zeroizing::new([0u8; 4096]);
        while self.stdout >= 0 {
            let ms = self.left_ms().ok_or(Fault::Timeout)?;
            let mut fds = [
                libc::pollfd { fd: self.stdout, events: libc::POLLIN, revents: 0 },
                libc::pollfd { fd: self.stdin, events: libc::POLLOUT, revents: 0 },
            ];
            let nfds = if self.stdin >= 0 { 2 } else { 1 };
            // SAFETY: a valid array of `nfds` pollfds.
            let r = unsafe { libc::poll(fds.as_mut_ptr(), nfds, ms) };
            if r < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(Fault::Malformed);
            }
            if nfds == 2 && fds[1].revents != 0 {
                self.write_some();
            }
            if fds[0].revents != 0 {
                // SAFETY: a valid buffer and our own descriptor.
                let n = unsafe { libc::read(self.stdout, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    if append_capped(&mut out, &buf[..n as usize], max) {
                        return Err(Fault::Malformed);
                    }
                } else if n == 0 {
                    close(&mut self.stdout);
                } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                    return Err(Fault::Malformed);
                }
            }
        }
        // Output closed: the exit, still under the time limit.
        loop {
            let mut st = 0;
            // SAFETY: our own child.
            let r = unsafe { libc::waitpid(self.pid, &mut st, libc::WNOHANG) };
            if r == self.pid {
                self.reaped = true;
                let _ = RUNNING.compare_exchange(self.pid, 0, Ordering::SeqCst, Ordering::SeqCst);
                if !(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0) {
                    return Err(Fault::ExitedWithError);
                }
                return Ok(out);
            }
            if r < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return Err(Fault::ExitedWithError);
            }
            self.left_ms().ok_or(Fault::Timeout)?;
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
}

/// Appends what of `chunk` still fits in `max + 1` bytes; true when `out` is then longer
/// than `max` (malformed). `out` is made with room for `max + 1` bytes, so it never grows:
/// a move to a larger buffer would leave the bytes read so far behind, not zeroized.
pub(crate) fn append_capped(out: &mut Vec<u8>, chunk: &[u8], max: usize) -> bool {
    let room = (max + 1).saturating_sub(out.len());
    out.extend_from_slice(&chunk[..chunk.len().min(room)]);
    out.len() > max
}

struct PendingMlkem {
    running: Running,
    count: usize,
}

impl Pending for PendingMlkem {
    fn finish(self: Box<Self>) -> Result<MlkemAnswer, Fault> {
        let max = chipread::mlkem_answer_len(self.count);
        let out = self.running.run(max)?;
        chipread::parse_mlkem_answer(&out, self.count)
    }
}

impl Backend for System {
    fn start(&self, mlkem_blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn Pending>, Fault> {
        crate::trace::mark("chip helper start");
        let running = Running::start(&self.helper, chipread::mlkem_request(mlkem_blob, cts))?;
        Ok(Box::new(PendingMlkem { running, count: cts.len() }))
    }

    fn p256(&self, blob: &[u8]) -> Result<Box<dyn Ecdh>, Fault> {
        load_p256(blob)
    }

    fn served(&self) -> Option<&dyn Served> {
        self.served.as_ref().filter(|s| s.on()).map(|s| s as &dyn Served)
    }
}

/// The P-256 half, from the chip. A build without the test feature refuses a software
/// test key (the x9.63 private form the test-keys helper makes: 97 bytes, 04 first) before
/// it reaches Security.framework.
#[cfg(not(feature = "insecure-test-keys-never-ship"))]
fn load_p256(blob: &[u8]) -> Result<Box<dyn Ecdh>, Fault> {
    if is_software_key(blob) {
        return Err(Fault::TestKey);
    }
    let k = crate::se_macos::SeKey::load(blob).map_err(chipread::p256_fault)?;
    Ok(Box::new(k))
}

/// The test-keys build: the P-256 half is a software key, loaded through the same
/// Security.framework calls with no chip token. Never in a packaged build.
#[cfg(feature = "insecure-test-keys-never-ship")]
fn load_p256(blob: &[u8]) -> Result<Box<dyn Ecdh>, Fault> {
    let k = crate::se_macos::SeKey::load_software_test_key(blob).map_err(chipread::p256_fault)?;
    Ok(Box::new(k))
}

pub fn is_software_key(blob: &[u8]) -> bool {
    blob.len() == 97 && blob[0] == 4
}

/// Can this Mac hold a post-quantum chip key (D19)? The four answers, or a failure (the
/// helper is there and does not start, exits with an error, answers something else, or
/// takes longer than the time limit). No second try: the caller asks again if it wants.
pub fn probe(helper: &Path) -> Result<Probe, Fault> {
    if !helper.is_absolute() || !helper.is_file() {
        return Ok(Probe::NotInstalled);
    }
    let out = Running::start(helper, chipread::probe_request())?.run(7)?;
    chipread::parse_probe_answer(&out)
}

/// Makes a key in this Mac's chip, access control "none" (`key new`, W4). No second try: an
/// answer lost after the chip made a key would make a second key, not repeat the first.
pub fn make_key(helper: &Path) -> Result<MadeKey, Fault> {
    let out = Running::start(helper, chipread::make_key_request())?.run(chipread::MAKE_KEY_ANSWER_MAX)?;
    chipread::parse_make_key_answer(&out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A helper path that is not absolute is never tested or started, even when a file is
    /// there relative to the current folder (the test's folder is the crate root, which
    /// holds `Cargo.toml`): not installed.
    #[test]
    fn a_relative_helper_path_is_not_installed() {
        let rel = Path::new("Cargo.toml");
        assert!(rel.is_file(), "the test needs a file at a relative path");
        let sys = System { helper: rel.to_path_buf(), served: None };
        assert_eq!(sys.start(&[0u8; 40], &[&[0u8; CT_PQ]]).err(), Some(Fault::NotInstalled));
        assert_eq!(probe(rel), Ok(Probe::NotInstalled));
        assert_eq!(make_key(rel).err(), Some(Fault::NotInstalled));
        assert_eq!(make_key(Path::new("")).err(), Some(Fault::NotInstalled));
        let none = System { helper: PathBuf::new(), served: None };
        assert_eq!(none.start(&[0u8; 40], &[&[0u8; CT_PQ]]).err(), Some(Fault::NotInstalled));
    }

    /// An answer longer than allowed never makes the answer buffer grow: a move to a larger
    /// buffer would leave the bytes read so far (shared secrets) behind, not zeroized.
    #[test]
    fn an_over_long_answer_never_grows_the_buffer() {
        let max = 100;
        let mut out = Vec::with_capacity(max + 1);
        let (at, cap) = (out.as_ptr(), out.capacity());
        assert!(!append_capped(&mut out, &[7u8; 60], max));
        assert!(append_capped(&mut out, &[7u8; 4096], max));
        assert_eq!(out.len(), max + 1);
        assert_eq!((out.as_ptr(), out.capacity()), (at, cap), "the buffer was moved or grew");
    }
}
