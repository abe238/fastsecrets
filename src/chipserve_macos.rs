//! The system side of the helper that stays running, on a Mac (plan 5.9): the gate, the
//! `run` folder, the lock, the detached start, the client socket, and the fallback file.
//! What a read does with each outcome is in `chipread::ChipIdentity`; the checks as plain
//! functions are in `chipserve.rs`.
//!
//! Everything works by path after an `lstat` check of `run` (macOS has no `connectat` or
//! `bindat`, and the private per-thread working-folder calls are not used): a folder
//! swapped between the check and the use needs a process running as the same user, which
//! 5.9 already trusts with the store, the key file and the helper itself.

use std::cell::OnceCell;
use std::ffi::CString;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

use zeroize::Zeroizing;

use crate::chip::CT_PQ;
use crate::chip_macos::{append_capped, cf_entry};
use crate::chipread::{self, MlkemAnswer};
use crate::chipserve::{self, Reason, Served, ServedConn};
use crate::trace;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub(crate) fn euid() -> u32 {
    // SAFETY: plain syscall.
    unsafe { libc::geteuid() }
}

/// The served side of `chip_macos::System` for one state folder.
pub struct ServedSys {
    state: PathBuf,
    /// The per-read helper's path: the same program, started with `serve`.
    helper: PathBuf,
    /// This read may start a helper (`chipserve::may_start`: native `get` and `run`, never
    /// as root). Without it a read uses a helper only when `run` passes its check and a
    /// socket is there: it never makes the state folder or `run`, never opens the lock file,
    /// never removes a socket, never starts a helper and writes no `last-fallback`.
    may_start: bool,
    on: OnceCell<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunState {
    Missing,
    Bad,
    Ok,
}

/// `lstat` of `run` and the check: a link is not a folder.
fn run_state(run: &Path) -> RunState {
    match std::fs::symlink_metadata(run) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RunState::Missing,
        Err(_) => RunState::Bad,
        Ok(m) if chipserve::run_folder_ok(m.file_type().is_dir(), m.uid(), euid(), m.mode()) => RunState::Ok,
        Ok(_) => RunState::Bad,
    }
}

enum Lock {
    /// No helper of this version is alive: start one with this, or drop it.
    Taken(OwnedFd),
    /// A helper is alive (or starting).
    Held,
    Failed,
}

/// Straight to `LOCK_EX | LOCK_NB`, never a shared probe first: twenty readers holding
/// shared locks at once would each see "alive" and none would start a helper.
fn take_lock(run: &Path) -> Lock {
    let Ok(path) = CString::new(run.join(chipserve::lock_name()).as_os_str().as_bytes()) else { return Lock::Failed };
    // SAFETY: a valid C string; the descriptor is owned at once.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Lock::Failed;
    }
    // SAFETY: a descriptor just opened, owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: plain syscalls on our own descriptor.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstat(fd.as_raw_fd(), &mut st) != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Lock::Failed;
        }
        if libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 {
            return Lock::Taken(fd);
        }
    }
    if errno() == libc::EWOULDBLOCK {
        Lock::Held
    } else {
        Lock::Failed
    }
}

/// Removes the socket only when its device and inode are still those recorded before the
/// connect, so a fresh socket of a successor helper is never removed. (Between the `lstat`
/// and the `unlink` only a process of the same user could swap it: trusted, as above.)
fn remove_if_same(sock: &Path, id: (u64, u64)) {
    if std::fs::symlink_metadata(sock).is_ok_and(|m| (m.dev(), m.ino()) == id) {
        let _ = std::fs::remove_file(sock);
        trace::mark("served: socket removed");
    }
}

fn sockaddr(path: &Path) -> Option<libc::sockaddr_un> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: a plain C struct, all zero is valid.
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if !chipserve::fits_sun_path(bytes) || bytes.len() >= a.sun_path.len() {
        return None;
    }
    a.sun_len = std::mem::size_of::<libc::sockaddr_un>() as u8;
    a.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (d, s) in a.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    Some(a)
}

pub(crate) enum Connect {
    /// The socket file went away between the `lstat` and the `connect`.
    Missing,
    /// Refused, or any other connect error: the lock decides (the refused rows).
    Refused,
    /// No socket could be made: off for this read.
    Failed,
}

/// A nonblocking connect by path. The descriptor is close-on-exec from the start, so a
/// command `run` starts never inherits it.
pub(crate) fn connect_path(sock: &Path, deadline: Instant) -> Result<OwnedFd, Connect> {
    let addr = sockaddr(sock).ok_or(Connect::Failed)?;
    // SAFETY: plain syscalls; the descriptor is owned at once.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(Connect::Failed);
        }
        let fd = OwnedFd::from_raw_fd(fd);
        let raw = fd.as_raw_fd();
        libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
        libc::fcntl(raw, libc::F_SETFL, libc::fcntl(raw, libc::F_GETFL) | libc::O_NONBLOCK);
        let one: libc::c_int = 1;
        libc::setsockopt(raw, libc::SOL_SOCKET, libc::SO_NOSIGPIPE, (&one as *const libc::c_int).cast(), 4);
        let r = libc::connect(
            raw,
            (&addr as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
        );
        if r == 0 {
            return Ok(fd);
        }
        match errno() {
            libc::ENOENT => Err(Connect::Missing),
            // A local socket on macOS answers at once (probe 1); this is the general case,
            // waited for within the budget.
            libc::EINPROGRESS => {
                let ms = left_ms(deadline).ok_or(Connect::Refused)?;
                let mut p = libc::pollfd { fd: raw, events: libc::POLLOUT, revents: 0 };
                if libc::poll(&mut p, 1, ms) != 1 {
                    return Err(Connect::Refused);
                }
                let mut err: libc::c_int = 0;
                let mut len = 4 as libc::socklen_t;
                if libc::getsockopt(raw, libc::SOL_SOCKET, libc::SO_ERROR, (&mut err as *mut libc::c_int).cast(), &mut len) != 0
                    || err != 0
                {
                    return Err(Connect::Refused);
                }
                Ok(fd)
            }
            _ => Err(Connect::Refused),
        }
    }
}

/// Milliseconds to `deadline` for `poll`, at least 1; None when it has passed.
pub(crate) fn left_ms(deadline: Instant) -> Option<libc::c_int> {
    let left = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
    Some(left.as_micros().div_ceil(1000).clamp(1, 60_000) as libc::c_int)
}

impl ServedSys {
    /// `may_start`: the read asks to be one that may start a helper (`chipserve::may_start`
    /// adds the root rule).
    pub fn new(state: &Path, helper: PathBuf, may_start: bool) -> ServedSys {
        ServedSys { state: state.to_path_buf(), helper, may_start: chipserve::may_start(may_start, euid()), on: OnceCell::new() }
    }

    /// The gate (`chipserve::marker`), looked at once per process and only by a chip read
    /// that would start a helper: on unless something is at the off marker's path or its
    /// `lstat` fails.
    pub fn on(&self) -> bool {
        *self.on.get_or_init(|| chipserve::marker(&self.state).on())
    }

    fn run(&self) -> PathBuf {
        self.state.join(chipserve::RUN_DIR)
    }

    /// The gate again, fresh (never the cached `on`), with the lock taken and before a
    /// helper starts. `off` makes the marker before it probes the lock, and this read took
    /// the lock before this `lstat`: so either this read sees the marker and starts nothing,
    /// or `off` finds the lock held, then stops that helper within its 2 seconds or says one
    /// is still running. Without it, a read
    /// that read the gate before `off` made the marker could start a helper after `off`
    /// reported success. The cost is one more `lstat`, only on a path that is about to start
    /// a helper: an accepted departure from "a read with `run` present gains no system call".
    fn still_on(&self) -> bool {
        if chipserve::marker(&self.state).on() {
            return true;
        }
        trace::mark("served: the off marker appeared before the start, so nothing starts");
        false
    }

    /// The start rows: with the lock taken, start a helper (unless the gate now reads off);
    /// held, one is alive or starting. Either way this read goes per-read at once: it never
    /// waits for a helper to come up. A read that may not start one opens no lock.
    fn start_if_free(&self, run: &Path) {
        if !self.may_start {
            trace::mark("served: no socket, and this read may not start a helper");
            return;
        }
        match take_lock(run) {
            Lock::Taken(lock) if !self.still_on() => drop(lock),
            Lock::Taken(lock) => self.start(run, lock),
            Lock::Held => trace::mark("served: no socket, a helper is starting"),
            Lock::Failed => trace::mark("served: the lock failed"),
        }
    }

    /// Starts `_fastsecrets-chip serve RUN`, fully detached (plan 5.9, plan review finding
    /// 2), with `lock` as its descriptor 3, held from before the start for the helper's
    /// whole life. This process is multithreaded here (the deadline watchdog,
    /// Security.framework's threads), so between `fork` and `execve` only async-signal-safe
    /// calls run, on data made before the first `fork`. The served helper's pid is never
    /// known here, so never in `chip_macos::RUNNING`: the watchdog must not kill it.
    fn start(&self, run: &Path, lock: OwnedFd) {
        // Only an absolute path to a file is ever started, as for the per-read helper.
        if !self.helper.is_absolute() || !self.helper.is_file() {
            trace::mark("served: no helper to start");
            return;
        }
        let (Ok(path), Ok(run_c)) =
            (CString::new(self.helper.as_os_str().as_bytes()), CString::new(run.as_os_str().as_bytes()))
        else {
            return;
        };
        let cf = cf_entry();
        let argv = [path.as_ptr(), c"serve".as_ptr(), run_c.as_ptr(), std::ptr::null()];
        let envp = [cf.as_ptr(), std::ptr::null()];
        let lock_fd = lock.as_raw_fd();
        // SAFETY: plain syscalls. The child and the grandchild call only async-signal-safe
        // functions on the data above, and leave by `execve` or `_exit`.
        unsafe {
            let max_fd = libc::getdtablesize();
            let mut none: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut none);
            let mut dfl: libc::sigaction = std::mem::zeroed();
            dfl.sa_sigaction = libc::SIG_DFL;
            libc::sigemptyset(&mut dfl.sa_mask);
            let pid = libc::fork();
            if pid < 0 {
                trace::mark("served: fork failed");
                return;
            }
            if pid == 0 {
                detached_child(&argv, &envp, lock_fd, max_fd, &none, &dfl);
            }
            // The child exits right after its own fork: collect it before going on, so
            // `run` without masking never execs a command that has a child of ours.
            let mut st = 0;
            while libc::waitpid(pid, &mut st, 0) < 0 && errno() == libc::EINTR {}
        }
        // Our copy of the lock (close-on-exec anyway). Closed, never unlocked: the lock
        // belongs to the open file the helper holds on its descriptor 3.
        drop(lock);
        trace::mark("served: helper started");
    }
}

/// The child and grandchild of `start`. Async-signal-safe calls only.
unsafe fn detached_child(
    argv: &[*const libc::c_char; 4],
    envp: &[*const libc::c_char; 2],
    lock_fd: libc::c_int,
    max_fd: libc::c_int,
    none: &libc::sigset_t,
    dfl: &libc::sigaction,
) -> ! {
    // SAFETY: as in `start`.
    unsafe {
        // A session of its own, then a second fork: the helper is no session leader, has no
        // terminal, and is no child of the command.
        libc::setsid();
        if libc::fork() != 0 {
            libc::_exit(0);
        }
        libc::sigprocmask(libc::SIG_SETMASK, none, std::ptr::null_mut());
        // A caller started under `nohup` passes these ignored; the helper relies on them.
        for sig in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGPIPE] {
            libc::sigaction(sig, dfl, std::ptr::null_mut());
        }
        // The lock on descriptor 3. `dup2` onto itself is a no-op that keeps close-on-exec,
        // so when it already is 3 the flag is cleared instead.
        if lock_fd == 3 {
            if libc::fcntl(3, libc::F_SETFD, 0) != 0 {
                libc::_exit(127);
            }
        } else if libc::dup2(lock_fd, 3) != 3 {
            libc::_exit(127);
        }
        let nul = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
        if nul < 0 {
            libc::_exit(127);
        }
        for fd in 0..3 {
            libc::dup2(nul, fd);
        }
        if nul > 3 {
            libc::close(nul);
        }
        // macOS has no `closefrom`: a loop to the bound read before the first fork.
        let mut fd = 4;
        while fd < max_fd {
            libc::close(fd);
            fd += 1;
        }
        libc::chdir(c"/".as_ptr());
        libc::execve(argv[0], argv.as_ptr(), envp.as_ptr());
        libc::_exit(127);
    }
}

impl Served for ServedSys {
    fn connect(&self, mlkem_blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn ServedConn>, Option<Reason>> {
        let t0 = Instant::now();
        let Some(budget) = chipserve::budget(crate::deadline().map(|d| d.saturating_duration_since(t0))) else {
            trace::mark("served: not tried, too close to the deadline");
            return Err(None);
        };
        let deadline = t0 + budget;
        // The helper computes nothing from a relative path, and neither does this side.
        if !self.state.is_absolute() {
            return Err(Some(Reason::Folder));
        }
        let run = self.run();
        let sock = run.join(chipserve::socket_name());
        if !chipserve::fits_sun_path(sock.as_os_str().as_bytes()) {
            return Err(Some(Reason::PathTooLong));
        }
        match run_state(&run) {
            RunState::Bad => return Err(Some(Reason::Folder)),
            RunState::Missing => {
                if !self.may_start {
                    trace::mark("served: no run folder, and this read may not start a helper");
                    return Err(None);
                }
                // The normal first read. The state folder (as `chip-helper off` makes it: an
                // existing folder, or a link to one, is used as it is) and `run` are made only
                // here, about to start a helper; a read with `run` there makes neither.
                if !crate::audit::ensure_dir(&self.state) {
                    trace::mark("served: cannot make the state folder");
                    return Err(None);
                }
                let made = std::fs::DirBuilder::new().mode(0o700).create(&run);
                if made.is_err_and(|e| e.kind() != std::io::ErrorKind::AlreadyExists) {
                    trace::mark("served: cannot make the run folder");
                    return Err(None);
                }
                if run_state(&run) != RunState::Ok {
                    return Err(Some(Reason::Folder));
                }
                self.start_if_free(&run);
                return Err(None);
            }
            RunState::Ok => {}
        }
        let meta = match std::fs::symlink_metadata(&sock) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.start_if_free(&run);
                return Err(None);
            }
            Err(_) => return Err(Some(Reason::Folder)),
        };
        let id = (meta.dev(), meta.ino());
        // Anything but a socket there (a link included, which is never followed) is treated
        // as a refused connection: the lock decides.
        let connected = if meta.file_type().is_socket() { connect_path(&sock, deadline) } else { Err(Connect::Refused) };
        let fd = match connected {
            Ok(fd) => fd,
            Err(Connect::Missing) => {
                self.start_if_free(&run);
                return Err(None);
            }
            Err(Connect::Failed) => return Err(None),
            // Which refused row this is needs the lock, which a read that may not start a
            // helper never opens: the socket is left alone.
            Err(Connect::Refused) if !self.may_start => {
                trace::mark("served: refused, and this read may not start a helper");
                return Err(None);
            }
            Err(Connect::Refused) => {
                return match take_lock(&run) {
                    // `off` is under way: its own steps remove the socket.
                    Lock::Taken(lock) if !self.still_on() => {
                        drop(lock);
                        Err(None)
                    }
                    Lock::Taken(lock) => {
                        remove_if_same(&sock, id);
                        self.start(&run, lock);
                        Err(Some(Reason::Stale))
                    }
                    // Departs from plan 5.9 step 4 (remove the socket on a refused
                    // connection) on purpose: the lock shows the helper is alive (between
                    // its bind and its listen, or its backlog full), and removing its socket
                    // would push every waiting read onto the slow path.
                    Lock::Held => Err(Some(Reason::RefusedWhileRunning)),
                    Lock::Failed => {
                        trace::mark("served: refused, and the lock failed");
                        Err(None)
                    }
                };
            }
        };
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: our own connected socket.
        let peer = unsafe { libc::getpeereid(fd.as_raw_fd(), &mut uid, &mut gid) };
        // A failed `getpeereid` is a failed check, as another user is.
        if peer != 0 || !chipserve::peer_is_us(uid, euid()) {
            drop(fd);
            if self.may_start {
                remove_if_same(&sock, id);
            }
            return Err(Some(Reason::Peer));
        }
        trace::mark("served: connected");
        let mut conn = Conn {
            fd,
            sock,
            id,
            may_remove: self.may_start,
            request: chipread::mlkem_request(mlkem_blob, cts),
            written: 0,
            writing: true,
            deadline,
            count: cts.len(),
        };
        conn.write_some();
        Ok(Box::new(conn))
    }

    fn record(&self, why: Reason) {
        trace::mark_with("served: fallback", format_args!("{}", why.word()));
        // The reason file lives in `run`; when that folder failed the check, the trace is
        // the only place for it. `run` is never made just for this file. A read that may not
        // start a helper (a hidden operation) writes no file at all.
        if !self.may_start || why == Reason::Folder || !self.state.is_absolute() || run_state(&self.run()) != RunState::Ok {
            return;
        }
        write_last_fallback(&self.run().join(chipserve::LAST_FALLBACK), why);
    }
}

/// One line, the reason word and the time in seconds. Best effort: a failure never fails a
/// read. A FIFO or anything else that is not a regular file is skipped, never waited on.
/// Written under `LOCK_EX | LOCK_NB` on the file, skipped when another read holds it: two
/// reads that truncate and write at once could leave the end of a longer line after a
/// shorter one.
fn write_last_fallback(path: &Path, why: Reason) {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path);
    let Ok(mut f) = f else { return };
    if !f.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return;
    }
    // SAFETY: our own descriptor; the lock drops when `f` closes.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return;
    }
    let _ = f.set_len(0);
    let _ = f.write_all(format!("{} {}\n", why.word(), crate::util::now_secs()).as_bytes());
}

/// A connection with its request on the way.
struct Conn {
    fd: OwnedFd,
    sock: PathBuf,
    /// The socket file's device and inode before the connect.
    id: (u64, u64),
    /// False for a read that may not start a helper: it never removes a socket.
    may_remove: bool,
    request: Vec<u8>,
    written: usize,
    writing: bool,
    deadline: Instant,
    count: usize,
}

impl Conn {
    /// Writes what the socket takes now (the largest request is larger than its send
    /// buffer); half-closes once all is written, so the helper reads to its end.
    fn write_some(&mut self) {
        let raw = self.fd.as_raw_fd();
        while self.writing && self.written < self.request.len() {
            let rest = &self.request[self.written..];
            // SAFETY: a valid buffer and our own descriptor.
            let n = unsafe { libc::write(raw, rest.as_ptr().cast(), rest.len()) };
            if n > 0 {
                self.written += n as usize;
            } else if n < 0 && errno() == libc::EINTR {
                continue;
            } else if n < 0 && errno() == libc::EAGAIN {
                return;
            } else {
                // The helper closed: its answer (none) decides.
                self.writing = false;
                return;
            }
        }
        if self.writing {
            // SAFETY: our own socket.
            unsafe { libc::shutdown(raw, libc::SHUT_WR) };
            self.writing = false;
        }
    }
}

impl ServedConn for Conn {
    fn finish(&mut self) -> Result<MlkemAnswer, Reason> {
        let max = chipread::mlkem_answer_len(self.count);
        // Holds shared secrets: zeroized on every path, and never grows (`append_capped`).
        let mut out = Zeroizing::new(Vec::with_capacity(max + 1));
        let mut buf = Zeroizing::new([0u8; 4096]);
        let raw = self.fd.as_raw_fd();
        loop {
            self.write_some();
            // Every byte already in the socket before the clock is judged: a helper that
            // answered during the P-256 step is never counted slow.
            let mut eof = false;
            loop {
                // SAFETY: a valid buffer and our own descriptor.
                let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    if append_capped(&mut out, &buf[..n as usize], max) {
                        return Err(Reason::Garbage);
                    }
                    continue;
                }
                if n == 0 {
                    eof = true;
                    break;
                }
                match errno() {
                    libc::EINTR => continue,
                    libc::EAGAIN => break,
                    // A reset with nothing read: closed with no answer.
                    _ if out.is_empty() => return Err(Reason::Declined),
                    _ => return Err(Reason::Garbage),
                }
            }
            if eof {
                break;
            }
            let ms = left_ms(self.deadline).ok_or(Reason::Slow)?;
            let events = libc::POLLIN | if self.writing { libc::POLLOUT } else { 0 };
            let mut p = libc::pollfd { fd: raw, events, revents: 0 };
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut p, 1, ms) } < 0 && errno() != libc::EINTR {
                return Err(Reason::Slow);
            }
        }
        if out.is_empty() {
            return Err(Reason::Declined);
        }
        trace::mark("served: answer read");
        chipread::parse_mlkem_answer(&out, self.count).map_err(|_| Reason::Garbage)
    }

    fn remove_socket(&self) {
        if self.may_remove {
            remove_if_same(&self.sock, self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn sun_path_is_what_the_system_says() {
        // SAFETY: a plain C struct.
        let a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        assert_eq!(a.sun_path.len(), chipserve::SUN_PATH);
        assert!(sockaddr(Path::new(&"a".repeat(103))).is_some());
        assert!(sockaddr(Path::new(&"a".repeat(104))).is_none());
    }

    /// The `run` folder check on real folders: a link to a good folder, group or other
    /// bits, a file, missing.
    #[test]
    fn run_folder_states() {
        use std::os::unix::fs::PermissionsExt;
        let d = TempDir::new("served-run");
        let good = d.path().join("good");
        std::fs::DirBuilder::new().mode(0o700).create(&good).unwrap();
        assert_eq!(run_state(&good), RunState::Ok);
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert_eq!(run_state(&link), RunState::Bad, "a link is not the folder");
        let open = d.path().join("open");
        std::fs::DirBuilder::new().mode(0o700).create(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(run_state(&open), RunState::Bad, "group bits");
        let file = d.path().join("file");
        std::fs::write(&file, b"").unwrap();
        assert_eq!(run_state(&file), RunState::Bad);
        assert_eq!(run_state(&d.path().join("missing")), RunState::Missing);
    }

    /// `LOCK_EX | LOCK_NB` on an open file that another open of it holds: held. Free again
    /// once that one is closed. A lock path that is not a regular file fails.
    #[test]
    fn the_lock_is_taken_once() {
        let d = TempDir::new("served-lock");
        let Lock::Taken(first) = take_lock(d.path()) else { panic!("the first lock") };
        assert!(matches!(take_lock(d.path()), Lock::Held));
        drop(first);
        assert!(matches!(take_lock(d.path()), Lock::Taken(_)));
        let other = TempDir::new("served-lock-link");
        std::os::unix::fs::symlink("/dev/null", other.path().join(chipserve::lock_name())).unwrap();
        assert!(matches!(take_lock(other.path()), Lock::Failed), "a link is never followed");
    }

    /// The fallback file: one line with a fixed word; a FIFO in its place is skipped at
    /// once, never waited on.
    ///
    /// Other tests in this process start child processes. A child forked while a descriptor
    /// of the file is open shares its lock until the child's exec closes it, so a write right
    /// after a lock is let go can still find it held for a moment and skip, by design.
    /// `write_until` tries again for up to two seconds before it counts a skip as a fault.
    #[test]
    fn the_fallback_file() {
        fn write_until(p: &Path, why: Reason) {
            let want = format!("{} ", why.word());
            for _ in 0..100 {
                write_last_fallback(p, why);
                if std::fs::read_to_string(p).is_ok_and(|t| t.starts_with(&want)) {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            panic!("the fallback file never took {want:?}");
        }
        let d = TempDir::new("served-fallback");
        let p = d.path().join(chipserve::LAST_FALLBACK);
        write_until(&p, Reason::Slow);
        write_until(&p, Reason::PathTooLong);
        let text = std::fs::read_to_string(&p).unwrap();
        let (word, secs) = text.trim_end().rsplit_once(' ').unwrap();
        assert_eq!(word, "path too long");
        assert!(secs.parse::<i64>().is_ok() && text.ends_with('\n') && text.lines().count() == 1);
        // Another read holds the file: this one skips, the line stays whole.
        let held = std::fs::File::open(&p).unwrap();
        // SAFETY: our own descriptor.
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        write_last_fallback(&p, Reason::Slow);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "written while another read held it");
        drop(held);
        write_until(&p, Reason::Slow);
        let fifo = d.path().join("fifo");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: a valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let t = Instant::now();
        write_last_fallback(&fifo, Reason::Slow);
        assert!(t.elapsed().as_secs() < 2);
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    }

    /// The socket is removed only while it is still the file connected to.
    #[test]
    fn only_the_same_socket_file_is_removed() {
        let d = TempDir::new("served-remove");
        let p = d.path().join("s");
        std::fs::write(&p, b"").unwrap();
        let m = std::fs::symlink_metadata(&p).unwrap();
        let id = (m.dev(), m.ino());
        // The old file moves away and stays (so its inode is not reused); a successor's
        // file takes the path.
        std::fs::rename(&p, d.path().join("old")).unwrap();
        std::fs::write(&p, b"").unwrap();
        remove_if_same(&p, id);
        assert!(p.exists(), "a successor's socket was removed");
        let m = std::fs::symlink_metadata(&p).unwrap();
        remove_if_same(&p, (m.dev(), m.ino()));
        assert!(!p.exists());
    }

    /// On without the off marker; the marker, or a folder or a link in its place, turns it
    /// off (`chipserve::the_gate_fails_toward_off` has every case).
    #[test]
    fn the_gate() {
        let d = TempDir::new("served-gate");
        let helper = PathBuf::from("/nonexistent/_fastsecrets-chip");
        let m = d.path().join(chipserve::OFF_MARKER);
        assert!(ServedSys::new(d.path(), helper.clone(), true).on(), "no marker");
        assert!(ServedSys::new(&d.path().join("missing"), helper.clone(), false).on(), "no state folder");
        std::fs::write(&m, b"").unwrap();
        assert!(!ServedSys::new(d.path(), helper.clone(), true).on(), "the marker");
        std::fs::remove_file(&m).unwrap();
        std::fs::create_dir(&m).unwrap();
        assert!(!ServedSys::new(d.path(), helper.clone(), true).on(), "a folder");
        std::fs::remove_dir(&m).unwrap();
        std::os::unix::fs::symlink(d.path().join("nothing"), &m).unwrap();
        assert!(!ServedSys::new(d.path(), helper, true).on(), "a link");
    }

    /// A short folder under /tmp, so the socket path fits `sun_path` whatever $TMPDIR is.
    struct Short(PathBuf);

    impl Short {
        fn new() -> Short {
            let mut t = *b"/tmp/fsu.XXXXXX\0";
            // SAFETY: a writable NUL-terminated template.
            assert!(!unsafe { libc::mkdtemp(t.as_mut_ptr().cast()) }.is_null(), "mkdtemp under /tmp");
            Short(PathBuf::from(std::str::from_utf8(&t[..t.len() - 1]).unwrap()))
        }
    }

    impl Drop for Short {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A read that may not start a helper (a hidden operation) makes and removes nothing: no
    /// state folder, no `run`, no lock file, no `last-fallback`; a socket that refuses and a
    /// file in the socket's place both stay. A read that may start one, on the same missing
    /// state folder, makes the folder, `run` and the lock (its helper path does not exist, so
    /// nothing starts).
    #[test]
    fn a_read_that_may_not_start_makes_nothing() {
        let d = Short::new();
        let helper = PathBuf::from("/nonexistent/_fastsecrets-chip");
        let state = d.0.join("state");
        let s = ServedSys::new(&state, helper.clone(), false);
        let run = s.run();
        let sock = run.join(chipserve::socket_name());
        let lock = run.join(chipserve::lock_name());
        assert!(matches!(s.connect(&[], &[]), Err(None)));
        assert!(!state.exists(), "the state folder was made");
        std::fs::create_dir(&state).unwrap();
        assert!(matches!(s.connect(&[], &[]), Err(None)));
        assert!(!run.exists(), "run was made");
        std::fs::DirBuilder::new().mode(0o700).create(&run).unwrap();
        assert!(matches!(s.connect(&[], &[]), Err(None)), "no socket");
        // A socket nobody listens on any more: refused.
        drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
        assert!(matches!(s.connect(&[], &[]), Err(None)), "refused");
        assert!(std::fs::symlink_metadata(&sock).unwrap().file_type().is_socket(), "the socket was removed");
        std::fs::remove_file(&sock).unwrap();
        std::fs::write(&sock, b"").unwrap();
        assert!(matches!(s.connect(&[], &[]), Err(None)), "a file in the socket's place");
        assert!(sock.is_file(), "the file was removed");
        s.record(Reason::Stale);
        assert!(!lock.exists(), "the lock file was opened");
        assert!(!run.join(chipserve::LAST_FALLBACK).exists(), "last-fallback was written");
        assert_eq!(std::fs::read_dir(&run).unwrap().count(), 1, "only the file stays in run");

        let state2 = d.0.join("state2");
        let s2 = ServedSys::new(&state2, helper, true);
        assert!(matches!(s2.connect(&[], &[]), Err(None)));
        assert!(state2.is_dir() && run_state(&s2.run()) == RunState::Ok, "the state folder and run");
        assert!(s2.run().join(chipserve::lock_name()).is_file(), "the lock file");
    }

    /// The race with `off`: the gate was read (on) before the marker was made, then the read
    /// takes the lock. On both start paths (no `run` folder, and a refused socket) it starts
    /// nothing, leaves the lock free and the socket alone. The "helper" is a script that
    /// leaves a file in `run` when it starts; a read with no marker starts it, which shows
    /// the check would see a start.
    #[test]
    fn a_read_that_takes_the_lock_after_off_starts_nothing() {
        use std::os::unix::fs::PermissionsExt;
        if euid() == 0 {
            return; // root never starts a helper: nothing to show
        }
        let d = Short::new();
        let helper = d.0.join("helper.sh");
        std::fs::write(&helper, "#!/bin/sh\n: > \"$2/started\"\n").unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = |s: &ServedSys| s.run().join("started");
        let seen = |p: &Path, for_ms: u64| {
            let end = Instant::now() + std::time::Duration::from_millis(for_ms);
            while Instant::now() < end {
                if p.exists() {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            p.exists()
        };

        // No run folder: the gate reads on, then `off` makes the folder and the marker.
        let state = d.0.join("state");
        let s = ServedSys::new(&state, helper.clone(), true);
        assert!(s.on(), "the gate before the marker");
        std::fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        std::fs::write(state.join(chipserve::OFF_MARKER), b"").unwrap();
        assert!(matches!(s.connect(&[], &[]), Err(None)));
        assert!(matches!(take_lock(&s.run()), Lock::Taken(_)), "the lock was kept");

        // A refused socket: the same, and the socket stays for `off` to remove.
        let state2 = d.0.join("state2");
        let s2 = ServedSys::new(&state2, helper.clone(), true);
        assert!(s2.on(), "the gate before the marker");
        let run2 = s2.run();
        std::fs::DirBuilder::new().mode(0o700).recursive(true).create(&run2).unwrap();
        let sock2 = run2.join(chipserve::socket_name());
        drop(std::os::unix::net::UnixListener::bind(&sock2).unwrap());
        std::fs::write(state2.join(chipserve::OFF_MARKER), b"").unwrap();
        assert!(matches!(s2.connect(&[], &[]), Err(None)), "refused, with the marker made after the gate");
        assert!(std::fs::symlink_metadata(&sock2).unwrap().file_type().is_socket(), "the socket was removed");
        assert!(matches!(take_lock(&run2), Lock::Taken(_)), "the lock was kept");

        // With no marker the same read starts the script: the check sees a start.
        let state3 = d.0.join("state3");
        let s3 = ServedSys::new(&state3, helper, true);
        assert!(matches!(s3.connect(&[], &[]), Err(None)));
        assert!(seen(&started(&s3), 5000), "a read with no marker started nothing: the check cannot see a start");
        assert!(!seen(&started(&s), 1000), "the off marker was there, and a helper started (no run folder)");
        assert!(!started(&s2).exists(), "the off marker was there, and a helper started (a refused socket)");
    }
}
