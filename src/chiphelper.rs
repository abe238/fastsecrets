//! `fastsecrets chip-helper on|off|status` (plan 5.9, T24): fast chip reads, the helper that
//! stays running, on by default, turned off and back on for this user, and reported on. A
//! whole command inside the binary (D13), answered before the hand-off (src/lib.rs), like
//! `key`.
//!
//! The setting is the off marker `chip-helper.off` in the state folder (`chipserve::marker`
//! is the gate: anything at that path, or an `lstat` that fails, means off); the helper's
//! socket, its lock and the fallback file are in `run` there (`chipserve.rs`). `off` makes
//! the state folder and the marker and nothing else; `on` removes only the marker, never
//! recursively; `status` makes nothing. Every other file they open is opened without
//! `O_CREAT`, and the only lock they take is a shared probe (`LOCK_SH | LOCK_NB`), so two of
//! them never block each other, and a read that tries `LOCK_EX | LOCK_NB` meanwhile sees the
//! lock held and starts nothing.
//!
//! Limits, said plainly (DESIGN.md has them too): a read process that looked at the marker
//! before `off` made it can still, after `off` returns, write `last-fallback`, or make `run`
//! and its lock file; it looks at the gate again after it takes the lock, so it starts no
//! helper (`ServedSys::still_on`). Running `off` again clears what is left.

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::chipserve::{self, Marker, Reason};
use crate::{audit, harden_process, util, Config};

const USAGE: &str = "usage: fastsecrets chip-helper on|off|status

Fast chip reads: for a Mac whose key is a Secure Enclave key, on by default. A small
helper program stays running for your user and answers chip reads on a local socket. A
chip read by fastsecrets get or run starts it, and it exits after 10 minutes without a
read. With them off, each chip read starts its own helper.

  on       turn fast chip reads back on for this user on this Mac: the off marker is
           removed. Starts nothing: the helper starts with the next chip read
  off      turn them off for this user on this Mac: the off marker is made, a running
           helper is told to exit, and its socket, its lock file and the run folder
           are removed
  status   on or off, whether a helper is running and since when, and the reason for
           the last fallback to the per-read helper

on and off are for you at your own terminal: in an AI agent's shell they refuse. That
check reads environment variables: a guardrail, never a security boundary. status always
answers.

exit status:
  0  done
  1  refused, or failed
  2  usage error

environment:
  FASTSECRETS_STATE_DIR  default $HOME/.fastsecrets/state (the off marker chip-helper.off
                         and the run folder)
  FASTSECRETS_KEY        default $HOME/.fastsecrets/key.txt (on: it must be a chip key;
                         status: with no chip key, fast chip reads do not apply)
";

const ON: &str = "fastsecrets chip-helper on";
const OFF: &str = "fastsecrets chip-helper off";

/// T16's measurement of the product, for the "Why" lines of the "on" text: all of it or
/// none of it, so the text can never be half filled.
struct Measured {
    /// A chip read with the helper running, in milliseconds (N in plan 5.9).
    served_ms: u32,
    /// A chip read that starts its own helper, in milliseconds (M).
    per_read_ms: u32,
    /// The Mac it was measured on.
    mac: &'static str,
    /// Where the method is written down.
    method: &'static str,
}

/// None until T16 has measured the product (plan 5.9: never the spike's numbers). The
/// version bump to 1.x and these numbers land in the same change: the assert below fails a
/// 1.x build without them.
const MEASURED: Option<Measured> = Some(Measured {
    served_ms: 12,
    per_read_ms: 16,
    mac: "an Apple M5 Pro",
    method: "docs/pqc/evidence/t16-rc",
});

/// The release rule for the "on" text: a 0.x build may say the numbers are measured before
/// release; any other version must state them. Anything that is not plainly 0.x counts as a
/// release, an empty version included.
const fn text_may_ship(numbers: bool, version: &str) -> bool {
    let v = version.as_bytes();
    numbers || (v.len() >= 2 && v[0] == b'0' && v[1] == b'.')
}

const _: () = assert!(
    text_may_ship(MEASURED.is_some(), env!("CARGO_PKG_VERSION")),
    "T16: a 1.x build needs the measured numbers in chiphelper::MEASURED (plan 5.9)"
);

/// `on`'s first line.
const FIRST_ON: &str = "Fast chip reads are on.";
/// `status`'s first lines with a chip key.
const STATUS_ON: &str = "Fast chip reads are on (the default).";
const STATUS_OFF: &str = "Fast chip reads are off (turned off with fastsecrets chip-helper off).";

/// The "on" text of plan 5.9 under its first line, word for word but for the "Why" lines.
fn on_text() -> Vec<String> {
    let why = match &MEASURED {
        Some(m) => [
            format!("Why: a chip read takes about {} ms this way and about {} ms without it", m.served_ms, m.per_read_ms),
            format!("(measured on {}, back to back, method: {}).", m.mac, m.method),
        ],
        None => [
            "Why: a chip read is expected to be faster this way. The numbers are measured".to_string(),
            "before release.".to_string(),
        ],
    };
    let mut lines = vec!["A small helper program now stays running for your user while you use fastsecrets.".to_string()];
    lines.extend(why);
    lines.extend(
        [
            "What it costs: one background process for your user. It starts with your next chip",
            "read, answers only your own user on a local socket, and exits after 10 minutes",
            "without a read. While it runs it keeps this Mac's chip key loaded. The key still",
            "cannot leave the chip.",
            "It adds no protection. Anything running as you can already ask the chip to decrypt.",
            "Turn it off: fastsecrets chip-helper off",
        ]
        .map(String::from),
    );
    lines
}

/// The "off" text under its first line.
const OFF_TEXT: [&str; 2] = [
    "With it on, a small helper program stays running for your user so chip reads are faster, and exits after 10 minutes without a read.",
    "Turn it on: fastsecrets chip-helper on",
];

pub fn main(args: &[OsString]) -> i32 {
    harden_process();
    let word = match args {
        [] => return usage_error("expected on, off or status"),
        [w] => w.as_bytes(),
        [_, extra, ..] => return usage_error(&format!("unexpected argument: {}", extra.to_string_lossy())),
    };
    match word {
        b"-h" | b"--help" => {
            out!("{USAGE}");
            0
        }
        b"on" => on(&Config::from_env()),
        b"off" => off(&Config::from_env()),
        b"status" => status(&Config::from_env()),
        _ => usage_error(&format!("no such command: {}", String::from_utf8_lossy(word))),
    }
}

fn usage_error(msg: &str) -> i32 {
    errln!("fastsecrets chip-helper: {msg}");
    err!("{USAGE}");
    2
}

fn refused_here(op: &str) -> i32 {
    errln!("{op}: refused in an AI agent's shell; the owner runs it in their own Terminal");
    1
}

fn print(lines: &[String]) {
    let mut text = String::new();
    for l in lines {
        text.push_str(l);
        text.push('\n');
    }
    out!("{text}");
}

// ---- on -----------------------------------------------------------------------------

fn on(cfg: &Config) -> i32 {
    if audit::agent_shell() {
        return refused_here(ON);
    }
    if let Err(why) = chip_key_here(&cfg.age_key) {
        errln!("{ON}: there is no chip key here ({why}), so nothing changes");
        return 1;
    }
    // The off marker goes, whatever it is: `unlink` for anything but a folder (a link as a
    // link, never followed), `rmdir` for an empty folder, never recursive. Nothing is made:
    // with no marker this changes nothing (on twice is fine).
    let marker = cfg.state_dir.join(chipserve::OFF_MARKER);
    let removed = match std::fs::symlink_metadata(&marker) {
        Ok(m) if m.is_dir() => std::fs::remove_dir(&marker),
        Ok(_) => std::fs::remove_file(&marker),
        Err(e) => Err(e),
    };
    // Then the gate a read uses: anything still there, or an `lstat` that fails, is off.
    if !chipserve::marker(&cfg.state_dir).on() {
        let why = removed.err().map(|e| format!(": {}", e.kind())).unwrap_or_default();
        errln!("{ON}: cannot remove {}{why}; fast chip reads stay off", marker.display());
        return 1;
    }
    // A setup that fails the folder check behaves as off: the user sees why at once.
    let mut lines = vec![FIRST_ON.to_string()];
    lines.extend(on_text());
    lines.extend(folders(&cfg.state_dir).0);
    print(&lines);
    0
}

/// Ok when the key file holds a chip key: read as the reader reads it (open, the 16 MiB
/// bound, `keyfile::parse`), never tested with `is_file` (`/dev/stdin` is a valid key path).
/// Err is why not, in words that hold nothing of the file.
#[cfg(target_os = "macos")]
fn chip_key_here(path: &Path) -> Result<(), String> {
    let read = File::open(path).and_then(|mut f| util::read_zeroized(&mut f, crate::keyfile::MAX_KEY_FILE));
    let (bytes, over) = read.map_err(|_| format!("cannot read the key file {}", path.display()))?;
    let parsed = if over { Err("the key file is over 16 MiB".to_string()) } else { crate::keyfile::parse(&bytes) };
    match parsed {
        Ok(k) if k.chip().is_some() => Ok(()),
        Ok(_) => Err(format!("the key at {} is a file key, not a chip key", path.display())),
        Err(why) => Err(format!("the key file {} is refused: {why}", path.display())),
    }
}

/// Off a Mac there is no chip, so no key file is read.
#[cfg(not(target_os = "macos"))]
fn chip_key_here(_: &Path) -> Result<(), String> {
    Err("fast chip reads need a Mac".to_string())
}

// ---- the folders --------------------------------------------------------------------

/// What `off` may do in `run`.
enum Run {
    Missing,
    /// It passes the check: its files may be looked at and removed.
    Ok,
    /// It fails the check, or the state folder's path is not absolute: nothing in it is
    /// touched. Why, for `off`'s line.
    Left(String),
}

/// The check a read makes before it uses `run` (`chipserve_macos`), worked out here with
/// the reason in words (a read never writes `folder`, and `path too long` only into a
/// `run` it did not make). The lines for `status` and `on`, each a whole sentence.
fn folders(state: &Path) -> (Vec<String>, Run) {
    const OFF_SO: &str = "so fast chip reads behave as off";
    if !state.is_absolute() {
        return (
            vec![format!("The state folder path {} is not absolute, {OFF_SO}.", state.display())],
            Run::Left(format!("the state folder path {} is not absolute, so its run folder was left as it is", state.display())),
        );
    }
    let run = state.join(chipserve::RUN_DIR);
    let mut lines = Vec::new();
    let checked = match std::fs::symlink_metadata(&run) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR) => Run::Missing,
        Err(e) => {
            lines.push(format!("The run folder {} cannot be looked at ({}), {OFF_SO}.", run.display(), e.kind()));
            Run::Left(format!("{} cannot be looked at, so it was left as it is", run.display()))
        }
        Ok(m) => {
            // SAFETY: plain syscall.
            let me = unsafe { libc::geteuid() };
            if chipserve::run_folder_ok(m.file_type().is_dir(), m.uid(), me, m.mode()) {
                Run::Ok
            } else {
                let why = run_failures(m.file_type().is_symlink(), m.file_type().is_dir(), m.uid(), me, m.mode());
                for w in &why {
                    lines.push(format!("The run folder {} {w}, {OFF_SO}.", run.display()));
                }
                Run::Left(format!("{} {}, so it was left as it is", run.display(), why.join(" and ")))
            }
        }
    };
    // macOS's limit (104 bytes with the final zero); the option never runs anywhere else.
    #[cfg(target_os = "macos")]
    {
        let sock = run.join(chipserve::socket_name());
        if !chipserve::fits_sun_path(sock.as_os_str().as_bytes()) {
            lines.push(format!("The socket path {} is longer than this system allows, {OFF_SO}.", sock.display()));
        }
    }
    (lines, checked)
}

/// Why `run` fails `chipserve::run_folder_ok`, in words. A link is named as one (the check
/// only sees that it is not a folder).
fn run_failures(link: bool, dir: bool, owner: u32, me: u32, mode: u32) -> Vec<&'static str> {
    if link {
        return vec!["is a link"];
    }
    if !dir {
        return vec!["is not a folder"];
    }
    let mut why = Vec::new();
    if mode & 0o077 != 0 {
        why.push("is open to group or others");
    }
    if owner != me {
        why.push("belongs to another user");
    }
    why
}

// ---- the lock probe and the files in `run` ------------------------------------------

/// A shared probe of a lock file: never made (no `O_CREAT`), never followed, never waited on.
enum Probe {
    /// No lock file: no helper.
    Missing,
    /// Free: our shared lock on it, held until the file is dropped.
    Free(File),
    /// Held by a helper; the file, for its start time (`status` on a Mac).
    Held(#[cfg_attr(not(target_os = "macos"), allow(dead_code))] File),
    /// Something at the path that is not a lock a helper can take or this probe can open
    /// (a link, a folder, a FIFO, a file it cannot read): no new helper starts with it, since
    /// a read's lock fails there too, and nothing removes it. (A helper that took it before it
    /// was made unreadable still holds it.)
    NotALock,
}

fn probe_lock(path: &Path) -> Probe {
    let opened = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path);
    let f = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Probe::Missing,
        Err(_) => return Probe::NotALock,
    };
    if !f.metadata().is_ok_and(|m| m.file_type().is_file()) {
        return Probe::NotALock;
    }
    // SAFETY: our own descriptor; the lock drops when `f` closes.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        Probe::Free(f)
    } else {
        Probe::Held(f)
    }
}

/// The line for a lock path that is not a lock (`status`, and `off`'s note; a Mac only).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn not_a_lock(path: &Path) -> String {
    format!("The lock file {} is not a regular file this user can read", path.display())
}

/// 1 to 12 ASCII digits, the whole text: a time in seconds.
fn digits(b: &[u8]) -> Option<i64> {
    if !(1..=12).contains(&b.len()) || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse().ok()
}

/// The lock file's start time, as the helper writes it: digits and a newline, nothing else.
/// Read by `status` on a Mac only; tested everywhere.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_start(b: &[u8]) -> Option<i64> {
    digits(b.strip_suffix(b"\n")?)
}

/// `last-fallback`'s first line, split at its last space: a fixed reason word and a time.
/// The word returned is the fixed one, never bytes from the file.
fn parse_fallback(b: &[u8]) -> Option<(&'static str, i64)> {
    let line = b.split(|&c| c == b'\n').next()?;
    let at = line.iter().rposition(|&c| c == b' ')?;
    let (word, secs) = (&line[..at], &line[at + 1..]);
    let word = Reason::ALL.iter().map(|r| r.word()).find(|w| w.as_bytes() == word)?;
    Some((word, digits(secs)?))
}

/// The status line for `run/last-fallback`, when it reads: a regular file, not held by a
/// writer (`LOCK_SH | LOCK_NB`; held, it is skipped), at most 256 bytes.
fn last_fallback_line(run: &Path) -> Option<String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(run.join(chipserve::LAST_FALLBACK))
        .ok()?;
    if !f.metadata().ok()?.file_type().is_file() {
        return None;
    }
    // SAFETY: our own descriptor; the lock drops when `f` closes.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
        return None;
    }
    let mut text = Vec::new();
    f.take(256).read_to_end(&mut text).ok()?;
    let (word, secs) = parse_fallback(&text)?;
    Some(format!("Last fallback to the per-read helper: {word} ({}).", util::utc_stamp(secs)))
}

/// What a file name in `run` is, when it is another version's socket or lock.
#[derive(Debug, PartialEq, Eq)]
enum Other {
    Socket,
    Lock,
}

/// `chip-<one or more of [0-9A-Za-z.+-]>.sock` or `.lock`, exactly, and not this version's.
fn other_version(name: &str) -> Option<Other> {
    if name == chipserve::socket_name() || name == chipserve::lock_name() {
        return None;
    }
    let rest = name.strip_prefix("chip-")?;
    let (version, kind) = if let Some(v) = rest.strip_suffix(".sock") {
        (v, Other::Socket)
    } else {
        (rest.strip_suffix(".lock")?, Other::Lock)
    };
    let plain = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'-');
    (!version.is_empty() && version.bytes().all(plain)).then_some(kind)
}

/// `off` step 5: in a checked `run`, another version's socket is removed (its helper exits
/// within 10 seconds of losing it), and its lock file when the probe takes it. Every other
/// file stays.
fn remove_other_versions(run: &Path) {
    let Ok(entries) = std::fs::read_dir(run) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(kind) = name.to_str().and_then(other_version) else { continue };
        let path = run.join(&name);
        match kind {
            Other::Socket => {
                if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket()) {
                    let _ = std::fs::remove_file(&path);
                }
            }
            Other::Lock => {
                if let Probe::Free(held) = probe_lock(&path) {
                    let _ = std::fs::remove_file(&path);
                    drop(held);
                }
            }
        }
    }
}

// ---- off ----------------------------------------------------------------------------

fn off(cfg: &Config) -> i32 {
    if audit::agent_shell() {
        return refused_here(OFF);
    }
    let mut notes = Vec::new();
    // 1. The marker first. From here on no new read uses the helper. The state folder is
    // made as a read makes it: a folder that exists is used as it is, a link to one too.
    if !audit::ensure_dir(&cfg.state_dir) {
        errln!("{OFF}: cannot make the state folder {}; fast chip reads were not turned off", cfg.state_dir.display());
        return 1;
    }
    // Never through a link, never over what is there: anything already at the path, of any
    // type, is the marker to the gate (off twice is fine).
    let marker = cfg.state_dir.join(chipserve::OFF_MARKER);
    let made = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&marker);
    if let Err(e) = made {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            errln!("{OFF}: cannot make {}: {}; fast chip reads were not turned off", marker.display(), e.kind());
            return 1;
        }
    }
    let (_, checked) = folders(&cfg.state_dir);
    let mut still_running = false;
    match checked {
        Run::Missing => {}
        Run::Left(why) => notes.push(why),
        Run::Ok => match stop_and_clean(&cfg.state_dir.join(chipserve::RUN_DIR)) {
            Cleaned::Done => {}
            Cleaned::StillRunning => still_running = true,
            Cleaned::LockLeft(why) => notes.push(why),
        },
    }
    let mut line = String::from("Fast chip reads are off: each chip read starts its own helper again.");
    if still_running {
        line.push_str(
            " A helper that does not answer is still running; it exits once it can run again and sees its socket is gone. \
             To remove what is left, run fastsecrets chip-helper off again later.",
        );
    }
    for n in notes {
        line.push_str(&format!(" Note: {n}."));
    }
    outln!("{line}");
    0
}

/// How `off` steps 3 to 5 ended.
enum Cleaned {
    Done,
    /// A helper still held the lock after the wait: its lock file and `run` stay.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    StillRunning,
    /// The lock path is not a lock (`not_a_lock`): it and `run` stay. Why, for the note.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    LockLeft(String),
}

/// `off` steps 3 to 5 in a checked `run`.
#[cfg(target_os = "macos")]
fn stop_and_clean(run: &Path) -> Cleaned {
    let lock = mac::stop_helper(run);
    remove_other_versions(run);
    mac::clean(run, lock)
}

/// Off a Mac no helper runs and the socket calls are not there: step 5 only.
#[cfg(not(target_os = "macos"))]
fn stop_and_clean(run: &Path) -> Cleaned {
    remove_other_versions(run);
    Cleaned::Done
}

// ---- status -------------------------------------------------------------------------

fn status(cfg: &Config) -> i32 {
    // The chip key first, the check `on` makes: with none, fast chip reads do not apply and
    // neither the on text nor the off text is shown. Then exactly the gate a read uses
    // (`ServedSys::on`).
    let key = chip_key_here(&cfg.age_key);
    let gate = chipserve::marker(&cfg.state_dir);
    let mut lines = vec![match &key {
        Err(why) => format!("Fast chip reads do not apply here ({why})."),
        Ok(()) if gate.on() => STATUS_ON.to_string(),
        Ok(()) => STATUS_OFF.to_string(),
    }];
    if key.is_ok() {
        lines.extend(odd_marker(&cfg.state_dir, gate));
    }
    let (folder_lines, checked) = folders(&cfg.state_dir);
    lines.extend(folder_lines);
    let run = cfg.state_dir.join(chipserve::RUN_DIR);
    match checked {
        Run::Ok => {
            #[cfg(target_os = "macos")]
            lines.extend(mac::helper_lines(&run));
            lines.extend(last_fallback_line(&run));
        }
        // No `run` (or a state "folder" that is not one): nothing to probe, no helper.
        #[cfg(target_os = "macos")]
        Run::Missing => lines.push("No helper is running.".to_string()),
        _ => {}
    }
    match key {
        Err(_) => {}
        Ok(()) if gate.on() => lines.extend(on_text()),
        Ok(()) => lines.extend(OFF_TEXT.map(String::from)),
    }
    print(&lines);
    0
}

/// `status`'s line when the gate reads off but not from the marker `off` makes: something
/// else at its path, or an `lstat` that failed.
fn odd_marker(state: &Path, gate: Marker) -> Option<String> {
    const FIX: &str = "run fastsecrets chip-helper on, or remove it yourself if that fails";
    let m = state.join(chipserve::OFF_MARKER);
    match gate {
        Marker::Absent | Marker::File => None,
        Marker::Other => Some(format!("{} is there and is not a regular file, so fast chip reads are off; {FIX}.", m.display())),
        Marker::Unknown(kind) => Some(format!("{} cannot be looked at ({kind}), so fast chip reads are off; {FIX}.", m.display())),
    }
}

// ---- the helper, on a Mac -----------------------------------------------------------

#[cfg(target_os = "macos")]
mod mac {
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileTypeExt;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{not_a_lock, parse_start, probe_lock, Cleaned, Probe};
    use crate::chipserve;
    use crate::chipserve_macos::{connect_path, euid, left_ms};
    use crate::util;

    /// How long `off` keeps asking a helper to exit, all rounds together.
    const STOP_FOR: Duration = Duration::from_secs(2);
    /// How long one connection waits for the helper's answer or close.
    const ANSWER: Duration = Duration::from_millis(500);

    fn is_socket(p: &Path) -> bool {
        std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
    }

    /// One connection to this version's socket (by path: `connect` follows links, so the
    /// caller has seen a socket there with `lstat`), the peer check, `req`, a half-close,
    /// then a wait until `until` for the helper to close. True when it closed in time.
    fn exchange(sock: &Path, req: &[u8], until: Instant) -> bool {
        let Ok(fd) = connect_path(sock, until) else { return false };
        let raw = fd.as_raw_fd();
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: our own connected socket.
        if unsafe { libc::getpeereid(raw, &mut uid, &mut gid) } != 0 || !chipserve::peer_is_us(uid, euid()) {
            return false;
        }
        if !req.is_empty() {
            // A few bytes into an empty socket buffer: one write takes them all.
            // SAFETY: a valid buffer and our own descriptor.
            let n = unsafe { libc::write(raw, req.as_ptr().cast(), req.len()) };
            if n != req.len() as isize {
                return false;
            }
        }
        // SAFETY: our own socket.
        unsafe { libc::shutdown(raw, libc::SHUT_WR) };
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: a valid buffer and our own descriptor.
            let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                return true;
            }
            if n < 0 {
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if e == libc::EINTR {
                    continue;
                }
                if e != libc::EAGAIN {
                    return false;
                }
                let Some(ms) = left_ms(until) else { return false };
                let mut p = libc::pollfd { fd: raw, events: libc::POLLIN, revents: 0 };
                // SAFETY: one valid pollfd.
                if unsafe { libc::poll(&mut p, 1, ms) } == 0 {
                    return false;
                }
            } else if Instant::now() >= until {
                // Bytes keep coming: no close in time.
                return false;
            }
        }
    }

    /// What `off` step 3 ends with.
    pub(super) enum Stopped {
        /// No helper holds the lock: our shared lock on it (None: there is no lock file).
        Free(Option<File>),
        /// A helper still held it after 2 seconds.
        Held,
        /// The lock path is not a lock: no helper can hold it, and it stays.
        NotALock,
    }

    /// `off` step 3: one bounded loop of at most 2 seconds. Each round asks this version's
    /// helper to exit (kind 8) when its socket is there, then probes the lock. A free lock
    /// is kept, shared, so a read's `LOCK_EX | LOCK_NB` sees it held and starts nothing
    /// while the files go.
    pub(super) fn stop_helper(run: &Path) -> Stopped {
        let sock = run.join(chipserve::socket_name());
        let lock = run.join(chipserve::lock_name());
        let end = Instant::now() + STOP_FOR;
        loop {
            if is_socket(&sock) {
                let _ = exchange(&sock, b"FSC1\x08", (Instant::now() + ANSWER).min(end));
            }
            match probe_lock(&lock) {
                Probe::Missing => return Stopped::Free(None),
                Probe::Free(f) => return Stopped::Free(Some(f)),
                // Waiting changes nothing here.
                Probe::NotALock => return Stopped::NotALock,
                // Also just after an answer: the helper exits right after it.
                Probe::Held(_) => {}
            }
            let now = Instant::now();
            if now >= end {
                return Stopped::Held;
            }
            // A round with no socket (a helper starting, or one that does not answer) would
            // otherwise come straight back.
            std::thread::sleep((end - now).min(Duration::from_millis(20)));
        }
    }

    /// `off` step 4: this version's socket and `last-fallback` by name; with the lock free,
    /// the lock file, our descriptor, then `run` (which stays when anything else is in it).
    /// With the lock still held by a helper, its lock file and `run` stay: the lock keeps a
    /// second helper from starting next to the one that does not answer. A lock path that
    /// is not a lock stays too, and `run` with it.
    pub(super) fn clean(run: &Path, lock: Stopped) -> Cleaned {
        let _ = std::fs::remove_file(run.join(chipserve::socket_name()));
        let _ = std::fs::remove_file(run.join(chipserve::LAST_FALLBACK));
        match lock {
            Stopped::Free(held) => {
                if let Some(held) = held {
                    let _ = std::fs::remove_file(run.join(chipserve::lock_name()));
                    drop(held);
                }
                // Never recursive: anything left in it keeps it.
                let _ = std::fs::remove_dir(run);
                Cleaned::Done
            }
            Stopped::Held => Cleaned::StillRunning,
            Stopped::NotALock => {
                Cleaned::LockLeft(format!("{}, so it and the run folder were left as they are", not_a_lock(&run.join(chipserve::lock_name()))))
            }
        }
    }

    /// `status`'s helper lines: the lock probe as in `off` (a missing lock file is no
    /// helper), then, with the lock held, its start time and whether it answers an empty
    /// request (which it declines by closing) within 500 ms.
    pub(super) fn helper_lines(run: &Path) -> Vec<String> {
        let lock = run.join(chipserve::lock_name());
        let f = match probe_lock(&lock) {
            Probe::Missing | Probe::Free(_) => return vec!["No helper is running.".to_string()],
            Probe::NotALock => return vec![format!("{}, so no new helper can start.", not_a_lock(&lock))],
            Probe::Held(f) => f,
        };
        let mut b = Vec::new();
        let since = f
            .take(64)
            .read_to_end(&mut b)
            .ok()
            .and_then(|_| parse_start(&b))
            .map(|t| format!("{} (UTC)", util::utc_stamp(t)))
            .unwrap_or_else(|| "an unknown time".to_string());
        let sock = run.join(chipserve::socket_name());
        let second = if !is_socket(&sock) {
            "It has no socket (starting or exiting)."
        } else if exchange(&sock, b"", Instant::now() + ANSWER) {
            "It answers."
        } else {
            "It did not answer within 500 ms (busy, starting or stopped)."
        };
        vec![format!("A helper is running since {since}."), second.to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 1.x build states T16's numbers; only a plain 0.x may ship without them.
    #[test]
    fn the_on_text_rule_for_a_release() {
        assert!(text_may_ship(false, "0.6.0"));
        for v in ["1.0.0", "10.0.0", "0", ""] {
            assert!(!text_may_ship(false, v), "{v:?} passed without the numbers");
        }
        assert!(text_may_ship(true, "1.0.0"));
        assert!(text_may_ship(MEASURED.is_some(), env!("CARGO_PKG_VERSION")), "this build");
    }

    #[test]
    fn the_last_fallback_line() {
        assert_eq!(parse_fallback(b"stale 1765000000\n"), Some(("stale", 1765000000)));
        assert_eq!(parse_fallback(b"refused while running 5\n"), Some(("refused while running", 5)));
        assert_eq!(parse_fallback(b"path too long 123456789012\nmore\n"), Some(("path too long", 123456789012)));
        // No newline at all: the whole text is the first line.
        assert_eq!(parse_fallback(b"slow 7"), Some(("slow", 7)));
        for bad in [
            &b""[..],
            b"\n",
            b"stale\n",
            b"stale \n",
            b"stale 1234567890123\n",
            b"stale 12x\n",
            b"stale -1\n",
            b"Stale 1\n",
            b"not a word 1\n",
            b"stale  1\n",
            b"\nstale 1\n",
            b"\x1b[31mstale 1\n",
        ] {
            assert_eq!(parse_fallback(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        // Every fixed word reads back as itself.
        for r in Reason::ALL {
            assert_eq!(parse_fallback(format!("{} 9\n", r.word()).as_bytes()), Some((r.word(), 9)));
        }
    }

    #[test]
    fn the_start_time_in_the_lock_file() {
        assert_eq!(parse_start(b"1765000000\n"), Some(1765000000));
        assert_eq!(parse_start(b"0\n"), Some(0));
        assert_eq!(parse_start(b"999999999999\n"), Some(999999999999));
        for bad in [&b""[..], b"\n", b"1765000000", b"1765000000\n\n", b"1765000000 \n", b"1234567890123\n", b" 1\n", b"+1\n", b"1a\n"] {
            assert_eq!(parse_start(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn another_versions_file_names() {
        assert_eq!(other_version("chip-0.5.0.sock"), Some(Other::Socket));
        assert_eq!(other_version("chip-0.5.0.lock"), Some(Other::Lock));
        assert_eq!(other_version("chip-1.0.0-rc.1+build.7.sock"), Some(Other::Socket));
        assert_eq!(other_version("chip-x.lock"), Some(Other::Lock));
        assert_eq!(other_version(&chipserve::socket_name()), None, "this version's socket");
        assert_eq!(other_version(&chipserve::lock_name()), None, "this version's lock");
        for name in [
            "chip-.sock",
            "chip-.lock",
            "chip-0.5.0.sock.old",
            "chip-0.5.0",
            "chip-0.5.0.pid",
            "chip-0 5.sock",
            "chip-0/5.sock",
            "chip-0_5.sock",
            "xchip-0.5.0.sock",
            "Chip-0.5.0.sock",
            "chip0.5.0.sock",
            "last-fallback",
            "chip-0.5.0.sóck",
            "chip-é.sock",
        ] {
            assert_eq!(other_version(name), None, "{name:?}");
        }
    }

    #[test]
    fn why_a_run_folder_fails() {
        assert_eq!(run_failures(true, false, 501, 501, 0o700), ["is a link"]);
        assert_eq!(run_failures(false, false, 501, 501, 0o600), ["is not a folder"]);
        assert_eq!(run_failures(false, true, 501, 501, 0o750), ["is open to group or others"]);
        assert_eq!(run_failures(false, true, 502, 501, 0o700), ["belongs to another user"]);
        assert_eq!(run_failures(false, true, 0, 501, 0o777), ["is open to group or others", "belongs to another user"]);
    }

    /// The probe never makes a lock file and never takes one another holds; a free one is
    /// held shared, so two probes do not block each other.
    #[test]
    fn the_lock_probe() {
        let d = crate::testutil::TempDir::new("chiphelper-probe");
        let p = d.path().join("chip-x.lock");
        assert!(matches!(probe_lock(&p), Probe::Missing));
        assert!(!p.exists(), "the probe made the lock file");
        std::fs::write(&p, b"").unwrap();
        let Probe::Free(first) = probe_lock(&p) else { panic!("a free lock") };
        assert!(matches!(probe_lock(&p), Probe::Free(_)), "two shared probes");
        let ex = File::open(&p).unwrap();
        // SAFETY: our own descriptor.
        assert_ne!(unsafe { libc::flock(ex.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0, "an exclusive lock while a probe holds it");
        drop(first);
        // SAFETY: as above.
        assert_eq!(unsafe { libc::flock(ex.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
        assert!(matches!(probe_lock(&p), Probe::Held(_)), "held by a helper");
        drop(ex);
        let link = d.path().join("chip-y.lock");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(matches!(probe_lock(&link), Probe::NotALock), "a link is never followed");
        // A folder, and a file this user cannot read (skipped as root, who reads anything).
        let folder = d.path().join("chip-z.lock");
        std::fs::create_dir(&folder).unwrap();
        assert!(matches!(probe_lock(&folder), Probe::NotALock), "a folder");
        // SAFETY: plain syscall.
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(probe_lock(&p), Probe::NotALock), "an unreadable file");
        }
    }
}
