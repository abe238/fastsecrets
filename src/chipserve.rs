//! The helper that stays running (plan 5.9), the parts that hold on every system: the
//! reason words of the fallback table, the two traits a read uses, and the checks as plain
//! functions so their tests run everywhere. The system side (the socket, the lock, the
//! start) is in `chipserve_macos.rs`; the rules a read follows are in
//! `chipread::ChipIdentity`.
//!
//! The product rule for all of it: with fast chip reads on (the default), every read gives
//! exactly the same result as with them off, and a read never fails because of the helper. So any doubt on
//! the served path sends the read the per-read way, unchanged.

use std::path::Path;
use std::time::Duration;

use crate::chip::CT_PQ;
use crate::chipread::MlkemAnswer;

/// The marker in the state folder that turns fast chip reads off (`chip-helper off`). With
/// no marker they are on, the default; so a wiped state folder turns them on again. Its
/// `lstat` is the only thing a read looks at while they are off.
pub const OFF_MARKER: &str = "chip-helper.off";

/// What `lstat` finds at the off marker's path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marker {
    /// Nothing ("not found"): fast chip reads are on.
    Absent,
    /// A regular file, as `off` makes it: off.
    File,
    /// Anything else there (a folder, a link, a FIFO): off.
    Other,
    /// `lstat` failed some other way (EACCES, ELOOP, ENOTDIR and the rest): off.
    Unknown(std::io::ErrorKind),
}

impl Marker {
    pub fn on(self) -> bool {
        self == Marker::Absent
    }
}

/// The gate, the one function a read (`ServedSys::on`), `status`, `on` and `off` use: only a
/// marker path that is not there means on. Every other result means off, so the gate fails
/// toward off.
pub fn marker(state: &Path) -> Marker {
    match std::fs::symlink_metadata(state.join(OFF_MARKER)) {
        Ok(m) if m.file_type().is_file() => Marker::File,
        Ok(_) => Marker::Other,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Marker::Absent,
        Err(e) => Marker::Unknown(e.kind()),
    }
}

/// Whether a read may start a helper and make its folders: one that asks to (native `get`
/// and `run`), and never with an effective user id of 0. Under `sudo` with the user's HOME,
/// a root-owned `run` would push every later read of the user's onto the per-read path.
pub fn may_start(asked: bool, euid: u32) -> bool {
    asked && euid != 0
}
/// The folder in the state folder for the socket, the lock and the fallback file.
pub const RUN_DIR: &str = "run";
/// The last reason a read did not use the helper: one line, a reason word and the time.
pub const LAST_FALLBACK: &str = "last-fallback";

/// The socket of this binary's version. A binary never connects to another version's.
pub fn socket_name() -> String {
    format!("chip-{}.sock", env!("CARGO_PKG_VERSION"))
}

/// The lock of this binary's version: held by the live helper for its whole life.
pub fn lock_name() -> String {
    format!("chip-{}.lock", env!("CARGO_PKG_VERSION"))
}

/// From the start of the connect to the end of the answer.
pub const BUDGET: Duration = Duration::from_millis(250);
/// Under this, the served path is not tried at all (`--deadline-ms` close).
pub const BUDGET_MIN: Duration = Duration::from_millis(10);

/// The served budget for a read with `left` to its deadline (None: no deadline). At most a
/// quarter of what is left, so a stopped helper cannot make a read miss a deadline the
/// per-read path would meet; None when that is under `BUDGET_MIN` (not tried). The limit of
/// this rule: a read whose per-read path alone needs more than about three quarters of what
/// is left can still miss a deadline it would meet with the option off.
pub fn budget(left: Option<Duration>) -> Option<Duration> {
    let b = match left {
        None => BUDGET,
        Some(l) => BUDGET.min(l / 4),
    };
    (b >= BUDGET_MIN).then_some(b)
}

/// `sun_path` on macOS: 104 bytes, the final zero included.
pub const SUN_PATH: usize = 104;

/// A socket path the system takes in full: not empty, and room for the final zero.
pub fn fits_sun_path(path: &[u8]) -> bool {
    !path.is_empty() && path.len() < SUN_PATH
}

/// The peer check, both ways: the helper serves only its own user, and the binary uses only
/// a helper of its own user.
pub fn peer_is_us(peer: u32, me: u32) -> bool {
    peer == me
}

/// The `run` folder check, from `lstat`: a folder (a link is not one), owned by the
/// effective user, no group or other bits.
pub fn run_folder_ok(is_dir: bool, owner: u32, me: u32, mode: u32) -> bool {
    is_dir && owner == me && mode & 0o077 == 0
}

/// Why a read did not use the helper: the fallback table's rows. Fixed words only, never a
/// byte from the helper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The `run` folder (or the state folder's path) fails the check. Traced only: the
    /// reason file lives in the folder that failed.
    Folder,
    PathTooLong,
    /// Connection refused and the lock free: a socket nobody listens on. Removed.
    Stale,
    /// Connection refused and the lock held: a live helper, left alone.
    RefusedWhileRunning,
    /// The helper runs as another user. Its socket is removed.
    Peer,
    /// No complete answer within the budget. Left alone.
    Slow,
    /// Closed with no byte written. Left alone.
    Declined,
    /// Anything but exactly a valid answer. Removed.
    Garbage,
    /// A valid answer that fails a check in `attempt`. Removed.
    CheckFailed,
    /// The binary's own P-256 step failed: not the helper's fault. Left alone.
    P256,
}

impl Reason {
    /// Every row, so `chip-helper status` shows a word from `last-fallback` only when it is
    /// one of these.
    pub const ALL: [Reason; 10] = [
        Reason::Folder,
        Reason::PathTooLong,
        Reason::Stale,
        Reason::RefusedWhileRunning,
        Reason::Peer,
        Reason::Slow,
        Reason::Declined,
        Reason::Garbage,
        Reason::CheckFailed,
        Reason::P256,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Reason::Folder => "folder",
            Reason::PathTooLong => "path too long",
            Reason::Stale => "stale",
            Reason::RefusedWhileRunning => "refused while running",
            Reason::Peer => "peer",
            Reason::Slow => "slow",
            Reason::Declined => "declined",
            Reason::Garbage => "garbage",
            Reason::CheckFailed => "check failed",
            Reason::P256 => "p256",
        }
    }
}

/// The helper that stays running, as a read sees it. Only a backend whose option is on
/// offers one (`Backend::served`).
pub trait Served {
    /// Checks, connects and sends the request (the contract's steps 1 to 4), and does what
    /// the fallback table says with the socket and the lock (a first read that may start a
    /// helper starts one here). Err: this read goes the per-read way, with the reason to
    /// record when there is one.
    fn connect(&self, mlkem_blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn ServedConn>, Option<Reason>>;
    /// Writes `last-fallback`, best effort, and traces the reason.
    fn record(&self, why: Reason);
}

/// One connection with its request sent.
pub trait ServedConn {
    /// Every byte already there first, then the clock: the whole answer within the budget.
    fn finish(&mut self) -> Result<MlkemAnswer, Reason>;
    /// Removes the socket, only when it is still the file connected to.
    fn remove_socket(&self);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_budget_is_a_quarter_of_what_is_left_and_skipped_under_10_ms() {
        let ms = Duration::from_millis;
        assert_eq!(budget(None), Some(ms(250)));
        assert_eq!(budget(Some(ms(5000))), Some(ms(250)));
        assert_eq!(budget(Some(ms(1000))), Some(ms(250)));
        assert_eq!(budget(Some(ms(400))), Some(ms(100)));
        assert_eq!(budget(Some(ms(40))), Some(ms(10)));
        assert_eq!(budget(Some(ms(39))), None, "under the skip bound");
        assert_eq!(budget(Some(ms(0))), None);
    }

    /// The uid comparison both sides use: the helper on each accepted connection, the
    /// binary on its connected socket.
    #[test]
    fn only_the_same_user_is_served_or_used() {
        assert!(peer_is_us(501, 501));
        assert!(!peer_is_us(0, 501), "root is another user");
        assert!(!peer_is_us(502, 501));
    }

    #[test]
    fn the_run_folder_check() {
        assert!(run_folder_ok(true, 501, 501, 0o700));
        assert!(!run_folder_ok(false, 501, 501, 0o700), "a link or a file");
        assert!(!run_folder_ok(true, 502, 501, 0o700), "another owner");
        assert!(!run_folder_ok(true, 0, 501, 0o700), "root's");
        assert!(!run_folder_ok(true, 501, 501, 0o750), "group bits");
        assert!(!run_folder_ok(true, 501, 501, 0o701), "other bits");
        assert!(run_folder_ok(true, 501, 501, 0o40700), "the type bits are not mode bits");
    }

    #[test]
    fn a_socket_path_needs_room_for_its_final_zero() {
        assert!(fits_sun_path(&[b'a'; 103]));
        assert!(!fits_sun_path(&[b'a'; 104]));
        assert!(!fits_sun_path(b""));
    }

    /// The gate on real paths: only a marker path with nothing at it is on. A file, a folder,
    /// a link (to a file, or to nothing), a state "folder" that is a file (ENOTDIR) and a
    /// state folder this user cannot search (EACCES; skipped as root, who searches any) are
    /// all off. A missing state folder is on.
    #[test]
    fn the_gate_fails_toward_off() {
        use std::os::unix::fs::PermissionsExt;
        let d = crate::testutil::TempDir::new("chipserve-gate");
        let state = d.path().join("state");
        assert_eq!(marker(&state), Marker::Absent, "no state folder");
        std::fs::create_dir(&state).unwrap();
        let m = state.join(OFF_MARKER);
        assert_eq!(marker(&state), Marker::Absent, "no marker");
        assert!(marker(&state).on());
        std::fs::write(&m, b"").unwrap();
        assert_eq!(marker(&state), Marker::File);
        std::fs::remove_file(&m).unwrap();
        std::fs::create_dir(&m).unwrap();
        assert_eq!(marker(&state), Marker::Other, "a folder");
        std::fs::remove_dir(&m).unwrap();
        std::fs::write(d.path().join("elsewhere"), b"").unwrap();
        std::os::unix::fs::symlink(d.path().join("elsewhere"), &m).unwrap();
        assert_eq!(marker(&state), Marker::Other, "a link to a file");
        std::fs::remove_file(&m).unwrap();
        std::os::unix::fs::symlink(d.path().join("nothing"), &m).unwrap();
        assert_eq!(marker(&state), Marker::Other, "a link to nothing");
        std::fs::remove_file(&m).unwrap();
        let file_state = d.path().join("a-file");
        std::fs::write(&file_state, b"").unwrap();
        assert!(matches!(marker(&file_state), Marker::Unknown(_)), "a state path that is a file");
        // SAFETY: plain syscall.
        if unsafe { libc::geteuid() } != 0 {
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o000)).unwrap();
            let shut = marker(&state);
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
            assert_eq!(shut, Marker::Unknown(std::io::ErrorKind::PermissionDenied), "a state folder this user cannot search");
        }
        for off in [Marker::File, Marker::Other, Marker::Unknown(std::io::ErrorKind::PermissionDenied)] {
            assert!(!off.on(), "{off:?}");
        }
    }

    /// Only a read that asks may start a helper, and never as root.
    #[test]
    fn root_never_starts_a_helper() {
        assert!(may_start(true, 501));
        assert!(!may_start(false, 501), "a hidden operation");
        assert!(!may_start(true, 0), "root");
        assert!(!may_start(false, 0));
    }

    #[test]
    fn names_carry_this_version() {
        let v = env!("CARGO_PKG_VERSION");
        assert_eq!(socket_name(), format!("chip-{v}.sock"));
        assert_eq!(lock_name(), format!("chip-{v}.lock"));
        let words = Reason::ALL.map(Reason::word);
        assert!(words.iter().all(|w| w.bytes().all(|b| b.is_ascii_lowercase() || b == b' ' || b.is_ascii_digit())));
    }
}
