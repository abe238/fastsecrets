//! `fastsecrets rekey` (plan 5.8, D13, D17, T23): every scope this machine reads,
//! re-encrypted to its recipients list as the list is now. Answered before the hand-off
//! (src/lib.rs), as `key` and `recovery` are; it is not a bash command.
//!
//! It writes no store file itself. Each scope goes through `fastsecrets-edit --reencrypt`,
//! started from this binary's own version folder and told that the store lock is held, as
//! `recovery init` step 5 does: that run adds the recovery key `recovery.pub` records (W5),
//! installs the list, commits, pushes, and undoes its own failure. So a store moves in one
//! commit, and one push when there is a remote, per store file, and a run stopped in the
//! middle leaves the scopes that moved moved: what this command reports, and its exit code,
//! say which scopes moved. Nothing here undoes a scope another `edit` finished.
//!
//! git: the caller's, found on PATH (as `recovery init` runs it), only to ask whether the
//! list of a scope this machine cannot read has changes that are not committed. Nothing else
//! is looked up on PATH.

use std::ffi::{OsStr, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{audit, handoff, harden_process, hidden, pq, util, Config};

const REKEY: &str = "fastsecrets rekey";

const USAGE: &str = "usage: fastsecrets rekey

Re-encrypt every scope this machine can read to its recipients list as the list is
now: after you add a machine to recipients/ or take one off. Each scope is rebuilt
by 'fastsecrets edit --reencrypt', its env file and its logins file, in name order;
each file is committed, and pushed when there is a remote, on its own. A recovery
key that recovery.pub records is added to each list it rebuilds.

A scope this machine cannot read is named, with the command that finishes it on a
machine that can. A run that stops part way leaves the scopes it moved moved; the
report says which, and running it again finishes the rest.

To change this machine's own key, run it twice: add the new key to the lists and
run rekey; then switch the key file, take the old key off the lists, and run rekey
again. A list without this machine's key is refused, as edit refuses it.

The limit: rekey does not change what was already pushed. Old files stay in the git
history and on the remote under the old keys. If an old key is believed broken,
replace the values themselves at their providers.

Refused in an AI agent's shell: the person runs it in their own terminal.

exit status:
  0  every scope this machine reads was re-encrypted, or had nothing to re-encrypt
     (a scope it cannot read does not fail it)
  1  refused, or a scope failed, changed during the run, or is one this machine cannot
     read whose list was changed on this machine only
  2  usage error
";

pub fn main(args: &[OsString]) -> i32 {
    harden_process();
    if args.iter().any(|a| matches!(a.as_bytes(), b"-h" | b"--help")) {
        out!("{USAGE}");
        return 0;
    }
    if let Some(a) = args.first() {
        if a.as_bytes().starts_with(b"-") {
            errln!("{REKEY}: unknown option: {}", a.to_string_lossy());
        } else {
            errln!("{REKEY}: takes no arguments: it re-encrypts every scope this machine reads (got '{}')", a.to_string_lossy());
        }
        err!("{USAGE}");
        return 2;
    }
    let code = run();
    signals(Signals::Default);
    code
}

/// What became of one scope.
enum Done {
    /// `edit --reencrypt` exited 0. The list as it was right after the call returned.
    Moved(Option<Vec<u8>>),
    /// No store file, so nothing to re-encrypt.
    Nothing,
    /// The run of `edit` failed: how, for the report (`edit` said why).
    Failed(String),
    /// Not started: a signal came before it.
    NotStarted,
    /// This machine's key is not on its list.
    NotMine,
}

fn run() -> i32 {
    let cfg = Config::from_env();
    let store = &cfg.secrets_dir;
    // Step 1: the store's format file (plan D9), before anything else, as every checked
    // command; the hand-off's check does not cover a native command, or the `edit` it starts.
    if !crate::store::check(store) {
        return 1;
    }
    // Step 2: re-encrypting is how a machine is cut off, a person's command.
    if audit::agent_shell() {
        errln!("{REKEY}: refused in an AI agent's shell; ask the person to run 'fastsecrets rekey' in their own terminal");
        return 1;
    }
    // Step 3: the key, as `recovery init` checks it.
    if !cfg.age_key.is_file() {
        errln!("{REKEY}: no key at {}; create one with: fastsecrets key new", cfg.age_key.display());
        return 1;
    }
    let me = match hidden::load_key("rekey", &cfg.age_key) {
        Ok(k) => k.recipient().to_string(),
        Err(code) => return code,
    };

    // Step 4: the store lock, held until the report (each `edit` inherits it), and signals
    // noted, as `recovery init` has them while it drives `edit`: a signal stops the wait
    // for the lock, and between scopes no new one starts. Before the lock: its wait polls.
    signals(Signals::Note);
    let Some(lock) = StoreLock::take(store, REKEY) else {
        return 1;
    };

    // Every store file passes the policy (D3, plan 5.3 item 3) before any scope is
    // touched: one refused file stops the run, as `edit` would stop on it, scope by scope.
    let files = store.join("store");
    let names = match sorted_names(&files, b".age") {
        Ok(n) => n,
        Err(e) => {
            errln!("{REKEY}: cannot read {}: {}; no scope was touched", files.display(), e.kind());
            return 1;
        }
    };
    let mut refused = 0;
    for n in &names {
        // A file that cannot be read, or holds no age header, is not refused here (as
        // `_check`): the `edit` of its scope names it.
        let Ok(ct) = std::fs::read(files.join(n)) else { continue };
        let Ok(h) = pq::inspect(&ct) else { continue };
        if let Err(why) = pq::check(&h) {
            refused += 1;
            errln!(
                "{REKEY}: not read: store/{}: refused: {why}. Nothing is read from a store that holds a file this tool refuses; restore or remove that file with git",
                String::from_utf8_lossy(&util::sanitize(n.as_bytes()))
            );
        }
    }
    if refused > 0 {
        errln!("{REKEY}: no scope was touched");
        return 1;
    }

    // Step 5: the scopes. A list that does not pass stops the run before any is touched.
    let before = match read_scopes(store, &me) {
        Ok(s) => s,
        Err(mut lines) => {
            if let Some(l) = lines.last_mut() {
                l.push_str("; no scope was touched");
            }
            for l in &lines {
                errln!("{REKEY}: {l}");
            }
            return 1;
        }
    };
    if before.is_empty() {
        errln!("{REKEY}: the store has no recipients lists, so there is nothing to re-encrypt");
        return 0;
    }
    if before.iter().any(|s| s.mine && !s.files.is_empty()) {
        let edit = handoff::libexec_dir().map(|d| d.join("fastsecrets-edit"));
        if !edit.as_ref().is_ok_and(|p| p.is_file()) {
            let at = edit.map(|p| p.display().to_string()).unwrap_or_else(|why| why);
            errln!("{REKEY}: re-encrypting needs the helper scripts, and there is none at {at}; no scope was touched");
            return 1;
        }
    }

    // Steps 6 and 7: each scope this machine reads, in name order, through `edit`.
    let mut done: Vec<Done> = Vec::with_capacity(before.len());
    for s in &before {
        if !s.mine {
            done.push(Done::NotMine);
            continue;
        }
        if s.files.is_empty() {
            done.push(Done::Nothing);
            continue;
        }
        if interrupted() {
            done.push(Done::NotStarted);
            continue;
        }
        // An env file: `edit` does the logins file itself, after it.
        let env = s.files.iter().any(|f| f.as_os_str().as_bytes().ends_with(b".env.age"));
        let args: Vec<&OsStr> = if env {
            vec![OsStr::new("--reencrypt"), OsStr::new(&s.name)]
        } else {
            vec![OsStr::new("--reencrypt"), OsStr::new("--logins"), OsStr::new(&s.name)]
        };
        errln!("{REKEY}: scope {}: re-encrypting it to its list", s.name);
        let ran = handoff::spawn_and_wait("edit", &args, &[("_FASTSECRETS_LOCK_HELD", "1")], Some(lock.0.as_raw_fd()));
        // What `edit` installed: the list right after it returned (its pulls included).
        let installed = std::fs::read(&s.list).ok();
        done.push(match ran {
            Ok(st) if st.success() => Done::Moved(installed),
            Ok(st) => Done::Failed(match (st.code(), std::os::unix::process::ExitStatusExt::signal(&st)) {
                (Some(c), _) => format!("exit {c}"),
                (None, Some(sig)) => format!("ended by signal {sig}"),
                (None, None) => "no exit code".into(),
            }),
            Err(why) => {
                errln!("{REKEY}: scope {}: {why}", s.name);
                Done::Failed("it did not start".into())
            }
        });
    }

    // Step 8: the scopes again, still under the lock: each `edit` pulls, and a pull may
    // bring a scope or change a list after that scope's `edit` ran. A scope that was not
    // there before, and a scope whose list is not what it was left at (the list `edit`
    // installed for one it moved, the list as first read for the rest), changed during the
    // run. A failed scope is reported as failed.
    let mut changed: Vec<String> = Vec::new();
    let mut late_lines: Vec<String> = Vec::new();
    match read_scopes(store, &me) {
        Ok(after) => {
            for (s, d) in before.iter().zip(&done) {
                let left = match d {
                    Done::Moved(installed) => installed.as_deref(),
                    Done::Nothing | Done::NotMine => Some(s.text.as_slice()),
                    Done::Failed(_) | Done::NotStarted => continue,
                };
                let now = after.iter().find(|a| a.name == s.name).map(|a| a.text.as_slice());
                if now.is_none() || now != left {
                    changed.push(s.name.clone());
                }
            }
            changed.extend(after.iter().filter(|a| !before.iter().any(|b| b.name == a.name)).map(|a| a.name.clone()));
        }
        // A list a pull brought that does not pass: named, and the run exits 1.
        Err(lines) => late_lines = lines,
    }
    // A list this machine cannot read and changed here, not committed: that change reaches
    // no other machine until it is committed and pushed.
    let git = Git(store);
    let local_only = |s: &Scope| {
        git.output(&["status", "--porcelain", "--", &format!("recipients/{}.txt", s.name)]).is_some_and(|o| !o.is_empty())
    };
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut fine = true;
    for (s, d) in before.iter().zip(&done) {
        if changed.contains(&s.name) {
            continue;
        }
        let line = match d {
            Done::Moved(_) => "moved".to_string(),
            Done::Nothing => "nothing to re-encrypt".to_string(),
            Done::Failed(how) => {
                fine = false;
                format!("failed ({how})")
            }
            Done::NotStarted => {
                fine = false;
                "not started: stopped by a signal".to_string()
            }
            // Nothing to finish elsewhere: no file was written to the old list.
            Done::NotMine if s.files.is_empty() => "nothing to re-encrypt".to_string(),
            Done::NotMine => {
                let logins = if s.files.iter().any(|f| f.as_os_str().as_bytes().ends_with(b".env.age")) { "" } else { " --logins" };
                let mut l = format!("not readable here; finish it from a machine that reads it with: fastsecrets edit --reencrypt{logins} {}", s.name);
                if local_only(s) {
                    fine = false;
                    l.push_str("; its list was changed on this machine only: make the same change there");
                }
                l
            }
        };
        lines.push((s.name.clone(), line));
    }
    for n in &changed {
        fine = false;
        lines.push((n.clone(), "changed during the run; run fastsecrets rekey again".to_string()));
    }
    if !late_lines.is_empty() {
        fine = false;
    }
    drop(lock);

    // Step 9: the report, one line for each scope in name order, then the limit (plan 5.8
    // item 3).
    lines.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (name, line) in &lines {
        errln!("{REKEY}: scope {name}: {line}");
    }
    for l in &late_lines {
        errln!("{REKEY}: after the run: {l}; run fastsecrets rekey again");
    }
    errln!("{REKEY}: rekey does not change what was already pushed: old files stay in the git history under the old keys");
    // Step 10.
    if fine {
        0
    } else {
        1
    }
}

// ---- the scopes, the store lock, git and signals --------------------------------------
// W7 phase 2: shared. Copies of `recovery.rs` (`Scope` with the list's bytes added), kept
// here until that file can be changed; phase 2 makes them `pub(crate)` there and drops
// these.

/// A scope, as `recipients/<name>.txt` names it.
// W7 phase 2: shared
struct Scope {
    name: String,
    list: PathBuf,
    /// The list's bytes, as read and parsed here.
    text: Vec<u8>,
    /// This machine's key is on the list: it can read and re-encrypt the scope's files.
    mine: bool,
    /// Its store files that exist, env first.
    files: Vec<PathBuf>,
}

/// Every `recipients/<scope>.txt`, byte-sorted (bash's glob order in the C locale). Each
/// must be a scope name and parse as a recipients list (D4): a list that does not is a
/// stop, because then nobody can say whether this machine is on it. So is a folder or a
/// store file that cannot be looked at: only "not there" means not there, or a scope with
/// a file would be taken for an empty one, listed and never re-encrypted. The lines say
/// what failed; the caller says what that leaves.
// W7 phase 2: shared
fn read_scopes(store: &Path, me: &str) -> Result<Vec<Scope>, Vec<String>> {
    let dir = store.join("recipients");
    let names = sorted_names(&dir, b".txt").map_err(|e| vec![format!("cannot read {}: {}", dir.display(), e.kind())])?;
    let mut out = Vec::new();
    for n in names {
        let b = n.as_bytes();
        let name = &b[..b.len() - 4];
        if name.is_empty() || !name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-') {
            return Err(vec![format!(
                "recipients/{}: not a scope name (letters, digits, _ and - only)",
                String::from_utf8_lossy(&util::sanitize(b))
            )]);
        }
        let name = String::from_utf8_lossy(name).into_owned();
        let list = dir.join(&n);
        let text = std::fs::read(&list).map_err(|e| vec![format!("cannot read {}: {}", list.display(), e.kind())])?;
        let r = pq::parse_recipients(&text).map_err(|why| vec![format!("recipients/{name}.txt: {why}")])?;
        let mut files = Vec::new();
        for k in ["env", "logins"] {
            let p = store.join("store").join(format!("{name}.{k}.age"));
            match std::fs::symlink_metadata(&p) {
                Ok(_) => files.push(p),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(vec![format!("cannot look at {}: {}", p.display(), e.kind())]),
            }
        }
        out.push(Scope { mine: r.contains(me), name, list, text, files });
    }
    Ok(out)
}

/// The entries of `dir` that end in `suffix` and do not start with `.`, byte-sorted (bash's
/// glob order in the C locale). A folder that is not there has none; any other error (a
/// folder that cannot be listed, an entry that cannot be read) is returned, never taken
/// for an empty folder.
// W7 phase 2: shared
fn sorted_names(dir: &Path, suffix: &[u8]) -> std::io::Result<Vec<OsString>> {
    let mut v: Vec<OsString> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<_>>()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    v.retain(|n| n.as_bytes().ends_with(suffix) && !n.as_bytes().starts_with(b"."));
    v.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(v)
}

/// The store lock, held for as long as this value lives (the kernel drops it when the
/// process dies, however it dies): flock(2), exclusive, on `<store>/.edit.lock`, the lock
/// bash takes (`_lock_acquire`).
// W7 phase 2: shared
struct StoreLock(std::fs::File);

impl StoreLock {
    /// `_lock_acquire`: one try, then the "waiting" line and one try a second for
    /// FASTSECRETS_LOCK_WAIT seconds (default 120), then the "giving up" line. None after
    /// a line that says why.
    fn take(store: &Path, who: &str) -> Option<StoreLock> {
        let path = store.join(".edit.lock");
        // A directory here is a lock left by version 1 (bash: `[ -d ] && rm -rf`, which
        // removes a link to one, not what it leads to).
        if std::fs::metadata(&path).is_ok_and(|m| m.is_dir()) {
            let _ = if std::fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                std::fs::remove_file(&path)
            } else {
                std::fs::remove_dir_all(&path)
            };
        }
        let Ok(f) = std::fs::OpenOptions::new().append(true).create(true).open(&path) else {
            errln!("{who}: cannot open {}", path.display());
            return None;
        };
        let wait: u64 = util::env_nonempty("FASTSECRETS_LOCK_WAIT").and_then(|v| v.to_str()?.parse().ok()).unwrap_or(120);
        // SAFETY: flock on a descriptor this File owns.
        let try_lock = || unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        if !try_lock() {
            errln!("{who}: waiting for another edit to finish...");
            // A signal (Ctrl-C) during the wait stops it, as it stops bash's: noted, then
            // seen within a second.
            let got = (0..wait).any(|_| {
                std::thread::sleep(std::time::Duration::from_secs(1));
                interrupted() || try_lock()
            });
            if interrupted() {
                errln!("{who}: stopped by a signal while waiting; nothing changed");
                return None;
            }
            if !got {
                errln!("{who}: another edit still holds the store after {wait}s; giving up, nothing changed");
                return None;
            }
        }
        Some(StoreLock(f))
    }
}

/// The caller's git on the store (`git -C <store>`), standard input closed.
// W7 phase 2: shared
struct Git<'a>(&'a Path);

impl Git<'_> {
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new("git");
        c.arg("-C").arg(self.0).args(args).stdin(Stdio::null());
        c
    }

    /// Its standard output, when it succeeded.
    fn output(&self, args: &[&str]) -> Option<Vec<u8>> {
        self.cmd(args).stderr(Stdio::null()).output().ok().filter(|o| o.status.success()).map(|o| o.stdout)
    }
}

// W7 phase 2: shared
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn note_signal(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

// W7 phase 2: shared
fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

// W7 phase 2: shared (recovery.rs also has `Ignore`)
#[derive(Clone, Copy)]
enum Signals {
    Default,
    /// Noted, and acted on where nothing is half done. Without SA_RESTART. A program this
    /// process starts gets the default (exec resets a caught signal), so an `edit` it
    /// waits for handles its own, while this process lives on and keeps the lock until the
    /// helper is done.
    Note,
}

/// INT, TERM and HUP.
// W7 phase 2: shared
fn signals(how: Signals) {
    let handler = match how {
        Signals::Default => libc::SIG_DFL,
        Signals::Note => note_signal as extern "C" fn(libc::c_int) as libc::sighandler_t,
    };
    for s in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: a zeroed sigaction is valid; the handler only stores to an atomic.
        unsafe {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = handler;
            libc::sigemptyset(&mut act.sa_mask);
            libc::sigaction(s, &act, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scopes are read in byte order, each with the bytes of its list as read, its
    /// store files env first, and whether this machine's key is on it.
    #[test]
    fn read_scopes_keeps_each_list_as_read() {
        let dir = crate::testutil::TempDir::new("rekey-scopes");
        let store = dir.path();
        std::fs::create_dir_all(store.join("recipients")).unwrap();
        std::fs::create_dir_all(store.join("store")).unwrap();
        let (_, mine) = pq::generate_key();
        let (_, other) = pq::generate_key();
        let lists = [("b", format!("# me\n{mine}\n")), ("a", format!("{other}")), ("c", format!("{mine}\n{other}\n"))];
        for (n, text) in &lists {
            std::fs::write(store.join("recipients").join(format!("{n}.txt")), text).unwrap();
        }
        std::fs::write(store.join("store/b.logins.age"), b"x").unwrap();
        std::fs::write(store.join("store/b.env.age"), b"x").unwrap();
        let got = read_scopes(store, &mine).unwrap();
        let names: Vec<&str> = got.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        for s in &got {
            let want = &lists.iter().find(|(n, _)| *n == s.name).unwrap().1;
            assert_eq!(s.text, want.as_bytes(), "{}", s.name);
        }
        assert_eq!(got.iter().map(|s| s.mine).collect::<Vec<_>>(), [false, true, true]);
        let files: Vec<String> = got[1].files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(files, ["b.env.age", "b.logins.age"]);
        assert!(got[0].files.is_empty() && got[2].files.is_empty());
        // A list that does not parse stops the reading, named.
        std::fs::write(store.join("recipients/d.txt"), "not a recipient\n").unwrap();
        let why = read_scopes(store, &mine).err().unwrap();
        assert!(why[0].starts_with("recipients/d.txt: line 1: not a post-quantum recipient"), "{why:?}");
    }
}
