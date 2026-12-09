//! `fastsecrets key` and `fastsecrets key new [--file]`: this machine's key, shown or made
//! inside the binary (plan 5.2, D13), so no key and no key text ever passes through a
//! shell. Answered before the hand-off (src/lib.rs).
//!
//! `key new` runs git for its path check (as does `recovery init`, src/recovery.rs, for the
//! same check and its store), the caller's git, found on PATH as the bash helpers find it.
//! The reader and the hand-off never look anything up on PATH.

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::chipread::{self, Failure};
use crate::{audit, decrypt, harden_process, hidden, keyfile, pq, util, Config, STDOUT_CLOSED_AT_EXEC};

const USAGE: &str = "usage: fastsecrets key
       fastsecrets key new [--file]

  fastsecrets key        print this machine's public key (its line in recipients/) on
                         stdout, and what kind of key it is on stderr
  fastsecrets key new    create this machine's key at $FASTSECRETS_KEY. On a Mac that
                         can hold one, a post-quantum Secure Enclave key: the file is a
                         handle that only this Mac's chip can use. Anywhere else, a
                         post-quantum key file that only you can read.
     --file              a key file, without asking the chip

key new refuses, before any key is made: anything already at that path (a key is never
replaced in place), a path inside the store, a folder that other users can write to, and
a path inside a git work tree that git does not ignore. On a Mac a key file is kept out
of Time Machine backups. A Secure Enclave key cannot be copied or backed up: make the
recovery key next (fastsecrets recovery init).

A new key decrypts nothing until its public key is added to recipients/<scope>.txt on a
machine that already has access, followed by: fastsecrets edit --reencrypt <scope>

exit status:
  0  done
  1  no key, refused, or the chip helper failed (nothing is made)
  2  usage error

environment:
  FASTSECRETS_KEY   default $HOME/.fastsecrets/key.txt
  FASTSECRETS_DIR   default $HOME/.fastsecrets/store (a key is never made inside it)
";

const NEW: &str = "fastsecrets key new";

pub fn main(args: &[OsString]) -> i32 {
    harden_process();
    let (mut new, mut file) = (false, false);
    // In order, as the 0.6.0 script read them: `-h` after a bad word is still a usage error.
    for a in args {
        match a.as_bytes() {
            b"-h" | b"--help" => {
                out!("{USAGE}");
                return 0;
            }
            b"-V" | b"--version" => {
                outln!("fastsecrets {}", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            b"new" => new = true,
            b"--file" => file = true,
            _ => {
                errln!("fastsecrets key: unknown argument: {}", a.to_string_lossy());
                err!("{USAGE}");
                return 2;
            }
        }
    }
    let cfg = Config::from_env();
    if new {
        make(&cfg, file)
    } else {
        show(&cfg.age_key)
    }
}

/// `fastsecrets key`: the same operation as the hidden `_pubkey`, plus one line on what kind
/// of key it is. A chip key's recipient comes from its file (W4b's checks); no helper starts.
fn show(path: &Path) -> i32 {
    // As 0.6.0: anything but a file there is "no key".
    if !path.is_file() {
        errln!("fastsecrets key: no key at {}; create one with: fastsecrets key new", path.display());
        return 1;
    }
    let key = match hidden::load_key("key", path) {
        Ok(k) => k,
        Err(code) => return code,
    };
    match &key {
        keyfile::Key::File(_) => {
            errln!("fastsecrets key: plain key file at {} (anything that can read it can decrypt)", path.display())
        }
        keyfile::Key::Chip(_) => errln!(
            "fastsecrets key: Secure Enclave key (cannot leave this Mac); the file at {} is a handle only this Mac's chip can use",
            path.display()
        ),
    }
    print_line("fastsecrets key", key.recipient())
}

fn print_line(op: &str, line: &str) -> i32 {
    let written = !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed)
        && std::io::stdout().write_all(format!("{line}\n").as_bytes()).is_ok();
    if written {
        0
    } else {
        errln!("{op}: cannot write to standard output");
        1
    }
}

fn stop(lines: &[String]) -> i32 {
    for l in lines {
        errln!("{NEW}: {l}");
    }
    1
}

/// `fastsecrets key new [--file]` (plan 5.2). Nothing is written before step 6.
fn make(cfg: &Config, force_file: bool) -> i32 {
    // 1. The path rules, before anything else.
    let path = match check_path(&cfg.age_key, &cfg.secrets_dir) {
        Ok(p) => p,
        Err(lines) => return stop(&lines),
    };
    // 2. Which kind (D19): a chip key only when the helper says yes.
    let chip = match which_kind(force_file) {
        Ok(chip) => chip,
        Err(line) => return stop(&[line]),
    };
    // 3. Make it in memory.
    let made = if chip { make_chip() } else { Ok(pq::generate_key()) };
    let (text, recipient) = match made {
        Ok(m) => m,
        Err(line) => return stop(&[line]),
    };
    // 4. Read it back with the reader's own parser, from memory: what is written must be
    // exactly what a read accepts.
    let key = match read_back(text.as_bytes(), &recipient) {
        Ok(k) => k,
        Err(why) => return stop(&[format!("{why}; nothing was written")]),
    };
    // 5. Prove it works before anyone adds it to a recipients list.
    if let Err(why) = prove(&key, &recipient) {
        return stop(&[format!("{why}; nothing was written")]);
    }
    // 6. Write it.
    let parent = path.parent().unwrap_or(Path::new("/"));
    let tightened = tighten_default_folder(parent);
    if !audit::ensure_dir(parent) {
        return stop(&[format!("cannot create {}; nothing was written", parent.display())]);
    }
    if let Some(line) = tightened {
        errln!("{NEW}: {line}");
    }
    match write_new(&path, text.as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return stop(&[
                format!("something appeared at {} while this key was made; a key is never replaced in place", path.display()),
                "nothing was written; to make a second one, point FASTSECRETS_KEY at a new path".into(),
            ])
        }
        Err(e) => return stop(&[format!("cannot write {}: {}; nothing was kept", path.display(), e.kind())]),
    }
    drop(text);
    if key.chip().is_some() {
        errln!("{NEW}: created a Secure Enclave key at {}; the file is a handle only this Mac's chip can use", path.display());
        // The helper that stays running is the default for a chip key (plan 5.9): said here,
        // with how to turn it off, or that the user already did (the gate a read uses).
        if crate::chipserve::marker(&cfg.state_dir).on() {
            errln!(
                "{NEW}: chip reads use a small helper that stays running for your user and exits after 10 minutes without a read; turn it off: fastsecrets chip-helper off"
            );
        } else {
            errln!("{NEW}: fast chip reads are off on this Mac (fastsecrets chip-helper on turns them on)");
        }
        // 7. A chip key's file is left in backups: it opens nothing on another Mac.
        errln!("{NEW}: left in Time Machine backups: the file opens nothing on another Mac");
    } else {
        errln!("{NEW}: created a file key at {}", path.display());
        // 7. Time Machine: a key file in a backup is a key anyone with the backup can use.
        if let Some(line) = backup_line(&path) {
            errln!("{NEW}: {line}");
        }
    }
    // 8. What is next.
    errln!("{NEW}: on a machine that already has access, add this public key to");
    errln!("{NEW}: recipients/<scope>.txt and run: fastsecrets edit --reencrypt <scope>");
    if key.chip().is_some() {
        errln!("{NEW}: a Secure Enclave key cannot be copied or backed up, so if this Mac is lost, so is the key;");
        errln!("{NEW}: make the recovery key next: fastsecrets recovery init");
    }
    print_line(NEW, &recipient)
}

/// Step 5 for either kind: a random probe encrypted to the new recipient opens with the
/// new key through the reader's own decrypt path. For a chip key that is one helper start
/// and the P-256 step, with the reader's failure rules (W4b), and a failure names why.
fn prove(key: &keyfile::Key, recipient: &str) -> Result<(), String> {
    const FAILED: &str = "the new key did not decrypt its own test message";
    match key {
        keyfile::Key::File(k) => self_test(recipient, &decrypt::Decrypter::new(k)).then_some(()).ok_or_else(|| FAILED.into()),
        keyfile::Key::Chip(k) => {
            let id = chipread::ChipIdentity::new(k, chipread::SystemBackend::new());
            if self_test(recipient, &decrypt::Decrypter::chip(&id)) {
                return Ok(());
            }
            Err(match id.failure() {
                Some(f) => format!("{FAILED}: {} (helper: {})", f.reason(), chipread::helper_shown().display()),
                None => FAILED.into(),
            })
        }
    }
}

/// Step 4: the key text read by the reader's own key file parser must give the key that
/// was made.
fn read_back(text: &[u8], recipient: &str) -> Result<keyfile::Key, &'static str> {
    match keyfile::parse(text) {
        Ok(k) if k.recipient() == recipient => Ok(k),
        _ => Err("the new key does not read back as the key that was made"),
    }
}

/// Step 5: a random probe encrypted to `recipient` with the core opens through the
/// reader's own decrypt path. The probe is never printed.
fn self_test(recipient: &str, d: &decrypt::Decrypter) -> bool {
    let mut probe = Zeroizing::new([0u8; 32]);
    util::random_bytes(&mut probe[..]);
    let Ok(list) = pq::parse_recipients(recipient.as_bytes()) else { return false };
    let Ok(ct) = pq::encrypt(&probe[..], &list) else { return false };
    matches!(d.decrypt(&ct).outcome, decrypt::Outcome::Plain(p) if p.as_slice() == &probe[..])
}

/// How a refusal of the path rules tells the user to choose another path: `key new` names
/// its variable, `recovery init` its `--out` option.
pub(crate) struct Redirect {
    /// The second line when the path is inside the store.
    pub outside: &'static str,
    /// The end of the second line when another rule refuses it.
    pub elsewhere: &'static str,
}

const KEY_PATH: Redirect = Redirect { outside: "point FASTSECRETS_KEY outside it", elsewhere: "point FASTSECRETS_KEY elsewhere" };

/// The path rules of `key new` (plan 5.2 item 2, the brief's step 1), in order. Returns the
/// path to write (made absolute, links not resolved), or the lines of the refusal.
fn check_path(key: &Path, store: &Path) -> Result<PathBuf, Vec<String>> {
    let path = std::path::absolute(key).map_err(|e| vec![format!("cannot use the path {}: {}", key.display(), e.kind())])?;
    let shown = path.display();
    // Anything already there: a file, a folder, a link, a link that leads nowhere.
    match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => {
            return Err(vec![
                format!("something already exists at {shown}; a key is never replaced in place"),
                "to make a second one, point FASTSECRETS_KEY at a new path".into(),
            ])
        }
        Err(e) => return Err(vec![format!("cannot look at {shown}: {}", e.kind())]),
    }
    let (folder, real) = check_place(&path, store, &KEY_PATH)?;
    // The folder the key goes into, or the nearest one above it that exists: another user
    // who can write there could swap the file, or a folder above it, for their own.
    // Ceiling: only that one folder is checked. A folder further up that others can write,
    // or a link in the path as given that sits in such a folder, is not. The upgrade: walk
    // each component of the path as given and refuse a folder others can write unless it
    // is sticky and owned by the user or root.
    let mode = std::fs::metadata(&folder).map(|m| m.mode()).unwrap_or(0o777);
    if mode & 0o022 != 0 {
        return Err(vec![
            format!("{} can be written by other users (mode {:o}), who could swap the key file", folder.display(), mode & 0o7777),
            format!("make it private first (chmod go-w {}), or {}", folder.display(), KEY_PATH.elsewhere),
        ]);
    }
    git_ignores(&folder, &real, &shown.to_string(), &KEY_PATH)?;
    Ok(path)
}

/// The rules on where a key file may go that `key new` and `recovery init --out` share:
/// a path a file can have, folders that can be followed, outside the store (by real
/// paths: the store may not exist yet, or be reached through a link). `path` is absolute.
/// Returns the nearest folder that exists (real) and the file's real path.
fn check_place(path: &Path, store: &Path, redirect: &Redirect) -> Result<(PathBuf, PathBuf), Vec<String>> {
    let shown = path.display();
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(vec![format!("{shown} is not a path a file can have")]);
    };
    let (folder, below) = resolve(parent).map_err(|why| vec![why])?;
    let real = below.iter().fold(folder.clone(), |p, n| p.join(n)).join(name);
    let store_abs = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
    let store_real = match resolve(&store_abs) {
        Ok((f, b)) => b.iter().fold(f, |p, n| p.join(n)),
        Err(why) => return Err(vec![format!("cannot tell whether {shown} is inside the store: {why}")]),
    };
    if inside(&real, &store_real) {
        return Err(vec![
            format!("{shown} is inside the store ({}): the key would go wherever the store goes", store_abs.display()),
            redirect.outside.into(),
        ]);
    }
    Ok((folder, real))
}

/// The path rules of `recovery init --out` (`path` absolute): `key new`'s, except the one on
/// a folder others can write, because a USB stick usually mounts that way and the file is
/// locked with the passphrase. What is already at the path is the caller's to judge.
pub(crate) fn check_recovery_path(path: &Path, store: &Path, redirect: &Redirect) -> Result<(), Vec<String>> {
    let (folder, real) = check_place(path, store, redirect)?;
    git_ignores(&folder, &real, &path.display().to_string(), redirect)
}

/// The nearest folder at or above `dir` that exists (links followed), as a real path, and
/// the names below it that do not exist yet. Refused: something there that is not a
/// folder, a link that leads nowhere, and `..` below a folder that does not exist yet
/// (where it leads depends on folders not made yet).
fn resolve(dir: &Path) -> Result<(PathBuf, Vec<OsString>), String> {
    let mut cur = dir.to_path_buf();
    let mut below = Vec::new();
    loop {
        match std::fs::metadata(&cur) {
            Ok(m) if m.is_dir() => {
                let real = std::fs::canonicalize(&cur).map_err(|e| format!("cannot resolve {}: {}", cur.display(), e.kind()))?;
                below.reverse();
                return Ok((real, below));
            }
            Ok(_) => return Err(format!("{} is not a folder", cur.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(&cur).is_ok() {
                    return Err(format!("{} is a link that leads nowhere", cur.display()));
                }
                let Some(name) = cur.file_name().map(|n| n.to_os_string()) else {
                    return Err(format!("{} has a .. below a folder that does not exist yet", dir.display()));
                };
                below.push(name);
                cur.pop();
            }
            Err(e) => return Err(format!("cannot look at {}: {}", cur.display(), e.kind())),
        }
    }
}

/// Is `path` at or below `top`, compared by component. On a Mac, letters compare without
/// case, as the default file system does: `Store` and `store` are one folder there.
fn inside(path: &Path, top: &Path) -> bool {
    let mut p = path.components();
    top.components().all(|t| {
        p.next().is_some_and(|c| {
            let (a, b) = (c.as_os_str().as_bytes(), t.as_os_str().as_bytes());
            if cfg!(target_os = "macos") {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        })
    })
}

/// The git rule: walk up from `folder` (a real, existing folder) looking for `.git`, a
/// folder or a file (a worktree or a separate git dir). Only when one is found, ask git
/// whether it ignores `real`: ignored is fine, not ignored stops, and a git that is
/// missing or fails stops too, because then nobody confirmed it. git is looked up on PATH,
/// as the bash helpers find it: with `recovery init`'s store git calls, the only lookups.
fn git_ignores(folder: &Path, real: &Path, shown: &str, redirect: &Redirect) -> Result<(), Vec<String>> {
    let Some(top) = folder.ancestors().find(|a| std::fs::symlink_metadata(a.join(".git")).is_ok()) else {
        return Ok(());
    };
    // The caller's variables that would point git at another repository, index or object
    // store than the one found here, or add settings: the list `git rev-parse
    // --local-env-vars` prints (git 2.54.0), and the config ones it leaves out.
    const CALLER_GIT_VARS: [&str; 17] = [
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_OBJECT_DIRECTORY",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_GRAFT_FILE",
        "GIT_INDEX_FILE",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_REPLACE_REF_BASE",
        "GIT_PREFIX",
        "GIT_SHALLOW_FILE",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_SYSTEM",
    ];
    let mut git = Command::new("git");
    for v in CALLER_GIT_VARS {
        git.env_remove(v);
    }
    let status = git
        .arg("-C")
        .arg(folder)
        .args(["check-ignore", "-q", "--"])
        .arg(real)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let rel = real.strip_prefix(top).map(|r| format!("/{}", r.display())).unwrap_or_default();
    match status.map(|s| s.code()) {
        Ok(Some(0)) => Ok(()),
        Ok(Some(1)) => Err(vec![
            format!("{shown} is inside the git work tree at {}, and git does not ignore it: a commit there could take the key", top.display()),
            format!("add it to that repository's .gitignore (for example the line {rel}), or {}", redirect.elsewhere),
        ]),
        _ => Err(vec![
            format!(
                "{shown} is inside the git work tree at {}, and git could not confirm that it ignores it (git is missing or failed)",
                top.display()
            ),
            format!("fix git there, or {}", redirect.elsewhere),
        ]),
    }
}

/// The rule from the W3 review: the default home folder `~/.fastsecrets` that already
/// exists, is the user's own and is open to group or others (a `git clone` of the store
/// made it first) is made 700. A link there, and any other folder, is used as it is.
/// Returns the line that says so.
fn tighten_default_folder(parent: &Path) -> Option<String> {
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
    let default = std::path::absolute(Path::new(&home).join(".fastsecrets")).ok()?;
    if parent != default {
        return None;
    }
    let m = std::fs::symlink_metadata(parent).ok()?;
    // SAFETY: geteuid has no preconditions.
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 == 0 {
        return None;
    }
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).ok()?;
    Some(format!("{} was open to other users (mode {:o}); made it private (700)", parent.display(), m.mode() & 0o7777))
}

/// Exclusive create, no link followed, mode 600, written whole and synced, and then its
/// folder synced too (`sync_folder`), so the new name survives a crash as well as the bytes
/// (B4). A failure after the create removes the file this run made, and only that one: a
/// file that was there first is never touched (the create fails with AlreadyExists).
/// `key new` and `recovery init --out` write through here.
pub(crate) fn write_new(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let folder = path.parent().unwrap_or(Path::new("/"));
    let res = f.write_all(text).and_then(|()| f.sync_all()).and_then(|()| sync_folder(folder));
    if res.is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
    }
    res
}

/// The two steps of a folder sync.
#[derive(Clone, Copy, Debug)]
enum FolderSync {
    Open,
    Sync,
}

/// Which failures of a folder sync are not failures of the write (PostgreSQL's
/// `fsync_fname_ext` rule): opening the folder with "permission denied" (a folder the user
/// may write but not read, mode 300: the write itself worked), and a sync answered with
/// EINVAL or ENOTSUP/EOPNOTSUPP (a file system that cannot sync a folder, as a USB stick's
/// may). Each only at its own step; every other error is a failed write. Compared as
/// numbers: ENOTSUP and EOPNOTSUPP are one value on Linux and two on a Mac.
fn folder_sync_tolerated(step: FolderSync, e: &std::io::Error) -> bool {
    match (step, e.raw_os_error()) {
        (FolderSync::Open, Some(n)) => n == libc::EACCES,
        (FolderSync::Sync, Some(n)) => n == libc::EINVAL || n == libc::ENOTSUP || n == libc::EOPNOTSUPP,
        (_, None) => false,
    }
}

/// Syncs a folder, so a name just made in it survives a crash. Failures that say only that
/// this folder cannot be synced are not errors (`folder_sync_tolerated`).
fn sync_folder(folder: &Path) -> std::io::Result<()> {
    let f = match std::fs::File::open(folder) {
        Ok(f) => f,
        Err(e) if folder_sync_tolerated(FolderSync::Open, &e) => return Ok(()),
        Err(e) => return Err(e),
    };
    match f.sync_all() {
        Err(e) if folder_sync_tolerated(FolderSync::Sync, &e) => Ok(()),
        r => r,
    }
}

/// Step 2 (D19): true for a chip key. `--file` asks nothing. Otherwise the helper in this
/// binary's own version folder is asked: yes is a chip key; each of the three "no" answers
/// is a key file and one line that says which; a failure is the one line of the refusal,
/// never a silent key file.
#[cfg(target_os = "macos")]
fn which_kind(force_file: bool) -> Result<bool, String> {
    if force_file {
        return Ok(false);
    }
    let helper = chipread::helper_path();
    let answer = match &helper {
        Some(h) => crate::chip_macos::probe(h),
        None => Ok(chipread::Probe::NotInstalled),
    };
    // `probe` says "not installed" whenever no file can be started at the path. Something
    // there all the same (a link that leads nowhere, a folder), or a path that cannot be
    // looked at, is a helper that will not start: a stop, never a silent key file.
    let there = |h: &Path| !std::fs::symlink_metadata(h).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
    let answer = match answer {
        Ok(chipread::Probe::NotInstalled) if helper.as_deref().is_some_and(there) => Err(chipread::Fault::CannotStart),
        a => a,
    };
    match answer {
        Ok(chipread::Probe::Yes) => Ok(true),
        Ok(no) => {
            errln!("{NEW}: Secure Enclave key: {}; making a key file instead", no.line(&chipread::helper_shown()));
            Ok(false)
        }
        Err(f) => Err(helper_failed("cannot ask whether this Mac can hold a Secure Enclave key", f)),
    }
}

/// Step 2 (D19): off a Mac there is no chip, so always a key file.
#[cfg(not(target_os = "macos"))]
fn which_kind(_force_file: bool) -> Result<bool, String> {
    Ok(false)
}

/// The one line of a helper failure in steps 2 and 3: why, the helper's path, and the way
/// to a key file.
#[cfg(target_os = "macos")]
fn helper_failed(what: &str, f: chipread::Fault) -> String {
    format!(
        "{what}: {} (helper: {}); nothing was made; for a key file instead: fastsecrets key new --file",
        f.reason(),
        chipread::helper_shown().display()
    )
}

/// Step 3 for a chip key: the helper makes it in the chip (access control "none"), and
/// W4b's render function writes its key file text, in memory.
#[cfg(target_os = "macos")]
fn make_chip() -> Result<(Zeroizing<String>, String), String> {
    const WHAT: &str = "cannot make a Secure Enclave key";
    // The probe said yes, so the path resolved; an empty one is "not installed".
    let helper = chipread::helper_path().unwrap_or_default();
    let made = crate::chip_macos::make_key(&helper).map_err(|f| helper_failed(WHAT, f))?;
    // The render errors are fixed text: nothing of the blobs is in them.
    crate::chipkey::render(&made.p256_blob, &made.mlkem_blob, &made.mlkem_public, &made.p256_x963, util::now_secs()).map_err(|why| {
        format!(
            "{WHAT}: the chip helper's new key is refused ({why}) (helper: {}); nothing was made; for a key file instead: fastsecrets key new --file",
            chipread::helper_shown().display()
        )
    })
}

/// Off a Mac `which_kind` never says chip.
#[cfg(not(target_os = "macos"))]
fn make_chip() -> Result<(Zeroizing<String>, String), String> {
    Err("there is no Secure Enclave off a Mac; nothing was made".into())
}

/// Step 7 on a Mac: the line that says whether the new key file is out of Time Machine
/// backups.
#[cfg(target_os = "macos")]
fn backup_line(path: &Path) -> Option<String> {
    Some(if exclude_from_backups(path) {
        "kept out of Time Machine backups: a Mac restored from a backup gets the store but not this key, \
         and needs a new key added from another machine, or the recovery key"
            .into()
    } else {
        "Time Machine could not exclude it, so a backup will hold this key: anyone with the backup can decrypt".into()
    })
}

/// Off a Mac there is no Time Machine.
#[cfg(not(target_os = "macos"))]
fn backup_line(_path: &Path) -> Option<String> {
    None
}

/// `tmutil addexclusion` (by its full path, no lookup), then `tmutil isexcluded` says
/// whether the file is out of backups now. A folder Time Machine already skips (a temp
/// folder) reads as excluded either way; the tests look at the exclusion mark itself.
#[cfg(target_os = "macos")]
fn exclude_from_backups(path: &Path) -> bool {
    const TMUTIL: &str = "/usr/bin/tmutil";
    let quiet = |c: &mut Command| {
        c.stdin(Stdio::null()).stderr(Stdio::null());
    };
    let mut add = Command::new(TMUTIL);
    add.arg("addexclusion").arg(path).stdout(Stdio::null());
    quiet(&mut add);
    let _ = add.status();
    let mut check = Command::new(TMUTIL);
    check.arg("isexcluded").arg(path);
    quiet(&mut check);
    check.output().is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"[Excluded]"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Step 4 refuses key text that reads as another key than the one made.
    #[test]
    fn read_back_wants_the_key_that_was_made() {
        let (text, recipient) = pq::generate_key();
        let (_, other) = pq::generate_key();
        assert!(read_back(text.as_bytes(), &recipient).is_ok());
        assert!(read_back(text.as_bytes(), &other).is_err());
        assert!(read_back(b"# nothing\n", &recipient).is_err());
    }

    /// Step 5 passes only when the probe opens with the new key.
    #[test]
    fn self_test_opens_with_the_new_key_only() {
        let (text, recipient) = pq::generate_key();
        let (other_text, _) = pq::generate_key();
        let key = pq::parse_key_file(text.as_bytes()).unwrap();
        let other = pq::parse_key_file(other_text.as_bytes()).unwrap();
        assert!(self_test(&recipient, &decrypt::Decrypter::new(&key)));
        assert!(!self_test(&recipient, &decrypt::Decrypter::new(&other)));
        assert!(!self_test("age1notarecipient", &decrypt::Decrypter::new(&key)));
    }

    #[test]
    fn resolve_finds_the_nearest_folder_and_refuses_what_it_cannot_follow() {
        let mut rnd = [0u8; 8];
        util::random_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("fastsecrets-key-resolve.{}", util::hex(&rnd)));
        std::fs::create_dir_all(root.join("a")).unwrap();
        let real_root = std::fs::canonicalize(&root).unwrap();
        let (f, b) = resolve(&root.join("a/b/c")).unwrap();
        assert_eq!((f, b), (real_root.join("a"), vec![OsString::from("b"), OsString::from("c")]));
        std::fs::write(root.join("file"), "").unwrap();
        assert!(resolve(&root.join("file")).unwrap_err().contains("is not a folder"));
        assert!(resolve(&root.join("file/x")).is_err());
        std::os::unix::fs::symlink(root.join("nowhere"), root.join("dangling")).unwrap();
        assert!(resolve(&root.join("dangling/x")).unwrap_err().contains("leads nowhere"));
        assert!(resolve(&root.join("missing/..")).unwrap_err().contains(".. below a folder"));
        std::os::unix::fs::symlink(root.join("a"), root.join("link")).unwrap();
        assert_eq!(resolve(&root.join("link/b")).unwrap().0, real_root.join("a"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The folder sync rule: "permission denied" at the open, and EINVAL or
    /// ENOTSUP/EOPNOTSUPP at the sync, are tolerated, each only at its own step; every other
    /// error, and an error with no number, is a failed write.
    #[test]
    fn folder_sync_tolerates_only_a_folder_that_cannot_be_synced() {
        use std::io::Error;
        let os = Error::from_raw_os_error;
        for (step, n, want) in [
            (FolderSync::Open, libc::EACCES, true),
            (FolderSync::Open, libc::EPERM, false),
            (FolderSync::Open, libc::ENOENT, false),
            (FolderSync::Open, libc::EINVAL, false),
            (FolderSync::Open, libc::ENOTSUP, false),
            (FolderSync::Sync, libc::EINVAL, true),
            (FolderSync::Sync, libc::ENOTSUP, true),
            (FolderSync::Sync, libc::EOPNOTSUPP, true),
            (FolderSync::Sync, libc::EACCES, false),
            (FolderSync::Sync, libc::EIO, false),
            (FolderSync::Sync, libc::ENOSPC, false),
            (FolderSync::Sync, libc::EBADF, false),
        ] {
            assert_eq!(folder_sync_tolerated(step, &os(n)), want, "{step:?} errno {n}");
        }
        for step in [FolderSync::Open, FolderSync::Sync] {
            assert!(!folder_sync_tolerated(step, &Error::other("no number")), "{step:?}");
        }
    }

    #[test]
    fn inside_compares_whole_components() {
        assert!(inside(Path::new("/s/store/key.txt"), Path::new("/s/store")));
        assert!(inside(Path::new("/s/store"), Path::new("/s/store")));
        assert!(!inside(Path::new("/s/store2/key.txt"), Path::new("/s/store")));
        assert!(!inside(Path::new("/s"), Path::new("/s/store")));
        assert_eq!(inside(Path::new("/s/Store/key.txt"), Path::new("/s/store")), cfg!(target_os = "macos"));
    }
}
