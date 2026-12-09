//! The front door's hand-off to the bash side, and `setup-libexec` (DESIGN section 9).
//!
//! `get`, `run`, `key`, `recovery`, `rekey` and `chip-helper` are answered natively. Every other
//! command, `get --copy`, and a `run` with a website login spec are handed to
//! `fastsecrets-<command>` in the folder of this binary's own version:
//! `<dir of the canonicalized executable>/../libexec/fastsecrets/<CARGO_PKG_VERSION>` (plan
//! D12). There is no fallback to the flat 0.x folder or to another version's folder: during
//! an update a running binary must never call helpers that are not its own.
//! The program is never looked up on PATH (the same rule as DESIGN section 4): a script
//! planted earlier on PATH must never be what runs. Only the names in `COMMANDS` are
//! handed off, so a command name can never become a path.

use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::{CF_ENCODING_AT_EXEC, CF_ENCODING_VAR, SIGPIPE_IGNORED_AT_EXEC};

/// The commands the bash side answers (`help` is the full command list). `key`, `recovery`,
/// `rekey` and `chip-helper` are not among them: the binary answers them (src/key.rs,
/// src/recovery.rs, src/rekey.rs, src/chiphelper.rs).
pub const COMMANDS: &[&str] = &[
    "init", "set", "rm", "list", "edit", "purge", "login", "load", "sync", "verify", "export", "log",
    "update",
    "help", "get", "run",
];

/// Set on every helper start to the full path of this binary, always replacing what the
/// caller had: a helper that needs a command the binary answers (`key`) runs
/// `"$_FASTSECRETS_BIN" <command>` (`_fastsecrets_bin` in `_fastsecrets-lib`) and never
/// looks for a program on PATH. `run` removes every `_FASTSECRETS_*` name from a
/// command's environment, so it never reaches a user's command.
pub const BIN_VAR: &str = "_FASTSECRETS_BIN";

/// `delete` and `remove` are other names for `rm`: the same script, the same refusals.
pub fn canonical(cmd: &[u8]) -> &[u8] {
    match cmd {
        b"delete" | b"remove" => b"rm",
        c => c,
    }
}

/// `<prefix>/libexec/fastsecrets/<this binary's version>`, where `<prefix>/bin` holds this
/// executable after symlinks are resolved. Only this folder, never another one.
pub fn libexec_dir() -> Result<PathBuf, String> {
    Ok(versions_root()?.join(env!("CARGO_PKG_VERSION")))
}

/// `<prefix>/libexec/fastsecrets`: the folder that holds one folder per version.
fn versions_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find this executable: {e}"))?;
    let exe = std::fs::canonicalize(&exe).map_err(|e| format!("cannot resolve {}: {e}", exe.display()))?;
    let prefix = exe.parent().and_then(Path::parent).ok_or_else(|| format!("{} has no parent folder", exe.display()))?;
    Ok(prefix.join("libexec").join("fastsecrets"))
}

/// Replaces this process with `fastsecrets-<cmd> ARGS...`. Returns only on failure, with
/// the exit code: 2 for a command that does not exist, 1 when the script is missing,
/// 126 when it cannot be executed.
pub fn exec(cmd: &[u8], args: &[OsString]) -> i32 {
    let cmd = canonical(cmd);
    let name = String::from_utf8_lossy(cmd);
    if !COMMANDS.iter().any(|c| c.as_bytes() == cmd) {
        errln!("fastsecrets: no such command: {name}");
        errln!("try: fastsecrets help");
        return 2;
    }
    let dir = match libexec_dir() {
        Ok(d) => d,
        Err(why) => {
            errln!("fastsecrets {name}: {why}");
            return 1;
        }
    };
    let path = dir.join(format!("fastsecrets-{name}"));
    if !path.is_file() {
        errln!(
            "fastsecrets {name}: this command is run by the fastsecrets helper scripts, which are not installed at {}",
            dir.display()
        );
        errln!(
            "fastsecrets {name}: after 'cargo install fastsecrets' run 'fastsecrets setup-libexec'; \
             the release tarball and Homebrew include them"
        );
        return 1;
    }
    // The store's format file (plan D9), last before the exec, for the commands that read or
    // change the store: before the script parses its arguments, takes the lock or pulls.
    if store_checked(cmd, args) && !crate::store::check(&crate::Config::from_env().secrets_dir) {
        return 1;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        errln!("fastsecrets {name}: bad path {}", path.display());
        return 1;
    };
    let mut cargs = vec![cpath.clone()];
    for a in args {
        match CString::new(a.as_bytes()) {
            Ok(c) => cargs.push(c),
            Err(_) => {
                errln!("fastsecrets {name}: an argument contains a NUL byte");
                return 2;
            }
        }
    }
    let Some(env) = helper_env(true) else {
        errln!("fastsecrets {name}: cannot find this executable's path");
        return 1;
    };
    let cenv: Vec<CString> = env.into_iter().filter_map(|e| CString::new(e).ok()).collect();
    let argv: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();
    let envp: Vec<*const libc::c_char> = cenv.iter().map(|c| c.as_ptr()).chain(std::iter::once(std::ptr::null())).collect();
    // The Rust runtime ignores SIGPIPE; the script gets what the caller had.
    // SAFETY: signal and execve with NUL-terminated arrays that outlive the call.
    unsafe {
        if !SIGPIPE_IGNORED_AT_EXEC.load(Ordering::Relaxed) {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
        libc::execve(cpath.as_ptr(), argv.as_ptr(), envp.as_ptr());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let e = std::io::Error::last_os_error();
    errln!("fastsecrets {name}: cannot run {}: {e}", path.display());
    126
}

/// Whether the hand-off checks the store before running `cmd` (canonical): the commands
/// that read or change it, and `log seal` and `log verify`. Not when the first argument asks
/// for help or the version, so help answers with no store; for `log` and `login`, not when
/// the second asks for help either (`log seal --help`, `login set -h`), which their scripts
/// answer before they read the store. `sync run` checks the store itself, inside the
/// script; `init`, `update`, `help`, the rest of `log` and of `sync` are not checked.
fn store_checked(cmd: &[u8], args: &[OsString]) -> bool {
    let first = args.first().map(|a| a.as_bytes());
    if matches!(first, Some(b"-h" | b"--help" | b"-V" | b"--version")) {
        return false;
    }
    if matches!(cmd, b"log" | b"login") && matches!(args.get(1).map(|a| a.as_bytes()), Some(b"-h" | b"--help")) {
        return false;
    }
    match cmd {
        b"set" | b"rm" | b"list" | b"edit" | b"purge" | b"login" | b"load" | b"verify" | b"export" | b"get" | b"run" => true,
        b"log" => matches!(first, Some(b"seal" | b"verify")),
        _ => false,
    }
}

/// The environment a helper starts with, as `NAME=value` byte strings. First `BIN_VAR`, the
/// binary the helper may call back: the real file, as `versions_root` resolves it, so it is
/// the binary of this version even when it was started through a link. Then the caller's
/// environment, except: on macOS CoreFoundation adds or rewrites `__CF_USER_TEXT_ENCODING`
/// in this process, so the helper gets the caller's own entry or none (as `run` does for
/// its command); and with `keep_internal` false, every other `_FASTSECRETS_*` name is left
/// out, so nothing the caller set can change what a helper this binary waits for does.
fn helper_env(keep_internal: bool) -> Option<Vec<Vec<u8>>> {
    let bin = std::env::current_exe().and_then(std::fs::canonicalize).ok()?;
    let mut env = vec![[BIN_VAR.as_bytes(), b"=", bin.as_os_str().as_bytes()].concat()];
    for (k, v) in std::env::vars_os() {
        let kb = k.as_bytes();
        if kb == BIN_VAR.as_bytes() || (!keep_internal && kb.starts_with(b"_FASTSECRETS_")) {
            continue;
        }
        if cfg!(target_os = "macos") && [kb, b"="].concat() == CF_ENCODING_VAR {
            let own = CF_ENCODING_AT_EXEC.load(Ordering::Relaxed);
            if !own.is_null() {
                // SAFETY: a NUL-terminated string in the environment block from exec.
                env.push(unsafe { std::ffi::CStr::from_ptr(own) }.to_bytes().to_vec());
            }
            continue;
        }
        env.push([kb, b"=", v.as_bytes()].concat());
    }
    Some(env)
}

/// Runs `fastsecrets-<cmd> ARGS...` from this binary's own version folder and waits for it:
/// `recovery init` step 5 and `rekey` start `edit --reencrypt` this way (`rekey` has pointed
/// its own standard output at standard error first). Its environment is
/// `helper_env` without the caller's `_FASTSECRETS_*` names, plus `extra` (the "lock is held"
/// marker). `keep_fd` stays open in the helper: the store lock, so the lock is held for as
/// long as the helper runs, even if this process ends first. Standard input, output and
/// error are this process's. Returns the exit status, or the line of why it did not start.
pub fn spawn_and_wait(
    cmd: &str,
    args: &[&std::ffi::OsStr],
    extra: &[(&str, &str)],
    keep_fd: Option<std::os::fd::RawFd>,
) -> Result<std::process::ExitStatus, String> {
    use std::os::unix::process::CommandExt;
    if !COMMANDS.contains(&cmd) {
        return Err(format!("no such command: {cmd}"));
    }
    let dir = libexec_dir()?;
    let path = dir.join(format!("fastsecrets-{cmd}"));
    if !path.is_file() {
        return Err(format!("the helper scripts are not installed at {}", dir.display()));
    }
    let env = helper_env(false).ok_or("cannot find this executable's path")?;
    let mut c = std::process::Command::new(&path);
    c.args(args).env_clear();
    for e in &env {
        if let Some(i) = e.iter().position(|&b| b == b'=') {
            c.env(std::ffi::OsStr::from_bytes(&e[..i]), std::ffi::OsStr::from_bytes(&e[i + 1..]));
        }
    }
    for (k, v) in extra {
        c.env(k, v);
    }
    let ignore_sigpipe = SIGPIPE_IGNORED_AT_EXEC.load(Ordering::Relaxed);
    // SAFETY: fcntl and signal are async-signal-safe, which is all a child may call
    // between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if let Some(fd) = keep_fd {
                libc::fcntl(fd, libc::F_SETFD, 0);
            }
            // The Rust runtime ignores SIGPIPE; the helper gets what the caller had.
            libc::signal(libc::SIGPIPE, if ignore_sigpipe { libc::SIG_IGN } else { libc::SIG_DFL });
            Ok(())
        });
    }
    c.status().map_err(|e| format!("cannot run {}: {e}", path.display()))
}

// ---- setup-libexec ----------------------------------------------------------------------

macro_rules! embed {
    ($($f:literal),* $(,)?) => {
        &[$(($f, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/libexec/fastsecrets/", $f)) as &[u8])),*]
    };
}

/// The bash side, built into the binary for `cargo install`, which installs only `bin/`.
pub const EMBEDDED: &[(&str, &[u8])] = embed!(
    "VERSION",
    "_fastsecrets-apply",
    "_fastsecrets-export-write",
    "_fastsecrets-lib",
    "_fastsecrets-old-job",
    "fastsecrets-edit",
    "fastsecrets-export",
    "fastsecrets-get",
    "fastsecrets-help",
    "fastsecrets-init",
    "fastsecrets-list",
    "fastsecrets-load",
    "fastsecrets-log",
    "fastsecrets-login",
    "fastsecrets-purge",
    "fastsecrets-rm",
    "fastsecrets-run",
    "fastsecrets-set",
    "fastsecrets-sync",
    "fastsecrets-update",
    "fastsecrets-verify",
);

const SETUP_USAGE: &str = "usage: fastsecrets setup-libexec

Install the helper scripts that run every command except get and run into
<prefix>/libexec/fastsecrets/<version>, where <prefix>/bin holds this binary
and <version> is its version (for 'cargo install':
~/.cargo/libexec/fastsecrets/<version>). Run it again after every
'cargo install' upgrade. Of the other versions' folders it keeps the one in
use until now and removes the older ones. The release tarball and Homebrew
include the scripts already. They need bash and git on this machine.
It cannot install the chip helper (_fastsecrets-chip, not built in): after
'cargo install', keys are file keys.
";

/// Writes `EMBEDDED` next to this binary. Each file goes to a temp name, then is renamed
/// into place, so a script that is running is never rewritten under it.
pub fn setup_libexec(args: &[OsString]) -> i32 {
    match args.first().map(|a| a.as_bytes()) {
        None => {}
        Some(b"-h" | b"--help") => {
            out!("{SETUP_USAGE}");
            return 0;
        }
        Some(_) => {
            errln!("fastsecrets setup-libexec: takes no arguments");
            err!("{SETUP_USAGE}");
            return 2;
        }
    }
    let dir = match libexec_dir() {
        Ok(d) => d,
        Err(why) => {
            errln!("fastsecrets setup-libexec: {why}");
            return 1;
        }
    };
    match write_all(&dir) {
        Ok(()) => {
            errln!("fastsecrets setup-libexec: installed {} files in {}", EMBEDDED.len(), dir.display());
        }
        Err(e) => {
            errln!("fastsecrets setup-libexec: cannot write {}: {e}", dir.display());
            return 1;
        }
    }
    // The scripts are in place, so a failure here is reported and is not an error of the
    // command: an old folder left behind costs disk space, nothing else.
    if let Some(root) = dir.parent() {
        for (path, res) in prune_versions(root, env!("CARGO_PKG_VERSION")) {
            match res {
                Ok(()) => errln!("fastsecrets setup-libexec: removed the old helper scripts in {}", path.display()),
                Err(e) => errln!("fastsecrets setup-libexec: could not remove {}: {e}", path.display()),
            }
        }
    }
    errln!("fastsecrets setup-libexec: next: fastsecrets init");
    0
}

/// The name of `path` when it is a version folder: a real folder (not a link) whose name
/// starts with a digit and that holds a regular file `VERSION` whose content, without its
/// trailing newlines, is exactly that name. install.sh (`is_version_dir`) applies the same
/// test (not the same choice of which folder to keep); anything that fails it is never
/// removed.
fn version_folder_name(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if !name.starts_with(|c: char| c.is_ascii_digit()) || !std::fs::symlink_metadata(path).ok()?.is_dir() {
        return None;
    }
    let v = path.join("VERSION");
    if !std::fs::symlink_metadata(&v).ok()?.is_file() {
        return None;
    }
    let content = std::fs::read(&v).ok()?;
    let mut end = content.len();
    while end > 0 && content[end - 1] == b'\n' {
        end -= 1;
    }
    (&content[..end] == name.as_bytes()).then(|| name.to_string())
}

/// Removes the version folders under `root` except `keep` and, of the others, the one
/// whose `VERSION` was written last: taken as the version in use until now, so a command of
/// that version that is still running (an open `edit`) finishes with its own helpers. On
/// equal times the greater name is kept. Nothing that is not a version folder is touched:
/// not a flat 0.x file, not any other folder. Returns each removal tried. If `root` is itself
/// a link, the folders it leads to are treated the same way: it is this prefix's versions folder.
///
/// install.sh chooses differently: it asks the installed binary its version before the
/// switch. Here that is not possible, because after `cargo install` the old binary is
/// already replaced, so the newest other folder stands in for it. The limit: a folder left
/// by a tarball install that stopped before its switch can be newer than the one in use,
/// and is then kept in its place. Accepted because it needs a stopped tarball install and
/// a `cargo install` in the same prefix, and the cost is one still-running command of the
/// old version failing.
fn prune_versions(root: &Path, keep: &str) -> Vec<(PathBuf, std::io::Result<()>)> {
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    let mut others: Vec<(std::time::SystemTime, String, PathBuf)> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter_map(|p| {
            let name = version_folder_name(&p)?;
            let t = std::fs::metadata(p.join("VERSION")).and_then(|m| m.modified()).ok()?;
            (name != keep).then_some((t, name, p))
        })
        .collect();
    others.sort();
    others.pop();
    others
        .into_iter()
        .map(|(_, _, p)| {
            let r = std::fs::remove_dir_all(&p);
            (p, r)
        })
        .collect()
}

fn write_all(dir: &Path) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir)?;
    for (name, bytes) in EMBEDDED {
        let mode = if *name == "VERSION" || *name == "_fastsecrets-lib" { 0o644 } else { 0o755 };
        let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        // The mode given at creation is masked by the umask; set it exactly.
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(mode))?;
        if let Err(e) = std::fs::rename(&tmp, dir.join(name)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file in libexec/fastsecrets is embedded, so `setup-libexec` installs the whole
    /// bash side; and the two halves report one version.
    #[test]
    fn embedded_matches_the_libexec_folder_and_the_version() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("libexec/fastsecrets");
        let mut on_disk: Vec<String> =
            std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        on_disk.sort();
        let mut embedded: Vec<String> = EMBEDDED.iter().map(|(n, _)| n.to_string()).collect();
        embedded.sort();
        assert_eq!(on_disk, embedded);
        let v = EMBEDDED.iter().find(|(n, _)| *n == "VERSION").unwrap().1;
        assert_eq!(String::from_utf8_lossy(v).trim(), env!("CARGO_PKG_VERSION"));
    }

    /// The hidden operations (`_encrypt` and the like) are answered before the hand-off:
    /// a name that starts with `_` can never be a helper command.
    #[test]
    fn no_command_starts_with_an_underscore() {
        for c in COMMANDS {
            assert!(!c.starts_with('_'), "{c}");
        }
    }

    /// The folder rule of setup-libexec (plan D12; install.sh shares only the version-folder
    /// test, and asks the old binary which folder to keep): keep this version's
    /// folder and the other version folder whose VERSION was written last; remove the other
    /// version folders; touch nothing that fails the version-folder test.
    #[test]
    fn prune_keeps_this_version_and_the_one_in_use_until_now() {
        use std::time::{Duration, UNIX_EPOCH};
        let mut rnd = [0u8; 8];
        crate::util::random_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("fastsecrets-prune.{}", crate::util::hex(&rnd)));
        let folder = |name: &str, content: Option<&str>, secs: u64| {
            let d = root.join(name);
            std::fs::create_dir_all(&d).unwrap();
            if let Some(c) = content {
                std::fs::write(d.join("VERSION"), c).unwrap();
                let f = std::fs::File::options().write(true).open(d.join("VERSION")).unwrap();
                f.set_modified(UNIX_EPOCH + Duration::from_secs(secs)).unwrap();
            }
            std::fs::write(d.join("fastsecrets-list"), "made-up").unwrap();
        };
        folder("0.6.0", Some("0.6.0\n"), 500); // this version, even when it is the oldest
        folder("0.4.0", Some("0.4.0\n"), 1000);
        folder("0.5.0", Some("0.5.0\n"), 2000); // written last: the one in use until now
        folder("0.9.0", Some("0.9.0"), 1500); // a greater name, but older: removed
        folder("0.1.0", Some("9.9.9\n"), 9000); // VERSION is not its name
        folder("0.2.0", None, 0); // no VERSION
        folder("old", Some("old\n"), 9000); // does not start with a digit
        folder("target", Some("0.7.0\n"), 9000);
        std::os::unix::fs::symlink(root.join("target"), root.join("0.7.0")).unwrap(); // a link
        folder("0.8.0", None, 0);
        std::fs::write(root.join("target/0.8.0-version"), "0.8.0\n").unwrap();
        std::os::unix::fs::symlink(root.join("target/0.8.0-version"), root.join("0.8.0/VERSION")).unwrap();
        std::fs::write(root.join("VERSION"), "0.5.0\n").unwrap(); // flat 0.x files
        std::fs::write(root.join("fastsecrets-sync"), "flat 0.x script").unwrap();

        let mut removed: Vec<String> = prune_versions(&root, "0.6.0")
            .into_iter()
            .map(|(p, r)| {
                r.unwrap();
                p.file_name().unwrap().to_string_lossy().into_owned()
            })
            .collect();
        removed.sort();
        assert_eq!(removed, ["0.4.0", "0.9.0"]);
        let mut left: Vec<String> =
            std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, ["0.1.0", "0.2.0", "0.5.0", "0.6.0", "0.7.0", "0.8.0", "VERSION", "fastsecrets-sync", "old", "target"]);
        assert_eq!(std::fs::read(root.join("fastsecrets-sync")).unwrap(), b"flat 0.x script");
        assert_eq!(std::fs::read(root.join("VERSION")).unwrap(), b"0.5.0\n");
        // Again: nothing more goes.
        assert!(prune_versions(&root, "0.6.0").is_empty());
        // A version change: 0.6.0 was written again (its own setup-libexec), so it was in use
        // until now; 0.5.0 goes.
        folder("0.6.0", Some("0.6.0\n"), 2500);
        folder("0.7.1", Some("0.7.1\n"), 3000);
        let removed: Vec<PathBuf> = prune_versions(&root, "0.7.1").into_iter().map(|(p, _)| p).collect();
        assert_eq!(removed, [root.join("0.5.0")]);
        // Two others written at the same time: the greater name stays.
        folder("1.0.0", Some("1.0.0\n"), 7000);
        folder("1.0.1", Some("1.0.1\n"), 7000);
        let removed: Vec<PathBuf> = prune_versions(&root, "2.0.0").into_iter().map(|(p, _)| p).collect();
        assert_eq!(removed, [root.join("0.6.0"), root.join("0.7.1"), root.join("1.0.0")]);
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// Every bash command named in the dispatch list has a script, and the reverse.
    #[test]
    fn every_command_has_a_script() {
        for c in COMMANDS {
            let f = format!("fastsecrets-{c}");
            assert!(EMBEDDED.iter().any(|(n, _)| *n == f), "{f} is not embedded");
        }
        for (n, _) in EMBEDDED {
            if let Some(c) = n.strip_prefix("fastsecrets-") {
                assert!(COMMANDS.contains(&c), "{n} is not reachable");
            }
        }
    }
}
