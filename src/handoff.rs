//! The front door's hand-off to the bash side, and `setup-libexec` (DESIGN section 9).
//!
//! `get` and `run` are answered natively. Every other command, `get --copy`, and a `run`
//! with a website login spec are handed to `fastsecrets-<command>` in the libexec folder
//! next to this binary: `<dir of the canonicalized executable>/../libexec/fastsecrets`.
//! The program is never looked up on PATH (the same rule as DESIGN section 4): a script
//! planted earlier on PATH must never be what runs. Only the names in `COMMANDS` are
//! handed off, so a command name can never become a path.

use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use crate::{CF_ENCODING_AT_EXEC, CF_ENCODING_VAR, SIGPIPE_IGNORED_AT_EXEC};

/// The commands the bash side answers (`help` is the full command list).
pub const COMMANDS: &[&str] = &[
    "init", "set", "rm", "list", "edit", "purge", "login", "load", "sync", "verify", "key", "recovery", "export", "log",
    "update",
    "help", "get", "run",
];

/// `delete` and `remove` are other names for `rm`: the same script, the same refusals.
pub fn canonical(cmd: &[u8]) -> &[u8] {
    match cmd {
        b"delete" | b"remove" => b"rm",
        c => c,
    }
}

/// `<prefix>/libexec/fastsecrets`, where `<prefix>/bin` holds this executable after
/// symlinks are resolved.
pub fn libexec_dir() -> Result<PathBuf, String> {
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
    let mut cenv = Vec::new();
    for (k, v) in std::env::vars_os() {
        let kb = k.as_bytes();
        // macOS: CoreFoundation adds or rewrites this one in this process. The script
        // gets the caller's own entry, or none (as `run` does for its command).
        if cfg!(target_os = "macos") && [kb, b"="].concat() == CF_ENCODING_VAR {
            let own = CF_ENCODING_AT_EXEC.load(Ordering::Relaxed);
            if !own.is_null() {
                // SAFETY: a NUL-terminated string in the environment block from exec.
                cenv.push(unsafe { std::ffi::CStr::from_ptr(own) }.to_owned());
            }
            continue;
        }
        if let Ok(c) = CString::new([kb, b"=", v.as_bytes()].concat()) {
            cenv.push(c);
        }
    }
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
    "fastsecrets-edit",
    "fastsecrets-export",
    "fastsecrets-get",
    "fastsecrets-help",
    "fastsecrets-init",
    "fastsecrets-key",
    "fastsecrets-list",
    "fastsecrets-load",
    "fastsecrets-log",
    "fastsecrets-login",
    "fastsecrets-purge",
    "fastsecrets-recovery",
    "fastsecrets-rm",
    "fastsecrets-run",
    "fastsecrets-set",
    "fastsecrets-sync",
    "fastsecrets-update",
    "fastsecrets-verify",
);

const SETUP_USAGE: &str = "usage: fastsecrets setup-libexec

Install the helper scripts that run every command except get and run into
<prefix>/libexec/fastsecrets, where <prefix>/bin holds this binary (for
'cargo install': ~/.cargo/libexec/fastsecrets). Run it again after every
'cargo install' upgrade. The release tarball and Homebrew include them already.
They need bash, git and age (https://age-encryption.org) on this machine.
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
            errln!("fastsecrets setup-libexec: next: fastsecrets init (needs age: https://age-encryption.org)");
            0
        }
        Err(e) => {
            errln!("fastsecrets setup-libexec: cannot write {}: {e}", dir.display());
            1
        }
    }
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
