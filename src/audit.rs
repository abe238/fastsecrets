//! Access log (`_audit` in libexec/fastsecrets/_fastsecrets-lib) and fast.log. Best effort: no failure here
//! ever fails a read.

use std::fs::{DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::util::{env_nonempty, now_secs, sanitize, utc_stamp};

fn any_set(keys: &[&str]) -> bool {
    keys.iter().any(|k| env_nonempty(k).is_some())
}

/// `printf '%s' "$x" | cut -c1-8` captured by `$(...)`: first 8 bytes of each line,
/// trailing newlines dropped.
fn cut8(v: &[u8]) -> Vec<u8> {
    if v.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u8> = Vec::new();
    for (i, line) in v.split(|&b| b == b'\n').enumerate() {
        if i > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(&line[..line.len().min(8)]);
    }
    while out.last() == Some(&b'\n') {
        out.pop();
    }
    out
}

/// `_agent_shell` in libexec/fastsecrets/_fastsecrets-lib: true inside an AI agent's shell.
pub fn agent_shell() -> bool {
    any_set(&[
        "SECRETS_AGENT",
        "CLAUDECODE",
        "CLAUDE_CODE_ENTRYPOINT",
        "AI_AGENT",
        "CODEX_THREAD_ID",
        "CODEX_SHELL",
        "CODEX_SANDBOX",
        "CODEX_CI",
        "GEMINI_CLI",
        "CURSOR_AGENT",
        "OPENCODE",
    ])
}

/// `_agent_tag`, exactly.
pub fn agent_tag() -> Vec<u8> {
    let get = |k: &str| env_nonempty(k).map(|v| v.into_vec()).unwrap_or_default();
    if any_set(&["CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"]) {
        [b"claude:".as_slice(), &cut8(&get("CLAUDE_CODE_SESSION_ID"))].concat()
    } else if any_set(&["CODEX_THREAD_ID", "CODEX_SHELL", "CODEX_SANDBOX", "CODEX_CI"]) {
        [b"codex:".as_slice(), &cut8(&get("CODEX_THREAD_ID"))].concat()
    } else if agent_shell() {
        b"agent".to_vec()
    } else {
        b"-".to_vec()
    }
}

/// Basename of the parent's executable, without forking `ps`.
pub fn parent_name(ppid: i32) -> Vec<u8> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: buffer of the documented maximum size.
        let n = unsafe { libc::proc_pidpath(ppid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return Vec::new();
        }
        buf.truncate(n as usize);
        buf.rsplit(|&b| b == b'/').next().unwrap_or(&[]).to_vec()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut v = std::fs::read(format!("/proc/{ppid}/comm")).unwrap_or_default();
        while v.last() == Some(&b'\n') {
            v.pop();
        }
        v.rsplit(|&b| b == b'/').next().unwrap_or(&[]).to_vec()
    }
}

/// Bash's `$PWD`: the inherited PWD when it is absolute and names the current directory,
/// else the physical cwd.
pub fn logical_cwd() -> Vec<u8> {
    if let Some(p) = env_nonempty("PWD") {
        if p.as_bytes().starts_with(b"/") {
            if let (Ok(a), Ok(b)) = (std::fs::metadata(&p), std::fs::metadata(".")) {
                if a.dev() == b.dev() && a.ino() == b.ino() {
                    return p.into_vec();
                }
            }
        }
    }
    std::env::current_dir().map(|p| p.into_os_string().into_vec()).unwrap_or_default()
}

/// The state dir, created 0700 if missing.
pub fn ensure_dir(dir: &Path) -> bool {
    dir.is_dir() || DirBuilder::new().recursive(true).mode(0o700).create(dir).is_ok()
}

fn append(path: &Path, line: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().create(true).append(true).mode(0o600).open(path)?;
    f.write_all(line)
}

/// One access-log line per printed name.
pub fn access(state_dir: &Path, op: &[u8], names: &[Vec<u8>]) {
    if names.is_empty() || !ensure_dir(state_dir) {
        return;
    }
    let f = state_dir.join("access.log");
    if let Ok(m) = std::fs::metadata(&f) {
        if m.is_file() && m.len() > 1_048_576 {
            let _ = std::fs::rename(&f, state_dir.join("access.log.1"));
        }
    }
    // SAFETY: getppid has no preconditions.
    let ppid = unsafe { libc::getppid() };
    let mut caller = ppid.to_string().into_bytes();
    caller.push(b':');
    caller.extend_from_slice(&sanitize(&parent_name(ppid)));
    crate::trace::mark("audit: dir, rotation check, parent name");
    let (tag, cwd, stamp) = (agent_tag(), sanitize(&logical_cwd()), utc_stamp(now_secs()));
    crate::trace::mark("audit: agent tag, cwd, stamp");
    let mut buf = Vec::new();
    for n in names {
        for (i, field) in [stamp.as_bytes(), &sanitize(op), &sanitize(n), &tag, &caller, &cwd].iter().enumerate() {
            if i > 0 {
                buf.push(b'\t');
            }
            buf.extend_from_slice(field);
        }
        buf.push(b'\n');
    }
    let _ = append(&f, &buf);
}

/// fast.log: time, reason, duration in ms, names. Never a value.
pub fn fast(state_dir: &Path, reason: &str, ms: f64, names: &[Vec<u8>]) {
    if !ensure_dir(state_dir) {
        return;
    }
    let mut line = format!("{}\t", utc_stamp(now_secs())).into_bytes();
    line.extend_from_slice(&sanitize(reason.as_bytes()));
    line.extend_from_slice(format!("\t{ms:.1}\t").as_bytes());
    line.extend_from_slice(&sanitize(&names.join(&b","[..])));
    line.push(b'\n');
    let _ = append(&state_dir.join("fast.log"), &line);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_like_bash() {
        assert_eq!(cut8(b""), b"");
        assert_eq!(cut8(b"0123456789"), b"01234567");
        assert_eq!(cut8(b"abc"), b"abc");
        assert_eq!(cut8(b"0123456789\nxy\n\n"), b"01234567\nxy");
    }

    #[test]
    fn parent_is_named() {
        // SAFETY: no preconditions.
        let n = parent_name(unsafe { libc::getppid() });
        assert!(!n.is_empty());
        assert!(!n.contains(&b'/'));
    }
}
