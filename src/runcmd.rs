//! `fastsecrets run`: start a command with secrets in its environment (or on a file
//! descriptor). `libexec/fastsecrets/fastsecrets-run` is the behavior oracle; DESIGN section 8 lists what
//! differs.
//!
//! Without masking this process becomes the command (`execve`), so no parent holding
//! secrets stays alive. With `--mask` it stays, as a filter between the command and its
//! stdout and stderr. No value is ever on a command line.

use std::ffi::{CString, OsString};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Instant;

use zeroize::Zeroizing;

use crate::mask::Masker;
use crate::store::{self, Answer};
use crate::{
    audit, harden_process, read_names, say_fail, trace, CallerLimits, CF_ENCODING_AT_EXEC, CF_ENCODING_VAR, SIGPIPE_IGNORED_AT_EXEC,
};

const USAGE: &str = "usage: fastsecrets run [--mask|--no-mask] [--fd N NAME]... [--env-file FILE]... [--keep-env] [SPEC...] -- COMMAND [ARG...]

Run COMMAND with secrets in its environment. The values are never printed and never
appear on a command line. Without masking, fastsecrets becomes COMMAND (exec): no
process holding the values stays behind.

  SPEC is one of:
    NAME            env var NAME gets secret NAME
    VAR=NAME        env var VAR gets secret NAME

  --env-file FILE  take SPECs from FILE, which names secrets and holds no values, so a
                project can commit it. One VAR=fastsecrets://NAME per line; blank lines
                and lines starting with # are skipped. Any other line (a literal value,
                a website login, a VAR set twice in one file) is refused with the file
                and line number, never echoed, and nothing is read or run (exit 2).
                Repeatable: a later file wins for the same VAR, a SPEC wins over every
                file. Every name in the files is still read, all or nothing.

  --fd N NAME   hand secret NAME to COMMAND on file descriptor N (3 or higher) instead of
                the environment: COMMAND reads the value from N until end of file. The
                value must fit in one pipe buffer, else nothing is run (exit 1).
                COMMAND should read N and close it before it starts anything else:
                processes it starts inherit N, and the value waits there until read.
  --mask        replace any secret value COMMAND prints with [secret:VAR] ([secret:NAME]
                for --fd). On by default in an AI agent's shell, where output is kept in
                a transcript. fastsecrets then stays alive as the filter.
  --no-mask     pass COMMAND's output through untouched. Refused in an AI agent's shell
                for a run-only secret (set with 'fastsecrets set NAME --run-only').
  --keep-env    do not remove this tool's own settings from COMMAND's environment.

COMMAND gets the caller's environment plus the requested variables, minus every
FASTSECRETS_* and _FASTSECRETS_* variable except FASTSECRETS_AGENT (a command that calls
'fastsecrets' itself then uses the default store; --keep-env passes them on). Other
tools' variables pass through as the caller set them.

Masking is off unless --mask is given or one of the agent variables (FASTSECRETS_AGENT,
SECRETS_AGENT, CLAUDECODE, ...) is set: a wrapper that starts this tool with a clean
environment must pass --mask or FASTSECRETS_AGENT=1.

Masking is a guard against an accidental echo, not a security boundary. It matches the
exact bytes of a value of 6 bytes or more, also when the value arrives in several
writes; an encoded form (base64, URL-encoded) is not recognized. Output that ends in the
beginning of a value is held back until the next write or the end of the stream: at
most the length of the longest value minus one byte, per stream.

  VAR=login:SITE[:FIELD]  a website login's password (or FIELD: username, url, note);
                  any such SPEC hands the whole command to the bash 'fastsecrets-run',
                  which reads logins (without --fd and --keep-env)

exit status:
  COMMAND's own exit status (128 + N when signal N ended it, under --mask)
  1    a secret could not be read or handed over; COMMAND was not run
  2    usage error
  126  COMMAND cannot be executed
  127  COMMAND not found
";

enum Dest {
    Env(Vec<u8>),
    Fd(c_int),
}

struct Want {
    dest: Dest,
    src: Vec<u8>,
}

impl Want {
    /// What the mask marker and messages call this value.
    fn label(&self) -> &[u8] {
        match &self.dest {
            Dest::Env(var) => var,
            Dest::Fd(_) => &self.src,
        }
    }
}

struct Args {
    mask: Option<bool>,
    keep_env: bool,
    wants: Vec<Want>,
    command: Vec<OsString>,
}

fn usage_error(msg: &str, with_usage: bool) -> Result<Args, i32> {
    errln!("fastsecrets run: {msg}");
    if with_usage {
        err!("{USAGE}");
    }
    Err(2)
}

const SCHEME: &[u8] = b"fastsecrets://";

/// The SPECs in one `--env-file`: `VAR=fastsecrets://NAME` lines, blank lines and `#` lines
/// skipped. A refusal names the file and line and never quotes the line: a literal value
/// pasted by mistake must not reach a terminal or a transcript. The bash
/// `fastsecrets-run` applies the same rules with the same messages.
fn env_file(path: &OsString) -> Result<Vec<Want>, String> {
    let shown = path.to_string_lossy();
    let cannot = || format!("cannot read env file '{shown}'");
    // A regular file only (as the bash side checks with `test -f`).
    if !std::fs::metadata(path).map(|m| m.is_file()).unwrap_or(false) {
        return Err(cannot());
    }
    let text = std::fs::read(path).map_err(|_| cannot())?;
    if text.contains(&0) {
        return Err(format!("env file '{shown}' contains a NUL byte"));
    }
    let mut wants = Vec::new();
    let mut seen: Vec<(&[u8], usize)> = Vec::new();
    for (i, line) in text.split(|&c| c == b'\n').enumerate() {
        let n = i + 1;
        let at = |why: &str| format!("{shown}:{n}: {why}");
        if line.iter().all(|&c| c == b' ' || c == b'\t') || line[0] == b'#' {
            continue;
        }
        let Some(eq) = line.iter().position(|&c| c == b'=') else {
            return Err(at("expected VAR=fastsecrets://SECRET_NAME"));
        };
        let (var, val) = (&line[..eq], &line[eq + 1..]);
        if !store::valid_name(var) {
            return Err(at("expected VAR=fastsecrets://SECRET_NAME"));
        }
        let name = val.strip_prefix(SCHEME);
        if val.starts_with(b"login:") || name.is_some_and(|n| n.starts_with(b"login:")) {
            return Err(at("website logins are not supported in an env file; give VAR=login:SITE on the command line"));
        }
        let Some(name) = name else {
            return Err(at("the value is not fastsecrets://SECRET_NAME; a literal value is never used"));
        };
        if !store::valid_name(name) {
            return Err(at("the secret name after fastsecrets:// is not valid"));
        }
        if let Some((_, first)) = seen.iter().find(|(v, _)| *v == var) {
            return Err(at(&format!("{} is set twice in this file (first on line {first})", String::from_utf8_lossy(var))));
        }
        seen.push((var, n));
        wants.push(Want { dest: Dest::Env(var.to_vec()), src: name.to_vec() });
    }
    Ok(wants)
}

fn parse(args: &[OsString]) -> Result<Args, i32> {
    let mut a = Args { mask: None, keep_env: false, wants: Vec::new(), command: Vec::new() };
    let mut files: Vec<&OsString> = Vec::new();
    let mut it = args.iter();
    let mut saw_dashes = false;
    while let Some(arg) = it.next() {
        let b = arg.as_bytes();
        match b {
            b"-h" | b"--help" => {
                out!("{USAGE}");
                return Err(0);
            }
            b"-V" | b"--version" => {
                outln!("fastsecrets {}", env!("CARGO_PKG_VERSION"));
                return Err(0);
            }
            b"--mask" => a.mask = Some(true),
            b"--no-mask" => a.mask = Some(false),
            b"--keep-env" => a.keep_env = true,
            b"--env-file" => match it.next() {
                Some(f) if !f.is_empty() && f.as_bytes() != b"--" => files.push(f),
                _ => return usage_error("--env-file needs a file name", false),
            },
            b"--fd" => {
                let n = it.next().map(|v| v.as_bytes().to_vec()).unwrap_or_default();
                let name = it.next().map(|v| v.as_bytes().to_vec()).unwrap_or_default();
                let fd = std::str::from_utf8(&n)
                    .ok()
                    .filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                    .and_then(|s| s.parse::<c_int>().ok())
                    .filter(|&fd| fd >= 3);
                let Some(fd) = fd else {
                    return usage_error("--fd needs a file descriptor number of 3 or higher, then a secret NAME", false);
                };
                if !store::valid_name(&name) {
                    return usage_error(&format!("'{}' is not a valid secret name", String::from_utf8_lossy(&name)), false);
                }
                if a.wants.iter().any(|w| matches!(w.dest, Dest::Fd(f) if f == fd)) {
                    return usage_error(&format!("file descriptor {fd} is given twice"), false);
                }
                a.wants.push(Want { dest: Dest::Fd(fd), src: name });
            }
            b"--" => {
                saw_dashes = true;
                break;
            }
            _ if b.starts_with(b"-") => {
                return usage_error(&format!("unknown option: {}", arg.to_string_lossy()), true);
            }
            _ => {
                let (var, src) = match b.iter().position(|&c| c == b'=') {
                    Some(eq) => (&b[..eq], &b[eq + 1..]),
                    None => (b, b),
                };
                if !store::valid_name(var) {
                    return usage_error(
                        &format!("'{}' is not a valid environment variable name", String::from_utf8_lossy(var)),
                        false,
                    );
                }
                if src.starts_with(b"login:") {
                    // Website logins are read by the bash side: hand it the whole command.
                    return Err(HANDOFF);
                }
                if !store::valid_name(src) {
                    return usage_error(&format!("'{}' is not a valid secret name", String::from_utf8_lossy(src)), false);
                }
                a.wants.push(Want { dest: Dest::Env(var.to_vec()), src: src.to_vec() });
            }
        }
    }
    a.command = it.cloned().collect();
    // The files' SPECs come first, in file order, then the command line's: the last SPEC
    // for a variable wins (build_env), so a later file beats an earlier one and a SPEC
    // beats every file.
    if !files.is_empty() {
        let mut wants = Vec::new();
        for f in files {
            match env_file(f) {
                Ok(w) => wants.extend(w),
                Err(why) => return usage_error(&why, false),
            }
        }
        wants.append(&mut a.wants);
        a.wants = wants;
    }
    if a.wants.is_empty() {
        return usage_error("name at least one secret", true);
    }
    if !saw_dashes || a.command.is_empty() {
        return usage_error("give the command after --, e.g. fastsecrets run NAME -- COMMAND", false);
    }
    Ok(a)
}

/// This tool's own settings and internal variables (plan D7): where the store, the key
/// and the state live, and any `_FASTSECRETS_*` hand-off value. The command does not need
/// them. It goes by prefix, not by a list of known names, so a variable added later is
/// removed too. FASTSECRETS_AGENT stays: it is the caller's policy flag ("an agent is
/// reading this output"), and dropping it would switch masking off in a nested call.
/// Other tools' variables (the `secrets` CLI's and age's) are left as the caller had them.
/// The bash `fastsecrets-run` (used for logins) applies the same rule.
fn scrubbed(key: &[u8]) -> bool {
    (key.starts_with(b"FASTSECRETS_") || key.starts_with(b"_FASTSECRETS_")) && key != b"FASTSECRETS_AGENT"
}

/// The command's environment, each entry `KEY=value\0`: the caller's, minus this tool's
/// settings, plus the requested variables (the last SPEC for a variable wins).
fn build_env(wants: &[Want], values: &[Zeroizing<Vec<u8>>], keep_env: bool) -> Vec<Zeroizing<Vec<u8>>> {
    let vars: Vec<&[u8]> = wants
        .iter()
        .filter_map(|w| match &w.dest {
            Dest::Env(v) => Some(v.as_slice()),
            Dest::Fd(_) => None,
        })
        .collect();
    let mut env = Vec::new();
    for (k, v) in std::env::vars_os() {
        let kb = k.as_bytes();
        if (!keep_env && scrubbed(kb)) || vars.contains(&kb) {
            continue;
        }
        // macOS: CoreFoundation adds or rewrites this one in this process. The command
        // gets the caller's own entry, or none.
        if cfg!(target_os = "macos") && [kb, b"="].concat() == CF_ENCODING_VAR {
            let own = CF_ENCODING_AT_EXEC.load(Ordering::Relaxed);
            if !own.is_null() {
                // SAFETY: a NUL-terminated string in the environment block from exec.
                env.push(Zeroizing::new(unsafe { std::ffi::CStr::from_ptr(own) }.to_bytes_with_nul().to_vec()));
            }
            continue;
        }
        env.push(Zeroizing::new([kb, b"=", v.as_bytes(), b"\0"].concat()));
    }
    for (i, w) in wants.iter().enumerate() {
        let Dest::Env(var) = &w.dest else { continue };
        let later = wants[i + 1..].iter().any(|x| matches!(&x.dest, Dest::Env(v) if v == var));
        if later {
            continue;
        }
        let mut e = Zeroizing::new(Vec::with_capacity(var.len() + values[i].len() + 2));
        e.extend_from_slice(var);
        e.push(b'=');
        e.extend_from_slice(&values[i]);
        e.push(0);
        env.push(e);
    }
    env
}

fn errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Everything `execve` needs, built before any fork so that nothing allocates after it.
struct ExecPlan {
    _env: Vec<Zeroizing<Vec<u8>>>,
    _args: Vec<CString>,
    candidates: Vec<CString>,
    argv: Vec<*const c_char>,
    /// `/bin/sh CANDIDATE ARG...` for a script with no `#!` line (what execvp and bash do).
    sh_argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
    not_found: Vec<u8>,
    denied: Vec<u8>,
}

const SH: &[u8] = b"/bin/sh\0";

impl ExecPlan {
    fn new(command: &[OsString], env: Vec<Zeroizing<Vec<u8>>>) -> ExecPlan {
        // An argument cannot hold a NUL (it came through execve).
        let args: Vec<CString> = command.iter().map(|a| CString::new(a.as_bytes()).unwrap_or_default()).collect();
        let cmd = command[0].as_bytes();
        let mut candidates = Vec::new();
        if cmd.contains(&b'/') {
            candidates.push(args[0].clone());
        } else if !cmd.is_empty() {
            let path = env
                .iter()
                .find_map(|e| e.strip_prefix(b"PATH=").map(|p| p[..p.len() - 1].to_vec()))
                .unwrap_or_else(|| b"/usr/bin:/bin".to_vec());
            for dir in path.split(|&c| c == b':') {
                let dir: &[u8] = if dir.is_empty() { b"." } else { dir };
                if let Ok(c) = CString::new([dir, b"/", cmd].concat()) {
                    candidates.push(c);
                }
            }
        }
        let null = std::ptr::null::<c_char>();
        let argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).chain([null]).collect();
        let sh_argv: Vec<*const c_char> =
            [SH.as_ptr().cast(), null].into_iter().chain(args[1..].iter().map(|a| a.as_ptr())).chain([null]).collect();
        let envp: Vec<*const c_char> = env.iter().map(|e| e.as_ptr().cast()).chain([null]).collect();
        let shown = String::from_utf8_lossy(cmd).into_owned();
        ExecPlan {
            not_found: format!("fastsecrets run: {shown}: command not found\n").into_bytes(),
            denied: format!("fastsecrets run: {shown}: cannot be executed\n").into_bytes(),
            _env: env,
            _args: args,
            candidates,
            argv,
            sh_argv,
            envp,
        }
    }

    /// Becomes the command. Returns only on failure, with the reason already on fd 2 and
    /// the exit code bash uses: 127 not found, 126 found but not executable.
    /// Async-signal-safe: system calls only, nothing allocates.
    fn exec(&mut self) -> i32 {
        let mut denied = false;
        for c in &self.candidates {
            // SAFETY: argv, sh_argv and envp are null-terminated arrays of pointers to
            // NUL-terminated strings owned by self.
            unsafe { libc::execve(c.as_ptr(), self.argv.as_ptr(), self.envp.as_ptr()) };
            match errno() {
                libc::ENOENT | libc::ENOTDIR => {}
                libc::ENOEXEC => {
                    self.sh_argv[1] = c.as_ptr();
                    // SAFETY: as above.
                    unsafe { libc::execve(SH.as_ptr().cast(), self.sh_argv.as_ptr(), self.envp.as_ptr()) };
                    denied = true;
                    break;
                }
                libc::EACCES => denied = true,
                _ => {
                    denied = true;
                    break;
                }
            }
        }
        let (msg, code) = if denied { (&self.denied, 126) } else { (&self.not_found, 127) };
        // SIGPIPE is back at the caller's setting for the command that did not start. With
        // nobody reading stderr this write would end the process with SIGPIPE, not `code`.
        // SAFETY: signal and write are async-signal-safe; the buffer is owned.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            libc::write(2, msg.as_ptr().cast(), msg.len());
        }
        code
    }
}

fn close(fd: c_int) {
    // SAFETY: closing a descriptor this module opened.
    unsafe { libc::close(fd) };
}

fn cloexec(fd: c_int) {
    // SAFETY: fcntl on a descriptor this module opened.
    unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
}

/// A pipe, both ends close-on-exec.
fn pipe() -> Option<(c_int, c_int)> {
    let mut p = [0 as c_int; 2];
    // SAFETY: p has room for the two descriptors.
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return None;
    }
    cloexec(p[0]);
    cloexec(p[1]);
    Some((p[0], p[1]))
}

/// A secret waiting in a pipe for the command to read it on `target`.
struct Delivery {
    target: c_int,
    /// Read end, close-on-exec, numbered above every target.
    read_end: c_int,
}

/// Puts `value` in a new pipe and closes the write end, so the command reads the value
/// and then end of file. Nobody reads while this writes (the command does not exist yet),
/// so the write must not block: a value that does not fit in the pipe buffer is refused.
fn deliver(target: c_int, above: c_int, label: &[u8], value: &[u8]) -> Result<Delivery, String> {
    let name = String::from_utf8_lossy(label);
    let (r, w) = pipe().ok_or_else(|| format!("'{name}': cannot make a pipe"))?;
    // SAFETY: fcntl and write on descriptors just opened; `value` is valid for its length.
    let fits = unsafe {
        libc::fcntl(w, libc::F_SETFL, libc::O_NONBLOCK);
        let mut done = 0usize;
        loop {
            if done == value.len() {
                break true;
            }
            let n = libc::write(w, value[done..].as_ptr().cast(), value.len() - done);
            if n > 0 {
                done += n as usize;
            } else if errno() != libc::EINTR {
                break false;
            }
        }
    };
    close(w);
    if !fits {
        close(r);
        // No length here: it would put the size of a secret into a transcript.
        return Err(format!("'{name}' does not fit in a pipe buffer, so it cannot be handed over on file descriptor {target}"));
    }
    // SAFETY: duplicating a descriptor this function opened.
    let high = unsafe { libc::fcntl(r, libc::F_DUPFD_CLOEXEC, above) };
    close(r);
    if high < 0 {
        return Err(format!("file descriptor {target} is above this process's limit of open files"));
    }
    Ok(Delivery { target, read_end: high })
}

/// In the process that is about to become the command: the secrets' descriptors, and the
/// caller's umask, core limit, SIGPIPE setting and signal mask back.
/// Async-signal-safe.
fn prepare_child(deliveries: &[Delivery], limits: &CallerLimits, sigmask: Option<&libc::sigset_t>) -> bool {
    // SAFETY: plain system calls on this process.
    unsafe {
        for d in deliveries {
            if libc::dup2(d.read_end, d.target) < 0 {
                return false;
            }
        }
        libc::umask(limits.umask);
        if let Some(cur) = limits.core {
            let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::getrlimit(libc::RLIMIT_CORE, &mut rl) == 0 {
                rl.rlim_cur = cur;
                libc::setrlimit(libc::RLIMIT_CORE, &rl);
            }
        }
        if !SIGPIPE_IGNORED_AT_EXEC.load(Ordering::Relaxed) {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
        if let Some(m) = sigmask {
            libc::sigprocmask(libc::SIG_SETMASK, m, std::ptr::null_mut());
        }
    }
    true
}

const FD_FAILED: &[u8] = b"fastsecrets run: cannot set up the requested file descriptor; nothing was run\n";

/// `parse` found a website login SPEC: the bash `fastsecrets-run` takes the command.
const HANDOFF: i32 = -1;

pub fn main(args: &[OsString]) -> i32 {
    let a = match parse(args) {
        Ok(a) => a,
        Err(HANDOFF) => return crate::handoff::exec(b"run", args),
        Err(code) => return code,
    };
    let limits = harden_process();
    let names: Vec<Vec<u8>> = a.wants.iter().map(|w| w.src.clone()).collect();
    // Every secret is read before anything starts: a command never runs with half of
    // what it asked for. One decrypt per scope, however many names.
    let mut read = match read_names("run", &names, Instant::now()) {
        Ok(r) => r,
        Err(code) => return code,
    };
    if !read.all_found() {
        for (n, ans) in names.iter().zip(&read.answers) {
            say_fail("run", n, ans, read.total_scopes, &read.cfg);
        }
        read.answers = Vec::new();
        read.finish(&names);
        return 1;
    }
    let mask = a.mask.unwrap_or_else(audit::agent_shell);
    // A run-only secret (`#@runonly NAME`) reaches an agent only through a masked run:
    // --no-mask would let the command print it into the transcript. A guardrail, as
    // masking itself is.
    if !mask && read.answers.iter().any(|x| matches!(x, Answer::Found(_, true))) && audit::agent_shell() {
        for (n, ans) in names.iter().zip(&read.answers) {
            if matches!(ans, Answer::Found(_, true)) {
                errln!(
                    "fastsecrets run: '{}' is run-only: in an AI agent's shell its command's output is masked; drop --no-mask",
                    String::from_utf8_lossy(n)
                );
            }
        }
        read.answers = Vec::new();
        read.finish(&names);
        return 1;
    }
    let values: Vec<Zeroizing<Vec<u8>>> = std::mem::take(&mut read.answers)
        .into_iter()
        .map(|ans| match ans {
            Answer::Found(v, _) => v,
            _ => Zeroizing::new(Vec::new()),
        })
        .collect();
    audit::access(&read.cfg.state_dir, b"run", &names);
    trace::mark("access log appended");
    read.finish(&names);

    let mut plan = ExecPlan::new(&a.command, build_env(&a.wants, &values, a.keep_env));
    let above = a.wants.iter().filter_map(|w| if let Dest::Fd(n) = w.dest { Some(n) } else { None }).max().unwrap_or(2) + 1;
    let mut deliveries = Vec::new();
    for (w, v) in a.wants.iter().zip(&values) {
        if let Dest::Fd(target) = w.dest {
            match deliver(target, above, w.label(), v) {
                Ok(d) => deliveries.push(d),
                Err(why) => {
                    errln!("fastsecrets run: {why}; nothing was run");
                    return 1;
                }
            }
        }
    }
    trace::mark("environment and descriptors ready");

    if !mask {
        drop(values);
        trace::flush();
        if !prepare_child(&deliveries, &limits, None) {
            // SAFETY: a write of a constant to fd 2.
            unsafe { libc::write(2, FD_FAILED.as_ptr().cast(), FD_FAILED.len()) };
            return 1;
        }
        return plan.exec();
    }
    let pairs: Vec<(&[u8], &[u8])> = a.wants.iter().zip(&values).map(|(w, v)| (w.label(), v.as_slice())).collect();
    let (out, err) = (Masker::new(&pairs), Masker::new(&pairs));
    drop(pairs);
    drop(values);
    run_masked(plan, deliveries, &limits, out, err)
}

// ---- --mask: this process stays, between the command and its output ---------------------

/// The command's pid while it runs, for the signal handler.
static CHILD: AtomicI32 = AtomicI32::new(0);

const FORWARDED: [c_int; 6] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1, libc::SIGUSR2];

/// True when this process runs in the foreground of a terminal: Ctrl-C and Ctrl-\ then
/// reach the command directly (the terminal signals the whole foreground group).
static TERMINAL_FOREGROUND: AtomicBool = AtomicBool::new(false);

fn in_terminal_foreground() -> bool {
    // SAFETY: opens, queries and closes the controlling terminal, if there is one.
    unsafe {
        let fd = libc::open(b"/dev/tty\0".as_ptr().cast(), libc::O_RDONLY | libc::O_NOCTTY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let foreground = libc::tcgetpgrp(fd) == libc::getpgrp();
        libc::close(fd);
        foreground
    }
}

/// Passes a signal sent to this process on to the command. In the foreground of a
/// terminal SIGINT and SIGQUIT are not passed on: the keyboard already sent them to the
/// command, and a second copy would look like a second Ctrl-C. (macOS reports a sender
/// pid for keyboard signals too, so the sender cannot tell the two cases apart.)
/// Ceiling: there, a SIGINT sent with kill to this process alone does not reach the command.
extern "C" fn forward(sig: c_int) {
    let pid = CHILD.load(Ordering::SeqCst);
    if pid <= 0 {
        return;
    }
    if (sig == libc::SIGINT || sig == libc::SIGQUIT) && TERMINAL_FOREGROUND.load(Ordering::SeqCst) {
        return;
    }
    // SAFETY: kill is async-signal-safe.
    unsafe { libc::kill(pid, sig) };
}

fn write_all(fd: c_int, mut b: &[u8]) -> bool {
    while !b.is_empty() {
        // SAFETY: `b` is valid for its length.
        let n = unsafe { libc::write(fd, b.as_ptr().cast(), b.len()) };
        if n > 0 {
            b = &b[n as usize..];
        } else if errno() != libc::EINTR {
            return false;
        }
    }
    true
}

/// Copies `from` to `to` through the filter until end of file. Returns how many values
/// were hidden. If `to` goes away (a closed pipe), `from` is closed so the command sees
/// a broken pipe, as it would without the filter.
fn pump(from: c_int, to: c_int, mut m: Masker) -> u64 {
    let mut buf = Zeroizing::new(vec![0u8; 65536]);
    let mut out = Zeroizing::new(Vec::with_capacity(65536 + 256));
    let mut open = true;
    loop {
        // SAFETY: `buf` is valid for its length.
        let n = unsafe { libc::read(from, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 && errno() == libc::EINTR {
            continue;
        }
        if n <= 0 {
            break;
        }
        out.clear();
        m.feed(&buf[..n as usize], &mut out);
        if !write_all(to, &out) {
            open = false;
            break;
        }
    }
    if open {
        out.clear();
        m.finish(&mut out);
        write_all(to, &out);
    }
    close(from);
    m.hits
}

fn run_masked(mut plan: ExecPlan, deliveries: Vec<Delivery>, limits: &CallerLimits, out: Masker, err: Masker) -> i32 {
    // Fail closed: masked output was asked for, so without the pipes nothing runs.
    let (Some((out_r, out_w)), Some((err_r, err_w))) = (pipe(), pipe()) else {
        errln!("fastsecrets run: cannot make the pipes to hide secrets in the output; nothing was run");
        return 1;
    };
    TERMINAL_FOREGROUND.store(in_terminal_foreground(), Ordering::SeqCst);
    // The forwarded signals stay blocked from before the fork until the handler knows the
    // pid, so one that arrives in between is delivered to the handler, not lost.
    // SAFETY: signal-set calls on local storage; fork in a single-threaded process.
    let (pid, old_mask) = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in FORWARDED {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, &mut old);
        (libc::fork(), old)
    };
    if pid == 0 {
        // The command-to-be: system calls only until execve.
        // SAFETY: dup2 onto stdout and stderr; _exit never returns.
        unsafe {
            let ok = libc::dup2(out_w, 1) >= 0 && libc::dup2(err_w, 2) >= 0 && prepare_child(&deliveries, limits, Some(&old_mask));
            if !ok {
                libc::write(2, FD_FAILED.as_ptr().cast(), FD_FAILED.len());
                libc::_exit(1);
            }
            libc::_exit(plan.exec());
        }
    }
    // The handlers, with what was there before them. The signals stay blocked.
    // SAFETY: sigaction on local storage.
    let mut before: [libc::sigaction; FORWARDED.len()] = unsafe { std::mem::zeroed() };
    if pid > 0 {
        CHILD.store(pid, Ordering::SeqCst);
        // SAFETY: as above; `forward` is async-signal-safe.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = forward as extern "C" fn(c_int) as usize;
            sa.sa_flags = libc::SA_RESTART;
            libc::sigemptyset(&mut sa.sa_mask);
            for (s, old) in FORWARDED.iter().zip(before.iter_mut()) {
                libc::sigaction(*s, &sa, old);
            }
        }
    }
    close(out_w);
    close(err_w);
    for d in &deliveries {
        close(d.read_end);
    }
    // The environment block (it holds the values) is no longer needed here.
    drop(plan);
    if pid < 0 {
        close(out_r);
        close(err_r);
        // SAFETY: restoring the mask saved above.
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut()) };
        errln!("fastsecrets run: cannot start a process; nothing was run");
        return 1;
    }
    // One thread per stream: a reader that is slow on one never stalls the other, and
    // the command can fill both pipes in any order. They start with the forwarded signals
    // blocked and keep them blocked, so only this thread ever runs the handler.
    let out_thread = std::thread::spawn(move || pump(out_r, 1, out));
    let err_thread = std::thread::spawn(move || pump(err_r, 2, err));

    let mut status: c_int = 0;
    // SAFETY: signal-mask and wait calls for the child forked above, on local storage.
    unsafe {
        libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
        // Wait for the command to end without collecting it yet: its pid stays taken, so
        // a signal passed on in this window cannot reach another process.
        let mut info: libc::siginfo_t = std::mem::zeroed();
        while libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOWAIT) < 0
            && errno() == libc::EINTR
        {}
        // The command is gone. From here a signal is for this process: it gets back what
        // the caller had (ends it by default, or stays ignored under nohup). Otherwise a
        // background process that keeps the output open would leave a filter that holds
        // the values and that only SIGKILL could end.
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in FORWARDED {
            libc::sigaddset(&mut set, s);
        }
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        CHILD.store(0, Ordering::SeqCst);
        for (s, old) in FORWARDED.iter().zip(before.iter()) {
            libc::sigaction(*s, old, std::ptr::null_mut());
        }
        while libc::waitpid(pid, &mut status, 0) < 0 && errno() == libc::EINTR {}
        libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
    }
    // As with bash, the filter then waits for end of file on both streams.
    let hid_out = out_thread.join().unwrap_or(0);
    let hid_err = err_thread.join().unwrap_or(0);
    for hid in [hid_out, hid_err] {
        if hid > 0 {
            write_all(2, format!("fastsecrets run: hid {hid} secret value(s) in this output\n").as_bytes());
        }
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        1
    }
}
