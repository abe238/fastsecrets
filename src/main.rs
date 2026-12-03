fn main() {
    let code = fastsecrets::run(std::env::args_os().collect());
    fastsecrets::trace::flush();
    std::process::exit(code);
}

/// Runs before main, so before the Rust runtime reopens a closed fd 0/1/2 on /dev/null:
/// records whether fd 1 was closed at exec (`get NAME >&-`), which run() treats as a
/// failed write, exit 1, as bash's printf does. Also records whether SIGPIPE was ignored.
extern "C" fn record_stdout_at_exec() {
    // SAFETY: fcntl(F_GETFD) on a descriptor number only queries the fd table.
    if unsafe { libc::fcntl(1, libc::F_GETFD) } == -1 {
        fastsecrets::STDOUT_CLOSED_AT_EXEC.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    // The Rust runtime ignores SIGPIPE before main; `run` gives its command what the caller had.
    // SAFETY: sigaction with a null new action only reads the current one.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut old) == 0 && old.sa_sigaction == libc::SIG_IGN {
            fastsecrets::SIGPIPE_IGNORED_AT_EXEC.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[used]
#[cfg_attr(target_os = "macos", link_section = "__DATA,__mod_init_func")]
#[cfg_attr(target_os = "linux", link_section = ".init_array")]
static RECORD_STDOUT_AT_EXEC: extern "C" fn() = record_stdout_at_exec;

/// macOS: CoreFoundation (loaded with Security.framework) adds __CF_USER_TEXT_ENCODING to
/// this process's environment before main. dyld hands every initializer the environment
/// array from exec: record the caller's own entry, so `run` passes on what the caller
/// had, or nothing. Ceiling: an entry whose user id is not this user's has already been
/// replaced in that array by CoreFoundation (its initializer runs first), so the command
/// then gets CoreFoundation's corrected value, not the caller's bytes.
#[cfg(target_os = "macos")]
extern "C" fn record_cf_env_at_exec(_argc: libc::c_int, _argv: *const *const libc::c_char, envp: *const *const libc::c_char) {
    if envp.is_null() {
        return;
    }
    // SAFETY: envp is the null-terminated array of NUL-terminated strings from exec.
    unsafe {
        let mut p = envp;
        while !(*p).is_null() {
            if std::ffi::CStr::from_ptr(*p).to_bytes().starts_with(fastsecrets::CF_ENCODING_VAR) {
                fastsecrets::CF_ENCODING_AT_EXEC.store((*p).cast_mut(), std::sync::atomic::Ordering::Relaxed);
            }
            p = p.add(1);
        }
    }
}

#[cfg(target_os = "macos")]
#[used]
#[link_section = "__DATA,__mod_init_func"]
static RECORD_CF_ENV_AT_EXEC: extern "C" fn(libc::c_int, *const *const libc::c_char, *const *const libc::c_char) =
    record_cf_env_at_exec;
