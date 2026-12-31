//! fastsecrets: the front door. `get` (a read-only, fast reader for the age-encrypted
//! secrets store) and `run` (a command with secrets from it, runcmd.rs, DESIGN section 8)
//! are answered here; every other command is handed to the bash side (handoff.rs,
//! DESIGN section 9). DESIGN.md is the contract; `libexec/fastsecrets/fastsecrets-get`
//! `_from_store` is the behavior oracle.
//!
//! Every store file is opened through the post-quantum core (`pq`), and no classic key
//! code is compiled in: the `age` crate is built with default features off (D2). The
//! post-quantum types compile, a classic key type does not:
//!
//! ```
//! let _ = age::pq::Identity::generate();
//! let _: Option<age::tagpq::Recipient> = None;
//! ```
//!
//! ```compile_fail
//! let _ = age::x25519::Identity::generate();
//! ```
//!
//! ```compile_fail
//! let _: Option<age::tag::Recipient> = None;
//! ```

/// `eprintln!`, `eprint!`, `println!` and `print!` panic when the write fails, and the
/// release profile aborts on a panic: a caller that closed its end of stderr or stdout
/// would get SIGABRT and a crash report where the contract says exit 0, 1 or 2. These
/// write the same bytes and ignore a failed write.
macro_rules! errln {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), $($a)*);
    }};
}
macro_rules! err {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stderr(), $($a)*);
    }};
}
macro_rules! outln {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stdout(), $($a)*);
    }};
}
macro_rules! out {
    ($($a:tt)*) => {{
        use std::io::Write as _;
        let _ = write!(std::io::stdout(), $($a)*);
    }};
}

pub mod audit;
pub mod bech32;
pub mod chip;
#[cfg(target_os = "macos")]
pub mod chip_macos;
mod chiphelper;
pub mod chipkey;
pub mod chipread;
pub mod chipserve;
#[cfg(target_os = "macos")]
pub mod chipserve_macos;
pub mod decrypt;
pub mod handoff;
mod hidden;
pub mod index;
mod key;
pub mod keyfile;
pub mod mask;
pub mod p256tag;
pub mod pq;
mod recovery;
mod rekey;
pub mod runcmd;
#[cfg(target_os = "macos")]
pub mod se_macos;
pub mod store;
pub mod trace;
pub mod util;
#[cfg(test)]
mod kat;
#[cfg(test)]
mod testutil;

use std::cell::RefCell;
use std::ffi::OsString;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use decrypt::{Decrypter, Outcome, ScopeResult};
use store::Answer;
use util::env_nonempty;

const USAGE: &str = "usage: fastsecrets get NAME [NAME ...] [--deadline-ms N]
       fastsecrets run [options] [SPEC...] -- COMMAND [ARG...]   (see: fastsecrets run --help)

Read-only, fast reader for the age-encrypted secrets store. Every other command:
fastsecrets help

  get NAME          print the value with no trailing newline
  get NAME1 NAME2   print NAME=value lines, in the order given; all or nothing
  get NAME --copy   put one on the clipboard instead, cleared after 30 s (handed to
                    the helper scripts, like every command but get and run)
  --deadline-ms N   give up (exit 1, print nothing) if output has not started after N ms
  -h, --help        this help
  -V, --version     version

exit status:
  0  found
  1  missing, empty, expired, unreadable, defined in more than one readable scope,
     run-only in an AI agent's shell, the key file holds anything but one post-quantum
     key, or a store file breaks the post-quantum policy (both: nothing is read)
  2  usage error (including an invalid NAME)

run-only: a secret set with 'fastsecrets set NAME --run-only' is never printed in an AI
agent's shell (one name or several, all or nothing); 'fastsecrets run NAME -- COMMAND'
hands it to the command with masking on. The shell is recognized by its environment
variables: a guardrail against a mistake, never a security boundary.

environment (empty means unset):
  FASTSECRETS_DIR        default $HOME/.fastsecrets/store
  FASTSECRETS_KEY        default $HOME/.fastsecrets/key.txt
  FASTSECRETS_STATE_DIR  default $HOME/.fastsecrets/state
";

pub struct Config {
    pub secrets_dir: PathBuf,
    pub age_key: PathBuf,
    pub state_dir: PathBuf,
}

impl Config {
    /// Bash `${VAR:-default}` for every variable. Only fastsecrets' own names are read:
    /// 1.0.0 shares nothing with the `secrets` CLI or a 0.x store (plan D5), so the names
    /// and default folders 0.x used have no effect here.
    pub fn from_env() -> Config {
        let home = std::env::var_os("HOME").unwrap_or_default().into_vec();
        let with_home = |suffix: &str| PathBuf::from(OsString::from_vec([home.as_slice(), suffix.as_bytes()].concat()));
        Config {
            secrets_dir: env_nonempty("FASTSECRETS_DIR").map(PathBuf::from).unwrap_or_else(|| with_home("/.fastsecrets/store")),
            age_key: env_nonempty("FASTSECRETS_KEY").map(PathBuf::from).unwrap_or_else(|| with_home("/.fastsecrets/key.txt")),
            state_dir: env_nonempty("FASTSECRETS_STATE_DIR").map(PathBuf::from).unwrap_or_else(|| with_home("/.fastsecrets/state")),
        }
    }
}

// ---- watchdog -----------------------------------------------------------------------

const ARMED: u8 = 0;
const DISARMED: u8 = 1;
const FIRED: u8 = 2;
static WATCHDOG: AtomicU8 = AtomicU8::new(ARMED);
/// When the watchdog fires, if it is armed: the served chip helper takes at most a quarter
/// of what is left (chipserve::budget).
static DEADLINE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();

pub(crate) fn deadline() -> Option<Instant> {
    DEADLINE.get().copied()
}

fn arm_watchdog(ms: u64) {
    let _ = DEADLINE.set(Instant::now() + Duration::from_millis(ms));
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(ms));
        if WATCHDOG.compare_exchange(ARMED, FIRED, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            // A chip helper still running would outlive this process.
            #[cfg(target_os = "macos")]
            chip_macos::kill_running();
            let _ = std::io::stderr().write_all(b"fastsecrets get: deadline exceeded\n");
            // SAFETY: immediate exit; nothing has been written to stdout.
            unsafe { libc::_exit(1) };
        }
    });
}

/// Called before any output. If the watchdog already fired, it is exiting the process:
/// wait for that instead of printing.
fn disarm_watchdog() {
    if WATCHDOG.compare_exchange(ARMED, DISARMED, Ordering::SeqCst, Ordering::SeqCst).is_err()
        && WATCHDOG.load(Ordering::SeqCst) == FIRED
    {
        loop {
            std::thread::park();
        }
    }
}

// ---- process hygiene ----------------------------------------------------------------

/// Set by the binary's pre-main constructor (main.rs) when fd 1 was closed at exec.
pub static STDOUT_CLOSED_AT_EXEC: AtomicBool = AtomicBool::new(false);

/// Set by the binary's pre-main constructor when SIGPIPE was already ignored at exec. The
/// Rust runtime then ignores it for this process; `run` hands the command what the caller had.
pub static SIGPIPE_IGNORED_AT_EXEC: AtomicBool = AtomicBool::new(false);

/// macOS: the caller's own `__CF_USER_TEXT_ENCODING=...` entry, set by the pre-main
/// constructor (it points into the environment block from exec, which lives as long as
/// the process). Null when the caller had none: CoreFoundation then added the variable to
/// this process, and `run` does not pass it on.
pub static CF_ENCODING_AT_EXEC: std::sync::atomic::AtomicPtr<std::os::raw::c_char> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
pub const CF_ENCODING_VAR: &[u8] = b"__CF_USER_TEXT_ENCODING=";

/// What the caller had, so `run` can hand it back to the command it starts.
pub(crate) struct CallerLimits {
    pub umask: libc::mode_t,
    /// The soft core limit, when it could be read.
    pub core: Option<libc::rlim_t>,
}

pub(crate) fn harden_process() -> CallerLimits {
    // SAFETY: plain syscalls on this process.
    unsafe {
        let umask = libc::umask(0o077);
        let mut core = None;
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_CORE, &mut rl) == 0 {
            core = Some(rl.rlim_cur);
            rl.rlim_cur = 0;
            libc::setrlimit(libc::RLIMIT_CORE, &rl);
        }
        CallerLimits { umask, core }
    }
}

// ---- CLI ----------------------------------------------------------------------------

enum Parsed {
    Exit(i32),
    Get { names: Vec<Vec<u8>>, deadline_ms: Option<u64> },
}

fn usage_error(msg: &str) -> Parsed {
    errln!("fastsecrets: {msg}");
    err!("{USAGE}");
    Parsed::Exit(2)
}

fn parse_args(args: &[OsString]) -> Parsed {
    let mut names = Vec::new();
    let mut deadline_ms = None;
    let mut seen_get = false;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        let b = a.as_bytes();
        match b {
            b"-h" | b"--help" => {
                out!("{USAGE}");
                return Parsed::Exit(0);
            }
            b"-V" | b"--version" => {
                outln!("fastsecrets {}", env!("CARGO_PKG_VERSION"));
                return Parsed::Exit(0);
            }
            _ => {}
        }
        let deadline_val = if b == b"--deadline-ms" {
            Some(it.next().map(|v| v.as_bytes().to_vec()).unwrap_or_default())
        } else {
            b.strip_prefix(b"--deadline-ms=").map(|v| v.to_vec())
        };
        if let Some(v) = deadline_val {
            match std::str::from_utf8(&v).ok().filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())).and_then(|s| s.parse::<u64>().ok()) {
                Some(n) => deadline_ms = Some(n),
                None => return usage_error("--deadline-ms needs a whole number of milliseconds"),
            }
            continue;
        }
        if b.starts_with(b"-") {
            return usage_error(&format!("unknown option: {}", a.to_string_lossy()));
        }
        if !seen_get {
            if b != b"get" {
                return usage_error(&format!("unknown command: {}", a.to_string_lossy()));
            }
            seen_get = true;
            continue;
        }
        names.push(b.to_vec());
    }
    if !seen_get || names.is_empty() {
        return usage_error("expected: get NAME [NAME ...]");
    }
    Parsed::Get { names, deadline_ms }
}

// ---- reading ------------------------------------------------------------------------

struct Scope {
    file: OsString,
    label: String,
    /// None when reading the file failed.
    bytes: Option<Vec<u8>>,
}

/// The first scope whose bytes the policy refuses, and why, with no key used. A file that
/// is no readable age header is left for the scan, which skips it as unreadable.
fn policy_refusal(scopes: &[Scope]) -> Option<(&Scope, String)> {
    scopes.iter().find_map(|s| pq::check(&pq::inspect(s.bytes.as_deref()?).ok()?).err().map(|why| (s, why)))
}

struct Ctx<'a> {
    cfg: &'a Config,
    dec: Decrypter<'a>,
    scopes: Vec<Scope>,
    names: &'a [Vec<u8>],
    now: i64,
    /// Set when a scope could not be decided and nothing may be answered (fail closed).
    refused: RefCell<Option<String>>,
    /// Set when a read with a chip key failed: the scope's label and why. The command
    /// stops there (no further scope is tried, nothing is answered or cached).
    chip_failed: RefCell<Option<(String, chipread::Fault)>>,
}

impl Ctx<'_> {
    fn decrypt(&self, s: &Scope) -> ScopeResult {
        let r = match &s.bytes {
            Some(b) => self.dec.decrypt(b),
            None => ScopeResult { outcome: Outcome::Unreadable, clean: false, undecided: None, ms: 0.0 },
        };
        if let Some(why) = &r.undecided {
            let what = match r.outcome {
                Outcome::Refused(_) => "refused",
                Outcome::ChipFailed(_) => "chip read failed",
                _ => "unreadable",
            };
            audit::fast(&self.cfg.state_dir, &format!("{what} {}: {why}", s.label), r.ms, self.names);
        }
        if let Outcome::Refused(why) = &r.outcome {
            self.refused.borrow_mut().get_or_insert_with(|| format!("scope {}: {why}", s.label));
        }
        if let Outcome::ChipFailed(f) = r.outcome {
            self.chip_failed.borrow_mut().get_or_insert_with(|| (s.label.clone(), f));
        }
        r
    }

    /// A chip key only, before the full scan (plan 5.3 rule 2, strict reading): every
    /// scope's bytes pass the policy check before any chip call. True when one is refused
    /// (recorded as `decrypt` records it). A file that is no readable age header is left
    /// for the scan, which skips it as unreadable without asking the chip.
    fn refuse_before_chip(&self) -> bool {
        let Some((s, why)) = policy_refusal(&self.scopes) else { return false };
        audit::fast(&self.cfg.state_dir, &format!("refused {}: {why}", s.label), 0.0, self.names);
        self.refused.borrow_mut().get_or_insert_with(|| format!("scope {}: {why}", s.label));
        true
    }

    /// Warm read from a valid index. None means "do a full scan instead".
    fn warm(&self, body: &index::Body) -> Option<Vec<Answer>> {
        let mut plains: Vec<(usize, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut answers = Vec::with_capacity(self.names.len());
        for name in self.names {
            let hits = index::lookup(body, name);
            let ans = match hits.len() {
                0 => Answer::Missing { readable: body.len() },
                1 => {
                    let i = self.scopes.iter().position(|s| s.file.as_bytes() == hits[0])?;
                    if !plains.iter().any(|(j, _)| *j == i) {
                        match self.decrypt(&self.scopes[i]).outcome {
                            Outcome::Plain(mut p) => {
                                store::strip_nul(&mut p);
                                plains.push((i, p));
                            }
                            _ => return None,
                        }
                    }
                    let plain = &plains.iter().find(|(j, _)| *j == i)?.1;
                    store::find_value(plain, name)?;
                    store::resolve(name, &[(self.scopes[i].label.as_str(), &plain[..])], self.now)
                }
                _ => Answer::Duplicate(
                    hits.iter()
                        .filter_map(|h| self.scopes.iter().find(|s| s.file.as_bytes() == *h))
                        .map(|s| s.label.clone())
                        .collect(),
                ),
            };
            answers.push(ans);
        }
        Some(answers)
    }

    /// Full scan of every scope. Returns the answers and, when every scope either
    /// decrypted cleanly or definitively was not ours, the index body to cache.
    fn full(&self) -> (Vec<Answer>, Option<index::Body>) {
        let mut readable: Vec<(&Scope, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut all_clean = true;
        for s in &self.scopes {
            let r = self.decrypt(s);
            if matches!(r.outcome, Outcome::ChipFailed(_)) {
                // A hung helper costs one time limit, not one per scope.
                return (Vec::new(), None);
            }
            all_clean &= r.clean;
            if let Outcome::Plain(mut p) = r.outcome {
                store::strip_nul(&mut p);
                readable.push((s, p));
            }
        }
        let view: Vec<(&str, &[u8])> = readable.iter().map(|(s, p)| (s.label.as_str(), &p[..])).collect();
        let answers = self.names.iter().map(|n| store::resolve(n, &view, self.now)).collect();
        // The list of names is for the index, which only a Mac keeps (`index_header`).
        let body = (all_clean && cfg!(target_os = "macos")).then(|| {
            readable.iter().map(|(s, p)| (s.file.as_bytes().to_vec(), store::names_in(p))).collect()
        });
        (answers, body)
    }
}

pub(crate) fn say_fail(cmd: &str, name: &[u8], a: &Answer, total_scopes: usize, cfg: &Config) {
    let n = String::from_utf8_lossy(name);
    match a {
        Answer::Found(..) => {}
        Answer::Missing { readable: 0 } => errln!(
            "fastsecrets {cmd}: '{n}': this machine's key decrypts none of the {total_scopes} scope(s) in {}",
            cfg.secrets_dir.join("store").display()
        ),
        Answer::Missing { readable } => {
            errln!("fastsecrets {cmd}: '{n}' not found in the {readable} scope(s) this machine can read")
        }
        Answer::Duplicate(s) => errln!(
            "fastsecrets {cmd}: '{n}' is defined in more than one readable scope: {}; refusing to guess which one wins",
            s.join(" ")
        ),
        Answer::Empty => errln!("fastsecrets {cmd}: '{n}' is empty"),
        Answer::Expired(t) => errln!("fastsecrets {cmd}: '{n}' expired at {} (Unix time {t})", util::utc_stamp(*t)),
    }
}

/// In an AI agent's shell a secret marked run-only (`#@runonly NAME`) is never printed: it
/// is only handed to a command by `run`. True when that refuses this read; each such name
/// is reported under `cmd`. The environment is looked at only when a flag is present.
/// A guardrail against an agent printing the value by mistake, never a security
/// boundary: it is the same environment check as `audit::agent_shell`.
fn refuse_run_only(cmd: &str, names: &[Vec<u8>], answers: &[Answer]) -> bool {
    if !answers.iter().any(|a| matches!(a, Answer::Found(_, true))) || !audit::agent_shell() {
        return false;
    }
    for (n, a) in names.iter().zip(answers) {
        if matches!(a, Answer::Found(_, true)) {
            let n = String::from_utf8_lossy(n);
            errln!(
                "fastsecrets {cmd}: '{n}' is run-only: in an AI agent's shell it is never printed; use 'fastsecrets run {n} -- COMMAND'"
            );
        }
    }
    true
}

/// A store file broke the policy: nothing is printed, every name is reported, exit 1.
fn refuse(cmd: &str, names: &[Vec<u8>], why: &str) -> i32 {
    fail_all(
        cmd,
        names,
        &format!("not read: {why}. Nothing is answered from a store that holds a file this tool refuses"),
    )
}

fn fail_all(cmd: &str, names: &[Vec<u8>], msg: &str) -> i32 {
    disarm_watchdog();
    for n in names {
        errln!("fastsecrets {cmd}: '{}': {msg}", String::from_utf8_lossy(n));
    }
    1
}

/// What a read of some names concluded, plus what is still owed after the answer is out.
pub(crate) struct Read {
    /// One per requested name, in order. Zeroized on drop.
    pub answers: Vec<Answer>,
    pub cfg: Config,
    pub total_scopes: usize,
    header: Option<Vec<u8>>,
    new_body: Option<index::Body>,
    t0: Instant,
}

impl Read {
    pub fn all_found(&self) -> bool {
        self.answers.iter().all(|a| matches!(a, Answer::Found(..)))
    }

    /// After the answer is out: cache the scope index, note a slow read.
    pub fn finish(&mut self, names: &[Vec<u8>]) {
        if let (Some(h), Some(body)) = (self.header.take(), self.new_body.take()) {
            if audit::ensure_dir(&self.cfg.state_dir) {
                let _ = index::write(&self.cfg.state_dir, &index::render(&h, &body));
            }
        }
        let ms = self.t0.elapsed().as_secs_f64() * 1000.0;
        if ms > 50.0 {
            audit::fast(&self.cfg.state_dir, "slow read", ms, names);
        }
    }
}

/// Resolves `names` (already validated) against the store: one decrypt per scope, however
/// many names. Err is the exit code, with the reason already on stderr under `cmd`.
pub(crate) fn read_names(cmd: &str, names: &[Vec<u8>], t0: Instant) -> Result<Read, i32> {
    let cfg = Config::from_env();
    trace::mark("args, hygiene, config");
    // The store's format file, before the key and anything else (plan D9, 5.3 item 1).
    let state = store::format(&cfg.secrets_dir);
    if state != store::Format::Fine {
        disarm_watchdog();
        store::report(&cfg.secrets_dir, &state);
        return Err(1);
    }
    trace::mark("store format checked");

    // Any readable non-directory, as `age -i` takes it: a pipe (FASTSECRETS_KEY=/dev/stdin) is valid, not only a regular file.
    // Opened first and looked at through the open file: on macOS, `stat` of /dev/stdin fails
    // now and then with EBADF when many reads start at once, while `open` and `fstat` do not
    // (50 at a time: 62 of 10,000 against 0 of 10,000). A path that does not open is looked
    // at by name, so each message stays what it was: a folder or nothing there is "no age
    // identity", a file that does not open is "cannot read".
    let opened = std::fs::File::open(&cfg.age_key);
    let meta = match &opened {
        Ok(f) => f.metadata(),
        Err(_) => std::fs::metadata(&cfg.age_key),
    };
    if !meta.as_ref().is_ok_and(|m| !m.is_dir()) {
        // The opt-in trace says how the look failed.
        match &meta {
            Err(e) => trace::mark_with("no identity: metadata of the key path failed", format_args!("{:?}: {e}", e.kind())),
            Ok(_) => trace::mark("no identity: the key path is a folder"),
        }
        return Err(fail_all(cmd, names, &format!("no age identity at {}", cfg.age_key.display())));
    }
    // Reading stops past the limit, so a huge file is refused without being read whole.
    let read_key = opened.and_then(|mut f| util::read_zeroized(&mut f, keyfile::MAX_KEY_FILE));
    let (key_bytes, over) = match read_key {
        Ok(r) => r,
        Err(_) => return Err(fail_all(cmd, names, &format!("cannot read the age identity at {}", cfg.age_key.display()))),
    };
    trace::mark("identity read");
    // The key is checked before any store file is read (plan 5.3 rule 1).
    let parsed = if over { Err("the key file is over 16 MiB".to_string()) } else { keyfile::parse(&key_bytes) };
    let key = match parsed {
        Ok(k) => k,
        Err(why) => {
            audit::fast(&cfg.state_dir, &format!("refused: {why}"), 0.0, names);
            return Err(fail_all(cmd, names, &format!("not read: the key file {} is refused: {why}", cfg.age_key.display())));
        }
    };
    trace::mark("identity parsed");
    let store_dir = cfg.secrets_dir.join("store");
    let files = store::list_scopes(&store_dir).unwrap_or_default();
    if files.is_empty() {
        return Err(fail_all(cmd, names, &format!("no scopes in {}", store_dir.display())));
    }
    trace::mark("scopes listed");
    // A label goes into messages on the terminal, so every byte of a file name outside
    // printable ASCII becomes `?` in it (store::scope_label): a file name cannot put an
    // escape sequence or a bidi override there. A file that is not a regular file (a link, a
    // FIFO) is never followed or waited on: it counts as unreadable, as a folder does.
    let scopes: Vec<Scope> = files
        .into_iter()
        .map(|f| Scope { label: store::scope_label(&f), bytes: store::read_regular(&store_dir.join(&f)).ok(), file: f })
        .collect();
    // The scope-name rule (B8), before any key is used: a scope file whose name breaks it is
    // refused, as `_check_store` refuses it for the bash commands. A file the policy refuses
    // is named instead when there is one, as before the rule, and as bash names it first.
    if let Some(bad) = scopes.iter().find(|s| !s.file.as_bytes().strip_suffix(b".env.age").is_some_and(store::scope_name_ok)) {
        // fast.log keeps its own rule: control bytes only.
        let logged = |b: &[u8]| String::from_utf8_lossy(&util::sanitize(b)).into_owned();
        let why = match policy_refusal(&scopes) {
            Some((s, why)) => {
                let b = s.file.as_bytes();
                audit::fast(&cfg.state_dir, &format!("refused {}: {why}", logged(b.strip_suffix(b".env.age").unwrap_or(b))), 0.0, names);
                format!("scope {}: {why}", s.label)
            }
            None => {
                audit::fast(&cfg.state_dir, &format!("refused store/{}: {}", logged(bad.file.as_bytes()), store::NOT_A_SCOPE_NAME), 0.0, names);
                format!("store/{}: {}", util::printable_name(bad.file.as_bytes()), store::NOT_A_SCOPE_NAME)
            }
        };
        return Err(refuse(cmd, names, &why));
    }
    trace::mark("scopes read");

    // A chip key: the identity that asks the helper and the chip, only when an entry
    // carries this Mac's tag (the helper that stays running, unless the state folder holds
    // the off marker; native `get` and `run` may start one). A file key: the path it always had.
    let chip_id = key.chip().map(|k| chipread::ChipIdentity::new(k, chipread::SystemBackend::with_state(&cfg.state_dir, true)));
    let dec = match (&chip_id, key.file()) {
        (Some(id), _) => Decrypter::chip(id),
        (None, Some(k)) => Decrypter::new(k),
        (None, None) => unreachable!("a key is a file key or a chip key"),
    };
    let ctx = Ctx {
        cfg: &cfg,
        dec,
        scopes,
        names,
        now: util::now_secs(),
        refused: RefCell::new(None),
        chip_failed: RefCell::new(None),
    };

    let header = index_header(&cfg, &ctx.scopes, &key_bytes);
    trace::mark("index header (hashes, canonical dir)");
    let warm = header.as_ref().and_then(|h| {
        let file = index::read(&cfg.state_dir)?;
        let body = index::parse(&file, h)?;
        trace::mark("index read and parsed");
        ctx.warm(&body)
    });
    trace::mark(if warm.is_some() { "warm read done" } else { "warm read not used" });
    let (answers, new_body) = match warm {
        Some(a) => (a, None),
        None if ctx.refused.borrow().is_some() || ctx.chip_failed.borrow().is_some() => (Vec::new(), None),
        None if chip_id.is_some() && ctx.refuse_before_chip() => (Vec::new(), None),
        None => ctx.full(),
    };
    if let Some(why) = ctx.refused.take() {
        return Err(refuse(cmd, names, &why));
    }
    if let Some((label, f)) = ctx.chip_failed.take() {
        return Err(fail_all(cmd, names, &chipread::message(f, Some(&label), &chipread::helper_shown())));
    }
    let total_scopes = ctx.scopes.len();
    drop(ctx);
    Ok(Read { answers, cfg, total_scopes, header, new_body, t0 })
}

/// `fastsecrets`, `-h`, `--help`, `help`: the full command list from the helper scripts.
/// Before they are installed (a plain `cargo install`), the native help and how to get
/// the rest, still exit 0: asking for help is not an error.
fn top_help() -> i32 {
    if handoff::libexec_dir().is_ok_and(|d| d.join("fastsecrets-help").is_file()) {
        return handoff::exec(b"help", &[]);
    }
    out!("{USAGE}");
    errln!("fastsecrets: the other commands (init, set, list, ...) need the helper scripts;");
    errln!("fastsecrets: after 'cargo install fastsecrets' run 'fastsecrets setup-libexec'");
    0
}

/// The whole program. Returns the exit code; every secret buffer is dropped (zeroized)
/// before it returns.
pub fn run(args: Vec<OsString>) -> i32 {
    trace::begin();
    // The front door (DESIGN section 9): one comparison of the first word, nothing else,
    // before a native `get` or `run` starts.
    match args.get(1).map(|a| a.as_bytes()) {
        Some(b"run") => return runcmd::main(&args[2..]),
        Some(b"get") => {
            if args[2..].iter().any(|a| a.as_bytes() == b"--copy") {
                return handoff::exec(b"get", &args[2..]);
            }
        }
        Some(b"version" | b"-V" | b"--version") => {
            outln!("fastsecrets {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(b"setup-libexec") => return handoff::setup_libexec(&args[2..]),
        // Whole commands inside the binary (D13): no key or passphrase passes through a shell.
        Some(b"key") => return key::main(&args[2..]),
        Some(b"recovery") => return recovery::main(&args[2..]),
        Some(b"rekey") => return rekey::main(&args[2..]),
        Some(b"chip-helper") => return chiphelper::main(&args[2..]),
        Some(b"help") => match args.get(2).map(|a| a.as_bytes()) {
            Some(b"get") => {
                out!("{USAGE}");
                return 0;
            }
            Some(b"run") => return runcmd::main(&[OsString::from("--help")]),
            Some(b"key") => return key::main(&[OsString::from("--help")]),
            Some(b"recovery") => return recovery::main(&[OsString::from("--help")]),
            Some(b"rekey") => return rekey::main(&[OsString::from("--help")]),
            Some(b"chip-helper") => return chiphelper::main(&[OsString::from("--help")]),
            None => return top_help(),
            _ => return handoff::exec(b"help", &args[2..]),
        },
        None | Some(b"-h" | b"--help") => return top_help(),
        // An option first is the native `get` with its options before the word `get`.
        Some(w) if w.starts_with(b"-") => {}
        // The hidden operations for the bash helpers (plan 5.4). Any other word that starts
        // with `_` gets the hand-off's "no such command".
        Some(w) if w.starts_with(b"_") => return hidden::main(w, &args[2..]).unwrap_or_else(|| handoff::exec(w, &args[2..])),
        Some(w) => return handoff::exec(w, &args[2..]),
    }
    let (names, deadline_ms) = match parse_args(&args) {
        Parsed::Exit(c) => return c,
        Parsed::Get { names, deadline_ms } => (names, deadline_ms),
    };
    let invalid: Vec<&Vec<u8>> = names.iter().filter(|n| !store::valid_name(n)).collect();
    if !invalid.is_empty() {
        for n in invalid {
            errln!(
                "fastsecrets get: invalid name '{}' (letters, numbers and _ only, not starting with a number)",
                String::from_utf8_lossy(n)
            );
        }
        return 2;
    }
    harden_process();
    if let Some(ms) = deadline_ms {
        arm_watchdog(ms);
    }
    let mut read = match read_names("get", &names, Instant::now()) {
        Ok(r) => r,
        Err(code) => return code,
    };

    disarm_watchdog();
    let run_only = refuse_run_only("get", &names, &read.answers);
    let code = if read.all_found() && !run_only {
        let out = render(&names, &read.answers);
        // Straight to fd 1: std's stdout would copy a short value into its own buffer,
        // which is never zeroized. A fd 1 that was closed at exec (the runtime has since
        // reopened it on /dev/null) is a failed write, as for bash's printf.
        // SAFETY: fd 1 is open (closed ones were reopened); ManuallyDrop never closes it.
        let mut fd1 = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(1) });
        let written = !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && fd1.write_all(&out).is_ok();
        trace::mark("value written");
        if written {
            let op = env_nonempty("_FASTSECRETS_AUDIT_OP").map(|v| v.into_vec()).unwrap_or_else(|| b"get".to_vec());
            audit::access(&read.cfg.state_dir, &op, &names);
            trace::mark("access log appended");
            0
        } else {
            1
        }
    } else {
        for (n, a) in names.iter().zip(&read.answers) {
            say_fail("get", n, a, read.total_scopes, &read.cfg);
        }
        1
    };
    read.answers = Vec::new();
    read.finish(&names);
    code
}

/// The index header: macOS only, and only when every scope file could be read and hashed.
// It hashes the key file's bytes, so it runs under the data-independent-timing mode.
#[deny(let_underscore_drop)]
fn index_header(cfg: &Config, scopes: &[Scope], key: &[u8]) -> Option<Vec<u8>> {
    let _timing = pq::timing::Guard::enter();
    if !cfg!(target_os = "macos") {
        return None;
    }
    let list = scopes
        .iter()
        .map(|s| Some((s.file.as_bytes().to_vec(), util::sha256(s.bytes.as_deref()?))))
        .collect::<Option<Vec<_>>>()?;
    let canon = std::fs::canonicalize(&cfg.secrets_dir).ok()?;
    Some(index::header(canon.as_os_str().as_bytes(), &util::sha256(key), &list))
}

/// One name: the raw value. Several: `NAME=value\n` per name, in the order given. Sized
/// up front so no reallocation leaves a copy of a value behind.
fn render(names: &[Vec<u8>], answers: &[Answer]) -> Zeroizing<Vec<u8>> {
    let multi = names.len() > 1;
    let found = || names.iter().zip(answers).filter_map(|(n, a)| match a {
        Answer::Found(v, _) => Some((n, v)),
        _ => None,
    });
    let len = found().map(|(n, v)| v.len() + if multi { n.len() + 2 } else { 0 }).sum();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    for (n, v) in found() {
        if multi {
            out.extend_from_slice(n);
            out.push(b'=');
        }
        out.extend_from_slice(v);
        if multi {
            out.push(b'\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use testutil::encrypt as enc;

    /// The warm path decrypts only the scope the index names: a broken second scope is
    /// never touched (nothing is logged for it), while a full scan does touch it.
    #[test]
    fn warm_read_decrypts_only_the_indexed_scope() {
        let dir = testutil::TempDir::new("warm");
        let (text, recipient) = pq::generate_key();
        let keyfile::Key::File(kf) = keyfile::parse(text.as_bytes()).unwrap() else { panic!("a file key") };
        let me: age::pq::Recipient = recipient.parse().unwrap();
        let cfg = Config {
            secrets_dir: dir.path().join("s"),
            age_key: dir.path().join("k"),
            state_dir: dir.path().join("state"),
        };
        let names = vec![b"FOO".to_vec()];
        let ctx = Ctx {
            cfg: &cfg,
            dec: Decrypter::new(&kf),
            refused: RefCell::new(None),
            chip_failed: RefCell::new(None),
            scopes: vec![
                Scope { file: "a.env.age".into(), label: "a".into(), bytes: Some(enc(&me, b"FOO=1\n")) },
                Scope { file: "b.env.age".into(), label: "b".into(), bytes: Some(b"not age".to_vec()) },
            ],
            names: &names,
            now: 0,
        };
        let body: index::Body = vec![(b"a.env.age".to_vec(), [b"FOO".to_vec()].into())];
        let a = ctx.warm(&body).unwrap();
        assert_eq!(a, vec![Answer::Found(Zeroizing::new(b"1".to_vec()), false)]);
        assert!(!cfg.state_dir.join("fast.log").exists());
        // not in any scope / in two scopes: answered from the index alone
        let two: index::Body =
            vec![(b"a.env.age".to_vec(), [b"FOO".to_vec()].into()), (b"b.env.age".to_vec(), [b"FOO".to_vec()].into())];
        assert_eq!(ctx.warm(&two).unwrap(), vec![Answer::Duplicate(vec!["a".into(), "b".into()])]);
        assert_eq!(ctx.warm(&vec![]).unwrap(), vec![Answer::Missing { readable: 0 }]);
        assert!(!cfg.state_dir.join("fast.log").exists());
        // the index claims a scope that does not hold the name: full scan instead
        let lie: index::Body = vec![(b"b.env.age".to_vec(), [b"FOO".to_vec()].into())];
        assert!(ctx.warm(&lie).is_none());
        // the full scan reaches b, and with b unreadable writes no index body
        let (answers, body) = ctx.full();
        assert_eq!(answers, vec![Answer::Found(Zeroizing::new(b"1".to_vec()), false)]);
        assert!(body.is_none());
        let log = std::fs::read_to_string(cfg.state_dir.join("fast.log")).unwrap();
        assert!(log.contains("unreadable b:"), "{log}");
    }

    /// A file the policy refuses stops a warm read too. The index names a scope, the
    /// bytes behind it are a classic file (the committed one, made by stock age): no
    /// answer comes from the index, the refusal is recorded, and the caller then stops.
    /// Only a hand-made index gets here: a real one is bound to every file's hash.
    #[test]
    fn warm_read_of_a_refused_scope_gives_no_answer_and_records_the_refusal() {
        let dir = testutil::TempDir::new("warm-refused");
        let (text, recipient) = pq::generate_key();
        let keyfile::Key::File(kf) = keyfile::parse(text.as_bytes()).unwrap() else { panic!("a file key") };
        let me: age::pq::Recipient = recipient.parse().unwrap();
        let cfg = Config {
            secrets_dir: dir.path().join("s"),
            age_key: dir.path().join("k"),
            state_dir: dir.path().join("state"),
        };
        let names = vec![b"FOO".to_vec(), b"BAR".to_vec()];
        let ctx = Ctx {
            cfg: &cfg,
            dec: Decrypter::new(&kf),
            refused: RefCell::new(None),
            chip_failed: RefCell::new(None),
            scopes: vec![
                Scope { file: "a.env.age".into(), label: "a".into(), bytes: Some(enc(&me, b"FOO=1\n")) },
                Scope { file: "bad.env.age".into(), label: "bad".into(), bytes: Some(testutil::fixture("x25519-go-age-1.4.0.age")) },
            ],
            names: &names,
            now: 0,
        };
        // FOO is answered from the good scope first; BAR then points at the refused one.
        let body: index::Body =
            vec![(b"a.env.age".to_vec(), [b"FOO".to_vec()].into()), (b"bad.env.age".to_vec(), [b"BAR".to_vec()].into())];
        assert!(ctx.warm(&body).is_none());
        let why = ctx.refused.borrow().clone().unwrap();
        assert!(why.starts_with("scope bad: ") && why.contains("not an allowed post-quantum type"), "{why}");
        let log = std::fs::read_to_string(cfg.state_dir.join("fast.log")).unwrap();
        assert!(log.contains("refused bad: "), "{log}");
    }

    /// The index header hashes the key file's bytes: it takes the timing guard.
    #[test]
    fn index_header_takes_the_timing_guard() {
        let dir = testutil::TempDir::new("index-guard");
        let cfg = Config {
            secrets_dir: dir.path().join("s"),
            age_key: dir.path().join("k"),
            state_dir: dir.path().join("state"),
        };
        let n = pq::timing::entered();
        let _ = index_header(&cfg, &[], b"made-up key file bytes");
        assert_eq!(pq::timing::entered(), n + 1);
    }
}
