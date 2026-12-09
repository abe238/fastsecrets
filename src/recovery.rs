//! `fastsecrets recovery init [--out FILE] [--own-passphrase]` and `fastsecrets recovery test
//! FILE` (plan 3.2 and 5.5, D13, D15): the offline key that opens the store when every
//! machine is lost, made, recorded and checked inside the binary, so no key and no
//! passphrase ever passes through a shell. Answered before the hand-off (src/lib.rs).
//!
//! git: `init` runs the caller's git on the store (steps 1, 4 and 5), found on PATH and with
//! the caller's environment, the way `fastsecrets-edit` runs it on the same store; its path
//! check asks git the way `key new` does (src/key.rs). Nothing else is looked up on PATH.
//!
//! The store lock is the one bash takes (`_lock_acquire` in `_fastsecrets-lib`): flock(2),
//! exclusive, on `<store>/.edit.lock`, with the same wait setting and lines. Any other kind
//! of lock on that file would exclude nothing against bash, and fail without a sign.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use crate::hidden::{self, add_to_list, put_back, Recorded};
use crate::{audit, handoff, harden_process, key, pq, util, Config};

/// The crate's `errln!`, with each line in one write: `writeln!` on standard error writes
/// every piece of the format separately, so a terminal (or a test driving one) could see
/// "fastsecrets recovery init:" alone for a moment and take it for a prompt.
macro_rules! errln {
    () => {{
        let _ = std::io::stderr().write_all(b"\n");
    }};
    ($($a:tt)*) => {{
        let line = format!("{}\n", format_args!($($a)*));
        let _ = std::io::stderr().write_all(line.as_bytes());
    }};
}

const USAGE: &str = "usage: fastsecrets recovery init [--out FILE] [--own-passphrase]
       fastsecrets recovery test FILE

  init   create the recovery key: a post-quantum key, locked with a passphrase in FILE
         (default: ~/fastsecrets-pq-recovery-key.age) and never on disk unlocked. The
         passphrase is made for you and shown once: 26 characters in five groups, the
         dashes part of it. You then unlock the file once from your saved copy. Its
         public half is recorded in recovery.pub in the store and added to every scope
         this machine can read; those scopes are re-encrypted and pushed, and any scope
         it cannot read is named. Run it again with the same FILE to finish a run that
         stopped; to start over, move FILE aside or choose another file with --out FILE.
         Then move FILE off these machines: a password manager, a USB stick.
     --out FILE         where to write it (a removable volume is a good place)
     --own-passphrase   type your own passphrase instead, twice; nothing checks how
                        strong it is
  test   prove that FILE and its passphrase still open every scope, env and logins,
         and that recovery.pub and every recipients list hold its key. Changes nothing.
         Worth running after you move the file, and now and then.

Both need a terminal: you type the passphrase yourself. init is refused in an AI
agent's shell.

To recover with nothing but the file, the passphrase and a copy of the store:

  age -d -i fastsecrets-pq-recovery-key.age store/mac.env.age   # asks for the passphrase

exit status:
  0  done
  1  refused, wrong passphrase, or a scope the recovery key cannot open
  2  usage error
";

const INIT: &str = "fastsecrets recovery init";
const TEST: &str = "fastsecrets recovery test";

/// The subject of the commit that records the recovery key.
const RECORD: &str = "fastsecrets recovery init: record the recovery key";

/// The 32 symbols of a generated passphrase: the capital letters and digits without the
/// look-alikes 0, 1, I and O.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// The longest passphrase read at a prompt. A terminal line is at most 1024 bytes on a Mac.
const MAX_TYPED: usize = 1024;

/// What `--out` refusals say instead of `key new`'s FASTSECRETS_KEY.
const OUT_PATH: key::Redirect =
    key::Redirect { outside: "choose an --out path outside it", elsewhere: "choose another --out path" };

pub fn main(args: &[OsString]) -> i32 {
    harden_process();
    let init = match args.first().map(|a| a.as_bytes()) {
        // As 0.6.0: the usage on standard output, and a usage error.
        None => {
            out!("{USAGE}");
            return 2;
        }
        Some(b"-h" | b"--help" | b"help") => {
            out!("{USAGE}");
            return 0;
        }
        Some(b"-V" | b"--version") => {
            outln!("fastsecrets {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Some(b"init") => true,
        Some(b"test") => false,
        Some(_) => {
            errln!("fastsecrets recovery: no such command: {}", args[0].to_string_lossy());
            err!("{USAGE}");
            return 2;
        }
    };
    let (mut out, mut file, mut own) = (None, None, false);
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        match a.as_bytes() {
            b"-h" | b"--help" => {
                out!("{USAGE}");
                return 0;
            }
            b"--out" => match it.next() {
                Some(p) if !p.is_empty() && !p.as_bytes().starts_with(b"-") => out = Some(PathBuf::from(p)),
                _ => {
                    errln!("fastsecrets recovery: --out needs a path");
                    return 2;
                }
            },
            b"--own-passphrase" => own = true,
            b if b.starts_with(b"-") => {
                errln!("fastsecrets recovery: unknown option: {}", a.to_string_lossy());
                err!("{USAGE}");
                return 2;
            }
            _ if file.is_some() => {
                errln!("fastsecrets recovery: expected one FILE, got extra: {}", a.to_string_lossy());
                return 2;
            }
            _ => file = Some(PathBuf::from(a)),
        }
    }
    let cfg = Config::from_env();
    // The store's format file (plan D9), before the terminal, the passphrase and the key.
    if !crate::store::check(&cfg.secrets_dir) {
        return 1;
    }
    // The passphrase is typed by a person, at a terminal: never through a pipe, an argument
    // or the environment.
    // SAFETY: isatty has no preconditions.
    if unsafe { libc::isatty(0) != 1 || libc::isatty(2) != 1 } {
        errln!("fastsecrets recovery: needs a terminal: you type the passphrase yourself");
        return 1;
    }
    if !init {
        let Some(file) = file else {
            errln!("{TEST}: which file? e.g. fastsecrets recovery test ~/fastsecrets-pq-recovery-key.age");
            return 2;
        };
        return test(&cfg, &file);
    }
    if let Some(f) = file {
        errln!("{INIT}: unexpected argument '{}' (use --out FILE)", f.display());
        return 2;
    }
    if audit::agent_shell() {
        errln!("{INIT}: refused in an AI agent's shell; the owner runs it in their own Terminal");
        return 1;
    }
    let file = match out {
        Some(p) => p,
        // Not 0.6.0's ~/fastsecrets-recovery-key.age: a file there holds a classic key, which
        // 1.0.0 never opens (plan 5.6), so a run with that default could never finish.
        None => match util::env_nonempty("HOME") {
            Some(h) => Path::new(&h).join("fastsecrets-pq-recovery-key.age"),
            None => {
                errln!("{INIT}: HOME is not set; name the file with --out FILE");
                return 1;
            }
        },
    };
    let file = match std::path::absolute(&file) {
        Ok(f) => f,
        Err(e) => {
            errln!("{INIT}: cannot use the path {}: {}", file.display(), e.kind());
            return 1;
        }
    };
    let code = init_run(&cfg, &file, own);
    signals(Signals::Default);
    code
}

// ---- init -------------------------------------------------------------------------------

/// A scope, as `recipients/<name>.txt` names it. Shared with `rekey` (src/rekey.rs).
pub(crate) struct Scope {
    pub(crate) name: String,
    pub(crate) list: PathBuf,
    /// The list's bytes, as read and parsed here.
    pub(crate) text: Vec<u8>,
    /// This machine's key is on the list: it can read and re-encrypt the scope's files.
    pub(crate) mine: bool,
    /// Its store files that exist, env first.
    pub(crate) files: Vec<PathBuf>,
}

/// What steps 4 and 5 need from step 1.
struct Plan {
    file: PathBuf,
    /// Read in step 1, read again after record's pull, for step 5, and once more after the
    /// last pull, for the report.
    scopes: Vec<Scope>,
    repo: bool,
    origin: bool,
}

fn stop(lines: &[String]) -> i32 {
    for l in lines {
        errln!("{INIT}: {l}");
    }
    1
}

fn init_run(cfg: &Config, file: &Path, own: bool) -> i32 {
    // Step 1: every check, before any key exists.
    let store = &cfg.secrets_dir;
    if !cfg.age_key.is_file() {
        return stop(&[format!("no key at {}; create one with: fastsecrets key new", cfg.age_key.display())]);
    }
    let me = match hidden::load_key("recovery init", &cfg.age_key) {
        Ok(k) => k.recipient().to_string(),
        Err(code) => return code,
    };
    if !store.is_dir() {
        return stop(&[format!("no store at {}", store.display())]);
    }
    // FILE: absent is a fresh run; a regular file is a run to finish (it is unlocked in
    // step 3); anything else is never written through or read.
    let resume = match std::fs::symlink_metadata(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Ok(m) if m.file_type().is_file() => true,
        Ok(_) => {
            return stop(&[
                format!("{} is there and is not a regular file (a folder, a link or a special file)", file.display()),
                OUT_PATH.elsewhere.into(),
            ])
        }
        Err(e) => return stop(&[format!("cannot look at {}: {}", file.display(), e.kind())]),
    };
    if let Err(lines) = key::check_recovery_path(file, store, &OUT_PATH) {
        return stop(&lines);
    }
    let rp = store.join("recovery.pub");
    let recorded = match hidden::recorded_recovery_key(store) {
        Recorded::None => None,
        Recorded::Key(k) => Some(k),
        Recorded::Unreadable => return stop(&[format!("cannot read {}; nothing was made", rp.display())]),
        Recorded::Refused(why) => return stop(&[format!("{} is refused ({why}); nothing was made", rp.display())]),
    };
    if recorded.is_some() && !resume {
        return stop(&[
            format!("a recovery key is already recorded in {}", rp.display()),
            "test it with: fastsecrets recovery test FILE".into(),
            "or, to finish a run that stopped, run this again with that file: --out FILE".into(),
        ]);
    }
    let nothing_made = |mut lines: Vec<String>| {
        if let Some(l) = lines.last_mut() {
            l.push_str("; nothing was made");
        }
        stop(&lines)
    };
    let scopes = match read_scopes(store, &me) {
        Ok(s) => s,
        Err(lines) => return nothing_made(lines),
    };
    if !scopes.iter().any(|s| s.mine) {
        return stop(&["this machine is in no recipients list".into()]);
    }
    // On a run to finish, a list that already holds the recorded key gets nothing more.
    if let Err(lines) = header_limit(&scopes, recorded.as_deref()) {
        return nothing_made(lines);
    }
    if scopes.iter().any(|s| s.mine && !s.files.is_empty()) {
        let edit = handoff::libexec_dir().map(|d| d.join("fastsecrets-edit"));
        if !edit.as_ref().is_ok_and(|p| p.is_file()) {
            let at = edit.map(|p| p.display().to_string()).unwrap_or_else(|why| why);
            return stop(&[format!("re-encrypting needs the helper scripts, and there is none at {at}; nothing was made")]);
        }
    }
    let git = Git(store);
    if let Err(lines) = git.working() {
        return stop(&lines);
    }
    let repo = git.quiet(&["rev-parse", "--git-dir"]);
    let origin = repo && git.quiet(&["remote", "get-url", "origin"]);
    // Fail before making a key if this machine could not publish the result anyway. The
    // question is only whether it can write to the remote: a checkout that is behind is
    // brought up to date by step 4's pull. So the dry run pushes HEAD to a ref of its own,
    // forced, which git never answers with "fetch first" or "non-fast-forward"; being a dry
    // run, it sends nothing. A branch with no upstream (or no branch) is refused here too,
    // as the plain dry run refused it: step 4's pull could not run there.
    if origin
        && !(git.quiet(&["push", "--dry-run", "--quiet", "origin", "+HEAD:refs/fastsecrets/push-check"])
            && git.quiet(&["rev-parse", "-q", "--verify", "@{upstream}"]))
    {
        return stop(&["this machine cannot push to the store's remote; run it on one that can".into()]);
    }
    let names = |mine: bool| scopes.iter().filter(|s| s.mine == mine).map(|s| s.name.as_str()).collect::<Vec<_>>().join(" ");
    errln!("{INIT}: this machine reads these scopes, which get the recovery key: {}", names(true));
    if scopes.iter().any(|s| !s.mine) {
        errln!("{INIT}: it cannot read these, which a machine that can will finish (named again at the end): {}", names(false));
    }
    let mut plan = Plan { file: file.to_path_buf(), scopes, repo, origin };

    // Steps 2 and 3. From here a signal is noted, and acted on where nothing is half done.
    signals(Signals::Note);
    let made = if resume { unlock_existing(file, recorded.as_deref()) } else { make_new(file, own) };
    let (rkey, made_here) = match made {
        Ok(k) => (k, !resume),
        Err(code) => return code,
    };
    if interrupted() {
        return stop(&["stopped by a signal; nothing was recorded".into(), keep_line(file)]);
    }

    // Step 4: record it, under the store lock, which is held through step 5.
    let Some(lock) = StoreLock::take(store, INIT) else {
        return stop(&[keep_line(file)]);
    };
    if interrupted() {
        return stop(&["stopped by a signal; nothing was recorded".into(), keep_line(file)]);
    }
    if let Err(code) = record(&plan, &git, &rkey, made_here) {
        return code;
    }
    // The scopes again, still under the lock: step 1 read them before record's pull, which
    // may bring a scope another machine made with this one on its list, or the first store
    // file of a scope that was empty. Step 5 works from this reading; a list that does not
    // pass stops it before any scope is touched.
    let scopes = match read_scopes(store, &me).and_then(|s| header_limit(&s, Some(rkey.recipient())).map(|()| s)) {
        Ok(s) => s,
        Err(mut lines) => {
            lines.push(format!("the recovery key is recorded; to finish, run this again with --out {}", file.display()));
            return stop(&lines);
        }
    };
    let new: Vec<&str> = scopes.iter().filter(|s| !plan.scopes.iter().any(|o| o.name == s.name)).map(|s| s.name.as_str()).collect();
    if !new.is_empty() {
        errln!("{INIT}: the pull brought scopes that were not there before: {}", new.join(" "));
    }
    plan.scopes = scopes;

    // Step 5: every scope this machine reads.
    let (mut done, failed) = enroll(&plan, &git, &rkey, &lock);
    // Before an exit 0, still under the lock: what counts as done is committed and pushed.
    let unpublished = if failed.is_empty() { published(&plan, &git, &done).err() } else { None };
    // Then the scopes once more, after the last pull (the list commit's, each helper's,
    // published()'s): a pull may have brought a scope, a list or store files the reading
    // above never saw. Every scope this machine reads must hold the recovery key and open
    // with it now; one that does not is named, is not counted as enrolled, and the run
    // exits 1. Nothing is pulled, written or undone here.
    let mut late = Vec::new();
    if failed.is_empty() && unpublished.is_none() {
        match read_scopes(store, &me) {
            Ok(scopes) => {
                for s in scopes.iter().filter(|s| s.mine) {
                    let listed = holds_key(s, rkey.recipient());
                    if listed && opens(&s.files, &rkey) {
                        continue;
                    }
                    let why = if !plan.scopes.iter().any(|o| o.name == s.name) {
                        "a pull brought this scope; it does not hold the recovery key yet"
                    } else if !listed {
                        "a pull brought a recipients list without the recovery key"
                    } else {
                        "a pull brought store files that do not open with the recovery key"
                    };
                    late.push(format!("scope {}: {why}", s.name));
                    done.retain(|n| *n != s.name);
                }
                // A scope counted as done that a pull deleted, or took this machine off, can no
                // longer be checked from here: it is named, left out of "enrolled in", and the
                // run exits 1, so a second run reports the store as it is now.
                done.retain(|n| {
                    let mine = scopes.iter().any(|s| s.mine && s.name == *n);
                    if !mine {
                        late.push(format!("scope {n}: a pull took this machine off its list, or removed the scope; it is not counted as enrolled"));
                    }
                    mine
                });
                plan.scopes = scopes;
            }
            Err(lines) => late = lines,
        }
        if !late.is_empty() {
            late.push(format!("to finish, run this again with --out {}", file.display()));
        }
    }
    drop(lock);

    // Step 6: the report.
    let mine: Vec<&str> = plan.scopes.iter().filter(|s| s.mine).map(|s| s.name.as_str()).collect();
    audit::access(&cfg.state_dir, b"recovery-init", &[mine.join(" ").into_bytes()]);
    if !done.is_empty() {
        errln!("{INIT}: enrolled in: {}", done.join(" "));
    }
    for l in unpublished.iter().flatten().chain(&late) {
        errln!("{INIT}: {l}");
    }
    if !failed.is_empty() {
        errln!("{INIT}: the recovery key was added but these scopes were NOT re-encrypted: {}", failed.join(" "));
        errln!(
            "{INIT}: fix the error above, then run this again with --out {} (or run: fastsecrets edit --reencrypt <scope>)",
            file.display()
        );
    }
    if plan.scopes.iter().any(|s| !s.mine) {
        errln!("{INIT}: this machine cannot read these scopes, so they do not hold the recovery key yet: {}", names_of(&plan, false));
        errln!(
            "{INIT}: on a machine that reads one, add the line in recovery.pub to recipients/<scope>.txt, then run: fastsecrets edit --reencrypt <scope>"
        );
    }
    errln!("{INIT}: the locked key is at {}", file.display());
    if failed.is_empty() && unpublished.is_none() && late.is_empty() {
        errln!("{INIT}: move it off these machines (a password manager, a USB stick).");
        errln!("{INIT}: then check it from where it lives: fastsecrets recovery test FILE");
        0
    } else {
        errln!("{INIT}: keep it");
        1
    }
}

fn names_of(plan: &Plan, mine: bool) -> String {
    plan.scopes.iter().filter(|s| s.mine == mine).map(|s| s.name.as_str()).collect::<Vec<_>>().join(" ")
}

fn keep_line(file: &Path) -> String {
    format!("the locked key stays at {}; to finish, run this again with: --out {}", file.display(), file.display())
}

/// Every `recipients/<scope>.txt`, byte-sorted (bash's glob order in the C locale). Each
/// must be a scope name and parse as a recipients list (D4): a list that does not is a
/// stop, because then nobody can say whether this machine is on it. So is a folder or a
/// store file that cannot be looked at: only "not there" means not there, or a scope with
/// a file would be taken for an empty one, listed and never re-encrypted. The lines say
/// what failed; the caller says what that leaves.
pub(crate) fn read_scopes(store: &Path, me: &str) -> Result<Vec<Scope>, Vec<String>> {
    let dir = store.join("recipients");
    let names = sorted_names(&dir, b".txt").map_err(|e| vec![format!("cannot read {}: {}", dir.display(), e.kind())])?;
    // The scope-name rule (B8), on every list and every store file, before anything is
    // read: each file whose scope part breaks it is named.
    let files_dir = store.join("store");
    let files = sorted_names(&files_dir, b".age").map_err(|e| vec![format!("cannot look at {}: {}", files_dir.display(), e.kind())])?;
    let mut bad = Vec::new();
    for (folder, n, scope) in names
        .iter()
        .map(|n| ("recipients", n, n.as_bytes().strip_suffix(b".txt")))
        .chain(files.iter().map(|n| {
            let b = n.as_bytes();
            ("store", n, b.strip_suffix(b".env.age").or_else(|| b.strip_suffix(b".logins.age")))
        }))
    {
        if scope.is_some_and(|s| !crate::store::scope_name_ok(s)) {
            bad.push(format!("{folder}/{}: {}", util::printable_name(n.as_bytes()), crate::store::NOT_A_SCOPE_NAME));
        }
    }
    if !bad.is_empty() {
        return Err(bad);
    }
    let mut out = Vec::new();
    for n in names {
        let b = n.as_bytes();
        let name = String::from_utf8_lossy(&b[..b.len() - 4]).into_owned();
        let list = dir.join(&n);
        // A regular file only: a link (to a FIFO, or to a file outside the store) is refused.
        let text =
            crate::store::read_regular(&list).map_err(|e| vec![format!("cannot read {}: {}", list.display(), crate::store::why(&e))])?;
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

/// The header limit (D14), counted by the core with one more file key, for every list this
/// run will add the key to: a list that already holds `recorded` gets nothing more. The
/// lines of what does not pass, the last one what to do; the caller says what that leaves.
fn header_limit(scopes: &[Scope], recorded: Option<&str>) -> Result<(), Vec<String>> {
    let mut over = Vec::new();
    for s in scopes.iter().filter(|s| s.mine) {
        let Ok(r) = crate::store::read_regular(&s.list).map_err(|_| ()).and_then(|t| pq::parse_recipients(&t).map_err(|_| ())) else {
            return Err(vec![format!("cannot read {}", s.list.display())]);
        };
        if recorded.is_some_and(|k| r.contains(k)) {
            continue;
        }
        let n = r.header_bytes_with_one_more_file_key();
        if n > pq::MAX_HEADER {
            over.push(format!(
                "scope {}: with one more key its files could need {n} header bytes, over the limit of {}",
                s.name,
                pq::MAX_HEADER
            ));
        }
    }
    if over.is_empty() {
        return Ok(());
    }
    over.push("remove a key from that recipients list first".into());
    Err(over)
}

/// Steps 2 and 3 of a fresh run: the passphrase, the key made in memory and locked, `FILE`
/// written (exclusive create, mode 600, synced with its folder), then unlocked once from
/// the user's saved copy. Returns the recovery key.
fn make_new(file: &Path, own: bool) -> Result<pq::FileKey, i32> {
    let pass = if own { choose_own()? } else { generate_passphrase() };
    // A generated one is ASCII, and `choose_own` refuses anything that is not text.
    let Ok(pass_text) = std::str::from_utf8(&pass) else { return Err(stop(&["the passphrase is not text".into()])) };
    let (text, recipient) = pq::generate_key();
    let locked = pq::lock_recovery(text.as_bytes(), pass_text).map_err(|why| stop(&[format!("cannot lock the new key: {why}; nothing was made")]))?;
    let rkey = pq::parse_key_file(text.as_bytes()).map_err(|_| stop(&["the new key does not read back; nothing was made".into()]))?;
    drop(text);
    if interrupted() {
        return Err(stop(&["stopped by a signal; nothing was made".into()]));
    }
    let parent = file.parent().unwrap_or(Path::new("/"));
    if !audit::ensure_dir(parent) {
        return Err(stop(&[format!("cannot create {}; nothing was made", parent.display())]));
    }
    match key::write_new(file, &locked) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(stop(&[format!("something appeared at {} while the key was made; nothing was made", file.display())]))
        }
        Err(e) => return Err(stop(&[format!("cannot write {}: {}; nothing was made", file.display(), e.kind())])),
    }
    let gone = |why: &str| {
        let _ = std::fs::remove_file(file);
        stop(&[format!("{why}. The file was removed and nothing was enrolled.")])
    };
    if interrupted() {
        return Err(gone("stopped by a signal"));
    }
    if own {
        errln!("{INIT}: the recovery key is locked in {}.", file.display());
    } else {
        errln!("{INIT}: the recovery key is locked in {} with this passphrase, shown this once.", file.display());
        errln!("{INIT}: save it now (a password manager, or on paper), exactly as shown, the dashes included.");
        errln!();
        err!("    ");
        // The bytes themselves, never through a format string (no copy is left behind).
        let _ = std::io::stderr().write_all(&pass);
        errln!();
        errln!();
    }
    errln!("{INIT}: you will need it, and the file, to recover. Nothing else can stand in for it.");
    errln!("{INIT}: now unlock it once, to prove the passphrase you saved is the one you have.");
    for left in (0..3).rev() {
        let typed = match read_passphrase(&format!("{INIT}: the passphrase, from your saved copy:")) {
            Ok(t) => t,
            Err(Stop::Interrupted) => return Err(gone("stopped by a signal")),
            Err(Stop::Failed(why)) => return Err(gone(&why)),
        };
        if !same(&typed, &pass) {
            if left > 0 {
                errln!("{INIT}: that did not unlock it; try again ({left} left)");
            }
            continue;
        }
        drop(typed);
        // The right passphrase: the file as it is on disk must open with it, to the key
        // that was just made.
        let read = read_file(file);
        let opened = read.as_ref().map(|bytes| pq::unlock_recovery(bytes, pass_text));
        return match opened {
            Ok(pq::Unlocked::Key { key, .. }) if key.recipient() == recipient => Ok(rkey),
            Ok(other) => Err(gone(&format!("the file on disk did not unlock to the key just made ({})", describe(&other)))),
            Err(e) => Err(gone(&format!("cannot read {} back: {}", file.display(), e.kind()))),
        };
    }
    Err(gone("that did not unlock it"))
}

/// Steps 2 and 3 of a run that finishes with a `FILE` that is there: it is unlocked with
/// the passphrase from the user's saved copy, three tries, and must be the key
/// `recovery.pub` records, when it records one. The file is never removed or changed here.
/// Whether an earlier run made it cannot be known, so every way this ends without a key
/// ends with how to start over instead.
fn unlock_existing(file: &Path, recorded: Option<&str>) -> Result<pq::FileKey, i32> {
    let over = format!("to start over, move {} aside or choose another file with --out FILE", file.display());
    let bytes = read_file(file).map_err(|e| stop(&[format!("cannot read {}: {}", file.display(), e.kind()), over.clone()]))?;
    let kept = format!("{} was left as it is and nothing was enrolled", file.display());
    errln!("{INIT}: {} is there already: unlocking it to finish with it", file.display());
    for left in (0..3).rev() {
        let typed = match read_passphrase(&format!("{INIT}: the passphrase for {}:", file.display())) {
            Ok(t) => t,
            Err(Stop::Interrupted) => return Err(stop(&["stopped by a signal".into(), kept, over])),
            Err(Stop::Failed(why)) => return Err(stop(&[why, kept, over])),
        };
        let opened = match std::str::from_utf8(&typed) {
            Ok(p) => pq::unlock_recovery(&bytes, p),
            Err(_) => pq::Unlocked::WrongPassphrase,
        };
        match opened {
            pq::Unlocked::Key { key, .. } => {
                if recorded.is_some_and(|r| r != key.recipient()) {
                    return Err(stop(&[
                        format!("{} is not this store's recovery key: recovery.pub records another", file.display()),
                        kept,
                        over,
                    ]));
                }
                return Ok(key);
            }
            pq::Unlocked::WrongPassphrase => {
                if left > 0 {
                    errln!("{INIT}: that did not unlock it; try again ({left} left)");
                }
            }
            other => return Err(stop(&[format!("{}: {}", file.display(), describe(&other)), kept, over])),
        }
    }
    Err(stop(&[format!("that did not unlock it; {kept}"), over]))
}

/// One line on an unlock that gave no key, for the user. Each command adds its own advice.
fn describe(u: &pq::Unlocked) -> String {
    match u {
        pq::Unlocked::Key { .. } => "it holds another key".into(),
        pq::Unlocked::WrongPassphrase => "wrong passphrase".into(),
        pq::Unlocked::Classic => "a recovery file of fastsecrets 0.x (a classic key inside), which 1.0 cannot use".into(),
        pq::Unlocked::Refused(why) => format!("not a recovery file this tool unlocks: {why}"),
        pq::Unlocked::Damaged(why) => format!("damaged, or not a recovery file: {why}"),
    }
}

/// A recovery file's bytes, at most one byte over the limit `unlock_recovery` reads, so a
/// huge file is refused without being read whole.
fn read_file(file: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(file)?.take(pq::MAX_RECOVERY_FILE as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// `--own-passphrase`: typed twice without echo. Empty is refused, and so is anything that
/// is not text; nothing is said about its strength.
fn choose_own() -> Result<Zeroizing<Vec<u8>>, i32> {
    errln!("{INIT}: choose a passphrase for the recovery key (nothing checks how strong it is).");
    let ask = |prompt: &str| {
        read_passphrase(prompt).map_err(|s| match s {
            Stop::Interrupted => stop(&["stopped by a signal; nothing was made".into()]),
            Stop::Failed(why) => stop(&[format!("{why}; nothing was made")]),
        })
    };
    let first = ask(&format!("{INIT}: passphrase:"))?;
    if first.is_empty() {
        return Err(stop(&["an empty passphrase is refused; nothing was made".into()]));
    }
    if std::str::from_utf8(&first).is_err() {
        return Err(stop(&["the passphrase is not text (UTF-8); nothing was made".into()]));
    }
    let again = ask(&format!("{INIT}: the same passphrase again:"))?;
    if !same(&first, &again) {
        return Err(stop(&["the two did not match; nothing was made".into()]));
    }
    Ok(first)
}

/// 26 symbols drawn evenly from `ALPHABET` (each from the low five bits of one random byte:
/// 256 is a multiple of 32, so every symbol is equally likely), 130 bits, in groups of 6,
/// 5, 5, 5 and 5 joined by `-`. The dashes are part of it: what is shown is what is typed,
/// here and in stock age. Built at its final size, so no copy is left behind.
fn generate_passphrase() -> Zeroizing<Vec<u8>> {
    let mut rnd = Zeroizing::new([0u8; 26]);
    util::random_bytes(&mut rnd[..]);
    let mut out = Zeroizing::new(Vec::with_capacity(30));
    for (i, r) in rnd.iter().enumerate() {
        if matches!(i, 6 | 11 | 16 | 21) {
            out.push(b'-');
        }
        out.push(ALPHABET[usize::from(r & 31)]);
    }
    out
}

/// Equal bytes, compared in full whatever the first difference (a wrong try takes as long
/// as a near one). The lengths are not hidden.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// Step 4: with the store lock held, pull, then write `recovery.pub` (one line, the
/// recipient) and commit it by itself and push, unless the pull brought the same record
/// (then only a `recovery.pub` that is not committed is committed and pushed). A failure
/// undoes the commit and the file, as `fastsecrets-edit` undoes its own; `FILE` stays, so a
/// second run finishes the work.
fn record(plan: &Plan, git: &Git, rkey: &pq::FileKey, made_here: bool) -> Result<(), i32> {
    let store = git.0;
    let file = &plan.file;
    if plan.origin {
        // Pull before reading what is recorded: another machine may have recorded a key.
        if !git.loud(&["pull", "--rebase", "--autostash", "--quiet"]) {
            return Err(stop(&["git pull failed; nothing was recorded".into(), keep_line(file)]));
        }
        if !git.output(&["ls-files", "-u"]).is_some_and(|o| o.is_empty()) {
            return Err(stop(&[
                format!("the pull left unmerged paths; resolve them in {} first; nothing was recorded", store.display()),
                keep_line(file),
            ]));
        }
        // A format file that came with the pull (plan D9): nothing is written to a store
        // this version does not read.
        if !crate::store::check(store) {
            return Err(stop(&[unread_after_pull("nothing was recorded"), keep_line(file)]));
        }
    }
    let rp = store.join("recovery.pub");
    match hidden::recorded_recovery_key(store) {
        Recorded::None => {}
        Recorded::Key(k) if k == rkey.recipient() => {
            errln!("{INIT}: recovery.pub already records this key");
            // An earlier run may have stopped after writing it and before its commit: then
            // it is on this machine only, and is committed by itself here, as a fresh
            // record is. (A commit not pushed yet is pushed at the end of the run.) With
            // --ignored, one a gitignore rule matches shows too ("!!"), never as committed.
            if !plan.repo || git.output(&["status", "--porcelain", "--ignored", "--", "recovery.pub"]).is_some_and(|o| o.is_empty()) {
                return Ok(());
            }
            if interrupted() {
                return Err(stop(&["stopped by a signal; recovery.pub is not committed".into(), keep_line(file)]));
            }
            signals(Signals::Ignore);
            // It was there before this run, and no undo touches it: its saved state is the
            // file as it is (HEAD, even after a pull moved it, has no recovery.pub).
            let res = publish(INIT, plan.repo, plan.origin, git, RECORD, &["recovery.pub"], || Ok(()), |_| true);
            signals(Signals::Note);
            return match res {
                Ok(how) => {
                    errln!("{INIT}: committed recovery.pub ({how})");
                    Ok(())
                }
                Err(why) => Err(stop(&[why, keep_line(file)])),
            };
        }
        Recorded::Key(_) => {
            let file_line = if made_here {
                let _ = std::fs::remove_file(file);
                "the file this run made was removed".to_string()
            } else {
                format!("{} was left as it is", file.display())
            };
            return Err(stop(&[
                "another recovery key was recorded in recovery.pub in the meantime; nothing was recorded".into(),
                file_line,
            ]));
        }
        Recorded::Unreadable => return Err(stop(&[format!("cannot read {}; nothing was recorded", rp.display()), keep_line(file)])),
        Recorded::Refused(why) => {
            return Err(stop(&[format!("{} is refused ({why}); nothing was recorded", rp.display()), keep_line(file)]))
        }
    }
    // A signal noted during the pull stops here, before anything is written.
    if interrupted() {
        return Err(stop(&["stopped by a signal; nothing was recorded".into(), keep_line(file)]));
    }
    // From here until the change is published or undone, signals wait, as in
    // fastsecrets-edit: git inherits the ignored signals and finishes.
    signals(Signals::Ignore);
    let res = publish(INIT, plan.repo, plan.origin, git, RECORD, &["recovery.pub"], || {
        pq::write_file(&rp, format!("{}\n", rkey.recipient()).as_bytes())
            .map_err(|e| format!("cannot write {}: {}", rp.display(), e.kind()))
    }, |_| {
        let _ = std::fs::remove_file(&rp);
        true
    });
    signals(Signals::Note);
    match res {
        Ok(how) => {
            errln!("{INIT}: recorded the recovery key in recovery.pub ({how})");
            Ok(())
        }
        Err(why) => Err(stop(&[why, keep_line(file)])),
    }
}

/// Writes a change (`write`), then commits exactly `paths` and pushes, as one change that
/// reaches the remote or is undone (`restore` puts one of `paths` back as it was before the
/// write; a write that fails half way is put back the same way). Returns how far it went,
/// or the line of what failed. `who` heads the undo's lines; `repo` and `origin` say whether
/// the store is a git repository and has a remote. Shared with `rekey`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish(
    who: &str,
    repo: bool,
    origin: bool,
    git: &Git,
    msg: &str,
    paths: &[&str],
    write: impl FnOnce() -> Result<(), String>,
    restore: impl Fn(&str) -> bool,
) -> Result<&'static str, String> {
    if let Err(why) = write() {
        // A put-back that fails names itself.
        paths.iter().for_each(|p| {
            restore(p);
        });
        return Err(why);
    }
    if !repo {
        return Ok("the store is not a git repository");
    }
    let mut add = vec!["add", "--"];
    add.extend_from_slice(paths);
    let mut commit = vec!["commit", "-q", "-m", msg, "--"];
    commit.extend_from_slice(paths);
    let before = git.head();
    if !git.loud(&add) {
        undo(who, git, msg, paths, false, before.as_deref(), restore);
        return Err("git commit failed (see above)".into());
    }
    // What git staged is the bytes that were written, or nothing is committed, as in
    // fastsecrets-edit (not caught: a commit hook that stages a path again after this check):
    // a text or filter attribute on these paths (a .gitattributes a pull brings) makes git add
    // change them (CR LF into LF). A path that is not in the checkout has no file to compare.
    let same = |p: &str| match (git.output(&["cat-file", "blob", &format!(":{p}")]), crate::store::read_regular(&git.0.join(p))) {
        (Some(blob), Ok(file)) => blob == file,
        _ => false,
    };
    if let Some(p) = paths.iter().find(|p| std::fs::symlink_metadata(git.0.join(p)).is_ok() && !same(p)) {
        undo(who, git, msg, paths, false, before.as_deref(), restore);
        return Err(format!("git changed the bytes of {p} as it staged it (a .gitattributes rule or core.autocrlf?); nothing was committed"));
    }
    if !git.loud(&commit) {
        undo(who, git, msg, paths, false, before.as_deref(), restore);
        return Err("git commit failed (see above)".into());
    }
    if !origin {
        return Ok("committed, no remote configured");
    }
    if git.loud(&["pull", "--rebase", "--autostash", "--quiet"]) && git.output(&["ls-files", "-u"]).is_some_and(|o| o.is_empty()) {
        // A format file that came with the pull (plan D9): nothing is pushed to a store this
        // version does not read, and the commit is undone.
        if !crate::store::check(git.0) {
            undo(who, git, msg, paths, true, before.as_deref(), restore);
            return Err(unread_after_pull("nothing was pushed"));
        }
        if git.loud(&["push", "--quiet"]) {
            return Ok("pushed");
        }
    }
    undo(who, git, msg, paths, true, before.as_deref(), restore);
    Err("could not publish it (the remote moved or cannot be reached)".into())
}

/// The line after a pull brought a store this version does not read (the check's own line
/// comes first): what did not happen, and what to do before a second run.
fn unread_after_pull(what: &str) -> String {
    format!("the pull brought a store this version does not read, so {what}; update fastsecrets (or repair the store) first")
}

/// `_undo` of fastsecrets-edit: only ever the commit this run made, found by its subject.
/// The saved bytes (`restore`) go back when HEAD is again `before`, where it was just before
/// the commit. A pull that rebased the commit leaves HEAD at the remote's tip, which may
/// hold a remote change to the same files: then a path HEAD has comes from HEAD, as bash
/// restores it, or the working tree would silently revert that change for the next write
/// to commit. A path HEAD lacks was not committed before this run (one the remote deleted
/// would have stopped the rebase), so it gets its saved state, never a removal: a list that
/// was not committed yet, or a recovery.pub an earlier run left, stays as it was. Nothing is
/// put back after a stop at COMMITTED LOCALLY. A put-back that fails (`restore` says false,
/// having named it) is never reported as nothing changed.
fn undo(who: &str, git: &Git, msg: &str, paths: &[&str], committed: bool, before: Option<&[u8]>, restore: impl Fn(&str) -> bool) {
    git.quiet(&["rebase", "--abort"]);
    if committed {
        if git.output(&["log", "-1", "--format=%s"]).is_none_or(|s| s.strip_suffix(b"\n").unwrap_or(&s) != msg.as_bytes()) {
            errln!("{who}: COMMITTED LOCALLY BUT NOT PUSHED, and the checkout is not where it was left.");
            errln!("{who}: look at it before anything else: git -C {} status", git.0.display());
            return;
        }
        git.quiet(&["reset", "-q", "--mixed", "HEAD~1"]);
    }
    let mut reset = vec!["reset", "-q", "HEAD", "--"];
    reset.extend_from_slice(paths);
    git.quiet(&reset);
    let moved = git.head().as_deref() != before;
    let mut all_back = true;
    for p in paths {
        if moved && git.quiet(&["cat-file", "-e", &format!("HEAD:{p}")]) {
            git.quiet(&["checkout", "-q", "HEAD", "--", p]);
        } else {
            all_back &= restore(p);
        }
    }
    if all_back {
        errln!("{who}: the change was undone on this machine; nothing changed anywhere");
    } else {
        errln!("{who}: the commit was undone on this machine; what is named above was not put back");
    }
}

/// Step 5. A scope is done only when its store files, env and logins, open with the
/// recovery key, tried with the key in memory after any re-encryption ran: never by its
/// recipients list, which a failed re-encryption leaves changed. A scope with no store
/// files is done when its list holds the key; such lists are written here, in one commit,
/// because `edit --reencrypt` needs a file. Returns the scopes done and those that failed.
fn enroll(plan: &Plan, git: &Git, rkey: &pq::FileKey, lock: &StoreLock) -> (Vec<String>, Vec<String>) {
    let me = rkey.recipient();
    let holds = |s: &Scope| holds_key(s, me);
    let (mut done, mut failed) = (Vec::new(), Vec::new());
    let mine: Vec<&Scope> = plan.scopes.iter().filter(|s| s.mine).collect();

    let (empty, with_files): (Vec<&Scope>, Vec<&Scope>) = mine.into_iter().partition(|s| s.files.is_empty());
    let (empty_done, mut to_add): (Vec<&Scope>, Vec<&Scope>) = empty.into_iter().partition(|s| holds(s));
    done.extend(empty_done.iter().map(|s| s.name.clone()));
    // A signal noted before the list commit stops it before anything is written.
    if !to_add.is_empty() && interrupted() {
        for s in to_add.drain(..) {
            errln!("{INIT}: scope {}: not started: stopped by a signal", s.name);
            failed.push(s.name.clone());
        }
    }
    if !to_add.is_empty() {
        let names: Vec<&str> = to_add.iter().map(|s| s.name.as_str()).collect();
        let rel: Vec<String> = names.iter().map(|n| format!("recipients/{n}.txt")).collect();
        let rel: Vec<&str> = rel.iter().map(String::as_str).collect();
        let originals = std::cell::RefCell::new(Vec::new());
        signals(Signals::Ignore);
        let res = publish(
            INIT,
            plan.repo,
            plan.origin,
            git,
            &format!("fastsecrets recovery init: add the recovery key to {}", names.join(" ")),
            &rel,
            || {
                for s in &to_add {
                    let orig = add_to_list(&s.list, me).map_err(|why| format!("scope {}: {why}", s.name))?;
                    originals.borrow_mut().push((s.list.clone(), orig));
                }
                Ok(())
            },
            |p| restore_list(INIT, &originals.borrow(), &git.0.join(p)),
        );
        signals(Signals::Note);
        match res {
            Ok(how) => {
                errln!("{INIT}: added the recovery key to the recipients list of {} ({how})", names.join(" "));
                done.extend(names.iter().map(|n| n.to_string()));
            }
            // `publish` put back what it could: never here again, after an undo that stopped
            // at COMMITTED LOCALLY, or from saved bytes for a list HEAD has, when a pull
            // moved HEAD.
            Err(why) => {
                errln!("{INIT}: {why}");
                failed.extend(names.iter().map(|n| n.to_string()));
            }
        }
    }

    for s in with_files {
        if interrupted() {
            errln!("{INIT}: scope {}: not started: stopped by a signal", s.name);
            failed.push(s.name.clone());
            continue;
        }
        let listed = holds(s);
        if listed && opens(&s.files, rkey) {
            errln!("{INIT}: scope {}: already opens with the recovery key", s.name);
            done.push(s.name.clone());
            continue;
        }
        if !listed {
            if let Err(why) = add_to_list(&s.list, me) {
                errln!("{INIT}: scope {}: {why}", s.name);
                failed.push(s.name.clone());
                continue;
            }
        }
        // Started from this binary's own version folder, told that the lock is held (this
        // process holds it, and the helper inherits it), and waited for. The one tested
        // git path that rewrites store files; it covers the scope's logins file itself.
        let env = s.files.iter().any(|f| f.as_os_str().as_bytes().ends_with(b".env.age"));
        let args: Vec<&OsStr> = if env {
            vec![OsStr::new("--reencrypt"), OsStr::new(&s.name)]
        } else {
            vec![OsStr::new("--reencrypt"), OsStr::new("--logins"), OsStr::new(&s.name)]
        };
        errln!("{INIT}: scope {}: re-encrypting it to its list with the recovery key", s.name);
        if let Err(why) = handoff::spawn_and_wait("edit", &args, &[("_FASTSECRETS_LOCK_HELD", "1")], Some(lock.0.as_raw_fd())) {
            errln!("{INIT}: scope {}: {why}", s.name);
        }
        if opens(&s.files, rkey) {
            done.push(s.name.clone());
        } else {
            errln!("{INIT}: scope {}: its store files do not open with the recovery key", s.name);
            failed.push(s.name.clone());
        }
    }
    (done, failed)
}

/// Before an exit 0, on a store that is a git repository: recovery.pub and the list and
/// store files of every scope counted as done are committed and, with a remote, pushed. A
/// run that finishes an earlier one judges its scopes by the files here, and the earlier
/// run may have stopped (killed, a crash, a power cut, an undo that stopped at COMMITTED
/// LOCALLY) after a write or a commit and before its push: then that work is on this
/// machine only. Commits are never undone here: they hold finished work. The lines of
/// what is not published, if anything.
fn published(plan: &Plan, git: &Git, done: &[String]) -> Result<(), Vec<String>> {
    if !plan.repo {
        return Ok(());
    }
    let store = git.0;
    let mut paths = vec!["recovery.pub".to_string()];
    for s in plan.scopes.iter().filter(|s| done.contains(&s.name)) {
        paths.push(format!("recipients/{}.txt", s.name));
        paths.extend(s.files.iter().filter_map(|f| f.strip_prefix(store).ok()).map(|f| f.display().to_string()));
    }
    // --ignored: a path a gitignore rule matches is not committed either ("!!").
    let mut status = vec!["status", "--porcelain", "--ignored", "--"];
    status.extend(paths.iter().map(String::as_str));
    let Some(o) = git.output(&status) else {
        return Err(vec![format!("git status failed, so the work is not known to be committed (git -C {} status)", store.display())]);
    };
    // Each line is "XY path"; the paths are scope names and fixed names, never quoted.
    let changed: Vec<String> = String::from_utf8_lossy(&o).lines().map(|l| l.get(3..).unwrap_or(l).to_string()).collect();
    if !changed.is_empty() {
        return Err(vec![
            format!("these hold work that is not committed: {}", changed.join(" ")),
            format!("commit and push them (git -C {} status), then run this again with --out {}", store.display(), plan.file.display()),
        ]);
    }
    if !plan.origin || git.output(&["rev-list", "--count", "@{upstream}..HEAD"]).is_some_and(|o| o.trim_ascii() == b"0") {
        return Ok(());
    }
    // Ahead of the remote, or git cannot tell: pull and push, as `publish` does, with
    // signals waiting, so git finishes.
    signals(Signals::Ignore);
    let pulled = git.loud(&["pull", "--rebase", "--autostash", "--quiet"]) && git.output(&["ls-files", "-u"]).is_some_and(|o| o.is_empty());
    // A format file that came with the pull (plan D9): nothing is pushed to a store this
    // version does not read. The commits stay, as after any push that fails here.
    let readable = pulled && crate::store::check(store);
    let pushed = readable && git.loud(&["push", "--quiet"]);
    if !pushed {
        // Back to where the branch was, its commits kept: never a checkout left mid-rebase.
        git.quiet(&["rebase", "--abort"]);
    }
    signals(Signals::Note);
    if pulled && !readable {
        return Err(vec![
            unread_after_pull(&format!("the work is committed on this machine and not pushed (git -C {} status)", store.display())),
            format!("then, to finish, run this again with --out {}", plan.file.display()),
        ]);
    }
    if !pushed {
        return Err(vec![format!(
            "the work is committed on this machine and not pushed (git -C {} status); to finish, run this again with --out {}",
            store.display(),
            plan.file.display()
        )]);
    }
    errln!("{INIT}: pushed the commits this machine had not pushed");
    Ok(())
}

/// Puts `list` back as it was, when `originals` saved it. False, the scope named under
/// `who`, when that failed.
pub(crate) fn restore_list(who: &str, originals: &[(PathBuf, Vec<u8>)], list: &Path) -> bool {
    let Some((p, b)) = originals.iter().find(|(p, _)| p == list) else {
        return true;
    };
    match put_back(p, b) {
        Ok(()) => true,
        Err(why) => {
            let name = p.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            errln!("{who}: scope {name}: {why}");
            false
        }
    }
}

/// The scope's recipients list, as it is now, parses and holds `recipient`.
pub(crate) fn holds_key(s: &Scope, recipient: &str) -> bool {
    crate::store::read_regular(&s.list).ok().and_then(|t| pq::parse_recipients(&t).ok()).is_some_and(|r| r.contains(recipient))
}

/// Every one of `files` passes the policy and opens with `rkey`. The plain text is
/// zeroized as it is dropped.
fn opens(files: &[PathBuf], rkey: &pq::FileKey) -> bool {
    files.iter().all(|f| {
        crate::store::read_regular(f).is_ok_and(|ct| matches!(pq::decrypt(&ct, &[rkey.identity() as &dyn age::Identity]), pq::Opened::Plain(_)))
    })
}

// ---- test -------------------------------------------------------------------------------

fn test(cfg: &Config, file: &Path) -> i32 {
    if !file.is_file() {
        errln!("{TEST}: no such file: {}", file.display());
        return 1;
    }
    errln!("{TEST}: unlocking {}", file.display());
    let bytes = match read_file(file) {
        Ok(b) => b,
        Err(e) => {
            errln!("{TEST}: cannot read {}: {}", file.display(), e.kind());
            return 1;
        }
    };
    signals(Signals::Note);
    let typed = match read_passphrase(&format!("{TEST}: passphrase:")) {
        Ok(t) => t,
        Err(Stop::Interrupted) => {
            errln!("{TEST}: stopped by a signal");
            return 1;
        }
        Err(Stop::Failed(why)) => {
            errln!("{TEST}: {why}");
            return 1;
        }
    };
    let opened = match std::str::from_utf8(&typed) {
        Ok(p) => pq::unlock_recovery(&bytes, p),
        Err(_) => pq::Unlocked::WrongPassphrase,
    };
    drop(typed);
    let rkey = match opened {
        pq::Unlocked::Key { key, .. } => key,
        pq::Unlocked::WrongPassphrase => {
            errln!("{TEST}: could not unlock it: wrong passphrase");
            return 1;
        }
        other => {
            let advice = if matches!(other, pq::Unlocked::Classic) { "; make a new one: fastsecrets recovery init" } else { "" };
            errln!("{TEST}: {}: {}{advice}", file.display(), describe(&other));
            return 1;
        }
    };
    let store = &cfg.secrets_dir;
    let mut misses = 0;
    match hidden::recorded_recovery_key(store) {
        Recorded::Key(k) if k == rkey.recipient() => errln!("  recovery.pub: records this key"),
        r => {
            misses += 1;
            match r {
                Recorded::None => errln!("  recovery.pub: missing; this store records no recovery key"),
                Recorded::Key(_) => errln!("  recovery.pub: records another key, NOT this one"),
                Recorded::Unreadable => errln!("  recovery.pub: cannot be read"),
                Recorded::Refused(why) => errln!("  recovery.pub: refused ({why})"),
            }
        }
    }
    // A folder that is there and cannot be listed proves nothing: it is named, and fails
    // the test, as 0.6.0 failed a store it found no files in.
    let mut unlisted = 0;
    let lists = sorted_names(&store.join("recipients"), b".txt").unwrap_or_else(|e| {
        unlisted += 1;
        errln!("  recipients/: cannot be listed ({})", e.kind());
        Vec::new()
    });
    if lists.is_empty() && unlisted == 0 {
        misses += 1;
        errln!("  recipients/: no recipients list holds this key");
    }
    for n in &lists {
        let shown = util::printable_name(n.as_bytes());
        match crate::store::read_regular(&store.join("recipients").join(n))
            .map_err(|e| crate::store::why(&e))
            .and_then(|t| pq::parse_recipients(&t))
        {
            Ok(r) if r.contains(rkey.recipient()) => errln!("  recipients/{shown}: holds this key"),
            Ok(_) => {
                misses += 1;
                errln!("  recipients/{shown}: DOES NOT hold this key");
            }
            Err(why) => {
                misses += 1;
                errln!("  recipients/{shown}: refused ({why})");
            }
        }
    }
    let files = sorted_names(&store.join("store"), b".age").unwrap_or_else(|e| {
        unlisted += 1;
        errln!("  store/: cannot be listed ({})", e.kind());
        Vec::new()
    });
    let mut bad = 0;
    for n in &files {
        let shown = util::printable_name(n.as_bytes());
        let opened = crate::store::read_regular(&store.join("store").join(n))
            .map(|ct| pq::decrypt(&ct, &[rkey.identity() as &dyn age::Identity]))
            .unwrap_or(pq::Opened::Error("cannot be read"));
        match opened {
            pq::Opened::Plain(_) => errln!("  {shown}: opens with the recovery key"),
            pq::Opened::NotForThisKey => {
                bad += 1;
                errln!("  {shown}: DOES NOT open with the recovery key");
            }
            pq::Opened::Refused(why) => {
                bad += 1;
                errln!("  {shown}: DOES NOT open: refused ({why})");
            }
            pq::Opened::Error(why) => {
                bad += 1;
                errln!("  {shown}: DOES NOT open ({why})");
            }
        }
    }
    let n = files.len();
    audit::access(&cfg.state_dir, b"recovery-test", &[format!("{n} files").into_bytes()]);
    if bad > 0 {
        errln!("{TEST}: {bad} of {n} store file(s) cannot be recovered with this key");
        errln!("{TEST}: add its public key to that scope's recipients file and run: fastsecrets edit --reencrypt <scope>");
        return 1;
    }
    if unlisted > 0 {
        errln!("{TEST}: part of the store cannot be listed (see above), so this key is not proven to open all of it");
        return 1;
    }
    if misses > 0 {
        errln!(
            "{TEST}: {} store file(s) open, but the store does not hold this key everywhere (see above)",
            if n == 0 { "no".to_string() } else { format!("all {n}") }
        );
        return 1;
    }
    if n == 0 {
        errln!("{TEST}: no store files yet; recovery.pub and every recipients list hold this key");
    } else {
        errln!("{TEST}: all {n} store file(s) open with this key and passphrase");
    }
    0
}

/// The entries of `dir` that end in `suffix` and do not start with `.`, byte-sorted (bash's
/// glob order in the C locale). A folder that is not there has none; any other error (a
/// folder that cannot be listed, an entry that cannot be read) is returned, never taken
/// for an empty folder.
pub(crate) fn sorted_names(dir: &Path, suffix: &[u8]) -> std::io::Result<Vec<OsString>> {
    let mut v: Vec<OsString> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.map(|e| e.map(|e| e.file_name())).collect::<std::io::Result<_>>()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    v.retain(|n| n.as_bytes().ends_with(suffix) && !n.as_bytes().starts_with(b"."));
    v.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(v)
}

// ---- the store lock, git, signals and the terminal ----------------------------------------

/// The store lock, held for as long as this value lives (the kernel drops it when the
/// process dies, however it dies). See the module comment.
pub(crate) struct StoreLock(pub(crate) std::fs::File);

impl StoreLock {
    /// `_lock_acquire`: one try, then the "waiting" line and one try a second for
    /// FASTSECRETS_LOCK_WAIT seconds (default 120), then the "giving up" line. None after
    /// a line that says why.
    pub(crate) fn take(store: &Path, who: &str) -> Option<StoreLock> {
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
pub(crate) struct Git<'a>(pub(crate) &'a Path);

impl Git<'_> {
    pub(crate) fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new("git");
        c.arg("-C").arg(self.0).args(args).stdin(Stdio::null());
        c
    }

    /// Ran and succeeded; git says nothing.
    fn quiet(&self, args: &[&str]) -> bool {
        self.cmd(args).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
    }

    /// Ran and succeeded; git's own messages go to standard error, as in fastsecrets-edit.
    fn loud(&self, args: &[&str]) -> bool {
        self.cmd(args).stdout(Stdio::null()).status().is_ok_and(|s| s.success())
    }

    /// Its standard output, when it succeeded.
    pub(crate) fn output(&self, args: &[&str]) -> Option<Vec<u8>> {
        self.cmd(args).stderr(Stdio::null()).output().ok().filter(|o| o.status.success()).map(|o| o.stdout)
    }

    /// The commit HEAD names; None when there is none yet (or git fails).
    fn head(&self) -> Option<Vec<u8>> {
        self.output(&["rev-parse", "-q", "--verify", "HEAD"])
    }

    /// `_require_working_git`: a git that is missing, or there and failing, stops the run
    /// before anything changes. A real case: an Xcode license prompt made every git call fail.
    pub(crate) fn working(&self) -> Result<(), Vec<String>> {
        match Command::new("git").arg("--version").stdin(Stdio::null()).output() {
            Ok(o) if o.status.success() => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(vec!["git is not installed; cannot sync the store".into()]),
            other => {
                let mut lines = vec!["git is installed but not working; refusing to change the store until git works".into()];
                if let Ok(o) = other {
                    let text = String::from_utf8_lossy(&[o.stderr, o.stdout].concat()).into_owned();
                    lines.extend(text.lines().take(2).map(|l| format!("  {l}")));
                }
                Err(lines)
            }
        }
    }
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn note_signal(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

pub(crate) fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

#[derive(Clone, Copy)]
pub(crate) enum Signals {
    Default,
    /// Noted, and acted on where nothing is half done. Without SA_RESTART, so a read at a
    /// prompt returns and the terminal's echo is put back. A program this process starts
    /// gets the default (exec resets a caught signal), so an `edit` it waits for handles its
    /// own, while this process lives on and keeps the lock until the helper is done.
    Note,
    /// Ignored, and so by git too, while a change is being published or undone.
    Ignore,
}

/// INT, TERM and HUP.
pub(crate) fn signals(how: Signals) {
    let handler = match how {
        Signals::Default => libc::SIG_DFL,
        Signals::Ignore => libc::SIG_IGN,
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

enum Stop {
    Interrupted,
    Failed(String),
}

/// Reads one passphrase typed on the terminal on standard input, after `prompt`, the way
/// stock age reads one (Go's x/term ReadPassword): canonical mode with echo off, a `\r`
/// dropped, a backspace byte erasing the byte before it, `\n` ending it. Nothing is trimmed
/// and no case is changed. The bytes go into a buffer sized up front, so a reallocation
/// never leaves a copy behind, and are zeroized on drop. The terminal's settings are put
/// back on every path.
fn read_passphrase(prompt: &str) -> Result<Zeroizing<Vec<u8>>, Stop> {
    // SAFETY: tcgetattr and tcsetattr on fd 0 with termios values owned here; read into a
    // one-byte buffer.
    unsafe {
        let mut old: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(0, &mut old) != 0 {
            return Err(Stop::Failed("cannot read the terminal's settings".into()));
        }
        let mut quiet = old;
        quiet.c_lflag &= !libc::ECHO;
        quiet.c_lflag |= libc::ICANON | libc::ISIG;
        quiet.c_iflag |= libc::ICRNL;
        // Echo off before the prompt shows: a passphrase typed (or pasted) the moment the
        // prompt appears is never echoed. TCSANOW keeps anything typed ahead.
        if libc::tcsetattr(0, libc::TCSANOW, &quiet) != 0 {
            return Err(Stop::Failed("cannot turn the terminal's echo off".into()));
        }
        // One write, so the prompt never shows half drawn.
        let _ = std::io::stderr().write_all(format!("{prompt} ").as_bytes());
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_TYPED));
        let mut b = Zeroizing::new([0u8; 1]);
        let res = loop {
            let n = libc::read(0, b.as_mut_ptr().cast(), 1);
            if n == 1 {
                match b[0] {
                    b'\n' => break Ok(()),
                    b'\r' => {}
                    8 => {
                        buf.pop();
                    }
                    c if buf.len() < MAX_TYPED => buf.push(c),
                    _ => break Err(Stop::Failed(format!("the passphrase is longer than {MAX_TYPED} bytes"))),
                }
            } else if n == 0 {
                break if buf.is_empty() { Err(Stop::Failed("no passphrase (end of input)".into())) } else { Ok(()) };
            } else if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break Err(Stop::Failed("cannot read the terminal".into()));
            } else if interrupted() {
                break Err(Stop::Interrupted);
            }
        };
        libc::tcsetattr(0, libc::TCSANOW, &old);
        // The Enter that ended it was not echoed.
        errln!();
        // A signal during the read stops it even when the read returned a line: on Linux a
        // line typed right after Ctrl-C can be returned before the signal's EINTR.
        if interrupted() {
            return Err(Stop::Interrupted);
        }
        res.map(|()| buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hidden::COMMENT;

    /// The generated passphrase: 26 symbols of the alphabet in groups of 6, 5, 5, 5 and 5
    /// joined by `-`; the alphabet is 32 distinct symbols with no look-alikes.
    #[test]
    fn generated_passphrase_shape() {
        let mut a = ALPHABET.to_vec();
        a.sort_unstable();
        a.dedup();
        assert_eq!(a.len(), 32);
        assert!(!ALPHABET.iter().any(|c| b"01IO".contains(c)));
        for _ in 0..1000 {
            let p = generate_passphrase();
            assert_eq!(p.len(), 30);
            let groups: Vec<usize> = p.split(|&c| c == b'-').map(<[u8]>::len).collect();
            assert_eq!(groups, [6, 5, 5, 5, 5]);
            assert!(p.iter().all(|c| *c == b'-' || ALPHABET.contains(c)));
        }
    }

    /// An even spread: over many draws every symbol turns up about equally often, in all
    /// and at each of the 26 places (a stuck or skewed place would show).
    #[test]
    fn generated_passphrase_is_even() {
        const DRAWS: usize = 20_000;
        let mut all = [0usize; 32];
        let mut at = vec![[0usize; 32]; 26];
        for _ in 0..DRAWS {
            let p = generate_passphrase();
            for (i, c) in p.iter().filter(|c| **c != b'-').enumerate() {
                let k = ALPHABET.iter().position(|a| a == c).unwrap();
                all[k] += 1;
                at[i][k] += 1;
            }
        }
        // 16,250 expected per symbol, a standard deviation of about 125: 5% is 6.5 of them.
        let want = DRAWS * 26 / 32;
        for (k, n) in all.iter().enumerate() {
            assert!(n.abs_diff(want) * 20 < want, "symbol {} drawn {n} times, {want} expected", ALPHABET[k] as char);
        }
        // 625 expected per symbol and place, a deviation of about 25: 30% is 7.5 of them.
        let want = DRAWS / 32;
        for (i, row) in at.iter().enumerate() {
            for (k, n) in row.iter().enumerate() {
                assert!(n.abs_diff(want) * 10 < want * 3, "place {i}, symbol {}: {n}, {want} expected", ALPHABET[k] as char);
            }
        }
    }

    #[test]
    fn same_compares_whole_values() {
        assert!(same(b"ABC-DEF", b"ABC-DEF"));
        assert!(!same(b"ABC-DEF", b"ABC-DEG"));
        assert!(!same(b"ABC-DEF", b"abc-def"));
        assert!(!same(b"ABC-DEF", b"ABC-DEF "));
        assert!(!same(b"", b"A"));
        assert!(same(b"", b""));
    }

    /// A list without a final newline gets one before the comment; the key lands on its
    /// own line under the comment, and the list still parses.
    #[test]
    fn add_to_list_keeps_lines_whole() {
        let dir = crate::testutil::TempDir::new("rec-list");
        let (_, mine) = pq::generate_key();
        let (_, rk) = pq::generate_key();
        let list = dir.path().join("all.txt");
        std::fs::write(&list, format!("# me\n{mine}")).unwrap();
        let orig = add_to_list(&list, &rk).unwrap();
        assert_eq!(orig, format!("# me\n{mine}").into_bytes());
        assert_eq!(std::fs::read_to_string(&list).unwrap(), format!("# me\n{mine}\n{COMMENT}\n{rk}\n"));
        assert!(pq::parse_recipients(&std::fs::read(&list).unwrap()).unwrap().contains(&rk));
        // Twice is a repeated recipient: refused, and the list is put back.
        let before = std::fs::read(&list).unwrap();
        assert!(add_to_list(&list, &rk).unwrap_err().contains("put back"));
        assert_eq!(std::fs::read(&list).unwrap(), before);
    }

    /// A list that is a link (here to a file outside the store) is refused before anything
    /// is written: the file it leads to is as it was, and the link is still a link.
    #[test]
    fn add_to_list_refuses_a_link() {
        let dir = crate::testutil::TempDir::new("rec-link");
        let (_, mine) = pq::generate_key();
        let (_, rk) = pq::generate_key();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, format!("# me\n{mine}\n")).unwrap();
        let list = dir.path().join("all.txt");
        std::os::unix::fs::symlink(&outside, &list).unwrap();
        let why = add_to_list(&list, &rk).err().expect("a list that is a link was written");
        assert!(why.contains("not a regular file"), "{why}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), format!("# me\n{mine}\n"));
        assert!(std::fs::symlink_metadata(&list).unwrap().file_type().is_symlink());
    }

    /// A list that cannot be put back says so, never that it was put back: in a folder that
    /// cannot be written, the new list (a temp file and a rename) cannot be written, so the
    /// list is as it was and no put-back is claimed; a put-back there fails and says so.
    #[test]
    fn a_put_back_that_fails_says_so() {
        use std::os::unix::fs::PermissionsExt;
        struct Writable(PathBuf);
        impl Drop for Writable {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
            }
        }
        let dir = crate::testutil::TempDir::new("rec-putback");
        let (_, mine) = pq::generate_key();
        let (_, rk) = pq::generate_key();
        let list = dir.path().join("all.txt");
        std::fs::write(&list, format!("# me\n{mine}\n")).unwrap();
        add_to_list(&list, &rk).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
        let _back = Writable(dir.path().to_path_buf());
        if std::fs::write(dir.path().join("probe"), b"").is_ok() {
            println!("a_put_back_that_fails_says_so: the folder is writable at mode 555 (root?): not checked");
            return;
        }
        let before = std::fs::read(&list).unwrap();
        let why = add_to_list(&list, &rk).err().expect("a list in a folder that cannot be written was written");
        assert_eq!(why, format!("cannot write {}: permission denied", list.display()));
        assert_eq!(std::fs::read(&list).unwrap(), before);
        assert_eq!(put_back(&list, b"# me\n"), Err("could not put its list back (permission denied)".to_string()));
        assert!(!restore_list(INIT, &[(list.clone(), b"# me\n".to_vec())], &list));
        assert!(restore_list(INIT, &[], &list), "a list that was never saved is not a failure");
    }
}
