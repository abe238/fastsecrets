//! The hidden operations: the four the bash helpers use (plan 5.4), `_encrypt`, `_decrypt`,
//! `_inspect`, `_pubkey`, and `_chip` (can this Mac hold a chip key, D19) for the release
//! smoke step and CI. Native, answered before the hand-off, which runs only the names
//! in `handoff::COMMANDS` (none starts with `_`), so a hidden name never reaches a script.
//! Arguments are paths only: no secret is ever passed as an argument. None of them writes
//! the access log or `fast.log`. Not listed in any help text.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::{chipread, harden_process, keyfile, pq, util, Config, STDOUT_CLOSED_AT_EXEC};

/// `_decrypt`'s own result codes (B2). Everything else is 1, usage is 2.
pub const NOT_FOR_THIS_KEY: i32 = 3;
pub const REFUSED: i32 = 4;

/// The hidden operation named `cmd`, or None when there is no such one (the hand-off then
/// answers, as for any unknown word).
pub fn main(cmd: &[u8], args: &[OsString]) -> Option<i32> {
    let op: fn(&[OsString]) -> i32 = match cmd {
        b"_encrypt" => encrypt,
        b"_decrypt" => decrypt,
        b"_inspect" => inspect,
        b"_pubkey" => pubkey,
        b"_chip" => chip,
        _ => return None,
    };
    harden_process();
    Some(op(args))
}

fn fail(op: &str, msg: &str) -> i32 {
    errln!("fastsecrets {op}: {msg}");
    1
}

fn usage(line: &str) -> i32 {
    errln!("usage: fastsecrets {line}");
    2
}

/// The key file at `path`, as the reader reads it (same limit, same rules). Also `key`'s
/// show, which is the same operation as `_pubkey`.
pub(crate) fn load_key(op: &str, path: &Path) -> Result<keyfile::Key, i32> {
    let read = std::fs::File::open(path).and_then(|mut f| util::read_zeroized(&mut f, keyfile::MAX_KEY_FILE));
    let (bytes, over) = read.map_err(|_| fail(op, &format!("cannot read the key file {}", path.display())))?;
    let parsed = if over { Err("the key file is over 16 MiB".to_string()) } else { keyfile::parse(&bytes) };
    parsed.map_err(|why| fail(op, &format!("the key file {} is refused: {why}", path.display())))
}

/// `_encrypt RECIPIENTS_FILE OUT_FILE`: plain text on standard input to a store file,
/// checked (D4, D14) before anything is written, then written to a temp name and renamed
/// (B4). A refusal leaves an existing OUT_FILE as it was.
fn encrypt(args: &[OsString]) -> i32 {
    const OP: &str = "_encrypt";
    let [rcpt, out] = args else { return usage("_encrypt RECIPIENTS_FILE OUT_FILE") };
    let rcpt = Path::new(rcpt);
    let Ok(text) = std::fs::read(rcpt) else {
        return fail(OP, &format!("cannot read the recipients file {}", rcpt.display()));
    };
    let recipients = match pq::parse_recipients(&text) {
        Ok(r) => r,
        Err(why) => return fail(OP, &format!("{}: {why}", rcpt.display())),
    };
    if let Err(why) = recovery_rule(&Config::from_env().secrets_dir, rcpt, &recipients) {
        return fail(OP, &why);
    }
    let plain = match util::read_zeroized(&mut std::io::stdin().lock(), usize::MAX) {
        Ok((p, _)) => p,
        Err(_) => return fail(OP, "cannot read standard input"),
    };
    let bytes = match pq::encrypt(&plain, &recipients) {
        Ok(b) => b,
        Err(why) => return fail(OP, &why),
    };
    drop(plain);
    match pq::write_file(Path::new(out), &bytes) {
        Ok(()) => 0,
        Err(e) => fail(OP, &format!("cannot write {}: {}", Path::new(out).display(), e.kind())),
    }
}

/// The rule on every write (plan 5.5 item 5): when the store has a `recovery.pub`, a
/// recipients list must hold that key, so no write leaves a scope the recovery key cannot
/// open. A `recovery.pub` that cannot be read, or that is not exactly one post-quantum
/// file-key recipient, stops every write: a damaged record must not switch the rule off.
fn recovery_rule(store: &Path, rcpt: &Path, recipients: &pq::Recipients) -> Result<(), String> {
    let path = store.join("recovery.pub");
    let key = match recorded_recovery_key(store) {
        Recorded::None => return Ok(()),
        Recorded::Key(k) => k,
        Recorded::Unreadable => {
            return Err(format!("cannot read {}; no store file is written until it reads", path.display()))
        }
        Recorded::Refused(why) => {
            return Err(format!(
                "{} is refused ({why}); no store file is written until it holds one post-quantum file-key recipient",
                path.display()
            ))
        }
    };
    if recipients.contains(&key) {
        return Ok(());
    }
    let name = rcpt.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let scope = name.strip_suffix(".txt").unwrap_or(&name);
    Err(format!(
        "{} lacks the recovery key recorded in {}; run: fastsecrets edit --reencrypt {scope}",
        rcpt.display(),
        path.display()
    ))
}

/// What a store's `recovery.pub` holds. The write rule above and `recovery init` and
/// `test` read it here, the same way.
pub(crate) enum Recorded {
    /// There is none: nothing is recorded yet.
    None,
    /// The recorded key, in the form `pq::Recipients::contains` compares.
    Key(String),
    /// It is there and cannot be read (or is far too large to be one).
    Unreadable,
    /// It reads, and is not exactly one post-quantum file-key recipient: the reason.
    Refused(String),
}

pub(crate) fn recorded_recovery_key(store: &Path) -> Recorded {
    use std::io::Read;
    // One recipient is about 2 KB; anything this large is not a recovery.pub.
    const MAX: u64 = 64 * 1024;
    let path = store.join("recovery.pub");
    // A link that leads nowhere is a damaged record, not a missing one.
    if std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Recorded::None;
    }
    let mut text = Vec::new();
    let read = std::fs::File::open(&path).and_then(|f| f.take(MAX + 1).read_to_end(&mut text));
    if read.is_err() || text.len() as u64 > MAX {
        return Recorded::Unreadable;
    }
    match pq::parse_recovery_pub(&text) {
        Ok(k) => Recorded::Key(k),
        Err(why) => Recorded::Refused(why),
    }
}

/// `_decrypt FILE`: the plain text on standard output, written to fd 1 directly and only
/// after the whole file has checked out (B4). 0 opened, 3 not for this key, 4 refused by
/// the policy, 1 anything else, a failed chip read included (never 3).
fn decrypt(args: &[OsString]) -> i32 {
    const OP: &str = "_decrypt";
    let [file] = args else { return usage("_decrypt FILE") };
    let file = Path::new(file);
    // The key before the file (plan 5.3 rule 1).
    let cfg = Config::from_env();
    let key = match load_key(OP, &cfg.age_key) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let Ok(ct) = std::fs::read(file) else {
        return fail(OP, &format!("cannot read {}", file.display()));
    };
    let chip_id = key.chip().map(|k| chipread::ChipIdentity::new(k, chipread::SystemBackend::with_state(&cfg.state_dir)));
    let opened = match (&chip_id, key.file()) {
        (Some(id), _) => pq::decrypt(&ct, &[id as &dyn age::Identity]),
        (None, Some(k)) => pq::decrypt(&ct, &[k.identity() as &dyn age::Identity]),
        (None, None) => unreachable!("a key is a file key or a chip key"),
    };
    if !matches!(opened, pq::Opened::Plain(_)) {
        if let Some(f) = chip_id.as_ref().and_then(|id| chipread::Failure::failure(id)) {
            return fail(OP, &format!("{}: {}", file.display(), chipread::message(f, None, &chipread::helper_shown())));
        }
    }
    match opened {
        pq::Opened::Plain(p) => write_fd1(&p),
        pq::Opened::NotForThisKey => {
            errln!("fastsecrets {OP}: {}: not for this key", file.display());
            NOT_FOR_THIS_KEY
        }
        pq::Opened::Refused(why) => {
            errln!("fastsecrets {OP}: {}: refused: {why}", file.display());
            REFUSED
        }
        pq::Opened::Error(why) => fail(OP, &format!("{}: {why}", file.display())),
    }
}

/// Straight to fd 1, as `get` writes a value: std's stdout would copy it into its own
/// buffer, which is never zeroized. A fd 1 closed at exec is a failed write.
fn write_fd1(bytes: &Zeroizing<Vec<u8>>) -> i32 {
    // SAFETY: fd 1 is open (closed ones were reopened); ManuallyDrop never closes it.
    let mut fd1 = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(1) });
    if !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && fd1.write_all(bytes).is_ok() {
        0
    } else {
        fail("_decrypt", "cannot write to standard output")
    }
}

/// Untrusted text from a header, for an output line: anything but printable ASCII
/// becomes `?`, so a file cannot put control or text-direction characters into it.
fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() { c } else { '?' }).collect()
}

/// `_inspect FILE`: what the header says, read with no key. 0 for a readable age header
/// that passes the policy; 1 for one it refuses (the lines are still printed) or for no
/// readable age header (one line on standard error, nothing on standard output).
fn inspect(args: &[OsString]) -> i32 {
    const OP: &str = "_inspect";
    let [file] = args else { return usage("_inspect FILE") };
    let file = Path::new(file);
    let Ok(ct) = std::fs::read(file) else {
        return fail(OP, &format!("cannot read {}", file.display()));
    };
    let h = match pq::inspect(&ct) {
        Ok(h) => h,
        Err(why) => return fail(OP, &format!("{}: {why}", file.display())),
    };
    let types: Vec<String> = h.types.iter().map(|t| printable(t)).collect();
    let policy = pq::check(&h);
    let mut out = format!("real {}\nfiller {}\nheader-bytes {}\ntypes", h.real, h.filler, h.len);
    for t in &types {
        out.push(' ');
        out.push_str(t);
    }
    out.push('\n');
    match &policy {
        Ok(()) => out.push_str("policy ok\n"),
        Err(why) => out.push_str(&format!("policy refused: {why}\n")),
    }
    let written = !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && std::io::stdout().write_all(out.as_bytes()).is_ok();
    if !written {
        return fail(OP, "cannot write to standard output");
    }
    i32::from(policy.is_err())
}

/// `_pubkey [KEY_FILE]`: the recipient line of the key file (default: the configured one).
fn pubkey(args: &[OsString]) -> i32 {
    const OP: &str = "_pubkey";
    let path = match args {
        [] => Config::from_env().age_key,
        [p] => PathBuf::from(p),
        _ => return usage("_pubkey [KEY_FILE]"),
    };
    let key = match load_key(OP, &path) {
        Ok(k) => k,
        Err(code) => return code,
    };
    let written = !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed)
        && std::io::stdout().write_all(format!("{}\n", key.recipient()).as_bytes()).is_ok();
    if written {
        0
    } else {
        fail(OP, "cannot write to standard output")
    }
}

/// `_chip`: can this Mac hold a post-quantum chip key (D19)? One line on standard output,
/// `yes` or `no: ` and the reason, exit 0; a failure (the helper is there and does not
/// start, exits with an error, answers something else or too late) is exit 1 with one
/// line on standard error, never a "no". It makes no key.
fn chip(args: &[OsString]) -> i32 {
    const OP: &str = "_chip";
    if !args.is_empty() {
        return usage("_chip");
    }
    // How a build with the test feature says so, for scripts (package.sh greps the binary
    // for this text; a test runs `_chip` and reads it).
    #[cfg(feature = "insecure-test-keys-never-ship")]
    errln!("fastsecrets {OP}: FASTSECRETS-TEST-KEYS-BUILD: this binary reads software test keys only; never ship it");
    // No resolvable version folder: not installed, and nothing is looked up.
    let helper = chipread::helper_path();
    #[cfg(target_os = "macos")]
    let answer = match &helper {
        Some(h) => crate::chip_macos::probe(h),
        None => Ok(chipread::Probe::NotInstalled),
    };
    // Off a Mac there is never a helper; a file there is not one this binary can use.
    #[cfg(not(target_os = "macos"))]
    let answer = match &helper {
        Some(h) if h.exists() => Err(chipread::Fault::CannotStart),
        _ => Ok(chipread::Probe::NotInstalled),
    };
    let helper = chipread::helper_shown();
    match answer {
        Ok(p) => {
            let written = !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed)
                && std::io::stdout().write_all(format!("{}\n", p.line(&helper)).as_bytes()).is_ok();
            if written {
                0
            } else {
                fail(OP, "cannot write to standard output")
            }
        }
        Err(f) => fail(OP, &format!("{} (helper: {})", f.reason(), helper.display())),
    }
}
