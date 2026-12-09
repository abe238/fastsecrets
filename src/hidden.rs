//! The hidden operations: the ones the bash helpers use (plan 5.4 and W5), `_encrypt`,
//! `_decrypt`, `_check`, `_recipients`, `_add_recovery`, `_inspect`, `_pubkey`, `_store` (the
//! store's format check, D9), and `_chip` (can this Mac hold a chip key, D19) for the release
//! smoke step and CI. Native, answered before the hand-off, which runs only the names in
//! `handoff::COMMANDS` (none starts with `_`), so a hidden name never reaches a script.
//! Arguments are paths only: no secret is ever passed as an argument. None of them writes
//! the access log or `fast.log`. Not listed in any help text.

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use zeroize::Zeroizing;

use crate::{chipread, harden_process, keyfile, pq, util, Config, STDOUT_CLOSED_AT_EXEC};

/// `_decrypt`'s own result codes (B2, W5). Everything else is 1, which always means stop;
/// usage is 2. `_check` exits with REFUSED when it refused a file.
pub const NOT_FOR_THIS_KEY: i32 = 3;
pub const REFUSED: i32 = 4;
/// Not a readable store file: it cannot be read, or holds no age file that opens (the
/// cases the reader calls `Outcome::Unreadable` and skips).
pub const UNREADABLE: i32 = 5;

/// The hidden operation named `cmd`, or None when there is no such one (the hand-off then
/// answers, as for any unknown word).
pub fn main(cmd: &[u8], args: &[OsString]) -> Option<i32> {
    let op: fn(&[OsString]) -> i32 = match cmd {
        b"_encrypt" => encrypt,
        b"_decrypt" => decrypt,
        b"_check" => check,
        b"_recipients" => recipients,
        b"_add_recovery" => add_recovery,
        b"_inspect" => inspect,
        b"_pubkey" => pubkey,
        b"_chip" => chip,
        b"_store" => store_state,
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

/// `_store`: the store's format check (plan D9) for the bash helpers, from the one function
/// that decides it (`store::format`). Exit 0 fine; 3 no store yet, with nothing printed;
/// 4 no format file and 5 a format this version does not read (or a store path that is not
/// a folder), each with its line; 2 usage. Never the 0.x notice.
fn store_state(args: &[OsString]) -> i32 {
    use crate::store::{format, format_line, Format};
    if !args.is_empty() {
        return usage("_store");
    }
    let dir = Config::from_env().secrets_dir;
    let state = format(&dir);
    if state != Format::NoStore {
        if let Some(line) = format_line(&dir, &state) {
            errln!("{line}");
        }
    }
    match state {
        Format::Fine => 0,
        Format::NoStore => 3,
        Format::NoFormat => 4,
        Format::Unreadable | Format::NotAFolder => 5,
    }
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
    let recipients = match read_list(rcpt) {
        Ok(r) => r,
        Err(why) => return fail(OP, &why),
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
    let Some(key) = recorded_or_stop(store)? else { return Ok(()) };
    if recipients.contains(&key) {
        return Ok(());
    }
    let name = rcpt.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let scope = name.strip_suffix(".txt").unwrap_or(&name);
    Err(format!(
        "{} lacks the recovery key recorded in {}; run: fastsecrets edit --reencrypt {scope}",
        rcpt.display(),
        store.join("recovery.pub").display()
    ))
}

/// The recovery key the store records, None when it records none, or the line that stops
/// a write: a `recovery.pub` that cannot be read, or is not exactly one post-quantum
/// file-key recipient. `_encrypt`, `_recipients` and `_add_recovery` read it here, with the
/// same lines.
fn recorded_or_stop(store: &Path) -> Result<Option<String>, String> {
    let path = store.join("recovery.pub");
    match recorded_recovery_key(store) {
        Recorded::None => Ok(None),
        Recorded::Key(k) => Ok(Some(k)),
        Recorded::Unreadable => Err(format!("cannot read {}; no store file is written until it reads", path.display())),
        Recorded::Refused(why) => Err(format!(
            "{} is refused ({why}); no store file is written until it holds one post-quantum file-key recipient",
            path.display()
        )),
    }
}

/// A recipients file as `_encrypt` reads it, or its one-line reason.
fn read_list(file: &Path) -> Result<pq::Recipients, String> {
    let text = crate::store::read_regular(file).map_err(|_| format!("cannot read the recipients file {}", file.display()))?;
    pq::parse_recipients(&text).map_err(|why| format!("{}: {why}", file.display()))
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
    // A regular file only: a link (to a FIFO or anything else) or a FIFO cannot be read.
    let mut text = Vec::new();
    let read = crate::store::open_regular(&path).and_then(|f| f.take(MAX + 1).read_to_end(&mut text));
    if read.is_err() || text.len() as u64 > MAX {
        return Recorded::Unreadable;
    }
    match pq::parse_recovery_pub(&text) {
        Ok(k) => Recorded::Key(k),
        Err(why) => Recorded::Refused(why),
    }
}

/// The line above the recovery key in a recipients list, for the person reading it. No
/// command looks for it: `verify` and `login` tell the recovery key by `recovery.pub`.
pub(crate) const COMMENT: &str = "# recovery (offline key in a passphrase-locked file; see README)";

/// Adds the comment line and the key to a recipients list (a newline first if its last
/// line has none), then checks that the list still parses and that its files' header stays
/// under the limit (D14); if not, the list is put back. Returns the list as it was.
/// `recovery init` and `_add_recovery` add the key here. Only a regular file is read (a
/// link is refused, never followed), and the new list is written to a temp file and renamed
/// over the old one (`pq::write_file`), never appended through a link.
pub(crate) fn add_to_list(list: &Path, recipient: &str) -> Result<Vec<u8>, String> {
    use crate::store::{read_regular, why};
    let original = read_regular(list).map_err(|e| format!("cannot read {}: {}", list.display(), why(&e)))?;
    let mut new = original.clone();
    if new.last().is_some_and(|&b| b != b'\n') {
        new.push(b'\n');
    }
    new.extend_from_slice(format!("{COMMENT}\n{recipient}\n").as_bytes());
    // A write that fails leaves the list as it was (the rename is its last step): nothing
    // to put back.
    pq::write_file(list, &new).map_err(|e| format!("cannot write {}: {}", list.display(), e.kind()))?;
    let check = read_regular(list).map_err(|e| format!("cannot read {}: {}", list.display(), why(&e))).and_then(|r| {
        let r = pq::parse_recipients(&r).map_err(|why| format!("{} with the recovery key: {why}", list.display()))?;
        if r.header_bytes() > pq::MAX_HEADER {
            return Err(format!("its files would need up to {} header bytes, over the limit of {}", r.header_bytes(), pq::MAX_HEADER));
        }
        Ok(())
    });
    match check {
        Ok(()) => Ok(original),
        Err(why) => match put_back(list, &original) {
            Ok(()) => Err(format!("{why}; its list was put back")),
            Err(not) => Err(format!("{why}; {not}")),
        },
    }
}

/// Puts a list back as it was, through a temp file and a rename: a crash in the middle
/// never leaves a shortened list. The line of what failed, if it did.
pub(crate) fn put_back(list: &Path, original: &[u8]) -> Result<(), String> {
    pq::write_file(list, original).map_err(|e| format!("could not put its list back ({})", e.kind()))
}

/// `_decrypt FILE`: the plain text on standard output, written to fd 1 directly and only
/// after the whole file has checked out (B4). 0 opened, 3 not for this key, 4 refused by
/// the policy, 5 not a readable store file (it cannot be read, or holds no age file that
/// opens: the reader skips such a file). 1 is everything else and always means stop: a key
/// file that cannot be used, a failed chip read (never 3 or 5), a failed write.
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
    let Ok(ct) = crate::store::read_regular(file) else {
        errln!("fastsecrets {OP}: cannot read {}", file.display());
        return UNREADABLE;
    };
    // A hidden operation never starts a helper: it uses one only when a native `get` or `run`
    // already started it (plan 5.9).
    let chip_id = key.chip().map(|k| chipread::ChipIdentity::new(k, chipread::SystemBackend::with_state(&cfg.state_dir, false)));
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
        pq::Opened::Error(why) => {
            errln!("fastsecrets {OP}: {}: {why}", file.display());
            UNREADABLE
        }
    }
}

/// `_check [FILE...]`: the policy pre-pass (W5), one process for all of a command's files,
/// no key read. For each file the policy refuses, one line on standard output: the file as
/// given (control bytes replaced in its folder part, every byte outside printable ASCII in
/// its name), `: refused: ` and the reason `_decrypt` gives, from the
/// functions `pq::decrypt` calls. 4 when any was refused, else 0 (no file at all included).
/// A file that cannot be read or holds no readable age header is not refused here:
/// `_decrypt` gives it 5. A failed write is 1.
fn check(args: &[OsString]) -> i32 {
    const OP: &str = "_check";
    let mut out = String::new();
    for f in args {
        let Ok(ct) = crate::store::read_regular(Path::new(f)) else { continue };
        let Ok(h) = pq::inspect(&ct) else { continue };
        if let Err(why) = pq::check(&h) {
            // The folder part is the caller's (`store/` from bash; a person's own path keeps
            // today's rule); the file name can come with a pull: `util::printable_name`.
            let b = f.as_bytes();
            let cut = b.iter().rposition(|&c| c == b'/').map_or(0, |i| i + 1);
            out.push_str(&String::from_utf8_lossy(&util::sanitize(&b[..cut])));
            out.push_str(&util::printable_name(&b[cut..]));
            out.push_str(": refused: ");
            out.push_str(&why);
            out.push('\n');
        }
    }
    if out.is_empty() {
        return 0;
    }
    if !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && std::io::stdout().write_all(out.as_bytes()).is_ok() {
        REFUSED
    } else {
        fail(OP, "cannot write to standard output")
    }
}

/// `_recipients FILE`: the list as `_encrypt` reads it, one line per recipient in file
/// order: `recovery R` for the key `recovery.pub` records, `key R` for every other, R in
/// the form `Recipients::contains` compares (what `_pubkey` prints for the same key). No
/// key is read. 1 with one line, and nothing on standard output, when the list cannot be
/// read or does not parse, or `recovery.pub` cannot be read or is refused.
///
/// `_recipients --chip FILE`: the list's chip-key recipients only, one per line, R as
/// above; nothing when it holds none. `recovery.pub` is not read: a recovery key is never a
/// chip key. `verify` asks it whether the store has a chip key with no recovery key.
fn recipients(args: &[OsString]) -> i32 {
    const OP: &str = "_recipients";
    let (chip, file) = match args {
        [file] if file.as_bytes() != b"--chip" => (false, file),
        [flag, file] if flag.as_bytes() == b"--chip" => (true, file),
        _ => return usage("_recipients [--chip] FILE"),
    };
    let list = match read_list(Path::new(file)) {
        Ok(l) => l,
        Err(why) => return fail(OP, &why),
    };
    let mut out = String::new();
    if chip {
        for r in list.chip_keys() {
            out.push_str(&format!("{r}\n"));
        }
    } else {
        let recovery = match recorded_or_stop(&Config::from_env().secrets_dir) {
            Ok(k) => k,
            Err(why) => return fail(OP, &why),
        };
        for r in list.canonical() {
            let kind = if recovery.as_deref() == Some(r.as_str()) { "recovery" } else { "key" };
            out.push_str(&format!("{kind} {r}\n"));
        }
    }
    if !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && std::io::stdout().write_all(out.as_bytes()).is_ok() {
        0
    } else {
        fail(OP, "cannot write to standard output")
    }
}

/// `_add_recovery FILE`: when `recovery.pub` records a key and the list at FILE (any path:
/// `edit` passes a scratch copy) lacks it, adds it as `recovery init` does and prints
/// `added`. Nothing recorded, or the key already listed: nothing printed, 0. A damaged
/// `recovery.pub`, a list that cannot be read, does not parse or would go over the header
/// limit, or `added` that cannot be written: 1, one line, FILE as it was.
fn add_recovery(args: &[OsString]) -> i32 {
    const OP: &str = "_add_recovery";
    let [file] = args else { return usage("_add_recovery FILE") };
    let file = Path::new(file);
    let key = match recorded_or_stop(&Config::from_env().secrets_dir) {
        Ok(Some(k)) => k,
        Ok(None) => return 0,
        Err(why) => return fail(OP, &why),
    };
    match read_list(file) {
        Ok(list) if list.contains(&key) => return 0,
        Ok(_) => {}
        Err(why) => return fail(OP, &why),
    }
    let original = match add_to_list(file, &key) {
        Ok(o) => o,
        Err(why) => return fail(OP, &format!("cannot add the recovery key to {}: {why}", file.display())),
    };
    if !STDOUT_CLOSED_AT_EXEC.load(Ordering::Relaxed) && std::io::stdout().write_all(b"added\n").is_ok() {
        return 0;
    }
    match put_back(file, &original) {
        Ok(()) => fail(OP, &format!("cannot write to standard output; {} was put back", file.display())),
        Err(not) => fail(OP, &format!("cannot write to standard output; {}: {not}", file.display())),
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
    let Ok(ct) = crate::store::read_regular(file) else {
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
