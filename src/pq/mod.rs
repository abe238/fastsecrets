//! The post-quantum file operations (the core). Compiled into the reader as this module and,
//! through `crates/core`, as a crate of its own for the Windows and feature tests.

mod armor;
mod hybrid;
mod mlkem;
pub mod timing;

pub use hybrid::Identity;

use std::borrow::Cow;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use age::secrecy::ExposeSecret;
use zeroize::Zeroizing;

/// The entry types a store file may hold (D3): a file key, a chip key. The one list.
pub const ALLOWED_TYPES: [&str; 2] = ["mlkem768x25519", "mlkem768p256tagv2"];

/// The largest header a store file may have, in bytes, from the first byte through the
/// newline of the MAC line (D14).
pub const MAX_HEADER: usize = 65_536;

const VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";
const FILLER_SUFFIX: &str = "-grease";

/// Bytes one entry of each allowed type adds to a header, same order as `ALLOWED_TYPES`.
/// A unit test measures them against what age writes.
const ENTRY_BYTES: [usize; 2] = [1_557, 1_611];

/// The version line and the MAC line (`--- `, 43 base64 characters, newline).
const FIXED_BYTES: usize = VERSION_LINE.len() + 48;

/// The largest filler entry age 0.13.0 writes (`grease_the_joint` in age-core): `-> `, a
/// type of up to 8 + 7 characters, up to 4 arguments of up to 8 characters each with its
/// space, a newline, and a body of up to 99 bytes (two full lines and one of 4 columns).
/// The write check counts this, not the filler actually drawn, so the same recipients
/// always get the same answer. A unit test samples the generator against it.
const MAX_FILLER_BYTES: usize = 3 + 15 + 4 * 9 + 1 + 2 * 65 + 5;

/// What the header of an age file says, read without any key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Entry types in file order, filler included.
    pub types: Vec<String>,
    /// Entries that are not filler.
    pub real: usize,
    /// Filler entries (a type ending in `-grease`).
    pub filler: usize,
    /// Bytes from the first byte through the newline of the MAC line.
    pub len: usize,
}

/// Reads the header of an age file, binary or armored. An error means the bytes are not a
/// readable age header at all (as opposed to a header the policy refuses, see `check`).
pub fn inspect(file: &[u8]) -> Result<Header, String> {
    Ok(inspect_binary(&dearmor(file)?)?)
}

fn dearmor(file: &[u8]) -> Result<Cow<'_, [u8]>, &'static str> {
    if armor::is_armored(file) {
        armor::decode(file).map(Cow::Owned).ok_or("damaged armor")
    } else {
        Ok(Cow::Borrowed(file))
    }
}

/// Every `-> ` line before the first `---` line is an entry. Body lines are base64, which
/// never starts with `-`, so any header age itself accepts gives the same entries here.
fn inspect_binary(bin: &[u8]) -> Result<Header, &'static str> {
    let mut rest = bin.strip_prefix(VERSION_LINE).ok_or("not an age file")?;
    let mut h = Header { types: Vec::new(), real: 0, filler: 0, len: 0 };
    loop {
        let nl = rest.iter().position(|&b| b == b'\n').ok_or("the age header has no end")?;
        let line = &rest[..nl];
        rest = &rest[nl + 1..];
        if let Some(entry) = line.strip_prefix(b"-> ") {
            let kind = entry.split(|&b| b == b' ').next().unwrap_or_default();
            if kind.is_empty() {
                return Err("an age header entry has no type");
            }
            let kind = String::from_utf8_lossy(kind).into_owned();
            if kind.ends_with(FILLER_SUFFIX) {
                h.filler += 1;
            } else {
                h.real += 1;
            }
            h.types.push(kind);
        } else if line.starts_with(b"---") {
            h.len = bin.len() - rest.len();
            return Ok(h);
        } else if h.types.is_empty() {
            return Err("damaged age header");
        }
    }
}

/// The store file policy (D3, D14). The error is a one-line reason.
pub fn check(h: &Header) -> Result<(), String> {
    if h.len > MAX_HEADER {
        return Err(format!("the header is {} bytes, over the limit of {MAX_HEADER}", h.len));
    }
    if h.types.iter().any(|t| t == "scrypt") {
        return Err("a passphrase file is not a store file".into());
    }
    if let Some(t) = h.types.iter().find(|t| !t.ends_with(FILLER_SUFFIX) && !ALLOWED_TYPES.contains(&t.as_str())) {
        return Err(format!("entry type {} is not an allowed post-quantum type", shown(t, 24)));
    }
    if h.filler > 1 {
        return Err(format!("{} filler entries, at most one is allowed", h.filler));
    }
    if h.real == 0 {
        return Err("no post-quantum entry".into());
    }
    Ok(())
}

/// At most `max` characters of untrusted text, quoted. Anything but printable ASCII is
/// replaced, so a file cannot put control or text-direction characters into an error line.
fn shown(s: &str, max: usize) -> String {
    let mut out: String =
        s.chars().take(max).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect();
    if s.chars().count() > max {
        out.push_str("...");
    }
    format!("\"{out}\"")
}

#[derive(Clone)]
enum Recipient {
    File(age::pq::Recipient),
    Chip(age::tagpq::Recipient),
}

impl Recipient {
    fn as_dyn(&self) -> &dyn age::Recipient {
        match self {
            Recipient::File(r) => r,
            Recipient::Chip(r) => r,
        }
    }
    fn entry_bytes(&self) -> usize {
        match self {
            Recipient::File(_) => ENTRY_BYTES[0],
            Recipient::Chip(_) => ENTRY_BYTES[1],
        }
    }
}

impl fmt::Display for Recipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Recipient::File(r) => r.fmt(f),
            Recipient::Chip(r) => r.fmt(f),
        }
    }
}

/// A checked recipients list: every one post-quantum, none repeated, at least one.
#[derive(Clone)]
pub struct Recipients(Vec<Recipient>);

impl Recipients {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The most header bytes a file to these recipients can take, filler included.
    pub fn header_bytes(&self) -> usize {
        FIXED_BYTES + MAX_FILLER_BYTES + self.0.iter().map(Recipient::entry_bytes).sum::<usize>()
    }

    /// `header_bytes` with one more file key on the list: what `recovery init` checks
    /// against `MAX_HEADER` (D14) before any key exists, for each list it will add the
    /// recovery key to.
    pub fn header_bytes_with_one_more_file_key(&self) -> usize {
        self.header_bytes() + ENTRY_BYTES[0]
    }

    /// Is `recipient` (in the form `parse_recovery_pub` returns) on this list. Compared in
    /// the re-encoded form, the one `parse_recipients` compares for repeats.
    pub fn contains(&self, recipient: &str) -> bool {
        self.0.iter().any(|r| r.to_string() == recipient)
    }

    /// Each recipient in list order, in the form `contains` compares. Public keys only.
    pub fn canonical(&self) -> impl Iterator<Item = String> + '_ {
        self.0.iter().map(|r| r.to_string())
    }

    /// The chip-key recipients only, in list order, in the same form. `_recipients --chip`
    /// prints them, so `verify` can tell a chip key without reading the recipient itself.
    pub fn chip_keys(&self) -> impl Iterator<Item = String> + '_ {
        self.0.iter().filter(|r| matches!(r, Recipient::Chip(_))).map(|r| r.to_string())
    }
}

/// Reads a store's `recovery.pub` (plan 5.5 item 5): exactly one post-quantum file-key
/// recipient, comments allowed as in a recipients file. Returns it re-encoded, the form
/// `Recipients::contains` compares. A chip key is refused: a recovery key has to open on
/// any machine, and a chip key opens on one Mac only.
pub fn parse_recovery_pub(text: &[u8]) -> Result<String, String> {
    let r = parse_recipients(text)?;
    match r.0.as_slice() {
        [Recipient::File(f)] => Ok(f.to_string()),
        [Recipient::Chip(_)] => Err("a chip key, and a recovery key is a file key".into()),
        _ => Err(format!("{} recipients, and a recovery key is one", r.len())),
    }
}

impl fmt::Debug for Recipients {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter().map(|r| r.to_string())).finish()
    }
}

/// Parses a recipients file (D4): one recipient per line, `#` comments and blank lines
/// allowed. The error names the line and shows at most its first 12 characters.
pub fn parse_recipients(text: &[u8]) -> Result<Recipients, String> {
    let mut out: Vec<(Recipient, String, usize)> = Vec::new();
    for (i, raw) in text.split(|&b| b == b'\n').enumerate() {
        let n = i + 1;
        // A comment may hold any bytes, as with stock age: it is skipped before the text check.
        if raw.trim_ascii_start().starts_with(b"#") {
            continue;
        }
        let line = std::str::from_utf8(raw).map_err(|_| format!("line {n}: not text"))?.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let parsed = if lower.starts_with("age1pq1") {
            line.parse().map(Recipient::File)
        } else if lower.starts_with("age1tagpq1") {
            line.parse().map(Recipient::Chip)
        } else {
            return Err(format!("line {n}: not a post-quantum recipient: {}", shown(line, 12)));
        };
        let r = parsed.map_err(|_| format!("line {n}: not a valid post-quantum recipient: {}", shown(line, 12)))?;
        // Compare the re-encoded form, the one `contains` compares. An upper-case line
        // never gets here: the age crate refuses it (test an_upper_case_recipient_is_refused).
        let canon = r.to_string();
        if let Some((_, _, first)) = out.iter().find(|(_, c, _)| *c == canon) {
            return Err(format!("line {n}: the same recipient as line {first}: {}", shown(line, 12)));
        }
        out.push((r, canon, n));
    }
    if out.is_empty() {
        return Err("no recipients".into());
    }
    Ok(Recipients(out.into_iter().map(|(r, _, _)| r).collect()))
}

/// Encrypts `plain` to `recipients` and returns the store file bytes (binary). The header
/// size is computed from the recipients first, so a file the policy would refuse is never
/// produced (D14).
// `let_underscore_drop` is denied on each guarded function (not the whole file, where
// `write_file` drops a result on purpose): `let _ = timing::Guard::enter();` would drop the
// guard at once, and no test could see it.
#[deny(let_underscore_drop)]
pub fn encrypt(plain: &[u8], recipients: &Recipients) -> Result<Vec<u8>, String> {
    // Every function here that handles a secret key or plain text runs under the
    // data-independent-timing mode (`timing.rs`).
    let _timing = timing::Guard::enter();
    let bound = recipients.header_bytes();
    if bound > MAX_HEADER {
        return Err(format!(
            "{} recipients need up to {bound} header bytes, over the limit of {MAX_HEADER}",
            recipients.len()
        ));
    }
    let enc = age::Encryptor::with_recipients(recipients.0.iter().map(Recipient::as_dyn))
        .map_err(|e| format!("encrypt: {e}"))?;
    let mut out = Vec::with_capacity(bound + plain.len() + plain.len() / 4096 + 64);
    let mut w = enc.wrap_output(&mut out).map_err(|e| format!("encrypt: {e}"))?;
    w.write_all(plain).map_err(|e| format!("encrypt: {e}"))?;
    w.finish().map_err(|e| format!("encrypt: {e}"))?;
    // What a reader will check, on what was actually written.
    let h = inspect_binary(&out)?;
    check(&h)?;
    if h.len > bound {
        return Err(format!("age wrote a {}-byte header, more than the {bound} counted", h.len));
    }
    Ok(out)
}

/// Writes `bytes` to a temp name in the same folder, then renames it over `path` (B4), so
/// a reader sees the old file or the new one, never a part.
pub fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let name = path.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name"))?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{}-{nanos}",
        name.to_string_lossy(),
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// The four results of a decrypt.
pub enum Opened {
    /// The whole file checked out: the plain text.
    Plain(Zeroizing<Vec<u8>>),
    /// The file has no entry these identities open.
    NotForThisKey,
    /// The header breaks the store file policy (one-line reason). No key was tried.
    Refused(String),
    /// Anything else: not an age file, damaged, a payload that does not check out. Always
    /// one of a few fixed reasons of our own, never the age crate's text.
    Error(&'static str),
}

impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Opened::Plain(p) => write!(f, "Plain({} bytes)", p.len()),
            Opened::NotForThisKey => f.write_str("NotForThisKey"),
            Opened::Refused(why) => write!(f, "Refused({why:?})"),
            Opened::Error(why) => write!(f, "Error({why:?})"),
        }
    }
}

/// Decrypts a store file (binary or armored). The policy is checked first, on the same
/// bytes that are then decrypted; plain text is returned only after the whole payload
/// has checked out (B4). Identities are `age::Identity` so a chip identity fits later.
#[deny(let_underscore_drop)]
pub fn decrypt(file: &[u8], identities: &[&dyn age::Identity]) -> Opened {
    let _timing = timing::Guard::enter();
    let bin = match dearmor(file) {
        Ok(b) => b,
        Err(e) => return Opened::Error(e),
    };
    match inspect_binary(&bin) {
        Ok(h) => {
            if let Err(why) = check(&h) {
                return Opened::Refused(why);
            }
        }
        Err(e) => return Opened::Error(e),
    }
    let mut reader = match age::Decryptor::new_buffered(&bin[..]).and_then(|d| d.decrypt(identities.iter().copied())) {
        Ok(r) => r,
        Err(age::DecryptError::NoMatchingKeys) => return Opened::NotForThisKey,
        Err(age::DecryptError::InvalidHeader) => return Opened::Error("damaged age header"),
        Err(age::DecryptError::InvalidMac) => return Opened::Error("the header MAC does not check out"),
        Err(_) => return Opened::Error("the age file does not open"),
    };
    // The plain text is shorter than the file, so the buffer never grows (no copy is left
    // behind unzeroized).
    let mut buf = Zeroizing::new(Vec::with_capacity(bin.len()));
    match reader.read_to_end(&mut buf) {
        Ok(_) => Opened::Plain(buf),
        Err(_) => Opened::Error("the payload does not check out"),
    }
}

/// A post-quantum file key read from a key file. `Debug` shows the recipient only.
pub struct FileKey {
    identity: Identity,
    /// The key line as it was read.
    line: Zeroizing<String>,
    recipient: OnceLock<String>,
}

impl FileKey {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The recipient line ("public key"). Worked out by the age crate the first time it is
    /// asked for: a read never needs it, and what gets encrypted to is then never a product
    /// of this program's own arithmetic.
    #[deny(let_underscore_drop)]
    pub fn recipient(&self) -> &str {
        self.recipient.get_or_init(|| {
            let _timing = timing::Guard::enter();
            let id: age::pq::Identity = self.line.parse().expect("the key line was read before");
            id.to_public().to_string()
        })
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileKey").field("recipient", &self.recipient()).finish_non_exhaustive()
    }
}

/// Makes a new post-quantum file key. Returns the key file text in the standard age format
/// (created and public key comments, then the key) and its recipient line.
#[deny(let_underscore_drop)]
pub fn generate_key() -> (Zeroizing<String>, String) {
    let _timing = timing::Guard::enter();
    let id = age::pq::Identity::generate();
    let recipient = id.to_public().to_string();
    let secret = id.to_string();
    let created = utc_stamp(
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64),
    );
    let head = format!("# created: {created}\n# public key: {recipient}\n");
    let mut text = Zeroizing::new(String::with_capacity(head.len() + secret.expose_secret().len() + 1));
    text.push_str(&head);
    text.push_str(secret.expose_secret());
    text.push('\n');
    (text, recipient)
}

/// The lines of a key file that are neither comments nor blank, with their 1-based line
/// numbers, read as stock age reads a key file (checked against age 1.3.2 and 1.4.0):
/// a line ends at `\n`, one `\r` before it is dropped, and a line that is empty or starts
/// with `#` is skipped, whatever bytes the comment holds. Nothing is trimmed: a space
/// before or after a key, a line of spaces and a byte-order mark are lines that hold no key.
/// No timing guard here: the iterator is lazy, so a guard would end before any line is
/// read; `parse_key_file` reads it under its own.
pub fn key_file_lines(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    all_key_file_lines(text).filter(|(_, line)| !line.is_empty() && !line.starts_with(b"#"))
}

/// The comment lines of a key file (those that start with `#`), with their 1-based line
/// numbers, split exactly as `key_file_lines` splits: the two together see every line
/// that is not blank, numbered the same way. A key file format that keeps facts in its
/// comments (the chip key's `# access control:` line) reads them here.
pub fn key_file_comments(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    all_key_file_lines(text).filter(|(_, line)| line.starts_with(b"#"))
}

/// The one line splitter both of the above use: a line ends at `\n` and one `\r` before it
/// is dropped.
fn all_key_file_lines(text: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    text.split(|&b| b == b'\n').enumerate().map(|(i, raw)| (i + 1, raw.strip_suffix(b"\r").unwrap_or(raw)))
}

/// Reads a key file that holds one post-quantum file key (comments and blank lines
/// allowed, see `key_file_lines`). Errors name the line, never its content.
#[deny(let_underscore_drop)]
pub fn parse_key_file(text: &[u8]) -> Result<FileKey, String> {
    let _timing = timing::Guard::enter();
    let mut found = None;
    for (n, line) in key_file_lines(text) {
        if found.is_some() {
            return Err(format!("line {n}: a second key; a key file holds one post-quantum file key"));
        }
        // A key is printable ASCII from its first byte to its last: any other byte in the
        // line (a space, a tab, a second `\r`) makes it no key, whatever the parser allows.
        let key = std::str::from_utf8(line)
            .ok()
            .filter(|l| l.starts_with("AGE-SECRET-KEY-PQ-1") && l.bytes().all(|b| b.is_ascii_graphic()))
            .ok_or_else(|| format!("line {n}: not a post-quantum file key"))?;
        let seed = key_seed(key).ok_or_else(|| format!("line {n}: a damaged post-quantum file key"))?;
        found = Some((seed, Zeroizing::new(key.to_owned())));
    }
    let (seed, line) = found.ok_or("no key in the key file")?;
    Ok(FileKey { identity: Identity::from_seed(&seed), line, recipient: OnceLock::new() })
}

/// The 32 secret bytes of a key line, decoded and checked as the age crate does it
/// (`age::pq::Identity`'s parser): upper case only, and the checksum has to match.
fn key_seed(line: &str) -> Option<Zeroizing<[u8; 32]>> {
    age_core::primitives::bech32_decode(
        line,
        |_| (),
        |hrp| (hrp.as_str() == "AGE-SECRET-KEY-PQ-").then_some(()).ok_or(()),
        |_, bytes| {
            let mut seed = Zeroizing::new([0u8; 32]);
            if bytes.len() != seed.len() {
                return Err(());
            }
            for (to, from) in seed.iter_mut().zip(bytes) {
                *to = from;
            }
            Ok(seed)
        },
    )
    .ok()
}

/// The scrypt work factor of a recovery file (D15), fixed: what stock age writes by
/// default, so a file locked here and one locked by `age -p` cost the same to open.
pub const RECOVERY_WORK_FACTOR: u8 = 18;

/// The largest work factor `unlock_recovery` accepts: stock Go age's own default ceiling.
/// Each step doubles the time and the memory of one try (22 is about 4 GiB), and the
/// number is read from the file, so a crafted file with a larger one would burn minutes
/// or run out of memory before the passphrase is even checked.
pub const RECOVERY_MAX_WORK_FACTOR: u8 = 22;

/// The largest recovery file `unlock_recovery` reads. One passphrase entry and one key
/// file (about 2 KB) fit many times over.
pub const MAX_RECOVERY_FILE: usize = 64 * 1024;

const SCRYPT_TYPE: &str = "scrypt";

/// Locks a key file with a passphrase: one binary age file whose only entry is a
/// passphrase entry at work factor 18 (D15), the kind of file `age -p` makes. The key text
/// must read as one post-quantum file key, so a file `unlock_recovery` refuses is never
/// made.
pub fn lock_recovery(key_text: &[u8], passphrase: &str) -> Result<Vec<u8>, String> {
    lock_at(key_text, passphrase, RECOVERY_WORK_FACTOR)
}

/// `lock_recovery` with the work factor as an argument, so the unit tests can lock at a
/// small one: a debug build takes many seconds for one scrypt at 18. One test locks
/// through `lock_recovery` and reads 18 back from the header.
#[deny(let_underscore_drop)]
fn lock_at(key_text: &[u8], passphrase: &str, log_n: u8) -> Result<Vec<u8>, String> {
    let _timing = timing::Guard::enter();
    if passphrase.is_empty() {
        return Err("an empty passphrase".into());
    }
    parse_key_file(key_text).map_err(|why| format!("the key text is refused: {why}"))?;
    // `to_owned` allocates exactly the length, so the conversion to the boxed secret moves
    // the bytes without a copy left behind; the secret is zeroized on drop.
    let mut r = age::scrypt::Recipient::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    r.set_work_factor(log_n);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient))
        .map_err(|e| format!("lock: {e}"))?;
    let mut out = Vec::with_capacity(key_text.len() + 256);
    let mut w = enc.wrap_output(&mut out).map_err(|e| format!("lock: {e}"))?;
    w.write_all(key_text).map_err(|e| format!("lock: {e}"))?;
    w.finish().map_err(|e| format!("lock: {e}"))?;
    // What unlock will check, on what was actually written.
    let h = inspect_binary(&out)?;
    if h.types != [SCRYPT_TYPE] || out.len() > MAX_RECOVERY_FILE {
        return Err("age wrote a file that is not one passphrase entry".into());
    }
    Ok(out)
}

/// What `unlock_recovery` found. `Debug` shows the recipient only, never the key.
pub enum Unlocked {
    /// The passphrase opened the file, and it holds one post-quantum file key.
    Key { text: Zeroizing<Vec<u8>>, key: FileKey },
    /// The passphrase does not open the file. A passphrase entry whose body was damaged
    /// fails the same check (the format cannot tell the two apart), so it lands here too;
    /// a damaged MAC or payload does not.
    WrongPassphrase,
    /// It opened and holds one classic key: a recovery file made by fastsecrets 0.x.
    Classic,
    /// A file this tool does not unlock (too large, armored, not exactly one passphrase
    /// entry, a work factor over the bound, or content that is not one post-quantum file
    /// key). Checked before any passphrase work, except the content. One line.
    Refused(String),
    /// Not a readable age file, or a header, MAC or payload that does not check out. One
    /// fixed reason of our own, never the age crate's text.
    Damaged(&'static str),
}

impl fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unlocked::Key { key, .. } => write!(f, "Key({})", key.recipient()),
            Unlocked::WrongPassphrase => f.write_str("WrongPassphrase"),
            Unlocked::Classic => f.write_str("Classic"),
            Unlocked::Refused(why) => write!(f, "Refused({why:?})"),
            Unlocked::Damaged(why) => write!(f, "Damaged({why:?})"),
        }
    }
}

/// Unlocks a recovery file (binary, as `lock_recovery` and `age -p` write it) with a
/// passphrase, and reads what it holds with the key file parser.
#[deny(let_underscore_drop)]
pub fn unlock_recovery(file: &[u8], passphrase: &str) -> Unlocked {
    let _timing = timing::Guard::enter();
    if file.len() > MAX_RECOVERY_FILE {
        return Unlocked::Refused(format!("{} bytes, over the {MAX_RECOVERY_FILE}-byte limit of a recovery file", file.len()));
    }
    if armor::is_armored(file) {
        return Unlocked::Refused("an armored age file, and a recovery file is binary".into());
    }
    let h = match inspect_binary(file) {
        Ok(h) => h,
        Err(e) => return Unlocked::Damaged(e),
    };
    if h.types != [SCRYPT_TYPE] {
        return Unlocked::Refused(if h.types.iter().any(|t| t == SCRYPT_TYPE) {
            format!("{} entries, and a recovery file has one passphrase entry", h.types.len())
        } else {
            "not a passphrase file".into()
        });
    }
    // Read here, before age sees the file, so a crafted number never reaches scrypt. The
    // age crate's own bound below is the second check.
    match scrypt_work_factor(file) {
        Some(n) if n <= RECOVERY_MAX_WORK_FACTOR => {}
        Some(n) => {
            return Unlocked::Refused(format!("work factor {n}, over the limit of {RECOVERY_MAX_WORK_FACTOR}"));
        }
        None => return Unlocked::Damaged("damaged passphrase entry"),
    }
    let mut id = age::scrypt::Identity::new(age::secrecy::SecretString::from(passphrase.to_owned()));
    id.set_max_work_factor(RECOVERY_MAX_WORK_FACTOR);
    let opened = age::Decryptor::new_buffered(file).and_then(|d| d.decrypt(std::iter::once(&id as &dyn age::Identity)));
    let mut reader = match opened {
        Ok(r) => r,
        Err(age::DecryptError::DecryptionFailed) => return Unlocked::WrongPassphrase,
        Err(age::DecryptError::ExcessiveWork { .. }) => {
            return Unlocked::Refused(format!("a work factor over the limit of {RECOVERY_MAX_WORK_FACTOR}"));
        }
        Err(age::DecryptError::InvalidMac) => return Unlocked::Damaged("the header MAC does not check out"),
        Err(age::DecryptError::InvalidHeader) => return Unlocked::Damaged("damaged age header"),
        Err(_) => return Unlocked::Damaged("the age file does not open"),
    };
    // The plain text is shorter than the file, so the buffer never grows (no copy is left
    // behind unzeroized).
    let mut text = Zeroizing::new(Vec::with_capacity(file.len()));
    if reader.read_to_end(&mut text).is_err() {
        return Unlocked::Damaged("the payload does not check out");
    }
    match parse_key_file(&text) {
        Ok(key) => Unlocked::Key { text, key },
        Err(_) if is_classic_key_file(&text) => Unlocked::Classic,
        Err(_) => Unlocked::Refused("it opened, and what it holds is not one post-quantum file key".into()),
    }
}

/// The work factor of the passphrase entry, the first line after the version line
/// (`-> scrypt SALT N`). None when that line has another shape; age then refuses it too.
fn scrypt_work_factor(bin: &[u8]) -> Option<u8> {
    let rest = bin.strip_prefix(VERSION_LINE)?;
    let line = &rest[..rest.iter().position(|&b| b == b'\n')?];
    let mut parts = line.strip_prefix(b"-> scrypt ")?.split(|&b| b == b' ');
    let (_salt, n) = (parts.next()?, parts.next()?);
    if parts.next().is_some() || n.is_empty() || n.len() > 3 || !n.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // At most three digits, so this fits; anything over 255 is over the bound anyway.
    let n: u16 = std::str::from_utf8(n).ok()?.parse().ok()?;
    Some(n.min(255) as u8)
}

/// One classic key (`AGE-SECRET-KEY-1...`) and nothing else, read as `key_file_lines`
/// reads: the content of a 0.x recovery file.
fn is_classic_key_file(text: &[u8]) -> bool {
    let mut lines = key_file_lines(text);
    let first = lines.next();
    lines.next().is_none()
        && first.is_some_and(|(_, l)| l.starts_with(b"AGE-SECRET-KEY-1") && l.iter().all(u8::is_ascii_graphic))
}

/// `date -u +%Y-%m-%dT%H:%M:%SZ` for a Unix time (a copy of the reader's `util::utc_stamp`).
fn utc_stamp(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, (secs % 3600) / 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes of the first entry in a binary file's header.
    fn first_entry_bytes(bin: &[u8]) -> usize {
        let start = VERSION_LINE.len();
        let rest = &bin[start..];
        let next = rest[3..].windows(4).position(|w| w == b"\n-> " || w == b"\n---").unwrap() + 3 + 1;
        next
    }

    /// The plan's numbers (2.6): 1,557 bytes per file key, 1,611 per chip key.
    #[test]
    fn entry_sizes_measured() {
        let (_, file) = generate_key();
        let chip = format!("{}\n", CHIP_EXAMPLE.trim());
        for (i, (text, kind)) in [(file + "\n", "file key"), (chip, "chip key")].iter().enumerate() {
            let r = parse_recipients(text.as_bytes()).unwrap();
            let ct = encrypt(b"x", &r).unwrap();
            let n = first_entry_bytes(&ct);
            println!("one {kind} entry adds {n} bytes to a header");
            assert_eq!(n, ENTRY_BYTES[i], "{kind}");
            let h = inspect(&ct).unwrap();
            assert_eq!(h.types[0], ALLOWED_TYPES[i]);
            assert!(h.len <= r.header_bytes());
        }
    }

    /// Plan 5.8 item 2: a type added to `ALLOWED_TYPES` alone is not enough. Its entry size
    /// goes in `ENTRY_BYTES` too (and, in the code, the `Recipient` enum and
    /// `parse_recipients`): one size per allowed type.
    #[test]
    fn one_entry_size_per_allowed_type() {
        assert_eq!(ENTRY_BYTES.len(), ALLOWED_TYPES.len());
    }

    /// The filler bound holds for many real filler entries.
    #[test]
    fn filler_bound() {
        let mut most = 0;
        for _ in 0..20_000 {
            let g = age_core::format::grease_the_joint();
            let line = 3 + g.tag.len() + g.args.iter().map(|a| 1 + a.len()).sum::<usize>() + 1;
            let b64 = (g.body.len() * 4).div_ceil(3);
            let body = b64 + b64 / 64 + 1;
            most = most.max(line + body);
        }
        println!("largest filler entry seen: {most} bytes, bound {MAX_FILLER_BYTES}");
        assert!(most <= MAX_FILLER_BYTES);
    }

    /// Each function that handles a secret key or plain text takes the timing guard. The
    /// count exists in test builds, so this holds on a machine without the mode too.
    #[test]
    fn secret_functions_take_the_timing_guard() {
        let n = timing::entered();
        let (text, recipient) = generate_key();
        assert_eq!(timing::entered(), n + 1, "generate_key");
        let n = timing::entered();
        let key = parse_key_file(text.as_bytes()).unwrap();
        assert_eq!(timing::entered(), n + 1, "parse_key_file");
        let r = parse_recipients(recipient.as_bytes()).unwrap();
        let n = timing::entered();
        let ct = encrypt(b"x", &r).unwrap();
        assert_eq!(timing::entered(), n + 1, "encrypt");
        let n = timing::entered();
        assert!(matches!(decrypt(&ct, &[key.identity() as &dyn age::Identity]), Opened::Plain(_)));
        assert_eq!(timing::entered(), n + 1, "decrypt");
    }

    /// A passphrase file made with the age crate directly, at a small work factor, for
    /// contents and shapes `lock_recovery` itself never makes.
    fn lock_raw(plain: &[u8], passphrase: &str, log_n: u8) -> Vec<u8> {
        let mut r = age::scrypt::Recipient::new(age::secrecy::SecretString::from(passphrase.to_owned()));
        r.set_work_factor(log_n);
        let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
        let mut out = Vec::new();
        let mut w = enc.wrap_output(&mut out).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap();
        out
    }

    /// The `-> scrypt SALT N` line of a file, as text (no secret: the salt is public).
    fn scrypt_line(bin: &[u8]) -> String {
        let rest = &bin[VERSION_LINE.len()..];
        String::from_utf8(rest[..rest.iter().position(|&b| b == b'\n').unwrap()].to_vec()).unwrap()
    }

    /// The file with its work factor argument replaced. The MAC no longer matches, which
    /// does not matter: the bound is checked before the MAC.
    fn with_work_factor(bin: &[u8], n: &str) -> Vec<u8> {
        let line = scrypt_line(bin);
        let (head, _) = line.rsplit_once(' ').unwrap();
        let mut out = VERSION_LINE.to_vec();
        out.extend_from_slice(format!("{head} {n}").as_bytes());
        out.extend_from_slice(&bin[VERSION_LINE.len() + line.len()..]);
        out
    }

    /// Small work factor for every test but the one that checks the fixed one: a debug
    /// build takes many seconds for one scrypt at 18.
    const QUICK: u8 = 10;

    /// D15: the public function writes work factor 18, and one passphrase entry only, and
    /// the file opens with that passphrase to exactly the key text that went in.
    #[test]
    fn recovery_lock_writes_work_factor_18_and_unlocks() {
        let (text, recipient) = generate_key();
        let file = lock_recovery(text.as_bytes(), "AB2C-DEFG").unwrap();
        let line = scrypt_line(&file);
        assert!(line.starts_with("-> scrypt ") && line.ends_with(" 18"), "{line}");
        assert_eq!(inspect(&file).unwrap().types, ["scrypt"]);
        match unlock_recovery(&file, "AB2C-DEFG") {
            Unlocked::Key { text: got, key } => {
                assert!(got.as_slice() == text.as_bytes(), "the unlocked text is not the key text that was locked");
                assert_eq!(key.recipient(), recipient);
            }
            other => panic!("{other:?}"),
        }
    }

    /// The passphrase is used exactly as given: no case folding, no trimming (stock age
    /// does none). A wrong one is its own result, not "damaged".
    #[test]
    fn recovery_wrong_passphrase_is_its_own_result() {
        let (text, _) = generate_key();
        let file = lock_at(text.as_bytes(), "ABCD-EFGH", QUICK).unwrap();
        for wrong in ["abcd-efgh", "ABCD-EFGH ", " ABCD-EFGH", "ABCD-EFGH\n", "ABCDEFGH", ""] {
            assert!(matches!(unlock_recovery(&file, wrong), Unlocked::WrongPassphrase), "{wrong:?}");
        }
        assert!(matches!(unlock_recovery(&file, "ABCD-EFGH"), Unlocked::Key { .. }));
    }

    /// A work factor above 22 is refused before scrypt runs (a crafted 23 would take
    /// about twice the memory and time of 22). 22 itself is never run here: 4 GiB.
    #[test]
    fn recovery_work_factor_over_the_bound_is_refused() {
        let (text, _) = generate_key();
        let file = lock_at(text.as_bytes(), "pass", QUICK).unwrap();
        for n in ["23", "40", "63", "255", "999"] {
            let t0 = std::time::Instant::now();
            match unlock_recovery(&with_work_factor(&file, n), "pass") {
                Unlocked::Refused(why) => assert!(why.contains("over the limit of 22"), "{n}: {why}"),
                other => panic!("{n}: {other:?}"),
            }
            assert!(t0.elapsed() < std::time::Duration::from_secs(1), "{n}: scrypt ran");
        }
        // Not a number, a leading sign, four digits: no work factor at all.
        for n in ["x", "-1", "1000", ""] {
            assert!(matches!(unlock_recovery(&with_work_factor(&file, n), "pass"), Unlocked::Damaged(_)), "{n:?}");
        }
        // Under the bound, another number derives another key from the right passphrase,
        // so the entry fails as a wrong passphrase does (the format cannot tell them apart).
        assert!(matches!(unlock_recovery(&with_work_factor(&file, "11"), "pass"), Unlocked::WrongPassphrase));
    }

    /// Exactly one entry, and a passphrase one: a second entry of any kind, or a file to a
    /// key, is refused before the passphrase is tried.
    #[test]
    fn recovery_refuses_any_other_shape() {
        let (text, recipient) = generate_key();
        let file = lock_at(text.as_bytes(), "pass", QUICK).unwrap();
        let mac = file.windows(4).position(|w| w == b"\n---").unwrap() + 1;
        for extra in [&b"-> mlkem768x25519 AAAA\nAAAA\n"[..], b"-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10\nAAAA\n", b"-> x-grease\n\n"] {
            let mut two = file[..mac].to_vec();
            two.extend_from_slice(extra);
            two.extend_from_slice(&file[mac..]);
            match unlock_recovery(&two, "pass") {
                Unlocked::Refused(why) => assert!(why.contains("2 entries"), "{why}"),
                other => panic!("{other:?}"),
            }
        }
        let to_key = encrypt(text.as_bytes(), &parse_recipients(recipient.as_bytes()).unwrap()).unwrap();
        match unlock_recovery(&to_key, "pass") {
            Unlocked::Refused(why) => assert_eq!(why, "not a passphrase file"),
            other => panic!("{other:?}"),
        }
    }

    /// A 0.x recovery file (a classic key inside) is named as such; any other content
    /// that is not one post-quantum file key is refused.
    #[test]
    fn recovery_content_must_be_one_post_quantum_file_key() {
        let classic = include_bytes!("../../tests/fixtures/x25519-test.identity");
        assert!(matches!(unlock_recovery(&lock_raw(classic, "pass", QUICK), "pass"), Unlocked::Classic));
        let (a, _) = generate_key();
        let (b, _) = generate_key();
        let two = [a.as_bytes(), b.as_bytes()].concat();
        let mixed = [a.as_bytes(), &classic[..]].concat();
        for (what, plain) in
            [("two keys", &two[..]), ("a key and a classic key", &mixed[..]), ("text", &b"hello\n"[..]), ("empty", &b""[..])]
        {
            match unlock_recovery(&lock_raw(plain, "pass", QUICK), "pass") {
                Unlocked::Refused(why) => assert!(why.contains("not one post-quantum file key"), "{what}: {why}"),
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    /// Size, armor and damage: each a result of its own, none a wrong passphrase.
    #[test]
    fn recovery_refuses_large_armored_and_damaged_files() {
        let (text, _) = generate_key();
        let file = lock_at(text.as_bytes(), "pass", QUICK).unwrap();
        let mut big = file.clone();
        big.resize(MAX_RECOVERY_FILE + 1, b'A');
        match unlock_recovery(&big, "pass") {
            Unlocked::Refused(why) => assert!(why.contains("over the 65536-byte limit"), "{why}"),
            other => panic!("{other:?}"),
        }
        let armored = format!(
            "-----BEGIN AGE ENCRYPTED FILE-----\n{}\n-----END AGE ENCRYPTED FILE-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &file)
        );
        assert!(matches!(unlock_recovery(armored.as_bytes(), "pass"), Unlocked::Refused(_)));
        // The fourth base64 character of the MAC, swapped for another valid one, so the
        // header still parses and only the MAC is wrong.
        let mac = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 5 + 3;
        let mut bad_mac = file.clone();
        bad_mac[mac] = if bad_mac[mac] == b'A' { b'B' } else { b'A' };
        let mut bad_payload = file.clone();
        *bad_payload.last_mut().unwrap() ^= 1;
        let cut = &file[..file.len() - 20];
        for (what, f, want) in [
            ("MAC", &bad_mac[..], "the header MAC does not check out"),
            ("payload", &bad_payload[..], "the payload does not check out"),
            ("cut", cut, "the payload does not check out"),
            ("not age", &b"hello\n"[..], "not an age file"),
            ("no header end", &file[..VERSION_LINE.len() + 20], "the age header has no end"),
        ] {
            match unlock_recovery(f, "pass") {
                Unlocked::Damaged(why) => assert_eq!(why, want, "{what}"),
                other => panic!("{what}: {other:?}"),
            }
        }
    }

    /// `lock_recovery` makes no file `unlock_recovery` would refuse.
    #[test]
    fn recovery_lock_refuses_what_unlock_would() {
        let classic = include_bytes!("../../tests/fixtures/x25519-test.identity");
        let (a, _) = generate_key();
        let (b, _) = generate_key();
        let two = [a.as_bytes(), b.as_bytes()].concat();
        for (what, text, pass) in [
            ("classic", &classic[..], "p"),
            ("two keys", &two[..], "p"),
            ("text", &b"hello"[..], "p"),
            ("empty passphrase", a.as_bytes(), ""),
        ] {
            assert!(lock_at(text, pass, QUICK).is_err(), "{what}");
        }
    }

    #[test]
    fn recovery_functions_take_the_timing_guard() {
        let (text, _) = generate_key();
        let n = timing::entered();
        let file = lock_at(text.as_bytes(), "pass", QUICK).unwrap();
        assert!(timing::entered() > n, "lock");
        let n = timing::entered();
        assert!(matches!(unlock_recovery(&file, "pass"), Unlocked::Key { .. }));
        assert!(timing::entered() > n, "unlock");
    }

    /// recovery.pub: exactly one post-quantum file-key recipient, comments and blank lines
    /// allowed, as in a recipients file.
    #[test]
    fn recovery_pub_is_one_file_key_recipient() {
        let (_, mine) = generate_key();
        let (_, other) = generate_key();
        let got = parse_recovery_pub(format!("# recovery\n\n  {mine}\r\n").as_bytes()).unwrap();
        assert_eq!(got, mine);
        let chip = CHIP_EXAMPLE.trim();
        for (what, text) in [
            ("two", format!("{mine}\n{other}\n")),
            ("chip", format!("{chip}\n")),
            ("none", "# nothing\n".to_string()),
            ("classic", "age1zw72hzzehxq9\n".to_string()),
        ] {
            assert!(parse_recovery_pub(text.as_bytes()).is_err(), "{what}");
        }
        let list = parse_recipients(format!("{other}\n# recovery\n{mine}\n").as_bytes()).unwrap();
        assert!(list.contains(&got));
        assert!(!parse_recipients(format!("{other}\n").as_bytes()).unwrap().contains(&got));
    }

    /// The count with one more file key is the count of the list that holds it, so the
    /// check before the key exists gives the answer the write would give: 41 file keys fit
    /// under the limit and 42 do not.
    #[test]
    fn one_more_file_key_counts_as_the_longer_list() {
        let keys: Vec<String> = (0..42).map(|_| generate_key().1).collect();
        let list = |n: usize| parse_recipients(keys[..n].join("\n").as_bytes()).unwrap();
        for n in [1, 2, 40, 41] {
            assert_eq!(list(n).header_bytes_with_one_more_file_key(), list(n + 1).header_bytes(), "{n}");
        }
        assert!(list(40).header_bytes_with_one_more_file_key() <= MAX_HEADER);
        assert!(list(41).header_bytes_with_one_more_file_key() > MAX_HEADER);
        assert!(encrypt(b"x", &list(41)).is_ok());
        assert!(encrypt(b"x", &list(42)).is_err());
    }

    /// `canonical` gives each recipient once, in list order, a chip key included, each in
    /// the form `contains` finds.
    #[test]
    fn canonical_lists_each_recipient_in_order() {
        let (_, a) = generate_key();
        let (_, b) = generate_key();
        let chip = CHIP_EXAMPLE.trim();
        let list = parse_recipients(format!("# a\n{a}\n\n  # chip\n{chip}\n{b}").as_bytes()).unwrap();
        let got: Vec<String> = list.canonical().collect();
        assert_eq!(got, [a, chip.to_string(), b]);
        assert!(got.iter().all(|r| list.contains(r)));
    }

    /// Today an upper-case recipient line is refused, file key and chip key alike: the
    /// age crate compares the bech32 prefix with its case kept. A refused line fails
    /// closed, so this pins the behavior rather than calling it wrong.
    #[test]
    fn an_upper_case_recipient_is_refused() {
        let (_, file) = generate_key();
        for line in [file.to_ascii_uppercase(), CHIP_EXAMPLE.trim().to_ascii_uppercase()] {
            let Err(e) = parse_recipients(format!("{line}\n").as_bytes()) else { panic!("an upper-case line was taken") };
            assert!(e.starts_with("line 1: not a valid post-quantum recipient: "), "{e}");
        }
    }

    #[test]
    fn utc_format() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(1_764_633_600), "2025-12-02T00:00:00Z");
    }

    /// The chip recipient of the age crate's own tests (public test data, no chip key).
    const CHIP_EXAMPLE: &str = include_str!("../../crates/core/tests/chip-example.recipient");
}
