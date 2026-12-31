//! Store layout and plaintext rules, byte for byte as `libexec/fastsecrets/fastsecrets-get` `_from_store`.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use zeroize::Zeroizing;

/// NAME: non-empty, bytes in [A-Za-z0-9_], first byte not a digit.
pub fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name[0].is_ascii_digit()
        && name.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// SCOPE (B8): one or more of a-z, 0-9, `_` and `-`, not starting with `-`, and not a
/// Windows device name (con, prn, aux, nul, com0-com9, lpt0-lpt9). Capitals are refused: on
/// a file system that ignores case, `Prod` and `prod` would be one file, and a store checked
/// out there would lose a scope. A leading `-` is refused because a scope name is passed to
/// commands as an argument (`rekey` runs `edit --reencrypt NAME`), where `--help` would be
/// read as a flag. `_scope_name_ok` in `_fastsecrets-lib` is the same rule;
/// tests/scope_names.rs runs one table through both.
pub fn scope_name_ok(name: &[u8]) -> bool {
    let device = matches!(name, b"con" | b"prn" | b"aux" | b"nul")
        || matches!(name, [b'c', b'o', b'm', d] | [b'l', b'p', b't', d] if d.is_ascii_digit());
    !name.is_empty()
        && name[0] != b'-'
        && !device
        && name.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The rule above in words, as every refusal of a name prints it (bash prints the same).
pub const NOT_A_SCOPE_NAME: &str =
    "not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name)";

/// Scope files: entries of `dir` whose name ends in `.env.age` and does not start with `.`,
/// byte-sorted (bash glob order in the C locale). Directories match too, as with the glob;
/// they then fail to read and count as unreadable.
pub fn list_scopes(store_dir: &Path) -> io::Result<Vec<OsString>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(store_dir)? {
        let name = entry?.file_name();
        let b = name.as_bytes();
        if b.ends_with(b".env.age") && !b.starts_with(b".") {
            out.push(name);
        }
    }
    out.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    Ok(out)
}

/// The scope's display name, as bash prints it: `basename "$f" .env.age`, with every byte
/// outside printable ASCII as `?` (`util::printable_name`; a scope name that passes the
/// rule has none).
pub fn scope_label(file: &OsString) -> String {
    let b = file.as_bytes();
    crate::util::printable_name(b.strip_suffix(b".env.age").unwrap_or(b))
}

/// Bash reads the plaintext through command substitution, which drops every NUL byte
/// before awk sees any line. Doing the same to the whole plaintext (not only the value)
/// keeps matching, expiry and value identical to the oracle.
pub fn strip_nul(buf: &mut Vec<u8>) {
    if buf.contains(&0) {
        buf.retain(|&b| b != 0);
    }
}

/// The first `b` in `hay`: the C library's search, which looks at many bytes at a time.
fn find_byte(b: u8, hay: &[u8]) -> Option<usize> {
    // SAFETY: reads at most `hay.len()` bytes from the start of `hay`. The answer is null or
    // points into `hay`.
    let p = unsafe { libc::memchr(hay.as_ptr().cast(), b.into(), hay.len()) };
    (!p.is_null()).then(|| p as usize - hay.as_ptr() as usize)
}

/// `plain` split at every newline, the same pieces as `split` gives.
fn lines(plain: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(plain);
    std::iter::from_fn(move || {
        let r = rest?;
        match find_byte(b'\n', r) {
            Some(n) => {
                rest = Some(&r[n + 1..]);
                Some(&r[..n])
            }
            None => rest.take(),
        }
    })
}

/// Value of the FIRST line that starts with `NAME=`: the rest of that line (`\r` kept).
pub fn find_value<'a>(plain: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    lines(plain).find_map(|l| {
        if l.len() > name.len() && l.starts_with(name) && l[name.len()] == b'=' {
            Some(&l[name.len() + 1..])
        } else {
            None
        }
    })
}

/// awk default field splitting: runs of space or tab, leading ones ignored.
fn fields(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    line.split(|&b| b == b' ' || b == b'\t').filter(|f| !f.is_empty())
}

/// What a scope says about NAME besides its value, from ONE pass over its lines.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Meta {
    /// Expiry: the FIRST line with `$1 == "#@expires"` and `$2 == NAME` decides.
    /// Some(t) only when its `$3` is all digits and fits in i64 (bash's `[ -ge ]` fails as
    /// false on overflow, so a huge value never expires). A non-numeric `$3` means no
    /// expiry, even if a later matching line is numeric.
    pub expires: Option<i64>,
    /// Run-only: any line with `$1 == "#@runonly"` and `$2 == NAME` (awk fields, as for
    /// expiry; extra fields ignored). In an AI agent's shell the value is then handed only
    /// to `run`, never printed (a guardrail, never a security boundary).
    pub run_only: bool,
}

/// Expiry and run-only flag for NAME, in the one scan the expiry check always did.
pub fn find_meta(plain: &[u8], name: &[u8]) -> Meta {
    let mut m = Meta::default();
    let mut expiry_seen = false;
    for l in lines(plain) {
        // Both tags start with `#`, after spaces or tabs at most.
        if !matches!(l.first(), Some(b'#' | b' ' | b'\t')) {
            continue;
        }
        let mut f = fields(l);
        let tag = f.next();
        if tag != Some(b"#@expires".as_slice()) && tag != Some(b"#@runonly".as_slice()) {
            continue;
        }
        if f.next() != Some(name) {
            continue;
        }
        if tag == Some(b"#@runonly".as_slice()) {
            m.run_only = true;
        } else if !expiry_seen {
            expiry_seen = true;
            m.expires = f
                .next()
                .filter(|t| t.iter().all(u8::is_ascii_digit))
                .and_then(|t| std::str::from_utf8(t).ok()?.parse::<i64>().ok());
        }
    }
    m
}

/// The de-duplicated set of valid NAMEs that have a `NAME=` line (empty values included).
/// For a valid NAME (which has no `=`), "a line starts with NAME=" is the same as "the
/// bytes before the line's first `=` are NAME".
pub fn names_in(plain: &[u8]) -> BTreeSet<Vec<u8>> {
    let mut set = BTreeSet::new();
    for l in lines(plain) {
        if let Some(eq) = l.iter().position(|&b| b == b'=') {
            let n = &l[..eq];
            if valid_name(n) {
                set.insert(n.to_vec());
            }
        }
    }
    set
}

/// What a lookup of one NAME across the readable scopes concluded.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The value (NUL bytes already gone), never empty, and whether the scope marks it
    /// run-only. Zeroized on drop.
    Found(Zeroizing<Vec<u8>>, bool),
    Missing { readable: usize },
    Duplicate(Vec<String>),
    Empty,
    Expired(i64),
}

/// Resolves NAME across `readable` (label, plaintext) pairs in scope order, with the
/// oracle's precedence: duplicate, then empty/missing, then expiry.
pub fn resolve(name: &[u8], readable: &[(&str, &[u8])], now: i64) -> Answer {
    let mut hits: Vec<(&str, &[u8], &[u8])> = Vec::new();
    for &(label, plain) in readable {
        if let Some(v) = find_value(plain, name) {
            hits.push((label, v, plain));
        }
    }
    match hits.len() {
        0 => Answer::Missing { readable: readable.len() },
        1 => {
            let (_, v, plain) = hits[0];
            if v.is_empty() {
                return Answer::Empty;
            }
            let meta = find_meta(plain, name);
            if let Some(t) = meta.expires {
                if now >= t {
                    return Answer::Expired(t);
                }
            }
            Answer::Found(Zeroizing::new(v.to_vec()), meta.run_only)
        }
        _ => Answer::Duplicate(hits.iter().map(|h| h.0.to_string()).collect()),
    }
}

// ---- the store's format file (plan D9) ------------------------------------------------

/// What the store's `format` file says. [`format`] is the one place that decides it: the
/// hand-off, the native reads, `recovery` and `_store` all ask it, and bash never decides
/// it itself.
#[derive(Debug, PartialEq, Eq)]
pub enum Format {
    /// `format` is a regular file holding exactly `1\n`.
    Fine,
    /// The store path does not exist, or is a folder with nothing in it.
    NoStore,
    /// A folder with entries (`.git` alone counts) and no `format` file.
    NoFormat,
    /// `format` holds other bytes, is empty or too long, is not a regular file, or cannot be
    /// opened or read; or the folder cannot be listed.
    Unreadable,
    /// The store path is a file, a link that leads nowhere, or below a file.
    NotAFolder,
}

/// What `open_regular` refuses: a link, a FIFO, a socket or a device.
#[derive(Debug)]
pub struct NotRegular;

impl std::fmt::Display for NotRegular {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("not a regular file")
    }
}

impl std::error::Error for NotRegular {}

/// A store file, recipients list or `recovery.pub`, opened as `format` is: O_RDONLY,
/// O_NONBLOCK (a FIFO never blocks the open), O_NOFOLLOW (a link at its last component is
/// refused, never followed), O_NOCTTY and O_CLOEXEC; then the open descriptor's fstat, and a
/// regular file only. A link, FIFO, socket or device is `NotRegular`; a folder is EISDIR, as
/// `std::fs::read` says it. Every other error as it is. O_NONBLOCK changes nothing for the
/// read of a regular file.
pub fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| if e.raw_os_error() == Some(libc::ELOOP) { io::Error::other(NotRegular) } else { e })?;
    let kind = f.metadata()?.file_type();
    if kind.is_dir() {
        return Err(io::Error::from_raw_os_error(libc::EISDIR));
    }
    if !kind.is_file() {
        return Err(io::Error::other(NotRegular));
    }
    Ok(f)
}

/// `open_regular`, then the whole file. No size limit.
pub fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = open_regular(path)?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    Ok(buf)
}

/// An error of these reads for a line: "not a regular file" for what `open_regular`
/// refuses, else the error's kind, as the lines have always given it.
pub fn why(e: &io::Error) -> String {
    match e.get_ref().and_then(|i| i.downcast_ref::<NotRegular>()) {
        Some(n) => n.to_string(),
        None => e.kind().to_string(),
    }
}

/// The longest `format` this version reads; a longer one is refused after 17 bytes.
const FORMAT_MAX: usize = 16;

/// The store's state, for one open on the read path: `<dir>/format` opened once
/// (non-blocking, never following a link at its last component), its fstat, and a read of at
/// most 17 bytes. The folder is listed only when `format` is missing, to tell "no store yet"
/// from "no format file".
pub fn format(dir: &Path) -> Format {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_NOCTTY)
        .open(dir.join("format"));
    let mut f = match opened {
        Ok(f) => f,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => return missing(dir),
        Err(_) => return Format::Unreadable,
    };
    if !f.metadata().is_ok_and(|m| m.is_file()) {
        return Format::Unreadable;
    }
    let mut buf = [0u8; FORMAT_MAX + 1];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Format::Unreadable,
        }
    }
    if &buf[..n] == b"1\n" {
        Format::Fine
    } else {
        Format::Unreadable
    }
}

/// `format` is not there: no store yet, a folder without one, or no folder at all.
fn missing(dir: &Path) -> Format {
    match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => match std::fs::read_dir(dir).map(|mut d| d.next()) {
            Ok(None) => Format::NoStore,
            Ok(Some(Ok(_))) => Format::NoFormat,
            Ok(Some(Err(_))) | Err(_) => Format::Unreadable,
        },
        Ok(_) => Format::NotAFolder,
        // Nothing there, or a link that leads nowhere.
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if std::fs::symlink_metadata(dir).is_ok() {
                Format::NotAFolder
            } else {
                Format::NoStore
            }
        }
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => Format::NotAFolder,
        Err(_) => Format::Unreadable,
    }
}

/// The line for a store that is not fine, with the path as given and its control bytes as
/// `?`. None for a fine store.
pub fn format_line(dir: &Path, state: &Format) -> Option<String> {
    let d = String::from_utf8_lossy(&crate::util::sanitize(dir.as_os_str().as_bytes())).into_owned();
    Some(match state {
        Format::Fine => return None,
        Format::NoStore => format!("fastsecrets: no store at {d}; run: fastsecrets init"),
        Format::NoFormat => format!(
            "fastsecrets: {d} has no format file, so fastsecrets 1.0 does not read it \
             (a new store: run fastsecrets init; a cloned store: restore format with git)"
        ),
        Format::Unreadable => {
            format!("fastsecrets: {d}/format is not one this version reads (a newer fastsecrets made it, or it is damaged)")
        }
        Format::NotAFolder => format!("fastsecrets: {d} is not a folder"),
    })
}

/// The one line about a 0.x store (plan 5.6), after the "no store" line.
const OLD_STORE_NOTICE: &str = "fastsecrets: a 0.x store is at ~/.config/fastsecrets; 1.0.0 does not read it. \
See https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md";

/// The check's lines on standard error for a store that is not fine: its line, then, when
/// there is no store yet and `$HOME/.config/fastsecrets` is a folder, the 0.x notice. Only
/// whether that folder exists is looked at: nothing in it is read, listed or opened.
pub fn report(dir: &Path, state: &Format) {
    use std::io::Write;
    let Some(line) = format_line(dir, state) else { return };
    // Each line in one write, so a terminal never shows part of one.
    let say = |l: &str| {
        let _ = std::io::stderr().write_all(format!("{l}\n").as_bytes());
    };
    say(&line);
    if *state == Format::NoStore {
        let old = crate::util::env_nonempty("HOME").map(|h| Path::new(&h).join(".config/fastsecrets"));
        if old.is_some_and(|p| std::fs::metadata(p).is_ok_and(|m| m.is_dir())) {
            say(OLD_STORE_NOTICE);
        }
    }
}

/// The check before a command reads or writes anything (plan D9, 5.3 item 1): true for a
/// fine store; otherwise its lines (`report`) and false, and the command exits 1.
pub fn check(dir: &Path) -> bool {
    let state = format(dir);
    report(dir, &state);
    state == Format::Fine
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every row of plan D9's table, through the one function that decides it.
    /// `lines` gives the pieces `split` gives, the empty ones included.
    #[test]
    fn lines_splits_at_every_newline() {
        for text in ["", "\n", "\n\n", "a", "a\n", "\na", "a\nbc\n\nd", "a\r\nb\0c\n"] {
            let want: Vec<&[u8]> = text.as_bytes().split(|&b| b == b'\n').collect();
            assert_eq!(lines(text.as_bytes()).collect::<Vec<_>>(), want, "{text:?}");
        }
    }

    /// The first-byte test in `find_meta` keeps the tags awk would see behind blanks, and
    /// no others.
    #[test]
    fn a_tag_may_follow_blanks_only() {
        let run_only = |text: &str| find_meta(text.as_bytes(), b"A").run_only;
        assert!(run_only("A=1\n#@runonly A\n") && run_only("A=1\n \t #@runonly\tA") && run_only("#@runonly A x"));
        assert!(!run_only("A=1\nx #@runonly A\n") && !run_only("\r#@runonly A") && !run_only("#@runonly B"));
    }

    #[test]
    fn format_states() {
        use std::os::unix::fs::PermissionsExt;
        let t = crate::testutil::TempDir::new("format");
        let d = |n: &str| t.path().join(n);
        let store = |n: &str, bytes: Option<&[u8]>| {
            std::fs::create_dir_all(d(n)).unwrap();
            if let Some(b) = bytes {
                std::fs::write(d(n).join("format"), b).unwrap();
            }
            d(n)
        };
        assert_eq!(format(&store("fine", Some(b"1\n"))), Format::Fine);
        assert_eq!(format(&d("nothing-there")), Format::NoStore);
        assert_eq!(format(&d("nothing-there/below")), Format::NoStore);
        assert_eq!(format(&store("empty", None)), Format::NoStore);
        std::fs::create_dir(store("git-only", None).join(".git")).unwrap();
        assert_eq!(format(&d("git-only")), Format::NoFormat);
        std::fs::create_dir(store("files", None).join("store")).unwrap();
        assert_eq!(format(&d("files")), Format::NoFormat);
        for (n, b) in [
            ("two", &b"2\n"[..]),
            ("empty-file", b""),
            ("no-newline", b"1"),
            ("crlf", b"1\r\n"),
            ("twice", b"1\n1\n"),
            ("long", &[b'1'; 17]),
            ("longer", &[b'1'; 4096]),
        ] {
            assert_eq!(format(&store(n, Some(b))), Format::Unreadable, "{n}");
        }
        // Not a regular file: a link (even to a good one), a folder, a FIFO.
        std::os::unix::fs::symlink(d("fine/format"), store("link", None).join("format")).unwrap();
        assert_eq!(format(&d("link")), Format::Unreadable);
        std::fs::create_dir(store("folder", None).join("format")).unwrap();
        assert_eq!(format(&d("folder")), Format::Unreadable);
        let fifo = std::ffi::CString::new(store("fifo", None).join("format").as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(format(&d("fifo")), Format::Unreadable);
        // The store path: a file, a link that leads nowhere, below a file; a link to a good
        // store is that store.
        std::fs::write(d("a-file"), "x").unwrap();
        assert_eq!(format(&d("a-file")), Format::NotAFolder);
        assert_eq!(format(&d("a-file/below")), Format::NotAFolder);
        std::os::unix::fs::symlink(d("gone"), d("dangling")).unwrap();
        assert_eq!(format(&d("dangling")), Format::NotAFolder);
        std::os::unix::fs::symlink(d("fine"), d("to-fine")).unwrap();
        assert_eq!(format(&d("to-fine")), Format::Fine);
        // A folder that cannot be listed, with no format in it (root lists anything).
        let locked = store("locked", None);
        std::fs::create_dir(locked.join("store")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o300)).unwrap();
        if std::fs::read_dir(&locked).is_err() {
            assert_eq!(format(&locked), Format::Unreadable);
        }
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The lines: one each, the path's control bytes as `?`, none for a fine store.
        assert_eq!(format_line(&d("fine"), &Format::Fine), None);
        let odd = Path::new("/tmp/a\x1b[31mb");
        assert_eq!(format_line(odd, &Format::NoStore).unwrap(), "fastsecrets: no store at /tmp/a?[31mb; run: fastsecrets init");
        assert_eq!(format_line(odd, &Format::NotAFolder).unwrap(), "fastsecrets: /tmp/a?[31mb is not a folder");
        assert!(format_line(odd, &Format::Unreadable).unwrap().starts_with("fastsecrets: /tmp/a?[31mb/format is not one"));
        assert!(format_line(odd, &Format::NoFormat).unwrap().starts_with("fastsecrets: /tmp/a?[31mb has no format file"));
    }

    #[test]
    fn name_check() {
        for ok in ["A", "_", "a_b9", "FOO_BAR", "_1"] {
            assert!(valid_name(ok.as_bytes()), "{ok}");
        }
        for bad in ["", "1A", "9", "A-B", "A B", "A=B", "Straße", "A\\102", "a.b", "-x"] {
            assert!(!valid_name(bad.as_bytes()), "{bad}");
        }
        assert!(!valid_name(b"A\x00"));
        assert!(!valid_name(b"A\xff"));
    }

    #[test]
    fn first_line_wins_and_bytes_are_kept() {
        let p = b"#comment\nFOOBAR=no\nFOO=a=b c\r\nFOO=second\n";
        assert_eq!(find_value(p, b"FOO"), Some(b"a=b c\r".as_slice()));
        assert_eq!(find_value(p, b"FO"), None);
        assert_eq!(find_value(p, b"FOOBAR"), Some(b"no".as_slice()));
        assert_eq!(find_value(b" FOO=x\n", b"FOO"), None);
        assert_eq!(find_value(b"FOO=\xff\xfe\n", b"FOO"), Some(b"\xff\xfe".as_slice()));
        assert_eq!(find_value(b"FOO=", b"FOO"), Some(b"".as_slice()));
    }

    #[test]
    fn nul_bytes_are_removed_before_matching() {
        let mut p = b"F\x00OO=a\x00b\n".to_vec();
        strip_nul(&mut p);
        assert_eq!(find_value(&p, b"FOO"), Some(b"ab".as_slice()));
    }

    fn find_expiry(plain: &[u8], name: &[u8]) -> Option<i64> {
        find_meta(plain, name).expires
    }

    #[test]
    fn expiry_parsing() {
        assert_eq!(find_expiry(b"#@expires FOO 123\n", b"FOO"), Some(123));
        assert_eq!(find_expiry(b" \t#@expires\tFOO  0042 extra\n", b"FOO"), Some(42));
        // first matching line decides, even if non-numeric
        assert_eq!(find_expiry(b"#@expires FOO soon\n#@expires FOO 5\n", b"FOO"), None);
        // non-matching lines are skipped
        assert_eq!(find_expiry(b"#@expires BAR 1\n#@expires FOO 7\n", b"FOO"), Some(7));
        assert_eq!(find_expiry(b"#@expires FOO\n#@expires FOO 7\n", b"FOO"), None);
        assert_eq!(find_expiry(b"#@expiresX FOO 1\n", b"FOO"), None);
        assert_eq!(find_expiry(b"# @expires FOO 1\n", b"FOO"), None);
        // \r is not a field separator for awk: "5\r" is not all digits
        assert_eq!(find_expiry(b"#@expires FOO 5\r\n", b"FOO"), None);
        // overflow is "no expiry", as bash's [ -ge ] errors out as false
        assert_eq!(find_expiry(b"#@expires FOO 99999999999999999999\n", b"FOO"), None);
    }

    #[test]
    fn run_only_parsing() {
        let ro = |p: &[u8], n: &[u8]| find_meta(p, n).run_only;
        assert!(ro(b"#@runonly FOO\nFOO=1\n", b"FOO"));
        // awk fields: leading blanks, tabs and extra fields are fine; anywhere in the scope
        assert!(ro(b"FOO=1\n \t#@runonly\tFOO extra\n", b"FOO"));
        assert!(!ro(b"#@runonly FOOBAR\n", b"FOO"));
        assert!(!ro(b"#@runonly FOO\n", b"FO"));
        assert!(!ro(b"#@runonlyX FOO\n", b"FOO"));
        assert!(!ro(b"# @runonly FOO\n", b"FOO"));
        assert!(!ro(b"#@runonly\n", b"FOO"));
        // \r is not a field separator for awk: "FOO\r" is not FOO
        assert!(!ro(b"#@runonly FOO\r\n", b"FOO"));
        // the flag never changes how the expiry line is read, in either order
        let m = find_meta(b"#@runonly FOO\n#@expires FOO 7\n#@expires FOO 9\n", b"FOO");
        assert_eq!(m, Meta { expires: Some(7), run_only: true });
        let m = find_meta(b"#@expires FOO soon\n#@runonly FOO\n#@expires FOO 9\n", b"FOO");
        assert_eq!(m, Meta { expires: None, run_only: true });
    }

    #[test]
    fn resolve_precedence() {
        let a: &[u8] = b"FOO=1\nE=\n#@expires X 10\nX=v\n";
        let b: &[u8] = b"FOO=2\nE=\n";
        let r = |n: &[u8], s: &[(&str, &[u8])], now| resolve(n, s, now);
        let both = [("a", a), ("b", b)];
        assert_eq!(r(b"FOO", &both, 0), Answer::Duplicate(vec!["a".into(), "b".into()]));
        // empty-valued duplicates still count as duplicates
        assert_eq!(r(b"E", &both, 0), Answer::Duplicate(vec!["a".into(), "b".into()]));
        let one = [("a", a)];
        assert_eq!(r(b"E", &one, 0), Answer::Empty);
        assert_eq!(r(b"X", &one, 9), Answer::Found(Zeroizing::new(b"v".to_vec()), false));
        assert_eq!(r(b"X", &one, 10), Answer::Expired(10));
        assert_eq!(r(b"NOPE", &one, 0), Answer::Missing { readable: 1 });
        assert_eq!(r(b"NOPE", &[], 0), Answer::Missing { readable: 0 });
        // run-only: found with the flag; expiry still wins over it
        let ro: &[u8] = b"#@runonly R\nR=v\n#@runonly OLD\n#@expires OLD 10\nOLD=x\n";
        let one = [("a", ro)];
        assert_eq!(r(b"R", &one, 0), Answer::Found(Zeroizing::new(b"v".to_vec()), true));
        assert_eq!(r(b"OLD", &one, 10), Answer::Expired(10));
    }

    #[test]
    fn index_names() {
        let s = names_in(b"A=1\nB=\n#C=x\n1D=x\nA=2\n  E=3\nF\n");
        let v: Vec<&[u8]> = s.iter().map(|x| x.as_slice()).collect();
        assert_eq!(v, vec![b"A".as_slice(), b"B"]);
    }

    /// The scope-name rule (B8), row by row. tests/scope_names.rs runs the same names
    /// through the bash function too.
    #[test]
    fn scope_names() {
        for ok in ["a", "all", "mac", "prod-2", "my_scope", "0", "9lives", "_", "_-", "a-", "a-b_c", "com", "com10", "lpt", "conx", "xcon", "nul0"] {
            assert!(scope_name_ok(ok.as_bytes()), "{ok:?} refused");
        }
        for bad in [
            "", "Prod", "CON", "A", "aB", "con", "prn", "aux", "nul", "com0", "com9", "lpt0", "lpt9", "a.b", "a b", "a/b", ".a",
            "é", "a\n", "\0", "-", "-x", "-h", "--help", "--logins", "--reencrypt", "--",
        ] {
            assert!(!scope_name_ok(bad.as_bytes()), "{bad:?} accepted");
        }
        assert!(!scope_name_ok(&[0xff]));
    }

    #[test]
    fn scope_listing() {
        let d = crate::testutil::TempDir::new("scopes");
        for n in ["b.env.age", "a.env.age", ".hidden.env.age", "x.env", "Z.env.age", "c.env.age.bak"] {
            std::fs::write(d.path().join(n), b"").unwrap();
        }
        let got: Vec<String> = list_scopes(d.path())
            .unwrap()
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        // byte order: uppercase sorts before lowercase
        assert_eq!(got, vec!["Z.env.age", "a.env.age", "b.env.age"]);
        assert_eq!(scope_label(&OsString::from("a.env.age")), "a");
    }
}
