#![allow(dead_code)]
//! Shared by the chip read tests (chip_testkeys.rs, set B: test keys; chip_real.rs, set C:
//! the real chip). A prefix in a temp dir holds a copy of the built binary and, in its own
//! version folder, the helper (or a decoy). Keys are made by the helper and held in memory:
//! every wrapped blob stays in this process and in pipes to its children (the key reaches
//! the binary as `FASTSECRETS_KEY=/dev/stdin`), never in a file, a log or the terminal.
//! Failure messages never print a blob, a key file or a value.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

pub mod served;

/// How many keys the helper made in this test process (reported for the chip, set C).
pub static KEYS_MADE: AtomicUsize = AtomicUsize::new(0);

/// The helper named by `var`. Missing: the test fails, never skips.
pub fn helper_from(var: &str) -> PathBuf {
    let p = std::env::var_os(var).unwrap_or_else(|| panic!("{var} is not set: these tests need the built helper (see test-commands)"));
    let p = PathBuf::from(p);
    assert!(p.is_file(), "{var}: no file at {}", p.display());
    p
}

/// One request to `helper`, run directly with an empty environment. The answer.
pub fn ask(helper: &Path, req: &[u8]) -> (i32, Zeroizing<Vec<u8>>) {
    let mut c = Command::new(helper).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(req).unwrap();
    let mut out = Zeroizing::new(Vec::new());
    c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    let st = c.wait().unwrap();
    (st.code().unwrap_or(-1), out)
}

/// A key the helper made: the two wrapped blobs and the two public halves.
pub struct Made {
    pub p256_blob: Zeroizing<Vec<u8>>,
    pub mlkem_blob: Zeroizing<Vec<u8>>,
    pub p256_public: Vec<u8>,
    pub mlkem_public: Vec<u8>,
}

impl Made {
    /// The key file, as `chipkey::render` writes it (in memory only).
    pub fn key_file(&self) -> Zeroizing<String> {
        fastsecrets::chipkey::render(&self.p256_blob, &self.mlkem_blob, &self.mlkem_public, &self.p256_public, 1_764_633_600).unwrap().0
    }
    pub fn recipient(&self) -> String {
        fastsecrets::chipkey::render(&self.p256_blob, &self.mlkem_blob, &self.mlkem_public, &self.p256_public, 0).unwrap().1
    }
    /// This key with another key's ML-KEM blob, or another key's P-256 blob: the public
    /// lines stay this key's.
    pub fn with_mlkem_of(&self, other: &Made) -> Zeroizing<String> {
        fastsecrets::chipkey::render(&self.p256_blob, &other.mlkem_blob, &self.mlkem_public, &self.p256_public, 0).unwrap().0
    }
    pub fn with_p256_of(&self, other: &Made) -> Zeroizing<String> {
        fastsecrets::chipkey::render(&other.p256_blob, &self.mlkem_blob, &self.mlkem_public, &self.p256_public, 0).unwrap().0
    }
}

pub fn make_key(helper: &Path, build: u8) -> Made {
    let (rc, a) = ask(helper, b"FSC1\x02");
    assert_eq!(rc, 0, "make a key: the helper failed");
    KEYS_MADE.fetch_add(1, Ordering::SeqCst);
    parse_made(&a, build)
}

/// An answer in the helper's kind 2 layout (the helper's, or the prompt key maker's).
pub fn parse_made(a: &[u8], build: u8) -> Made {
    assert!(a.len() > 6 && &a[..4] == b"FSC1" && a[4] == build && a[5] == 2, "make a key: not the expected answer");
    let b = &a[6..];
    let n = usize::from(u16::from_be_bytes([b[0], b[1]]));
    let p256_blob = Zeroizing::new(b[2..2 + n].to_vec());
    let m = usize::from(u16::from_be_bytes([b[2 + n], b[3 + n]]));
    let mlkem_blob = Zeroizing::new(b[4 + n..4 + n + m].to_vec());
    let rest = &b[4 + n + m..];
    assert_eq!(rest.len(), 65 + 1184, "make a key: the public halves");
    Made { p256_blob, mlkem_blob, p256_public: rest[..65].to_vec(), mlkem_public: rest[65..].to_vec() }
}

/// Files written with the age crate to post-quantum chip recipients (one entry each).
pub fn encrypt_to(recipients: &[&str], plain: &[u8], armor: bool) -> Vec<u8> {
    let rs: Vec<age::tagpq::Recipient> = recipients.iter().map(|r| r.parse().unwrap()).collect();
    let enc = age::Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    if armor {
        let a = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor).unwrap();
        let mut w = enc.wrap_output(a).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap().finish().unwrap();
    } else {
        let mut w = enc.wrap_output(&mut out).unwrap();
        w.write_all(plain).unwrap();
        w.finish().unwrap();
    }
    out
}

/// What sits at `<version folder>/_fastsecrets-chip`.
#[derive(Clone, Copy)]
pub enum Helper<'a> {
    /// The real helper, behind a wrapper that logs each start.
    Good(&'a Path),
    /// Logs, then exits 1.
    ExitsWithError,
    /// Logs, then answers too few bytes.
    Short,
    /// Logs, then answers 32 wrong bytes per entry with the key's real ML-KEM public half,
    /// for `count` entries.
    WrongSecrets { mlkem_public: &'a [u8], count: usize },
    /// Logs its pid, then never answers.
    Hangs,
}

pub struct ChipBox {
    pub root: PathBuf,
    /// Set B only: each `run` turns the binary's trace on, takes the trace's lines out of the
    /// standard error it returns and prints them, which the test shows only when it fails.
    /// A rare "no age identity at /dev/stdin" (seen in two of these tests: a `stat` of
    /// /dev/stdin that failed with EBADF under load; the reader now looks at the open file)
    /// would then carry how the key path's look failed. Off for set C and the CI key test,
    /// which run the binary as shipped.
    pub trace: bool,
    /// Served tests only (`served.rs`): a short folder made by `mkdtemp` under /tmp, and the
    /// state folder in it. A socket path in the temp folder of the tests is too long for
    /// `sun_path`. Its helpers are killed and the folder removed on drop.
    pub served: Option<(PathBuf, PathBuf)>,
}

impl ChipBox {
    pub fn new(tag: &str) -> ChipBox {
        let mut rnd = [0u8; 8];
        fastsecrets::util::random_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("fastsecrets-chip.{tag}.{}", fastsecrets::util::hex(&rnd)));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("home/.fastsecrets/store/store")).unwrap();
        // The store's format file, as init writes it (plan D9).
        std::fs::write(root.join("home/.fastsecrets/store/format"), "1\n").unwrap();
        std::fs::create_dir_all(root.join("libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"))).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_fastsecrets"), root.join("bin/fastsecrets")).unwrap();
        let b = ChipBox { root, trace: false, served: None };
        b.write_off_marker();
        b
    }
    /// The off marker `chip-helper off` makes, in the state folder (made 0700 if missing):
    /// a box starts no helper that stays running unless the test means it to (`served.rs`
    /// `turn_on`). `new` and `reset` write it.
    pub fn write_off_marker(&self) {
        std::os::unix::fs::DirBuilderExt::mode(std::fs::DirBuilder::new().recursive(true), 0o700).create(self.state()).unwrap();
        std::fs::write(self.state().join("chip-helper.off"), b"").unwrap();
    }
    pub fn libexec(&self) -> PathBuf {
        self.root.join("libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"))
    }
    pub fn helper_path(&self) -> PathBuf {
        self.libexec().join("_fastsecrets-chip")
    }
    pub fn store(&self) -> PathBuf {
        self.root.join("home/.fastsecrets/store/store")
    }
    pub fn state(&self) -> PathBuf {
        match &self.served {
            Some((_, state)) => state.clone(),
            None => self.root.join("state"),
        }
    }
    pub fn log(&self) -> PathBuf {
        self.root.join("starts.log")
    }
    pub fn pidfile(&self) -> PathBuf {
        self.root.join("helper.pid")
    }
    pub fn index(&self) -> PathBuf {
        self.state().join("fast-index")
    }
    /// Helper starts so far.
    pub fn starts(&self) -> usize {
        std::fs::read_to_string(self.log()).unwrap_or_default().lines().count()
    }
    pub fn clear_starts(&self) {
        let _ = std::fs::remove_file(self.log());
    }

    /// Puts `h` at the helper's path. Scripts use absolute paths and builtins only: the
    /// helper's environment holds no PATH.
    pub fn install(&self, h: Helper) {
        let log = self.log();
        let head = format!("#!/bin/bash\necho start >> '{}'\n", log.display());
        let body = match h {
            Helper::Good(real) => {
                let copy = self.root.join("real-helper");
                std::fs::copy(real, &copy).unwrap();
                format!("exec '{}'\n", copy.display())
            }
            Helper::ExitsWithError => "exit 1\n".into(),
            Helper::Short => format!("/bin/cat '{}'\n", self.answer_file(b"FSC1\x02\x04short").display()),
            Helper::WrongSecrets { mlkem_public, count } => {
                let mut a = b"FSC1".to_vec();
                a.push(expected_build());
                a.push(4);
                a.extend_from_slice(mlkem_public);
                let mut wrong = vec![0u8; 32 * count];
                fastsecrets::util::random_bytes(&mut wrong);
                a.extend_from_slice(&wrong);
                // Reads the request first, as the real helper does.
                format!("/bin/cat > /dev/null\n/bin/cat '{}'\n", self.answer_file(&a).display())
            }
            Helper::Hangs => format!("echo $$ > '{}'\nexec /bin/sleep 60\n", self.pidfile().display()),
        };
        let p = self.helper_path();
        let _ = std::fs::remove_file(&p);
        std::fs::write(&p, head + &body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn answer_file(&self, a: &[u8]) -> PathBuf {
        let p = self.root.join("answer.bin");
        std::fs::write(&p, a).unwrap();
        p
    }

    /// Empties the store and the state, so each check starts from nothing but the off
    /// marker.
    pub fn reset(&self) {
        for e in std::fs::read_dir(self.store()).unwrap() {
            std::fs::remove_file(e.unwrap().path()).unwrap();
        }
        let _ = std::fs::remove_dir_all(self.state());
        self.write_off_marker();
        self.clear_starts();
    }

    pub fn scope(&self, name: &str, bytes: &[u8]) {
        std::fs::write(self.store().join(name), bytes).unwrap();
    }

    /// `fastsecrets ARGS...` with the key file text on standard input (FASTSECRETS_KEY is
    /// /dev/stdin), a cleared environment, and a time it took.
    pub fn run(&self, args: &[&str], key: &str) -> (Output, Duration) {
        let mut c = self.command(&self.root.join("bin/fastsecrets"));
        c.args(args);
        if self.trace {
            c.env("FASTSECRETS_TRACE", "1");
        }
        let mut c = c.spawn().unwrap();
        let t0 = Instant::now();
        let mut w = c.stdin.take().unwrap();
        let input = Zeroizing::new(key.as_bytes().to_vec());
        let feeder = std::thread::spawn(move || {
            let _ = w.write_all(&input);
        });
        let mut o = c.wait_with_output().unwrap();
        feeder.join().unwrap();
        if self.trace {
            // Line by line, not a tail: `run` writes its trace before it starts the command.
            // What is returned is byte for byte the standard error of a run without it.
            let (mut kept, mut trace) = (Vec::new(), String::new());
            for line in o.stderr.split_inclusive(|&b| b == b'\n') {
                if line.starts_with(b"trace: ") {
                    trace.push_str(&s(line));
                } else {
                    kept.extend_from_slice(line);
                }
            }
            o.stderr = kept;
            // Phase names and times only; the key went in on standard input.
            println!("fastsecrets {args:?}: its trace\n{trace}");
        }
        (o, t0.elapsed())
    }

    /// `program` with the environment `run` gives the binary (the key file on standard
    /// input), standard input, output and error piped.
    pub fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("HOME", self.root.join("home"))
            .env("FASTSECRETS_DIR", self.root.join("home/.fastsecrets/store"))
            .env("FASTSECRETS_KEY", "/dev/stdin")
            .env("FASTSECRETS_STATE_DIR", self.state())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// `fastsecrets ARGS...` with the key file at `key` (a path: `key new` writes it), a
    /// cleared environment, and a time it took. Nothing of a key file is ever in the output
    /// (checked here).
    pub fn run_at(&self, args: &[&str], key: &Path) -> (Output, Duration) {
        let t0 = Instant::now();
        let o = Command::new(self.root.join("bin/fastsecrets"))
            .args(args)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("FASTSECRETS_DIR", self.root.join("home/.fastsecrets/store"))
            .env("FASTSECRETS_KEY", key)
            .env("FASTSECRETS_STATE_DIR", self.state())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        for b in [&o.stdout, &o.stderr] {
            let t = s(b);
            assert!(!t.contains("SECRET-KEY") && !t.contains("AGE-PLUGIN-"), "key text in the output of {args:?}");
        }
        (o, t0.elapsed())
    }
}

/// `key new` with a helper that makes keys at the helper's path (the test-keys helper in
/// set B; the chip's own, on GitHub's machine only, in chip_keynew_ci.rs), end to end: a
/// chip key at `key_path` that W4b's parser reads, made after the self-test, then `key`
/// shows it and `get` reads a store file with it. Counts the keys it asked the helper to
/// make in `KEYS_MADE`. The key file is left for the caller to remove.
pub fn key_new_chip_end_to_end(b: &ChipBox, key_path: &Path) {
    b.reset();
    let (o, _) = b.run_at(&["key", "new"], key_path);
    // The second start is the "make a key" request (the first is the question).
    KEYS_MADE.fetch_add(usize::from(b.starts() >= 2), Ordering::SeqCst);
    let err = s(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "key new: {err}");
    assert!(!err.contains("making a key file instead"), "the helper said no: {err}");
    assert_eq!(b.starts(), 3, "key new: the question, the key, the self-test: {err}");
    let recipient = s(&o.stdout).trim_end().to_string();
    assert!(recipient.starts_with("age1tagpq1") && s(&o.stdout) == format!("{recipient}\n"), "key new: a chip recipient on stdout");
    for want in [
        format!("fastsecrets key new: created a Secure Enclave key at {}; the file is a handle only this Mac's chip can use", key_path.display()),
        // The box holds the off marker (`reset`): key new says fast chip reads are off.
        "fastsecrets key new: fast chip reads are off on this Mac (fastsecrets chip-helper on turns them on)".into(),
        "fastsecrets key new: left in Time Machine backups: the file opens nothing on another Mac".into(),
        "fastsecrets key new: recipients/<scope>.txt and run: fastsecrets edit --reencrypt <scope>".into(),
        "fastsecrets key new: make the recovery key next: fastsecrets recovery init".into(),
    ] {
        assert!(err.lines().any(|l| l == want), "key new: wanted {want:?} in: {err}");
    }
    // What was written is what W4b's parser reads: a chip key, mode 600, the same recipient.
    let mode = std::fs::metadata(key_path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600, "the key file's mode");
    let text = Zeroizing::new(std::fs::read(key_path).unwrap());
    assert!(fastsecrets::chipkey::is_pq_chip_file(&text), "the written file is not a post-quantum chip key");
    match fastsecrets::keyfile::parse(&text) {
        Ok(k) => assert!(k.chip().is_some() && k.recipient() == recipient, "the written file reads as another key"),
        Err(why) => panic!("the written file is refused: {why}"),
    }
    // `key` shows it with no helper start.
    b.clear_starts();
    let (o, _) = b.run_at(&["key"], key_path);
    assert_eq!(o.status.code(), Some(0), "key: {}", s(&o.stderr));
    assert_eq!(s(&o.stdout), format!("{recipient}\n"), "key: the recipient");
    assert!(s(&o.stderr).contains("Secure Enclave key"), "key: {}", s(&o.stderr));
    assert_eq!(b.starts(), 0, "key: no helper start");
    // One read with it.
    b.scope("a.env.age", &encrypt_to(&[&recipient], PLAIN, false));
    let (o, _) = b.run_at(&["get", "CHIP_DUMMY"], key_path);
    assert_eq!(o.status.code(), Some(0), "get: {}", s(&o.stderr));
    assert!(o.stdout == b"made-up-value-1", "get: other bytes");
    assert_eq!(b.starts(), 1, "get: one helper start");
}

impl Drop for ChipBox {
    fn drop(&mut self) {
        // The backstop when a test panics: every helper the box started, served box or not,
        // is killed (only a process whose command line still holds this box's run folder),
        // then the folder goes; a helper missed here exits within 10 seconds of losing its
        // socket.
        served::kill_for(&self.state().join("run"));
        if let Some((tmp, _)) = &self.served {
            let _ = std::fs::remove_dir_all(tmp);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn expected_build() -> u8 {
    if cfg!(feature = "insecure-test-keys-never-ship") {
        2
    } else {
        1
    }
}

pub fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// True when no process has `pid`.
pub fn gone(pid: i32) -> bool {
    // SAFETY: signal 0 only checks.
    unsafe { libc::kill(pid, 0) != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) }
}

/// The plain text of the store files in these tests.
pub const PLAIN: &[u8] = b"CHIP_DUMMY=made-up-value-1\nOTHER_DUMMY=made-up-value-2\n";

/// The round trip, warm and cold: get (cold, writes the index on a Mac), get (warm), get
/// of two names, run, _decrypt. Every read starts the helper exactly once.
pub fn round_trip(b: &ChipBox, key: &str, file: &[u8]) {
    b.reset();
    b.scope("a.env.age", file);
    let _ = std::fs::remove_file(b.index());
    for what in ["cold", "warm"] {
        b.clear_starts();
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], key);
        assert_eq!(o.status.code(), Some(0), "get {what}: {}", s(&o.stderr));
        assert!(o.stdout == b"made-up-value-1", "get {what}: other bytes");
        assert_eq!(b.starts(), 1, "get {what}: one helper start");
        assert!(b.index().exists(), "get {what}: the index is written");
    }
    b.clear_starts();
    let (o, _) = b.run(&["get", "CHIP_DUMMY", "OTHER_DUMMY"], key);
    assert_eq!(o.status.code(), Some(0), "get two: {}", s(&o.stderr));
    assert!(o.stdout == b"CHIP_DUMMY=made-up-value-1\nOTHER_DUMMY=made-up-value-2\n", "get two: other bytes");
    assert_eq!(b.starts(), 1);
    b.clear_starts();
    let (o, _) = b.run(&["run", "CHIP_DUMMY", "--", "/usr/bin/printenv", "CHIP_DUMMY"], key);
    assert_eq!(o.status.code(), Some(0), "run: {}", s(&o.stderr));
    assert!(o.stdout == b"made-up-value-1\n", "run: other bytes");
    assert_eq!(b.starts(), 1, "run: one helper start");
    b.clear_starts();
    let f = b.store().join("a.env.age");
    let (o, _) = b.run(&["_decrypt", f.to_str().unwrap()], key);
    assert_eq!(o.status.code(), Some(0), "_decrypt: {}", s(&o.stderr));
    assert!(o.stdout == PLAIN, "_decrypt: other bytes");
    assert_eq!(b.starts(), 1, "_decrypt: one helper start");
    let (o, _) = b.run(&["_pubkey"], key);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(b.starts(), 1, "_pubkey starts no helper");
}

/// The four failing helpers of T19, on the cold path and the warm one: exit 1 inside the
/// time limit, the fixed line, nothing on stdout, no command run, no index written, no
/// process left, the right number of starts; then the good helper reads again, cold.
pub fn failing_helpers(b: &ChipBox, good: &Path, made: &Made) {
    b.reset();
    let key = made.key_file();
    let file = encrypt_to(&[&made.recipient()], PLAIN, false);
    let marker = b.root.join("command-ran");
    let rows: Vec<(&str, Helper, &str, usize)> = vec![
        ("exits with an error", Helper::ExitsWithError, "the chip helper exited with an error", 2),
        ("answers short", Helper::Short, "the chip helper gave a malformed answer", 2),
        ("32 wrong bytes", Helper::WrongSecrets { mlkem_public: &made.mlkem_public, count: 1 }, "an entry for this key did not open", 2),
        ("never answers", Helper::Hangs, "the chip helper did not answer within 5 seconds", 1),
    ];
    for (what, h, reason, starts) in rows {
        for warm in [false, true] {
            b.scope("a.env.age", &file);
            let _ = std::fs::remove_file(b.index());
            if warm {
                b.install(Helper::Good(good));
                let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
                assert_eq!(o.status.code(), Some(0), "{what}: the good read before");
                assert!(b.index().exists(), "{what}: an index from the good read");
            }
            let index_before = std::fs::read(b.index()).ok();
            b.install(h);
            b.clear_starts();
            let _ = std::fs::remove_file(b.pidfile());
            for args in [
                vec!["get", "CHIP_DUMMY"],
                vec!["get", "CHIP_DUMMY", "OTHER_DUMMY"],
                vec!["run", "CHIP_DUMMY", "--", "/usr/bin/touch", marker.to_str().unwrap()],
            ] {
                b.clear_starts();
                let (o, took) = b.run(&args, &key);
                let err = s(&o.stderr);
                let w = if warm { "warm" } else { "cold" };
                assert_eq!(o.status.code(), Some(1), "{what} {w} {args:?}: {err}");
                assert!(o.stdout.is_empty(), "{what} {w}: nothing on stdout");
                assert!(took < Duration::from_secs(7), "{what} {w}: took {took:?}");
                let names = args.iter().take_while(|a| **a != "--").skip(1).count();
                assert_eq!(err.lines().count(), names, "{what} {w}: one line per name: {err}");
                for line in err.lines() {
                    assert!(line.contains("not read: the chip key read stopped at scope a: "), "{what} {w}: {line}");
                    assert!(line.contains(reason), "{what} {w}: {line}");
                    assert!(line.contains(&format!("(helper: {})", b.helper_path().display())), "{what} {w}: {line}");
                }
                assert!(!marker.exists(), "{what} {w}: run started its command");
                assert_eq!(std::fs::read(b.index()).ok(), index_before, "{what} {w}: the index changed");
                assert_eq!(b.starts(), starts, "{what} {w}: helper starts");
                if let Ok(pid) = std::fs::read_to_string(b.pidfile()) {
                    assert!(gone(pid.trim().parse().unwrap()), "{what} {w}: the helper was left running");
                }
            }
            let f = b.store().join("a.env.age");
            b.clear_starts();
            let (o, _) = b.run(&["_decrypt", f.to_str().unwrap()], &key);
            assert_eq!(o.status.code(), Some(1), "{what}: _decrypt exits 1, never 3: {}", s(&o.stderr));
            assert!(o.stdout.is_empty() && s(&o.stderr).contains(reason), "{what}: _decrypt: {}", s(&o.stderr));
            assert_eq!(b.starts(), starts, "{what}: _decrypt helper starts");
        }
        // The good helper again: a cold read (no index was written), and it works.
        let _ = std::fs::remove_file(b.index());
        b.install(Helper::Good(good));
        b.clear_starts();
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
        assert_eq!(o.status.code(), Some(0), "{what}: the read after: {}", s(&o.stderr));
        assert_eq!(b.starts(), 1);
    }
}

/// The public-half check: a key file whose ML-KEM blob, or whose P-256 blob, belongs to
/// another key ends with the "disagree" line, one start, no retry.
pub fn public_halves_disagree(b: &ChipBox, good: &Path, made: &Made, other: &Made) {
    b.reset();
    b.install(Helper::Good(good));
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    for (what, key) in [("ML-KEM blob of another key", made.with_mlkem_of(other)), ("P-256 blob of another key", made.with_p256_of(other))] {
        let _ = std::fs::remove_file(b.index());
        b.clear_starts();
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
        assert_eq!(o.status.code(), Some(1), "{what}");
        assert!(s(&o.stderr).contains("the key file and the chip disagree"), "{what}: {}", s(&o.stderr));
        // At most one start, no second try. A P-256 mismatch is found right after the
        // start, and the helper is killed then, often before its wrapper logged the start
        // (the unit test chipread::tests counts this case exactly).
        assert!(b.starts() <= 1, "{what}: {} starts", b.starts());
        assert!(!b.index().exists(), "{what}: an index was written");
    }
}

/// Plan 5.3 rule 2: a store with one refused file and good ones starts no helper, on the
/// cold path and with an index in place (T3 for a chip key).
pub fn refused_file_starts_no_helper(b: &ChipBox, good: &Path, made: &Made) {
    b.reset();
    let key = made.key_file();
    b.install(Helper::Good(good));
    for n in ["a", "b", "c"] {
        b.scope(&format!("{n}.env.age"), &encrypt_to(&[&made.recipient()], format!("{}_DUMMY=x\n", n.to_uppercase()).as_bytes(), false));
    }
    let _ = std::fs::remove_file(b.index());
    let (o, _) = b.run(&["get", "A_DUMMY"], &key);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(b.index().exists());
    // The classic file: from the committed fixtures (stock age, test keys only).
    let classic = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/x25519-go-age-1.4.0.age")).unwrap();
    b.scope("z.env.age", &classic);
    for path in ["cold", "warm"] {
        if path == "cold" {
            let _ = std::fs::remove_file(b.index());
        }
        b.clear_starts();
        let (o, _) = b.run(&["get", "A_DUMMY"], &key);
        assert_eq!(o.status.code(), Some(1), "{path}");
        assert!(s(&o.stderr).contains("not read: scope z: "), "{path}: {}", s(&o.stderr));
        assert_eq!(b.starts(), 0, "{path}: the helper was started");
    }
    std::fs::remove_file(b.store().join("z.env.age")).unwrap();
}

/// One helper start for a file with 4 entries that carry this Mac's tag, of which only
/// the last opens; and the fifth-entry rule (the real entry after four others is not
/// tried). The first entries are made not to open by changing their bodies, and the
/// header MAC is made again with the file key (found with the helper and the p256 crate).
pub fn four_entries_one_start(b: &ChipBox, good: &Path, made: &Made, p256_scalar: Option<&[u8; 32]>) {
    b.reset();
    let key = made.key_file();
    b.install(Helper::Good(good));
    let r = made.recipient();
    for (n, opens_at) in [(4usize, 3usize), (5, 4)] {
        let rs: Vec<&str> = std::iter::repeat_n(r.as_str(), n).collect();
        let file = encrypt_to(&rs, PLAIN, false);
        let fixed = break_all_but(&file, opens_at, good, made, p256_scalar);
        b.scope("a.env.age", &fixed);
        let _ = std::fs::remove_file(b.index());
        b.clear_starts();
        let (o, _) = b.run(&["get", "CHIP_DUMMY"], &key);
        if n == 4 {
            assert_eq!(o.status.code(), Some(0), "4 entries, the last opens: {}", s(&o.stderr));
            assert_eq!(b.starts(), 1, "4 entries: one start");
        } else {
            assert_eq!(o.status.code(), Some(1), "the fifth entry is not tried");
            assert!(s(&o.stderr).contains("an entry for this key did not open"), "{}", s(&o.stderr));
            assert_eq!(b.starts(), 2, "the fifth-entry case: two starts of four entries");
        }
    }
}

/// `file` with the bodies of every entry but `keep` changed, and its MAC made again under
/// the real file key. The P-256 secret comes from the p256 crate with a software key's
/// scalar, or from the chip (`se_macos`) when there is none.
fn break_all_but(file: &[u8], keep: usize, helper: &Path, made: &Made, scalar: Option<&[u8; 32]>) -> Vec<u8> {
    use base64::Engine;
    use hkdf::hmac::{Hmac, Mac};
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD;
    let mac_at = file.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
    let end = mac_at + file[mac_at..].iter().position(|&c| c == b'\n').unwrap();
    let text = std::str::from_utf8(&file[..mac_at]).unwrap();
    let mut lines: Vec<String> = text.lines().map(str::to_string).collect();
    // Entry i: its stanza line index and its body (one line: 32 bytes).
    let entries: Vec<usize> = lines.iter().enumerate().filter(|(_, l)| l.starts_with("-> mlkem768p256tagv2 ")).map(|(i, _)| i).collect();
    let line = &lines[entries[0]];
    let share = b64.decode(line.split(' ').nth(3).unwrap()).unwrap();
    // The file key from the first entry: the helper's ML-KEM secret, the P-256 secret.
    let mut req = b"FSC1\x04".to_vec();
    req.extend_from_slice(&(made.mlkem_blob.len() as u16).to_be_bytes());
    req.extend_from_slice(&made.mlkem_blob);
    req.push(1);
    req.extend_from_slice(&share[..1088]);
    let (rc, a) = ask(helper, &req);
    assert_eq!(rc, 0);
    let ss_pq: [u8; 32] = a[6 + 1184..].try_into().unwrap();
    let point: [u8; 65] = share[1088..].try_into().unwrap();
    let ss_t: zeroize::Zeroizing<[u8; 32]> = match scalar {
        Some(scalar) => {
            use p256::elliptic_curve::sec1::ToSec1Point;
            let peer = p256::PublicKey::from_sec1_bytes(&point).unwrap();
            let sk = p256::SecretKey::from_slice(scalar).unwrap();
            let shared = (peer.to_projective() * *sk.to_nonzero_scalar()).to_affine().to_sec1_point(false);
            zeroize::Zeroizing::new(shared.x().unwrap().as_slice().try_into().unwrap())
        }
        None => {
            use fastsecrets::p256tag::Ecdh;
            fastsecrets::se_macos::SeKey::load(&made.p256_blob).unwrap().ecdh(&point).unwrap()
        }
    };
    let ours: [u8; 65] = made.p256_public[..].try_into().unwrap();
    let joined = fastsecrets::chip::join(&ss_pq, &ss_t, &point, &ours);
    let body = b64.decode(&lines[entries[0] + 1]).unwrap();
    let fk = fastsecrets::chip::open_entry(&joined, &body).expect("the first entry opens");
    for (i, &at) in entries.iter().enumerate() {
        if i != keep {
            let mut body = b64.decode(&lines[at + 1]).unwrap();
            body[0] ^= 1;
            lines[at + 1] = b64.encode(&body);
        }
    }
    let mut header = lines.join("\n");
    header.push_str("\n---");
    let mut mk = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, &fk[..]).expand(b"header", &mut mk).unwrap();
    let mut m = <Hmac<sha2::Sha256> as hkdf::hmac::KeyInit>::new_from_slice(&mk).unwrap();
    m.update(header.as_bytes());
    let mac = b64.encode(m.finalize().into_bytes());
    let mut out = header.into_bytes();
    out.push(b' ');
    out.extend_from_slice(mac.as_bytes());
    out.extend_from_slice(&file[end..]);
    out
}
