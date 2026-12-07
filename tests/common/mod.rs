#![allow(dead_code)]
//! Shared helpers for the integration tests. Everything lives in a temp dir under
//! std::env::temp_dir() ($TMPDIR): HOME, store, key and state dir. Every spawn
//! clears the environment, so the real store, key and state dir are never touched.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub struct Sandbox {
    pub root: PathBuf,
    pub recipient: age::pq::Recipient,
}

impl Sandbox {
    pub fn new(tag: &str) -> Sandbox {
        let base = std::env::temp_dir();
        let mut rnd = [0u8; 8];
        fastsecrets::util::random_bytes(&mut rnd);
        let root = base.join(format!("fastsecrets-it.{tag}.{}", fastsecrets::util::hex(&rnd)));
        std::fs::create_dir_all(root.join("home/.config/fastsecrets/store")).unwrap();
        std::fs::create_dir_all(root.join("home/.config/age")).unwrap();
        // A post-quantum key generated for this test only.
        let (text, recipient) = fastsecrets::pq::generate_key();
        std::fs::write(root.join("home/.config/age/key.txt"), format!("# test key\n{}", &*text)).unwrap();
        Sandbox { root, recipient: recipient.parse().unwrap() }
    }

    pub fn home(&self) -> PathBuf {
        self.root.join("home")
    }
    pub fn store(&self) -> PathBuf {
        self.home().join(".config/fastsecrets/store")
    }
    pub fn key(&self) -> PathBuf {
        self.home().join(".config/age/key.txt")
    }
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }

    pub fn scope(&self, name: &str, plain: &[u8]) {
        std::fs::write(self.store().join(name), encrypt(&self.recipient, plain)).unwrap();
    }

    pub fn scope_for_other(&self, name: &str, plain: &[u8]) {
        let other = age::pq::Identity::generate().to_public();
        std::fs::write(self.store().join(name), encrypt(&other, plain)).unwrap();
    }

    /// The base command: cleared environment, explicit temp paths.
    pub fn cmd(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_fastsecrets"));
        c.env_clear()
            .env("HOME", self.home())
            .env("SECRETS_DIR", self.home().join(".config/fastsecrets"))
            .env("AGE_KEY", self.key())
            .env("SECRETS_STATE_DIR", self.state())
            .env("XDG_STATE_HOME", self.root.join("xdg-state"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.root);
        c
    }

    pub fn get(&self, names: &[&str]) -> Output {
        self.cmd().arg("get").args(names).output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

pub fn encrypt(to: &age::pq::Recipient, plain: &[u8]) -> Vec<u8> {
    let enc = age::Encryptor::with_recipients(std::iter::once(to as _)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    out
}

/// The write end of a pipe whose reader is gone: every write to it fails (EPIPE).
pub fn dead_pipe() -> std::process::Stdio {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut p = [0 as libc::c_int; 2];
    // SAFETY: p has room for the two descriptors; each is closed or owned exactly once.
    unsafe {
        assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
        libc::fcntl(p[1], libc::F_SETFD, libc::FD_CLOEXEC);
        libc::close(p[0]);
        OwnedFd::from_raw_fd(p[1]).into()
    }
}

/// Exit code, or minus the signal number when a signal ended the process.
pub fn code_or_signal(o: &Output) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    o.status.code().unwrap_or_else(|| -o.status.signal().unwrap_or(999))
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

pub fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap_or_default()
}

/// A committed file under tests/fixtures (written by stock Go age; test keys only).
pub fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// The committed Go age 1.4.0 post-quantum file with its entries rebuilt by `f`. The MAC
/// no longer verifies, which does not matter: the policy is checked before any key is
/// tried. Each entry is its stanza line, then its body lines.
fn pq_with(f: impl Fn(&mut Vec<Vec<Vec<u8>>>)) -> Vec<u8> {
    let ct = fixture("pq-go-age-1.4.0.age");
    let end = ct.windows(5).position(|w| w == b"\n--- ").unwrap() + 1;
    let lines: Vec<&[u8]> = ct[..end - 1].split(|&b| b == b'\n').collect();
    let mut entries: Vec<Vec<Vec<u8>>> = Vec::new();
    for l in &lines[1..] {
        if l.starts_with(b"-> ") {
            entries.push(vec![l.to_vec()]);
        } else {
            entries.last_mut().unwrap().push(l.to_vec());
        }
    }
    f(&mut entries);
    let mut out = lines[0].to_vec();
    out.push(b'\n');
    for line in entries.concat() {
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    out.extend_from_slice(&ct[end..]);
    out
}

/// Every kind of store file the policy refuses (T3), with a piece of the reason the
/// reader must give: the committed classic files as they are, and the rest made by
/// editing the header lines of a valid post-quantum file.
pub fn bad_files() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let x25519_entry = {
        let ct = fixture("x25519-go-age-1.4.0.age");
        let lines: Vec<Vec<u8>> = ct.split(|&b| b == b'\n').map(|l| l.to_vec()).collect();
        vec![lines[1].clone(), lines[2].clone()]
    };
    let filler = |tag: &str| vec![format!("-> {tag}-grease").into_bytes(), Vec::new()];
    vec![
        ("classic X25519", fixture("x25519-go-age-1.4.0.age"), "entry type \"X25519\" is not an allowed post-quantum type"),
        ("classic chip", fixture("p256tagv2-go-age-1.4.0.age"), "entry type \"p256tagv2\" is not an allowed"),
        ("mixed classic and post-quantum", pq_with(|e| e.push(x25519_entry.clone())), "\"X25519\" is not an allowed"),
        (
            "unknown entry type",
            pq_with(|e| {
                let l = &mut e[0][0];
                *l = [&b"-> mlkem1024x448"[..], &l[b"-> mlkem768x25519".len()..]].concat();
            }),
            "\"mlkem1024x448\" is not an allowed",
        ),
        ("filler only", pq_with(|e| *e = vec![filler("a")]), "no post-quantum entry"),
        ("two fillers", pq_with(|e| e.extend([filler("a"), filler("b")])), "2 filler entries"),
        ("header over the limit", pq_with(|e| *e = vec![e[0].clone(); 43]), "over the limit of 65536"),
        (
            "passphrase file",
            // The stanza line of an scrypt entry with a made-up salt; the body is the old one.
            pq_with(|e| e[0][0] = b"-> scrypt AAAAAAAAAAAAAAAAAAAAAA 10".to_vec()),
            "a passphrase file is not a store file",
        ),
        ("armored classic chip", fixture("p256tagv2-armored-go-age-1.4.0.age"), "\"p256tagv2\" is not an allowed"),
    ]
}
