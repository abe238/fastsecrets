#![allow(dead_code)]
// X25519 test keys: age 0.13 marks them deprecated for new keys.
#![allow(deprecated)]
//! Shared helpers for the integration tests. Everything lives in a temp dir under
//! std::env::temp_dir() ($TMPDIR): HOME, store, key and state dir. Every spawn
//! clears the environment, so the real store, key and state dir are never touched.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use age::secrecy::ExposeSecret;

pub struct Sandbox {
    pub root: PathBuf,
    pub recipient: age::x25519::Recipient,
}

impl Sandbox {
    pub fn new(tag: &str) -> Sandbox {
        let base = std::env::temp_dir();
        let mut rnd = [0u8; 8];
        fastsecrets::util::random_bytes(&mut rnd);
        let root = base.join(format!("fastsecrets-it.{tag}.{}", fastsecrets::util::hex(&rnd)));
        std::fs::create_dir_all(root.join("home/.config/fastsecrets/store")).unwrap();
        std::fs::create_dir_all(root.join("home/.config/age")).unwrap();
        let id = age::x25519::Identity::generate();
        std::fs::write(root.join("home/.config/age/key.txt"), format!("# test key\n{}\n", id.to_string().expose_secret()))
            .unwrap();
        Sandbox { root, recipient: id.to_public() }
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
        let other = age::x25519::Identity::generate().to_public();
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

pub fn encrypt(to: &age::x25519::Recipient, plain: &[u8]) -> Vec<u8> {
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
