//! Test-only helpers. Temp dirs live under std::env::temp_dir() ($TMPDIR; never the
//! user's real config or state), and are removed on drop.

use std::path::{Path, PathBuf};

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let base = std::env::temp_dir();
        let mut rnd = [0u8; 8];
        crate::util::random_bytes(&mut rnd);
        let p = base.join(format!("fastsecrets-test.{tag}.{}", crate::util::hex(&rnd)));
        std::fs::create_dir(&p).unwrap();
        TempDir(p)
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A committed file under tests/fixtures.
pub fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Encrypts `plain` to one post-quantum recipient.
pub fn encrypt(to: &age::pq::Recipient, plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let enc = age::Encryptor::with_recipients(std::iter::once(to as _)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    out
}
