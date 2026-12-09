//! SPIKE, not product code: `mlkem768p256tagv2` with a Secure Enclave key pair, written to
//! time a full post-quantum chip read. The two chip steps are reached through the backend
//! named by SPIKE_PQ_BACKEND:
//!
//!   helper-both       a helper program started for this read does both steps, in turn
//!   helper-both-par   the same, both steps at once inside the helper
//!   helper-kem        the helper does ML-KEM while this process does P-256 (Security.framework)
//!   dylib-seq         a Swift library loaded into this process does ML-KEM, then P-256 here
//!   dylib-par         the same, ML-KEM on a second thread while P-256 runs on this one
//!   dylib-all         the library does both steps, in turn
//!   dylib-all-par     the library does both steps at once
//!   daemon-both       a helper that stays running does both steps, in turn
//!   daemon-both-par   the same, both steps at once
//!   daemon-kem        the daemon does ML-KEM while this process does P-256
//!
//! The joining step and the HPKE key schedule are done here, in Rust, as the age crate's
//! own recipient does them (hpke 0.15.2 `MlKem768P256`): SHA3-256 over the two shared
//! secrets, the sender's point, our point and the label, then HPKE base mode with
//! HKDF-SHA256 and ChaCha20-Poly1305.

use std::ffi::CString;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};

use age_core::format::{FileKey, Stanza};
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use hkdf::Hkdf;
use sha2::Sha256;
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::keyfile::SePqKey;
use crate::p256tag::{self, Ecdh, Kind};

const LABEL: &[u8] = b"age-encryption.org/mlkem768p256tagv2";
const KEM_LABEL: &[u8] = b"MLKEM768-P256";
const SUITE: &[u8] = b"HPKE\x00\x50\x00\x01\x00\x03";

type Secret = Zeroizing<[u8; 32]>;

pub struct PqSeIdentity<'a> {
    key: &'a SePqKey,
}

enum Pending {
    Helper(Child),
    Daemon(UnixStream),
}

fn request(mode: u8, kem_blob: &[u8], ct_pq: &[u8], p256: Option<(&[u8], &[u8; 65])>) -> Zeroizing<Vec<u8>> {
    let mut r = Zeroizing::new(Vec::with_capacity(8192));
    r.push(mode);
    r.extend_from_slice(&(kem_blob.len() as u16).to_be_bytes());
    r.extend_from_slice(kem_blob);
    r.extend_from_slice(ct_pq);
    match p256 {
        Some((blob, peer)) => {
            r.extend_from_slice(&(blob.len() as u16).to_be_bytes());
            r.extend_from_slice(blob);
            r.extend_from_slice(peer);
        }
        None => r.extend_from_slice(&[0, 0]),
    }
    r
}

fn start_helper(req: &[u8]) -> Result<Pending, String> {
    let exe = std::env::var_os("SPIKE_HELPER").ok_or("SPIKE_HELPER unset")?;
    let mut c = Command::new(exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "helper did not start")?;
    // Dropping the handle closes the pipe, so the helper sees the end of the request.
    c.stdin.take().ok_or("no helper stdin")?.write_all(req).map_err(|_| "helper write failed")?;
    Ok(Pending::Helper(c))
}

fn start_daemon(req: &[u8]) -> Result<Pending, String> {
    let sock = std::env::var_os("SPIKE_SOCK").ok_or("SPIKE_SOCK unset")?;
    let mut s = UnixStream::connect(sock).map_err(|_| "daemon not reachable")?;
    s.write_all(&(req.len() as u32).to_be_bytes()).map_err(|_| "daemon write failed")?;
    s.write_all(req).map_err(|_| "daemon write failed")?;
    Ok(Pending::Daemon(s))
}

fn finish(p: Pending) -> Result<[u8; 65], String> {
    let mut out = [0u8; 65];
    match p {
        Pending::Helper(mut c) => {
            c.stdout.take().ok_or("no helper stdout")?.read_exact(&mut out).map_err(|_| "helper read failed")?;
            let _ = c.wait();
        }
        Pending::Daemon(mut s) => s.read_exact(&mut out).map_err(|_| "daemon read failed")?,
    }
    if out[0] != 0 {
        return Err("chip step failed".into());
    }
    Ok(out)
}

fn dylib_call(req: &[u8]) -> Result<[u8; 65], String> {
    type F = unsafe extern "C" fn(*const u8, isize, *mut u8) -> i32;
    let path = std::env::var_os("SPIKE_DYLIB").ok_or("SPIKE_DYLIB unset")?;
    let linked = path == "linked";
    let path = CString::new(path.as_bytes()).map_err(|_| "bad SPIKE_DYLIB")?;
    // SAFETY: a NUL-terminated absolute path and a NUL-terminated symbol name; the symbol
    // has the C signature above (swift/cabi.swift). "linked": the library was linked at
    // build time, so it is already loaded and the symbol is looked up in the process.
    let f: F = unsafe {
        let h = if linked { libc::RTLD_DEFAULT } else { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if !linked && h.is_null() {
            return Err("library did not load".into());
        }
        let sym = libc::dlsym(h, b"pqchip_handle\0".as_ptr().cast());
        if sym.is_null() {
            return Err("library has no pqchip_handle".into());
        }
        std::mem::transmute::<*mut libc::c_void, F>(sym)
    };
    let mut out = [0u8; 65];
    // SAFETY: req is valid for its length; out has room for the 65-byte response.
    let rc = unsafe { f(req.as_ptr(), req.len() as isize, out.as_mut_ptr()) };
    if rc != 0 || out[0] != 0 {
        return Err("chip step failed".into());
    }
    Ok(out)
}

fn halves(out: [u8; 65]) -> (Secret, Secret) {
    let mut a = Zeroizing::new([0u8; 32]);
    let mut b = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&out[1..33]);
    b.copy_from_slice(&out[33..65]);
    (a, b)
}

impl<'a> PqSeIdentity<'a> {
    pub fn new(key: &'a SePqKey) -> Self {
        PqSeIdentity { key }
    }

    /// The P-256 step in this process, through Security.framework, as today's classic chip
    /// read does it. The point the key reports must equal the one in the key file comment.
    fn p256_here(&self, peer: &[u8; 65]) -> Result<Secret, String> {
        if self.key.p256.len() == 32 {
            return self.p256_soft(peer);
        }
        let k = crate::se_macos::SeKey::load(&self.key.p256)?;
        if k.public_x963()?[..] != self.key.pub1249[1184..] {
            return Err("P-256 public key does not match the key file comment".into());
        }
        k.ecdh(peer)
    }

    /// Variant: the P-256 half is a plain scalar in the key file (32 bytes in the P-256
    /// slot), so only the ML-KEM half lives in the chip.
    fn p256_soft(&self, peer: &[u8; 65]) -> Result<Secret, String> {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let sk = p256::SecretKey::from_slice(&self.key.p256).map_err(|_| "bad P-256 scalar".to_string())?;
        if sk.public_key().to_sec1_point(false).as_bytes() != &self.key.pub1249[1184..] {
            return Err("P-256 public key does not match the key file comment".into());
        }
        let pk = p256::PublicKey::from_sec1_bytes(peer).map_err(|_| "invalid point".to_string())?;
        let p = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
        let x = p.to_sec1_point(false);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(x.x().ok_or("no x coordinate")?.as_slice());
        Ok(out)
    }

    fn chip(&self, ct_pq: &[u8], peer: &[u8; 65]) -> Result<(Secret, Secret), String> {
        let k = self.key;
        let both = |mode: u8| request(mode, &k.mlkem, ct_pq, Some((&k.p256[..], peer)));
        let kem = || request(1, &k.mlkem, ct_pq, None);
        let backend = std::env::var("SPIKE_PQ_BACKEND").unwrap_or_default();
        Ok(match backend.as_str() {
            "helper-both" => halves(finish(start_helper(&both(2))?)?),
            "helper-both-par" => halves(finish(start_helper(&both(3))?)?),
            "helper-kem" => {
                let p = start_helper(&kem())?;
                let t = self.p256_here(peer)?;
                (halves(finish(p)?).0, t)
            }
            "daemon-both" => halves(finish(start_daemon(&both(2))?)?),
            "daemon-both-par" => halves(finish(start_daemon(&both(3))?)?),
            "daemon-kem" => {
                let p = start_daemon(&kem())?;
                let t = self.p256_here(peer)?;
                (halves(finish(p)?).0, t)
            }
            "dylib-all" => halves(dylib_call(&both(2))?),
            "dylib-all-par" => halves(dylib_call(&both(3))?),
            "dylib-seq" => {
                let out = dylib_call(&kem())?;
                (halves(out).0, self.p256_here(peer)?)
            }
            "dylib-par" => {
                let req = kem();
                let (out, t) = std::thread::scope(|s| {
                    let h = s.spawn(|| dylib_call(&req));
                    let t = self.p256_here(peer);
                    (h.join(), t)
                });
                let out = out.map_err(|_| "library thread failed".to_string())??;
                (halves(out).0, t?)
            }
            _ => return Err("SPIKE_PQ_BACKEND unset or unknown".into()),
        })
    }
}

impl age::Identity for PqSeIdentity<'_> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        if p256tag::prepass(stanzas).is_err() {
            return Some(Err(age::DecryptError::KeyDecryptionFailed));
        }
        let rh = crate::util::sha256(&self.key.pub1249);
        let ek_t = &self.key.pub1249[1184..];
        let mut tried = 0;
        let mut found = None;
        for s in stanzas.iter().filter(|s| s.tag == "mlkem768p256tagv2") {
            // Both decode: prepass checked them.
            let tag = STANDARD_NO_PAD.decode(&s.args[0]).ok()?;
            let share = STANDARD_NO_PAD.decode(&s.args[1]).ok()?;
            let mut ikm = Vec::with_capacity(share.len() + rh.len());
            ikm.extend_from_slice(&share);
            ikm.extend_from_slice(&rh);
            let (prk, _) = Hkdf::<Sha256>::extract(Some(LABEL), &ikm);
            if prk[..4] != tag[..] {
                continue;
            }
            if tried == p256tag::MAX_STANZAS_FOR_US {
                break;
            }
            tried += 1;
            let (ct_pq, ct_t) = share.split_at(1088);
            let Some(point) = p256tag::share_point(Kind::TagV2, ct_t) else { continue };
            crate::trace::mark("pq: entry with our tag found");
            let (ss_pq, ss_t) = match self.chip(ct_pq, &point) {
                Ok(v) => v,
                Err(e) => {
                    if std::env::var_os("SPIKE_DEBUG").is_some() {
                        eprintln!("spike: {e}");
                    }
                    return Some(Err(age::DecryptError::KeyDecryptionFailed));
                }
            };
            crate::trace::mark("pq: both chip steps done");
            let ss = Zeroizing::new(<[u8; 32]>::from(
                Sha3_256::new()
                    .chain_update(&ss_pq[..])
                    .chain_update(&ss_t[..])
                    .chain_update(ct_t)
                    .chain_update(ek_t)
                    .chain_update(KEM_LABEL)
                    .finalize(),
            ));
            if let Some(fk) = p256tag::open_base(SUITE, &ss, &s.body, LABEL) {
                found = Some(fk);
            }
        }
        found.map(|fk| Ok(FileKey::init_with_mut(|k| k.copy_from_slice(&fk[..]))))
    }
}
