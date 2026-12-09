//! Small helpers: environment, randomness, time, hex, log-field sanitizing.

use std::ffi::OsString;

use sha2::{Digest, Sha256};

/// Bash `${VAR:-}`: an empty value counts as unset.
pub fn env_nonempty(k: &str) -> Option<OsString> {
    std::env::var_os(k).filter(|v| !v.is_empty())
}

/// Fills `buf` from the OS (getentropy, at most 256 bytes per call).
#[cfg(target_os = "macos")]
pub fn random_bytes(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(256) {
        // SAFETY: the pointer and length describe a valid writable slice.
        let rc = unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), chunk.len()) };
        assert_eq!(rc, 0, "getentropy failed");
    }
}

/// Fills `buf` from the OS (the libc crate has no getentropy binding for musl).
#[cfg(not(target_os = "macos"))]
pub fn random_bytes(buf: &mut [u8]) {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .expect("/dev/urandom");
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `date -u +%Y-%m-%dT%H:%M:%SZ` for a Unix time.
pub fn utc_stamp(t: i64) -> String {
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
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

pub fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

pub fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    s.chunks(2).map(|p| Some(v(p[0])? << 4 | v(p[1])?)).collect()
}

/// SHA-256. On macOS through CommonCrypto (in libSystem, hardware SHA): the `sha2` crate
/// has no aarch64 hardware path without its `asm` feature (an extra build dependency),
/// and every scope's ciphertext is hashed on every warm read.
#[cfg(target_os = "macos")]
pub fn sha256(b: &[u8]) -> [u8; 32] {
    extern "C" {
        fn CC_SHA256(data: *const u8, len: u32, md: *mut u8) -> *mut u8;
    }
    let Ok(len) = u32::try_from(b.len()) else { return Sha256::digest(b).into() };
    let mut md = [0u8; 32];
    // SAFETY: `b` is valid for `len` bytes and `md` holds the 32-byte digest.
    unsafe { CC_SHA256(b.as_ptr(), len, md.as_mut_ptr()) };
    md
}

#[cfg(not(target_os = "macos"))]
pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Bash `${x//[[:cntrl:]]/?}` in the C locale: bytes 0x00-0x1f and 0x7f become `?`.
pub fn sanitize(b: &[u8]) -> Vec<u8> {
    b.iter().map(|&c| if c < 0x20 || c == 0x7f { b'?' } else { c }).collect()
}

/// A file name from the store tree (a store file or a list), for a line on the terminal:
/// bytes 0x20-0x7e as they are, every other byte `?`, one per byte, as bash
/// `${x//[! -~]/?}` in the C locale. Such a name can come with a pull, and a UTF-8 C1
/// control (U+009B) or a bidi override (U+202E) in it must not reach the terminal. Log
/// fields and a person's own paths keep `sanitize`.
pub fn printable_name(b: &[u8]) -> String {
    b.iter().map(|&c| if (0x20..=0x7e).contains(&c) { c as char } else { '?' }).collect()
}

/// Reads `r` to its end, at most `limit` bytes, into a buffer that never leaves a copy
/// behind: when it must grow, the bytes move to a new zeroizing buffer and the old one is
/// wiped as it drops (a plain `read_to_end` reallocates and frees the old copy as is).
/// Returns the bytes and whether `r` held more than `limit`.
pub fn read_zeroized(r: &mut impl std::io::Read, limit: usize) -> std::io::Result<(zeroize::Zeroizing<Vec<u8>>, bool)> {
    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(8192));
    let mut chunk = zeroize::Zeroizing::new([0u8; 8192]);
    loop {
        let n = match r.read(&mut chunk[..]) {
            Ok(0) => return Ok((buf, false)),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.len() + n > limit {
            return Ok((buf, true));
        }
        if buf.len() + n > buf.capacity() {
            let mut bigger = zeroize::Zeroizing::new(Vec::with_capacity((buf.capacity() * 2).max(buf.len() + n)));
            bigger.extend_from_slice(&buf);
            buf = bigger;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_zeroized_reads_all_and_stops_at_the_limit() {
        let data: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
        let (got, over) = read_zeroized(&mut &data[..], data.len()).unwrap();
        assert!(got[..] == data[..] && !over);
        let (_, over) = read_zeroized(&mut &data[..], data.len() - 1).unwrap();
        assert!(over);
        let (got, over) = read_zeroized(&mut &b""[..], 0).unwrap();
        assert!(got.is_empty() && !over);
    }

    #[test]
    fn utc_format() {
        assert_eq!(utc_stamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_stamp(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc_stamp(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn sha256_matches_the_sha2_crate() {
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let big: Vec<u8> = (0..3_000_001u32).map(|i| (i * 7 + i / 255) as u8).collect();
        for n in [0, 1, 55, 56, 64, 1000, big.len()] {
            assert_eq!(sha256(&big[..n]), <[u8; 32]>::from(Sha256::digest(&big[..n])), "{n}");
        }
    }

    #[test]
    fn hex_round_trip_and_sanitize() {
        assert_eq!(unhex(hex(&[0, 255, 16]).as_bytes()), Some(vec![0, 255, 16]));
        assert_eq!(unhex(b"0G"), None);
        assert_eq!(unhex(b"ABCD"), None);
        assert_eq!(sanitize(b"a\tb\nc\x7f\xc3\xa9"), b"a?b?c?\xc3\xa9".to_vec());
    }

    #[test]
    fn printable_name_is_one_question_mark_per_byte_outside_printable_ascii() {
        assert_eq!(printable_name(b" a-z_~.env.age"), " a-z_~.env.age");
        assert_eq!(printable_name("x\u{9b}31m\u{202e}\u{1b}\x7f\x00".as_bytes()), "x??31m??????");
        assert_eq!(printable_name(b"\xff\xc3\xa9"), "???");
    }
}
