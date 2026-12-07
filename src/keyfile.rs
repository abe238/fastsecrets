//! Reads the `FASTSECRETS_KEY` key file. What it accepts is exactly the core's `parse_key_file`:
//! one post-quantum file key, comments and blank lines allowed. This file only adds a
//! clearer reason for what the core refuses (a classic key, a chip key, two keys), so a
//! person who points the reader at an old key learns why. No reason names any part of the
//! file's content, only line numbers.

use crate::bech32;
use crate::pq;

/// The largest key file read (Go age's limit for an identity file). A larger one is
/// refused before it is parsed.
pub const MAX_KEY_FILE: usize = 1 << 24;

/// age-plugin-se identities can be length-prefixed (P-256 blob, then ML-KEM blob): the
/// post-quantum form. Mirrors `Identity.parseData` in Plugin.swift.
pub fn is_pq_handle(d: &[u8]) -> bool {
    let rd = |o: usize| -> Option<usize> {
        Some((usize::from(*d.get(o)?) << 8) | usize::from(*d.get(o + 1)?))
    };
    let Some(n1) = rd(0) else { return false };
    let o = 2 + n1;
    if d.len() < o {
        return false;
    }
    let Some(n2) = rd(o) else { return false };
    d.len() == o + 2 + n2
}

/// The one post-quantum file key in `bytes`, or a one-line reason it is refused.
// Under the data-independent-timing mode from start to end: the core's parser takes its
// own guard, and `clearer` reads the key lines again after that guard is gone.
#[deny(let_underscore_drop)]
pub fn parse(bytes: &[u8]) -> Result<pq::FileKey, String> {
    let _timing = pq::timing::Guard::enter();
    if bytes.len() > MAX_KEY_FILE {
        return Err("the key file is over 16 MiB".into());
    }
    pq::parse_key_file(bytes).map_err(|core_reason| clearer(bytes).unwrap_or(core_reason))
}

/// A clearer reason than the core's for a key file that holds something other than one
/// post-quantum file key. None when the core's own reason is the best one (a damaged
/// post-quantum key, a line that is no key at all, no key). Lines are read by the core's
/// own line reader (`pq::key_file_lines`), so the two can never count lines differently.
fn clearer(bytes: &[u8]) -> Option<String> {
    let mut first: Option<(usize, &str)> = None;
    for (n, raw) in pq::key_file_lines(bytes) {
        let line = std::str::from_utf8(raw).ok()?;
        let is_key = ["AGE-SECRET-KEY-", "AGE-PLUGIN-SE-1"].iter().any(|p| line.starts_with(p));
        if !is_key {
            return None;
        }
        if first.is_some() {
            return Some(format!("line {n}: a second key; a key file holds one key"));
        }
        first = Some((n, line));
    }
    let (n, line) = first?;
    if line.starts_with("AGE-SECRET-KEY-PQ-1") {
        None
    } else if line.starts_with("AGE-SECRET-KEY-1") {
        Some(format!("line {n}: a classic key; this version reads post-quantum keys only"))
    } else if line.starts_with("AGE-PLUGIN-SE-1") {
        match bech32::decode(line) {
            Some((hrp, data)) if hrp == "age-plugin-se-" && is_pq_handle(&data) => {
                Some(format!("line {n}: a post-quantum chip key, which this build does not read yet"))
            }
            _ => Some(format!("line {n}: a classic chip key; this version reads post-quantum keys only")),
        }
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A made-up chip line around a handle: no chip key inside.
    fn chip_line(handle: &[u8]) -> String {
        bech32::encode("AGE-PLUGIN-SE-", handle).to_ascii_uppercase()
    }

    /// One case per row of the key file table: only one post-quantum file key reads, and
    /// no refusal shows any part of the file.
    #[test]
    fn the_key_file_table() {
        let (text, recipient) = pq::generate_key();
        let key = text.lines().last().unwrap().to_string();
        let k = parse(format!("# a comment\n\n{key}\r\n").as_bytes()).unwrap();
        assert!(k.recipient() == recipient);
        // Made up: the classic key prefix and filler letters, no key inside.
        let classic = "AGE-SECRET-KEY-1MADEUPLINEFORTHISTESTNOKEYINSIDE";
        let pq_chip = chip_line(&[0u8, 2, 9, 9, 0, 1, 5]);
        let classic_chip = chip_line(&[0x30u8, 0x82, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let cases: Vec<(&str, String, &str)> = vec![
            ("classic key", format!("# c\n{classic}\n"), "line 2: a classic key"),
            ("post-quantum chip key", format!("{pq_chip}\n"), "line 1: a post-quantum chip key"),
            ("classic chip key", format!("{classic_chip}\n"), "line 1: a classic chip key"),
            ("chip line that does not decode", "AGE-PLUGIN-SE-1QQQQ\n".into(), "a classic chip key"),
            ("two post-quantum keys", format!("{key}\n{key}\n"), "line 2: a second key; a key file holds one key"),
            ("post-quantum and classic", format!("{key}\n{classic}\n"), "line 2: a second key"),
            ("classic and chip", format!("{classic}\n{classic_chip}\n"), "line 2: a second key"),
            ("something else", "-----BEGIN OPENSSH PRIVATE KEY-----\n".into(), "line 1: not a post-quantum file key"),
            ("another plugin", "AGE-PLUGIN-YUBIKEY-1QQQQQQ\n".into(), "line 1: not a post-quantum file key"),
            ("lower case", key.to_ascii_lowercase(), "line 1: not a post-quantum file key"),
            ("empty", "# nothing\n".into(), "no key in the key file"),
        ];
        for (what, file, want) in &cases {
            let e = parse(file.as_bytes()).unwrap_err();
            assert!(e.contains(want), "{what}: {e}");
            assert!(!e.contains("SECRET-KEY") && !e.contains("PLUGIN") && !e.contains("MADEUP"), "{what}: file text in the reason");
        }
        // Lines are read as the core reads them: a comment may hold any bytes, and a space
        // before a key makes the line no key at all.
        let e = parse(&[&b"# Jos\xe9\n"[..], classic.as_bytes(), &b"\n"[..]].concat()).unwrap_err();
        assert!(e.contains("line 2: a classic key"), "{e}");
        let e = parse(format!(" {classic}\n").as_bytes()).unwrap_err();
        assert!(e.contains("line 1: not a post-quantum file key"), "{e}");
        // Over 16 MiB: refused before parsing, even when it holds a good key.
        let mut big = format!("{key}\n").into_bytes();
        big.resize(MAX_KEY_FILE + 1, b'\n');
        assert_eq!(parse(&big).unwrap_err(), "the key file is over 16 MiB");
        big.truncate(MAX_KEY_FILE);
        assert!(parse(&big).is_ok());
        assert!(is_pq_handle(&[0u8, 2, 9, 9, 0, 1, 5]) && !is_pq_handle(&[0x30u8, 0x82, 1, 2]));
    }

    /// `parse` takes a timing guard of its own, around the core's: the refusal path reads
    /// the key lines again in `clearer`, after the core's guard is gone.
    #[test]
    fn parse_takes_the_timing_guard() {
        let file = b"AGE-SECRET-KEY-1MADEUPLINEFORTHISTESTNOKEYINSIDE\n";
        let n = pq::timing::entered();
        assert!(pq::parse_key_file(file).is_err());
        let core = pq::timing::entered() - n;
        let n = pq::timing::entered();
        assert!(parse(file).is_err());
        assert_eq!(pq::timing::entered() - n, core + 1);
    }
}
