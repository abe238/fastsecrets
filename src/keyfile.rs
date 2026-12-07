//! Reads the `FASTSECRETS_KEY` key file. It holds one key: a post-quantum file key (exactly
//! the core's `parse_key_file`) or, on a Mac, a post-quantum chip key (`chipkey::parse`, the
//! layout age-plugin-se 0.3.0 writes). Comments and blank lines are allowed. This file also
//! gives a clearer reason for what neither takes (a classic key, a classic chip key, two
//! keys), so a person who points the reader at an old key learns why. No reason names any
//! part of the file's content, only line numbers.

use crate::chipkey::{self, ChipKey};
use crate::pq;

/// The largest key file read (Go age's limit for an identity file). A larger one is
/// refused before it is parsed.
pub const MAX_KEY_FILE: usize = 1 << 24;

/// The one key a key file holds.
#[derive(Debug)]
pub enum Key {
    File(pq::FileKey),
    /// Only ever on a Mac: `parse` refuses a chip key elsewhere.
    Chip(ChipKey),
}

impl Key {
    pub fn file(&self) -> Option<&pq::FileKey> {
        match self {
            Key::File(k) => Some(k),
            Key::Chip(_) => None,
        }
    }

    pub fn chip(&self) -> Option<&ChipKey> {
        match self {
            Key::Chip(k) => Some(k),
            Key::File(_) => None,
        }
    }

    /// The recipient line ("public key"). A chip key's is its post-quantum recipient.
    pub fn recipient(&self) -> &str {
        match self {
            Key::File(k) => k.recipient(),
            Key::Chip(k) => k.recipient(),
        }
    }
}

/// The one key in `bytes`, or a one-line reason it is refused.
pub fn parse(bytes: &[u8]) -> Result<Key, String> {
    parse_for(bytes, cfg!(target_os = "macos"))
}

/// `parse`, with whether this is a Mac given, so the refusal off a Mac is tested on a Mac.
// Under the data-independent-timing mode from start to end: the parsers take their own
// guards, and `clearer` reads the key lines again after the core's guard is gone.
#[deny(let_underscore_drop)]
pub fn parse_for(bytes: &[u8], mac: bool) -> Result<Key, String> {
    let _timing = pq::timing::Guard::enter();
    if bytes.len() > MAX_KEY_FILE {
        return Err("the key file is over 16 MiB".into());
    }
    if chipkey::is_pq_chip_file(bytes) {
        if !mac {
            let n = pq::key_file_lines(bytes).next().map_or(1, |(n, _)| n);
            return Err(format!("line {n}: a chip key works only on the Mac that made it"));
        }
        return chipkey::parse(bytes).map(Key::Chip);
    }
    pq::parse_key_file(bytes).map(Key::File).map_err(|core_reason| clearer(bytes).unwrap_or(core_reason))
}

/// A clearer reason than the core's for a key file that holds something other than one
/// post-quantum file key. None when the core's own reason is the best one (a damaged
/// post-quantum key, a line that is no key at all, no key). Lines are read by the core's
/// own line reader (`pq::key_file_lines`), so the two can never count lines differently.
/// A file whose one key is a post-quantum chip key never gets here (`parse_for`).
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
        Some(format!("line {n}: a classic chip key; this version reads post-quantum keys only"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bech32;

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
        let Key::File(k) = parse(format!("# a comment\n\n{key}\r\n").as_bytes()).unwrap() else { panic!("a file key") };
        assert!(k.recipient() == recipient);
        // Made up: the classic key prefix and filler letters, no key inside.
        let classic = "AGE-SECRET-KEY-1MADEUPLINEFORTHISTESTNOKEYINSIDE";
        let pq_chip = chip_line(&[0u8, 2, 9, 9, 0, 1, 5]);
        let classic_chip = chip_line(&[0x30u8, 0x82, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        let cases: Vec<(&str, String, &str)> = vec![
            ("classic key", format!("# c\n{classic}\n"), "line 2: a classic key"),
            // Taken to the chip key parser, which refuses its made-up 2-byte halves.
            ("post-quantum chip key", format!("{pq_chip}\n"), "line 1: the chip key's wrapped P-256 key is 2 bytes"),
            ("two post-quantum chip keys", format!("{pq_chip}\n{pq_chip}\n"), "line 2: a second key"),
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
        // As on a Mac, so the chip rows read the same on every system.
        for (what, file, want) in &cases {
            let e = parse_for(file.as_bytes(), true).unwrap_err();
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
    }

    /// A post-quantum chip key file reads on a Mac and is refused, naming its key line,
    /// anywhere else. Its layout is the plugin's (chipkey.rs has the full table).
    #[test]
    fn a_chip_key_reads_on_a_mac_only() {
        let (mpub, x963) = crate::chipkey::tests::example_public();
        let (text, recipient) = chipkey::render(&[1u8; 324], &[2u8; 1489], &mpub, &x963, 0).unwrap();
        let Key::Chip(k) = parse_for(text.as_bytes(), true).unwrap() else { panic!("a chip key") };
        assert_eq!(k.recipient(), recipient);
        assert_eq!(Key::Chip(k).recipient(), recipient);
        let e = parse_for(text.as_bytes(), false).unwrap_err();
        assert_eq!(e, "line 5: a chip key works only on the Mac that made it");
        assert_eq!(parse(text.as_bytes()).is_ok(), cfg!(target_os = "macos"));
        // A file key reads the same either way.
        let (text, _) = pq::generate_key();
        assert!(matches!(parse_for(text.as_bytes(), false), Ok(Key::File(_))));
        assert!(matches!(parse_for(text.as_bytes(), true), Ok(Key::File(_))));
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
        // Its own, and the chip key check's (`chipkey::is_pq_chip_file`).
        assert_eq!(pq::timing::entered() - n, core + 2);
    }
}
