//! ASCII armor, read exactly as Go age reads it (`armor/armor.go` and the detection in
//! `cmd/age/age.go`, same in 1.3.2 and 1.4.0), so a file stock `age -d` reads is read here
//! too. The age crate's own armor reader differs: it rejects blank lines before the BEGIN
//! line and accepts trailing data Go rejects. The one armor reader of the tool: the reader
//! and the hidden operations decode armor only through this file.
//!
//! Ciphertext only: nothing here is secret.

use base64::{engine::general_purpose::STANDARD, Engine};

const HEADER: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const FOOTER: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
const COLUMNS: usize = 64;
const BYTES_PER_LINE: usize = COLUMNS / 4 * 3;
/// Go: at most this many bytes of blank lines before the BEGIN line, and fewer than this
/// many after the END line.
const MAX_WHITESPACE: usize = 1024;

/// Go `len(bytes.TrimSpace(b)) == 0`: only Unicode white space (invalid UTF-8 is not).
fn blank(b: &[u8]) -> bool {
    std::str::from_utf8(b).is_ok_and(|s| s.chars().all(char::is_whitespace))
}

/// Go age's test for "this input is armored": the BEGIN line after any white space, within
/// the first 1024 bytes plus the marker.
pub fn is_armored(data: &[u8]) -> bool {
    let window = &data[..data.len().min(MAX_WHITESPACE + HEADER.len())];
    String::from_utf8_lossy(window).trim_start().as_bytes().starts_with(HEADER)
}

/// Go `getLine`: one line without its `\n` and without one `\r` before that; None at the
/// end of the input.
fn next_line<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.is_empty() {
        return None;
    }
    let (l, r) = match rest.iter().position(|&b| b == b'\n') {
        Some(i) => (&rest[..i], &rest[i + 1..]),
        None => (*rest, &rest[rest.len()..]),
    };
    *rest = r;
    Some(l.strip_suffix(b"\r").unwrap_or(l))
}

/// The binary age file inside the armor, or None for armor Go age rejects.
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut rest = data;
    let mut line = || next_line(&mut rest);
    let mut removed = 0;
    loop {
        let l = line()?;
        if blank(l) {
            removed += l.len() + 1;
            if removed > MAX_WHITESPACE {
                return None;
            }
            continue;
        }
        if l != HEADER {
            return None;
        }
        break;
    }
    let mut out = Vec::with_capacity(data.len() / 4 * 3);
    let mut buf = [0u8; BYTES_PER_LINE];
    loop {
        let l = line()?;
        if l == FOOTER {
            break;
        }
        if l.is_empty() || l.len() > COLUMNS || l.contains(&b'\r') {
            return None;
        }
        let n = STANDARD.decode_slice(l, &mut buf).ok()?;
        out.extend_from_slice(&buf[..n]);
        if n < BYTES_PER_LINE {
            if line()? != FOOTER {
                return None;
            }
            break;
        }
    }
    (rest.len() < MAX_WHITESPACE && blank(rest)).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armor(bin: &[u8], eol: &str) -> Vec<u8> {
        let mut s = String::from_utf8(HEADER.to_vec()).unwrap() + eol;
        for chunk in STANDARD.encode(bin).as_bytes().chunks(COLUMNS) {
            s += std::str::from_utf8(chunk).unwrap();
            s += eol;
        }
        (s + std::str::from_utf8(FOOTER).unwrap()).into_bytes()
    }

    /// What `age -d` 1.3.2 and 1.4.0 accept and reject, measured with both on one armored
    /// file. `body` has no line end after the END line.
    #[test]
    fn white_space_around_the_armor_as_go_age() {
        let bin: Vec<u8> = (0..200u8).collect();
        let body = armor(&bin, "\n");
        let with = |pre: &[u8], post: &[u8]| [pre, &body[..], post].concat();
        let nl = |n: usize| vec![b'\n'; n];
        let accepted: Vec<(&str, Vec<u8>)> = vec![
            ("as written", with(b"", b"\n")),
            ("no final newline", with(b"", b"")),
            ("one leading newline", with(b"\n", b"\n")),
            ("leading CRLF", with(b"\r\n", b"\n")),
            ("leading tab and newline, trailing blank lines", with(b"\t\n", b"\n\n\n")),
            ("leading blank lines of spaces", with(b"  \n \r\n\n", b"\n")),
            ("leading VT, FF, NBSP, U+2028 lines", with("\x0b\n\x0c\n\u{a0}\n\u{2028}\n".as_bytes(), b"\n")),
            ("1024 leading newlines", with(&nl(1024), b"\n")),
            ("1023 spaces and a newline", with(&[&[b' '; 1023][..], b"\n"].concat(), b"\n")),
            ("CR after the END line", with(b"", b"\r")),
            ("spaces and tabs after the final newline", with(b"", b"\n \t\r\n ")),
            ("NBSP after the final newline", with(b"", "\n\u{a0}".as_bytes())),
            ("1022 trailing newlines after the END line's own", with(b"", &nl(1023))),
            ("CRLF line ends", [&armor(&bin, "\r\n")[..], b"\r\n"].concat()),
        ];
        for (what, file) in &accepted {
            assert!(is_armored(file), "{what}");
            assert!(decode(file).as_deref() == Some(&bin[..]), "{what}");
        }
        let rejected: Vec<(&str, Vec<u8>)> = vec![
            ("leading spaces on the BEGIN line", with(b" ", b"\n")),
            ("leading tab on the BEGIN line", with(b"\n\t", b"\n")),
            ("1025 leading newlines", with(&nl(1025), b"\n")),
            ("1024 spaces and a newline", with(&[&[b' '; 1024][..], b"\n"].concat(), b"\n")),
            ("a letter line before", with(b"x\n", b"\n")),
            ("a NUL line before", with(b"\0\n", b"\n")),
            ("a lone byte a0 before", with(b"\xa0\n", b"\n")),
            ("a zero-width space line before", with("\u{200b}\n".as_bytes(), b"\n")),
            ("a byte order mark", with(b"\xef\xbb\xbf", b"\n")),
            ("a space after the END line", with(b"", b" \n")),
            ("text after the END line", with(b"", b"\nmore\n")),
            ("1024 bytes after the END line", with(b"", &nl(1025))),
            ("no END line", body[..body.len() - FOOTER.len()].to_vec()),
            ("an empty line inside", String::from_utf8(body.clone()).unwrap().replacen('\n', "\n\n", 2).into_bytes()),
        ];
        for (what, file) in &rejected {
            assert!(decode(file).is_none(), "{what}");
        }
        // Not armor at all: a binary file, with or without white space before it.
        for file in [&b"age-encryption.org/v1\n-> X25519 abc\n"[..], b"\nage-encryption.org/v1\n", b"", b"\n\n"] {
            assert!(!is_armored(file));
        }
    }

    /// The body rules of Go's reader: full lines of 64 columns, one short last line,
    /// strict base64, nothing after a short line but the END line.
    #[test]
    fn body_lines_as_go_age() {
        let h = std::str::from_utf8(HEADER).unwrap();
        let f = std::str::from_utf8(FOOTER).unwrap();
        let full = "QUJD".repeat(16);
        let ok = |body: &str| decode(format!("{h}\n{body}{f}\n").as_bytes());
        assert_eq!(ok(""), Some(vec![]));
        assert_eq!(ok("QUJD\n"), Some(b"ABC".to_vec()));
        assert_eq!(ok(&format!("{full}\nQQ==\n")).map(|v| v.len()), Some(49));
        assert_eq!(ok(&format!("{full}\n")).map(|v| v.len()), Some(48));
        for (what, body) in [
            ("a short line in the middle", format!("QUJD\n{full}\n")),
            ("two short lines", "QUJD\nQUJD\n".to_string()),
            ("a line over 64 columns", format!("{full}QUJD\n")),
            ("missing padding", "QQ\n".to_string()),
            ("non-zero trailing bits", "QR==\n".to_string()),
            ("a CR inside a line", "QU\rJD\n".to_string()),
            ("a space inside a line", "QU JD\n".to_string()),
            ("a padded 64-column line, then more", format!("{}QQ==\n{full}\n", "QUJD".repeat(15))),
        ] {
            assert!(ok(&body).is_none(), "{what}");
        }
    }
}
