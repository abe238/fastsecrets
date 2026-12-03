//! Parses the `AGE_KEY` identity file the way the `age` CLI does (one identity per
//! non-comment, non-empty line, in file order), keeping only what this tool can decrypt
//! natively. Anything else marks the whole file `unsupported`: the read then fails closed
//! (or, when SECRETS_FAST_AGE names an age binary, every scope is delegated to it), so an
//! identity this parser does not understand can never turn into a different answer.

use std::str::FromStr;

use zeroize::Zeroizing;

use crate::bech32;

/// A Secure Enclave identity that is safe to use natively.
pub struct SeKey {
    /// The key's `dataRepresentation` blob (a handle only this Mac's SE can use).
    pub handle: Zeroizing<Vec<u8>>,
    /// Compressed public point from the `# public key:` comment.
    pub pub33: [u8; 33],
}

pub enum Ident {
    X25519(age::x25519::Identity),
    /// `AGE-SECRET-KEY-PQ-1...`: the hybrid ML-KEM-768 + X25519 key age-keygen 1.4.0 makes
    /// by default.
    Pq(age::pq::Identity),
    Se,
}

pub struct KeyFile {
    /// Identities in file order. `Se` refers to `se`.
    pub order: Vec<Ident>,
    pub se: Option<SeKey>,
    /// Set when some identity cannot be used natively; the reason is reported and logged.
    pub unsupported: Option<&'static str>,
}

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

fn decode_pub33(s: &str) -> Option<[u8; 33]> {
    let (hrp, data) = bech32::decode(s)?;
    // age1tag (what --recipient-type tag writes) and age1se encode the same point.
    if hrp != "age1tag" && hrp != "age1se" {
        return None;
    }
    let a: [u8; 33] = data.try_into().ok()?;
    (a[0] == 2 || a[0] == 3).then_some(a)
}

pub fn parse(bytes: &[u8]) -> KeyFile {
    let mut order = Vec::new();
    let mut se_handles: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    let mut access: Vec<&[u8]> = Vec::new();
    let mut pubs: Vec<&[u8]> = Vec::new();
    // Go age's identity-file limits: 16 MiB in all, and a bufio.Scanner line (with any
    // trailing \r, without the \n) shorter than 64 KiB. Past either, `age -d` fails.
    let mut unsupported = (bytes.len() > 1 << 24).then_some("identity file over 16 MiB");

    for raw in bytes.split(|&b| b == b'\n') {
        if raw.len() >= 64 * 1024 {
            unsupported = unsupported.or(Some("identity file line of 64 KiB or more"));
        }
        // Go's line scanner drops one trailing \r.
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with(b"#") {
            if let Some(v) = line.strip_prefix(b"# access control: ") {
                access.push(v);
            } else if let Some(v) = line.strip_prefix(b"# public key: ") {
                // Only a Secure Enclave public key counts. The comment age-keygen writes
                // above an X25519 or post-quantum key in the same file is not about the SE key.
                if v.starts_with(b"age1tag1") || v.starts_with(b"age1se1") {
                    pubs.push(v);
                }
            }
            continue;
        }
        if line.starts_with(b"AGE-SECRET-KEY-PQ-1") {
            match std::str::from_utf8(line).ok().and_then(|s| age::pq::Identity::from_str(s).ok()) {
                Some(id) => order.push(Ident::Pq(id)),
                None => unsupported = unsupported.or(Some("unparsed post-quantum identity")),
            }
        } else if line.starts_with(b"AGE-SECRET-KEY-1") {
            match std::str::from_utf8(line).ok().and_then(|s| age::x25519::Identity::from_str(s).ok()) {
                Some(id) => order.push(Ident::X25519(id)),
                None => unsupported = unsupported.or(Some("unparsed X25519 identity")),
            }
        } else if line.starts_with(b"AGE-PLUGIN-SE-1") {
            match std::str::from_utf8(line).ok().and_then(bech32::decode) {
                Some((hrp, data)) if hrp == "age-plugin-se-" => {
                    se_handles.push(Zeroizing::new(data));
                    order.push(Ident::Se);
                }
                _ => unsupported = unsupported.or(Some("unparsed SE identity")),
            }
        } else {
            unsupported = unsupported.or(Some("identity type not supported natively"));
        }
    }

    let mut se = None;
    if unsupported.is_none() && !se_handles.is_empty() {
        if se_handles.len() > 1 {
            unsupported = Some("more than one Secure Enclave identity");
        } else if is_pq_handle(&se_handles[0]) {
            unsupported = Some("post-quantum Secure Enclave identity");
        } else if access.is_empty() || access.iter().any(|a| *a != b"none") {
            unsupported = Some("Secure Enclave key whose access control is not none");
        } else {
            let decoded: Vec<Option<[u8; 33]>> = pubs
                .iter()
                .map(|p| std::str::from_utf8(p).ok().and_then(decode_pub33))
                .collect();
            match decoded.first() {
                Some(Some(first)) if decoded.iter().all(|d| d.as_ref() == Some(first)) => {
                    se = Some(SeKey { handle: se_handles.pop().unwrap(), pub33: *first });
                }
                _ => unsupported = Some("SE public key comment missing or ambiguous"),
            }
        }
    }
    if !cfg!(target_os = "macos") && se.is_some() {
        se = None;
        unsupported = Some("Secure Enclave identity on a platform without the Secure Enclave");
    }
    KeyFile { order, se, unsupported }
}

#[cfg(test)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;

    fn x25519_line() -> String {
        age::x25519::Identity::generate().to_string().expose_secret().to_string()
    }

    fn se_file(access: &str, pubc: &str, handle: &[u8]) -> String {
        format!(
            "# created: 2026-01-01T00:00:00Z\n# access control: {access}\n{pubc}\n{}\n",
            bech32::encode("AGE-PLUGIN-SE-", handle).to_ascii_uppercase()
        )
    }

    fn pub_comment() -> (String, [u8; 33]) {
        let mut p = [7u8; 33];
        p[0] = 2;
        (format!("# public key: {}", bech32::encode("age1tag", &p)), p)
    }

    #[test]
    fn x25519_lines_and_comments() {
        let k = format!("# a comment\n\n{}\r\n{}\n", x25519_line(), x25519_line());
        let kf = parse(k.as_bytes());
        assert!(kf.unsupported.is_none());
        assert_eq!(kf.order.len(), 2);
        assert!(kf.se.is_none());
    }

    #[test]
    fn post_quantum_identity_is_native() {
        let pq = age::pq::Identity::generate();
        let k = format!("{}\n{}\n", x25519_line(), pq.to_string().expose_secret());
        let kf = parse(k.as_bytes());
        assert!(kf.unsupported.is_none());
        assert!(matches!(kf.order[..], [Ident::X25519(_), Ident::Pq(_)]));
    }

    #[test]
    fn unknown_lines_are_unsupported() {
        for bad in [
            "AGE-PLUGIN-YUBIKEY-1QQQQQQ",
            " AGE-SECRET-KEY-1ABC",
            "AGE-SECRET-KEY-1NOTVALID",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "AGE-SECRET-KEY-PQ-1QQQQ",
            "age-secret-key-pq-1qqqq",
        ] {
            let kf = parse(format!("{}\n{bad}\n", x25519_line()).as_bytes());
            assert!(kf.unsupported.is_some(), "{bad}");
        }
    }

    /// Go age reads the identity file with a bufio.Scanner (64 KiB token limit) and caps
    /// it at 16 MiB; past either, `age -d -i` fails. Probed with age 1.3.2: a line of
    /// 65535 bytes (a trailing \r counts, the \n does not) works, 65536 fails.
    #[test]
    fn go_scanner_limits_are_unsupported() {
        let k = x25519_line();
        let ok = |l: usize| [b"#".repeat(l).as_slice(), b"\n", k.as_bytes(), b"\n"].concat();
        assert!(parse(&ok(65535)).unsupported.is_none());
        assert!(parse(&ok(65536)).unsupported.is_some());
        let cr = [b"#".repeat(65535).as_slice(), b"\r\n", k.as_bytes(), b"\n"].concat();
        assert!(parse(&cr).unsupported.is_some());
        let last = |l: usize| [k.as_bytes(), b"\n", b"#".repeat(l).as_slice()].concat();
        assert!(parse(&last(65535)).unsupported.is_none());
        assert!(parse(&last(65536)).unsupported.is_some());
        // 16 MiB + 1 byte in short comment lines
        let mut big = [k.as_bytes(), b"\n"].concat();
        while big.len() <= 1 << 24 {
            big.extend_from_slice(&[b"#".repeat(1023).as_slice(), b"\n"].concat());
        }
        big.truncate((1 << 24) + 1);
        assert!(parse(&big).unsupported.is_some());
        big.truncate(1 << 24);
        assert!(parse(&big).unsupported.is_none());
    }

    #[test]
    fn se_identity_needs_access_none_and_one_public_key() {
        let (pc, p) = pub_comment();
        let h = [0x30u8, 0x82, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let kf = parse(se_file("none", &pc, &h).as_bytes());
        if cfg!(target_os = "macos") {
            assert!(kf.unsupported.is_none());
            let se = kf.se.unwrap();
            assert_eq!(se.pub33, p);
            assert_eq!(&se.handle[..], &h);
        } else {
            assert!(kf.unsupported.is_some());
        }
        assert!(parse(se_file("passcode", &pc, &h).as_bytes()).unsupported.is_some());
        assert!(parse(se_file("none", "# public key: nope", &h).as_bytes()).unsupported.is_some());
        assert!(parse(se_file("none", "# no public key here", &h).as_bytes()).unsupported.is_some());
        // two different SE public keys: ambiguous; an X25519 key with its own comment: fine
        let mut q = [9u8; 33];
        q[0] = 3;
        let two_pubs = format!("{pc}\n# public key: {}", bech32::encode("age1se", &q));
        assert!(parse(se_file("none", &two_pubs, &h).as_bytes()).unsupported.is_some());
        let x = age::x25519::Identity::generate();
        let with_x = format!("{}# public key: {}\n{}\n", se_file("none", &pc, &h), x.to_public(), x.to_string().expose_secret());
        let kf = parse(with_x.as_bytes());
        if cfg!(target_os = "macos") {
            assert!(kf.unsupported.is_none(), "{:?}", kf.unsupported);
            assert!(matches!(kf.order[..], [Ident::Se, Ident::X25519(_)]) && kf.se.is_some());
        }
        let two = format!("{}{}", se_file("none", &pc, &h), se_file("none", &pc, &h));
        assert!(parse(two.as_bytes()).unsupported.is_some());
        // post-quantum (length-prefixed) handle
        let pq = [0u8, 2, 9, 9, 0, 1, 5];
        assert!(is_pq_handle(&pq));
        assert!(!is_pq_handle(&h));
        assert!(parse(se_file("none", &pc, &pq).as_bytes()).unsupported.is_some());
    }
}
