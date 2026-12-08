//! The post-quantum chip key file: the layout age-plugin-se 0.3.0 writes for
//! `keygen --pq --access-control none` (Plugin.swift `generateKey`, lines 70 to 87):
//!
//! ```text
//! # created: <time>
//! # access control: none
//! # public key: age1se1...                      the P-256 half alone, compressed (classic)
//! # public key (post-quantum): age1tagpq1...    the recipient
//! AGE-PLUGIN-SE-1...                            u16 length, P-256 blob, u16 length, ML-KEM-768 blob
//! ```
//!
//! Pure data and pure Rust, on every platform: no chip is asked here. The reader takes a
//! chip key only on a Mac (`keyfile::parse`). Every refusal names a line number and never
//! any part of the file.

// `let _ = timing::Guard::enter();` would drop the guard at once, and no test could see it.
#![deny(let_underscore_drop)]

use std::fmt;

use zeroize::Zeroizing;

use crate::pq::timing;
use crate::{bech32, p256tag, pq};

/// Bytes of an ML-KEM-768 public key.
pub const MLKEM_PUBLIC: usize = 1184;
/// Bytes of a P-256 point in x9.63 form (04, x, y).
pub const P256_X963: usize = 65;
/// Bytes of a post-quantum chip recipient: the ML-KEM-768 public key, then the P-256 point.
pub const RECIPIENT_BYTES: usize = MLKEM_PUBLIC + P256_X963;

/// The smallest and the largest wrapped key accepted, for each half. The Secure Enclave's
/// blobs measured 324 bytes (P-256) and 1,489 bytes (ML-KEM-768) in W0; the test-keys
/// build's software keys are 97 bytes (P-256, x9.63 private form) and 64 bytes (ML-KEM-768
/// seed). The upper bound keeps the helper's request small and fixed in size (one blob and
/// four ciphertexts under 9 KiB, well inside a pipe's buffer); it leaves 2.7 times the
/// measured ML-KEM blob for a later chip whose blob grows. The lower bound refuses an empty
/// or nearly empty half outright.
pub const MIN_BLOB: usize = 32;
pub const MAX_BLOB: usize = 4096;

const KEY_PREFIX: &str = "AGE-PLUGIN-SE-1";
const KEY_HRP: &str = "age-plugin-se-";
const RECIPIENT_HRP: &str = "age1tagpq";
/// The plain `# public key:` line follows the plugin's `--recipient-type`: `se` (its
/// default) or `tag` (Plugin.swift lines 71 and 617). Both carry the same 33 bytes.
const CLASSIC_HRPS: [&str; 2] = ["age1se", "age1tag"];

// Comment prefixes, as bytes: a comment may hold any bytes, so they are compared raw.
const ACCESS: &[u8] = b"# access control";
const ACCESS_NONE: &[u8] = b"# access control: none";
const PQ_PUBLIC: &[u8] = b"# public key (post-quantum)";
const PQ_PUBLIC_VALUE: &[u8] = b"# public key (post-quantum): ";
const PUBLIC: &[u8] = b"# public key";
const PUBLIC_VALUE: &[u8] = b"# public key: ";

/// A post-quantum chip key read from its key file. The two blobs are wrapped by this Mac's
/// Secure Enclave (or, in the test-keys build only, software keys). `Debug` shows the
/// recipient only.
pub struct ChipKey {
    p256_blob: Zeroizing<Vec<u8>>,
    mlkem_blob: Zeroizing<Vec<u8>>,
    public: Box<[u8; RECIPIENT_BYTES]>,
    recipient: String,
}

impl ChipKey {
    pub fn p256_blob(&self) -> &[u8] {
        &self.p256_blob
    }
    pub fn mlkem_blob(&self) -> &[u8] {
        &self.mlkem_blob
    }
    /// The recipient's bytes: the ML-KEM-768 public key, then the P-256 point.
    pub fn public(&self) -> &[u8; RECIPIENT_BYTES] {
        &self.public
    }
    pub fn mlkem_public(&self) -> &[u8] {
        &self.public[..MLKEM_PUBLIC]
    }
    pub fn p256_x963(&self) -> [u8; P256_X963] {
        let mut p = [0u8; P256_X963];
        p.copy_from_slice(&self.public[MLKEM_PUBLIC..]);
        p
    }
    /// The recipient line (`age1tagpq1...`), the only public key a chip key has here.
    pub fn recipient(&self) -> &str {
        &self.recipient
    }
}

impl fmt::Debug for ChipKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChipKey").field("recipient", &self.recipient).finish_non_exhaustive()
    }
}

/// The two wrapped blobs of a post-quantum chip identity payload: a 2-byte length, the
/// P-256 blob, a 2-byte length, the ML-KEM-768 blob, nothing after. Mirrors
/// `Identity.parseData` in Plugin.swift (lines 671 to 703). None for any other shape.
pub fn split_payload(d: &[u8]) -> Option<(&[u8], &[u8])> {
    let n1 = usize::from(u16::from_be_bytes([*d.first()?, *d.get(1)?]));
    let rest = d.get(2..)?;
    let (p256, rest) = (rest.get(..n1)?, rest.get(n1..)?);
    let n2 = usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?]));
    let mlkem = rest.get(2..)?;
    (mlkem.len() == n2).then_some((p256, mlkem))
}

/// The recipient's bytes when `s` is a valid post-quantum chip recipient: 1,249 bytes, the
/// P-256 half a point on the curve in x9.63 form, and the whole a key the age crate takes
/// as a recipient (which checks the ML-KEM-768 half).
fn recipient_bytes(s: &str) -> Option<Box<[u8; RECIPIENT_BYTES]>> {
    let (hrp, data) = bech32::decode(s)?;
    if hrp != RECIPIENT_HRP || data.len() != RECIPIENT_BYTES {
        return None;
    }
    p256tag::share_point(&data[MLKEM_PUBLIC..])?;
    s.parse::<age::tagpq::Recipient>().ok()?;
    let mut b = Box::new([0u8; RECIPIENT_BYTES]);
    b.copy_from_slice(&data);
    Some(b)
}

/// A comment's value after `prefix`, as printable ASCII with no space; None otherwise.
fn value<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a str> {
    let v = line.strip_prefix(prefix)?;
    std::str::from_utf8(v).ok().filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_graphic()))
}

/// Reads a key file that holds one post-quantum chip key. Lines are read by the core's
/// own line readers (`pq::key_file_lines`, `pq::key_file_comments`), so this can never
/// count lines differently from the file key parser. Errors name a line, never its content.
pub fn parse(bytes: &[u8]) -> Result<ChipKey, String> {
    let _timing = timing::Guard::enter();
    let mut keys = pq::key_file_lines(bytes);
    let (n, line) = keys.next().ok_or("no key in the key file")?;
    if let Some((n2, _)) = keys.next() {
        return Err(format!("line {n2}: a second key; a key file holds one key"));
    }
    let line = std::str::from_utf8(line)
        .ok()
        .filter(|l| l.starts_with(KEY_PREFIX) && l.bytes().all(|b| b.is_ascii_graphic()))
        .ok_or_else(|| format!("line {n}: not a chip key"))?;
    let (hrp, payload) = bech32::decode(line).ok_or_else(|| format!("line {n}: a damaged chip key"))?;
    let payload = Zeroizing::new(payload);
    if hrp != KEY_HRP {
        return Err(format!("line {n}: a damaged chip key"));
    }
    let Some((p256, mlkem)) = split_payload(&payload) else {
        return Err(format!("line {n}: a classic chip key; this version reads post-quantum keys only"));
    };
    for (what, blob) in [("P-256", p256), ("ML-KEM-768", mlkem)] {
        if !(MIN_BLOB..=MAX_BLOB).contains(&blob.len()) {
            return Err(format!(
                "line {n}: the chip key's wrapped {what} key is {} bytes, outside {MIN_BLOB} to {MAX_BLOB}",
                blob.len()
            ));
        }
    }

    // The comments this format keeps facts in. Each is matched on its leading words, so a
    // line that names one but is spelled another way still counts, and is then refused.
    let (mut access, mut pq_public, mut public) = (Vec::new(), Vec::new(), Vec::new());
    for (cn, c) in pq::key_file_comments(bytes) {
        if c.starts_with(ACCESS) {
            access.push((cn, c));
        } else if c.starts_with(PQ_PUBLIC) {
            pq_public.push((cn, c));
        } else if c.starts_with(PUBLIC) {
            public.push((cn, c));
        }
    }
    // Access control first: a key that may ask for Touch ID or a passcode is refused before
    // anything else about it matters (plan 5.2 item 4).
    match access.as_slice() {
        [] => return Err(format!("line {n}: a chip key with no '# access control:' line; only access control 'none' is read")),
        [(cn, c)] => {
            if *c != ACCESS_NONE {
                return Err(format!(
                    "line {cn}: access control other than 'none'; a chip key that may ask for Touch ID or a passcode is not read"
                ));
            }
        }
        [_, (cn, _), ..] => return Err(format!("line {cn}: a second '# access control:' line")),
    }
    let (rn, rline) = match pq_public.as_slice() {
        [] => return Err(format!("line {n}: a chip key with no '# public key (post-quantum):' line")),
        [one] => *one,
        [_, (cn, _), ..] => return Err(format!("line {cn}: a second '# public key (post-quantum):' line")),
    };
    let recipient = value(rline, PQ_PUBLIC_VALUE).ok_or_else(|| format!("line {rn}: not a post-quantum chip recipient"))?;
    let public_bytes = recipient_bytes(recipient).ok_or_else(|| format!("line {rn}: not a valid post-quantum chip recipient"))?;
    let (cn, cline) = match public.as_slice() {
        [] => return Err(format!("line {n}: a chip key with no '# public key:' line")),
        [one] => *one,
        [_, (cn, _), ..] => return Err(format!("line {cn}: a second '# public key:' line")),
    };
    let mut x963 = [0u8; P256_X963];
    x963.copy_from_slice(&public_bytes[MLKEM_PUBLIC..]);
    let same = value(cline, PUBLIC_VALUE)
        .and_then(bech32::decode)
        .is_some_and(|(hrp, p33)| CLASSIC_HRPS.contains(&hrp.as_str()) && p256tag::compress(&x963).is_some_and(|c| c[..] == p33[..]));
    if !same {
        return Err(format!("line {cn}: the '# public key:' line is not the P-256 half of the post-quantum key"));
    }
    Ok(ChipKey {
        p256_blob: Zeroizing::new(p256.to_vec()),
        mlkem_blob: Zeroizing::new(mlkem.to_vec()),
        recipient: recipient.to_string(),
        public: public_bytes,
    })
}

/// True when `bytes` holds exactly one key line and it is a post-quantum chip key line (the
/// identity payload has the two length-prefixed blobs). Nothing else is checked: `parse`
/// says what is wrong with it.
pub fn is_pq_chip_file(bytes: &[u8]) -> bool {
    let _timing = timing::Guard::enter();
    let mut keys = pq::key_file_lines(bytes);
    let (Some((_, line)), None) = (keys.next(), keys.next()) else { return false };
    let Some(line) = std::str::from_utf8(line).ok().filter(|l| l.starts_with(KEY_PREFIX)) else { return false };
    bech32::decode(line).is_some_and(|(hrp, d)| {
        let d = Zeroizing::new(d);
        hrp == KEY_HRP && split_payload(&d).is_some()
    })
}

/// Renders the key file for a chip key from its two wrapped blobs and its two public
/// halves, in exactly the layout age-plugin-se 0.3.0 writes with `-o` (the plain public
/// key line in its default `se` form). `key new` (W4) uses it. The text holds the wrapped
/// blobs, so it is zeroized on drop. Errors are fixed text.
pub fn render(
    p256_blob: &[u8],
    mlkem_blob: &[u8],
    mlkem_public: &[u8],
    p256_x963: &[u8],
    created_unix: i64,
) -> Result<(Zeroizing<String>, String), String> {
    for blob in [p256_blob, mlkem_blob] {
        if !(MIN_BLOB..=MAX_BLOB).contains(&blob.len()) {
            return Err(format!("a wrapped key outside {MIN_BLOB} to {MAX_BLOB} bytes"));
        }
    }
    if mlkem_public.len() != MLKEM_PUBLIC {
        return Err("the ML-KEM-768 public key is not 1,184 bytes".into());
    }
    let x963: [u8; P256_X963] = p256_x963.try_into().map_err(|_| "the P-256 public key is not 65 bytes".to_string())?;
    let p33 = p256tag::compress(&x963)
        .filter(|_| p256tag::share_point(&x963).is_some())
        .ok_or("the P-256 public key is not a point on the curve")?;
    let recipient = bech32::encode(RECIPIENT_HRP, &[mlkem_public, &x963[..]].concat());
    recipient_bytes(&recipient).ok_or("not a valid post-quantum chip recipient")?;
    let classic = bech32::encode(CLASSIC_HRPS[0], &p33);
    let mut payload = Zeroizing::new(Vec::with_capacity(4 + p256_blob.len() + mlkem_blob.len()));
    payload.extend_from_slice(&(p256_blob.len() as u16).to_be_bytes());
    payload.extend_from_slice(p256_blob);
    payload.extend_from_slice(&(mlkem_blob.len() as u16).to_be_bytes());
    payload.extend_from_slice(mlkem_blob);
    // Both texts of the payload are zeroized: the lowercase one too, not only the line.
    let lower = Zeroizing::new(bech32::encode(KEY_HRP, &payload));
    let line = Zeroizing::new(lower.to_ascii_uppercase());
    let head = format!(
        "# created: {}\n# access control: none\n# public key: {classic}\n# public key (post-quantum): {recipient}\n",
        crate::util::utc_stamp(created_unix)
    );
    let mut text = Zeroizing::new(String::with_capacity(head.len() + line.len() + 1));
    text.push_str(&head);
    text.push_str(&line);
    text.push('\n');
    Ok((text, recipient))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The c2sp.org/age test recipient (`age` crate 0.13.0 `tagpq::tests::TEST_RECIPIENT`,
    /// also in crates/core/tests): a real post-quantum chip recipient whose private halves
    /// nobody here has. Public test data.
    pub(crate) fn example_public() -> (Vec<u8>, [u8; 65]) {
        let r = include_str!("../crates/core/tests/chip-example.recipient").trim();
        let (_, d) = bech32::decode(r).unwrap();
        (d[..MLKEM_PUBLIC].to_vec(), d[MLKEM_PUBLIC..].try_into().unwrap())
    }

    /// Made-up blobs: filler bytes, no key inside.
    fn blobs() -> (Vec<u8>, Vec<u8>) {
        ((0..324u32).map(|i| (i * 7 + 1) as u8).collect(), (0..1489u32).map(|i| (i * 13 + 5) as u8).collect())
    }

    fn rendered() -> (String, String) {
        let (p, m) = blobs();
        let (mpub, x963) = example_public();
        let (t, r) = render(&p, &m, &mpub, &x963, 1_764_633_600).unwrap();
        (t.to_string(), r)
    }

    /// Replaces line `i` (0-based) of a rendered file.
    fn with_line(text: &str, i: usize, new: &str) -> String {
        let mut l: Vec<&str> = text.lines().collect();
        l[i] = new;
        l.join("\n") + "\n"
    }

    fn without_line(text: &str, i: usize) -> String {
        let mut l: Vec<&str> = text.lines().collect();
        l.remove(i);
        l.join("\n") + "\n"
    }

    /// One character of `s` changed to another valid bech32 character, never the same one.
    fn changed_char(s: &str, at: usize) -> String {
        let mut b = s.as_bytes().to_vec();
        b[at] = if b[at] == b'q' || b[at] == b'Q' { if b[at] == b'q' { b'p' } else { b'P' } } else if b[at].is_ascii_uppercase() { b'Q' } else { b'q' };
        String::from_utf8(b).unwrap()
    }

    /// The layout fixture the W0 evidence asks for (`evidence/w0-roundtrip/README.md`):
    /// exactly the lines the stock plugin writes, with made-up blobs, and the parser takes
    /// it back whole.
    #[test]
    fn the_rendered_layout_is_the_plugins_and_reads_back() {
        let (text, recipient) = rendered();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "# created: 2025-12-02T00:00:00Z");
        assert_eq!(lines[1], "# access control: none");
        assert!(lines[2].starts_with("# public key: age1se1"));
        assert_eq!(lines[3], format!("# public key (post-quantum): {recipient}"));
        assert!(lines[4].starts_with("AGE-PLUGIN-SE-1") && lines[4] == lines[4].to_ascii_uppercase());
        assert!(text.ends_with('\n') && !text.ends_with("\n\n"));
        assert_eq!(recipient, include_str!("../crates/core/tests/chip-example.recipient").trim());
        let k = parse(text.as_bytes()).unwrap();
        let (p, m) = blobs();
        assert!(k.p256_blob() == &p[..] && k.mlkem_blob() == &m[..]);
        let (mpub, x963) = example_public();
        assert!(k.mlkem_public() == &mpub[..] && k.p256_x963() == x963);
        assert_eq!(k.recipient(), recipient);
        assert!(!format!("{k:?}").contains("AGE-PLUGIN"));
        // The plugin prints the same text to standard output with one more blank line,
        // and writes CRLF on no system; both still read.
        assert!(parse(format!("{text}\n").as_bytes()).is_ok());
        assert!(parse(text.replace('\n', "\r\n").as_bytes()).is_ok());
        // `--recipient-type tag`: the plain line in its age1tag form.
        let (_, x963) = example_public();
        let tag = bech32::encode("age1tag", &p256tag::compress(&x963).unwrap());
        assert!(parse(with_line(&text, 2, &format!("# public key: {tag}")).as_bytes()).is_ok());
        // Order of the comment lines does not matter.
        let mut l: Vec<&str> = text.lines().collect();
        l.swap(1, 3);
        assert!(parse((l.join("\n") + "\n").as_bytes()).is_ok());
    }

    /// One row per rule of contract item 1. Every refusal names a line and holds no part
    /// of the file.
    #[test]
    fn the_chip_key_file_table() {
        let (text, recipient) = rendered();
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let (_, x963) = example_public();
        let p33 = p256tag::compress(&x963).unwrap();
        let mut other33 = p33;
        other33[0] ^= 1; // the other point with the same x: never the same key
        let other_plain = bech32::encode("age1se", &other33);
        let file_key_recipient = pq::generate_key().1;
        let (p, m) = blobs();
        let pq_chip = |p: &[u8], m: &[u8]| {
            let mut d = (p.len() as u16).to_be_bytes().to_vec();
            d.extend_from_slice(p);
            d.extend_from_slice(&(m.len() as u16).to_be_bytes());
            d.extend_from_slice(m);
            bech32::encode("AGE-PLUGIN-SE-", &d).to_ascii_uppercase()
        };
        let classic_chip = bech32::encode("AGE-PLUGIN-SE-", &[0x30u8, 0x82, 1, 2, 3, 4, 5, 6, 7, 8, 9]).to_ascii_uppercase();
        let cases: Vec<(&str, String, &str)> = vec![
            ("recipient in the plain comment only (the spike's first reading)",
             without_line(&with_line(&text, 2, &lines[3].replace("public key (post-quantum)", "public key")), 3),
             "line 4: a chip key with no '# public key (post-quantum):' line"),
            ("recipient in the wrong comment, plain line holding it", with_line(&text, 2, &format!("# public key: {recipient}")),
             "line 3: the '# public key:' line is not the P-256 half"),
            ("a wrong P-256 comment", with_line(&text, 2, &format!("# public key: {other_plain}")),
             "line 3: the '# public key:' line is not the P-256 half"),
            ("a file key's recipient in the plain comment", with_line(&text, 2, &format!("# public key: {file_key_recipient}")),
             "line 3: the '# public key:' line is not the P-256 half"),
            ("no plain comment", without_line(&text, 2), "line 4: a chip key with no '# public key:' line"),
            ("two plain comments", with_line(&text, 0, &lines[2]), "line 3: a second '# public key:' line"),
            ("two post-quantum comments", with_line(&text, 0, &lines[3]), "line 4: a second '# public key (post-quantum):' line"),
            ("access control missing", without_line(&text, 1), "line 4: a chip key with no '# access control:' line"),
            ("access control twice", with_line(&text, 0, "# access control: none"), "line 2: a second '# access control:' line"),
            ("access control passcode", with_line(&text, 1, "# access control: passcode"), "line 2: access control other than 'none'"),
            ("access control any biometry or passcode", with_line(&text, 1, "# access control: any biometry or passcode"),
             "line 2: access control other than 'none'"),
            ("access control spelled without the space", with_line(&text, 1, "# access control:none"), "line 2: access control other"),
            ("access control with a trailing space", with_line(&text, 1, "# access control: none "), "line 2: access control other"),
            ("recipient damaged", with_line(&text, 3, &changed_char(&lines[3], lines[3].len() - 3)), "line 4: not a valid post-quantum chip recipient"),
            ("recipient of another type", with_line(&text, 3, &format!("# public key (post-quantum): {file_key_recipient}")),
             "line 4: not a valid post-quantum chip recipient"),
            ("recipient with nothing after the colon", with_line(&text, 3, "# public key (post-quantum): "),
             "line 4: not a post-quantum chip recipient"),
            ("a classic chip key", with_line(&text, 4, &classic_chip), "line 5: a classic chip key"),
            ("two key lines", format!("{text}{}\n", lines[4]), "line 6: a second key"),
            ("a damaged key line", with_line(&text, 4, &changed_char(&lines[4], 40)), "line 5: a damaged chip key"),
            ("a P-256 blob too short", with_line(&text, 4, &pq_chip(&p[..MIN_BLOB - 1], &m)), "line 5: the chip key's wrapped P-256 key is 31 bytes"),
            ("an ML-KEM blob too long", with_line(&text, 4, &pq_chip(&p, &vec![7u8; MAX_BLOB + 1])),
             "line 5: the chip key's wrapped ML-KEM-768 key is 4097 bytes"),
            ("a key line with a space after it", with_line(&text, 4, &format!("{} ", lines[4])), "line 5: not a chip key"),
            ("no key line", without_line(&text, 4), "no key in the key file"),
        ];
        for (what, file, want) in &cases {
            let e = parse(file.as_bytes()).unwrap_err();
            assert!(e.contains(want), "{what}: {e}");
            // The file's data (keys, recipients, the time) never shows; the comment names
            // in the reasons are our own fixed text.
            let lower = e.to_ascii_lowercase();
            assert!(!lower.contains("age1") && !lower.contains("age-plugin") && !e.contains("2025-12"), "{what}: file text in the reason");
        }
        // The edges of the blob bounds read.
        for (pl, ml) in [(MIN_BLOB, MIN_BLOB), (MAX_BLOB, MAX_BLOB), (97, 64)] {
            assert!(parse(with_line(&text, 4, &pq_chip(&vec![1u8; pl], &vec![2u8; ml])).as_bytes()).is_ok(), "{pl} {ml}");
        }
        assert!(is_pq_chip_file(text.as_bytes()));
        assert!(!is_pq_chip_file(with_line(&text, 4, &classic_chip).as_bytes()));
        assert!(!is_pq_chip_file(format!("{text}{}\n", lines[4]).as_bytes()));
    }

    /// `render` refuses what `parse` would refuse, so `key new` cannot write a file that
    /// does not read.
    #[test]
    fn render_refuses_bad_halves() {
        let (p, m) = blobs();
        let (mpub, x963) = example_public();
        assert!(render(&p[..10], &m, &mpub, &x963, 0).is_err());
        assert!(render(&p, &m, &mpub[1..], &x963, 0).is_err());
        let mut off = x963;
        off[64] ^= 1;
        assert!(render(&p, &m, &mpub, &off, 0).is_err());
        let mut hybrid = x963;
        hybrid[0] = 6 | (x963[64] & 1);
        assert!(render(&p, &m, &mpub, &hybrid, 0).is_err());
    }

    /// `parse` takes the timing guard (it handles the wrapped key blobs).
    #[test]
    fn parse_takes_the_timing_guard() {
        let (text, _) = rendered();
        let n = timing::entered();
        assert!(parse(text.as_bytes()).is_ok());
        assert_eq!(timing::entered(), n + 1);
        let n = timing::entered();
        assert!(is_pq_chip_file(text.as_bytes()));
        assert_eq!(timing::entered(), n + 1);
    }
}
