//! Our reading side of a post-quantum file key against the age crate's own, on the same
//! entries: the same file key out, or the same kind of refusal. Keys here are made up.

use age::secrecy::ExposeSecret;
use age::{DecryptError, Recipient as _};
use age_core::format::{FileKey, Stanza};
use base64::{prelude::BASE64_STANDARD_NO_PAD, Engine};
use fastsecrets_core::{generate_key, parse_key_file, FileKey as KeyFile};

/// One key, read by both.
fn key() -> (KeyFile, age::pq::Identity) {
    let (text, recipient) = generate_key();
    let ours = parse_key_file(text.as_bytes()).unwrap();
    let theirs: age::pq::Identity = text.lines().last().unwrap().parse().unwrap();
    assert_eq!(ours.recipient(), recipient);
    (ours, theirs)
}

fn entry(to: &age::pq::Identity, file_key: [u8; 16]) -> Stanza {
    let (mut s, _) = to.to_public().wrap_file_key(&FileKey::new(Box::new(file_key))).unwrap();
    assert_eq!(s.len(), 1);
    s.remove(0)
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Got {
    NotOurs,
    Key([u8; 16]),
    BadHeader,
    OtherError,
}

fn got(id: &dyn age::Identity, s: &Stanza) -> Got {
    match id.unwrap_stanza(s) {
        None => Got::NotOurs,
        Some(Ok(k)) => Got::Key(*k.expose_secret()),
        Some(Err(DecryptError::InvalidHeader)) => Got::BadHeader,
        Some(Err(_)) => Got::OtherError,
    }
}

fn both(k: &(KeyFile, age::pq::Identity), s: &Stanza, what: &str) -> Got {
    let ours = got(k.0.identity(), s);
    assert!(ours == got(&k.1, s), "{what}: not the age crate's answer");
    ours
}

fn enc(s: &Stanza) -> Vec<u8> {
    BASE64_STANDARD_NO_PAD.decode(&s.args[0]).unwrap()
}

fn with_enc(s: &Stanza, enc: &[u8]) -> Stanza {
    Stanza { tag: s.tag.clone(), args: vec![BASE64_STANDARD_NO_PAD.encode(enc)], body: s.body.clone() }
}

#[test]
fn many_keys_and_entries_open_alike() {
    let other = key();
    for i in 0..40u8 {
        let k = key();
        for j in 0..5u8 {
            let want: [u8; 16] = std::array::from_fn(|n| (i * 5 + j) ^ (n as u8 * 17));
            let s = entry(&k.1, want);
            assert_eq!(both(&k, &s, "its own entry"), Got::Key(want));
            assert_eq!(both(&other, &s, "another key's entry"), Got::NotOurs);
        }
    }
}

/// Every single damaged part of an entry gives the age crate's answer.
#[test]
fn damaged_entries_fail_alike() {
    let k = key();
    let good = entry(&k.1, [7; 16]);
    let raw = enc(&good);
    assert_eq!(raw.len(), 1120);
    // A bit in either half of the ciphertext, all over it.
    for i in (0..1120).step_by(13).chain([959, 960, 1087, 1088, 1119]) {
        for bit in [0, 7] {
            let mut e = raw.clone();
            e[i] ^= 1 << bit;
            let g = both(&k, &with_enc(&good, &e), "a flipped bit");
            // Bit 255 of the X25519 share is ignored in the exchange, and still hashed.
            assert_eq!(g, Got::NotOurs, "byte {i} bit {bit}");
        }
    }
    for i in 0..32 {
        let mut s = Stanza { tag: good.tag.clone(), args: good.args.clone(), body: good.body.clone() };
        s.body[i] ^= 1;
        assert_eq!(both(&k, &s, "a damaged body"), Got::NotOurs);
    }
}

#[test]
fn malformed_entries_are_refused_alike() {
    let k = key();
    let good = entry(&k.1, [7; 16]);
    let raw = enc(&good);
    let with = |args: Vec<String>, body: Vec<u8>| Stanza { tag: good.tag.clone(), args, body };
    let arg = good.args[0].clone();
    let mut last_bits = arg.clone().into_bytes();
    // 1120 bytes leave one byte over a whole number of groups, so the last character has
    // four bits that must be zero.
    let n = last_bits.len() - 1;
    last_bits[n] = match last_bits[n] {
        b'A' => b'B',
        b'Q' => b'R',
        b'g' => b'h',
        _ => b'x',
    };
    let cases = [
        ("no argument", with(vec![], good.body.clone())),
        ("two arguments", with(vec![arg.clone(), "x".into()], good.body.clone())),
        ("an empty argument", with(vec![String::new()], good.body.clone())),
        ("one byte short", with_enc(&good, &raw[..1119])),
        ("one byte over", with_enc(&good, &[&raw[..], &[0]].concat())),
        ("padding", with(vec![format!("{arg}==")], good.body.clone())),
        ("loose last bits", with(vec![String::from_utf8(last_bits).unwrap()], good.body.clone())),
        ("not base64", with(vec![arg.replacen(&arg[..1], "*", 1)], good.body.clone())),
        ("the other alphabet", with(vec![format!("-{}", &arg[1..])], good.body.clone())),
        ("a short body", with(vec![arg.clone()], good.body[..31].to_vec())),
        ("a long body", with(vec![arg.clone()], [&good.body[..], &[0]].concat())),
        ("no body", with(vec![arg.clone()], vec![])),
    ];
    for (what, s) in cases {
        assert_eq!(both(&k, &s, what), Got::BadHeader, "{what}");
    }
    for tag in ["mlkem768p256tagv2", "X25519", "mlkem768x2551", "MLKEM768X25519", ""] {
        let s = Stanza { tag: tag.into(), args: good.args.clone(), body: good.body.clone() };
        assert_eq!(both(&k, &s, tag), Got::NotOurs);
    }
}

/// The X25519 shares that give an all-zero secret, whatever the key: refused as a damaged
/// header, as the age test vectors ask.
#[test]
fn low_order_shares_are_refused_alike() {
    let k = key();
    let good = entry(&k.1, [7; 16]);
    let p = |low: u8| {
        let mut b = [0xffu8; 32];
        (b[0], b[31]) = (low, 0x7f);
        b
    };
    let one = {
        let mut b = [0u8; 32];
        b[0] = 1;
        b
    };
    let order8 = hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    let order8b = hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157");
    for (what, share) in [
        ("0", [0u8; 32]),
        ("1", one),
        ("p-1", p(0xec)),
        ("p", p(0xed)),
        ("p+1", p(0xee)),
        ("order 8", order8),
        ("order 8, the other", order8b),
    ] {
        for top in [0, 0x80] {
            let mut e = enc(&good);
            e[1088..].copy_from_slice(&share);
            e[1119] |= top;
            assert_eq!(both(&k, &with_enc(&good, &e), what), Got::BadHeader, "{what}");
        }
    }
}

fn hex(s: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}

/// The key line: what the age crate's parser refuses, ours refuses.
#[test]
fn key_lines_are_read_alike() {
    let (text, _) = generate_key();
    let line = text.lines().last().unwrap();
    let mut lines: Vec<String> = vec![
        line.into(),
        line.to_lowercase(),
        line[..line.len() - 1].into(),
        format!("{line}Q"),
        line.replacen("PQ-1", "PQ-11", 1),
        line.replacen("AGE-SECRET-KEY-PQ-1", "AGE-SECRET-KEY-PQ-1A", 1),
        "AGE-SECRET-KEY-PQ-1".into(),
    ];
    for i in (19..line.len()).step_by(3) {
        let c = if line.as_bytes()[i] == b'Q' { 'P' } else { 'Q' };
        lines.push(format!("{}{c}{}", &line[..i], &line[i + 1..]));
        lines.push(format!("{}{}{}", &line[..i], line[i..=i].to_lowercase(), &line[i + 1..]));
    }
    let mut good = 0;
    for l in &lines {
        let theirs = l.parse::<age::pq::Identity>().ok().map(|k| k.to_public().to_string());
        let ours = parse_key_file(l.as_bytes()).ok().map(|k| k.recipient().to_string());
        assert!(ours == theirs, "a key line read differently");
        good += ours.is_some() as usize;
    }
    // The line itself, and the lower-case swaps that fell on a digit.
    assert!(good >= 1 && good < lines.len() / 2, "{good} of {}", lines.len());
}
