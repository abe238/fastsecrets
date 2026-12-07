//! Minimal Bech32 (BIP-173 checksum constant 1, the variant age uses) with no length limit:
//! a Secure Enclave identity string is about 540 characters, past the 90 of the BIP.

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = hrp.iter().map(|c| c >> 5).collect();
    v.push(0);
    v.extend(hrp.iter().map(|c| c & 31));
    v
}

/// Decodes a Bech32 string. Returns the lowercased HRP and the data bytes, or None when the
/// string is mixed case, has a bad character, a bad checksum, or non-zero padding.
pub fn decode(s: &str) -> Option<(String, Vec<u8>)> {
    let b = s.as_bytes();
    let has_lower = b.iter().any(|c| c.is_ascii_lowercase());
    let has_upper = b.iter().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    if b.iter().any(|&c| !(33..=126).contains(&c)) {
        return None;
    }
    let lower: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let sep = lower.iter().rposition(|&c| c == b'1')?;
    if sep == 0 || sep + 7 > lower.len() {
        return None;
    }
    let hrp = &lower[..sep];
    let mut data5 = Vec::with_capacity(lower.len() - sep - 1);
    for &c in &lower[sep + 1..] {
        data5.push(CHARSET.iter().position(|&x| x == c)? as u8);
    }
    if polymod(hrp_expand(hrp).into_iter().chain(data5.iter().copied())) != 1 {
        return None;
    }
    let payload = &data5[..data5.len() - 6];
    let mut out = Vec::with_capacity(payload.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &v in payload {
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits >= 5 || (acc << (8 - bits)) as u8 != 0 {
        return None;
    }
    Some((String::from_utf8(hrp.to_vec()).ok()?, out))
}

/// Encodes data with a lowercase HRP. The tool encodes only public halves and the chip
/// key's wrapped blobs, when it renders a chip key file (`chipkey::render`).
pub fn encode(hrp: &str, data: &[u8]) -> String {
    let hrp = hrp.to_ascii_lowercase();
    let mut data5 = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data5.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data5.push(((acc << (5 - bits)) & 31) as u8);
    }
    let pm = polymod(
        hrp_expand(hrp.as_bytes())
            .into_iter()
            .chain(data5.iter().copied())
            .chain([0u8; 6]),
    ) ^ 1;
    let mut s = hrp.clone();
    s.push('1');
    for v in data5 {
        s.push(CHARSET[v as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_case() {
        let data: Vec<u8> = (0u8..=40).collect();
        let s = encode("age1tag", &data);
        assert!(s.starts_with("age1tag1"));
        assert_eq!(decode(&s), Some(("age1tag".to_string(), data.clone())));
        assert_eq!(decode(&s.to_ascii_uppercase()), Some(("age1tag".to_string(), data)));
    }

    #[test]
    fn long_strings_have_no_length_limit() {
        let data = vec![0xa5u8; 330];
        let s = encode("AGE-PLUGIN-SE-", &data);
        assert!(s.len() > 500);
        assert_eq!(decode(&s.to_ascii_uppercase()).unwrap().1, data);
    }

    #[test]
    fn rejects_bad_input() {
        let s = encode("age1tag", &[1, 2, 3, 4, 5]);
        // flip one data character
        let mut b = s.clone().into_bytes();
        let i = b.len() - 8;
        b[i] = if b[i] == b'q' { b'p' } else { b'q' };
        assert_eq!(decode(std::str::from_utf8(&b).unwrap()), None);
        // mixed case
        let mut m = s.clone();
        m.replace_range(0..1, "A");
        assert_eq!(decode(&m), None);
        // no separator / too short / bad char
        assert_eq!(decode("noseparator"), None);
        assert_eq!(decode("a1qqqq"), None);
        assert_eq!(decode("age1tag1bbbbbbbbb"), None);
    }

    #[test]
    fn known_vector_from_age_plugin_se() {
        // Public key printed by `age-plugin-se keygen` for a throwaway key (deleted after).
        let r = "age1tag1qtnn37qq9yukh3kejentah7fgacu7ks6u6wnr5694n5uggzphn9zcxe5mm7";
        let (hrp, data) = decode(r).unwrap();
        assert_eq!(hrp, "age1tag");
        assert_eq!(data.len(), 33);
        assert!(data[0] == 2 || data[0] == 3);
        assert_eq!(encode("age1tag", &data), r);
    }
}
