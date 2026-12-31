//! T20: the NIST ACVP and Wycheproof ML-KEM-768 vectors against the pinned ml-kem, and
//! against the reader's own code (`src/pq/mlkem.rs`): the public key for every case with a
//! seed, the shared secret for every decapsulation case with a usable key.
//!
//! Every case in a file is either run (and its expected outcome asserted, rejections
//! included) or skipped with a stated reason. The only skip reason is a parameter set
//! other than ML-KEM-768, which age does not use. Each file must run exactly the number of
//! cases written below, so a parser that silently drops a group goes red.

#![allow(deprecated)] // the expanded key form is deprecated upstream but is what the vectors use

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey};
use ml_kem::{Decapsulate, ExpandedKeyEncoding, FromSeed, KeyExport, MlKem768, Seed, TryKeyInit, B32};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

#[path = "../../../src/pq/mlkem.rs"]
mod own;

/// The reader's own code on one case: the public key of a seed and, with a ciphertext, the
/// shared secret.
fn own_agrees(seed: &[u8], ek: &[u8], ct_and_k: Option<(&[u8], &[u8])>, id: u64) {
    let key = own::DecapKey::from_seed(seed.try_into().expect("seed is 64 bytes"));
    assert!(key.public().as_slice() == ek, "tcId {id}: ek, own code");
    if let Some((ct, k)) = ct_and_k {
        assert!(key.decaps(ct.try_into().expect("1088 bytes")).as_slice() == k, "tcId {id}: K, own code");
    }
}

/// The reader's own decapsulation on a case that comes with an expanded key.
fn own_expanded_agrees(dk: &ExpandedDecapsulationKey, ct: &Ciphertext, k: &[u8], id: u64) {
    let key = own::DecapKey::from_expanded(dk.as_slice().try_into().expect("2400 bytes"));
    assert!(key.decaps(&ct.0).as_slice() == k, "tcId {id}: K, own code");
}

/// Path, SHA-256 (same values as vectors/SOURCES.md), and the ML-KEM-768 cases it must run.
const FILES: &[(&str, &str, usize)] = &[
    ("acvp/ML-KEM-keyGen-FIPS203/internalProjection.json", "1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713", 25),
    ("acvp/ML-KEM-encapDecap-FIPS203/internalProjection.json", "42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055", 55),
    ("wycheproof/mlkem_768_keygen_seed_test.json", "fde5abe284396f4cb3c4610b90d680f0b57782e94c3365c97aee59e24881ebe4", 100),
    ("wycheproof/mlkem_768_test.json", "c59c067ae794c343df575dd90f6f7458f51881b11a22d6e9d8677c8d9ee21e90", 201),
    ("wycheproof/mlkem_768_encaps_test.json", "9d4381f94c40853bba430245b94968b7390d9175aacd9f1ae4e250a71c78b713", 265),
    ("wycheproof/mlkem_768_semi_expanded_decaps_test.json", "e4438ab7d4dd7b6ace7165e45aeed4403082f981f86300c8369f69d3d071060a", 9),
];

#[derive(Default)]
struct Tally {
    ran: usize,
    skipped: BTreeMap<String, usize>,
}

impl Tally {
    fn skip(&mut self, reason: String, n: usize) {
        *self.skipped.entry(reason).or_default() += n;
    }
}

fn load(rel: &str, sha256: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors").join(rel);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"));
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &bytes);
    assert_eq!(hex::encode(digest.as_ref()), sha256, "{rel} is not the file named in SOURCES.md");
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{rel}: bad JSON: {e}"))
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_else(|| panic!("missing string field {key}"))
}

fn bytes(v: &Value, key: &str) -> Vec<u8> {
    hex::decode(s(v, key)).unwrap_or_else(|e| panic!("bad hex in {key}: {e}"))
}

/// Decode a hex field into a fixed-size type. Err carries the decoded length.
fn fixed<T: for<'a> TryFrom<&'a [u8]>>(v: &Value, key: &str) -> Result<T, usize> {
    let b = bytes(v, key);
    T::try_from(b.as_slice()).map_err(|_| b.len())
}

fn tc(t: &Value) -> u64 {
    t["tcId"].as_u64().expect("tcId")
}

fn groups(file: &Value) -> &Vec<Value> {
    file["testGroups"].as_array().expect("testGroups")
}

fn tests(group: &Value) -> &Vec<Value> {
    group["tests"].as_array().expect("tests")
}

/// Splits the ACVP groups: ML-KEM-768 ones are returned, the rest are tallied as skipped.
fn acvp_768<'a>(file: &'a Value, tally: &mut Tally) -> Vec<&'a Value> {
    let mut out = Vec::new();
    for g in groups(file) {
        let ps = s(g, "parameterSet");
        if ps == "ML-KEM-768" {
            out.push(g);
        } else {
            tally.skip(format!("parameter set {ps}, not used by age"), tests(g).len());
        }
    }
    out
}

fn acvp_keygen(file: &Value, t: &mut Tally) {
    for g in acvp_768(file, t) {
        for case in tests(g) {
            let mut seed = bytes(case, "d");
            seed.extend(bytes(case, "z"));
            let seed = Seed::try_from(seed.as_slice()).expect("d || z is 64 bytes");
            let (dk, ek) = MlKem768::from_seed(&seed);
            assert_eq!(ek.to_bytes().as_slice(), bytes(case, "ek").as_slice(), "tcId {}: ek", tc(case));
            assert!(dk.to_expanded_bytes().as_slice() == bytes(case, "dk").as_slice(), "tcId {}: dk", tc(case));
            own_agrees(seed.as_slice(), &bytes(case, "ek"), None, tc(case));
            t.ran += 1;
        }
    }
}

fn acvp_encap_decap(file: &Value, t: &mut Tally) {
    for g in acvp_768(file, t) {
        let function = s(g, "function");
        for case in tests(g) {
            let id = tc(case);
            match function {
                "encapsulation" => {
                    let ek = EncapsulationKey::new_from_slice(&bytes(case, "ek")).expect("valid ek");
                    let m: B32 = fixed(case, "m").expect("m is 32 bytes");
                    let (c, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(c.as_slice(), bytes(case, "c").as_slice(), "tcId {id}: c");
                    assert!(k.as_slice() == bytes(case, "k").as_slice(), "tcId {id}: k");
                }
                // `k` is the expected output for every case, including the modified
                // ciphertexts (testPassed false), where it is the implicit-rejection key.
                // Checked against expectedResults.json at the same upstream commit.
                "decapsulation" => {
                    let dkx: ExpandedDecapsulationKey = fixed(case, "dk").expect("dk is 2400 bytes");
                    let dk = DecapsulationKey::from_expanded(&dkx).expect("valid dk");
                    let c: Ciphertext = fixed(case, "c").expect("c is 1088 bytes");
                    assert!(dk.decapsulate(&c).as_slice() == bytes(case, "k").as_slice(), "tcId {id}: k");
                    own_expanded_agrees(&dkx, &c, &bytes(case, "k"), id);
                }
                // FIPS 203 section 7.3: the hash check on the expanded key.
                "decapsulationKeyCheck" => {
                    let want = case["testPassed"].as_bool().expect("testPassed");
                    let dkx: ExpandedDecapsulationKey = fixed(case, "dk").expect("dk is 2400 bytes");
                    assert_eq!(DecapsulationKey::from_expanded(&dkx).is_ok(), want, "tcId {id}");
                }
                // FIPS 203 section 7.2: the modulus check on the encapsulation key.
                "encapsulationKeyCheck" => {
                    let want = case["testPassed"].as_bool().expect("testPassed");
                    assert_eq!(EncapsulationKey::new_from_slice(&bytes(case, "ek")).is_ok(), want, "tcId {id}");
                }
                other => panic!("tcId {id}: unknown ACVP function {other}"),
            }
            t.ran += 1;
        }
    }
}

/// Wycheproof files hold only ML-KEM-768 here; anything else is a wrong file, not a skip.
fn wycheproof_cases(file: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    for g in groups(file) {
        assert_eq!(s(g, "parameterSet"), "ML-KEM-768");
        out.extend(tests(g));
    }
    let declared = file["numberOfTests"].as_u64().expect("numberOfTests") as usize;
    assert_eq!(out.len(), declared, "numberOfTests disagrees with the groups");
    out
}

fn valid(case: &Value) -> bool {
    match s(case, "result") {
        "valid" => true,
        "invalid" => false,
        other => panic!("tcId {}: result {other} has no rule here", tc(case)),
    }
}

fn comment(case: &Value) -> &str {
    case["comment"].as_str().unwrap_or("")
}

fn has_flag(case: &Value, flag: &str) -> bool {
    case["flags"].as_array().is_some_and(|f| f.iter().any(|x| x == flag))
}

fn wp_keygen(file: &Value, t: &mut Tally) {
    for case in wycheproof_cases(file) {
        assert!(valid(case), "tcId {}: no invalid keygen cases expected", tc(case));
        let seed: Seed = fixed(case, "seed").expect("seed is 64 bytes");
        let (dk, ek) = MlKem768::from_seed(&seed);
        assert_eq!(ek.to_bytes().as_slice(), bytes(case, "ek").as_slice(), "tcId {}: ek", tc(case));
        assert!(dk.to_expanded_bytes().as_slice() == bytes(case, "dk").as_slice(), "tcId {}: dk", tc(case));
        own_agrees(seed.as_slice(), &bytes(case, "ek"), None, tc(case));
        t.ran += 1;
    }
}

fn wp_decaps_from_seed(file: &Value, t: &mut Tally) {
    for case in wycheproof_cases(file) {
        let id = tc(case);
        if valid(case) {
            let seed: Seed = fixed(case, "seed").expect("seed is 64 bytes");
            let (dk, ek) = MlKem768::from_seed(&seed);
            assert_eq!(ek.to_bytes().as_slice(), bytes(case, "ek").as_slice(), "tcId {id}: ek");
            let c: Ciphertext = fixed(case, "c").expect("c is 1088 bytes");
            assert!(dk.decapsulate(&c).as_slice() == bytes(case, "K").as_slice(), "tcId {id}: K");
            own_agrees(seed.as_slice(), &bytes(case, "ek"), Some((c.as_slice(), &bytes(case, "K"))), id);
        } else {
            // Each invalid case is a wrong length; the typed API must refuse exactly that field.
            match comment(case) {
                "Ciphertext too long" | "Ciphertext too short" => {
                    assert!(fixed::<Seed>(case, "seed").is_ok(), "tcId {id}: seed should be fine");
                    let len = fixed::<Ciphertext>(case, "c").expect_err("c must be refused");
                    assert_ne!(len, 1088, "tcId {id}");
                }
                "Private key too long" | "Private key too short" => {
                    let len = fixed::<Seed>(case, "seed").expect_err("seed must be refused");
                    assert_ne!(len, 64, "tcId {id}");
                }
                other => panic!("tcId {id}: invalid case with no rule here: {other}"),
            }
        }
        t.ran += 1;
    }
}

fn wp_encaps(file: &Value, t: &mut Tally) {
    for case in wycheproof_cases(file) {
        let id = tc(case);
        let ek_bytes = bytes(case, "ek");
        let ek = EncapsulationKey::new_from_slice(&ek_bytes);
        if valid(case) {
            let ek = ek.expect("valid ek");
            let m: B32 = fixed(case, "m").expect("m is 32 bytes");
            let (c, k) = ek.encapsulate_deterministic(&m);
            assert_eq!(c.as_slice(), bytes(case, "c").as_slice(), "tcId {id}: c");
            assert!(k.as_slice() == bytes(case, "K").as_slice(), "tcId {id}: K");
        } else {
            assert!(ek.is_err(), "tcId {id}: ek must be refused");
            let right_length = ek_bytes.len() == 1184;
            // A right-length key must be refused by the modulus check, a wrong one by length.
            let named = match comment(case) {
                "Public key is too long" | "Public key is too short" => !right_length,
                "Public key not reduced" => right_length,
                "" => right_length && has_flag(case, "ModulusOverflow"),
                _ => false,
            };
            assert!(named, "tcId {id}: invalid case with no rule here: {}", comment(case));
        }
        t.ran += 1;
    }
}

fn wp_semi_expanded(file: &Value, t: &mut Tally) {
    for case in wycheproof_cases(file) {
        let id = tc(case);
        if valid(case) {
            let dkx: ExpandedDecapsulationKey = fixed(case, "dk").expect("dk is 2400 bytes");
            let dk = DecapsulationKey::from_expanded(&dkx).expect("valid dk");
            let c: Ciphertext = fixed(case, "c").expect("c is 1088 bytes");
            assert!(dk.decapsulate(&c).as_slice() == bytes(case, "K").as_slice(), "tcId {id}: K");
            own_expanded_agrees(&dkx, &c, &bytes(case, "K"), id);
        } else if has_flag(case, "IncorrectCiphertextLength") {
            assert!(fixed::<ExpandedDecapsulationKey>(case, "dk").is_ok(), "tcId {id}");
            let len = fixed::<Ciphertext>(case, "c").expect_err("c must be refused");
            assert_ne!(len, 1088, "tcId {id}");
        } else if has_flag(case, "IncorrectDecapsulationKeyLength") {
            let len = fixed::<ExpandedDecapsulationKey>(case, "dk").expect_err("dk must be refused");
            assert_ne!(len, 2400, "tcId {id}");
        } else if has_flag(case, "InvalidDecapsulationKey") {
            let dkx: ExpandedDecapsulationKey = fixed(case, "dk").expect("dk is 2400 bytes");
            assert!(DecapsulationKey::from_expanded(&dkx).is_err(), "tcId {id}: dk must be refused");
        } else {
            panic!("tcId {id}: invalid case with no rule here: {}", comment(case));
        }
        t.ran += 1;
    }
}

#[test]
fn known_answers() {
    let runners: [fn(&Value, &mut Tally); 6] =
        [acvp_keygen, acvp_encap_decap, wp_keygen, wp_decaps_from_seed, wp_encaps, wp_semi_expanded];
    let mut failures = Vec::new();
    for ((rel, sha, want), run) in FILES.iter().zip(runners) {
        let file = load(rel, sha);
        let mut t = Tally::default();
        run(&file, &mut t);
        let skipped: usize = t.skipped.values().sum();
        println!("{rel}: {} ran, {skipped} skipped", t.ran);
        for (reason, n) in &t.skipped {
            println!("    skipped {n}: {reason}");
        }
        if t.ran == 0 || t.ran != *want {
            failures.push(format!("{rel}: ran {}, expected {want}", t.ran));
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}
