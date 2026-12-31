//! T21, the ML-KEM half: the pinned ml-kem against aws-lc-rs, crosswise, on random keys.
//!
//! Secrets are compared with `assert!`, never `assert_eq!`, so a failure prints no key
//! material.

#![allow(deprecated)] // the expanded key form is the only one aws-lc-rs takes

use aws_lc_rs::kem::{
    Ciphertext as AwsCiphertext, DecapsulationKey as AwsDk, EncapsulationKey as AwsEk, ML_KEM_768,
};
use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey, ExpandedDecapsulationKey};
use ml_kem::{Decapsulate, ExpandedKeyEncoding, FromSeed, KeyExport, MlKem768, Seed, TryKeyInit, B32};

#[path = "../../../src/pq/mlkem.rs"]
mod own;

const ROUNDS: usize = 1000;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("system random");
    b
}

/// Flips one random bit, so the ciphertext stays the right length but takes the
/// implicit-rejection path.
fn mutate(ct: &[u8]) -> Vec<u8> {
    let mut out = ct.to_vec();
    let r = u32::from_le_bytes(random::<4>()) as usize;
    let i = (r >> 3) % out.len();
    out[i] ^= 1 << (r & 7);
    out
}

/// Decapsulates the same ciphertext bytes on both sides with the same key.
fn both_decapsulate(ours: &DecapsulationKey, theirs: &AwsDk, ct: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let c = Ciphertext::try_from(ct).expect("1088 bytes");
    let a = ours.decapsulate(&c).to_vec();
    let b = theirs.decapsulate(AwsCiphertext::from(ct)).expect("aws-lc-rs decapsulate").as_ref().to_vec();
    (a, b)
}

#[test]
fn ml_kem_keys_aws_lc_wraps() {
    for round in 0..ROUNDS {
        let seed = Seed::from(random::<64>());
        let (dk, ek) = MlKem768::from_seed(&seed);

        let aws_ek = AwsEk::new(&ML_KEM_768, ek.to_bytes().as_slice()).expect("aws-lc-rs takes our ek");
        let (ct, aws_ss) = aws_ek.encapsulate().expect("aws-lc-rs encapsulate");
        let c = Ciphertext::try_from(ct.as_ref()).expect("1088 bytes");
        assert!(dk.decapsulate(&c).as_slice() == aws_ss.as_ref(), "round {round}: shared secrets differ");

        // The same key on the aws-lc-rs side, for the implicit-rejection comparison.
        let aws_dk = AwsDk::new(&ML_KEM_768, dk.to_expanded_bytes().as_slice()).expect("aws-lc-rs takes our dk");
        let (a, b) = both_decapsulate(&dk, &aws_dk, ct.as_ref());
        assert!(a == b && a.as_slice() == aws_ss.as_ref(), "round {round}: valid ciphertext");
        let (a, b) = both_decapsulate(&dk, &aws_dk, &mutate(ct.as_ref()));
        assert!(a == b, "round {round}: implicit rejection differs");
        assert!(a.as_slice() != aws_ss.as_ref(), "round {round}: mutated ciphertext gave the real secret");
    }
    println!("ml-kem keys, aws-lc-rs wraps: {ROUNDS} rounds, plus {ROUNDS} mutated ciphertexts");
}

#[test]
fn aws_lc_keys_ml_kem_wraps() {
    for round in 0..ROUNDS {
        let aws_dk = AwsDk::generate(&ML_KEM_768).expect("aws-lc-rs generate");
        let ek_bytes = aws_dk.encapsulation_key().and_then(|e| e.key_bytes()).expect("aws-lc-rs ek");
        let ek = EncapsulationKey::new_from_slice(ek_bytes.as_ref()).expect("ml-kem takes their ek");

        let m = B32::from(random::<32>());
        let (ct, ss) = ek.encapsulate_deterministic(&m);
        let aws_ss = aws_dk.decapsulate(AwsCiphertext::from(ct.as_slice())).expect("aws-lc-rs decapsulate");
        assert!(ss.as_slice() == aws_ss.as_ref(), "round {round}: shared secrets differ");

        // The same key on the ml-kem side, for the implicit-rejection comparison.
        let dk_bytes = aws_dk.key_bytes().expect("aws-lc-rs dk bytes");
        let dkx = ExpandedDecapsulationKey::try_from(dk_bytes.as_ref()).expect("2400 bytes");
        let dk = DecapsulationKey::from_expanded(&dkx).expect("ml-kem takes their dk");
        let (a, b) = both_decapsulate(&dk, &aws_dk, ct.as_slice());
        assert!(a == b && a.as_slice() == ss.as_slice(), "round {round}: valid ciphertext");
        let (a, b) = both_decapsulate(&dk, &aws_dk, &mutate(ct.as_slice()));
        assert!(a == b, "round {round}: implicit rejection differs");
        assert!(a.as_slice() != ss.as_slice(), "round {round}: mutated ciphertext gave the real secret");
    }
    println!("aws-lc-rs keys, ml-kem wraps: {ROUNDS} rounds, plus {ROUNDS} mutated ciphertexts");
}

/// The reader's own decapsulation (`src/pq/mlkem.rs`) against both, on random keys: the same
/// public key, the same secret for a ciphertext aws-lc-rs made, for the same one with a bit
/// flipped, and for random bytes and the two extremes (implicit rejection in all of those).
#[test]
fn own_code_agrees_with_both() {
    for round in 0..ROUNDS {
        let seed = random::<64>();
        let key = own::DecapKey::from_seed(&seed);
        let (dk, ek) = MlKem768::from_seed(&Seed::from(seed));
        assert!(key.public().as_slice() == ek.to_bytes().as_slice(), "round {round}: public keys differ");

        let aws_ek = AwsEk::new(&ML_KEM_768, key.public()).expect("aws-lc-rs takes our ek");
        let (ct, aws_ss) = aws_ek.encapsulate().expect("aws-lc-rs encapsulate");
        let own = |ct: &[u8]| key.decaps(ct.try_into().expect("1088 bytes"));
        assert!(own(ct.as_ref()).as_slice() == aws_ss.as_ref(), "round {round}: shared secrets differ");

        let aws_dk = AwsDk::new(&ML_KEM_768, dk.to_expanded_bytes().as_slice()).expect("aws-lc-rs takes our dk");
        let odd = [mutate(ct.as_ref()), random::<1088>().to_vec(), vec![0; 1088], vec![0xff; 1088]];
        for (i, ct) in odd.iter().enumerate() {
            let (a, b) = both_decapsulate(&dk, &aws_dk, ct);
            assert!(a == b && own(ct).as_slice() == a, "round {round}: implicit rejection {i} differs");
            assert!(a.as_slice() != aws_ss.as_ref(), "round {round}: a bad ciphertext gave the real secret");
        }
    }
    println!("own code against ml-kem and aws-lc-rs: {ROUNDS} keys, plus {} bad ciphertexts", 4 * ROUNDS);
}

/// Evidence for SWAP-CHECK.md: the documented aws-lc-rs interface takes only the 2400-byte
/// expanded key, not the 64-byte seed an age post-quantum key holds. If a later aws-lc-rs
/// accepts the seed, this goes red and the swap check should be redone.
#[test]
fn aws_lc_refuses_the_seed_form() {
    let seed = random::<64>();
    assert!(AwsDk::new(&ML_KEM_768, &seed).is_err(), "aws-lc-rs now takes a 64-byte seed");
    let expanded = DecapsulationKey::from_seed(Seed::from(seed)).to_expanded_bytes();
    assert!(AwsDk::new(&ML_KEM_768, expanded.as_slice()).is_ok(), "the expanded form is the one it takes");
}
