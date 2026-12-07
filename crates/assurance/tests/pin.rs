//! The pin check: the ml-kem this crate tests must be the exact build the reader ships.

use fastsecrets_assurance::{lock_entries, pin_mismatches, PINNED_CRATES};
use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

#[test]
fn ml_kem_matches_the_reader_lock() {
    let root = read("../../Cargo.lock");
    let own = read("Cargo.lock");

    // The brief's fixed point: if the reader moves off this build, the gates must be redone.
    let pinned = lock_entries(&own, "ml-kem");
    assert_eq!(pinned.len(), 1, "one ml-kem in this crate's lock");
    assert_eq!(pinned[0].version, "0.3.4");
    assert_eq!(
        pinned[0].checksum.as_deref(),
        Some("84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1")
    );

    let diffs = pin_mismatches(&root, &own, PINNED_CRATES);
    for d in &diffs {
        println!("pin mismatch: {d}");
    }
    assert!(diffs.is_empty(), "{} pinned crate(s) differ from the root Cargo.lock", diffs.len());
    println!("pin: {} crates agree with the root Cargo.lock", PINNED_CRATES.len());
}
