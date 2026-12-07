//! T5 for the core: `cargo tree -p fastsecrets-core -e features` shows `age` with the
//! `armor` feature and no other (no `default`, no `legacy`, no `plugin`, no `ssh`), for
//! normal, build and dev dependencies.

use std::collections::BTreeSet;
use std::process::Command;

#[test]
fn age_has_armor_only() {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let out = Command::new(cargo)
        // The host target only: `--target all` wants packages a runner never downloaded, and
        // `age` is one unconditional dependency, so every target sees the same features.
        .args(["tree", "-p", "fastsecrets-core", "-e", "features", "--locked", "--offline"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run cargo tree");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "cargo tree failed: {}", String::from_utf8_lossy(&out.stderr));
    // The probe must see the crate itself, or an empty answer would pass.
    assert!(text.lines().any(|l| l.contains("age v0.13.0")), "no age v0.13.0 in:\n{text}");
    let mut features = BTreeSet::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        for w in words.windows(3) {
            if w[0] == "age" && w[1] == "feature" {
                features.insert(w[2].trim_matches('"').to_string());
            }
        }
    }
    assert_eq!(features, BTreeSet::from(["armor".to_string()]), "age features in:\n{text}");
}
