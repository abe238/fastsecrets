//! Shared helpers for the assurance tests of fastsecrets.

/// The crates whose code runs inside an ml-kem key generation, encapsulation or
/// decapsulation. If the reader's build resolves any of them to other bytes than this crate,
/// the known-answer and timing results here say nothing about the reader.
pub const PINNED_CRATES: &[&str] = &[
    "ml-kem",
    "module-lattice",
    "hybrid-array",
    "kem",
    "sha3",
    "shake",
    "keccak",
    "sponge-cursor",
    "ctutils",
    "cmov",
    "rand_core",
    "typenum",
    "cpufeatures",
    "digest",
    "crypto-common",
    "zeroize",
];

/// One `[[package]]` entry of a Cargo.lock file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockEntry {
    pub version: String,
    pub checksum: Option<String>,
}

/// Every entry for `name` in the text of a Cargo.lock file, sorted. A plain line scan is
/// enough for the format cargo writes, and keeps a TOML parser out of the dependency tree.
pub fn lock_entries(lock_text: &str, name: &str) -> Vec<LockEntry> {
    let mut out = Vec::new();
    for block in lock_text.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block.lines().find_map(|line| {
                let rest = line.trim().strip_prefix(key)?.trim_start().strip_prefix('=')?;
                Some(rest.trim().trim_matches('"').to_string())
            })
        };
        if field("name").as_deref() == Some(name) {
            if let Some(version) = field("version") {
                out.push(LockEntry { version, checksum: field("checksum") });
            }
        }
    }
    out.sort();
    out
}

/// The differences between two lock files for the given crates. Empty means they agree.
/// A crate missing from either side, or present in more than one version on either side,
/// counts as a difference: the pin must name one exact build of each.
pub fn pin_mismatches(root_lock: &str, own_lock: &str, crates: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for name in crates {
        let root = lock_entries(root_lock, name);
        let own = lock_entries(own_lock, name);
        if root.is_empty() || own.is_empty() {
            out.push(format!("{name}: root has {}, assurance has {}", root.len(), own.len()));
        } else if root.len() != 1 || own.len() != 1 {
            out.push(format!("{name}: more than one version (root {root:?}, assurance {own:?})"));
        } else if root != own {
            out.push(format!("{name}: root {:?} vs assurance {:?}", root[0], own[0]));
        } else if root[0].checksum.is_none() {
            out.push(format!("{name}: no checksum, so not a registry crate"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = r#"
version = 4

[[package]]
name = "kem"
version = "0.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "01737161ba802849cc5c0a3d0a2e27b3ab1fee4ec5c1e3b0e0f7e8f0a6b6c1d2"

[[package]]
name = "ml-kem"
version = "0.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "84ca78b66f46050d49fa21693ae8adab2081d8101b65d8067316b6b70b64a0d1"
dependencies = [
 "kem",
]
"#;

    const CRATES: &[&str] = &["ml-kem", "kem"];

    #[test]
    fn same_lock_agrees() {
        assert_eq!(pin_mismatches(LOCK, LOCK, CRATES), Vec::<String>::new());
        let e = lock_entries(LOCK, "ml-kem");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].version, "0.3.4");
    }

    #[test]
    fn moved_version_goes_red() {
        let moved = LOCK.replace("version = \"0.3.4\"", "version = \"0.3.5\"");
        assert_eq!(pin_mismatches(&moved, LOCK, CRATES).len(), 1);
    }

    #[test]
    fn moved_checksum_goes_red() {
        let moved = LOCK.replace("84ca78b6", "00000000");
        assert_eq!(pin_mismatches(LOCK, &moved, CRATES).len(), 1);
    }

    #[test]
    fn missing_or_doubled_crate_goes_red() {
        let missing = LOCK.replace("name = \"kem\"", "name = \"other\"");
        assert_eq!(pin_mismatches(&missing, LOCK, CRATES).len(), 1);
        let doubled = format!("{LOCK}{}", &LOCK[LOCK.find("[[package]]\nname = \"ml-kem\"").unwrap()..].replace("0.3.4", "0.3.3"));
        assert_eq!(pin_mismatches(&doubled, LOCK, CRATES).len(), 1);
    }
}
