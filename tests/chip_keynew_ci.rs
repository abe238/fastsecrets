//! The real chip, on GitHub's Apple silicon macOS 26 machine only: `key new` makes one
//! throwaway Secure Enclave key whose file goes into the job's temp folder (`RUNNER_TEMP`),
//! then `key` shows it, one read uses it, and the file is removed.
//!
//! Gated by `FASTSECRETS_TEST_CI_CHIP_KEYFILE=1`, which only the `chip` job in ci.yml sets
//! (a step of its own, Apple silicon only). Never set it on a person's Mac: no chip key is
//! made there. This file is not chip_real.rs on purpose: set C in RELEASE-CHECKLIST.md
//! runs every ignored test there on the owner's Mac. The helper comes from a variable of
//! its own (`FASTSECRETS_TEST_CI_CHIP_HELPER`), never set C's.
//!
//! Unset, the test returns before it builds a path, starts a helper or writes a file, and
//! says so in one line. Set, anything short of a full run fails (no helper, a helper that
//! says no, any skip), so CI cannot pass on a test that did not run; the CI step also
//! looks for the count line.
#![cfg(target_os = "macos")]

mod chip_common;
use chip_common::*;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

const GATE: &str = "FASTSECRETS_TEST_CI_CHIP_KEYFILE";
const HELPER: &str = "FASTSECRETS_TEST_CI_CHIP_HELPER";

/// Removes the key file's folder and prints the count, whatever happened.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        println!("chip keys made in this test: {}", KEYS_MADE.load(Ordering::SeqCst));
    }
}

#[test]
fn key_new_with_the_real_chip_on_ci() {
    let Some(gate) = std::env::var_os(GATE) else {
        println!("chip_keynew_ci: not run ({GATE} is not set; only the chip job in ci.yml sets it)");
        return;
    };
    assert_eq!(gate, "1", "{GATE} is set, to something other than 1");
    let helper = helper_from(HELPER);
    let temp = std::env::var_os("RUNNER_TEMP").expect("RUNNER_TEMP is not set: this test runs on GitHub's machine only");
    let mut rnd = [0u8; 8];
    fastsecrets::util::random_bytes(&mut rnd);
    // A folder of its own, private, so the rule about folders others can write does not
    // depend on how the runner made RUNNER_TEMP.
    let dir = PathBuf::from(temp).join(format!("fastsecrets-keynew.{}", fastsecrets::util::hex(&rnd)));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let _cleanup = Cleanup(dir.clone());
    let b = ChipBox::new("ci-keynew");
    b.install(Helper::Good(&helper));
    let key_path = dir.join("key.txt");
    key_new_chip_end_to_end(&b, &key_path);
    std::fs::remove_file(&key_path).unwrap();
    assert!(!key_path.exists(), "the throwaway key file is still there");
    assert_eq!(KEYS_MADE.load(Ordering::SeqCst), 1, "one chip key, and only one");
}
