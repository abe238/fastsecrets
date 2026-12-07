//! Set C: reads with real post-quantum chip keys and the real helper. Every test is
//! ignored in the plain suite (it makes throwaway chip keys); run it on an Apple silicon Mac
//! on macOS 26 or later:
//!
//!   scripts/build-chip-helper.sh <dir>/_fastsecrets-chip
//!   FASTSECRETS_TEST_CHIP_HELPER=<dir>/_fastsecrets-chip \
//!     cargo test --test chip_real -- --ignored --nocapture --test-threads=1
//!
//! Keys are held in memory only: every wrapped blob stays in this process and in pipes to
//! its children (FASTSECRETS_KEY=/dev/stdin, `age -i /dev/stdin`), never in a file, a log or
//! the terminal. Nothing is stored in the keychain.
#![cfg(all(target_os = "macos", not(feature = "insecure-test-keys-never-ship")))]

mod chip_common;
use chip_common::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;

const VAR: &str = "FASTSECRETS_TEST_CHIP_HELPER";

/// Asks the helper (through the binary's `_chip`) whether this Mac can hold a key, prints
/// the answer, and fails on anything but "yes": it never skips quietly.
fn this_mac_can(helper: &Path) -> ChipBox {
    let b = ChipBox::new("real");
    b.install(Helper::Good(helper));
    let (o, _) = b.run(&["_chip"], "");
    let answer = s(&o.stdout);
    println!("_chip answered: {} (exit {:?})", answer.trim(), o.status.code());
    assert_eq!(o.status.code(), Some(0), "_chip failed: {}", s(&o.stderr));
    assert_eq!(answer, "yes\n", "this Mac cannot hold a post-quantum chip key: set C cannot run here");
    b
}

fn report(before: usize) {
    println!("chip keys made in this test: {}", KEYS_MADE.load(Ordering::SeqCst) - before);
}

/// The time of a good chip read: the median wall time of 10 warm `get` reads with the real
/// helper (the index from the round trip is in place). Printed, never asserted.
fn median_warm_get(b: &ChipBox, key: &str) {
    let mut t: Vec<std::time::Duration> = (0..10)
        .map(|_| {
            let t0 = std::time::Instant::now();
            let (o, _) = b.run(&["get", "CHIP_DUMMY"], key);
            let took = t0.elapsed();
            assert_eq!(o.status.code(), Some(0), "timed get: {}", s(&o.stderr));
            took
        })
        .collect();
    t.sort();
    println!("a good chip read: median wall time of 10 warm get reads: {:.2} ms", (t[4] + t[5]).as_secs_f64() * 500.0);
}

#[test]
#[ignore = "makes throwaway chip keys: Apple silicon, macOS 26+, FASTSECRETS_TEST_CHIP_HELPER"]
fn chip_round_trip_failures_and_halves() {
    let before = KEYS_MADE.load(Ordering::SeqCst);
    let helper = helper_from(VAR);
    let b = this_mac_can(&helper);
    let made = make_key(&helper, 1);
    let other = make_key(&helper, 1);
    let key = made.key_file();
    round_trip(&b, &key, &encrypt_to(&[&made.recipient()], PLAIN, false));
    round_trip(&b, &key, &encrypt_to(&[&made.recipient()], PLAIN, true));
    median_warm_get(&b, &key);
    failing_helpers(&b, &helper, &made);
    public_halves_disagree(&b, &helper, &made, &other);
    refused_file_starts_no_helper(&b, &helper, &made);
    four_entries_one_start(&b, &helper, &made, None);
    report(before);
}

/// The packaged shape: the real helper refuses software key blobs (the test-keys form).
#[test]
#[ignore = "needs the real helper: FASTSECRETS_TEST_CHIP_HELPER"]
fn the_real_helper_refuses_a_software_key() {
    use p256::elliptic_curve::sec1::ToSec1Point;
    let helper = helper_from(VAR);
    let mut d = [0u8; 32];
    fastsecrets::util::random_bytes(&mut d);
    d[0] = 0x11; // below the order, so it is a valid scalar
    let sk = p256::SecretKey::from_slice(&d).unwrap();
    let mut p256_soft = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
    p256_soft.extend_from_slice(&d);
    let mut seed = vec![0u8; 64];
    fastsecrets::util::random_bytes(&mut seed);
    let mut req = b"FSC1\x03".to_vec();
    for blob in [&p256_soft, &seed] {
        req.extend_from_slice(&(blob.len() as u16).to_be_bytes());
        req.extend_from_slice(blob);
    }
    let (rc, a) = ask(&helper, &req);
    assert!(rc == 1 && a.is_empty(), "public halves of software blobs: exit {rc}");
    let mut req = b"FSC1\x04".to_vec();
    req.extend_from_slice(&(seed.len() as u16).to_be_bytes());
    req.extend_from_slice(&seed);
    req.push(1);
    req.extend_from_slice(&[7u8; 1088]);
    let (rc, a) = ask(&helper, &req);
    assert!(rc == 1 && a.is_empty(), "the ML-KEM step with a seed: exit {rc}");
}

/// GitHub's Intel macOS 26 machine: "no, no Secure Enclave", and "make a key" fails cleanly.
#[test]
#[ignore = "for an Intel Mac on macOS 26 only: FASTSECRETS_TEST_CHIP_HELPER"]
fn the_intel_mac_answers_no() {
    let helper = helper_from(VAR);
    let b = ChipBox::new("intel");
    b.install(Helper::Good(&helper));
    let (o, _) = b.run(&["_chip"], "");
    println!("_chip answered: {}", s(&o.stdout).trim());
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(s(&o.stdout), "no: no Secure Enclave\n");
    let (rc, a) = ask(&helper, b"FSC1\x02");
    assert!(rc == 1 && a.is_empty(), "make a key without a Secure Enclave: exit {rc}");
}

/// The T19 round trip with stock age 1.4.0 and age-plugin-se 0.3.0 (the M5 only), in both
/// directions and with both key origins, armored and binary, and with a file key as a
/// second recipient. FASTSECRETS_TEST_STOCK_BIN names the folder holding `age` and
/// `age-plugin-se`; only it, /usr/bin and /bin are on PATH for them.
#[test]
#[ignore = "makes throwaway chip keys, with stock age and the plugin: FASTSECRETS_TEST_STOCK_BIN"]
fn stock_round_trip() {
    let Some(stock) = std::env::var_os("FASTSECRETS_TEST_STOCK_BIN").map(PathBuf::from) else {
        println!("!!! FASTSECRETS_TEST_STOCK_BIN is not set: the stock round trip DID NOT RUN !!!");
        return;
    };
    let before = KEYS_MADE.load(Ordering::SeqCst);
    let helper = helper_from(VAR);
    let b = this_mac_can(&helper);
    let path = format!("{}:/usr/bin:/bin", stock.display());
    let stock_cmd = |args: &[&str], stdin: &[u8]| -> (i32, Vec<u8>, String) {
        let mut c = Command::new(stock.join(args[0]))
            .args(&args[1..])
            .env_clear()
            .env("PATH", &path)
            .env("HOME", b.root.join("home"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut w = c.stdin.take().unwrap();
        let input = stdin.to_vec();
        let t = std::thread::spawn(move || {
            let _ = w.write_all(&input);
        });
        let o = c.wait_with_output().unwrap();
        t.join().unwrap();
        (o.status.code().unwrap_or(-1), o.stdout, s(&o.stderr))
    };
    let (rc, out, _) = stock_cmd(&["age", "--version"], b"");
    assert!(rc == 0 && s(&out).starts_with("v1.4.0"), "stock age is not 1.4.0");

    // Key 1: made by the plugin, its key file only in memory.
    let (rc, plugin_key, err) = stock_cmd(&["age-plugin-se", "keygen", "--pq", "--access-control", "none"], b"");
    assert_eq!(rc, 0, "plugin keygen: {err}");
    KEYS_MADE.fetch_add(1, Ordering::SeqCst);
    let plugin_key = zeroize::Zeroizing::new(String::from_utf8(plugin_key).unwrap());
    let plugin_rcpt = plugin_key.lines().find_map(|l| l.strip_prefix("# public key (post-quantum): ")).unwrap().to_string();
    // Key 2: made by our helper, rendered by our function.
    let made = make_key(&helper, 1);
    let ours = made.key_file();
    let ours_rcpt = made.recipient();
    let (file_key, file_rcpt) = fastsecrets::pq::generate_key();

    let dir = b.root.join("stock");
    std::fs::create_dir_all(&dir).unwrap();
    let plain_path = dir.join("plain");
    std::fs::write(&plain_path, PLAIN).unwrap();
    for (who, key, rcpt) in [("plugin key", &*plugin_key, &plugin_rcpt), ("our key", &*ours, &ours_rcpt)] {
        for armor in [false, true] {
            for second in [false, true] {
                let what = format!("{who}, armor {armor}, file key too {second}");
                // Stock age writes, the product reads (get and _decrypt).
                let out = dir.join("by-stock.age");
                let mut args = vec!["age", "-e", "-r", rcpt.as_str()];
                if second {
                    args.extend(["-r", file_rcpt.as_str()]);
                }
                if armor {
                    args.push("-a");
                }
                args.extend(["-o", out.to_str().unwrap(), plain_path.to_str().unwrap()]);
                let (rc, _, err) = stock_cmd(&args, b"");
                assert_eq!(rc, 0, "{what}: stock age -e: {err}");
                b.scope("a.env.age", &std::fs::read(&out).unwrap());
                let _ = std::fs::remove_file(b.index());
                let (o, _) = b.run(&["get", "CHIP_DUMMY"], key);
                assert_eq!(o.status.code(), Some(0), "{what}: get of a stock file: {}", s(&o.stderr));
                assert!(o.stdout == b"made-up-value-1", "{what}: other bytes");
                if second {
                    let (o, _) = b.run(&["get", "CHIP_DUMMY"], &file_key);
                    assert_eq!(o.status.code(), Some(0), "{what}: the file key reads it too");
                }
                // The product writes (the age crate, as `_encrypt` does), stock age with the
                // plugin reads, the key on its standard input.
                let mut rs = vec![rcpt.as_str()];
                if second {
                    rs.push(file_rcpt.as_str());
                }
                let ours_file = if second {
                    // Mixed types: the age crate with one recipient of each type.
                    let r1: age::tagpq::Recipient = rcpt.parse().unwrap();
                    let r2: age::pq::Recipient = file_rcpt.parse().unwrap();
                    let enc = age::Encryptor::with_recipients([&r1 as &dyn age::Recipient, &r2 as &dyn age::Recipient].into_iter()).unwrap();
                    let mut v = Vec::new();
                    let mut w = enc.wrap_output(&mut v).unwrap();
                    w.write_all(PLAIN).unwrap();
                    w.finish().unwrap();
                    v
                } else {
                    encrypt_to(&rs, PLAIN, armor)
                };
                let f = dir.join("by-product.age");
                std::fs::write(&f, &ours_file).unwrap();
                let (rc, out, err) = stock_cmd(&["age", "-d", "-i", "/dev/stdin", f.to_str().unwrap()], key.as_bytes());
                assert_eq!(rc, 0, "{what}: stock age -d with the plugin: {err}");
                assert!(out == PLAIN, "{what}: stock age gave other bytes");
            }
        }
    }
    report(before);
}
