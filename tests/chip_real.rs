//! Set C: reads with real post-quantum chip keys and the real helper. Every test is
//! ignored in the plain suite (it makes throwaway chip keys); run it on an Apple silicon Mac
//! on macOS 26 or later:
//!
//!   scripts/build-chip-helper.sh <dir>/_fastsecrets-chip
//!   FASTSECRETS_TEST_CHIP_HELPER=<dir>/_fastsecrets-chip \
//!     cargo test --test chip_real -- --ignored --nocapture --test-threads=1 \
//!     --skip the_intel_mac_answers_no --skip a_key_that_needs_a_prompt_fails_at_once
//!
//! `a_key_that_needs_a_prompt_fails_at_once` makes a key that needs Touch ID or a passcode:
//! it runs alone, only with the machine's owner at the Mac or on CI (see its comment).
//!
//! Keys are held in memory only: every wrapped blob stays in this process and in pipes to
//! its children (FASTSECRETS_KEY=/dev/stdin, `age -i /dev/stdin`), never in a file, a log or
//! the terminal. Nothing is stored in the keychain.
#![cfg(all(target_os = "macos", not(feature = "insecure-test-keys-never-ship")))]

mod chip_common;
use chip_common::served;
use chip_common::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::time::Duration;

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

/// The helper that stays running (W4c, plan 5.9, T24) with the real chip and the real
/// helper, one chip key for all of it: same bytes on and off (warm and cold, get, run,
/// _decrypt), 20 first reads start one helper, 50 reads on a warm helper, signal 9, a
/// removed socket (the real 10-second check), SIGTERM, `v="$(get)"`, the helper's
/// environment and parent after `run`; `chip-helper status` and `off` against it; and the
/// chip build takes no test-only serve argument. The cases that need one (idle, slow,
/// garbage, hang, the handle count, the fifth key) are set B's only (chip_served.rs). The code is shared with set B
/// (chip_common/served.rs). Its state folder is a fresh short folder under /tmp.
#[test]
#[ignore = "makes one throwaway chip key: Apple silicon, macOS 26+, FASTSECRETS_TEST_CHIP_HELPER"]
fn the_helper_that_stays_running() {
    let before = KEYS_MADE.load(Ordering::SeqCst);
    let helper = helper_from(VAR);
    drop(this_mac_can(&helper));
    served::chip_build_refuses_extra_serve_arguments(&helper);
    let made = make_key(&helper, 1);
    let key = made.key_file();
    let b = ChipBox::new_served("real-served");
    b.install_serving(&helper);
    b.scope("a.env.age", &encrypt_to(&[&made.recipient()], PLAIN, false));
    served::same_bytes_on_and_off(&b, &key);
    served::twenty_first_reads(&b, &key);
    served::fifty_warm_reads(&b, &key);
    served::kill_9_then_fresh(&b, &key);
    served::removed_socket_ends_the_helper(&b, &key, Duration::from_secs(12));
    served::sigterm_removes_the_socket(&b, &key);
    served::command_substitution_returns(&b, &key);
    served::started_from_run(&b, &key, &helper);
    served::status_and_off(&b, &key);
    b.end();
    assert_eq!(KEYS_MADE.load(Ordering::SeqCst) - before, 1, "this test makes exactly one chip key");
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

/// A child's result under a hard time limit.
struct Limited {
    code: Option<i32>,
    stdout: zeroize::Zeroizing<Vec<u8>>,
    stderr: String,
    took: std::time::Duration,
    /// Still running at the limit: killed and collected.
    killed: bool,
}

/// Runs `c` with `input` on its standard input, killed and collected at `limit`, so a
/// prompt can never stay on the screen.
fn run_limited(mut c: Command, input: &[u8], limit: std::time::Duration) -> Limited {
    use std::io::Read;
    let t0 = std::time::Instant::now();
    let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut w = child.stdin.take().unwrap();
    let input = zeroize::Zeroizing::new(input.to_vec());
    let feeder = std::thread::spawn(move || {
        let _ = w.write_all(&input);
    });
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let out_t = std::thread::spawn(move || {
        let mut v = zeroize::Zeroizing::new(Vec::new());
        let _ = out_pipe.read_to_end(&mut v);
        v
    });
    let err_t = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err_pipe.read_to_end(&mut v);
        v
    });
    let mut killed = false;
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if t0.elapsed() >= limit {
            let _ = child.kill();
            killed = true;
            break child.wait().unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    let took = t0.elapsed();
    feeder.join().unwrap();
    let stdout = out_t.join().unwrap();
    let stderr = s(&err_t.join().unwrap());
    Limited { code: status.code(), stdout, stderr, took, killed }
}

/// `fastsecrets ARGS...` in `b` as `ChipBox::run` starts it, the key on standard input.
fn product(b: &ChipBox, args: &[&str]) -> Command {
    let mut c = Command::new(b.root.join("bin/fastsecrets"));
    c.args(args)
        .env_clear()
        .env("HOME", b.root.join("home"))
        .env("FASTSECRETS_DIR", b.root.join("home/.fastsecrets/store"))
        .env("FASTSECRETS_KEY", "/dev/stdin")
        .env("FASTSECRETS_STATE_DIR", b.state())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&b.root);
    c
}

const CHILD_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
const PROMPT_SHOWN: std::time::Duration = std::time::Duration::from_secs(2);
const NEEDS_PROMPT: &str = "the chip key cannot be used now: the Mac is locked, or the key needs a prompt (Touch ID or a passcode), which is never shown";

/// A chip key that needs a prompt (Touch ID or a passcode) fails at once and the read fails
/// closed (plan 5.2 item 4), even when its key file says "access control: none".
///
/// RUN ONLY WITH THE MACHINE'S OWNER AT THE MAC, or on a machine with no person's screen
/// (CI's macos-26 job runs it). It makes a chip key that needs the user, and a fault in the
/// mechanism under test would show a Touch ID or passcode prompt. Every child it starts is
/// killed after 5 seconds, so no prompt stays on the screen. Run it alone, never in the
/// usual set C command (which skips it):
///
///   FASTSECRETS_TEST_CHIP_HELPER=<dir>/chip/_fastsecrets-chip \
///   FASTSECRETS_TEST_PROMPT_KEYMAKER=<dir>/chip-prompt-key \
///     cargo test --locked --test chip_real -- --ignored --nocapture --exact a_key_that_needs_a_prompt_fails_at_once
///
/// The key comes from the test-only tool `tests/chip-prompt-key` (FASTSECRETS_TEST_PROMPT_KEYMAKER)
/// when it is set, else from the stock plugin (FASTSECRETS_TEST_STOCK_BIN, `age-plugin-se
/// keygen --pq --access-control any-biometry-or-passcode`). Neither: the test fails.
/// With the tool, a control runs first: the key loaded WITHOUT the mechanism (a plain
/// LAContext) must still be blocked when killed after 3 seconds (a prompt nobody answers).
/// If it ends before that in any way (success, a not-interactive error, any other error),
/// this machine cannot tell a working mechanism from an ignored one, and the test fails
/// with "CANNOT PROVE HERE:".
#[test]
#[ignore = "makes a chip key that needs a prompt: only with the owner at the Mac, or on CI; see its comment"]
fn a_key_that_needs_a_prompt_fails_at_once() {
    let before = KEYS_MADE.load(Ordering::SeqCst);
    let helper = helper_from(VAR);
    let maker = std::env::var_os("FASTSECRETS_TEST_PROMPT_KEYMAKER").map(PathBuf::from);
    let stock = std::env::var_os("FASTSECRETS_TEST_STOCK_BIN").map(PathBuf::from);
    assert!(maker.is_some() || stock.is_some(), "set FASTSECRETS_TEST_PROMPT_KEYMAKER or FASTSECRETS_TEST_STOCK_BIN: this test never skips");

    let b = ChipBox::new("prompt");
    b.install(Helper::Good(&helper));
    let o = run_limited(product(&b, &["_chip"]), b"", CHILD_LIMIT);
    println!("_chip answered: {} (exit {:?})", s(&o.stdout).trim(), o.code);
    assert!(!o.killed && o.code == Some(0) && &o.stdout[..] == b"yes\n", "this Mac cannot hold a chip key: {}", o.stderr);

    // The key file that says "none" over a key that needs the user, and one that says so.
    let other_line = "# access control: any biometry or passcode";
    let (key_none, key_other): (zeroize::Zeroizing<String>, zeroize::Zeroizing<String>) = if let Some(maker) = &maker {
        let mut c = Command::new(maker);
        c.arg("make").env_clear();
        let o = run_limited(c, b"", CHILD_LIMIT);
        assert!(!o.killed && o.code == Some(0), "the key maker failed: {}", o.stderr);
        KEYS_MADE.fetch_add(1, Ordering::SeqCst);
        println!("{}", o.stderr.trim());
        let made = parse_made(&o.stdout, 1);
        // The control: the P-256 half loaded with a plain context, interaction allowed.
        let mut req = (made.p256_blob.len() as u16).to_be_bytes().to_vec();
        req.extend_from_slice(&made.p256_blob);
        let mut c = Command::new(maker);
        c.arg("control").env_clear();
        let ctl = run_limited(c, &req, std::time::Duration::from_secs(3));
        let line = if ctl.killed {
            "control: still blocked when killed after 3 s".to_string()
        } else {
            s(&ctl.stdout).trim().to_string()
        };
        println!("{line} (exit {:?}, {:?})", ctl.code, ctl.took);
        // Strict: only "still blocked when killed" proves anything. Any end before the limit
        // (success, a not-interactive error, any other error, a failure of the tool itself)
        // means this machine cannot tell a working mechanism from an ignored one.
        if !ctl.killed {
            panic!("CANNOT PROVE HERE: the control (no mechanism) ended at once instead of blocking: {line:?}, exit {:?}; this machine cannot tell a working mechanism from an ignored one", ctl.code);
        }
        let none = made.key_file();
        let other = zeroize::Zeroizing::new(none.replace("# access control: none", other_line));
        (none, other)
    } else {
        let stock = stock.unwrap();
        let mut c = Command::new(stock.join("age-plugin-se"));
        c.args(["keygen", "--pq", "--access-control", "any-biometry-or-passcode"])
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", stock.display()))
            .env("HOME", b.root.join("home"));
        let o = run_limited(c, b"", CHILD_LIMIT);
        assert!(!o.killed && o.code == Some(0), "plugin keygen failed: {}", o.stderr);
        KEYS_MADE.fetch_add(1, Ordering::SeqCst);
        let text = zeroize::Zeroizing::new(String::from_utf8(o.stdout.to_vec()).unwrap());
        let line = text.lines().find(|l| l.starts_with("# access control: ")).expect("an access control line").to_string();
        assert_ne!(line, "# access control: none", "the plugin made a key without a prompt");
        let none = zeroize::Zeroizing::new(text.replace(&line, "# access control: none"));
        (none, text)
    };
    let key = fastsecrets::chipkey::parse(key_none.as_bytes()).unwrap_or_else(|_| panic!("the key file with 'none' does not parse"));
    let file = encrypt_to(&[key.recipient()], PLAIN, false);
    b.scope("a.env.age", &file);

    // (a) A read with the key file that says "none": the fixed line, at once, no output.
    b.clear_starts();
    let o = run_limited(product(&b, &["get", "CHIP_DUMMY"]), key_none.as_bytes(), CHILD_LIMIT);
    assert!(!o.killed, "(a) get was still running after 5 s and was killed: a prompt was probably shown");
    assert!(o.took < PROMPT_SHOWN, "(a) get took {:?}: a prompt was probably shown", o.took);
    assert_eq!(o.code, Some(1), "(a) get: {}", o.stderr);
    assert!(o.stdout.is_empty(), "(a) get: something on standard output");
    assert!(o.stderr.contains(NEEDS_PROMPT), "(a) get: {}", o.stderr);
    assert!(b.starts() <= 1, "(a) get: {} helper starts, a second try", b.starts());
    assert!(!b.index().exists(), "(a) an index was written");

    // (b) The helper asked directly for the ML-KEM step: it fails, no answer.
    use base64::Engine;
    let text = std::str::from_utf8(&file[..file.windows(5).position(|w| w == b"\n--- ").unwrap()]).unwrap();
    let entry = text.lines().find(|l| l.starts_with("-> mlkem768p256tagv2 ")).unwrap();
    let share = base64::engine::general_purpose::STANDARD_NO_PAD.decode(entry.split(' ').nth(3).unwrap()).unwrap();
    let mut req = b"FSC1\x04".to_vec();
    req.extend_from_slice(&(key.mlkem_blob().len() as u16).to_be_bytes());
    req.extend_from_slice(key.mlkem_blob());
    req.push(1);
    req.extend_from_slice(&share[..1088]);
    let mut c = Command::new(&helper);
    c.env_clear();
    let o = run_limited(c, &req, CHILD_LIMIT);
    assert!(!o.killed, "(b) the helper was still running after 5 s and was killed: a prompt was probably shown");
    assert!(o.took < PROMPT_SHOWN, "(b) the helper took {:?}: a prompt was probably shown", o.took);
    assert!(o.code == Some(1) && o.stdout.is_empty(), "(b) the helper: exit {:?}, {} bytes of answer", o.code, o.stdout.len());

    // (c) The key file as it was made (its access control is not "none"): refused by the
    // parser, no helper start.
    b.clear_starts();
    let o = run_limited(product(&b, &["get", "CHIP_DUMMY"]), key_other.as_bytes(), CHILD_LIMIT);
    assert!(!o.killed && o.took < PROMPT_SHOWN, "(c) get took {:?}", o.took);
    assert_eq!(o.code, Some(1), "(c) get: {}", o.stderr);
    assert!(o.stderr.contains("access control other than 'none'"), "(c) get: {}", o.stderr);
    assert_eq!(b.starts(), 0, "(c) the helper was started");
    report(before);
}

