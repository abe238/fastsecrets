//! Real Secure Enclave, macOS only, ignored by default:
//!   cargo test --test secure_enclave -- --ignored --nocapture
//! Makes a throwaway SE key (access control none, so no prompt) in a temp dir, encrypts
//! dummy scopes to it with the Go `age` CLI, and reads them natively. The key file is
//! deleted with the temp dir. Prints timings only, never key material.
#![cfg(target_os = "macos")]

mod common;
use common::{code, read, Sandbox};
use std::process::{Command, Stdio};
use std::time::Instant;

const AGE: &str = "/opt/homebrew/bin/age";
const PLUGIN: &str = "/opt/homebrew/bin/age-plugin-se";

fn age_encrypt(recipient: &str, plain: &[u8], out: &std::path::Path) {
    use std::io::Write;
    let mut c = Command::new(AGE).args(["-r", recipient, "-o"]).arg(out).stdin(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(plain).unwrap();
    assert!(c.wait().unwrap().success());
}

#[test]
#[ignore]
fn native_secure_enclave_decrypt() {
    let s = Sandbox::new("se");
    let key = s.key();
    std::fs::remove_file(&key).unwrap();
    let st = Command::new(PLUGIN)
        .args(["keygen", "--access-control", "none", "--recipient-type", "tag", "-o"])
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "age-plugin-se keygen failed");
    let text = String::from_utf8(read(&key)).unwrap();
    let recipient = text.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap().to_string();
    assert!(recipient.starts_with("age1tag1"));

    // Parsed as a native SE identity (not PQ, access control none, one public key).
    let kf = fastsecrets::keyfile::parse(text.as_bytes());
    assert!(kf.unsupported.is_none(), "{:?}", kf.unsupported);
    let se = kf.se.as_ref().expect("native SE identity");

    // Timing of the pieces (DESIGN 3.3 asks to measure the public key copy).
    use fastsecrets::p256tag::Ecdh;
    let t = Instant::now();
    let k = fastsecrets::se_macos::SeKey::load(&se.handle).expect("load");
    let load_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let x963 = k.public_x963().expect("public key");
    let pub_ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(fastsecrets::p256tag::compress(&x963), Some(se.pub33), "SE point == comment point");
    let peer = x963; // any valid point
    let t = Instant::now();
    let dh = k.ecdh(&peer).expect("ecdh");
    let ecdh_ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(dh.len(), 32);
    // invalid peer point is refused, not a crash
    let mut bad = peer;
    bad[64] ^= 1;
    assert!(k.ecdh(&bad).is_err());
    eprintln!("timing: SecKeyCreateWithData {load_ms:.3} ms, public key copy {pub_ms:.3} ms, ECDH {ecdh_ms:.3} ms");

    age_encrypt(&recipient, b"SE_A=alpha\n#@expires SE_A 99999999999\n", &s.store().join("a.env.age"));
    age_encrypt(&recipient, b"SE_B=beta\x00!\n", &s.store().join("b.env.age"));
    s.scope_for_other("c.env.age", b"SE_C=nope\n");
    // The same key as an age1se1 recipient: the plugin writes a piv-p256 stanza, read natively too.
    let o = Command::new(PLUGIN).args(["recipients", "--recipient-type", "se", "-i"]).arg(&key).output().unwrap();
    let se_recipient = String::from_utf8(o.stdout).unwrap().trim().to_string();
    assert!(se_recipient.starts_with("age1se1"), "age-plugin-se recipients failed");
    let c = Command::new(AGE)
        .args(["-r", &se_recipient, "-o"])
        .arg(s.store().join("d.env.age"))
        .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin")
        .stdin(Stdio::piped())
        .spawn();
    {
        use std::io::Write;
        let mut c = c.unwrap();
        c.stdin.take().unwrap().write_all(b"SE_D=delta\n").unwrap();
        assert!(c.wait().unwrap().success());
    }
    assert!(read(&s.store().join("d.env.age")).starts_with(b"age-encryption.org/v1\n-> piv-p256 "));

    // Cold: full scan, natively, then the index is written.
    let t = Instant::now();
    let o = s.get(&["SE_A"]);
    let cold_ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(o.stdout, b"alpha");
    let fast_log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(fast_log.is_empty(), "something was undecided or delegated: {fast_log}");
    assert!(s.state().join("fast-index").exists(), "index not written after a clean SE scan");

    // Warm.
    let t = Instant::now();
    let o = s.get(&["SE_B"]);
    let warm_ms = t.elapsed().as_secs_f64() * 1e3;
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"beta!".as_slice()));
    let o = s.get(&["SE_B", "SE_A"]);
    assert_eq!(o.stdout, b"SE_B=beta!\nSE_A=alpha\n");
    assert_eq!(code(&s.get(&["SE_C"])), 1);
    assert_eq!(s.get(&["SE_D"]).stdout, b"delta");
    let fast_log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(fast_log.is_empty(), "{fast_log}");
    eprintln!("timing (debug build, one run each): cold {cold_ms:.1} ms, warm {warm_ms:.1} ms");

    // Same answers as the plugin path through the Go age CLI.
    for (f, want) in [("a.env.age", &b"SE_A=alpha\n#@expires SE_A 99999999999\n"[..]), ("b.env.age", b"SE_B=beta\x00!\n")] {
        let o = Command::new(AGE)
            .args(["-d", "-i"])
            .arg(&key)
            .arg(s.store().join(f))
            .env("PATH", "/opt/homebrew/bin:/usr/bin:/bin")
            .output()
            .unwrap();
        assert!(o.status.success());
        assert_eq!(o.stdout, want);
    }

    // Access control other than none (a prompt could be needed): nothing is read natively.
    // Without SECRETS_FAST_AGE the read fails closed; with it, exactly that binary answers
    // (its plugin sits next to it in /opt/homebrew/bin).
    let edited = text.replace("# access control: none", "# access control: passcode");
    std::fs::write(&key, edited).unwrap();
    let o = s.get(&["SE_A"]);
    assert_eq!((code(&o), o.stdout.len()), (1, 0));
    assert!(String::from_utf8_lossy(&o.stderr).contains("SECRETS_FAST_AGE"));
    let o = s.cmd().args(["get", "SE_A"]).env("SECRETS_FAST_AGE", AGE).output().unwrap();
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"alpha".as_slice()), "{}", String::from_utf8_lossy(&o.stderr));
    let fast_log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(fast_log.contains("refused: Secure Enclave key whose access control is not none"), "{fast_log}");
    assert!(fast_log.contains("delegated a: Secure Enclave key whose access control is not none"), "{fast_log}");
    std::fs::remove_file(&key).unwrap();
}

/// `run` with a throwaway SE key: several names cost one Secure Enclave operation, the
/// command's environment holds nothing macOS added to this tool's process, and `--fd`
/// and `--mask` work on this key type.
#[test]
#[ignore]
fn run_with_a_secure_enclave_key_costs_one_operation() {
    let s = Sandbox::new("se-run");
    let key = s.key();
    std::fs::remove_file(&key).unwrap();
    let st = Command::new(PLUGIN)
        .args(["keygen", "--access-control", "none", "--recipient-type", "tag", "-o"])
        .arg(&key)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "age-plugin-se keygen failed");
    let text = String::from_utf8(read(&key)).unwrap();
    let recipient = text.lines().find_map(|l| l.strip_prefix("# public key: ")).unwrap().to_string();
    age_encrypt(&recipient, b"R1=run-value-one\nR2=run-value-two\nR3=run-value-three\nR4=run-value-four\nR5=run-value-five\n", &s.store().join("a.env.age"));
    age_encrypt(&recipient, b"OTHER=other-scope-value\n", &s.store().join("b.env.age"));

    let ops = |args: &[&str]| -> (usize, Vec<u8>) {
        let o = s.cmd().arg("run").args(args).env("SECRETS_FAST_TRACE", "1").output().unwrap();
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr).len());
        (String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.contains("SE ECDH")).count(), o.stdout)
    };
    // cold: one operation per scope, and the index is written before exec
    let (n, _) = ops(&["R1", "--", "/usr/bin/true"]);
    assert_eq!(n, 2, "cold run");
    assert!(s.state().join("fast-index").exists());
    // warm: five names, one scope, one operation
    let (n, out) = ops(&["R1", "R2", "R3", "R4", "X=R5", "--", "/bin/sh", "-c", "printf %s \"${#R1}${#R2}${#R3}${#R4}${#X}\""]);
    assert_eq!((n, out.as_slice()), (1, b"1313151414".as_slice()), "five names must cost one SE operation");
    let (n, _) = ops(&["R1", "OTHER", "--", "/usr/bin/true"]);
    assert_eq!(n, 2, "two scopes, two operations");
    // nothing macOS added to this tool's process reaches the command
    let (_, env) = ops(&["R1", "--", "/usr/bin/env"]);
    let env = String::from_utf8(env).unwrap();
    let mut keys: Vec<&str> = env.lines().filter_map(|l| l.split_once('=')).map(|(k, _)| k).collect();
    keys.sort();
    assert_eq!(keys, ["HOME", "PATH", "R1", "XDG_STATE_HOME"]);
    // no descriptor of this tool (key, store, Security framework, pipes) reaches the command
    let probe = "for n in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do if (: <&$n) 2>/dev/null; then echo open-$n; fi; done; echo done";
    // Control: the same probe with no tool in front (the shell itself keeps a descriptor or two).
    let control = Command::new("/bin/sh").args(["-c", probe]).env_clear().env("PATH", "/usr/bin:/bin").output().unwrap().stdout;
    let control = String::from_utf8(control).unwrap();
    assert!(!control.contains("open-3\n") && control.ends_with("done\n"), "control: {control}");
    for mask in ["--no-mask", "--mask"] {
        let (_, out) = ops(&[mask, "R1", "--", "/bin/sh", "-c", probe]);
        assert_eq!(String::from_utf8_lossy(&out), control, "{mask}: a descriptor leaked to the command");
        let (_, out) = ops(&[mask, "--fd", "3", "R2", "--", "/bin/sh", "-c", probe]);
        assert_eq!(String::from_utf8_lossy(&out), format!("open-3\n{control}"), "{mask} --fd 3: only descriptor 3 may be added");
    }
    // --fd and --mask
    let (n, out) = ops(&["--fd", "3", "R2", "--", "/bin/sh", "-c", "v=$(cat <&3); printf %s \"${#v}${R2-unset}\""]);
    assert_eq!((n, out.as_slice()), (1, b"13unset".as_slice()));
    let o = s.cmd().args(["run", "--mask", "R3", "--", "/bin/sh", "-c", "echo \"v=$R3\""]).output().unwrap();
    assert_eq!(o.stdout, b"v=[secret:R3]\n");
    let fast_log = String::from_utf8_lossy(&read(&s.state().join("fast.log"))).into_owned();
    assert!(fast_log.is_empty(), "{fast_log}");
    std::fs::remove_file(&key).unwrap();
}
