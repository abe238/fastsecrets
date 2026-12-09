//! The scope-name rule (B8) is one rule written twice: `store::scope_name_ok` in Rust (the
//! native reader, `rekey`, `recovery init`) and `_scope_name_ok` in `_fastsecrets-lib` (every
//! bash command that takes a scope, and `_check_store`). One table goes through both; they
//! must agree with it, and so with each other. Bash runs it in the C locale the library
//! sets and again in a UTF-8 one, where a range such as [a-z] can match capitals: the bash
//! function spells its letters out, so the answer must not change.

mod common;

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;
use std::process::Command;

use common::Sandbox;

/// (name, is a scope name). No NUL: a shell argument cannot hold one (the unit test in
/// src/store.rs has it).
const TABLE: &[(&[u8], bool)] = &[
    (b"all", true),
    (b"mac", true),
    (b"prod", true),
    (b"prod-2", true),
    (b"my_scope", true),
    (b"a", true),
    (b"0", true),
    (b"9lives", true),
    (b"_", true),
    (b"_-", true),
    (b"a-", true),
    (b"a-b_c-9", true),
    (b"com", true),
    (b"com10", true),
    (b"lpt", true),
    (b"conx", true),
    (b"xcon", true),
    (b"nul0", true),
    (b"auxx", true),
    (b"", false),
    // A leading - is read as a flag where the name is passed on (rekey runs edit
    // --reencrypt NAME): refused.
    (b"-", false),
    (b"-x", false),
    (b"-h", false),
    (b"--help", false),
    (b"--logins", false),
    (b"--reencrypt", false),
    (b"--", false),
    (b"Prod", false),
    (b"PROD", false),
    (b"CON", false),
    (b"Con", false),
    (b"A", false),
    (b"Z", false),
    (b"aB", false),
    (b"con", false),
    (b"prn", false),
    (b"aux", false),
    (b"nul", false),
    (b"com0", false),
    (b"com5", false),
    (b"com9", false),
    (b"lpt0", false),
    (b"lpt9", false),
    (b"a.b", false),
    (b"a b", false),
    (b"a/b", false),
    (b".a", false),
    (b"a*", false),
    (b"[a]", false),
    (b"a\n", false),
    (b"a\t", false),
    ("é".as_bytes(), false),
    ("ä".as_bytes(), false),
    (b"\xff", false),
];

/// The binary's own reader (`get`, `run`): a scope file whose name breaks the rule stops it
/// before any key is used, one line for each name asked, nothing answered and no child
/// started. Lowercase scopes answer as before.
#[test]
fn the_native_reader_refuses_a_file_named_against_the_rule() {
    let s = Sandbox::new("scope-names-get");
    s.scope("all.env.age", b"ALPHA=alpha-1\nBETA=beta-2\n");
    let o = s.get(&["ALPHA"]);
    assert_eq!(common::code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(o.stdout.starts_with(b"alpha-1"), "a lowercase store answers");
    let marker = s.root.join("ran");
    for bad in ["Prod.env.age", "CON.env.age", "prn.env.age", "Z.env.age", "--help.env.age", "-x.env.age"] {
        std::fs::copy(s.store().join("all.env.age"), s.store().join(bad)).unwrap();
        let o = s.get(&["ALPHA", "BETA"]);
        let tail = format!(
            "not read: store/{bad}: not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name). Nothing is answered from a store that holds a file this tool refuses"
        );
        let want = format!("fastsecrets get: 'ALPHA': {tail}\nfastsecrets get: 'BETA': {tail}\n");
        assert_eq!((common::code(&o), o.stdout.as_slice(), String::from_utf8_lossy(&o.stderr).into_owned()), (1, &b""[..], want), "{bad}");
        let o = s.cmd().args(["run", "ALPHA", "--", "/bin/sh", "-c", ": >\"$0\""]).arg(&marker).output().unwrap();
        assert_eq!(common::code(&o), 1, "run, {bad}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains(&tail), "run, {bad}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(!marker.exists(), "run, {bad}: the command was started");
        std::fs::remove_file(s.store().join(bad)).unwrap();
    }
    assert_eq!(common::code(&s.get(&["ALPHA"])), 0, "the store answers again");
}

#[test]
fn rust_follows_the_table() {
    for (name, want) in TABLE {
        assert_eq!(fastsecrets::store::scope_name_ok(name), *want, "{:?}", String::from_utf8_lossy(name));
    }
}

#[test]
fn bash_follows_the_same_table() {
    let s = Sandbox::new("scope-names");
    let lib = Path::new(env!("CARGO_MANIFEST_DIR")).join("libexec/fastsecrets/_fastsecrets-lib");
    let utf8 = if cfg!(target_os = "macos") { "en_US.UTF-8" } else { "C.UTF-8" };
    for locale in ["", utf8] {
        // The library sets LC_ALL=C; the second run sets the UTF-8 locale after it.
        let script = r#". "$1" || exit 9; shift
            [ -z "$1" ] || LC_ALL="$1"; shift
            for n; do if _scope_name_ok "$n"; then echo 1; else echo 0; fi; done"#;
        let out = Command::new("/bin/bash")
            .arg("-c")
            .arg(script)
            .arg("scope-names")
            .arg(&lib)
            .arg(locale)
            .args(TABLE.iter().map(|(n, _)| OsString::from_vec(n.to_vec())))
            .env_clear()
            .env("HOME", s.home())
            .env("PATH", "/usr/bin:/bin")
            .env("FASTSECRETS_DIR", s.store())
            .env("FASTSECRETS_KEY", s.key())
            .env("FASTSECRETS_STATE_DIR", s.state())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "bash: {}", String::from_utf8_lossy(&out.stderr));
        let got: Vec<bool> = String::from_utf8(out.stdout).unwrap().lines().map(|l| l == "1").collect();
        assert_eq!(got.len(), TABLE.len(), "one answer per name");
        for ((name, want), got) in TABLE.iter().zip(&got) {
            assert_eq!(got, want, "bash ({}) on {:?}", if locale.is_empty() { "C" } else { locale }, String::from_utf8_lossy(name));
        }
    }
}
