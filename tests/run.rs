//! `fastsecrets run` (DESIGN section 8) with post-quantum keys, in a sandbox. Mirrors
//! `tests/test-run.sh` for the bash tool, plus what only the native command has: exec
//! with no parent left, a scrubbed environment, streaming masking, `--fd`.
//!
//! Failure messages never print a fixture value: `show` replaces each with its name.

mod common;
use common::{code, read, Sandbox};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_fastsecrets");
const ALPHA: &str = "alpha-value-1";
const BETA: &str = "beta value with spaces";
const GAMMA: &str = "gamma-value-3";
const REGEXY: &str = "a.b*c[d]+(e)|f$";
const UNI: &str = "pässwörd-secret";
const LONGER: &str = "alpha-value-1-and-more";

fn sandbox(tag: &str) -> Sandbox {
    let s = Sandbox::new(tag);
    let big = "0123456789abcdef".repeat(256);
    s.scope(
        "all.env.age",
        format!(
            "ALPHA={ALPHA}\nBETA={BETA}\nTINY=short\nREGEXY={REGEXY}\nUNI={UNI}\nLONGER={LONGER}\nBIG={big}\nOLD=expired-value\n#@expires OLD 100\n"
        )
        .as_bytes(),
    );
    s.scope("mac.env.age", format!("GAMMA={GAMMA}\n").as_bytes());
    s
}

/// Output with every fixture value replaced by its name, for failure messages.
fn show(b: &[u8]) -> String {
    let mut t = String::from_utf8_lossy(b).into_owned();
    for (name, v) in [("LONGER", LONGER), ("ALPHA", ALPHA), ("BETA", BETA), ("GAMMA", GAMMA), ("REGEXY", REGEXY), ("UNI", UNI)] {
        t = t.replace(v, &format!("<{name}>"));
    }
    if t.len() > 600 {
        t.truncate(600);
    }
    t
}

fn run(s: &Sandbox, args: &[&str]) -> Output {
    s.cmd().arg("run").args(args).output().unwrap()
}

/// stdout of a run that must succeed.
fn out(s: &Sandbox, args: &[&str]) -> Vec<u8> {
    let o = run(s, args);
    assert_eq!(code(&o), 0, "{args:?}: {}", show(&o.stderr));
    o.stdout
}

fn same(got: &[u8], want: &str, what: &str) {
    assert!(got == want.as_bytes(), "{what}: got '{}'", show(got));
}

fn wait_for(mut c: Child, secs: u64) -> Option<i32> {
    let t = Instant::now();
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            return Some(st.code().unwrap_or(-1));
        }
        if t.elapsed() > Duration::from_secs(secs) {
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn log(s: &Sandbox) -> String {
    String::from_utf8_lossy(&read(&s.state().join("access.log"))).into_owned()
}

// ---- the command, its arguments, its status ---------------------------------------------

#[test]
fn the_command_gets_the_secret_its_arguments_and_stdin() {
    let s = sandbox("run-basic");
    same(&out(&s, &["ALPHA", "--", "/bin/sh", "-c", "printf %s \"$ALPHA\""]), ALPHA, "the command sees the secret");
    same(&out(&s, &["TOKEN=ALPHA", "--", "/bin/sh", "-c", "printf %s \"$TOKEN\""]), ALPHA, "VAR=NAME renames it");
    same(
        &out(&s, &["ALPHA", "G=GAMMA", "--", "/bin/sh", "-c", "printf %s \"$ALPHA/$G\""]),
        &format!("{ALPHA}/{GAMMA}"),
        "several secrets, two scopes",
    );
    same(&out(&s, &["A=ALPHA", "A=GAMMA", "--", "/bin/sh", "-c", "printf %s \"$A\""]), GAMMA, "the last SPEC for a variable wins");
    same(
        &out(&s, &["ALPHA", "--", "/bin/sh", "-c", "printf '%s|' \"$@\"", "x", "a b", "$c", ""]),
        "a b|$c||",
        "arguments reach the command intact",
    );
    same(&out(&s, &["ALPHA", "--", "printenv", "ALPHA"]), &format!("{ALPHA}\n"), "the command is found on PATH");
    let mut c = s.cmd().args(["run", "ALPHA", "--", "/bin/cat"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(b"from-stdin").unwrap();
    same(&c.wait_with_output().unwrap().stdout, "from-stdin", "stdin reaches the command");
}

#[test]
fn exit_statuses() {
    let s = sandbox("run-status");
    assert_eq!(code(&run(&s, &["ALPHA", "--", "/bin/sh", "-c", "exit 7"])), 7);
    let o = run(&s, &["ALPHA", "--", "no-such-command-xyz"]);
    assert_eq!(code(&o), 127);
    assert!(String::from_utf8_lossy(&o.stderr).contains("no-such-command-xyz: command not found"));
    assert_eq!(code(&run(&s, &["ALPHA", "--", "/no/such/dir/cmd"])), 127);
    // found but not executable: a plain file, a directory
    let plain = s.root.join("plain-file");
    std::fs::write(&plain, b"echo no\n").unwrap();
    assert_eq!(code(&run(&s, &["ALPHA", "--", plain.to_str().unwrap()])), 126);
    assert_eq!(code(&run(&s, &["ALPHA", "--", s.root.to_str().unwrap()])), 126);
    // a script with no #! line runs under /bin/sh, as with execvp and bash
    let script = s.root.join("script");
    std::fs::write(&script, b"printf '%s|%s' \"$ALPHA\" \"$1\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    same(&out(&s, &["ALPHA", "--", script.to_str().unwrap(), "arg"]), &format!("{ALPHA}|arg"), "script without #!");
}

/// with nobody reading stderr or stdout, `run` still exits
/// with its documented code instead of aborting or dying of SIGPIPE.
#[test]
fn a_reader_that_went_away_does_not_change_the_exit_code() {
    use common::{code_or_signal, dead_pipe};
    let s = sandbox("run-epipe");
    let gone_err = |args: &[&str]| code_or_signal(&s.cmd().arg("run").args(args).stderr(dead_pipe()).output().unwrap());
    for (args, want) in [
        (&["MISSING", "--", "true"][..], 1),
        (&["ALPHA", "MISSING", "--", "true"], 1),
        (&["OLD", "--", "true"], 1),
        (&["A-B", "--", "true"], 2),
        (&["ALPHA"], 2),
        (&["--bogus", "ALPHA", "--", "true"], 2),
        (&["--fd", "2", "ALPHA", "--", "true"], 2),
        (&["--fd", "3", "BIG", "--fd", "4", "BIG", "--fd", "5", "BIG", "--fd", "6", "BIG", "--fd", "7", "BIG", "--", "true"], 0),
        (&["--no-mask", "ALPHA", "--", "/nonexistent/cmd"], 127),
        (&["--no-mask", "ALPHA", "--", "no-such-command-xyz"], 127),
        (&["--no-mask", "ALPHA", "--", "/"], 126),
        (&["--mask", "ALPHA", "--", "/nonexistent/cmd"], 127),
        (&["--mask", "ALPHA", "--", "true"], 0),
        (&["--no-mask", "ALPHA", "--", "true"], 0),
    ] {
        assert_eq!(gone_err(args), want, "stderr gone: {args:?}");
    }
    for args in [&["--help"][..], &["--version"]] {
        let o = s.cmd().arg("run").args(args).stdout(dead_pipe()).output().unwrap();
        assert_eq!(code_or_signal(&o), 0, "stdout gone: {args:?}");
    }
}

#[test]
fn nothing_runs_with_half_of_what_it_asked_for() {
    let s = sandbox("run-fail");
    let ran = s.root.join("ran");
    let ran = ran.to_str().unwrap();
    for (args, why) in [
        (vec!["ALPHA", "NOPE", "--", "/usr/bin/touch", ran], "not found"),
        (vec!["ALPHA", "OLD", "--", "/usr/bin/touch", ran], "expired"),
        (vec!["--fd", "3", "NOPE", "ALPHA", "--", "/usr/bin/touch", ran], "not found"),
    ] {
        let o = run(&s, &args);
        assert_eq!(code(&o), 1, "{args:?}");
        assert!(o.stdout.is_empty());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("fastsecrets run: '") && err.contains(why), "{}", show(&o.stderr));
        assert!(!std::path::Path::new(ran).exists(), "the command ran: {args:?}");
    }
    assert!(!log(&s).contains("\trun\t"), "a failed run was logged as an access");
    for args in [
        &["ALPHA"][..],
        &["ALPHA", "--"],
        &["--", "true"],
        &["bad-var=ALPHA", "--", "true"],
        &["1X=ALPHA", "--", "true"],
        &["X=bad-name", "--", "true"],
        &["X=", "--", "true"],
        &["login:example.com", "--", "true"],
        &["--bogus", "ALPHA", "--", "true"],
        &["--fd", "2", "ALPHA", "--", "true"],
        &["--fd", "x", "ALPHA", "--", "true"],
        &["--fd", "3", "bad-name", "--", "true"],
        &["--fd", "3", "ALPHA", "--fd", "3", "GAMMA", "--", "true"],
        &["--fd", "3"],
    ] {
        let o = run(&s, args);
        assert_eq!(code(&o), 2, "{args:?}: {}", show(&o.stderr));
        assert!(o.stdout.is_empty());
    }
    // A website login SPEC goes to the bash side (tests/frontdoor.rs); next to the test
    // binary there is none, so it says so and runs nothing.
    let o = run(&s, &["P=login:example.com", "--", "true"]);
    assert_eq!(code(&o), 1, "{}", show(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("helper scripts, which are not installed"), "{}", show(&o.stderr));
    assert_eq!(code(&run(&s, &["--help"])), 0);
    assert_eq!(code(&run(&s, &["-V"])), 0);
}

/// T3 at reader level: a store file the policy refuses, next to the good scopes, stops
/// `run` before the command starts (a command that would leave a marker file): with the
/// index of the clean store still in place (macOS), which the new file makes stale, and
/// with no index. Every requested name is reported, nothing is logged as an access and
/// no index is written.
#[test]
fn a_file_the_policy_refuses_stops_run_before_the_command_starts() {
    for (what, bad, why) in common::bad_files() {
        let s = sandbox("run-refuse");
        let idx = s.state().join("fast-index");
        let ran = s.root.join("ran");
        let cmd = |names: &[&str]| -> Output {
            s.cmd().arg("run").args(names).args(["--", "/usr/bin/touch"]).arg(&ran).output().unwrap()
        };
        assert_eq!(code(&cmd(&["ALPHA"])), 0, "{what}: control");
        assert!(ran.exists(), "{what}: control");
        std::fs::remove_file(&ran).unwrap();
        let index_before = read(&idx);
        assert_eq!(!index_before.is_empty(), cfg!(target_os = "macos"), "{what}: the control wrote an index");
        std::fs::write(s.store().join("bad.env.age"), &bad).unwrap();
        for pass in ["stale index", "no index"] {
            if pass == "no index" {
                let _ = std::fs::remove_file(&idx);
            }
            for names in [&["ALPHA"][..], &["ALPHA", "--mask", "G=GAMMA"], &["--fd", "3", "BETA"]] {
                let o = cmd(names);
                let err = String::from_utf8_lossy(&o.stderr);
                assert_eq!(code(&o), 1, "{what} {pass} {names:?}: {}", show(&o.stderr));
                assert!(o.stdout.is_empty() && !ran.exists(), "{what} {pass} {names:?}: the command ran");
                let reported = names.iter().filter(|n| !n.starts_with('-') && **n != "3").count();
                assert_eq!(err.lines().count(), reported, "{what} {pass}: {}", show(&o.stderr));
                assert!(err.lines().all(|l| l.contains("not read: scope bad: ") && l.contains(why)), "{what}: {}", show(&o.stderr));
            }
            if pass == "stale index" {
                assert!(read(&idx) == index_before, "{what}: the index changed");
            } else {
                assert!(!idx.exists(), "{what}: an index was written");
            }
        }
        assert_eq!(log(&s).lines().count(), 1, "{what}: only the control was logged");
    }
}

#[test]
fn run_is_logged_as_run_once_per_name() {
    let s = sandbox("run-log");
    out(&s, &["ALPHA", "G=GAMMA", "--fd", "3", "BETA", "--", "/usr/bin/true"]);
    let l = log(&s);
    let lines: Vec<Vec<&str>> = l.lines().map(|x| x.split('\t').collect()).collect();
    assert_eq!(lines.len(), 3, "{l}");
    for (line, name) in lines.iter().zip(["ALPHA", "GAMMA", "BETA"]) {
        assert_eq!(line.len(), 6, "{l}");
        assert_eq!(&line[1..4], ["run", name, "-"], "{l}");
    }
    // the caller's _FASTSECRETS_AUDIT_OP does not relabel a run
    let o = s.cmd().args(["run", "--no-mask", "ALPHA", "--", "/usr/bin/true"]).env("_FASTSECRETS_AUDIT_OP", "get").output().unwrap();
    assert_eq!(code(&o), 0);
    assert!(log(&s).lines().last().unwrap().contains("\trun\tALPHA\t"));
    assert!(!l.contains(ALPHA) && !l.contains(GAMMA));
}

// ---- exec: no parent, only the requested names ------------------------------------------

#[test]
fn unmasked_run_becomes_the_command() {
    let s = sandbox("run-exec");
    let c = s.cmd().args(["run", "ALPHA", "--", "/bin/sh", "-c", "echo $$; echo $PPID"]).stdout(Stdio::piped()).spawn().unwrap();
    let pid = c.id();
    let o = c.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    let got: Vec<&str> = text.lines().collect();
    assert_eq!(got, [pid.to_string(), std::process::id().to_string()], "the command is not the process that was started");
}

#[test]
fn the_command_inherits_only_the_requested_names() {
    let s = sandbox("run-env");
    let env_of = |extra: &[&str]| -> Vec<(String, String)> {
        let o = s
            .cmd()
            .arg("run")
            .args(extra)
            .args(["ALPHA", "G=GAMMA", "FASTSECRETS_REQ=TINY", "--", "/usr/bin/env"])
            .env("KEEP_ME", "1")
            .env("FASTSECRETS_AGENT", "")
            .env("FASTSECRETS_BACKEND", "age")
            .env("_FASTSECRETS_AUDIT_OP", "get")
            .env("_FASTSECRETS_LOCK_HELD", "1")
            // Made-up names: the removal goes by prefix, not by a list of known names.
            .env("FASTSECRETS_X", "made-up")
            .env("_FASTSECRETS_X", "made-up")
            .env("SECRETS_MINE", "the caller's own")
            .output()
            .unwrap();
        assert_eq!(code(&o), 0, "{}", show(&o.stderr));
        let mut v: Vec<(String, String)> = String::from_utf8(o.stdout)
            .unwrap()
            .lines()
            .map(|l| l.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).unwrap())
            .collect();
        v.sort();
        v
    };
    let env = env_of(&[]);
    let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
    // Plan D7: every FASTSECRETS_* and _FASTSECRETS_* is gone but FASTSECRETS_AGENT and the
    // requested FASTSECRETS_REQ. The other tools' names (AGE_KEY, SECRETS_*, the old ones the
    // sandbox points at traps) and SECRETS_MINE arrive exactly as the caller set them.
    let old = common::old_names(&s.root);
    let mut want: Vec<&str> = vec!["ALPHA", "FASTSECRETS_AGENT", "FASTSECRETS_REQ", "G", "HOME", "KEEP_ME", "PATH", "SECRETS_MINE"];
    want.extend(old.iter().map(|(k, _)| *k));
    want.sort();
    assert_eq!(keys, want);
    let value = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
    assert!(value("ALPHA") == ALPHA && value("G") == GAMMA && value("FASTSECRETS_REQ") == "short");
    assert_eq!((value("SECRETS_MINE"), value("FASTSECRETS_AGENT")), ("the caller's own", ""));
    for (k, v) in &old {
        assert_eq!(value(k), v.to_str().unwrap(), "{k}");
    }
    let all: String = env.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    for other in [BETA, REGEXY, UNI, LONGER, "expired-value"] {
        assert!(!all.contains(other), "a secret that was not asked for is in the environment");
    }
    // macOS adds __CF_USER_TEXT_ENCODING to this tool's own process (asserted absent above);
    // one the caller did set, in the form macOS itself writes, arrives unchanged
    // SAFETY: getuid has no preconditions.
    let cf = format!("0x{:X}:0x8:0x2", unsafe { libc::getuid() });
    let o = s.cmd().args(["run", "ALPHA", "--", "/usr/bin/env"]).env("__CF_USER_TEXT_ENCODING", &cf).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains(&format!("__CF_USER_TEXT_ENCODING={cf}\n")));
    // --keep-env passes this tool's settings on
    let kept = env_of(&["--keep-env"]);
    let keys: Vec<&str> = kept.iter().map(|(k, _)| k.as_str()).collect();
    for k in ["FASTSECRETS_KEY", "FASTSECRETS_DIR", "FASTSECRETS_STATE_DIR", "FASTSECRETS_BACKEND", "_FASTSECRETS_AUDIT_OP", "FASTSECRETS_X", "ALPHA", "G"] {
        assert!(keys.contains(&k), "{k} missing with --keep-env: {keys:?}");
    }
}

#[test]
fn the_command_keeps_the_callers_umask_core_limit_and_sigpipe() {
    let s = sandbox("run-caller");
    let via_sh = |script: &str, rest: &[&str]| -> Output {
        let mut c = Command::new("/bin/sh");
        c.env_clear();
        for (k, v) in s.cmd().get_envs() {
            c.env(k, v.unwrap());
        }
        c.current_dir(&s.root).args(["-c", script, "sh", BIN, "run"]).args(rest).output().unwrap()
    };
    for mask in ["--no-mask", "--mask"] {
        let o = via_sh("umask 022; ulimit -S -c 123; exec \"$@\"", &[mask, "ALPHA", "--", "/bin/sh", "-c", "umask; ulimit -S -c"]);
        same(&o.stdout, "0022\n123\n", &format!("umask and core limit under {mask}"));
        // SIGPIPE: at its default for the command, unless the caller ignored it
        let o = via_sh("exec \"$@\"", &[mask, "ALPHA", "--", "/bin/sh", "-c", "kill -PIPE $$; echo survived"]);
        assert!(o.stdout.is_empty() && code(&o) != 0, "SIGPIPE was not at its default under {mask}");
        let o = via_sh("trap '' PIPE; exec \"$@\"", &[mask, "ALPHA", "--", "/bin/sh", "-c", "kill -PIPE $$; echo survived"]);
        same(&o.stdout, "survived\n", &format!("an ignored SIGPIPE stays ignored under {mask}"));
    }
}

#[test]
fn several_names_cost_one_decrypt_per_scope_and_the_index_is_written() {
    let s = sandbox("run-once");
    let decrypts = |args: &[&str]| -> usize {
        let o = s.cmd().arg("run").args(args).env("FASTSECRETS_TRACE", "1").output().unwrap();
        assert_eq!(code(&o), 0, "{}", show(&o.stderr));
        String::from_utf8_lossy(&o.stderr).lines().filter(|l| l.contains("age payload decrypted")).count()
    };
    // cold: both scopes are scanned once each, then the index is cached before exec
    assert_eq!(decrypts(&["ALPHA", "BETA", "TINY", "UNI", "X=ALPHA", "--", "/usr/bin/true"]), 2);
    if cfg!(target_os = "macos") {
        assert!(s.state().join("fast-index").exists(), "a run did not write the scope index before exec");
        // warm: five names in one scope, one decrypt; names in two scopes, two
        assert_eq!(decrypts(&["ALPHA", "BETA", "TINY", "UNI", "X=ALPHA", "--", "/usr/bin/true"]), 1);
        assert_eq!(decrypts(&["ALPHA", "--fd", "3", "BETA", "GAMMA", "--", "/usr/bin/true"]), 2);
    }
}

#[test]
fn no_value_in_any_process_arguments() {
    let s = sandbox("run-argv");
    let children: Vec<Child> = [&["ALPHA", "G=GAMMA"][..], &["--mask", "ALPHA", "G=GAMMA"], &["--fd", "3", "ALPHA", "G=GAMMA"]]
        .iter()
        .map(|a| s.cmd().arg("run").args(*a).args(["--", "/bin/sleep", "2"]).spawn().unwrap())
        .collect();
    std::thread::sleep(Duration::from_millis(700));
    let ps = Command::new("/bin/ps").args(["-axww", "-o", "args"]).output().unwrap();
    for c in children {
        assert_eq!(wait_for(c, 10), Some(0));
    }
    let args = String::from_utf8_lossy(&ps.stdout);
    assert!(args.contains("/bin/sleep 2"), "ps did not list the command");
    assert!(!args.contains(ALPHA) && !args.contains(GAMMA), "a value is on a command line");
}

// ---- --mask -----------------------------------------------------------------------------

fn masked(s: &Sandbox, specs: &[&str], script: &str) -> Output {
    s.cmd().args(["run", "--mask"]).args(specs).args(["--", "/bin/sh", "-c", script]).output().unwrap()
}

#[test]
fn masking_hides_printed_values() {
    let s = sandbox("mask-basic");
    same(&out(&s, &["ALPHA", "--", "/bin/sh", "-c", "echo \"v=$ALPHA\""]), &format!("v={ALPHA}\n"), "no agent, no flag: untouched");
    let o = s.cmd().args(["run", "ALPHA", "--", "/bin/sh", "-c", "echo \"v=$ALPHA\""]).env("FASTSECRETS_AGENT", "1").output().unwrap();
    same(&o.stdout, "v=[secret:ALPHA]\n", "in an agent shell a printed secret is hidden");
    let o = s.cmd().args(["run", "--no-mask", "ALPHA", "--", "/bin/sh", "-c", "echo \"$ALPHA\""]).env("CLAUDECODE", "1").output().unwrap();
    same(&o.stdout, &format!("{ALPHA}\n"), "--no-mask turns it off");

    let o = masked(&s, &["ALPHA"], "echo \"err=$ALPHA\" >&2; echo to-out");
    same(&o.stdout, "to-out\n", "stdout and stderr stay separate");
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("err=[secret:ALPHA]\n") && !err.contains(ALPHA), "{}", show(&o.stderr));
    assert!(err.contains("fastsecrets run: hid 1 secret value(s) in this output"), "{}", show(&o.stderr));

    same(&masked(&s, &["X=ALPHA"], "echo \"$X $X\"").stdout, "[secret:X] [secret:X]\n", "renamed, every time");
    same(&masked(&s, &["BETA"], "echo \"[$BETA]\"").stdout, "[[secret:BETA]]\n", "a value with spaces");
    same(&masked(&s, &["TINY"], "echo \"$TINY\"").stdout, "short\n", "under 6 bytes is left alone");
    same(&masked(&s, &["ALPHA"], "printf \"no newline $ALPHA\"").stdout, "no newline [secret:ALPHA]", "no final newline");
    same(&masked(&s, &["REGEXY"], "echo \"$REGEXY axbxc\"").stdout, "[secret:REGEXY] axbxc\n", "regex characters are literal");
    same(&masked(&s, &["UNI"], "echo \"$UNI\"").stdout, "[secret:UNI]\n", "a non-ASCII value");
    same(&masked(&s, &["ALPHA", "LONGER"], "echo \"$LONGER,$ALPHA\"").stdout, "[secret:LONGER],[secret:ALPHA]\n", "a value inside a longer one");
    same(&masked(&s, &["ALPHA", "G=GAMMA"], "echo \"$ALPHA$G$ALPHA\"").stdout, "[secret:ALPHA][secret:G][secret:ALPHA]\n", "back to back");

    assert_eq!(code(&masked(&s, &["ALPHA"], "exit 9")), 9, "the exit status survives masking");
    assert_eq!(code(&masked(&s, &["ALPHA"], "kill -KILL $$")), 128 + 9, "a command ended by a signal");
    let o = s.cmd().args(["run", "--mask", "ALPHA", "--", "no-such-command-xyz"]).output().unwrap();
    assert_eq!(code(&o), 127);
    let mut c = s.cmd().args(["run", "--mask", "ALPHA", "--", "/bin/cat"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(b"piped").unwrap();
    same(&c.wait_with_output().unwrap().stdout, "piped", "stdin reaches the command under masking");
}

#[test]
fn a_value_split_across_writes_is_hidden() {
    let s = sandbox("mask-split");
    // ALPHA is 13 bytes: the first 7, a pause, then the last 6, as two writes.
    let two = "printf '%s' \"v=${ALPHA%??????}\"; sleep 0.3; printf '%s\\n' \"${ALPHA#???????}\"";
    let o = masked(&s, &["ALPHA"], two);
    same(&o.stdout, "v=[secret:ALPHA]\n", "split in two writes on stdout");
    let o = masked(&s, &["ALPHA"], &format!("{{ {two}; }} >&2"));
    assert!(o.stderr.starts_with(b"v=[secret:ALPHA]\n"), "split on stderr: {}", show(&o.stderr));
    // one byte per write
    let o = masked(&s, &["ALPHA"], "i=1; while [ $i -le ${#ALPHA} ]; do printf '%s' \"$ALPHA\" | cut -c$i | tr -d '\\n'; i=$((i+1)); done; echo .");
    same(&o.stdout, "[secret:ALPHA].\n", "one byte per write");
    // a shorter value matches, but a longer one that starts the same way is still arriving
    let o = masked(&s, &["ALPHA", "LONGER"], "printf '%s' \"$ALPHA\"; sleep 0.3; printf '%s\\n' \"${LONGER#$ALPHA}\"");
    same(&o.stdout, "[secret:LONGER]\n", "the longer value wins across writes");
    // the beginning of a value and then the end of the stream: held back, then let go
    let o = masked(&s, &["ALPHA"], "printf '%s' \"x${ALPHA%??????}\"");
    same(&o.stdout, "xalpha-v", "a held beginning is flushed at the end");
    // output that ends in the beginning of a value does not wait for the command to end
    let mut c = s
        .cmd()
        .args(["run", "--mask", "ALPHA", "--", "/bin/sh", "-c", "printf 'ready\\n%s' \"${ALPHA%??????}\"; sleep 5"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 6];
    c.stdout.as_mut().unwrap().read_exact(&mut first).unwrap();
    assert_eq!(&first, b"ready\n", "what precedes a held beginning is passed on at once");
    let _ = c.kill();
    let _ = c.wait();
}

#[test]
fn a_megabyte_on_both_streams_does_not_deadlock() {
    let s = sandbox("mask-big");
    let lines = 30_000;
    let awk = format!("BEGIN{{for(i=0;i<{lines};i++) print \"0123456789 \" ENVIRON[\"ALPHA\"] \" abcdefghij\"}}");
    let want = "0123456789 [secret:ALPHA] abcdefghij\n".repeat(lines);
    assert!(want.len() > 1 << 20);
    // all of stderr first, then all of stdout; then the other way round; then interleaved
    for script in [
        format!("/usr/bin/awk '{awk}' >&2; /usr/bin/awk '{awk}'"),
        format!("/usr/bin/awk '{awk}'; /usr/bin/awk '{awk}' >&2"),
        format!("/usr/bin/awk '{awk}' & /usr/bin/awk '{awk}' >&2; wait"),
    ] {
        let t = Instant::now();
        let o = masked(&s, &["ALPHA"], &script);
        assert_eq!(code(&o), 0);
        assert!(o.stdout == want.as_bytes(), "stdout: {} bytes, wanted {}", o.stdout.len(), want.len());
        let said = format!("fastsecrets run: hid {lines} secret value(s) in this output\n");
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(err.starts_with(&want), "stderr: {} bytes", err.len());
        assert_eq!(&err[want.len()..], format!("{said}{said}"));
        assert!(t.elapsed() < Duration::from_secs(20));
    }
    // a megabyte without a single newline, the value in the middle and at the very end
    let o = masked(&s, &["ALPHA"], "/usr/bin/head -c 600000 /dev/zero | tr '\\0' a; printf %s \"$ALPHA\"; /usr/bin/head -c 600000 /dev/zero | tr '\\0' a; printf %s \"$ALPHA\"");
    let want = format!("{0}[secret:ALPHA]{0}[secret:ALPHA]", "a".repeat(600_000));
    assert!(o.stdout == want.as_bytes(), "one long line: {} bytes, wanted {}", o.stdout.len(), want.len());
}

#[test]
fn signals_reach_the_command_and_its_status_comes_back() {
    let s = sandbox("mask-signal");
    for (sig, name, want) in [(libc::SIGTERM, "TERM", 42), (libc::SIGINT, "INT", 43), (libc::SIGHUP, "HUP", 44), (libc::SIGUSR1, "USR1", 45)] {
        let script = format!("trap 'echo got-{name}; exit {want}' {name}; echo ready; while :; do sleep 0.05; done");
        // Its own process group: never the foreground of a terminal this test may run in,
        // where a keyboard signal reaches the command by itself and is not passed on twice
        // (tests-sh/run-tty.py covers that case).
        let mut c = s
            .cmd()
            .args(["run", "--mask", "ALPHA", "--", "/bin/sh", "-c", &script])
            .process_group(0)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut first = [0u8; 6];
        c.stdout.as_mut().unwrap().read_exact(&mut first).unwrap();
        assert_eq!(&first, b"ready\n");
        // SAFETY: a signal to the process this test started.
        unsafe { libc::kill(c.id() as i32, sig) };
        let mut rest = String::new();
        c.stdout.take().unwrap().read_to_string(&mut rest).unwrap();
        assert_eq!(rest, format!("got-{name}\n"), "SIG{name} did not reach the command");
        assert_eq!(wait_for(c, 10), Some(want), "status after SIG{name}");
    }
}

/// a background process the command leaves behind keeps
/// the output open, so the filter waits (as bash does). Once the command itself has
/// exited, a signal sent to the filter must act on the filter. It used to be passed on to
/// the dead command, so only SIGKILL ended a process that still held every value.
#[test]
fn after_the_command_exits_a_signal_ends_the_filter() {
    use std::os::unix::process::ExitStatusExt;
    let s = sandbox("mask-orphan");
    let start = |ignore_hup: bool| {
        let mut cmd = s.cmd();
        cmd.args(["run", "--mask", "ALPHA", "--", "/bin/sh", "-c", "sleep 6 & echo ready"])
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if ignore_hup {
            // SAFETY: signal(2) between fork and exec.
            unsafe {
                cmd.pre_exec(|| {
                    libc::signal(libc::SIGHUP, libc::SIG_IGN);
                    Ok(())
                });
            }
        }
        let mut c = cmd.spawn().unwrap();
        let mut first = [0u8; 6];
        c.stdout.as_mut().unwrap().read_exact(&mut first).unwrap();
        assert_eq!(&first, b"ready\n");
        std::thread::sleep(Duration::from_millis(500));
        assert!(c.try_wait().unwrap().is_none(), "the filter waits for the background process");
        c
    };
    // How the filter ended within 3 s of `sig`: Some(signal number), or None if it is still there.
    let ended_by = |c: &mut Child, sig: i32| {
        // SAFETY: a signal to the process this test started.
        unsafe { libc::kill(c.id() as i32, sig) };
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(3) {
            if let Some(st) = c.try_wait().unwrap() {
                return Some(st.signal().unwrap_or(0));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    };
    // Not SIGQUIT: it ends the filter the same way, but macOS writes a crash report for a
    // process that dies of it, and a test must leave nothing outside its temp dir.
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        let mut c = start(false);
        let how = ended_by(&mut c, sig);
        let _ = c.kill();
        let _ = c.wait();
        assert_eq!(how, Some(sig), "signal {sig} after the command exited");
    }
    // A caller that ignores SIGHUP (nohup) keeps a filter that ignores it, as with bash.
    let mut c = start(true);
    let hup = ended_by(&mut c, libc::SIGHUP);
    let term = ended_by(&mut c, libc::SIGTERM);
    let _ = c.kill();
    let _ = c.wait();
    assert_eq!((hup, term), (None, Some(libc::SIGTERM)));
}

#[test]
fn a_reader_that_goes_away_ends_the_command() {
    let s = sandbox("mask-epipe");
    let mut c = s.cmd().args(["run", "--mask", "ALPHA", "--", "/usr/bin/yes"]).stdout(Stdio::piped()).spawn().unwrap();
    let mut some = [0u8; 4096];
    c.stdout.as_mut().unwrap().read_exact(&mut some).unwrap();
    drop(c.stdout.take());
    assert_eq!(wait_for(c, 10), Some(128 + libc::SIGPIPE), "the command did not get a broken pipe");
}

// ---- --fd -------------------------------------------------------------------------------

#[test]
fn a_secret_on_a_file_descriptor_is_not_in_the_environment() {
    let s = sandbox("run-fd");
    same(
        &out(&s, &["--fd", "3", "ALPHA", "--", "/bin/sh", "-c", "cat <&3; printf '|%s' \"${ALPHA-unset}\""]),
        &format!("{ALPHA}|unset"),
        "the value arrives on fd 3 and not in the environment",
    );
    let env = out(&s, &["--fd", "3", "ALPHA", "G=GAMMA", "--", "/usr/bin/env"]);
    let env = String::from_utf8_lossy(&env);
    assert!(!env.contains(ALPHA) && env.contains(&format!("G={GAMMA}\n")), "the fd secret leaked into the environment");
    same(
        &out(&s, &["--fd", "9", "ALPHA", "--fd", "4", "GAMMA", "X=BETA", "--", "/bin/sh", "-c", "cat <&4; printf /; cat <&9; printf \"/$X\""]),
        &format!("{GAMMA}/{ALPHA}/{BETA}"),
        "two descriptors and a variable",
    );
    // only the requested descriptor is open in the command, with and without the filter
    let probe = "for n in 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do if (: <&$n) 2>/dev/null; then echo open-$n; fi; done; echo done";
    // Control: the same probe with no tool in front, started with exactly the descriptor the tool
    // is asked to add. The shell keeps a descriptor or two of its own, and which ones can depend on
    // the descriptors it starts with (on a macOS 15 CI runner, 4 showed up when 7 was open), so each
    // case is compared with a control that starts the same way. A descriptor the tool leaked would
    // still be missing from the control and fail the comparison.
    let control = |fd: Option<i32>| -> String {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", probe]).env_clear().env("PATH", "/usr/bin:/bin");
        let mut p = [0 as libc::c_int; 2];
        if let Some(t) = fd {
            // SAFETY: plain pipe/fcntl/close on descriptors made here. The read end is close-on-exec,
            // so no other test thread's child inherits it; dup2 in the child clears the flag on `t`.
            unsafe {
                assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
                libc::fcntl(p[0], libc::F_SETFD, libc::FD_CLOEXEC);
                libc::close(p[1]);
            }
            let r = p[0];
            // SAFETY: async-signal-safe calls only, between fork and exec.
            unsafe {
                c.pre_exec(move || {
                    if r == t {
                        libc::fcntl(t, libc::F_SETFD, 0);
                    } else if libc::dup2(r, t) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        let o = c.output().unwrap().stdout;
        if fd.is_some() {
            // SAFETY: closing the read end made above.
            unsafe { libc::close(p[0]) };
        }
        String::from_utf8(o).unwrap()
    };
    let bare = control(None);
    assert!(!bare.contains("open-3\n") && !bare.contains("open-7\n") && bare.ends_with("done\n"), "control: {bare}");
    let with3 = control(Some(3));
    let with7 = control(Some(7));
    assert!(with3.starts_with("open-3\n") && with7.contains("open-7\n"), "control with a descriptor: {with3} / {with7}");
    for mask in ["--no-mask", "--mask"] {
        same(&out(&s, &[mask, "ALPHA", "--", "/bin/sh", "-c", probe]), &bare, "no descriptor of this tool is passed on");
        same(&out(&s, &[mask, "--fd", "3", "ALPHA", "--", "/bin/sh", "-c", probe]), &with3, "only descriptor 3 is added");
        same(&out(&s, &[mask, "--fd", "7", "ALPHA", "--", "/bin/sh", "-c", probe]), &with7, "only descriptor 7 is added");
    }
    // 4 KiB fits
    let o = out(&s, &["--fd", "3", "BIG", "--", "/bin/sh", "-c", "wc -c <&3 | tr -d ' '"]);
    same(&o, "4096\n", "a 4 KiB value on a descriptor");
    // under --mask the value is hidden under its secret name, and the command still reads it
    let o = masked(&s, &["--fd", "3", "ALPHA"], "v=$(cat <&3); echo \"${#v} $v\"");
    same(&o.stdout, "13 [secret:ALPHA]\n", "fd value under --mask");
    // a value that does not fit in a pipe buffer: nothing runs
    let huge = "x".repeat(100_000);
    s.scope("mac.env.age", format!("GAMMA={GAMMA}\nHUGE={huge}\n").as_bytes());
    let ran = s.root.join("ran");
    for mask in ["--no-mask", "--mask"] {
        let o = run(&s, &[mask, "--fd", "3", "HUGE", "--", "/usr/bin/touch", ran.to_str().unwrap()]);
        assert_eq!(code(&o), 1);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("does not fit in a pipe buffer"), "{}", err.len());
        assert!(!err.contains("100000") && !err.contains("100,000"), "the message gives away the length of a secret");
        assert!(!ran.exists());
    }
    // the same value in the environment is fine
    same(&out(&s, &["HUGE", "--", "/bin/sh", "-c", "printf %s \"$HUGE\" | wc -c | tr -d ' '"]), "100000\n", "100 kB in the environment");
}

// ---- --env-file: a committed file that names secrets and holds no values ----------------

/// Writes `body` to `name` in the sandbox (the command's working directory).
fn env_file(s: &Sandbox, name: &str, body: &[u8]) -> String {
    std::fs::write(s.root.join(name), body).unwrap();
    name.to_string()
}

/// The access log's `run` names, in order.
fn run_names(s: &Sandbox) -> Vec<String> {
    log(s).lines().map(|l| l.split('\t').collect::<Vec<_>>()).filter(|f| f[1] == "run").map(|f| f[2].to_string()).collect()
}

#[test]
fn an_env_file_is_the_same_as_its_specs_on_the_command_line() {
    let s = sandbox("run-envfile");
    // comments, blank and whitespace-only lines are skipped; no newline after the last line
    let f = env_file(&s, "app.fastsecrets", b"# what app.py needs\n\nA=fastsecrets://ALPHA\n \t\n#G=fastsecrets://BETA\nG=fastsecrets://GAMMA");
    let probe = ["--", "/bin/sh", "-c", "printf %s \"$A/$G/${ALPHA-unset}\""];
    let from_file = out(&s, &[&["--env-file", &f][..], &probe].concat());
    let l1 = run_names(&s);
    let from_specs = out(&s, &[&["A=ALPHA", "G=GAMMA"][..], &probe].concat());
    let l2 = run_names(&s)[l1.len()..].to_vec();
    same(&from_file, &format!("{ALPHA}/{GAMMA}/unset"), "the command gets the file's secrets under its names");
    assert!(from_file == from_specs, "env file and SPECs differ: {} / {}", show(&from_file), show(&from_specs));
    assert_eq!(l1, ["ALPHA", "GAMMA"]);
    assert_eq!(l1, l2, "the access log differs");
    assert!(!log(&s).contains(ALPHA));

    // later files win for the same VAR; a SPEC wins over every file, wherever it is given
    let f1 = env_file(&s, "one", b"A=fastsecrets://ALPHA\nB=fastsecrets://BETA\n");
    let f2 = env_file(&s, "two", b"A=fastsecrets://GAMMA\n");
    let p = ["--", "/bin/sh", "-c", "printf %s \"$A|$B\""];
    same(&out(&s, &[&["--env-file", &f1, "--env-file", &f2][..], &p].concat()), &format!("{GAMMA}|{BETA}"), "a later file wins");
    same(&out(&s, &[&["--env-file", &f2, "--env-file", &f1][..], &p].concat()), &format!("{ALPHA}|{BETA}"), "in either order");
    same(&out(&s, &[&["A=UNI", "--env-file", &f1, "--env-file", &f2][..], &p].concat()), &format!("{UNI}|{BETA}"), "a SPEC before the files wins");
    same(&out(&s, &[&["--env-file", &f2, "A=UNI"][..], &p].concat()), &format!("{UNI}|"), "a SPEC after the file wins");
    // the file's SPECs come first in the access log, then the command line's
    let before = run_names(&s).len();
    out(&s, &["--env-file", &f2, "ALPHA", "--", "/usr/bin/true"]);
    assert_eq!(run_names(&s)[before..], ["GAMMA", "ALPHA"]);

    // all or nothing, also for a name another file or a SPEC overrides
    let gone = env_file(&s, "gone", b"A=fastsecrets://NOPE\n");
    let ran = s.root.join("ran");
    for args in [vec!["--env-file", &gone, "A=ALPHA"], vec!["--env-file", &gone, "--env-file", &f1], vec!["--env-file", &f1, "--env-file", &gone]] {
        let o = run(&s, &[&args[..], &["--", "/usr/bin/touch", ran.to_str().unwrap()]].concat());
        assert_eq!(code(&o), 1, "{args:?}: {}", show(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains("'NOPE'"), "{}", show(&o.stderr));
        assert!(!ran.exists());
    }

    // masking hides a value under the file's VAR; --fd works beside a file
    let x = env_file(&s, "x", b"X=fastsecrets://ALPHA\n");
    let o = run(&s, &["--mask", "--env-file", &x, "--", "/bin/sh", "-c", "echo \"$X\""]);
    same(&o.stdout, "[secret:X]\n", "masked under the file's VAR");
    let o = out(&s, &["--fd", "3", "BETA", "--env-file", &x, "--", "/bin/sh", "-c", "printf '%s|%s' \"$(cat <&3)\" \"$X\""]);
    same(&o, &format!("{BETA}|{ALPHA}"), "--fd beside a file");
}

#[test]
fn an_env_file_with_anything_but_references_is_refused_and_nothing_runs() {
    let s = sandbox("run-envfile-bad");
    let ran = s.root.join("ran");
    let pasted = "sk-pasted-by-mistake-0123456789";
    let good = env_file(&s, "good", b"A=fastsecrets://ALPHA\n");
    let cases: Vec<(&[u8], &str)> = vec![
        (b"A=fastsecrets://ALPHA\nTOKEN=sk-pasted-by-mistake-0123456789\n", "f:2: the value is not fastsecrets://SECRET_NAME; a literal value is never used"), // gitleaks:allow (dummy pasted value)
        (b"sk-pasted-by-mistake-0123456789\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"sk-pasted-by-mistake-0123456789==\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"bad-var=fastsecrets://ALPHA\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"export A=fastsecrets://ALPHA\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"  A=fastsecrets://ALPHA\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"=fastsecrets://ALPHA\n", "f:1: expected VAR=fastsecrets://SECRET_NAME"),
        (b"A=\"fastsecrets://ALPHA\"\n", "f:1: the value is not fastsecrets://SECRET_NAME"),
        (b"A=\n", "f:1: the value is not fastsecrets://SECRET_NAME"),
        (b"A=ALPHA\n", "f:1: the value is not fastsecrets://SECRET_NAME"),
        (b"P=login:example.com\n", "f:1: website logins are not supported in an env file"),
        (b"P=fastsecrets://login:example.com:username\n", "f:1: website logins are not supported in an env file"),
        (b"A=fastsecrets://bad-name\n", "f:1: the secret name after fastsecrets:// is not valid"),
        (b"A=fastsecrets://\n", "f:1: the secret name after fastsecrets:// is not valid"),
        (b"A=fastsecrets://ALPHA \n", "f:1: the secret name after fastsecrets:// is not valid"),
        (b"A=fastsecrets://ALPHA\r\n", "f:1: the secret name after fastsecrets:// is not valid"),
        (b"# x\nA=fastsecrets://ALPHA\n\nA=fastsecrets://GAMMA\n", "f:4: A is set twice in this file (first on line 2)"),
        (b"A=fastsecrets://AL\0PHA\n", "env file 'f' contains a NUL byte"),
    ];
    for (body, want) in cases {
        let f = env_file(&s, "f", body);
        for args in [vec!["--env-file", &f], vec!["--env-file", &good, "--env-file", &f, "GAMMA"]] {
            let o = run(&s, &[&args[..], &["--", "/usr/bin/touch", ran.to_str().unwrap()]].concat());
            let err = String::from_utf8_lossy(&o.stderr);
            assert_eq!(code(&o), 2, "{}: {}", show(body), show(&o.stderr));
            assert!(err.contains(&format!("fastsecrets run: {want}")), "{}: {}", show(body), show(&o.stderr));
            assert!(!err.contains(pasted), "a pasted value was echoed");
            assert!(o.stdout.is_empty() && !ran.exists(), "{}", show(body));
        }
    }
    // the file names: missing, a folder, none
    std::fs::create_dir_all(s.root.join("folder")).unwrap();
    for (args, want) in [
        (vec!["--env-file", "no-such-file"], "cannot read env file 'no-such-file'"),
        (vec!["--env-file", "folder"], "cannot read env file 'folder'"),
        (vec!["--env-file", "/dev/null"], "cannot read env file '/dev/null'"),
        (vec!["--env-file", ""], "--env-file needs a file name"),
        (vec!["--env-file"], "--env-file needs a file name"),
    ] {
        let o = run(&s, &[&args[..], &["--", "/usr/bin/touch", ran.to_str().unwrap()]].concat());
        assert_eq!(code(&o), 2, "{args:?}: {}", show(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains(want), "{args:?}: {}", show(&o.stderr));
        assert!(!ran.exists());
    }
    // an unreadable file (root reads it anyway: then there is nothing to check)
    let locked = env_file(&s, "locked", b"A=fastsecrets://ALPHA\n");
    std::fs::set_permissions(s.root.join(&locked), std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(s.root.join(&locked)).is_err() {
        let o = run(&s, &["--env-file", &locked, "--", "/usr/bin/touch", ran.to_str().unwrap()]);
        assert_eq!(code(&o), 2, "{}", show(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stderr).contains("cannot read env file 'locked'"), "{}", show(&o.stderr));
        assert!(!ran.exists());
    }
    let o = run(&s, &["--env-file", "--", "/usr/bin/true"]);
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("--env-file needs a file name"));
    // a file with no references and no SPEC: nothing to run with
    let empty = env_file(&s, "empty", b"# nothing yet\n\n");
    let o = run(&s, &["--env-file", &empty, "--", "/usr/bin/true"]);
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("name at least one secret"));
    assert!(!log(&s).contains("\trun\t"), "a refused run was logged as an access");
    // a file named like an option or stdin is a file
    for nm in ["-", "-x"] {
        let f = env_file(&s, nm, b"A=fastsecrets://ALPHA\n");
        same(&out(&s, &["--env-file", &f, "--", "/bin/sh", "-c", "printf %s \"$A\""]), ALPHA, nm);
    }
}

/// Run-only (`#@runonly NAME`): run hands it over in an agent's shell, masked; --no-mask is
/// refused there for it (nothing runs). A person's --no-mask is unaffected.
#[test]
fn run_only_runs_masked_and_refuses_no_mask_in_an_agent_shell() {
    let s = Sandbox::new("runonly");
    s.scope("a.env.age", format!("#@runonly RO\nRO={ALPHA}\nB={BETA}\n").as_bytes());
    let agent = |args: &[&str]| s.cmd().arg("run").args(args).env("FASTSECRETS_AGENT", "1").output().unwrap();
    let o = agent(&["RO", "--", "/bin/sh", "-c", "printf '%s' \"$RO\""]);
    assert_eq!(code(&o), 0, "{}", show(&o.stderr));
    same(&o.stdout, "[secret:RO]", "masked by default");
    let o = agent(&["--fd", "3", "RO", "--", "/bin/sh", "-c", "cat <&3"]);
    assert_eq!(code(&o), 0, "{}", show(&o.stderr));
    same(&o.stdout, "[secret:RO]", "--fd is masked too");
    let ran = s.root.join("ran");
    let ran = ran.to_str().unwrap();
    let o = agent(&["--no-mask", "B", "RO", "--", "/usr/bin/touch", ran]);
    assert_eq!(code(&o), 1, "{}", show(&o.stderr));
    assert!(o.stdout.is_empty() && !std::path::Path::new(ran).exists(), "nothing ran");
    assert!(String::from_utf8_lossy(&o.stderr).contains("'RO' is run-only"), "{}", show(&o.stderr));
    let o = agent(&["--no-mask", "B", "--", "/usr/bin/true"]);
    assert_eq!(code(&o), 0, "--no-mask of a plain secret: {}", show(&o.stderr));
    same(&out(&s, &["--no-mask", "RO", "--", "/bin/sh", "-c", "printf '%s' \"$RO\""]), ALPHA, "a person's --no-mask");
}

/// Plan T9 and D6: a `fastsecrets` started inside `run` still knows an agent reads the
/// output, and each marker alone turns agent mode on. The nested call finds the store at
/// the defaults (this sandbox lives there), since `run` removed FASTSECRETS_DIR and the rest.
#[test]
fn a_nested_fastsecrets_inside_run_still_sees_agent_mode() {
    let s = Sandbox::new("nested");
    s.scope("a.env.age", b"#@runonly RO\nRO=ro-dummy-value\nP=plain-dummy\n");
    let nested = |marker: Option<&str>| -> Output {
        let mut c = s.cmd();
        c.args(["run", "--no-mask", "P", "--", BIN, "get", "RO"]);
        if let Some(m) = marker {
            c.env(m, "1");
        }
        c.output().unwrap()
    };
    let o = nested(None);
    assert_eq!((code(&o), o.stdout.as_slice()), (0, b"ro-dummy-value".as_slice()), "{}", show(&o.stderr));
    for m in ["FASTSECRETS_AGENT", "SECRETS_AGENT", "CLAUDECODE"] {
        let o = nested(Some(m));
        assert_eq!(code(&o), 1, "{m}: {}", show(&o.stderr));
        assert!(o.stdout.is_empty(), "{m}: the nested get printed a run-only value");
        assert!(String::from_utf8_lossy(&o.stderr).contains("'RO' is run-only"), "{m}: {}", show(&o.stderr));
    }
}

/// A variable of ours whose name no shell can unset: the native run strips it and the
/// command runs (the bash run used for logins stops instead; tests/bash/test-names.sh).
#[test]
fn a_variable_of_ours_with_an_odd_name_is_stripped() {
    let s = sandbox("run-odd-name");
    let o = s.cmd().args(["run", "ALPHA", "--", "/usr/bin/env"]).env("FASTSECRETS_A.B", "1").output().unwrap();
    assert_eq!(code(&o), 0, "{}", show(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.lines().any(|l| l.starts_with("ALPHA=")), "the command ran");
    assert!(!out.lines().any(|l| l.starts_with("FASTSECRETS_A.B=")), "the variable reached the command");
}
