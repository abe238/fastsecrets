//! The front door (DESIGN section 9): `get` and `run` native, everything else handed to
//! `<prefix>/libexec/fastsecrets/fastsecrets-<cmd>` next to the canonicalized binary,
//! never found on PATH. Each test builds its own prefix in a temp dir with a copy of the
//! binary; nothing outside it is read or written, and every spawn clears the environment.

mod common;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Prefix {
    root: PathBuf,
}

impl Prefix {
    fn new(tag: &str) -> Prefix {
        let mut rnd = [0u8; 8];
        fastsecrets::util::random_bytes(&mut rnd);
        let root = std::env::temp_dir().join(format!("fastsecrets-fd.{tag}.{}", fastsecrets::util::hex(&rnd)));
        std::fs::create_dir_all(root.join("bin")).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_fastsecrets"), root.join("bin/fastsecrets")).unwrap();
        Prefix { root }
    }
    fn bin(&self) -> PathBuf {
        self.root.join("bin/fastsecrets")
    }
    fn libexec(&self) -> PathBuf {
        self.root.join("libexec/fastsecrets")
    }
    /// A stand-in script at libexec/fastsecrets/fastsecrets-<cmd>.
    fn stub(&self, cmd: &str, body: &str) {
        std::fs::create_dir_all(self.libexec()).unwrap();
        let p = self.libexec().join(format!("fastsecrets-{cmd}"));
        std::fs::write(&p, format!("#!/bin/bash\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn cmd(&self, exe: &Path) -> Command {
        let mut c = Command::new(exe);
        c.env_clear().env("HOME", self.root.join("home")).env("PATH", "/usr/bin:/bin").current_dir(&self.root);
        c
    }
    fn run(&self, args: &[&str]) -> Output {
        let mut c = self.cmd(&self.bin());
        c.args(args).stdin(Stdio::null());
        retry_busy(|| c.output())
    }
}

impl Drop for Prefix {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn s(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Runs `f` until it does not fail with ETXTBSY. Every test writes an executable (the binary
/// copy, the stubs) while other test threads fork; a child forked during that write holds
/// the file open for writing until it execs, and an exec of the file in that window fails
/// with "Text file busy". The window is short, so a retry is the standard fix.
fn retry_busy<T>(mut f: impl FnMut() -> std::io::Result<T>) -> T {
    for _ in 0..100 {
        match f() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            r => return r.unwrap(),
        }
    }
    f().unwrap()
}

const ECHO: &str = r#"printf 'ran:%s' "$0"; for a in "$@"; do printf '|%s' "$a"; done"#;

#[test]
fn a_bash_command_execs_its_script_with_the_arguments() {
    let p = Prefix::new("exec");
    p.stub("list", ECHO);
    let o = p.run(&["list", "--scope", "a b"]);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let want = format!("ran:{}|--scope|a b", p.libexec().join("fastsecrets-list").display());
    assert_eq!(s(&o.stdout), want);
}

#[test]
fn the_script_gets_the_callers_environment_and_sigpipe() {
    let p = Prefix::new("env");
    // 141 = 128 + SIGPIPE: `yes` died of SIGPIPE, as it does under any shell, so the
    // runtime's ignored SIGPIPE was not passed on.
    p.stub("verify", r#"printf '%s|' "$FASTSECRETS_TEST_VAR"; yes | head -1 >/dev/null; printf '%s' "${PIPESTATUS[0]}""#);
    let mut c = p.cmd(&p.bin());
    c.arg("verify").env("FASTSECRETS_TEST_VAR", "kept");
    let o = retry_busy(|| c.output());
    assert_eq!(s(&o.stdout), "kept|141", "{}", s(&o.stderr));
}

#[test]
fn a_symlink_to_the_binary_uses_the_real_binarys_libexec() {
    let real = Prefix::new("real");
    real.stub("key", "printf real");
    let other = Prefix::new("link");
    other.stub("key", "printf decoy");
    let link = other.root.join("bin/fastsecrets-link");
    std::os::unix::fs::symlink(real.bin(), &link).unwrap();
    let mut c = other.cmd(&link);
    c.arg("key");
    let o = retry_busy(|| c.output());
    assert_eq!(s(&o.stdout), "real", "{}", s(&o.stderr));
}

#[test]
fn a_missing_libexec_is_a_clear_error_and_path_is_never_searched() {
    let p = Prefix::new("missing");
    // A decoy on PATH, with the name the script would have: it must not run.
    let decoy = p.root.join("decoy");
    std::fs::create_dir_all(&decoy).unwrap();
    for name in ["fastsecrets-list", "list"] {
        let f = decoy.join(name);
        std::fs::write(&f, "#!/bin/sh\nprintf DECOY\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let mut c = p.cmd(&p.bin());
    c.arg("list").env("PATH", format!("{}:/usr/bin:/bin", decoy.display()));
    let o = retry_busy(|| c.output());
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty(), "{}", s(&o.stdout));
    let err = s(&o.stderr);
    assert!(err.contains("not installed at") && err.contains(&p.libexec().display().to_string()), "{err}");
    assert!(err.contains("fastsecrets setup-libexec"), "{err}");
    // Help still answers (exit 0) before the scripts are installed: the native usage,
    // with --copy, and how to install the rest.
    for args in [&[][..], &["-h"], &["--help"], &["help"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", s(&o.stderr));
        assert!(s(&o.stdout).starts_with("usage: fastsecrets get") && s(&o.stdout).contains("--copy"), "{args:?}");
        assert!(s(&o.stderr).contains("fastsecrets setup-libexec"), "{args:?}: {}", s(&o.stderr));
    }
    assert_eq!(p.run(&["help", "set"]).status.code(), Some(1), "one command's help still needs the scripts");
}

#[test]
fn delete_and_remove_run_the_rm_script() {
    let p = Prefix::new("alias");
    p.stub("rm", ECHO);
    for alias in ["delete", "remove"] {
        let o = p.run(&[alias, "NAME", "--yes"]);
        assert_eq!(o.status.code(), Some(0), "{alias}: {}", s(&o.stderr));
        let want = format!("ran:{}|NAME|--yes", p.libexec().join("fastsecrets-rm").display());
        assert_eq!(s(&o.stdout), want, "{alias}");
    }
}

#[test]
fn an_unknown_command_is_a_usage_error_and_never_a_path() {
    let p = Prefix::new("unknown");
    p.stub("list", ECHO);
    for bad in ["frobnicate", "../libexec/fastsecrets/fastsecrets-list", "list/..", "LIST", ""] {
        let o = p.run(&[bad]);
        assert_eq!(o.status.code(), Some(2), "{bad:?}: {}", s(&o.stderr));
        assert!(o.stdout.is_empty(), "{bad:?}");
    }
}

#[test]
fn get_and_run_stay_native_and_their_exceptions_are_handed_off() {
    let p = Prefix::new("native");
    p.stub("get", ECHO);
    p.stub("run", ECHO);
    p.stub("help", ECHO);
    // Native: no key in this HOME, so they fail by themselves, and no script ran.
    for args in [&["get", "NAME"][..], &["run", "NAME", "--", "true"], &["get", "A", "B"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}: {}", s(&o.stdout));
        assert!(s(&o.stderr).contains("no age identity"), "{args:?}: {}", s(&o.stderr));
    }
    // get --copy and a website login SPEC: the bash side, with the arguments as given.
    let o = p.run(&["get", "NAME", "--copy"]);
    assert_eq!(s(&o.stdout), format!("ran:{}|NAME|--copy", p.libexec().join("fastsecrets-get").display()));
    let o = p.run(&["run", "--mask", "A", "P=login:example.com", "--", "cmd", "x"]);
    assert_eq!(
        s(&o.stdout),
        format!("ran:{}|--mask|A|P=login:example.com|--|cmd|x", p.libexec().join("fastsecrets-run").display())
    );
    // help: the bash command list; help get / help run / version: native.
    assert_eq!(s(&p.run(&["help", "set"]).stdout), format!("ran:{}|set", p.libexec().join("fastsecrets-help").display()));
    assert_eq!(s(&p.run(&[]).stdout), format!("ran:{}", p.libexec().join("fastsecrets-help").display()));
    assert_eq!(s(&p.run(&["--help"]).stdout), format!("ran:{}", p.libexec().join("fastsecrets-help").display()));
    assert!(s(&p.run(&["help", "get"]).stdout).starts_with("usage: fastsecrets get"));
    assert!(s(&p.run(&["help", "run"]).stdout).starts_with("usage: fastsecrets run"));
    assert_eq!(s(&p.run(&["version"]).stdout), format!("fastsecrets {}\n", env!("CARGO_PKG_VERSION")));
    assert_eq!(s(&p.run(&["-V"]).stdout), format!("fastsecrets {}\n", env!("CARGO_PKG_VERSION")));
}

#[test]
fn setup_libexec_installs_the_bash_side_as_shipped() {
    let p = Prefix::new("setup");
    let o = p.run(&["setup-libexec"]);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("libexec/fastsecrets");
    let mut n = 0;
    for e in std::fs::read_dir(&src).unwrap() {
        let e = e.unwrap();
        let got = p.libexec().join(e.file_name());
        assert_eq!(std::fs::read(&got).unwrap(), std::fs::read(e.path()).unwrap(), "{}", got.display());
        let mode = std::fs::metadata(&got).unwrap().permissions().mode() & 0o777;
        let fname = e.file_name().to_string_lossy().into_owned();
        let want = if fname == "VERSION" || fname == "_fastsecrets-lib" { 0o644 } else { 0o755 };
        assert_eq!(mode, want, "{}", got.display());
        n += 1;
    }
    assert!(n > 15);
    // Run again: an upgrade overwrites in place.
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    assert_eq!(p.run(&["setup-libexec", "extra"]).status.code(), Some(2));
}

/// Where age is, for the test that runs the real bash side. None: that test is skipped.
fn age_dir() -> Option<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .chain(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map(PathBuf::from))
        .find(|d| d.join("age").is_file() && d.join("age-keygen").is_file())
}

/// A first-time user: init on an empty HOME (software key), set, then the native get and
/// run, and init again changes nothing. Real scripts, installed by setup-libexec.
#[test]
fn init_then_set_then_get_on_a_fresh_home() {
    let Some(age) = age_dir() else {
        eprintln!("skipped: age is not installed");
        return;
    };
    let p = Prefix::new("init");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let home = p.root.join("home");
    std::fs::create_dir_all(&home).unwrap();
    // Plan T9: a made-up 0.x store, key and state at the old default folders and at the
    // folders every old name points to. The whole flow below, Rust and bash, must leave
    // them exactly as they are.
    let traps = common::make_traps(&p.root, &home);
    // Made-up names: `run` removes FASTSECRETS_* and _FASTSECRETS_* by prefix (plan D7),
    // and leaves another tool's SECRETS_* alone.
    let made_up = [("FASTSECRETS_X", "made-up"), ("_FASTSECRETS_X", "made-up"), ("SECRETS_MINE", "the caller's own")];
    // Commands that could reach the login session, the keychain or the clipboard fail.
    let stubs = p.root.join("stubs");
    std::fs::create_dir_all(&stubs).unwrap();
    for c in ["security", "launchctl", "crontab", "osascript", "pbcopy", "pbpaste", "sudo"] {
        let f = stubs.join(c);
        std::fs::write(&f, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let gitconfig = p.root.join("gitconfig");
    std::fs::write(
        &gitconfig,
        "[user]\n\tname = fastsecrets test\n\temail = test@example.invalid\n[init]\n\tdefaultBranch = main\n[commit]\n\tgpgsign = false\n",
    )
    .unwrap();
    let path = format!("{}:{}:/usr/bin:/bin", stubs.display(), age.display());
    let fs = |args: &[&str], stdin: Option<&str>| -> Output {
        let mut c = p.cmd(&p.bin());
        c.args(args)
            .env("PATH", &path)
            .env("TMPDIR", &p.root)
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_GLOBAL", &gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .envs(common::old_names(&p.root))
            .envs(made_up)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = retry_busy(|| c.spawn());
        {
            use std::io::Write;
            let mut w = child.stdin.take().unwrap();
            if let Some(v) = stdin {
                w.write_all(v.as_bytes()).unwrap();
            }
        }
        child.wait_with_output().unwrap()
    };

    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(s(&o.stdout).starts_with("age1"), "{}", s(&o.stdout));
    // The defaults: the store, the key and the recipients list live under this HOME.
    let store = home.join(".fastsecrets/store");
    assert!(store.join(".git").is_dir());
    assert!(store.join(".gitignore").is_file());
    let rcpt = std::fs::read_to_string(store.join("recipients/all.txt")).unwrap();
    assert!(rcpt.contains(s(&o.stdout).trim()), "{rcpt}");
    let key = std::fs::read_to_string(home.join(".fastsecrets/key.txt")).unwrap();
    assert!(key.contains("AGE-SECRET-KEY-"), "a software key");
    assert_eq!(std::fs::metadata(home.join(".fastsecrets/key.txt")).unwrap().permissions().mode() & 0o777, 0o600);

    let o = fs(&["set", "DEMO_TOKEN"], Some("dummy-value-for-tests"));
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(store.join("store/all.env.age").is_file());
    let o = fs(&["get", "DEMO_TOKEN"], None);
    assert_eq!((o.status.code(), s(&o.stdout)), (Some(0), "dummy-value-for-tests".to_string()), "{}", s(&o.stderr));
    let o = fs(&["run", "DEMO_TOKEN", "--", "sh", "-c", "test \"$DEMO_TOKEN\" = dummy-value-for-tests"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(s(&fs(&["list"], None).stdout).contains("DEMO_TOKEN"), true);

    // A website login through the hand-off, then read back by a run with a login SPEC.
    let o = fs(&["login", "set", "example.com", "--user", "alice"], Some("dummy-login-password"));
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let o = fs(&["run", "P=login:example.com", "--", "sh", "-c", "test \"$P\" = dummy-login-password"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    // An env file read natively, and beside a login SPEC, which hands both to the bash side.
    let envf = p.root.join("app.fastsecrets");
    std::fs::write(&envf, "# names only\nT=fastsecrets://DEMO_TOKEN\n").unwrap();
    let envf = envf.to_str().unwrap();
    let o = fs(&["run", "--env-file", envf, "--", "sh", "-c", "test \"$T\" = dummy-value-for-tests"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let o = fs(
        &["run", "--env-file", envf, "P=login:example.com", "--", "sh", "-c", "test \"$T|$P\" = dummy-value-for-tests\\|dummy-login-password"],
        None,
    );
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    // A login in the file is refused by both halves, with the same message.
    std::fs::write(p.root.join("bad.fastsecrets"), "P=fastsecrets://login:example.com\n").unwrap();
    let bad = p.root.join("bad.fastsecrets");
    let bad = bad.to_str().unwrap();
    for extra in [&[][..], &["Q=login:example.com"]] {
        let o = fs(&[&["run", "--env-file", bad][..], extra, &["--", "true"]].concat(), None);
        assert_eq!(o.status.code(), Some(2), "{extra:?}: {}", s(&o.stderr));
        assert_eq!(
            s(&o.stderr),
            format!("fastsecrets run: {bad}:1: website logins are not supported in an env file; give VAR=login:SITE on the command line\n"),
            "{extra:?}"
        );
    }

    // Again, over the store it made and now holds secrets: nothing changes, exit 0.
    let head = || {
        Command::new("git").arg("-C").arg(&store).args(["rev-parse", "HEAD"]).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap().stdout
    };

    // In an agent's shell, through the hand-off, the commands that destroy secrets refuse
    // with one line and change nothing; set still works.
    let agent = |var: &str, args: &[&str], stdin: Option<&str>| -> Output {
        let mut c = p.cmd(&p.bin());
        c.args(args)
            .env("PATH", &path)
            .env("TMPDIR", &p.root)
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_GLOBAL", &gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .envs(common::old_names(&p.root))
            .envs(made_up)
            .env(var, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        {
            use std::io::Write;
            let mut w = child.stdin.take().unwrap();
            if let Some(v) = stdin {
                w.write_all(v.as_bytes()).unwrap();
            }
        }
        child.wait_with_output().unwrap()
    };
    let snapshot = || {
        let mut v = head();
        for f in ["store/all.env.age", "store/all.logins.age", "recipients/all.txt"] {
            v.extend(std::fs::read(store.join(f)).unwrap());
        }
        v
    };
    // The command's environment on both paths of run (plan B5): the native one, and the
    // bash fastsecrets-run that a login SPEC hands to.
    let child_env = |o: &Output| -> Vec<(String, String)> {
        assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
        s(&o.stdout).lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
    };
    let old = common::old_names(&p.root);
    for spec in ["T=DEMO_TOKEN", "T=login:example.com"] {
        for marker in [None, Some("FASTSECRETS_AGENT"), Some("SECRETS_AGENT")] {
            let args = ["run", spec, "--", "/usr/bin/env"];
            let env = child_env(&match marker {
                None => fs(&args, None),
                Some(m) => agent(m, &args, None),
            });
            let keys: Vec<&str> = env.iter().map(|(k, _)| k.as_str()).collect();
            let ours: Vec<&str> =
                keys.iter().copied().filter(|k| k.starts_with("FASTSECRETS_") || k.starts_with("_FASTSECRETS_")).collect();
            let want: &[&str] = if marker == Some("FASTSECRETS_AGENT") { &["FASTSECRETS_AGENT"] } else { &[] };
            assert_eq!(ours, want, "{spec} {marker:?}");
            let value = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
            assert_eq!(value("SECRETS_MINE"), Some("the caller's own"), "{spec} {marker:?}");
            assert_eq!(value("SECRETS_AGENT"), (marker == Some("SECRETS_AGENT")).then_some("1"), "{spec} {marker:?}");
            for (k, v) in &old {
                assert_eq!(value(k), v.to_str(), "{spec} {marker:?}: {k}");
            }
        }
    }
    // SECRETS_AGENT alone is a marker too (plan D6).
    for var in ["FASTSECRETS_AGENT", "SECRETS_AGENT", "CLAUDECODE"] {
        for args in [
            &["rm", "DEMO_TOKEN", "--yes"][..],
            &["login", "rm", "example.com", "--yes"],
            &["purge"],
            &["edit", "--reencrypt", "all"],
        ] {
            let before = snapshot();
            let o = agent(var, args, None);
            let err = s(&o.stderr);
            assert_eq!(o.status.code(), Some(1), "{var} {args:?}: {err}");
            assert_eq!((s(&o.stdout).as_str(), err.lines().count()), ("", 1), "{var} {args:?}: {err}");
            assert!(err.contains("refused in an AI agent's shell") && err.contains("in their own terminal"), "{var} {args:?}: {err}");
            assert_eq!(snapshot(), before, "{var} {args:?} changed the store");
        }
    }
    let o = agent("FASTSECRETS_AGENT", &["set", "AGENT_MADE"], Some("dummy-agent-value"));
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(s(&fs(&["get", "AGENT_MADE"], None).stdout), "dummy-agent-value");
    // With a machine dropped from the list but still in the ciphertext, an agent's set
    // would cut it off: refused like the rest. The person re-encrypts back afterwards.
    let k = Command::new("age-keygen").arg("-pq").env("PATH", &path).output().unwrap();
    let other = s(&k.stdout).lines().find(|l| l.starts_with("# public key: ")).unwrap()["# public key: ".len()..].to_string();
    std::fs::write(store.join("recipients/all.txt"), format!("{rcpt}{other}\n")).unwrap();
    let o = fs(&["edit", "--reencrypt", "all"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    std::fs::write(store.join("recipients/all.txt"), &rcpt).unwrap();
    let before = snapshot();
    let o = agent("FASTSECRETS_AGENT", &["set", "AGENT_MADE"], Some("dummy-agent-value-2"));
    let err = s(&o.stderr);
    assert_eq!((o.status.code(), s(&o.stdout).as_str(), err.lines().count()), (Some(1), "", 1), "{err}");
    assert!(err.contains("a machine was removed from recipients/all.txt") && err.contains("in their own terminal"), "{err}");
    assert_eq!(snapshot(), before, "a refused set changed the store");
    let o = fs(&["edit", "--reencrypt", "all"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    let before = head();
    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("nothing changed"), "{}", s(&o.stderr));
    assert_eq!(head(), before);
    // With a second recipient beside this machine's key (a recovery key, another
    // machine): still this machine's store, still nothing to do.
    std::fs::write(store.join("recipients/all.txt"), format!("{rcpt}# other\nage1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n")).unwrap();
    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(head(), before);
    // A store this machine's key is not in: refused, untouched.
    std::fs::write(store.join("recipients/all.txt"), "# other\nage1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq\n").unwrap();
    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("already holds a store"), "{}", s(&o.stderr));
    assert_eq!(head(), before);
    assert_eq!(common::trap_snapshot(&p.root, &home), traps, "an old variable or an old default folder was used (plan T9)");
}

/// init twice in a row before any secret: the second run is a no-op with exit 0.
#[test]
fn init_is_idempotent_and_never_clobbers() {
    let Some(age) = age_dir() else {
        eprintln!("skipped: age is not installed");
        return;
    };
    let p = Prefix::new("idem");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let home = p.root.join("home");
    let gitconfig = p.root.join("gitconfig");
    std::fs::write(&gitconfig, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n").unwrap();
    let path = format!("{}:/usr/bin:/bin", age.display());
    let fs = |args: &[&str], dir: &Path| -> Output {
        let mut c = p.cmd(&p.bin());
        c.args(args)
            .env("PATH", &path)
            .env("FASTSECRETS_DIR", dir)
            .env("FASTSECRETS_KEY", home.join("key.txt"))
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_GLOBAL", &gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null());
        retry_busy(|| c.output())
    };
    let store = p.root.join("store");
    assert_eq!(fs(&["init", "--file"], &store).status.code(), Some(0));
    let o = fs(&["init", "--file"], &store);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("nothing changed"), "{}", s(&o.stderr));
    // A folder with someone else's files: refused, untouched.
    let other = p.root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("notes.txt"), "mine").unwrap();
    let o = fs(&["init", "--file"], &other);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1);
    // A usage error.
    assert_eq!(fs(&["init", "--nope"], &store).status.code(), Some(2));
    // The key at FASTSECRETS_KEY was made by the first init and reused by the second.
    let key = std::fs::read_to_string(home.join("key.txt")).unwrap();
    let rcpt = std::fs::read_to_string(store.join("recipients/all.txt")).unwrap();
    assert_eq!(rcpt.lines().filter(|l| l.starts_with("age1")).count(), 1);
    assert!(key.contains("AGE-SECRET-KEY-"));
}

/// An existing key is reused for a new store, and a first commit that fails (git has no
/// identity) leaves a store that the next init finishes.
#[test]
fn init_reuses_a_key_and_resumes_after_a_failed_commit() {
    let Some(age) = age_dir() else {
        eprintln!("skipped: age is not installed");
        return;
    };
    let p = Prefix::new("resume");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let key = p.root.join("key.txt");
    let st = Command::new(age.join("age-keygen")).arg("-pq").arg("-o").arg(&key).env_clear().stderr(Stdio::null()).status().unwrap();
    assert!(st.success());
    let pubkey = Command::new(age.join("age-keygen")).arg("-y").arg(&key).env_clear().output().unwrap().stdout;
    let pubkey = s(&pubkey).trim().to_string();
    assert!(pubkey.starts_with("age1"));
    // First, git with no identity it may use: the commit fails.
    let noid = p.root.join("noid.gitconfig");
    std::fs::write(&noid, "[user]\n\tuseConfigOnly = true\n[commit]\n\tgpgsign = false\n").unwrap();
    let withid = p.root.join("id.gitconfig");
    std::fs::write(&withid, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n").unwrap();
    let store = p.root.join("store");
    let path = format!("{}:/usr/bin:/bin", age.display());
    let fs = |gitconfig: &Path| -> Output {
        let mut c = p.cmd(&p.bin());
        c.args(["init", "--file"])
            .env("PATH", &path)
            .env("FASTSECRETS_DIR", &store)
            .env("FASTSECRETS_KEY", &key)
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_GLOBAL", gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("EMAIL", "")
            .stdin(Stdio::null());
        retry_busy(|| c.output())
    };
    let o = fs(&noid);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("using this machine's existing file key"), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("picks up where it stopped"), "{}", s(&o.stderr));
    let rcpt = std::fs::read_to_string(store.join("recipients/all.txt")).unwrap();
    assert!(rcpt.lines().any(|l| l == pubkey), "{rcpt}");
    // Again, with an identity: finished, and the key was never replaced.
    let o = fs(&withid);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(s(&o.stdout).trim(), pubkey);
    let head = Command::new("git").arg("-C").arg(&store).args(["log", "--format=%s"]).env("GIT_CONFIG_NOSYSTEM", "1").output().unwrap();
    assert_eq!(s(&head.stdout).trim(), "fastsecrets init: all scope");
}
