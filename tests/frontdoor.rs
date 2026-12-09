//! The front door (DESIGN section 9): `get` and `run` native, everything else handed to
//! `<prefix>/libexec/fastsecrets/<version>/fastsecrets-<cmd>` next to the canonicalized
//! binary (its own version's folder, plan D12), never found on PATH. Each test builds its own prefix in a temp dir with a copy of the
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
        // A minimal store at the default folder that the check passes (plan D9): the folder
        // and its format file.
        std::fs::create_dir_all(root.join("home/.fastsecrets/store")).unwrap();
        std::fs::write(root.join("home/.fastsecrets/store/format"), "1\n").unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_fastsecrets"), root.join("bin/fastsecrets")).unwrap();
        Prefix { root }
    }
    fn bin(&self) -> PathBuf {
        self.root.join("bin/fastsecrets")
    }
    /// The binary's own version folder (plan D12): the only place it runs helpers from.
    fn libexec(&self) -> PathBuf {
        self.root.join("libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"))
    }
    /// A stand-in script at libexec/fastsecrets/<version>/fastsecrets-<cmd>.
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

/// Decoys named age, age-keygen and age-plugin-se in `<root>/decoys`, for the front of the
/// PATH of a test that runs the bash helpers: each start writes a line to decoys.log in
/// that folder and fails. No helper runs stock age (W5), and the helpers add Homebrew's
/// folders at the end of PATH, where an installed age may be.
fn decoys(root: &Path) -> PathBuf {
    let d = root.join("decoys");
    std::fs::create_dir_all(&d).unwrap();
    for c in ["age", "age-keygen", "age-plugin-se"] {
        let f = d.join(c);
        std::fs::write(&f, format!("#!/bin/sh\nprintf '%s\\n' \"${{0##*/}} $*\" >>'{}'\nexit 1\n", d.join("decoys.log").display()))
            .unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    d
}

/// No decoy of `decoys()` was started.
fn no_decoy_started(d: &Path) {
    let log = std::fs::read_to_string(d.join("decoys.log")).unwrap_or_default();
    assert!(log.is_empty(), "stock age was run: {log}");
}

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
    real.stub("list", "printf real");
    let other = Prefix::new("link");
    other.stub("list", "printf decoy");
    let link = other.root.join("bin/fastsecrets-link");
    std::os::unix::fs::symlink(real.bin(), &link).unwrap();
    let mut c = other.cmd(&link);
    c.arg("list");
    let o = retry_busy(|| c.output());
    assert_eq!(s(&o.stdout), "real", "{}", s(&o.stderr));
}

/// Every helper start gets `_FASTSECRETS_BIN`: the full path of the real binary file (a
/// link to it resolved), replacing whatever the caller had, so a helper can call the
/// binary back without looking on PATH.
#[test]
fn the_hand_off_tells_the_helper_where_the_binary_is() {
    let real = Prefix::new("binvar");
    real.stub("list", r#"printf '%s' "$_FASTSECRETS_BIN""#);
    let other = Prefix::new("binvar-link");
    let link = other.root.join("bin/fastsecrets-link");
    std::os::unix::fs::symlink(real.bin(), &link).unwrap();
    for (exe, caller) in [(real.bin(), None), (real.bin(), Some("/usr/bin/false")), (link, Some("fastsecrets"))] {
        let mut c = real.cmd(&exe);
        c.arg("list");
        if let Some(v) = caller {
            c.env("_FASTSECRETS_BIN", v);
        }
        let o = retry_busy(|| c.output());
        assert_eq!(s(&o.stdout), real.bin().display().to_string(), "{} {caller:?}: {}", exe.display(), s(&o.stderr));
    }
}

/// `key` is answered by the binary (D13): a `fastsecrets-key` script in the version
/// folder never runs, for `key` or `help key`.
#[test]
fn key_is_answered_by_the_binary() {
    let p = Prefix::new("keynative");
    let marker = p.root.join("ran");
    p.stub("key", &format!("printf ran >'{}'", marker.display()));
    p.stub("help", ECHO);
    let o = p.run(&["key"]);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("no key at") && s(&o.stderr).contains("fastsecrets key new"), "{}", s(&o.stderr));
    for args in [&["key", "--help"][..], &["help", "key"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(s(&o.stdout).starts_with("usage: fastsecrets key"), "{args:?}: {}", s(&o.stdout));
    }
    assert!(!marker.exists(), "the key script ran");
}

/// `recovery` is answered by the binary (D13): a `fastsecrets-recovery` script in the
/// version folder never runs, for `recovery`, `recovery --help` or `help recovery`.
#[test]
fn recovery_is_answered_by_the_binary() {
    let p = Prefix::new("recnative");
    let marker = p.root.join("ran");
    p.stub("recovery", &format!("printf ran >'{}'", marker.display()));
    p.stub("help", ECHO);
    let o = p.run(&["recovery"]);
    assert_eq!(o.status.code(), Some(2), "{}", s(&o.stderr));
    assert!(s(&o.stdout).starts_with("usage: fastsecrets recovery"), "{}", s(&o.stdout));
    for args in [&["recovery", "--help"][..], &["help", "recovery"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(s(&o.stdout).starts_with("usage: fastsecrets recovery"), "{args:?}: {}", s(&o.stdout));
    }
    let o = p.run(&["recovery", "test", "x"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(s(&o.stderr).contains("needs a terminal"), "{}", s(&o.stderr));
    assert!(!marker.exists(), "the recovery script ran");
}

/// `chip-helper` is answered by the binary (plan 5.9, D13): a `fastsecrets-chip-helper`
/// script in the version folder never runs, for `chip-helper`, `chip-helper --help` or
/// `help chip-helper`. (Only usage and help here: neither reads or writes a state folder.)
#[test]
fn chip_helper_is_answered_by_the_binary() {
    let p = Prefix::new("chipnative");
    let marker = p.root.join("ran");
    p.stub("chip-helper", &format!("printf ran >'{}'", marker.display()));
    p.stub("help", ECHO);
    let o = p.run(&["chip-helper"]);
    assert_eq!(o.status.code(), Some(2), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("usage: fastsecrets chip-helper"), "{}", s(&o.stderr));
    for args in [&["chip-helper", "--help"][..], &["help", "chip-helper"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(s(&o.stdout).starts_with("usage: fastsecrets chip-helper"), "{args:?}: {}", s(&o.stdout));
    }
    assert!(!marker.exists(), "the chip-helper script ran");
}

/// `rekey` is answered by the binary (plan 5.8, D13): a `fastsecrets-rekey` script in the
/// version folder never runs, for `rekey`, `rekey --help`, `help rekey` or a usage error.
#[test]
fn rekey_is_answered_by_the_binary() {
    let p = Prefix::new("rekeynative");
    let marker = p.root.join("ran");
    p.stub("rekey", &format!("printf ran >'{}'", marker.display()));
    p.stub("help", ECHO);
    for args in [&["rekey", "--help"][..], &["help", "rekey"]] {
        let o = p.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}");
        assert!(s(&o.stdout).starts_with("usage: fastsecrets rekey"), "{args:?}: {}", s(&o.stdout));
    }
    let o = p.run(&["rekey", "extra"]);
    assert_eq!(o.status.code(), Some(2), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("usage: fastsecrets rekey"), "{}", s(&o.stderr));
    let o = p.run(&["rekey"]);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(!marker.exists(), "the rekey script ran");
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

/// Plan D12: the binary runs only its own version's helpers. With a complete set of decoy
/// scripts in the flat 0.x folder, or in another version's folder, every handed-off
/// command fails with exit 1 and names the binary's own version folder, and no decoy runs.
#[test]
fn only_the_binarys_own_version_folder_is_used() {
    let p = Prefix::new("ownver");
    let flat = p.root.join("libexec/fastsecrets");
    let other = flat.join("0.0.1");
    let marker = p.root.join("ran");
    let write_decoys = |dir: &Path, version: &str| {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("VERSION"), format!("{version}\n")).unwrap();
        for c in fastsecrets::handoff::COMMANDS {
            let f = dir.join(format!("fastsecrets-{c}"));
            std::fs::write(&f, format!("#!/bin/sh\nprintf '{c} ' >>'{}'\nprintf DECOY\n", marker.display())).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    };
    // Every way into the hand-off: each listed command, the aliases, and get, run and help
    // where they hand off.
    let mut cases: Vec<Vec<&str>> = fastsecrets::handoff::COMMANDS
        .iter()
        .filter(|c| !["get", "run", "help"].contains(c))
        .map(|c| vec![*c])
        .collect();
    cases.extend([
        vec!["delete", "NAME"],
        vec!["remove", "NAME"],
        vec!["get", "NAME", "--copy"],
        vec!["run", "P=login:example.com", "--", "true"],
        vec!["help", "set"],
    ]);
    for (label, dir, version) in [("flat", &flat, "0.5.0"), ("other version", &other, "0.0.1")] {
        write_decoys(dir, version);
        for args in &cases {
            let o = p.run(args);
            let err = s(&o.stderr);
            assert_eq!(o.status.code(), Some(1), "{label} {args:?}: {err}");
            assert!(o.stdout.is_empty(), "{label} {args:?}: {}", s(&o.stdout));
            assert!(err.contains("not installed at") && err.contains(&p.libexec().display().to_string()), "{label} {args:?}: {err}");
        }
        // Help with no command still answers natively and runs no decoy.
        for args in [&[][..], &["-h"], &["--help"], &["help"]] {
            let o = p.run(args);
            assert_eq!(o.status.code(), Some(0), "{label} {args:?}");
            assert!(s(&o.stdout).starts_with("usage: fastsecrets get"), "{label} {args:?}: {}", s(&o.stdout));
        }
        assert!(!marker.exists(), "{label}: a decoy ran: {}", std::fs::read_to_string(&marker).unwrap_or_default());
        if dir == &other {
            std::fs::remove_dir_all(&other).unwrap();
        } else {
            for c in fastsecrets::handoff::COMMANDS {
                std::fs::remove_file(flat.join(format!("fastsecrets-{c}"))).unwrap();
            }
            std::fs::remove_file(flat.join("VERSION")).unwrap();
        }
    }
    // The control: with its own folder in place, the same hand-off runs its own script.
    p.stub("list", ECHO);
    let o = p.run(&["list"]);
    assert_eq!(s(&o.stdout), format!("ran:{}", p.libexec().join("fastsecrets-list").display()), "{}", s(&o.stderr));
    assert!(!marker.exists());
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

/// setup-libexec keeps its own version's folder and the version folder in use until now
/// (its VERSION written last), removes the older ones, and leaves flat 0.x files and
/// folders that fail the version-folder test alone (plan D12). Twice in a row: the same.
#[test]
fn setup_libexec_keeps_this_version_and_the_previous_one() {
    use std::time::{Duration, UNIX_EPOCH};
    let p = Prefix::new("prune");
    let root = p.root.join("libexec/fastsecrets");
    let folder = |name: &str, content: &str, secs: u64| {
        let d = root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("VERSION"), content).unwrap();
        std::fs::File::options()
            .write(true)
            .open(d.join("VERSION"))
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    };
    folder("0.0.1", "0.0.1\n", 1000);
    folder("0.0.2", "0.0.2\n", 2000);
    folder("0.0.3", "0.0.9\n", 3000); // VERSION is not its name: not a version folder
    std::fs::write(root.join("VERSION"), "0.5.0\n").unwrap();
    std::fs::write(root.join("fastsecrets-sync"), "made-up flat 0.x script\n").unwrap();
    let listing = || {
        let mut v: Vec<String> =
            std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    };
    for round in 0..2 {
        let o = p.run(&["setup-libexec"]);
        assert_eq!(o.status.code(), Some(0), "{round}: {}", s(&o.stderr));
        let mut want = vec!["0.0.2", "0.0.3", env!("CARGO_PKG_VERSION"), "VERSION", "fastsecrets-sync"];
        want.sort();
        assert_eq!(listing(), want, "{round}");
        assert_eq!(s(&o.stderr).contains("removed the old helper scripts"), round == 0, "{round}: {}", s(&o.stderr));
    }
    assert_eq!(std::fs::read(root.join("VERSION")).unwrap(), b"0.5.0\n");
    assert_eq!(std::fs::read(root.join("fastsecrets-sync")).unwrap(), b"made-up flat 0.x script\n");
    assert_eq!(std::fs::read(root.join("0.0.3/VERSION")).unwrap(), b"0.0.9\n");
}

/// A first-time user: init on an empty HOME (software key), set, then the native get and
/// run, and init again changes nothing. Real scripts, installed by setup-libexec.
#[test]
fn init_then_set_then_get_on_a_fresh_home() {
    let p = Prefix::new("init");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let home = p.root.join("home");
    // A fresh HOME: without the store `Prefix` makes.
    std::fs::remove_dir_all(home.join(".fastsecrets")).unwrap();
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
    let decoys = decoys(&p.root);
    let path = format!("{}:{}:/usr/bin:/bin", decoys.display(), stubs.display());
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
    // Fast chip reads are for a chip key: init with a file key says nothing of them.
    assert!(!s(&o.stderr).contains("chip reads") && !s(&o.stderr).contains("chip-helper"), "{}", s(&o.stderr));
    // The defaults: the store, the key and the recipients list live under this HOME.
    let store = home.join(".fastsecrets/store");
    assert!(store.join(".git").is_dir());
    assert!(store.join(".gitignore").is_file());
    let rcpt = std::fs::read_to_string(store.join("recipients/all.txt")).unwrap();
    assert!(rcpt.contains(s(&o.stdout).trim()), "{rcpt}");
    let key = std::fs::read_to_string(home.join(".fastsecrets/key.txt")).unwrap();
    assert!(key.contains("AGE-SECRET-KEY-"), "a software key");
    assert_eq!(std::fs::metadata(home.join(".fastsecrets/key.txt")).unwrap().permissions().mode() & 0o777, 0o600);
    // The format file (plan D9): exactly "1\n", committed by the first commit with the rest.
    assert_eq!(std::fs::read(store.join("format")).unwrap(), b"1\n");
    assert_committed(&store, &gitconfig, &["fastsecrets init: all scope"]);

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
    let k = p.cmd(&p.bin()).args(["key", "new", "--file"]).env("FASTSECRETS_KEY", p.root.join("other.key")).stdin(Stdio::null()).output().unwrap();
    let other = s(&k.stdout).trim().to_string();
    assert!(other.starts_with("age1pq1"), "{}", s(&k.stderr));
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
    std::fs::write(store.join("recipients/all.txt"), format!("{rcpt}# other\n{other}\n")).unwrap();
    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_eq!(head(), before);
    // A store this machine's key is not in: refused, untouched.
    std::fs::write(store.join("recipients/all.txt"), format!("# other\n{other}\n")).unwrap();
    let o = fs(&["init", "--file"], None);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("already holds a store"), "{}", s(&o.stderr));
    assert_eq!(head(), before);
    assert_eq!(common::trap_snapshot(&p.root, &home), traps, "an old variable or an old default folder was used (plan T9)");
    no_decoy_started(&decoys);
}

/// init twice in a row before any secret: the second run is a no-op with exit 0.
#[test]
fn init_is_idempotent_and_never_clobbers() {
    let p = Prefix::new("idem");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let home = p.root.join("home");
    let gitconfig = p.root.join("gitconfig");
    std::fs::write(&gitconfig, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n").unwrap();
    let decoys = decoys(&p.root);
    let path = format!("{}:/usr/bin:/bin", decoys.display());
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
    no_decoy_started(&decoys);
}

/// An existing key is reused for a new store, and a first commit that fails (git has no
/// identity) leaves a store that the next init finishes.
#[test]
fn init_reuses_a_key_and_resumes_after_a_failed_commit() {
    let p = Prefix::new("resume");
    assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
    let key = p.root.join("key.txt");
    let o = p.cmd(&p.bin()).args(["key", "new", "--file"]).env("FASTSECRETS_KEY", &key).stdin(Stdio::null()).output().unwrap();
    assert!(o.status.success(), "{}", s(&o.stderr));
    let pubkey = s(&o.stdout).trim().to_string();
    assert!(pubkey.starts_with("age1"));
    // First, git with no identity it may use: the commit fails.
    let noid = p.root.join("noid.gitconfig");
    std::fs::write(&noid, "[user]\n\tuseConfigOnly = true\n[commit]\n\tgpgsign = false\n").unwrap();
    let withid = p.root.join("id.gitconfig");
    std::fs::write(&withid, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n").unwrap();
    let store = p.root.join("store");
    let decoys = decoys(&p.root);
    let path = format!("{}:/usr/bin:/bin", decoys.display());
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
    assert_committed(&store, &withid, &["fastsecrets init: all scope"]);
    no_decoy_started(&decoys);
}

/// The store at `dir` as a finished init leaves it (plan D9, D11): the commits are `subjects`
/// (newest first), HEAD holds exactly .gitattributes (`* -text`), .gitignore, format ("1\n")
/// and recipients/all.txt, nothing is left uncommitted, and the binary's check reads the
/// store (`_store` 0). A store init made before the format file existed has no
/// .gitattributes: the run that finishes it commits format alone.
fn assert_committed(dir: &Path, gitconfig: &Path, subjects: &[&str]) {
    let git = |args: &[&str]| {
        let o = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?} in {}: {}", dir.display(), s(&o.stderr));
        s(&o.stdout)
    };
    let d = dir.display();
    assert_eq!(git(&["log", "--format=%s"]), subjects.iter().map(|l| format!("{l}\n")).collect::<String>(), "{d}");
    assert_eq!(git(&["show", "HEAD:format"]), "1\n", "{d}");
    if subjects.contains(&"fastsecrets init: format file") {
        assert_eq!(git(&["ls-tree", "-r", "--name-only", "HEAD"]), ".gitignore\nformat\nrecipients/all.txt\n", "{d}");
    } else {
        assert_eq!(git(&["ls-tree", "-r", "--name-only", "HEAD"]), ".gitattributes\n.gitignore\nformat\nrecipients/all.txt\n", "{d}");
        let rules: Vec<String> = git(&["show", "HEAD:.gitattributes"]).lines().filter(|l| !l.starts_with('#')).map(String::from).collect();
        assert_eq!(rules, ["* -text"], "{d}");
    }
    assert_eq!(git(&["status", "--porcelain", "--untracked-files=all"]), "", "{d}");
    let o = Command::new(env!("CARGO_BIN_EXE_fastsecrets")).arg("_store").env_clear().env("FASTSECRETS_DIR", dir).output().unwrap();
    assert_eq!((o.status.code(), s(&o.stderr)), (Some(0), String::new()), "{d}");
}

/// What `init_finishes_what_a_stopped_init_left` and the tests after it share: a prefix with
/// the helper scripts installed, a git identity, decoys for stock age, a key made once, and
/// `init --file` run with any store folder, key and git.
struct InitBox {
    p: Prefix,
    gitconfig: PathBuf,
    decoys: PathBuf,
    key: PathBuf,
    pubkey: String,
}

impl InitBox {
    fn new(tag: &str) -> InitBox {
        let p = Prefix::new(tag);
        assert_eq!(p.run(&["setup-libexec"]).status.code(), Some(0));
        let gitconfig = p.root.join("gitconfig");
        std::fs::write(&gitconfig, "[user]\n\tname = t\n\temail = t@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n")
            .unwrap();
        let decoys = decoys(&p.root);
        let key = p.root.join("key.txt");
        let o = p.cmd(&p.bin()).args(["key", "new", "--file"]).env("FASTSECRETS_KEY", &key).stdin(Stdio::null()).output().unwrap();
        assert!(o.status.success(), "{}", s(&o.stderr));
        let pubkey = s(&o.stdout).trim().to_string();
        InitBox { p, gitconfig, decoys, key, pubkey }
    }

    /// `fastsecrets init --file` on `dir` with the key at `key`; `git_front` goes before
    /// /usr/bin on PATH (a git that fails on purpose).
    fn init(&self, dir: &Path, key: &Path, git_front: Option<&Path>) -> Output {
        let front = git_front.map(|d| format!("{}:", d.display())).unwrap_or_default();
        let mut c = self.p.cmd(&self.p.bin());
        c.args(["init", "--file"])
            .env("PATH", format!("{}:{front}/usr/bin:/bin", self.decoys.display()))
            .env("FASTSECRETS_DIR", dir)
            .env("FASTSECRETS_KEY", key)
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null());
        retry_busy(|| c.output())
    }

    /// git, run by the test on `dir`.
    fn git(&self, dir: &Path, args: &[&str]) {
        let o = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", &self.gitconfig)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {}", s(&o.stderr));
    }

    /// A folder holding a git that fails when its arguments include `word`, and otherwise
    /// runs the real one.
    fn failing_git(&self, word: &str) -> PathBuf {
        let d = self.p.root.join(format!("git-fails-at-{word}"));
        std::fs::create_dir_all(&d).unwrap();
        let real = ["/usr/bin/git", "/bin/git"].iter().map(PathBuf::from).find(|p| p.is_file()).expect("git");
        let f = d.join("git");
        std::fs::write(
            &f,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do [ \"$a\" = {word} ] && {{ echo 'git: stopped by the test' >&2; exit 1; }}; done\nexec '{}' \"$@\"\n",
                real.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        d
    }
}

/// W6 section 2: init writes the store folder, its format file, the key, the recipients
/// file, .gitignore, the repository, .gitattributes and the first commit, in that order. A run stopped after
/// any of those (each built here by hand, or by a git that fails) is finished by the next
/// run, with format committed. A store init made before format existed (committed, without
/// it) gets format in a commit of its own. Finished, init again changes nothing.
#[test]
fn init_finishes_what_a_stopped_init_left() {
    let b = InitBox::new("partial");
    let rcpt = format!("# this machine\n{}\n", b.pubkey);
    let at = |name: &str| {
        let d = b.p.root.join("cases").join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    };
    let first = "fastsecrets init: all scope";

    // Stopped at the key: the folder and format are there, nothing else.
    let d = at("key-failed");
    let nokey = b.p.root.join("a-file/key.txt");
    std::fs::write(b.p.root.join("a-file"), "x").unwrap();
    let o = b.init(&d, &nokey, None);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    let err = s(&o.stderr);
    assert!(
        err.contains(&format!(
            "could not create this machine's key; so far only the store folder and its format file exist: run fastsecrets init again to finish, or remove {} to start over",
            d.display()
        )),
        "{err}"
    );
    assert!(!err.contains("nothing changed"), "{err}");
    let mut names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, ["format"]);
    assert_eq!(std::fs::read(d.join("format")).unwrap(), b"1\n");
    let newkey = b.p.root.join("new-key.txt");
    let o = b.init(&d, &newkey, None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert!(s(&o.stderr).contains("created a file key"), "{}", s(&o.stderr));
    assert_committed(&d, &b.gitconfig, &[first]);

    // A key that does not read: the same, from the other key line.
    let d = at("key-unreadable");
    let badkey = b.p.root.join("bad-key.txt");
    std::fs::write(&badkey, "not a key\n").unwrap();
    let o = b.init(&d, &badkey, None);
    assert_eq!(o.status.code(), Some(1), "{}", s(&o.stderr));
    assert!(
        s(&o.stderr).contains(&format!(
            "so far only the store folder and its format file exist: run fastsecrets init again once the key is fixed, or remove {} to start over",
            d.display()
        )),
        "{}",
        s(&o.stderr)
    );
    let o = b.init(&d, &b.key, None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_committed(&d, &b.gitconfig, &[first]);

    // Built by hand: each step's files, in init's order.
    let steps: [(&str, &dyn Fn(&Path)); 5] = [
        ("the folder", &|_: &Path| {}),
        ("and format", &|d: &Path| std::fs::write(d.join("format"), "1\n").unwrap()),
        ("and the recipients file", &|d: &Path| {
            std::fs::create_dir_all(d.join("recipients")).unwrap();
            std::fs::create_dir_all(d.join("store")).unwrap();
            std::fs::write(d.join("recipients/all.txt"), &rcpt).unwrap();
        }),
        ("and .gitignore", &|d: &Path| std::fs::write(d.join(".gitignore"), "key.txt\n.edit.lock\n").unwrap()),
        ("and the repository, with no commit", &|d: &Path| b.git(d, &["init", "-q"])),
    ];
    for n in 0..steps.len() {
        let d = at(&format!("by-hand-{n}"));
        for (_, make) in &steps[..=n] {
            make(&d);
        }
        let o = b.init(&d, &b.key, None);
        assert_eq!(o.status.code(), Some(0), "{}: {}", steps[n].0, s(&o.stderr));
        assert_eq!(s(&o.stdout).trim(), b.pubkey, "{}", steps[n].0);
        assert_committed(&d, &b.gitconfig, &[first]);
    }

    // Stopped by git: at `git init`, and at the first commit.
    for word in ["init", "commit"] {
        let d = at(&format!("git-fails-at-{word}"));
        let o = b.init(&d, &b.key, Some(&b.failing_git(word)));
        assert_eq!(o.status.code(), Some(1), "{word}: {}", s(&o.stderr));
        assert_eq!(std::fs::read(d.join("format")).unwrap(), b"1\n", "{word}");
        let o = b.init(&d, &b.key, None);
        assert_eq!(o.status.code(), Some(0), "{word}: {}", s(&o.stderr));
        assert_committed(&d, &b.gitconfig, &[first]);
    }

    // A store init made before format existed: committed, no format. Then the same store
    // with format written but its commit not made (the next run stopped there).
    for written in [false, true] {
        let d = at(&format!("before-format-{written}"));
        steps[2].1(&d);
        steps[3].1(&d);
        b.git(&d, &["init", "-q"]);
        b.git(&d, &["add", ".gitignore", "recipients/all.txt"]);
        b.git(&d, &["commit", "-q", "-m", first]);
        if written {
            std::fs::write(d.join("format"), "1\n").unwrap();
        }
        let o = b.init(&d, &b.key, None);
        assert_eq!(o.status.code(), Some(0), "written {written}: {}", s(&o.stderr));
        assert!(s(&o.stderr).contains("committed its format file"), "{}", s(&o.stderr));
        assert_committed(&d, &b.gitconfig, &["fastsecrets init: format file", first]);
        // Finished: init again changes nothing.
        let o = b.init(&d, &b.key, None);
        assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
        assert!(s(&o.stderr).contains("already set up") && s(&o.stderr).contains("nothing changed"), "{}", s(&o.stderr));
        assert_committed(&d, &b.gitconfig, &["fastsecrets init: format file", first]);
    }
    no_decoy_started(&b.decoys);
}

/// W6 section 2: a format file this version does not read is never written over. init stops
/// with the binary's line and leaves the folder byte for byte: a format of another version,
/// beside a repository or alone, and a format that is a link (never followed).
#[test]
fn init_never_writes_over_a_format_it_does_not_read() {
    let b = InitBox::new("newer");
    let target = b.p.root.join("link-target");
    for case in ["alone", "with a repository", "a link"] {
        let d = b.p.root.join("cases").join(case.replace(' ', "-"));
        std::fs::create_dir_all(&d).unwrap();
        match case {
            "alone" => std::fs::write(d.join("format"), "2\n").unwrap(),
            "with a repository" => {
                std::fs::write(d.join("format"), "2\n").unwrap();
                b.git(&d, &["init", "-q"]);
            }
            _ => std::os::unix::fs::symlink(&target, d.join("format")).unwrap(),
        }
        let before = listing(&d);
        let newkey = b.p.root.join(format!("key-{}.txt", case.replace(' ', "-")));
        let o = b.init(&d, &newkey, None);
        assert_eq!(o.status.code(), Some(1), "{case}: {}", s(&o.stderr));
        assert_eq!(
            s(&o.stderr),
            format!("fastsecrets: {}/format is not one this version reads (a newer fastsecrets made it, or it is damaged)\n", d.display()),
            "{case}"
        );
        assert!(o.stdout.is_empty(), "{case}");
        assert_eq!(listing(&d), before, "{case}");
        if case != "a link" {
            assert_eq!(std::fs::read(d.join("format")).unwrap(), b"2\n", "{case}");
        }
        assert!(!newkey.exists(), "{case}: a key was made");
    }
    assert!(!target.exists(), "init wrote through the link");
    no_decoy_started(&b.decoys);
}

/// W6 section 2: a clone of an empty remote (a folder with only .git) is a store init
/// finishes; a store init made, cloned with `git clone`, passes the check.
#[test]
fn init_takes_an_empty_clone_and_its_store_clones_readable() {
    let b = InitBox::new("clone");
    let origin = b.p.root.join("origin.git");
    let o = Command::new("git").args(["init", "-q", "--bare"]).arg(&origin).env("GIT_CONFIG_GLOBAL", &b.gitconfig).output().unwrap();
    assert!(o.status.success());
    let store = b.p.root.join("store");
    let o = Command::new("git")
        .arg("clone")
        .arg("-q")
        .arg(&origin)
        .arg(&store)
        .env("GIT_CONFIG_GLOBAL", &b.gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", s(&o.stderr));
    let names: Vec<String> = std::fs::read_dir(&store).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(names, [".git"]);
    let o = b.init(&store, &b.key, None);
    assert_eq!(o.status.code(), Some(0), "{}", s(&o.stderr));
    assert_committed(&store, &b.gitconfig, &["fastsecrets init: all scope"]);
    b.git(&store, &["push", "-q", "origin", "HEAD:main"]);
    let copy = b.p.root.join("copy");
    let o = Command::new("git")
        .arg("clone")
        .arg("-q")
        .arg("--branch=main")
        .arg(&origin)
        .arg(&copy)
        .env("GIT_CONFIG_GLOBAL", &b.gitconfig)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", s(&o.stderr));
    assert_eq!(std::fs::read(copy.join("format")).unwrap(), b"1\n");
    let o = Command::new(env!("CARGO_BIN_EXE_fastsecrets")).arg("_store").env_clear().env("FASTSECRETS_DIR", &copy).output().unwrap();
    assert_eq!((o.status.code(), s(&o.stderr)), (Some(0), String::new()));
    no_decoy_started(&b.decoys);
}

// ---- the store check (plan D9) ----------------------------------------------------------

/// Every path below `dir` with its mode, size and modification time, sorted: a listing to
/// compare before and after.
fn listing(dir: &Path) -> Vec<String> {
    let mut v = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let m = std::fs::symlink_metadata(&p).unwrap();
            v.push(format!("{} {:o} {} {:?}", p.display(), m.permissions().mode(), m.len(), m.modified().ok()));
            if m.is_dir() {
                todo.push(p);
            }
        }
    }
    v.sort();
    v
}

/// A stub for every handed-off command that adds its name to `marker`.
fn marking_stubs(p: &Prefix, marker: &Path) {
    for c in fastsecrets::handoff::COMMANDS {
        p.stub(c, &format!("printf '{c} ' >>'{}'", marker.display()));
    }
}

/// The checked commands (plan D9) with the arguments each is run with, and whether the
/// binary answers it itself. Usage errors and agent refusals of the handed-off ones come
/// after the check; those of the native `get`, `run`, `recovery` and `rekey` stay before it.
const CHECKED: &[(&[&str], bool)] = &[
    (&["set", "NAME"], false),
    (&["set"], false),
    (&["rm", "NAME", "--yes"], false),
    (&["delete", "NAME", "--yes"], false),
    (&["remove", "NAME", "--yes"], false),
    (&["list"], false),
    (&["list", "--bogus"], false),
    (&["edit"], false),
    (&["edit", "--reencrypt", "all"], false),
    (&["purge"], false),
    (&["login", "list"], false),
    (&["login", "rm", "example.com", "--yes"], false),
    (&["load"], false),
    (&["verify"], false),
    (&["export", "x.csv"], false),
    (&["log", "seal"], false),
    (&["log", "verify"], false),
    (&["get", "NAME", "--copy"], false),
    (&["run", "P=login:example.com", "--", "true"], false),
    (&["get", "NAME"], true),
    (&["get", "A", "B"], true),
    (&["run", "NAME", "--", "true"], true),
    (&["recovery", "init"], true),
    (&["recovery", "test", "x"], true),
    (&["rekey"], true),
];

/// Plan D9, through the real binary: every checked command, native and handed off, with and
/// without an agent's marker, against each state a store can be in that this version does
/// not read. Each stops with exit 1 and the state's one line, nothing on standard output, no
/// script started, and HOME as it was. The control: on a fine store each goes on.
#[test]
fn every_checked_command_stops_on_a_store_this_version_does_not_read() {
    let p = Prefix::new("matrix");
    let marker = p.root.join("ran");
    marking_stubs(&p, &marker);
    let cases = p.root.join("cases");
    std::fs::create_dir_all(cases.join("empty")).unwrap();
    std::fs::create_dir_all(cases.join("no-format/.git")).unwrap();
    std::fs::create_dir_all(cases.join("other-format")).unwrap();
    std::fs::write(cases.join("other-format/format"), "2\n").unwrap();
    std::fs::write(cases.join("a-file"), "x").unwrap();
    std::fs::create_dir_all(cases.join("fine")).unwrap();
    std::fs::write(cases.join("fine/format"), "1\n").unwrap();
    let line = |case: &str| {
        let d = cases.join(case).display().to_string();
        match case {
            "missing" | "empty" => format!("fastsecrets: no store at {d}; run: fastsecrets init\n"),
            "no-format" => format!(
                "fastsecrets: {d} has no format file, so fastsecrets 1.0 does not read it (a new store: run fastsecrets init; a cloned store: restore format with git)\n"
            ),
            "other-format" => format!("fastsecrets: {d}/format is not one this version reads (a newer fastsecrets made it, or it is damaged)\n"),
            _ => format!("fastsecrets: {d} is not a folder\n"),
        }
    };
    let run = |args: &[&str], case: &str, agent: bool| {
        let mut c = p.cmd(&p.bin());
        c.args(args).env("FASTSECRETS_DIR", cases.join(case)).stdin(Stdio::null());
        if agent {
            c.env("FASTSECRETS_AGENT", "1");
        }
        retry_busy(|| c.output())
    };
    let home = p.root.join("home");
    let before = listing(&home);
    for case in ["missing", "empty", "no-format", "other-format", "a-file"] {
        for agent in [false, true] {
            for (args, _) in CHECKED {
                let o = run(args, case, agent);
                let label = format!("{case}, agent {agent}, {args:?}");
                assert_eq!(o.status.code(), Some(1), "{label}: {}", s(&o.stderr));
                assert_eq!(s(&o.stderr), line(case), "{label}");
                assert!(o.stdout.is_empty(), "{label}: {}", s(&o.stdout));
                assert!(!marker.exists(), "{label}: a script ran: {}", std::fs::read_to_string(&marker).unwrap_or_default());
                assert_eq!(listing(&home), before, "{label}: HOME changed");
            }
        }
    }
    // The control: a fine store. Each handed-off command runs its script; each native one
    // goes on to the key or the terminal.
    for (args, native) in CHECKED {
        let o = run(args, "fine", false);
        let err = s(&o.stderr);
        assert!(!err.contains("no store at") && !err.contains("format"), "{args:?}: {err}");
        assert_eq!(marker.exists(), !native, "{args:?}: {err}");
        let _ = std::fs::remove_file(&marker);
    }
}

/// Plan D9: what is not checked answers as before on a machine with no store. Help and the
/// version of every checked command; init, sync, update, help and the rest of log; the
/// native key, chip-helper and version, the usage errors of the native commands, and the
/// hidden operations.
#[test]
fn help_and_the_unchecked_commands_need_no_store() {
    let p = Prefix::new("unchecked");
    let marker = p.root.join("ran");
    marking_stubs(&p, &marker);
    let missing = p.root.join("missing");
    let run = |args: &[&str]| {
        let mut c = p.cmd(&p.bin());
        c.args(args).env("FASTSECRETS_DIR", &missing).stdin(Stdio::null());
        retry_busy(|| c.output())
    };
    let mut handed: Vec<Vec<&str>> = Vec::new();
    for w in ["set", "rm", "delete", "remove", "list", "edit", "purge", "login", "load", "verify", "export", "log"] {
        for h in ["-h", "--help", "-V", "--version"] {
            handed.push(vec![w, h]);
        }
    }
    handed.extend([
        vec!["get", "--help", "--copy"],
        vec!["init"],
        vec!["init", "--file"],
        vec!["sync", "status"],
        vec!["sync", "install"],
        vec!["sync", "remove"],
        vec!["sync", "run"],
        vec!["update"],
        vec!["help", "set"],
        vec!["log"],
        vec!["log", "NAME"],
        vec!["log", "-n", "3"],
        // A sub-command's help: -h or --help right after `log seal`, `log verify` or any
        // `login` sub-command.
        vec!["log", "seal", "--help"],
        vec!["log", "verify", "-h"],
        vec!["login", "set", "--help"],
        vec!["login", "list", "-h"],
    ]);
    for args in &handed {
        let o = run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", s(&o.stderr));
        let want = fastsecrets::handoff::canonical(args[0].as_bytes());
        assert_eq!(std::fs::read(&marker).unwrap(), [want, b" "].concat(), "{args:?}");
        std::fs::remove_file(&marker).unwrap();
    }
    // Not widened: help further on, a version flag in that place, and help after another
    // command's option are still checked (exit 1 with no store, no script started).
    for args in [
        &["login", "set", "NAME", "--help"][..],
        &["login", "list", "-V"],
        &["log", "seal", "--version"],
        &["edit", "--reencrypt", "--help"],
        &["verify", "--offline", "--help"],
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(1), "{args:?}: {}", s(&o.stderr));
        assert!(s(&o.stderr).contains("fastsecrets: no store at"), "{args:?}: {}", s(&o.stderr));
        assert!(!marker.exists(), "{args:?}: a script ran");
    }
    for (args, code) in [
        (&["version"][..], 0),
        (&["-V"], 0),
        (&["get", "--help"], 0),
        (&["run", "--help"], 0),
        (&["help", "get"], 0),
        (&["help", "run"], 0),
        (&["get", "1BAD"], 2),
        (&["run", "NAME"], 2),
        (&["recovery"], 2),
        (&["recovery", "--help"], 0),
        (&["recovery", "init", "--bogus"], 2),
        (&["recovery", "test", "x", "y"], 2),
        (&["rekey", "--help"], 0),
        (&["help", "rekey"], 0),
        (&["rekey", "extra"], 2),
        (&["chip-helper", "--help"], 0),
        (&["key"], 1),
        (&["key", "--help"], 0),
        (&["_pubkey", "x", "y"], 2),
        (&["_store"], 3),
    ] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(code), "{args:?}: {}", s(&o.stderr));
        assert!(!s(&o.stderr).contains("no store at"), "{args:?}: {}", s(&o.stderr));
        assert!(!marker.exists(), "{args:?}");
    }
}

/// Plan 5.6: on a machine with no store and a 0.x store folder, one line after the "no
/// store" line names it, once, as `~/.config/fastsecrets`. Only that the folder is there is
/// looked at (mode 000 here). Never without the folder, with HOME unset or empty, or for a
/// store that is there but refused.
#[test]
fn the_0x_notice_follows_only_the_no_store_line() {
    let p = Prefix::new("notice");
    let marker = p.root.join("ran");
    marking_stubs(&p, &marker);
    let home = p.root.join("home");
    let missing = p.root.join("missing");
    let notice = "fastsecrets: a 0.x store is at ~/.config/fastsecrets; 1.0.0 does not read it. \
                  See https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md\n";
    let line = |d: &Path| format!("fastsecrets: no store at {}; run: fastsecrets init\n", d.display());
    let run = |args: &[&str], home: Option<&Path>, dir: Option<&Path>| {
        let mut c = p.cmd(&p.bin());
        c.env_remove("HOME").args(args).stdin(Stdio::null());
        if let Some(h) = home {
            c.env("HOME", h);
        }
        if let Some(d) = dir {
            c.env("FASTSECRETS_DIR", d);
        }
        retry_busy(|| c.output())
    };
    let words: [&[&str]; 5] = [&["list"], &["get", "NAME"], &["run", "NAME", "--", "true"], &["recovery", "test", "x"], &["rekey"]];
    for args in words {
        assert_eq!(s(&run(args, Some(&home), Some(&missing)).stderr), line(&missing), "no 0.x folder: {args:?}");
    }
    let old = home.join(".config/fastsecrets");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o000)).unwrap();
    for args in words {
        let o = run(args, Some(&home), Some(&missing));
        assert_eq!(o.status.code(), Some(1));
        assert_eq!(s(&o.stderr), format!("{}{notice}", line(&missing)), "{args:?}");
    }
    // The default store path, as on a machine that only ever had 0.x.
    std::fs::remove_dir_all(home.join(".fastsecrets")).unwrap();
    let default = home.join(".fastsecrets/store");
    assert_eq!(s(&run(&["list"], Some(&home), None).stderr), format!("{}{notice}", line(&default)));
    // HOME unset or empty: no notice.
    let empty = Path::new("");
    for h in [None, Some(empty)] {
        assert_eq!(s(&run(&["list"], h, Some(&missing)).stderr), line(&missing), "HOME {h:?}");
        assert_eq!(s(&run(&["get", "NAME"], h, Some(&missing)).stderr), line(&missing), "HOME {h:?}");
    }
    // A store that is there but refused: its own line only.
    std::fs::create_dir_all(missing.join(".git")).unwrap();
    let err = s(&run(&["list"], Some(&home), Some(&missing)).stderr);
    assert!(err.contains("has no format file") && !err.contains("0.x"), "{err}");
    assert!(!marker.exists());
    std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o700)).unwrap();
}
