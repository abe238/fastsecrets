//! `fastsecrets rekey` (plan 5.8, D17, T23): every scope this machine reads, re-encrypted to
//! its recipients list as it is now, through `edit --reencrypt`, one scope at a time.
//!
//! Each test has a sandbox (temp HOME, store, key and state, every old name a trap) and a
//! prefix of its own: a copy of the binary with the real helper scripts in its version
//! folder, because `rekey` runs `edit --reencrypt` from there. Keys are post-quantum, made
//! here. Git is the one on the sandbox's PATH, through a wrapper that can run a script before
//! a pull (the pull gate of tests/recovery.rs); `security`, `osascript`, `tmutil`,
//! `fdesetup` and the like are stubs that fail; decoys named age fail the test if started.
//!
//! The checks against stock age find it at an explicit path; without it they say loudly that
//! they did not run, and fail when CI is set. No value is printed: plain text is compared,
//! never shown.

mod common;
// The sandbox (`T`, the prefix, the stubs, the decoys, the pull gate) and the stock-age,
// encrypt and open helpers are shared with tests/recovery.rs.
use common::repo::*;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// ---- helpers of this file ---------------------------------------------------------------

/// The closing line of every report (plan 5.8 item 3).
const LIMIT_LINE: &str =
    "fastsecrets rekey: rekey does not change what was already pushed: old files stay in the git history under the old keys";

/// `c` with standard input closed and TMPDIR in the sandbox: the exit code, standard output
/// and standard error.
fn run_cmd(t: &T, mut c: Command) -> (i32, String, String) {
    let tmp = t.s.root.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let o = c.env("TMPDIR", &tmp).stdin(Stdio::null()).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code().unwrap_or(-1), text(&o.stdout), text(&o.stderr))
}

fn run(t: &T, args: &[&str]) -> (i32, String, String) {
    run_cmd(t, t.cmd(args))
}

fn rekey(t: &T) -> (i32, String, String) {
    run(t, &["rekey"])
}

/// A key of another machine, written to a file of its own at mode 600: its recipient, its
/// text and the file.
struct Other {
    r: String,
    text: String,
    file: PathBuf,
}

fn other(t: &T, tag: &str) -> Other {
    let (text, r) = new_key();
    let file = t.s.root.join(format!("key-{tag}.txt"));
    std::fs::write(&file, &text).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    Other { r, text, file }
}

/// `fastsecrets _decrypt FILE` with the key at `key`: its exit code and the plain text.
fn binary_opens(t: &T, file: &Path, key: &Path) -> (i32, Vec<u8>) {
    let o = t.cmd(&["_decrypt", file.to_str().unwrap()]).env("FASTSECRETS_KEY", key).stdin(Stdio::null()).output().unwrap();
    (o.status.code().unwrap_or(-1), o.stdout)
}

/// Stock `age -d -i KEY FILE`: whether it opened, and the plain text.
fn stock_opens(age: &Path, file: &Path, key: &Path) -> (bool, Vec<u8>) {
    let o = Command::new(age)
        .arg("-d")
        .arg("-i")
        .arg(key)
        .arg(file)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (o.status.success(), o.stdout)
}

/// Every update the origin takes, its new tip on a line of `pushes.log` in the sandbox.
fn log_pushes(t: &T) -> PathBuf {
    let log = t.s.root.join("pushes.log");
    exec_file(
        &t.s.root.join("origin.git/hooks/post-receive"),
        &format!("#!/bin/sh\nwhile read old new ref; do printf '%s\\n' \"$new\" >>'{}'; done\n", log.display()),
    );
    log
}

/// The origin refuses every push whose tip's subject starts with `refused`.
fn refuse_pushes(t: &T, refused: &str) {
    exec_file(
        &t.s.root.join("origin.git/hooks/pre-receive"),
        &format!(
            "#!/bin/sh\nwhile read old new ref; do\n  \
               case \"$('{git}' log -1 --format=%s \"$new\")\" in\n    \
                 '{refused}'*) echo 'test hook: refused' >&2; exit 1 ;;\n  \
               esac\ndone\nexit 0\n",
            git = real_git().display()
        ),
    );
}

fn has(err: &str, want: &str) {
    assert!(err.contains(want), "wanted {want:?} in:\n{err}");
}

const ONE: &str = "ONE_TOKEN=one-value-1\nONE_URL=https://one.example\n";
const TWO: &str = "TWO_TOKEN=two-value-2\n";
const TWO_LOGINS: &str = "site.example\tuser\tpw-value-2\thttps://site.example\tnote\n";
const FAR: &str = "FAR_TOKEN=far-value-3\n";

/// The drill's store (T23): this machine (A), B and C, a bare remote. `one` (env) and `two`
/// (env and logins) are for A and B, `far` (env, when `far`) for B only. Then the lists of
/// `one` and `two` name A and C, as the README has a person change them: `one`'s change
/// committed and pushed, `two`'s left in the working tree.
fn drill(t: &T, far: bool) -> (Other, Other) {
    let (b, c) = (other(t, "b"), other(t, "c"));
    let ab = format!("# this machine\n{}\n# b\n{}\n", t.me, b.r);
    for s in ["one", "two"] {
        std::fs::write(t.list(s), &ab).unwrap();
    }
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me, &b.r], ONE)).unwrap();
    std::fs::write(t.file("two.env.age"), encrypt_to(&[&t.me, &b.r], TWO)).unwrap();
    std::fs::write(t.file("two.logins.age"), encrypt_to(&[&t.me, &b.r], TWO_LOGINS)).unwrap();
    if far {
        std::fs::write(t.list("far"), format!("# b\n{}\n", b.r)).unwrap();
        std::fs::write(t.file("far.env.age"), encrypt_to(&[&b.r], FAR)).unwrap();
    }
    t.publish();
    let ac = format!("# this machine\n{}\n# c\n{}\n", t.me, c.r);
    std::fs::write(t.list("one"), &ac).unwrap();
    t.git(&["commit", "-q", "-m", "one: c instead of b", "--", "recipients/one.txt"]);
    t.git(&["push", "-q"]);
    std::fs::write(t.list("two"), &ac).unwrap();
    (b, c)
}

// ---- T23 ------------------------------------------------------------------------------

/// T23, the drill: in one command the store moves to the new lists. C opens every moved
/// file and B opens none, with the binary and with stock age; the plain text is the same;
/// `far`, which this machine cannot read, is named and left byte for byte; there are three
/// new commits (`one`, `two` env, `two` logins), each pushed on its own.
#[test]
fn the_rekey_drill() {
    let t = T::new("drill");
    let (b, c) = drill(&t, true);
    let far = (std::fs::read(t.file("far.env.age")).unwrap(), std::fs::read(t.list("far")).unwrap());
    let before = t.git(&["rev-parse", "HEAD"]);
    let pushes = log_pushes(&t);
    let (code, out, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    // Standard output stays empty: rekey reports on standard error, and the output of its
    // `edit` runs (git's autostash line among it, as `two`'s list is not committed) goes
    // there too. No value anywhere.
    assert_eq!(out.len(), 0, "rekey wrote {} bytes to standard output", out.len());
    has(&err, "Created autostash");
    for v in ["one-value-1", "two-value-2", "pw-value-2", "far-value-3"] {
        assert!(!out.contains(v) && !err.contains(v), "a value was printed");
    }
    for want in [
        "fastsecrets rekey: scope far: not readable here; finish it from a machine that reads it with: fastsecrets edit --reencrypt far\n",
        "fastsecrets rekey: scope one: moved\n",
        "fastsecrets rekey: scope two: moved\n",
    ] {
        has(&err, want);
    }
    assert!(err.ends_with(&format!("{LIMIT_LINE}\n")), "the limit is not the last line:\n{err}");
    assert!(!err.contains("its list was changed on this machine only"), "{err}");

    let moved = [("one.env.age", ONE), ("two.env.age", TWO), ("two.logins.age", TWO_LOGINS)];
    // The plain text is compared, never printed.
    for (f, plain) in moved {
        let (code, got) = binary_opens(&t, &t.file(f), &c.file);
        assert!(code == 0 && got == plain.as_bytes(), "{f}: C does not open it with the binary (exit {code}), or its text changed");
        let (code, got) = binary_opens(&t, &t.file(f), &b.file);
        assert!(code == 3 && got.is_empty(), "{f}: the binary did not say 'not for this key' with B (exit {code})");
        let (code, got) = binary_opens(&t, &t.file(f), &t.s.key());
        assert!(code == 0 && got == plain.as_bytes(), "{f}: this machine no longer reads it (exit {code})");
    }
    for age in stock_ages_or_say("the_rekey_drill: stock age") {
        for (f, plain) in moved {
            let (ok, got) = stock_opens(&age, &t.file(f), &c.file);
            assert!(ok && got == plain.as_bytes(), "{f}: stock age {} does not open it with C, or its text changed", age.display());
            let (ok, got) = stock_opens(&age, &t.file(f), &b.file);
            assert!(!ok && got.is_empty(), "{f}: stock age {} opens it with B", age.display());
        }
        let v = Command::new(&age).arg("--version").output().unwrap();
        println!("the drill ran with stock age {}", String::from_utf8_lossy(&v.stdout).trim());
    }
    assert!(std::fs::read(t.file("far.env.age")).unwrap() == far.0, "far.env.age changed");
    assert!(std::fs::read(t.list("far")).unwrap() == far.1, "recipients/far.txt changed");
    assert!(opens_with(&t.file("far.env.age"), &b.text), "far no longer opens with B");

    // Exactly three new commits, oldest first, and each pushed by itself.
    let log = t.git(&["log", "--reverse", "--format=%H %s", &format!("{before}..HEAD")]);
    let commits: Vec<(&str, &str)> = log.lines().map(|l| l.split_once(' ').unwrap()).collect();
    let subjects: Vec<&str> = commits.iter().map(|c| c.1).collect();
    assert_eq!(
        subjects,
        [
            "fastsecrets edit: update one scope (2 secrets)",
            "fastsecrets edit: update two scope (1 secrets)",
            "fastsecrets edit: update two scope (1 logins)"
        ]
    );
    let pushed = std::fs::read_to_string(&pushes).unwrap();
    assert_eq!(pushed.lines().collect::<Vec<_>>(), commits.iter().map(|c| c.0).collect::<Vec<_>>(), "not one push per commit");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// T23 on a second store, without `far`: the same drill exits 0, and `verify --offline`
/// then passes.
#[test]
fn the_drill_without_a_scope_it_cannot_read_passes_verify() {
    let t = T::new("drill-verify");
    let (_b, c) = drill(&t, false);
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("not readable here"), "{err}");
    for f in ["one.env.age", "two.env.age", "two.logins.age"] {
        assert!(opens_with(&t.file(f), &c.text), "{f} does not open with C");
    }
    let (code, out, err) = run(&t, &["verify", "--offline"]);
    assert_eq!(code, 0, "verify --offline:\n{out}{err}");
}

// ---- the rule of step 6 -----------------------------------------------------------------

/// A scope with only a logins file is re-encrypted with `--logins`; a list with no store
/// file is "nothing to re-encrypt", and its list is left as it is.
#[test]
fn a_logins_only_scope_and_a_list_with_no_store_file() {
    let t = T::new("kinds");
    let (b, c) = (other(&t, "b"), other(&t, "c"));
    std::fs::write(t.list("web"), format!("# this machine\n{}\n# b\n{}\n", t.me, b.r)).unwrap();
    std::fs::write(t.file("web.logins.age"), encrypt_to(&[&t.me, &b.r], TWO_LOGINS)).unwrap();
    let none = format!("# this machine\n{}\n", t.me);
    std::fs::write(t.list("none"), &none).unwrap();
    t.publish();
    std::fs::write(t.list("web"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let before = t.git(&["rev-parse", "HEAD"]);
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope web: moved\n");
    has(&err, "fastsecrets rekey: scope none: nothing to re-encrypt\n");
    assert!(opens_with(&t.file("web.logins.age"), &c.text) && !opens_with(&t.file("web.logins.age"), &b.text));
    assert!(!t.file("web.env.age").exists() && !t.file("none.env.age").exists() && !t.file("none.logins.age").exists());
    assert_eq!(std::fs::read_to_string(t.list("none")).unwrap(), none);
    assert_eq!(t.git(&["log", "--format=%s", &format!("{before}..HEAD")]), "fastsecrets edit: update web scope (1 logins)");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// With a recovery key recorded in recovery.pub, every list rekey moves holds it afterward,
/// and every moved file opens with it.
#[test]
fn every_moved_list_holds_the_recorded_recovery_key() {
    let t = T::new("recovery");
    let (b, c) = (other(&t, "b"), other(&t, "c"));
    let rk = other(&t, "rk");
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# b\n{}\n", t.me, b.r)).unwrap();
    std::fs::write(t.list("two"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me, &b.r], ONE)).unwrap();
    std::fs::write(t.file("two.env.age"), encrypt_to(&[&t.me], TWO)).unwrap();
    std::fs::write(t.file("two.logins.age"), encrypt_to(&[&t.me], TWO_LOGINS)).unwrap();
    t.publish();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    for s in ["one", "two"] {
        has(&err, &format!("fastsecrets rekey: scope {s}: moved\n"));
        let list = fastsecrets::pq::parse_recipients(&std::fs::read(t.list(s)).unwrap()).unwrap();
        assert!(list.contains(&rk.r), "recipients/{s}.txt lacks the recorded recovery key");
    }
    for f in ["one.env.age", "two.env.age", "two.logins.age"] {
        assert!(opens_with(&t.file(f), &rk.text), "{f} does not open with the recovery key");
    }
    assert!(opens_with(&t.file("one.env.age"), &c.text) && !opens_with(&t.file("one.env.age"), &b.text));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// No recovery key recorded, and a list rekey moves holds a chip key (it opens on one Mac
/// only): verify's line, as a warning before the closing line; the exit code is the run's.
/// No chip key, or a recovery key recorded: no such line. The chip recipient is the test
/// vectors'.
#[test]
fn a_chip_key_with_no_recovery_key_is_a_warning() {
    let t = T::new("chip-no-recovery");
    let vectors = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chip-vectors/go-age-1.4.0.txt");
    let v = std::fs::read_to_string(vectors).unwrap();
    let chip = v.lines().find_map(|l| l.strip_prefix("recipient=")).unwrap().to_string();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.publish();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("a chip key"), "no chip key, no warning:\n{err}");
    // A Mac's chip key goes on the list; the run moves the scope to it, and says so.
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# a Mac\n{chip}\n", t.me)).unwrap();
    let (code, out, err) = rekey(&t);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    has(&err, "fastsecrets rekey: scope one: moved\n");
    let warning = "fastsecrets rekey: warning: a chip key has no recovery key: if this Mac is lost, so is every scope it alone reads (fastsecrets recovery init)\n";
    assert!(err.ends_with(&format!("{warning}{LIMIT_LINE}\n")), "the warning, before the closing line:\n{err}");
    // A recovery key recorded: the same list moves again, and nothing is said.
    let rk = other(&t, "rk");
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    t.git(&["add", "recovery.pub"]);
    t.git(&["commit", "-q", "-m", "a recovery key"]);
    t.git(&["push", "-q"]);
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope one: moved\n");
    assert!(!err.contains("a chip key"), "a recovery key recorded, no warning:\n{err}");
}

/// Lists with no store file get the recorded recovery key too, all in one commit, pushed,
/// a list without this machine's key included (no file: nothing is read, no one is locked
/// out); one that already holds it is left as it is. Then `verify --offline` passes.
#[test]
fn a_list_with_no_store_file_gets_the_recorded_recovery_key() {
    let t = T::new("recovery-empty");
    let (b, rk) = (other(&t, "b"), other(&t, "rk"));
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# recovery\n{}\n", t.me, rk.r)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me, &rk.r], ONE)).unwrap();
    for s in ["aa", "zz"] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
    }
    let holds = format!("# this machine\n{}\n# recovery\n{}\n", t.me, rk.r);
    std::fs::write(t.list("kept"), &holds).unwrap();
    let far = format!("# b\n{}\n", b.r);
    std::fs::write(t.list("far"), &far).unwrap();
    t.publish();
    let before = t.git(&["rev-parse", "HEAD"]);
    let (code, out, err) = rekey(&t);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    for s in ["aa", "far", "zz"] {
        has(&err, &format!("fastsecrets rekey: scope {s}: nothing to re-encrypt; the recovery key was added to its list\n"));
        let list = fastsecrets::pq::parse_recipients(&std::fs::read(t.list(s)).unwrap()).unwrap();
        assert!(list.contains(&rk.r), "recipients/{s}.txt");
    }
    assert!(std::fs::read_to_string(t.list("far")).unwrap().starts_with(&far), "far's own lines changed");
    has(&err, "fastsecrets rekey: scope kept: nothing to re-encrypt\n");
    has(&err, "fastsecrets rekey: scope one: moved\n");
    assert_eq!(std::fs::read_to_string(t.list("kept")).unwrap(), holds);
    let log = t.git(&["log", "--reverse", "--format=%s", &format!("{before}..HEAD")]);
    assert_eq!(
        log.lines().collect::<Vec<_>>(),
        ["fastsecrets rekey: add the recovery key to aa far zz", "fastsecrets edit: update one scope (2 secrets)"]
    );
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    let (code, out, err) = run(&t, &["verify", "--offline"]);
    assert_eq!(code, 0, "verify --offline:\n{out}{err}");
}

/// A remote that refuses the push of the recovery-key commit: that commit is undone, the
/// lists as they were, and those scopes fail; exit 1.
#[test]
fn a_refused_push_of_the_recovery_key_commit_is_undone() {
    let t = T::new("recovery-empty-refused");
    let rk = other(&t, "rk");
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    let mine = format!("# this machine\n{}\n", t.me);
    std::fs::write(t.list("aa"), &mine).unwrap();
    t.publish();
    refuse_pushes(&t, "fastsecrets rekey: add the recovery key to");
    let before = t.state();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: the change was undone on this machine; nothing changed anywhere\n");
    has(&err, "fastsecrets rekey: scope aa: failed (the recovery key was not added to its list)\n");
    assert_eq!(t.state(), before);
}

/// Git stores the bytes that were written, or nothing is committed: a text rule on the lists
/// (a .gitattributes a pull brings) turns the CR LF line ends of a list into LF as git stages
/// it. The list used to be committed and pushed with other bytes than the ones written
/// ("pushed", exit 0). Now the commit is not made, the list is put back byte for byte and
/// its scope fails; exit 1, nothing pushed.
#[test]
fn a_list_git_changes_as_it_stages_it_is_not_committed() {
    let t = T::new("recovery-empty-text-rule");
    let rk = other(&t, "rk");
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    let crlf = format!("# this machine\r\n{}\r\n", t.me);
    std::fs::write(t.list("aa"), &crlf).unwrap();
    std::fs::write(t.dir().join(".gitattributes"), "recipients/*.txt text\n").unwrap();
    t.publish();
    let before = t.state();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: the change was undone on this machine; nothing changed anywhere\n");
    has(&err, "fastsecrets rekey: git changed the bytes of recipients/aa.txt as it staged it (a .gitattributes rule or core.autocrlf?); nothing was committed\n");
    has(&err, "fastsecrets rekey: scope aa: failed (the recovery key was not added to its list)\n");
    assert_eq!(t.state(), before);
    assert_eq!(std::fs::read(t.list("aa")).unwrap(), crlf.as_bytes());
}

/// The scope-name rule (B8): a recipients list or a store file whose scope part breaks it
/// stops the run before any scope is touched, each named; exit 1, nothing changed.
#[test]
fn a_name_that_is_not_a_scope_name_stops_the_run() {
    let t = T::new("names");
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.publish();
    let tail = "not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name)";
    // The last: a name `edit` would take for a flag. Before the leading - was refused, rekey
    // ran `edit --reencrypt --help`, which printed its usage and exited 0: "moved".
    let cases = [(Some("Prod"), None), (None, Some("CON.env.age")), (Some("prn"), Some("Prod.logins.age")), (Some("--help"), Some("--help.env.age"))];
    for (list, store_file) in cases {
        if let Some(l) = list {
            std::fs::write(t.list(l), format!("# this machine\n{}\n", t.me)).unwrap();
        }
        if let Some(f) = store_file {
            std::fs::write(t.file(f), encrypt_to(&[&t.me], ONE)).unwrap();
        }
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "-m", "a name by hand"]);
        t.git(&["push", "-q"]);
        let (before, files) = (t.state(), store_files(&t));
        let (code, out, err) = rekey(&t);
        assert_eq!((code, out.as_str()), (1, ""), "{err}");
        let want: Vec<String> = list.map(|l| format!("recipients/{l}.txt")).into_iter().chain(store_file.map(|f| format!("store/{f}"))).collect();
        let mut lines: Vec<String> = want.iter().map(|n| format!("fastsecrets rekey: {n}: {tail}\n")).collect();
        if let Some(l) = lines.last_mut() {
            l.insert_str(l.len() - 1, "; no scope was touched");
        }
        assert_eq!(err, lines.concat());
        assert_eq!(t.state(), before);
        assert!(store_files(&t) == files, "a store file changed");
        for p in list.map(|l| t.list(l)).into_iter().chain(store_file.map(|f| t.file(f))) {
            std::fs::remove_file(p).unwrap();
        }
        t.git(&["add", "-A"]);
        t.git(&["commit", "-q", "-m", "gone"]);
        t.git(&["push", "-q"]);
    }
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope one: moved\n");
}

/// Lists, and none with this machine's key: one line, exit 1, nothing changed. With one
/// list of this machine's beside it, the scope it cannot read is named and the run passes.
#[test]
fn no_scope_readable_here_is_a_failure() {
    let t = T::new("none-mine");
    let b = other(&t, "b");
    std::fs::write(t.list("far"), format!("# b\n{}\n", b.r)).unwrap();
    std::fs::write(t.file("far.env.age"), encrypt_to(&[&b.r], FAR)).unwrap();
    t.publish();
    let (before, files) = (t.state(), store_files(&t));
    let (code, out, err) = rekey(&t);
    assert_eq!((code, out.as_str()), (1, ""), "{err}");
    assert_eq!(
        err,
        "fastsecrets rekey: this machine's key is in no recipients list, so it can re-encrypt no scope here; nothing changed\n"
    );
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");

    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.git(&["add", "-A"]);
    t.git(&["commit", "-q", "-m", "one"]);
    t.git(&["push", "-q"]);
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope far: not readable here; finish it from a machine that reads it with: fastsecrets edit --reencrypt far\n");
    has(&err, "fastsecrets rekey: scope one: moved\n");
}

/// This machine changes its own key in the two documented runs: the new key added to the
/// lists, rekey; the key file switched and the old key taken off the lists, rekey. After the
/// second run the old key opens nothing written in it.
#[test]
fn this_machine_changes_its_own_key_in_two_runs() {
    let t = T::new("own-key");
    let b = other(&t, "b");
    let old_text = std::fs::read_to_string(t.s.key()).unwrap();
    let (new_text, new) = new_key();
    let old = t.me.clone();
    std::fs::write(t.list("one"), format!("# this machine\n{old}\n# b\n{}\n", b.r)).unwrap();
    std::fs::write(t.list("two"), format!("# this machine\n{old}\n")).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&old, &b.r], ONE)).unwrap();
    std::fs::write(t.file("two.env.age"), encrypt_to(&[&old], TWO)).unwrap();
    std::fs::write(t.file("two.logins.age"), encrypt_to(&[&old], TWO_LOGINS)).unwrap();
    t.publish();
    let files = ["one.env.age", "two.env.age", "two.logins.age"];

    // Run 1: the new key goes on every list next to the old one.
    for s in ["one", "two"] {
        let mut l = std::fs::read_to_string(t.list(s)).unwrap();
        l.push_str(&format!("# this machine, new key\n{new}\n"));
        std::fs::write(t.list(s), l).unwrap();
    }
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "run 1: {err}");
    for f in files {
        assert!(opens_with(&t.file(f), &new_text) && opens_with(&t.file(f), &old_text), "run 1: {f}");
    }

    // Run 2: the key file switched, the old key taken off every list.
    std::fs::write(t.s.key(), &new_text).unwrap();
    for s in ["one", "two"] {
        let l = std::fs::read_to_string(t.list(s)).unwrap();
        let kept: String = l.lines().filter(|x| *x != old && *x != "# this machine").map(|x| format!("{x}\n")).collect();
        std::fs::write(t.list(s), kept).unwrap();
    }
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "run 2: {err}");
    for s in ["one", "two"] {
        has(&err, &format!("fastsecrets rekey: scope {s}: moved\n"));
    }
    for f in files {
        assert!(opens_with(&t.file(f), &new_text), "run 2: {f} does not open with the new key");
        assert!(!opens_with(&t.file(f), &old_text), "run 2: {f} still opens with the old key");
    }
    assert!(opens_with(&t.file("one.env.age"), &b.text), "B lost one");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

// ---- failures -----------------------------------------------------------------------------

/// A scope whose env file is damaged (`_decrypt` 5) and a scope whose list names this
/// machine while its file is not encrypted to it (`_decrypt` 3) fail; the scope after them
/// still moves; the report names both, exit 1; `verify --offline` then exits 1 and names
/// them. Both lists hold a count of keys the files do not, so `verify`'s count check names
/// them whatever the commit times.
#[test]
fn a_failed_scope_does_not_stop_the_others() {
    let t = T::new("failed");
    let (b, c, x, y) = (other(&t, "b"), other(&t, "c"), other(&t, "x"), other(&t, "y"));
    let two = format!("# this machine\n{}\n# x\n{}\n", t.me, x.r);
    std::fs::write(t.list("aa"), &two).unwrap();
    let mut damaged = encrypt_to(&[&t.me], ONE);
    damaged.truncate(damaged.len() - 8);
    std::fs::write(t.file("aa.env.age"), &damaged).unwrap();
    std::fs::write(t.list("bb"), &two).unwrap();
    std::fs::write(t.file("bb.env.age"), encrypt_to(&[&y.r], TWO)).unwrap();
    std::fs::write(t.list("cc"), format!("# this machine\n{}\n# b\n{}\n", t.me, b.r)).unwrap();
    std::fs::write(t.file("cc.env.age"), encrypt_to(&[&t.me, &b.r], FAR)).unwrap();
    t.publish();
    std::fs::write(t.list("cc"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (aa, bb) = (std::fs::read(t.file("aa.env.age")).unwrap(), std::fs::read(t.file("bb.env.age")).unwrap());
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope aa: failed (exit 1)\n");
    has(&err, "fastsecrets rekey: scope bb: failed (exit 1)\n");
    has(&err, "fastsecrets rekey: scope cc: moved\n");
    assert!(err.ends_with(&format!("{LIMIT_LINE}\n")), "{err}");
    assert!(std::fs::read(t.file("aa.env.age")).unwrap() == aa && std::fs::read(t.file("bb.env.age")).unwrap() == bb);
    assert!(opens_with(&t.file("cc.env.age"), &c.text) && !opens_with(&t.file("cc.env.age"), &b.text));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());

    let (code, out, err) = run(&t, &["verify", "--offline"]);
    assert_eq!(code, 1, "verify --offline:\n{out}{err}");
    for f in ["store/aa.env.age", "store/bb.env.age"] {
        assert!(out.lines().any(|l| l.starts_with("problem: ") && l.contains(f)), "verify does not name {f}:\n{out}");
    }
}

/// A file the policy refuses, anywhere in store/ (here one no list names): rekey stops before
/// any scope, nothing moves, exit 1.
#[test]
fn a_file_the_policy_refuses_stops_it_before_any_scope() {
    let t = T::new("refused");
    let c = other(&t, "c");
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    std::fs::write(t.file("zz.env.age"), common::fixture("x25519-go-age-1.4.0.age")).unwrap();
    t.publish();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (before, files) = (t.state(), store_files(&t));
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: not read: store/zz.env.age: refused: entry type \"X25519\" is not an allowed post-quantum type.");
    has(&err, "fastsecrets rekey: no scope was touched\n");
    assert!(!err.contains("re-encrypting") && !err.contains("scope one:"), "{err}");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
}

/// A pull during the run (the pull gate) brings a new scope and changes the list of a scope
/// that already moved: both are named "changed during the run", exit 1.
#[test]
fn a_pull_during_the_run_is_named() {
    let t = T::new("pull");
    let d = other(&t, "d");
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    t.publish();
    // Once, at the first pull after aa's re-encryption reached the origin (bb's): another
    // machine adds the scope `new` and a key at the top of aa's list, and pushes.
    let (git, gate, origin, other_dir) = (real_git(), t.gate(), t.s.root.join("origin.git"), t.s.root.join("other"));
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{origin}' log -1 --format=%s main)\" in\n  'fastsecrets edit: update aa scope'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{o}' || exit 1\n\
             printf '# this machine\\n%s\\n' '{me}' >'{o}/recipients/new.txt' || exit 1\n\
             {{ printf '# another machine\\n%s\\n' '{d}'; cat '{o}/recipients/aa.txt'; }} >'{o}/aa.new' || exit 1\n\
             mv '{o}/aa.new' '{o}/recipients/aa.txt' || exit 1\n\
             '{git}' -C '{o}' add -A || exit 1\n\
             '{git}' -C '{o}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{o}' push -q origin main\n",
            git = git.display(),
            gate = gate.display(),
            origin = origin.display(),
            o = other_dir.display(),
            me = t.me,
            d = d.r,
        ),
    );
    let (code, _, err) = rekey(&t);
    assert!(t.gate().join("moved").exists(), "the other machine never pushed:\n{err}");
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope aa: changed during the run; run fastsecrets rekey again\n");
    has(&err, "fastsecrets rekey: scope new: changed during the run; run fastsecrets rekey again\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    assert!(std::fs::read_to_string(t.list("aa")).unwrap().contains(&d.r), "the pull did not bring aa's change");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// A pull during the run brings a store file to a scope that had none when the run started
/// (so nothing re-encrypted it): named "changed during the run", exit 1.
#[test]
fn a_file_a_pull_brings_to_a_scope_with_none_is_named() {
    let t = T::new("pull-file");
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    std::fs::write(t.list("mm"), format!("# this machine\n{}\n", t.me)).unwrap();
    t.publish();
    let late = t.s.root.join("mm.env.age");
    std::fs::write(&late, encrypt_to(&[&t.me], FAR)).unwrap();
    // Once, at the first pull after aa's re-encryption reached the origin (bb's): another
    // machine adds store/mm.env.age and pushes.
    let (git, gate, origin, other_dir) = (real_git(), t.gate(), t.s.root.join("origin.git"), t.s.root.join("other"));
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{origin}' log -1 --format=%s main)\" in\n  'fastsecrets edit: update aa scope'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{o}' || exit 1\n\
             cp '{late}' '{o}/store/mm.env.age' || exit 1\n\
             '{git}' -C '{o}' add -A || exit 1\n\
             '{git}' -C '{o}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{o}' push -q origin main\n",
            git = git.display(),
            gate = gate.display(),
            origin = origin.display(),
            o = other_dir.display(),
            late = late.display(),
        ),
    );
    let (code, _, err) = rekey(&t);
    assert!(t.gate().join("moved").exists(), "the other machine never pushed:\n{err}");
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope mm: changed during the run; run fastsecrets rekey again\n");
    has(&err, "fastsecrets rekey: scope aa: moved\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    assert!(t.file("mm.env.age").exists(), "the pull did not bring mm's file");
}

/// A scope with only a logins file, whose env file another machine pushed under the old list:
/// the pull of the scope's own `edit --reencrypt --logins` brings the env file, which that
/// edit never re-encrypts. The scope is named "changed during the run", exit 1, never
/// "moved"; a second run moves both files.
#[test]
fn a_logins_only_scope_that_gains_an_env_file_in_its_own_pull_is_named() {
    let t = T::new("gains-env");
    let b = other(&t, "b");
    let ab = format!("# this machine\n{}\n# b\n{}\n", t.me, b.r);
    std::fs::write(t.list("a"), &ab).unwrap();
    std::fs::write(t.file("a.logins.age"), encrypt_to(&[&t.me, &b.r], TWO_LOGINS)).unwrap();
    t.publish();
    // Another machine writes a.env.age under the list as committed (b still on it).
    let env = encrypt_to(&[&t.me, &b.r], ONE);
    t.push_from_clone("env", |d| std::fs::write(d.join("store/a.env.age"), &env).unwrap());
    // This machine takes b off the list, as the README says, and runs rekey.
    std::fs::write(t.list("a"), format!("# this machine\n{}\n", t.me)).unwrap();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope a: changed during the run; run fastsecrets rekey again\n");
    assert!(!err.contains("scope a: moved"), "{err}");
    assert!(opens_with(&t.file("a.env.age"), &b.text), "the pulled env file was re-encrypted after all");
    // The second run moves both: the env file, and the logins file after it.
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope a: moved\n");
    for f in ["a.env.age", "a.logins.age"] {
        assert!(!opens_with(&t.file(f), &b.text), "{f} still opens with the key taken off");
        assert!(opens_with(&t.file(f), &std::fs::read_to_string(t.s.key()).unwrap()), "{f} no longer opens here");
    }
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// A scope with only an env file, which gains a logins file (written under the old list by
/// another machine) in a later scope's pull, after its own edit ran: named "changed during
/// the run", exit 1; a second run moves both files.
#[test]
fn an_env_only_scope_that_gains_a_logins_file_in_a_later_pull_is_named() {
    let t = T::new("gains-logins");
    let b = other(&t, "b");
    std::fs::write(t.list("aa"), format!("# this machine\n{}\n# b\n{}\n", t.me, b.r)).unwrap();
    std::fs::write(t.file("aa.env.age"), encrypt_to(&[&t.me, &b.r], ONE)).unwrap();
    std::fs::write(t.list("bb"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("bb.env.age"), encrypt_to(&[&t.me], TWO)).unwrap();
    t.publish();
    let late = t.s.root.join("aa.logins.age");
    std::fs::write(&late, encrypt_to(&[&t.me, &b.r], TWO_LOGINS)).unwrap();
    std::fs::write(t.list("aa"), format!("# this machine\n{}\n", t.me)).unwrap();
    // Once, at the first pull after aa's re-encryption reached the origin (bb's): another
    // machine adds store/aa.logins.age and pushes.
    let (git, gate, origin, other_dir) = (real_git(), t.gate(), t.s.root.join("origin.git"), t.s.root.join("other"));
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{origin}' log -1 --format=%s main)\" in\n  'fastsecrets edit: update aa scope'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{o}' || exit 1\n\
             cp '{late}' '{o}/store/aa.logins.age' || exit 1\n\
             '{git}' -C '{o}' add -A || exit 1\n\
             '{git}' -C '{o}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{o}' push -q origin main\n",
            git = git.display(),
            gate = gate.display(),
            origin = origin.display(),
            o = other_dir.display(),
            late = late.display(),
        ),
    );
    let (code, _, err) = rekey(&t);
    assert!(t.gate().join("moved").exists(), "the other machine never pushed:\n{err}");
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope aa: changed during the run; run fastsecrets rekey again\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    assert!(!err.contains("scope aa: moved"), "{err}");
    assert!(opens_with(&t.file("aa.logins.age"), &b.text), "the pulled logins file was re-encrypted after all");
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 0, "{err}");
    has(&err, "fastsecrets rekey: scope aa: moved\n");
    for f in ["aa.env.age", "aa.logins.age"] {
        assert!(!opens_with(&t.file(f), &b.text), "{f} still opens with the key taken off");
    }
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// A list with no store file that rekey gave the recorded recovery key, changed by a pull
/// during the run (after rekey's commit, before the lists are compared): named "changed
/// during the run", exit 1. The list is compared with what the commit left, read right
/// after it; read later, the pull's change would look like rekey's own.
#[test]
fn a_pull_that_changes_a_list_given_the_recovery_key_is_named() {
    let t = T::new("pull-added");
    let (d, rk) = (other(&t, "d"), other(&t, "rk"));
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    std::fs::write(t.list("mm"), format!("# this machine\n{}\n", t.me)).unwrap();
    t.publish();
    // Once, at the first pull after aa's re-encryption reached the origin (bb's): another
    // machine puts a key at the top of mm's list, as rekey's commit left it, and pushes.
    let (git, gate, origin, other_dir) = (real_git(), t.gate(), t.s.root.join("origin.git"), t.s.root.join("other"));
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{origin}' log -1 --format=%s main)\" in\n  'fastsecrets edit: update aa scope'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{o}' || exit 1\n\
             {{ printf '# another machine\\n%s\\n' '{d}'; cat '{o}/recipients/mm.txt'; }} >'{o}/mm.new' || exit 1\n\
             mv '{o}/mm.new' '{o}/recipients/mm.txt' || exit 1\n\
             '{git}' -C '{o}' add -A || exit 1\n\
             '{git}' -C '{o}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{o}' push -q origin main\n",
            git = git.display(),
            gate = gate.display(),
            origin = origin.display(),
            o = other_dir.display(),
            d = d.r,
        ),
    );
    let (code, _, err) = rekey(&t);
    assert!(t.gate().join("moved").exists(), "the other machine never pushed:\n{err}");
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: added the recovery key to the recipients list of mm (pushed)\n");
    has(&err, "fastsecrets rekey: scope mm: changed during the run; run fastsecrets rekey again\n");
    has(&err, "fastsecrets rekey: scope aa: moved\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    assert!(std::fs::read_to_string(t.list("mm")).unwrap().contains(&d.r), "the pull did not bring mm's change");
}

/// A pull during the run brings a list whose name is not a scope name: named after the run
/// with what to fix (a rename), never "run rekey again", which would stop on it; exit 1.
#[test]
fn a_list_a_pull_brings_with_a_bad_name_is_named_with_its_fix() {
    let t = T::new("pull-name");
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    t.publish();
    // Once, at the first pull after aa's re-encryption reached the origin (bb's): another
    // machine adds recipients/Prod.txt and pushes.
    let (git, gate, origin, other_dir) = (real_git(), t.gate(), t.s.root.join("origin.git"), t.s.root.join("other"));
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{origin}' log -1 --format=%s main)\" in\n  'fastsecrets edit: update aa scope'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{o}' || exit 1\n\
             printf '# this machine\\n%s\\n' '{me}' >'{o}/recipients/Prod.txt' || exit 1\n\
             '{git}' -C '{o}' add -A || exit 1\n\
             '{git}' -C '{o}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{o}' push -q origin main\n",
            git = git.display(),
            gate = gate.display(),
            origin = origin.display(),
            o = other_dir.display(),
            me = t.me,
        ),
    );
    let (code, _, err) = rekey(&t);
    assert!(t.gate().join("moved").exists(), "the other machine never pushed:\n{err}");
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: scope aa: moved\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    has(
        &err,
        "fastsecrets rekey: after the run: recipients/Prod.txt: not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name); rename that scope's list and store files to a scope name with git mv\n",
    );
    assert!(!err.contains("rekey again"), "{err}");
}

/// A scope this machine cannot read whose list was changed here and not committed gets the
/// extra words, and the run exits 1; the scope itself is left as it is.
#[test]
fn an_unreadable_scope_with_a_list_changed_here() {
    let t = T::new("far-local");
    let (b, c) = (other(&t, "b"), other(&t, "c"));
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    std::fs::write(t.list("far"), format!("# b\n{}\n", b.r)).unwrap();
    std::fs::write(t.file("far.env.age"), encrypt_to(&[&b.r], FAR)).unwrap();
    t.publish();
    let changed = format!("# b\n{}\n# c\n{}\n", b.r, c.r);
    std::fs::write(t.list("far"), &changed).unwrap();
    let far = std::fs::read(t.file("far.env.age")).unwrap();
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(
        &err,
        "fastsecrets rekey: scope far: not readable here; finish it from a machine that reads it with: fastsecrets edit --reencrypt far; its list was changed on this machine only: make the same change there\n",
    );
    has(&err, "fastsecrets rekey: scope one: moved\n");
    assert!(std::fs::read(t.file("far.env.age")).unwrap() == far);
    assert_eq!(std::fs::read_to_string(t.list("far")).unwrap(), changed);
}

/// A remote that refuses the dry-run push: every scope is reported failed, nothing changed.
#[test]
fn a_remote_that_refuses_the_dry_run_push() {
    let t = T::new("dry-run");
    let c = other(&t, "c");
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    t.publish();
    t.git(&["remote", "set-url", "--push", "origin", "/nonexistent/origin.git"]);
    std::fs::write(t.list("aa"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (before, files) = (t.state(), store_files(&t));
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "this machine cannot push to the store's remote");
    has(&err, "fastsecrets rekey: scope aa: failed (exit 1)\n");
    has(&err, "fastsecrets rekey: scope bb: failed (exit 1)\n");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
}

/// A push the origin rejects after the commit: that scope is undone, its file and its list
/// (changed here, not committed) with their bytes as before; the next scope still moves.
#[test]
fn a_push_rejected_after_the_commit_is_undone() {
    let t = T::new("push");
    let c = other(&t, "c");
    for (s, plain) in [("aa", ONE), ("bb", TWO)] {
        std::fs::write(t.list(s), format!("# this machine\n{}\n", t.me)).unwrap();
        std::fs::write(t.file(&format!("{s}.env.age")), encrypt_to(&[&t.me], plain)).unwrap();
    }
    t.publish();
    refuse_pushes(&t, "fastsecrets edit: update aa scope");
    std::fs::write(t.list("aa"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (aa_file, aa_list) = (std::fs::read(t.file("aa.env.age")).unwrap(), std::fs::read(t.list("aa")).unwrap());
    let (code, _, err) = rekey(&t);
    assert_eq!(code, 1, "{err}");
    has(&err, "the change was undone on this machine");
    has(&err, "fastsecrets rekey: scope aa: failed (exit 1)\n");
    has(&err, "fastsecrets rekey: scope bb: moved\n");
    assert!(std::fs::read(t.file("aa.env.age")).unwrap() == aa_file, "aa.env.age is not as it was");
    assert!(std::fs::read(t.list("aa")).unwrap() == aa_list, "recipients/aa.txt is not as it was");
    assert_eq!(t.git(&["status", "--porcelain"]), "M recipients/aa.txt");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// The store lock held by another process: rekey waits, gives up, exit 1, nothing changed.
/// (`StoreLock` says so in two lines, "waiting" and "giving up", as bash does.)
#[test]
fn the_lock_held_by_another_process() {
    let t = T::new("lock");
    let c = other(&t, "c");
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.publish();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let held = std::fs::OpenOptions::new().append(true).create(true).open(t.dir().join(".edit.lock")).unwrap();
    // SAFETY: flock on a descriptor this File owns.
    assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let (before, files) = (t.state(), store_files(&t));
    let mut c = t.cmd(&["rekey"]);
    c.env("FASTSECRETS_LOCK_WAIT", "1");
    let (code, _, err) = run_cmd(&t, c);
    assert_eq!(code, 1, "{err}");
    has(&err, "fastsecrets rekey: another edit still holds the store after 1s; giving up, nothing changed\n");
    assert!(!err.contains("scope one"), "{err}");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
    drop(held);
}

/// A git that is there and fails (as an Xcode license prompt makes every git call exit 69),
/// and no git at all: rekey stops before the lock and before any list is touched, as
/// `recovery init` does, exit 1, nothing changed. The store has a list with no store file
/// and a recorded recovery key, the one case where rekey writes a list itself.
#[test]
fn a_git_that_fails_or_is_missing_stops_it_before_anything() {
    let t = T::new("badgit");
    let (c, rk) = (other(&t, "c"), other(&t, "rk"));
    std::fs::write(t.dir().join("recovery.pub"), format!("{}\n", rk.r)).unwrap();
    std::fs::write(t.list("aa"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# recovery\n{}\n", t.me, rk.r)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me, &rk.r], ONE)).unwrap();
    t.publish();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# c\n{}\n# recovery\n{}\n", t.me, c.r, rk.r)).unwrap();
    let bad = t.s.root.join("badgit");
    std::fs::create_dir_all(&bad).unwrap();
    exec_file(&bad.join("git"), "#!/bin/sh\necho 'xcode license stub' >&2\nexit 69\n");
    let none = t.s.root.join("nogit");
    std::fs::create_dir_all(&none).unwrap();
    let (before, files) = (t.state(), store_files(&t));
    // The failing git first on PATH; for no git, the empty folder alone (/usr/bin has one).
    let failing = format!("{}:{}:{}:/usr/bin:/bin", bad.display(), t.s.root.join("decoys").display(), t.s.root.join("stubs").display());
    for (what, path, want) in [
        (
            "a failing git",
            failing,
            "fastsecrets rekey: git is installed but not working; refusing to change the store until git works\n\
             fastsecrets rekey:   xcode license stub\n",
        ),
        ("no git", none.display().to_string(), "fastsecrets rekey: git is not installed; cannot sync the store\n"),
    ] {
        let mut cmd = t.cmd(&["rekey"]);
        cmd.env("PATH", path);
        let (code, out, err) = run_cmd(&t, cmd);
        assert_eq!((code, out.as_str()), (1, ""), "{what}: {err}");
        assert_eq!(err, want, "{what}");
        assert_eq!(t.state(), before, "{what}");
        assert!(store_files(&t) == files, "{what}: a store file changed");
    }
}

/// In an AI agent's shell rekey is refused, one line, before anything else; nothing changed.
#[test]
fn an_agents_shell_is_refused() {
    let t = T::new("agent");
    let c = other(&t, "c");
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.publish();
    std::fs::write(t.list("one"), format!("# this machine\n{}\n# c\n{}\n", t.me, c.r)).unwrap();
    let (before, files) = (t.state(), store_files(&t));
    for marker in ["FASTSECRETS_AGENT", "CLAUDECODE", "CODEX_SHELL"] {
        let mut c = t.cmd(&["rekey"]);
        c.env(marker, "1");
        let (code, out, err) = run_cmd(&t, c);
        assert_eq!((code, out.as_str()), (1, ""), "{marker}: {err}");
        assert_eq!(
            err,
            "fastsecrets rekey: refused in an AI agent's shell; ask the person to run 'fastsecrets rekey' in their own terminal\n",
            "{marker}"
        );
    }
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
}

// ---- the store check (W6), arguments ---------------------------------------------------

/// W6's four store cases, each through rekey, each before the key is read (the key file
/// here is not there, so a key check would say so): a fine store goes on to the key; no
/// store yet, with the 0.x notice and without; no format file; a format not read.
#[test]
fn the_store_check_comes_before_the_key() {
    let t = T::new("store");
    let missing_key = t.s.root.join("no-key.txt");
    let go = |dir: &Path, home: &Path| {
        let mut c = t.cmd(&["rekey"]);
        c.env("FASTSECRETS_DIR", dir).env("HOME", home).env("FASTSECRETS_KEY", &missing_key);
        run_cmd(&t, c)
    };
    let home = t.s.home();
    let notice = "fastsecrets: a 0.x store is at ~/.config/fastsecrets; 1.0.0 does not read it.";

    // Fine: the key is checked next.
    let (code, _, err) = go(&t.dir(), &home);
    assert_eq!(code, 1, "{err}");
    assert_eq!(err, format!("fastsecrets rekey: no key at {}; create one with: fastsecrets key new\n", missing_key.display()));

    // No store yet: with the 0.x notice (the sandbox's HOME has ~/.config/fastsecrets), and
    // without it.
    let nowhere = t.s.root.join("no-store");
    let bare_home = t.s.root.join("bare-home");
    std::fs::create_dir_all(&bare_home).unwrap();
    let (code, _, err) = go(&nowhere, &home);
    assert_eq!(code, 1, "{err}");
    assert!(err.starts_with(&format!("fastsecrets: no store at {}; run: fastsecrets init\n{notice}", nowhere.display())), "{err}");
    assert_eq!(err.lines().count(), 2, "{err}");
    let (code, _, err) = go(&nowhere, &bare_home);
    assert_eq!((code, err), (1, format!("fastsecrets: no store at {}; run: fastsecrets init\n", nowhere.display())));

    // No format file, then a format this version does not read.
    let format = t.dir().join("format");
    std::fs::remove_file(&format).unwrap();
    let (code, _, err) = go(&t.dir(), &home);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("has no format file, so fastsecrets 1.0 does not read it") && err.lines().count() == 1, "{err}");
    std::fs::write(&format, "2\n").unwrap();
    let (code, _, err) = go(&t.dir(), &home);
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("/format is not one this version reads") && err.lines().count() == 1, "{err}");
    assert!(!missing_key.exists());
}

/// A fine store with no recipients lists: one line, exit 0, nothing changed.
#[test]
fn a_fine_store_with_no_lists() {
    let t = T::new("no-lists");
    t.publish();
    let before = t.state();
    let (code, out, err) = rekey(&t);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    assert_eq!(err, "fastsecrets rekey: the store has no recipients lists, so there is nothing to re-encrypt\n");
    assert_eq!(t.state(), before);
}

/// rekey takes no arguments: anything else is a usage error, exit 2; --help (and -h, and
/// `help rekey`) prints the usage on standard output, exit 0. Nothing changes either way.
#[test]
fn arguments() {
    let t = T::new("args");
    std::fs::write(t.list("one"), format!("# this machine\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("one.env.age"), encrypt_to(&[&t.me], ONE)).unwrap();
    t.publish();
    let (before, files) = (t.state(), store_files(&t));
    for (args, want) in [
        (&["rekey", "one"][..], "fastsecrets rekey: takes no arguments: it re-encrypts every scope this machine reads (got 'one')\n"),
        (&["rekey", "--bogus"], "fastsecrets rekey: unknown option: --bogus\n"),
        (&["rekey", "--dry-run"], "fastsecrets rekey: unknown option: --dry-run\n"),
    ] {
        let (code, out, err) = run(&t, args);
        assert_eq!((code, out.as_str()), (2, ""), "{args:?}: {err}");
        assert!(err.starts_with(want) && err.contains("usage: fastsecrets rekey"), "{args:?}: {err}");
    }
    for args in [&["rekey", "--help"][..], &["rekey", "-h"], &["rekey", "one", "--help"], &["help", "rekey"]] {
        let (code, out, err) = run(&t, args);
        assert_eq!((code, err.as_str()), (0, ""), "{args:?}");
        assert!(out.starts_with("usage: fastsecrets rekey\n"), "{args:?}: {out}");
        for want in ["does not change what was already pushed", "run it twice", "Refused in an AI agent's shell"] {
            assert!(out.contains(want), "{args:?}: wanted {want:?}");
        }
    }
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
}
