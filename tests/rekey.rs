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
use common::{old_names, Sandbox};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

// ---- the sandbox ------------------------------------------------------------------------
// W7 phase 2: shared. Copies of tests/recovery.rs (the stub list with tmutil and fdesetup
// added, and the key file at mode 600 so `verify` takes it), kept here until that file and
// tests/common can be changed; phase 2 moves them to tests/common and drops these.

// W7 phase 2: shared
fn stock_age() -> Option<PathBuf> {
    ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"].iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Every stock age to run the stock steps with: the installed one, and the one in
/// FASTSECRETS_TEST_STOCK_BIN when it is set.
// W7 phase 2: shared
fn stock_ages() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = stock_age().into_iter().collect();
    if let Some(d) = std::env::var_os("FASTSECRETS_TEST_STOCK_BIN") {
        let p = PathBuf::from(d).join("age");
        assert!(p.is_file(), "FASTSECRETS_TEST_STOCK_BIN has no age");
        v.push(p);
    }
    v
}

// W7 phase 2: shared
fn no_stock_age(test: &str) -> bool {
    if stock_age().is_some() {
        return false;
    }
    // CI's test job installs stock age on every leg, so there a missing one is a broken job,
    // never a skip that passes.
    assert!(std::env::var_os("CI").is_none(), "{test}: stock age not found at an explicit path, in CI");
    println!("!!! {test}: stock age not found at an explicit path: THIS TEST DID NOT RUN !!!");
    true
}

/// stock_ages() for the part of a test that compares with stock age on purpose. None there:
/// the loud line (a failure when CI is set), and the rest of the test still runs.
// W7 phase 2: shared
fn stock_ages_or_say(test: &str) -> Vec<PathBuf> {
    let v = stock_ages();
    if v.is_empty() {
        no_stock_age(test);
    }
    v
}

// W7 phase 2: shared
fn real_git() -> PathBuf {
    ["/usr/bin/git", "/bin/git"].iter().map(PathBuf::from).find(|p| p.is_file()).expect("git")
}

// W7 phase 2: shared
fn exec_file(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

// W7 phase 2: shared
struct T {
    s: Sandbox,
    me: String,
}

/// Every test that made a T: no decoy was started. Not while a test is already failing: a
/// second panic would abort the run. Runs before the sandbox is removed.
impl Drop for T {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let starts = self.decoy_starts();
            assert!(starts.is_empty(), "stock age was run: {starts}");
        }
    }
}

impl T {
    fn new(tag: &str) -> T {
        let s = Sandbox::new(&format!("rekey-{tag}"));
        let root = s.root.clone();
        // The prefix: the binary and every helper script of this version.
        let lib = root.join("prefix/libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"));
        std::fs::create_dir_all(&lib).unwrap();
        std::fs::create_dir_all(root.join("prefix/bin")).unwrap();
        std::fs::copy(env!("CARGO_BIN_EXE_fastsecrets"), root.join("prefix/bin/fastsecrets")).unwrap();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("libexec/fastsecrets");
        for e in std::fs::read_dir(&src).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_file() {
                std::fs::copy(e.path(), lib.join(e.file_name())).unwrap();
            }
        }
        // Programs that must never reach this Mac's keychain, scheduler, clipboard, Time
        // Machine or FileVault.
        std::fs::create_dir_all(root.join("stubs")).unwrap();
        for c in ["security", "osascript", "launchctl", "crontab", "sudo", "pbcopy", "pbpaste", "tmutil", "fdesetup"] {
            exec_file(&root.join("stubs").join(c), "#!/bin/sh\nexit 1\n");
        }
        // Decoys named age, age-keygen and age-plugin-se, first on PATH: each start writes a
        // line to decoys/decoys.log and fails, and the drop of T fails the test if there is
        // one.
        std::fs::create_dir_all(root.join("decoys")).unwrap();
        for c in ["age", "age-keygen", "age-plugin-se"] {
            exec_file(
                &root.join("decoys").join(c),
                &format!("#!/bin/sh\nprintf '%s\\n' \"${{0##*/}} $*\" >>'{}'\nexit 1\n", root.join("decoys/decoys.log").display()),
            );
        }
        // git, except that a pull first runs gate/on-pull when that is there, and waits
        // while gate/block exists, until gate/go appears (at most two minutes); each waiting
        // pull leaves gate/waiting.<pid>.
        std::fs::create_dir_all(root.join("gate")).unwrap();
        std::fs::create_dir_all(root.join("gitwrap")).unwrap();
        exec_file(
            &root.join("gitwrap/git"),
            &format!(
                "#!/bin/sh\ng='{}'\nsub=\"$1\"; [ \"$1\" = -C ] && sub=\"$3\"\n\
                 if [ \"$sub\" = pull ] && [ -x \"$g/on-pull\" ]; then \"$g/on-pull\"; fi\n\
                 if [ \"$sub\" = pull ] && [ -e \"$g/block\" ]; then\n  : >\"$g/waiting.$$\"\n  i=0\n  \
                 while [ ! -e \"$g/go\" ] && [ $i -lt 1200 ]; do sleep 0.1; i=$((i+1)); done\nfi\nexec '{}' \"$@\"\n",
                root.join("gate").display(),
                real_git().display()
            ),
        );
        std::fs::write(
            s.home().join(".gitconfig"),
            "[user]\n\tname = Test\n\temail = test@example.invalid\n[commit]\n\tgpgsign = false\n[init]\n\tdefaultBranch = main\n",
        )
        .unwrap();
        // As `key new` writes it: `verify` refuses a key file others can read.
        std::fs::set_permissions(s.key(), std::fs::Permissions::from_mode(0o600)).unwrap();
        let me = s.recipient.to_string();
        let t = T { s, me };
        std::fs::create_dir_all(t.dir().join("recipients")).unwrap();
        std::fs::write(t.dir().join(".gitignore"), ".edit.lock\n").unwrap();
        t
    }

    /// The lines the decoys of `new` wrote, one per start.
    fn decoy_starts(&self) -> String {
        std::fs::read_to_string(self.s.root.join("decoys/decoys.log")).unwrap_or_default()
    }

    /// FASTSECRETS_DIR: the store's top (recipients/, store/, recovery.pub).
    fn dir(&self) -> PathBuf {
        self.s.home().join(".fastsecrets/store")
    }
    fn file(&self, name: &str) -> PathBuf {
        self.dir().join("store").join(name)
    }
    fn list(&self, scope: &str) -> PathBuf {
        self.dir().join("recipients").join(format!("{scope}.txt"))
    }
    fn gate(&self) -> PathBuf {
        self.s.root.join("gate")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let root = &self.s.root;
        let mut c = Command::new(root.join("prefix/bin/fastsecrets"));
        c.args(args)
            .env_clear()
            .env("HOME", self.s.home())
            .env("FASTSECRETS_DIR", self.dir())
            .env("FASTSECRETS_KEY", self.s.key())
            .env("FASTSECRETS_STATE_DIR", self.s.state())
            .envs(old_names(root))
            .env("FASTSECRETS_BACKEND", "age")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "PATH",
                format!(
                    "{}:{}:{}:/usr/bin:/bin",
                    root.join("decoys").display(),
                    root.join("stubs").display(),
                    root.join("gitwrap").display()
                ),
            )
            .current_dir(root);
        c
    }

    /// Stock git on the store, as the test (not through the wrapper).
    fn git(&self, args: &[&str]) -> String {
        let o = Command::new(real_git())
            .arg("-C")
            .arg(self.dir())
            .args(args)
            .env_clear()
            .env("HOME", self.s.home())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap();
        assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// The store as it is, committed and pushed to a bare origin next to it.
    fn publish(&self) {
        self.git(&["init", "-q"]);
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", "test store"]);
        let origin = self.s.root.join("origin.git");
        let o = Command::new(real_git())
            .args(["init", "-q", "--bare", "--initial-branch=main"])
            .arg(&origin)
            .env_clear()
            .output()
            .unwrap();
        assert!(o.status.success());
        self.git(&["remote", "add", "origin", origin.to_str().unwrap()]);
        self.git(&["push", "-q", "-u", "origin", "main"]);
    }

    fn origin_head(&self) -> String {
        let o = Command::new(real_git())
            .arg("-C")
            .arg(self.s.root.join("origin.git"))
            .args(["rev-parse", "main"])
            .env_clear()
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// HEAD, the origin's main and the working tree: one string to compare before and after.
    fn state(&self) -> String {
        let mut lists: Vec<(String, String)> = std::fs::read_dir(self.dir().join("recipients"))
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                (p.display().to_string(), String::from_utf8_lossy(&std::fs::read(&p).unwrap()).into_owned())
            })
            .collect();
        lists.sort();
        format!(
            "head {} origin {} status [{}] recovery.pub {} lists {:?}",
            self.git(&["rev-parse", "HEAD"]),
            self.origin_head(),
            self.git(&["status", "--porcelain"]),
            self.dir().join("recovery.pub").exists(),
            lists
        )
    }
}

/// A key file text and its recipient, made here.
// W7 phase 2: shared
fn new_key() -> (String, String) {
    let (text, r) = fastsecrets::pq::generate_key();
    (text.to_string(), r)
}

/// A store file encrypted to every one of `to`.
// W7 phase 2: shared
fn encrypt_to(to: &[&str], plain: &str) -> Vec<u8> {
    let rs: Vec<age::pq::Recipient> = to.iter().map(|r| r.parse().unwrap()).collect();
    let enc = age::Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(plain.as_bytes()).unwrap();
    w.finish().unwrap();
    out
}

/// Does the store file open with the key in `key_text`.
// W7 phase 2: shared
fn opens_with(file: &Path, key_text: &str) -> bool {
    let k = fastsecrets::pq::parse_key_file(key_text.as_bytes()).unwrap();
    matches!(
        fastsecrets::pq::decrypt(&std::fs::read(file).unwrap(), &[k.identity() as &dyn age::Identity]),
        fastsecrets::pq::Opened::Plain(_)
    )
}

/// The store's files as they are: name and bytes, to compare before and after.
// W7 phase 2: shared
fn store_files(t: &T) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(t.dir().join("store"))
        .unwrap()
        .map(|e| {
            let p = e.unwrap().path();
            (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap())
        })
        .collect();
    v.sort();
    v
}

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
    // Standard output: nothing of rekey's own. Its `edit` runs share it, and git's
    // autostash line lands there (`two`'s list is not committed); never a value.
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
