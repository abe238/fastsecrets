//! `fastsecrets recovery init` and `recovery test` (plan 3.2, 5.5, D13, D15, T8), answered by
//! the binary, driven through a pseudo-terminal as a person would type. Each test has a
//! sandbox (temp HOME, store, key, state and `--out` path, every old name a trap) and a
//! prefix of its own: a copy of the binary with the real helper scripts in its version
//! folder, because step 5 runs `edit --reencrypt` from there. Keys are post-quantum, made
//! here. Git is the one on the sandbox's PATH (through a wrapper that can hold a pull, or
//! run a script before one), with no system settings; `security`, `osascript` and the like
//! are stubs that fail.
//!
//! A fresh `init` takes one scrypt at work factor 18 to lock and one to unlock, many
//! seconds each in a debug build, so only a few tests make a key; the rest start from a
//! file locked here at a small work factor (the resume rows of the plan's table). A file
//! stock `age -p` locks is at 18 as well.
//!
//! Step 5 re-encrypts through bash `edit`, which runs no age program. The checks against
//! stock age find it at an explicit path; without it they say loudly that they did not run,
//! and fail when CI is set. No passphrase or value is printed: outputs are checked with
//! `contains` and shown only through `scrubbed`.

mod common;
use common::{old_names, on_pty, scrubbed, Sandbox};
use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

/// Long enough for two scrypt runs at 18 in a debug build on a slow machine.
const LIMIT: Duration = Duration::from_secs(900);
/// The passphrase typed with --own-passphrase, and the one the prefab files are locked with.
const OWN: &str = "a test passphrase, typed twice";
const PREFAB: &str = "prefab test passphrase";
const COMMENT: &str = "# recovery (offline key in a passphrase-locked file; see README)";

fn stock_age() -> Option<PathBuf> {
    ["/opt/homebrew/bin/age", "/usr/local/bin/age", "/usr/bin/age"].iter().map(PathBuf::from).find(|p| p.is_file())
}

/// Every stock age to run the stock steps with: the installed one, and the one in
/// FASTSECRETS_TEST_STOCK_BIN when it is set (so one run on a Mac covers 1.3.2 and 1.4.0;
/// CI's test job covers each version in a leg of its own).
fn stock_ages() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = stock_age().into_iter().collect();
    if let Some(d) = std::env::var_os("FASTSECRETS_TEST_STOCK_BIN") {
        let p = PathBuf::from(d).join("age");
        assert!(p.is_file(), "FASTSECRETS_TEST_STOCK_BIN has no age");
        v.push(p);
    }
    v
}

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
fn stock_ages_or_say(test: &str) -> Vec<PathBuf> {
    let v = stock_ages();
    if v.is_empty() {
        no_stock_age(test);
    }
    v
}

fn real_git() -> PathBuf {
    ["/usr/bin/git", "/bin/git"].iter().map(PathBuf::from).find(|p| p.is_file()).expect("git")
}

fn exec_file(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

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
        let s = Sandbox::new(&format!("rec-{tag}"));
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
        // Programs that must never reach this Mac's keychain, scheduler or clipboard.
        std::fs::create_dir_all(root.join("stubs")).unwrap();
        for c in ["security", "osascript", "launchctl", "crontab", "sudo", "pbcopy", "pbpaste"] {
            exec_file(&root.join("stubs").join(c), "#!/bin/sh\nexit 1\n");
        }
        // Decoys named age, age-keygen and age-plugin-se, first on PATH: each start writes a
        // line to decoys/decoys.log and fails, and the drop of T fails the test if there is
        // one. No helper runs stock age (W5), and the helpers add Homebrew's folders at the
        // end of PATH, where an installed age may be.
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

    /// Runs `args` on a terminal, typing each of `answers` at the next prompt. Nothing typed
    /// may show: the terminal's echo is off at every prompt.
    fn typed(&self, args: &[&str], answers: &[&str]) -> (i32, String) {
        let mut next = answers.iter();
        let (code, out) = on_pty(&mut self.cmd(args), LIMIT, |_, prompt| {
            if prompt {
                next.next().map(|a| a.as_bytes().to_vec())
            } else {
                None
            }
        });
        let secrets: Vec<&[u8]> = answers.iter().map(|a| a.as_bytes()).filter(|a| !a.is_empty()).collect();
        let echoed = secrets.iter().any(|s| out.windows(s.len()).any(|w| w == *s));
        let out = scrubbed(&out, &secrets);
        assert!(!echoed, "something typed was echoed: {}", last_lines(&out));
        (code, out)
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
        // Its HEAD names main, the branch pushed below, whatever git's own default branch is
        // (master on the Linux runners): a clone then checks main out.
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

    /// Another machine: a clone of the origin, changed by `change`, committed and pushed.
    fn push_from_clone(&self, tag: &str, change: impl FnOnce(&Path)) {
        let d = self.s.root.join(format!("clone-{tag}"));
        let run = |args: &[&OsStr]| {
            let o = Command::new(real_git())
                .args(args)
                .env_clear()
                .env("HOME", self.s.home())
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert!(o.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        };
        let o: &OsStr = "-C".as_ref();
        run(&["clone".as_ref(), "-q".as_ref(), self.s.root.join("origin.git").as_os_str(), d.as_os_str()]);
        change(&d);
        run(&[o, d.as_os_str(), "add".as_ref(), "-A".as_ref()]);
        run(&[o, d.as_os_str(), "commit".as_ref(), "-q".as_ref(), "-m".as_ref(), "another machine".as_ref()]);
        run(&[o, d.as_os_str(), "push".as_ref(), "-q".as_ref(), "origin".as_ref(), "main".as_ref()]);
    }

    fn origin_head(&self) -> String {
        self.origin_file_or_rev(&["rev-parse", "main"])
    }

    /// A file as the origin's main holds it ("" when it does not).
    fn origin_file(&self, path: &str) -> String {
        self.origin_file_or_rev(&["show", &format!("main:{path}")])
    }

    fn origin_file_or_rev(&self, args: &[&str]) -> String {
        let o = Command::new(real_git()).arg("-C").arg(self.s.root.join("origin.git")).args(args).env_clear().output().unwrap();
        String::from_utf8_lossy(&o.stdout).trim().to_string()
    }

    /// HEAD, the origin's main and the working tree: one string to compare before and after.
    fn state(&self) -> String {
        let lists: Vec<String> = std::fs::read_dir(self.dir().join("recipients"))
            .unwrap()
            .map(|e| String::from_utf8_lossy(&std::fs::read(e.unwrap().path()).unwrap()).into_owned())
            .collect();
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
fn new_key() -> (String, String) {
    let (text, r) = fastsecrets::pq::generate_key();
    (text.to_string(), r)
}

/// A recovery file locked here at work factor 10 (fast in a debug build), as `lock_recovery`
/// locks one at 18.
fn prefab(path: &Path, key_text: &str, pass: &str) {
    let mut r = age::scrypt::Recipient::new(age::secrecy::SecretString::from(pass.to_owned()));
    r.set_work_factor(10);
    let enc = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).unwrap();
    w.write_all(key_text.as_bytes()).unwrap();
    w.finish().unwrap();
    std::fs::write(path, out).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A classic key file, what a 0.x recovery file holds: the committed test key.
fn classic_key() -> String {
    String::from_utf8(common::fixture("x25519-test.identity")).unwrap()
}

/// A store file encrypted to every one of `to`.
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
fn opens_with(file: &Path, key_text: &str) -> bool {
    let k = fastsecrets::pq::parse_key_file(key_text.as_bytes()).unwrap();
    matches!(
        fastsecrets::pq::decrypt(&std::fs::read(file).unwrap(), &[k.identity() as &dyn age::Identity]),
        fastsecrets::pq::Opened::Plain(_)
    )
}

/// The generated passphrase as shown: on a line of its own, 26 symbols in groups of 6, 5,
/// 5, 5 and 5.
fn shown_passphrase(out: &[u8]) -> Option<Vec<u8>> {
    const A: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    out.split(|&b| b == b'\n').map(<[u8]>::trim_ascii).find_map(|l| {
        let groups: Vec<&[u8]> = l.split(|&b| b == b'-').collect();
        let ok = groups.iter().map(|g| g.len()).eq([6, 5, 5, 5, 5]) && groups.iter().all(|g| g.iter().all(|c| A.contains(c)));
        ok.then(|| l.to_vec())
    })
}

fn last_lines(out: &str) -> String {
    out.lines().rev().take(25).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n")
}

/// T8: `recovery init` on an empty store with the generated passphrase, written to a folder
/// others can write (as a USB stick mounts), then `recovery test`. The passphrase is shown
/// once on the terminal and never on standard output, and is in no file afterwards.
#[test]
fn init_on_an_empty_store_then_test() {
    let t = T::new("empty");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let usb = t.s.root.join("usb");
    std::fs::create_dir(&usb).unwrap();
    std::fs::set_permissions(&usb, std::fs::Permissions::from_mode(0o777)).unwrap();
    let file = usb.join("rk.age");
    let stdout = t.s.root.join("stdout.txt");
    let mut c = t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]);
    c.stdout(std::fs::File::create(&stdout).unwrap());
    let mut pass = None;
    let (code, out) = on_pty(&mut c, LIMIT, |out, prompt| {
        if prompt && pass.is_none() {
            pass = shown_passphrase(out);
            assert!(pass.is_some(), "no passphrase was shown before the first prompt");
            pass.clone()
        } else {
            None
        }
    });
    let pass = pass.expect("no prompt");
    let out = scrubbed(&out, &[&pass]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    assert!(std::fs::read(&stdout).unwrap().is_empty(), "init wrote to standard output");
    for want in [
        "shown this once",
        "the dashes included",
        "recorded the recovery key in recovery.pub (pushed)",
        "added the recovery key to the recipients list of all (pushed)",
        "enrolled in: all",
        "move it off these machines",
        "fastsecrets recovery test FILE",
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    // The file: private, a passphrase file, no key in the clear.
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(bytes.starts_with(b"age-encryption.org/v1\n-> scrypt "));
    assert!(!String::from_utf8_lossy(&bytes).contains("SECRET-KEY"));
    // Recorded, listed under its comment, committed and pushed, nothing left over.
    let rk = std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap();
    assert!(rk.starts_with("age1pq1") && rk.ends_with('\n') && rk.lines().count() == 1);
    assert!(std::fs::read_to_string(t.list("all")).unwrap().ends_with(&format!("{COMMENT}\n{rk}")));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    let log = std::fs::read_to_string(t.s.state().join("access.log")).unwrap();
    assert!(log.lines().any(|l| l.contains("\trecovery-init\tall\t")), "no access log line");

    let pass_text = String::from_utf8(pass.clone()).unwrap();
    let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &[&pass_text]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in ["recovery.pub: records this key", "recipients/all.txt: holds this key", "no store files yet"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    // The passphrase is in no file of the sandbox: not the store, the logs or the state.
    fn walk(p: &Path, pass: &[u8], hits: &mut Vec<PathBuf>) {
        let Ok(m) = std::fs::symlink_metadata(p) else { return };
        if m.is_dir() {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), pass, hits);
            }
        } else if m.is_file() && std::fs::read(p).unwrap_or_default().windows(pass.len()).any(|w| w == pass) {
            hits.push(p.to_path_buf());
        }
    }
    let mut hits = Vec::new();
    walk(&t.s.root, &pass, &mut hits);
    assert!(hits.is_empty(), "the passphrase was written to {hits:?}");
}

/// T8 on a store that `fastsecrets init` made (W6): its format file passes the check, and
/// `recovery init` and `recovery test` work on it as on a store built by hand.
#[test]
fn init_and_test_on_a_store_that_init_made() {
    let t = T::new("made");
    // Not the store T builds by hand: init makes it, reusing this machine's key.
    std::fs::remove_dir_all(t.dir()).unwrap();
    let o = t.cmd(&["init", "--file"]).stdin(Stdio::null()).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(t.dir().join("format")).unwrap(), b"1\n");
    let origin = t.s.root.join("origin.git");
    let o = Command::new(real_git()).args(["init", "-q", "--bare", "--initial-branch=main"]).arg(&origin).env_clear().output().unwrap();
    assert!(o.status.success());
    t.git(&["remote", "add", "origin", origin.to_str().unwrap()]);
    t.git(&["push", "-q", "-u", "origin", "main"]);
    let file = t.s.root.join("rk.age");
    let (code, out) = t.typed(&["recovery", "init", "--own-passphrase", "--out", file.to_str().unwrap()], &[OWN, OWN, OWN]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    assert!(out.contains("enrolled in: all"), "{}", last_lines(&out));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &[OWN]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in ["recovery.pub: records this key", "recipients/all.txt: holds this key", "no store files yet"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
}

/// T8: two scopes with logins and a scope this machine cannot read, with --own-passphrase.
/// Each scope it reads is re-encrypted by `edit --reencrypt` and opens with the recovery
/// key; the other is named and left alone. Then the one-step stock command (plan 5.5 item
/// 8) on an env file and a logins file, with each stock age there is, and `recovery test`,
/// which fails on the scope the key is not in and names it.
#[test]
fn init_enrolls_every_scope_it_reads_and_names_the_others() {
    let t = T::new("scopes");
    let (_, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.list("mac"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.list("far"), format!("# server\n{other}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\nBETA=beta value\n")).unwrap();
    std::fs::write(
        t.file("all.logins.age"),
        encrypt_to(&[&t.me, &other], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n"),
    )
    .unwrap();
    std::fs::write(t.file("mac.env.age"), encrypt_to(&[&t.me], "GAMMA=gamma-value-3\n")).unwrap();
    std::fs::write(t.file("far.env.age"), encrypt_to(&[&other], "FAR=far-value\n")).unwrap();
    let far_list = std::fs::read(t.list("far")).unwrap();
    let far_file = std::fs::read(t.file("far.env.age")).unwrap();
    t.publish();
    let file = t.s.root.join("rk.age");
    let (code, out) = t.typed(&["recovery", "init", "--own-passphrase", "--out", file.to_str().unwrap()], &[OWN, OWN, OWN]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in [
        "nothing checks how strong it is",
        "this machine reads these scopes, which get the recovery key: all mac",
        "it cannot read these, which a machine that can will finish (named again at the end): far",
        "enrolled in: all mac",
        "so they do not hold the recovery key yet: far",
        "fastsecrets edit --reencrypt <scope>",
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("shown this once"), "a passphrase was generated");
    let rk = std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap();
    for s in ["all", "mac"] {
        assert!(std::fs::read_to_string(t.list(s)).unwrap().ends_with(&format!("{COMMENT}\n{rk}")), "{s}");
    }
    assert!(std::fs::read(t.list("far")).unwrap() == far_list && std::fs::read(t.file("far.env.age")).unwrap() == far_file);
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    // This machine still reads a value of each scope it reads (0.6.0's guard), through the
    // sandbox: compared, never printed.
    for (scope, name, want) in [("all", "ALPHA", "alpha-value-1"), ("mac", "GAMMA", "gamma-value-3")] {
        let o = t.cmd(&["get", name]).output().unwrap();
        assert!(o.status.success() && o.stdout == want.as_bytes(), "scope {scope}: this machine no longer reads {name} back");
    }

    // The drill: nothing but the file, the passphrase and a copy of the store, with the
    // command as the help shows it (`age -d -i FILE store/<scope>.env.age`), at a terminal.
    for age in stock_ages_or_say("init_enrolls_every_scope_it_reads_and_names_the_others: the stock age drill") {
        let v = Command::new(&age).arg("--version").output().unwrap();
        let v = String::from_utf8_lossy(&v.stdout).trim().to_string();
        for (f, want) in [("mac.env.age", "GAMMA=gamma-value-3"), ("all.env.age", "ALPHA=alpha-value-1"), ("all.logins.age", "site.example\tu\t")] {
            let mut c = Command::new(&age);
            c.arg("-d").arg("-i").arg(&file).arg(format!("store/{f}")).current_dir(t.dir()).env_clear().env("PATH", "/usr/bin:/bin");
            let mut typed = false;
            let (code, out) = on_pty(&mut c, LIMIT, |_, prompt| {
                (prompt && !typed).then(|| {
                    typed = true;
                    OWN.as_bytes().to_vec()
                })
            });
            // The plain text is checked, never printed.
            assert!(code == 0 && String::from_utf8_lossy(&out).contains(want), "stock age {v}: {f} did not open");
        }
        println!("the one-step stock command ran with age {v}");
    }

    let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &[OWN]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    for want in [
        "  all.env.age: opens with the recovery key",
        "  all.logins.age: opens with the recovery key",
        "  mac.env.age: opens with the recovery key",
        "  far.env.age: DOES NOT open with the recovery key",
        "  recipients/far.txt: DOES NOT hold this key",
        "1 of 4 store file(s) cannot be recovered with this key",
        "fastsecrets edit --reencrypt <scope>",
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
}

/// Three wrong passphrases. On a fresh run the file this run made is removed and nothing
/// is enrolled; on a run that finishes an earlier one the file is left exactly as it was.
#[test]
fn three_wrong_passphrases_enroll_nothing() {
    let t = T::new("wrong");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let before = t.state();
    let file = t.s.root.join("rk.age");
    let (code, out) =
        t.typed(&["recovery", "init", "--own-passphrase", "--out", file.to_str().unwrap()], &[OWN, OWN, "wrong-try-1", "wrong-try-2", "wrong-try-3"]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(out.contains("(2 left)") && out.contains("(1 left)"), "{}", last_lines(&out));
    assert!(out.contains("The file was removed and nothing was enrolled."), "{}", last_lines(&out));
    assert!(!file.exists(), "the file is still there");
    assert_eq!(t.state(), before);

    let (text, _) = new_key();
    prefab(&file, &text, PREFAB);
    let bytes = std::fs::read(&file).unwrap();
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &["wrong-try-1", "wrong-try-2", "wrong-try-3"]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(out.contains("was left as it is and nothing was enrolled"), "{}", last_lines(&out));
    assert!(out.contains(&start_over(&file)), "{}", last_lines(&out));
    assert!(std::fs::read(&file).unwrap() == bytes, "the file was changed");
    assert_eq!(t.state(), before);
}

/// The last line of a run that cannot finish with the FILE that is there.
fn start_over(file: &Path) -> String {
    format!("to start over, move {} aside or choose another file with --out FILE", file.display())
}

/// D14: a list that one more file key would take over the header limit stops the run
/// before any key or file exists, and before any prompt.
#[test]
fn the_header_limit_is_checked_before_any_key() {
    let t = T::new("cap");
    let mut list = format!("# me\n{}\n", t.me);
    for _ in 0..40 {
        list.push_str(&format!("{}\n", age::pq::Identity::generate().to_public()));
    }
    std::fs::write(t.list("all"), list).unwrap();
    let file = t.s.root.join("rk.age");
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("scope all: with one more key its files could need") && out.contains("over the limit of 65536"), "{out}");
    assert!(out.contains("nothing was made") && !out.contains("passphrase"), "{out}");
    assert!(!file.exists() && !t.dir().join("recovery.pub").exists());
}

/// The table of a repeated run (plan 5.5 item 6), with files locked here: FILE there and
/// no recovery.pub finishes the work; FILE there and recovery.pub the same key finishes
/// only the scope whose file does not open (a failed edit left its list changed); another
/// key is refused; no FILE with a recovery.pub is refused before any prompt; a 0.x file is
/// named as one. (The fresh row is the tests above.)
#[test]
fn a_repeated_run_follows_the_table() {
    let (text, rk) = new_key();
    // FILE there, recovery.pub absent.
    {
        let t = T::new("resume");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
        t.publish();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 0, "{}", last_lines(&out));
        assert!(out.contains("is there already") && out.contains("enrolled in: all"), "{}", last_lines(&out));
        assert_eq!(std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap(), format!("{rk}\n"));
        assert!(opens_with(&t.file("all.env.age"), &text));
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    }
    // FILE there, recovery.pub the same key: `all` is listed but its file does not open,
    // `mac` is done. recovery.pub is written after the commit, so it is on this machine
    // only (an earlier run killed after writing it): it is committed and pushed too.
    {
        let t = T::new("finish");
        std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
        std::fs::write(t.list("mac"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
        std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
        std::fs::write(t.file("mac.env.age"), encrypt_to(&[&t.me, &rk], "GAMMA=gamma-value-3\n")).unwrap();
        t.publish();
        std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
        let mac = std::fs::read(t.file("mac.env.age")).unwrap();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 0, "{}", last_lines(&out));
        for want in [
            "recovery.pub already records this key",
            "committed recovery.pub (pushed)",
            "scope all: re-encrypting it",
            "scope mac: already opens with the recovery key",
            "enrolled in: all mac",
        ] {
            assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
        }
        assert!(opens_with(&t.file("all.env.age"), &text));
        assert!(std::fs::read(t.file("mac.env.age")).unwrap() == mac, "a scope that was done was rewritten");
        assert_eq!(std::fs::read_to_string(t.list("all")).unwrap().matches(&rk).count(), 1);
        assert_eq!(t.git(&["status", "--porcelain"]), "");
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
        assert!(t.origin_file("recovery.pub") == rk, "the origin does not hold recovery.pub");
    }
    // FILE there, recovery.pub another key; and a 0.x file.
    {
        let t = T::new("another");
        let (_, recorded) = new_key();
        std::fs::write(t.dir().join("recovery.pub"), format!("{recorded}\n")).unwrap();
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        let before = t.state();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let bytes = std::fs::read(&file).unwrap();
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        assert!(out.contains("is not this store's recovery key: recovery.pub records another"), "{}", last_lines(&out));
        assert!(std::fs::read(&file).unwrap() == bytes);
        assert_eq!(t.state(), before);

        let classic = t.s.root.join("old.age");
        prefab(&classic, &classic_key(), PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", classic.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        assert!(out.contains("a recovery file of fastsecrets 0.x"), "{}", last_lines(&out));
        // Not the command just run: how to go on with this FILE, or without it.
        assert!(!out.contains("make a new one") && out.contains(&start_over(&classic)), "{}", last_lines(&out));
        assert_eq!(t.state(), before);
    }
    // No FILE, recovery.pub there.
    {
        let t = T::new("recorded");
        std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        let file = t.s.root.join("rk.age");
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[]);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("a recovery key is already recorded") && out.contains("test it with: fastsecrets recovery test FILE"), "{out}");
        assert!(!out.contains("passphrase") && !file.exists(), "{out}");
    }
}

/// With no --out, FILE is 1.0.0's own default, ~/fastsecrets-pq-recovery-key.age (here a
/// file locked at work factor 10, so the run finishes with it). The 0.6.0 file at the old
/// default name, a classic key 1.0.0 cannot use, is never opened, changed or named.
#[test]
fn init_with_no_out_uses_its_own_default() {
    let t = T::new("default");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let old = t.s.home().join("fastsecrets-recovery-key.age");
    prefab(&old, &classic_key(), PREFAB);
    let old_bytes = std::fs::read(&old).unwrap();
    let (text, rk) = new_key();
    let file = t.s.home().join("fastsecrets-pq-recovery-key.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init"], &[PREFAB]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in [format!("{} is there already", file.display()), "enrolled in: all".into(), format!("the locked key is at {}", file.display())] {
        assert!(out.contains(&want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("fastsecrets-recovery-key.age"), "the old default was named: {}", last_lines(&out));
    assert!(std::fs::read(&old).unwrap() == old_bytes, "the 0.6.0 file was changed");
    assert_eq!(std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap(), format!("{rk}\n"));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// A run that finishes an earlier one which committed recovery.pub and stopped before its
/// push (every scope already holds the key): the commit reaches the origin and the run
/// exits 0. When that push fails, the run says the work is committed on this machine and
/// not pushed, exits 1, and keeps the commit: it holds finished work.
#[test]
fn a_resumed_run_pushes_what_an_earlier_run_committed() {
    let (text, rk) = new_key();
    let setup = |tag: &str| {
        let t = T::new(tag);
        std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
        t.publish();
        std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
        t.git(&["add", "recovery.pub"]);
        t.git(&["commit", "-q", "-m", "fastsecrets recovery init: record the recovery key"]);
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        (t, file)
    };
    {
        let (t, file) = setup("unpushed");
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 0, "{}", last_lines(&out));
        for want in ["recovery.pub already records this key", "enrolled in: all", "pushed the commits this machine had not pushed"] {
            assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
        }
        assert_eq!(t.git(&["status", "--porcelain"]), "");
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
        assert!(t.origin_file("recovery.pub") == rk, "the origin does not hold recovery.pub");
    }
    {
        let (t, file) = setup("unpushable");
        exec_file(&t.s.root.join("origin.git/hooks/pre-receive"), "#!/bin/sh\necho 'test hook: refused' >&2\nexit 1\n");
        let (head, origin) = (t.git(&["rev-parse", "HEAD"]), t.origin_head());
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        assert!(out.contains("the work is committed on this machine and not pushed"), "{}", last_lines(&out));
        assert!(!out.contains("move it off these machines"), "{}", last_lines(&out));
        assert_eq!(t.git(&["rev-parse", "HEAD"]), head, "the commit was undone");
        assert_eq!(t.origin_head(), origin);
        assert_eq!(t.git(&["status", "--porcelain"]), "");
    }
    // The list holds the key in the working tree only (an earlier run killed between its
    // write and its commit): named, exit 1, nothing changed.
    {
        let t = T::new("uncommitted");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
        t.publish();
        let list = format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me);
        std::fs::write(t.list("all"), &list).unwrap();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let head = t.git(&["rev-parse", "HEAD"]);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        assert!(out.contains("these hold work that is not committed: recipients/all.txt"), "{}", last_lines(&out));
        assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
        assert!(std::fs::read_to_string(t.list("all")).unwrap() == list, "the list was changed");
    }
}

/// A recovery.pub an earlier run left that a gitignore rule matches (here this clone's
/// exclude file) is not committed, and never read as committed: record tries to commit it,
/// git refuses an ignored path and names it, and the run exits 1 with the file as it was.
/// (The line naming it is git's own.)
#[test]
fn an_ignored_recovery_pub_is_not_taken_as_committed() {
    let t = T::new("ignored");
    let (text, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    t.publish();
    std::fs::write(t.dir().join(".git/info/exclude"), "recovery.pub\n").unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    assert_eq!(t.git(&["status", "--porcelain", "--", "recovery.pub"]), "", "the rule does not hide it");
    let head = t.git(&["rev-parse", "HEAD"]);
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    for want in [
        "recovery.pub already records this key",
        "The following paths are ignored by one of your .gitignore files:\nrecovery.pub\n",
        "git commit failed (see above)",
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("move it off"), "{}", last_lines(&out));
    assert!(std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap() == format!("{rk}\n"), "recovery.pub was changed");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
}

/// A push that fails in step 4 (the remote's hook says no) undoes the commit and
/// recovery.pub: the store, the remote and the lists are as they were. The locked file
/// stays where it is, for a second run.
#[test]
fn a_failed_push_in_step_4_leaves_nothing_behind() {
    let t = T::new("push");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    exec_file(&t.s.root.join("origin.git/hooks/pre-receive"), "#!/bin/sh\necho 'test hook: refused' >&2\nexit 1\n");
    let before = t.state();
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let bytes = std::fs::read(&file).unwrap();
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    for want in ["could not publish it", "the change was undone on this machine; nothing changed anywhere", "to finish, run this again"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert_eq!(t.state(), before);
    assert!(std::fs::read(&file).unwrap() == bytes);
}

/// A machine that is only behind its remote (another machine pushed since its last pull)
/// can still push: step 1 lets it through, step 4's pull brings it up to date, and the run
/// finishes and pushes. Step 1's check leaves no ref of its own on the origin.
#[test]
fn a_store_behind_its_remote_is_finished_and_pushed() {
    let t = T::new("behind");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let (_, machine) = new_key();
    let me = t.me.clone();
    t.push_from_clone("other", |d| std::fs::write(d.join("recipients/all.txt"), format!("# other\n{machine}\n# me\n{me}\n")).unwrap());
    assert_ne!(t.git(&["rev-parse", "HEAD"]), t.origin_head(), "the store is not behind");
    let (text, rk) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    assert!(!out.contains("cannot push"), "{}", last_lines(&out));
    for want in ["recorded the recovery key in recovery.pub (pushed)", "enrolled in: all"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert!(t.origin_file("recovery.pub") == rk, "the origin does not hold recovery.pub");
    let list = t.origin_file("recipients/all.txt");
    assert!(list.contains(&machine) && list.contains(&rk), "the origin's list lost the other machine or lacks the recovery key");
    assert_eq!(t.origin_file_or_rev(&["for-each-ref", "refs/fastsecrets"]), "", "step 1's check left a ref on the origin");
}

/// A machine that cannot write to the remote is refused in step 1, before any prompt, with
/// nothing made: a push address that does not exist, a remote that refuses the write
/// service, and a branch with no upstream (step 4's pull could not run there).
#[test]
fn a_machine_that_cannot_push_is_refused_before_any_prompt() {
    let cases: [(&str, &[&str]); 3] = [
        ("no-push-url", &["remote", "set-url", "--push", "origin", "/nonexistent/origin.git"]),
        ("no-receive", &["config", "remote.origin.receivepack", "false"]),
        ("no-upstream", &["branch", "--unset-upstream"]),
    ];
    for (tag, setup) in cases {
        let t = T::new(tag);
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        t.git(setup);
        let before = t.state();
        let file = t.s.root.join("rk.age");
        // Ctrl-C at any prompt, so a run that wrongly gets that far ends at once; with
        // --own-passphrase no passphrase is ever shown.
        let mut c = t.cmd(&["recovery", "init", "--own-passphrase", "--out", file.to_str().unwrap()]);
        let (code, out) = on_pty(&mut c, LIMIT, |_, prompt| prompt.then(|| vec![3]));
        let out = String::from_utf8_lossy(&out).into_owned();
        assert_eq!(code, 1, "{tag}: {out}");
        assert!(out.contains("this machine cannot push to the store's remote; run it on one that can"), "{tag}: {out}");
        assert!(!out.contains("this machine reads these scopes") && !out.contains("passphrase"), "{tag}: {out}");
        assert!(!file.exists(), "{tag}: a file was made");
        assert_eq!(t.state(), before, "{tag}");
    }
}

/// The list commit's pull brings in a remote change to the same list, cleanly, and its push
/// then fails: the undo puts the list back from HEAD, which holds the remote's change, never
/// from the bytes saved before that pull (they would revert the remote's change in the
/// working tree, for the next write to commit).
#[test]
fn an_undo_after_a_pull_keeps_the_remote_change() {
    let t = T::new("undo-pull");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let (_, machine) = new_key();
    let (git, gate, origin) = (real_git(), t.gate(), t.s.root.join("origin.git"));
    let (git, gate, origin) = (git.display(), gate.display(), origin.display());
    // Once, between the list commit and its pull: another machine adds itself at the top of
    // the list (away from the lines this run adds at the end, so the rebase is clean) and
    // pushes.
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{store}' log -1 --format=%s)\" in\n  \
               'fastsecrets recovery init: add the recovery key to '*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{other}' || exit 1\n\
             {{ printf '# another machine\\n%s\\n' '{machine}'; cat '{other}/recipients/all.txt'; }} >'{other}/all.new' || exit 1\n\
             mv '{other}/all.new' '{other}/recipients/all.txt' || exit 1\n\
             '{git}' -C '{other}' commit -q -am 'add a machine' || exit 1\n\
             '{git}' -C '{other}' push -q origin main\n",
            store = t.dir().display(),
            other = t.s.root.join("other").display(),
        ),
    );
    // The origin takes every push but the list commit's.
    exec_file(
        &t.s.root.join("origin.git/hooks/pre-receive"),
        &format!(
            "#!/bin/sh\nwhile read old new ref; do\n  \
               case \"$('{git}' log -1 --format=%s \"$new\")\" in\n    \
                 'fastsecrets recovery init: add the recovery key to '*) echo 'test hook: refused' >&2; exit 1 ;;\n  \
               esac\ndone\nexit 0\n"
        ),
    );
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the remote change was never made: {}", last_lines(&out));
    for want in ["recorded the recovery key in recovery.pub (pushed)", "could not publish it", "the change was undone on this machine"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    // Key text is never printed, not even a public one: fixed messages only.
    let head = t.git(&["show", "HEAD:recipients/all.txt"]);
    assert!(head.starts_with("# another machine\n") && head.contains(&machine), "HEAD does not hold the remote's change");
    assert!(std::fs::read_to_string(t.list("all")).unwrap().trim_end() == head, "the list in the working tree is not HEAD's");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

const LIST_COMMIT: &str = "fastsecrets recovery init: add the recovery key to ";
const RECORD_COMMIT: &str = "fastsecrets recovery init: record the recovery key";

/// Hooks for an undo: once, at the first pull while HEAD's subject starts with `subject`,
/// the shell line `then` runs; and the origin refuses every push whose tip's subject starts
/// with `refused`.
fn undo_hooks(t: &T, subject: &str, then: &str, refused: &str) {
    let (git, gate) = (real_git(), t.gate());
    let (git, gate) = (git.display(), gate.display());
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{store}' log -1 --format=%s)\" in\n  '{subject}'*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n{then}\n",
            store = t.dir().display()
        ),
    );
    exec_file(
        &t.s.root.join("origin.git/hooks/pre-receive"),
        &format!(
            "#!/bin/sh\nwhile read old new ref; do\n  \
               case \"$('{git}' log -1 --format=%s \"$new\")\" in\n    \
                 '{refused}'*) echo 'test hook: refused' >&2; exit 1 ;;\n  \
               esac\ndone\nexit 0\n"
        ),
    );
}

/// The shell line of another machine that adds itself at the top of `all`'s list (away from
/// the lines a run adds at the end, so a rebase is clean) and pushes.
fn adds_itself_at_the_top(t: &T, machine: &str) -> String {
    format!(
        "'{git}' clone -q '{origin}' '{other}' || exit 1\n\
         {{ printf '# another machine\\n%s\\n' '{machine}'; cat '{other}/recipients/all.txt'; }} >'{other}/all.new' || exit 1\n\
         mv '{other}/all.new' '{other}/recipients/all.txt' || exit 1\n\
         '{git}' -C '{other}' commit -q -am 'add a machine' || exit 1\n\
         '{git}' -C '{other}' push -q origin main",
        git = real_git().display(),
        origin = t.s.root.join("origin.git").display(),
        other = t.s.root.join("other").display(),
    )
}

/// An undo after a pull that moved HEAD, for a list commit with a list HEAD has and a list
/// that was not committed before the run: the first comes from HEAD (the remote's change
/// kept), the second gets its bytes from before the run back and stays uncommitted, never
/// removed.
#[test]
fn an_undo_after_a_pull_keeps_a_list_not_committed_yet() {
    let t = T::new("undo-untracked");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let extra = format!("# me\n{}\n", t.me);
    std::fs::write(t.list("extra"), &extra).unwrap();
    let (_, machine) = new_key();
    undo_hooks(&t, LIST_COMMIT, &adds_itself_at_the_top(&t, &machine), LIST_COMMIT);
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the remote change was never made: {}", last_lines(&out));
    for want in ["could not publish it", "the change was undone on this machine"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    let head = t.git(&["show", "HEAD:recipients/all.txt"]);
    assert!(head.starts_with("# another machine\n"), "HEAD does not hold the remote's change");
    assert!(std::fs::read_to_string(t.list("all")).unwrap().trim_end() == head, "the tracked list is not HEAD's");
    assert!(t.list("extra").exists(), "the list that was not committed was removed");
    assert!(std::fs::read_to_string(t.list("extra")).unwrap() == extra, "the list that was not committed was changed");
    assert_eq!(t.git(&["status", "--porcelain", "--", "recipients/extra.txt"]), "?? recipients/extra.txt");
}

/// The same for a recovery.pub an earlier run left, not committed: record commits it, the
/// pull moves HEAD, the push fails, and the undo leaves the file as it was.
#[test]
fn an_undo_after_a_pull_keeps_a_recovery_pub_an_earlier_run_left() {
    let t = T::new("undo-pub");
    let (text, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    t.publish();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    let (_, machine) = new_key();
    undo_hooks(&t, RECORD_COMMIT, &adds_itself_at_the_top(&t, &machine), RECORD_COMMIT);
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the remote change was never made: {}", last_lines(&out));
    for want in ["recovery.pub already records this key", "could not publish it", "the change was undone on this machine"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(t.dir().join("recovery.pub").exists(), "recovery.pub was removed");
    assert!(std::fs::read_to_string(t.dir().join("recovery.pub")).unwrap() == format!("{rk}\n"), "recovery.pub was changed");
    assert_eq!(t.git(&["status", "--porcelain", "--", "recovery.pub"]), "?? recovery.pub");
}

/// The shell line of another machine that pushes a `format` holding 2 (plan D9): a store
/// made by a newer fastsecrets.
fn pushes_format_two(t: &T) -> String {
    format!(
        "'{git}' clone -q '{origin}' '{other}' || exit 1\n\
         printf '2\\n' >'{other}/format' || exit 1\n\
         '{git}' -C '{other}' commit -q -m 'format 2' -- format || exit 1\n\
         '{git}' -C '{other}' push -q origin main",
        git = real_git().display(),
        origin = t.s.root.join("origin.git").display(),
        other = t.s.root.join("other").display(),
    )
}

/// A `format` this version does not read that arrives by a pull stops `recovery init` there
/// (plan D9): at record's pull, before anything is written; at the record commit's pull,
/// before its push, with that commit undone; and at the last pull (`published`), before its
/// push, with the earlier run's commit kept, as after any push that fails there. Each time the
/// check's line is shown, nothing new reaches the remote, and recovery.pub is never pushed.
#[test]
fn a_format_that_comes_with_a_pull_stops_recovery_init() {
    let (text, rk) = new_key();
    let line = |t: &T| {
        format!("fastsecrets: {}/format is not one this version reads (a newer fastsecrets made it, or it is damaged)", t.dir().display())
    };
    // `origin`: the origin's tip when the other machine's format commit is in it; nothing of
    // this run's may follow it.
    let check = |t: &T, tag: &str, code: i32, out: &str, origin: &str, wants: &[&str]| {
        assert_eq!(code, 1, "{tag}: {}", last_lines(out));
        assert!(out.contains(&line(t)), "{tag}: no check line in: {}", last_lines(out));
        for want in wants {
            assert!(out.contains(want), "{tag}: wanted {want:?} in: {}", last_lines(out));
        }
        assert!(!out.contains("move it off these machines"), "{tag}: {}", last_lines(out));
        assert_eq!(t.origin_head(), origin, "{tag}: something new reached the origin");
        assert_eq!(t.origin_file("format"), "2", "{tag}: the origin's format is not the other machine's");
        assert_eq!(t.origin_file("recovery.pub"), "", "{tag}: recovery.pub reached the origin");
        assert_eq!(t.git(&["status", "--porcelain"]), "", "{tag}");
    };
    // The origin's tip after the run, when the other machine pushed during it: its format
    // commit, right on top of the tip before the run.
    let format_on = |t: &T, before: &str| {
        assert_eq!(t.origin_file_or_rev(&["log", "-1", "--format=%s", "main"]), "format 2");
        assert_eq!(t.origin_file_or_rev(&["rev-parse", "main~1"]), before);
        t.origin_head()
    };
    // Record's pull: the format came before the run. Nothing is written.
    {
        let t = T::new("fmt-record");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        t.push_from_clone("fmt", |d| std::fs::write(d.join("format"), "2\n").unwrap());
        let origin = t.origin_head();
        let list = std::fs::read(t.list("all")).unwrap();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        check(&t, "record", code, &out, &origin, &["so nothing was recorded"]);
        assert!(std::fs::read(t.list("all")).unwrap() == list, "record: the list was changed");
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head(), "record: HEAD is not the origin's tip");
        assert!(!t.dir().join("recovery.pub").exists(), "record: recovery.pub was written");
    }
    // The record commit's pull: the format arrives while the run holds its commit.
    {
        let t = T::new("fmt-publish");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        undo_hooks(&t, RECORD_COMMIT, &pushes_format_two(&t), "no push is refused here");
        let before = t.origin_head();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert!(t.gate().join("moved").exists(), "publish: the format was never pushed: {}", last_lines(&out));
        let origin = format_on(&t, &before);
        check(&t, "publish", code, &out, &origin, &["so nothing was pushed", "the change was undone on this machine; nothing changed anywhere"]);
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head(), "publish: HEAD is not the origin's tip");
        assert!(!t.dir().join("recovery.pub").exists(), "publish: recovery.pub was left");
    }
    // The last pull: an earlier run committed recovery.pub and stopped before its push; the
    // format arrives at the second pull of this run (record's is the first).
    {
        let t = T::new("fmt-published");
        std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
        t.publish();
        std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
        t.git(&["add", "recovery.pub"]);
        t.git(&["commit", "-q", "-m", RECORD_COMMIT]);
        let gate = t.gate();
        exec_file(
            &gate.join("on-pull"),
            &format!(
                "#!/bin/sh\nn=$(cat '{g}/pulls' 2>/dev/null || echo 0); n=$((n+1)); echo $n >'{g}/pulls'\n\
                 [ \"$n\" = 2 ] || exit 0\n: >'{g}/moved'\n{then}\n",
                g = gate.display(),
                then = pushes_format_two(&t)
            ),
        );
        let ours = t.git(&["rev-parse", "HEAD"]);
        let before = t.origin_head();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert!(t.gate().join("moved").exists(), "published: the format was never pushed: {}", last_lines(&out));
        let origin = format_on(&t, &before);
        check(&t, "published", code, &out, &origin, &["the work is committed on this machine and not pushed"]);
        // The earlier run's commit, rebased onto the origin's tip and kept.
        assert_eq!(t.git(&["rev-parse", "HEAD~1"]), t.origin_head(), "published: HEAD is not one commit past the origin's tip");
        assert_eq!(t.git(&["log", "-1", "--format=%s"]), RECORD_COMMIT);
        assert_ne!(t.git(&["rev-parse", "HEAD"]), ours, "published: the pull did not run");
    }
}

/// Undo's other ends, as before: a commit that fails puts the list back from the bytes saved
/// before the write; a checkout that is not where the run left it stops at COMMITTED LOCALLY
/// and puts nothing back.
#[test]
fn the_other_undo_exits_are_as_before() {
    {
        let t = T::new("undo-commit");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        let all = std::fs::read(t.list("all")).unwrap();
        exec_file(
            &t.dir().join(".git/hooks/commit-msg"),
            &format!("#!/bin/sh\ncase \"$(head -1 \"$1\")\" in\n  '{LIST_COMMIT}'*) echo 'test hook: refused' >&2; exit 1 ;;\nesac\nexit 0\n"),
        );
        let (text, _) = new_key();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        for want in ["recorded the recovery key in recovery.pub (pushed)", "git commit failed (see above)", "the change was undone on this machine; nothing changed anywhere"] {
            assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
        }
        assert!(std::fs::read(t.list("all")).unwrap() == all, "the list was not put back");
        assert_eq!(t.git(&["status", "--porcelain"]), "");
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    }
    {
        let t = T::new("undo-local");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        t.publish();
        let own = format!("'{}' -C '{}' commit -q --allow-empty -m 'a commit of its own'", real_git().display(), t.dir().display());
        undo_hooks(&t, LIST_COMMIT, &own, "a commit of its own");
        let (text, rk) = new_key();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
        assert_eq!(code, 1, "{}", last_lines(&out));
        assert!(out.contains("COMMITTED LOCALLY BUT NOT PUSHED"), "{}", last_lines(&out));
        assert!(!out.contains("the change was undone"), "{}", last_lines(&out));
        assert_eq!(t.git(&["log", "-1", "--format=%s"]), "a commit of its own");
        assert!(std::fs::read_to_string(t.list("all")).unwrap().contains(&rk), "the list was put back");
    }
}

/// The scopes are read again after record's pull. While this machine waits at the prompt
/// (after step 1 read the scopes, before the pull), another machine pushes a new scope with
/// this machine on its list, and a first store file for a scope that was empty: the new
/// scope is named and enrolled, and both are re-encrypted, so both open with the recovery
/// key, not only listed or skipped.
#[test]
fn scopes_the_pull_brings_are_enrolled() {
    let t = T::new("pulled");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.list("mac"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let mut c = t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]);
    let mut pushed = false;
    let (code, out) = on_pty(&mut c, LIMIT, |_, prompt| {
        (prompt && !pushed).then(|| {
            pushed = true;
            t.push_from_clone("other", |d| {
                // Empty until now, so git did not carry the folder.
                std::fs::create_dir_all(d.join("store")).unwrap();
                std::fs::write(d.join("store/mac.env.age"), encrypt_to(&[&t.me], "GAMMA=gamma-value-3\n")).unwrap();
                std::fs::write(d.join("recipients/new.txt"), format!("# me\n{}\n", t.me)).unwrap();
                std::fs::write(d.join("store/new.env.age"), encrypt_to(&[&t.me], "DELTA=delta-value-4\n")).unwrap();
            });
            PREFAB.as_bytes().to_vec()
        })
    });
    let out = scrubbed(&out, &[PREFAB.as_bytes()]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in [
        "this machine reads these scopes, which get the recovery key: all mac\n",
        "the pull brought scopes that were not there before: new",
        "scope mac: re-encrypting it",
        "scope new: re-encrypting it",
        "enrolled in: all mac new",
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    for f in ["mac.env.age", "new.env.age"] {
        assert!(opens_with(&t.file(f), &text), "{f} does not open with the recovery key");
    }
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// The header limit (D14) is checked again on the second reading: a list the pull brings
/// that one more key would take over the limit stops the run before any scope is touched,
/// with step 1's lines and how to finish.
#[test]
fn a_list_the_pull_brings_over_the_header_limit_stops_step_5() {
    let t = T::new("pulled-cap");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let all = std::fs::read(t.list("all")).unwrap();
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let mut c = t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]);
    let mut pushed = false;
    let (code, out) = on_pty(&mut c, LIMIT, |_, prompt| {
        (prompt && !pushed).then(|| {
            pushed = true;
            t.push_from_clone("other", |d| {
                let mut list = format!("# me\n{}\n", t.me);
                for _ in 0..40 {
                    list.push_str(&format!("{}\n", age::pq::Identity::generate().to_public()));
                }
                std::fs::write(d.join("recipients/big.txt"), list).unwrap();
            });
            PREFAB.as_bytes().to_vec()
        })
    });
    let out = scrubbed(&out, &[PREFAB.as_bytes()]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    for want in [
        "recorded the recovery key in recovery.pub (pushed)",
        "scope big: with one more key its files could need",
        "remove a key from that recipients list first\n",
        &format!("the recovery key is recorded; to finish, run this again with --out {}", file.display()),
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(std::fs::read(t.list("all")).unwrap() == all, "a scope was touched");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// Once, at the list commit's pull: another machine writes `late` (store paths, contents
/// made here before the run) into its clone, commits and pushes. The hook only copies.
fn push_at_the_list_commit(t: &T, late: &[(&str, Vec<u8>)]) {
    let dir = t.s.root.join("late");
    for (p, b) in late {
        let p = dir.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    }
    let (git, gate, origin) = (real_git(), t.gate(), t.s.root.join("origin.git"));
    let (git, gate, origin) = (git.display(), gate.display(), origin.display());
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{store}' log -1 --format=%s)\" in\n  \
               'fastsecrets recovery init: add the recovery key to '*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{other}' || exit 1\n\
             cp -R '{late}/.' '{other}/' || exit 1\n\
             '{git}' -C '{other}' add -A || exit 1\n\
             '{git}' -C '{other}' commit -q -m 'another machine' || exit 1\n\
             '{git}' -C '{other}' push -q origin main\n",
            store = t.dir().display(),
            other = t.s.root.join("other").display(),
            late = dir.display(),
        ),
    );
}

/// A second run with the same FILE and passphrase finishes what the first one named: exit
/// 0, and each of `files` opens with the recovery key, so the first run's line was true.
fn a_second_run_finishes(t: &T, file: &Path, files: &[&str], text: &str) {
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 0, "second run: {}", last_lines(&out));
    assert!(out.contains("move it off these machines"), "second run: {}", last_lines(&out));
    for f in files {
        assert!(opens_with(&t.file(f), text), "{f} does not open with the recovery key after the second run");
    }
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
}

/// The last reading, after the last pull: the list commit's pull brings the first store
/// file of a scope that had none, encrypted to the remote's list, which lacks the recovery
/// key. The run names the scope, leaves it out of "enrolled in" and exits 1, never saying
/// "move it off".
#[test]
fn a_store_file_a_late_pull_brings_is_named() {
    let t = T::new("late-file");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    push_at_the_list_commit(&t, &[("store/all.env.age", encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n"))]);
    let (text, _) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the late push was never made: {}", last_lines(&out));
    for want in [
        "added the recovery key to the recipients list of all (pushed)",
        "scope all: a pull brought store files that do not open with the recovery key\n",
        &format!("to finish, run this again with --out {}", file.display()),
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("enrolled in") && !out.contains("move it off"), "{}", last_lines(&out));
    assert!(!opens_with(&t.file("all.env.age"), &text));
    a_second_run_finishes(&t, &file, &["all.env.age"], &text);
}

/// The same, with scopes the list commit's pull brings, this machine on their lists: one
/// with a store file and one with none (judged by its list alone, which must hold the
/// recovery key, never this machine's key). Each is named; the scope done stays enrolled.
#[test]
fn scopes_a_late_pull_brings_are_named() {
    let t = T::new("late-scope");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    push_at_the_list_commit(
        &t,
        &[
            ("recipients/new.txt", format!("# me\n{}\n", t.me).into_bytes()),
            ("store/new.env.age", encrypt_to(&[&t.me], "DELTA=delta-value-4\n")),
            ("recipients/bare.txt", format!("# me\n{}\n", t.me).into_bytes()),
        ],
    );
    let (text, rk) = new_key();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the late push was never made: {}", last_lines(&out));
    for want in [
        "enrolled in: all\n",
        "scope bare: a pull brought this scope; it does not hold the recovery key yet\n",
        "scope new: a pull brought this scope; it does not hold the recovery key yet\n",
        &format!("to finish, run this again with --out {}", file.display()),
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("move it off"), "{}", last_lines(&out));
    a_second_run_finishes(&t, &file, &["new.env.age"], &text);
    assert!(t.origin_file("recipients/bare.txt").contains(&rk), "bare's list does not hold the recovery key after the second run");
}

/// The last reading also leaves out of "enrolled in" a scope counted as done that the list
/// commit's pull took this machine off: it is named, and the run exits 1, never saying
/// "move it off". A second run then reports the store as it is: that scope among those
/// this machine cannot read, the rest enrolled, exit 0.
#[test]
fn a_scope_a_late_pull_takes_this_machine_off_is_not_enrolled() {
    let t = T::new("late-off");
    let (text, rk) = new_key();
    let (_, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.list("old"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    t.publish();
    push_at_the_list_commit(&t, &[("recipients/old.txt", format!("# other\n{other}\n{COMMENT}\n{rk}\n").into_bytes())]);
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(t.gate().join("moved").exists(), "the late push was never made: {}", last_lines(&out));
    for want in [
        "this machine reads these scopes, which get the recovery key: all old\n",
        "enrolled in: all\n",
        "scope old: a pull took this machine off its list, or removed the scope; it is not counted as enrolled\n",
        &format!("to finish, run this again with --out {}", file.display()),
    ] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    assert!(!out.contains("move it off"), "{}", last_lines(&out));
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());

    let (code, out) = t.typed(&["recovery", "init", "--out", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 0, "second run: {}", last_lines(&out));
    for want in ["enrolled in: all\n", "this machine cannot read these scopes, so they do not hold the recovery key yet: old\n", "move it off"] {
        assert!(out.contains(want), "second run: wanted {want:?} in: {}", last_lines(&out));
    }
}

/// The store lock is bash's flock on <store>/.edit.lock, both ways: while `recovery init`
/// holds it (here, held in its pull in step 4) a bash `set` waits and gives up with its
/// usual line; while a bash `edit` holds it (held in its pull), `recovery init` waits and
/// then finishes, or, given Ctrl-C while it waits, stops and records nothing.
#[test]
fn the_store_lock_excludes_bash_both_ways() {
    let waiting = |t: &T| {
        let deadline = std::time::Instant::now() + LIMIT;
        while std::time::Instant::now() < deadline {
            if std::fs::read_dir(t.gate()).unwrap().any(|e| e.unwrap().file_name().to_string_lossy().starts_with("waiting")) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("no pull reached the gate");
    };
    let (text, _) = new_key();

    // recovery init holds it.
    {
        let t = T::new("lock-a");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
        t.publish();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        std::fs::write(t.gate().join("block"), "").unwrap();
        let mut c = t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]);
        let init = std::thread::spawn(move || {
            let mut typed = false;
            on_pty(&mut c, LIMIT, |_, prompt| {
                (prompt && !typed).then(|| {
                    typed = true;
                    PREFAB.as_bytes().to_vec()
                })
            })
        });
        waiting(&t);
        let mut set = t.cmd(&["set", "LOCKED_OUT", "--scope", "all"]);
        set.env("FASTSECRETS_LOCK_WAIT", "1").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = set.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"v").unwrap();
        let o: Output = child.wait_with_output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        assert_eq!(o.status.code(), Some(1), "{e}");
        assert!(e.contains("waiting for another edit to finish..."), "{e}");
        assert!(e.contains("another edit still holds the store after 1s; giving up, nothing changed"), "{e}");
        std::fs::remove_file(t.gate().join("block")).unwrap();
        std::fs::write(t.gate().join("go"), "").unwrap();
        let (code, out) = init.join().unwrap();
        let out = scrubbed(&out, &[PREFAB.as_bytes()]);
        assert_eq!(code, 0, "{}", last_lines(&out));
        assert!(!out.contains("waiting for another edit"), "{}", last_lines(&out));
    }

    // A bash edit holds it.
    {
        let t = T::new("lock-b");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
        t.publish();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        std::fs::write(t.gate().join("block"), "").unwrap();
        let mut edit = t.cmd(&["edit", "--reencrypt", "all"]);
        let edit = edit.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        waiting(&t);
        std::fs::remove_file(t.gate().join("block")).unwrap();
        let go = t.gate().join("go");
        let mut typed = false;
        let (code, out) = on_pty(&mut t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]), LIMIT, |out, prompt| {
            if String::from_utf8_lossy(out).contains("waiting for another edit to finish...") && !go.exists() {
                std::fs::write(&go, "").unwrap();
            }
            (prompt && !typed).then(|| {
                typed = true;
                PREFAB.as_bytes().to_vec()
            })
        });
        let out = scrubbed(&out, &[PREFAB.as_bytes()]);
        let e = edit.wait_with_output().unwrap();
        assert!(e.status.success(), "the bash edit: {}", String::from_utf8_lossy(&e.stderr));
        assert_eq!(code, 0, "{}", last_lines(&out));
        assert!(out.contains("fastsecrets recovery init: waiting for another edit to finish..."), "{}", last_lines(&out));
        assert!(opens_with(&t.file("all.env.age"), &text));
        assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    }

    // Ctrl-C while recovery init waits for a bash edit: it stops, records nothing.
    {
        let t = T::new("lock-c");
        std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
        std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
        t.publish();
        let file = t.s.root.join("rk.age");
        prefab(&file, &text, PREFAB);
        let bytes = std::fs::read(&file).unwrap();
        std::fs::write(t.gate().join("block"), "").unwrap();
        let mut edit = t.cmd(&["edit", "--reencrypt", "all"]);
        let edit = edit.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        waiting(&t);
        let (mut typed, mut sent) = (false, false);
        let (code, out) = on_pty(&mut t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]), LIMIT, |out, prompt| {
            if !sent && String::from_utf8_lossy(out).contains("waiting for another edit to finish...") {
                sent = true;
                return Some(vec![3]);
            }
            (prompt && !typed).then(|| {
                typed = true;
                PREFAB.as_bytes().to_vec()
            })
        });
        let out = scrubbed(&out, &[PREFAB.as_bytes()]);
        std::fs::remove_file(t.gate().join("block")).unwrap();
        std::fs::write(t.gate().join("go"), "").unwrap();
        let e = edit.wait_with_output().unwrap();
        assert!(e.status.success(), "the bash edit: {}", String::from_utf8_lossy(&e.stderr));
        assert_eq!(code, 1, "{}", last_lines(&out));
        for want in ["stopped by a signal while waiting; nothing changed", "the locked key stays at"] {
            assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
        }
        assert!(!t.dir().join("recovery.pub").exists());
        assert!(!opens_with(&t.file("all.env.age"), &text));
        assert!(std::fs::read(&file).unwrap() == bytes);
    }
}

/// T7: `recovery test` on a recovery file that stock `age -p` locked (its own work factor,
/// 18 today), with each stock age there is: the file format is age's, not ours alone.
#[test]
fn recovery_test_opens_a_file_stock_age_locked() {
    if no_stock_age("recovery_test_opens_a_file_stock_age_locked") {
        return;
    }
    let t = T::new("stock-p");
    let (text, rk) = new_key();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &rk], "ALPHA=alpha-value-1\n")).unwrap();
    let key_file = t.s.root.join("key-for-age.txt");
    std::fs::write(&key_file, &text).unwrap();
    for (i, age) in stock_ages().iter().enumerate() {
        let v = Command::new(age).arg("--version").output().unwrap();
        let v = String::from_utf8_lossy(&v.stdout).trim().to_string();
        let locked = t.s.root.join(format!("stock-{i}.age"));
        let mut c = Command::new(age);
        c.arg("-p").arg("-o").arg(&locked).arg(&key_file).env_clear().env("PATH", "/usr/bin:/bin");
        // age -p asks twice (the passphrase, then again to confirm): the same answer each time.
        let (code, _) = on_pty(&mut c, LIMIT, |_, prompt| prompt.then(|| OWN.as_bytes().to_vec()));
        assert_eq!(code, 0, "stock age {v} -p");
        let (code, out) = t.typed(&["recovery", "test", locked.to_str().unwrap()], &[OWN]);
        assert_eq!(code, 0, "{}", last_lines(&out));
        for want in ["recovery.pub: records this key", "recipients/all.txt: holds this key", "all 1 store file(s) open with this key and passphrase"] {
            assert!(out.contains(want), "stock age {v}: wanted {want:?} in: {}", last_lines(&out));
        }
        println!("recovery test opened a file locked by stock age {v}");
    }
}

/// `recovery test` on a file that opens everything, and its other results: a wrong
/// passphrase, a 0.x file, a file that is not a recovery file.
#[test]
fn recovery_test_names_each_result() {
    let t = T::new("test");
    let (text, rk) = new_key();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &rk], "ALPHA=alpha-value-1\n")).unwrap();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 0, "{}", last_lines(&out));
    for want in ["recovery.pub: records this key", "recipients/all.txt: holds this key", "all 1 store file(s) open with this key and passphrase"] {
        assert!(out.contains(want), "wanted {want:?} in: {}", last_lines(&out));
    }
    prefab(&file, &text, PREFAB);
    let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &["wrong-try-1"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("could not unlock it: wrong passphrase"), "{out}");

    let classic = t.s.root.join("old.age");
    prefab(&classic, &classic_key(), PREFAB);
    let (code, out) = t.typed(&["recovery", "test", classic.to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("a recovery file of fastsecrets 0.x") && out.contains("make a new one: fastsecrets recovery init"), "{out}");

    let (code, out) = t.typed(&["recovery", "test", t.file("all.env.age").to_str().unwrap()], &[PREFAB]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("not a recovery file this tool unlocks"), "{out}");
    let log = std::fs::read_to_string(t.s.state().join("access.log")).unwrap();
    assert!(log.lines().any(|l| l.contains("\trecovery-test\t")), "no access log line");
}

/// A folder of the store that is there and cannot be listed is never taken for an empty
/// one: `recovery test` names it and exits 1 (store/ and recipients/ in turn), and `init`
/// stops in step 1, before any prompt, and makes nothing. Each folder's mode is put back
/// before any assertion (by the guard, on a panic too), so the sandbox can be removed.
/// Root lists a folder at mode 000 anyway: then there is nothing to check.
#[test]
fn a_folder_that_cannot_be_listed_is_a_miss() {
    struct Locked(PathBuf);
    impl Drop for Locked {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    let lock = |p: PathBuf| {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
        let guard = Locked(p);
        if std::fs::read_dir(&guard.0).is_ok() {
            println!("!!! a_folder_that_cannot_be_listed_is_a_miss: {} lists at mode 000 (root?): not checked", guard.0.display());
            return None;
        }
        Some(guard)
    };

    let t = T::new("unlisted");
    let (text, rk) = new_key();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &rk], "ALPHA=alpha-value-1\n")).unwrap();
    let file = t.s.root.join("rk.age");
    prefab(&file, &text, PREFAB);
    for (dir, want) in [("store", "  store/: cannot be listed (permission denied)"), ("recipients", "  recipients/: cannot be listed (permission denied)")] {
        let Some(guard) = lock(t.dir().join(dir)) else { continue };
        let (code, out) = t.typed(&["recovery", "test", file.to_str().unwrap()], &[PREFAB]);
        drop(guard);
        assert_eq!(code, 1, "{dir}: {}", last_lines(&out));
        assert!(out.contains(want), "{dir}: wanted {want:?} in: {}", last_lines(&out));
        assert!(!out.contains("no store files yet") && !out.contains("open with this key and passphrase"), "{dir}: {}", last_lines(&out));
    }

    let t = T::new("unlisted-init");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    let file = t.s.root.join("rk.age");
    let Some(guard) = lock(t.dir().join("store")) else { return };
    // Ctrl-C at any prompt, so a run that wrongly gets that far ends at once; with
    // --own-passphrase no passphrase is ever shown.
    let mut c = t.cmd(&["recovery", "init", "--own-passphrase", "--out", file.to_str().unwrap()]);
    let (code, out) = on_pty(&mut c, LIMIT, |_, prompt| prompt.then(|| vec![3]));
    drop(guard);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("cannot look at") && out.contains("permission denied; nothing was made"), "{out}");
    assert!(!out.contains("passphrase"), "{out}");
    assert!(!file.exists() && !t.dir().join("recovery.pub").exists());
}

/// Stops before anything is enrolled: an empty or mismatched own passphrase; an `--out`
/// inside the store or at a link; Ctrl-C at the prompt, which on a fresh run removes the
/// file the run made and on a repeated run leaves it as it was.
#[test]
fn refusals_and_ctrl_c_enroll_nothing() {
    let t = T::new("stops");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    let file = t.s.root.join("rk.age");
    let out_arg = file.to_str().unwrap();
    for (answers, want) in [
        (&[""][..], "an empty passphrase is refused; nothing was made"),
        (&[OWN, "something else"], "the two did not match; nothing was made"),
    ] {
        let (code, out) = t.typed(&["recovery", "init", "--own-passphrase", "--out", out_arg], answers);
        assert_eq!(code, 1, "{out}");
        assert!(out.contains(want), "{out}");
        assert!(!file.exists());
    }
    let inside = t.dir().join("rk.age");
    let (code, out) = t.typed(&["recovery", "init", "--out", inside.to_str().unwrap()], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("is inside the store") && out.contains("choose an --out path outside it"), "{out}");
    let link = t.s.root.join("link.age");
    std::os::unix::fs::symlink(t.s.root.join("elsewhere.age"), &link).unwrap();
    let (code, out) = t.typed(&["recovery", "init", "--out", link.to_str().unwrap()], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("is there and is not a regular file"), "{out}");
    assert!(!inside.exists() && !t.s.root.join("elsewhere.age").exists());

    // Ctrl-C (the terminal's interrupt character) at the prompt.
    let ctrl_c = |t: &T, args: &[&str], before: &[&str]| {
        let mut next = before.iter();
        let (code, out) = on_pty(&mut t.cmd(args), LIMIT, |_, prompt| {
            prompt.then(|| next.next().map(|a| a.as_bytes().to_vec()).unwrap_or_else(|| vec![3]))
        });
        (code, scrubbed(&out, &[OWN.as_bytes(), PREFAB.as_bytes()]))
    };
    let (text, _) = new_key();
    prefab(&file, &text, PREFAB);
    let bytes = std::fs::read(&file).unwrap();
    let (code, out) = ctrl_c(&t, &["recovery", "init", "--out", out_arg], &[]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("stopped by a signal") && out.contains("was left as it is and nothing was enrolled"), "{out}");
    assert!(std::fs::read(&file).unwrap() == bytes);
    std::fs::remove_file(&file).unwrap();
    let (code, out) = ctrl_c(&t, &["recovery", "init", "--own-passphrase", "--out", out_arg], &[OWN, OWN]);
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(out.contains("stopped by a signal. The file was removed and nothing was enrolled."), "{}", last_lines(&out));
    assert!(!file.exists(), "the file is still there");
    assert!(!t.dir().join("recovery.pub").exists());
}

/// Usage errors are exit 2, and nothing runs without a terminal.
#[test]
fn usage_errors_and_no_terminal() {
    let t = T::new("usage");
    let run = |args: &[&str]| {
        let o = t.cmd(args).stdin(Stdio::null()).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned(), String::from_utf8_lossy(&o.stderr).into_owned())
    };
    let (code, out, _) = run(&["recovery"]);
    assert_eq!(code, 2);
    assert!(out.starts_with("usage: fastsecrets recovery init [--out FILE] [--own-passphrase]"), "{out}");
    for (args, want) in [
        (&["recovery", "bogus"][..], "fastsecrets recovery: no such command: bogus"),
        (&["recovery", "init", "--bogus"], "fastsecrets recovery: unknown option: --bogus"),
        (&["recovery", "init", "--out"], "fastsecrets recovery: --out needs a path"),
        (&["recovery", "test", "a", "b"], "fastsecrets recovery: expected one FILE, got extra: b"),
    ] {
        let (code, _, err) = run(args);
        assert_eq!(code, 2, "{args:?}: {err}");
        assert!(err.starts_with(want), "{args:?}: {err}");
    }
    let file = t.s.root.join("rk.age");
    let (code, _, err) = run(&["recovery", "init", "--out", file.to_str().unwrap()]);
    assert_eq!((code, err.as_str()), (1, "fastsecrets recovery: needs a terminal: you type the passphrase yourself\n"));
    assert!(!file.exists());
    let (code, out) = t.typed(&["recovery", "init", file.to_str().unwrap()], &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("unexpected argument") && out.contains("(use --out FILE)"), "{out}");
    let (code, out) = t.typed(&["recovery", "test"], &[]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("which file?"), "{out}");
    let mut c = t.cmd(&["recovery", "init", "--out", file.to_str().unwrap()]);
    c.env("FASTSECRETS_AGENT", "1");
    let (code, out) = on_pty(&mut c, LIMIT, |_, _| None);
    assert_eq!(code, 1);
    assert!(String::from_utf8_lossy(&out).contains("refused in an AI agent's shell"));
    assert!(!file.exists());
}

// ---- W5 D5: a write adds the recovery key that recovery.pub records ------------------

/// `fastsecrets ARGS...` with `input` on standard input and TMPDIR in the sandbox (see
/// `no_temp_left`): the exit code, standard output and standard error.
fn piped(t: &T, args: &[&str], input: &str) -> (i32, String, String) {
    piped_with(t, t.cmd(args), input)
}

/// `piped` for a command the caller made (`t.cmd` with more set on it).
fn piped_with(t: &T, mut c: Command, input: &str) -> (i32, String, String) {
    let tmp = t.s.root.join("tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    c.env("TMPDIR", &tmp).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    let o = child.wait_with_output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code().unwrap_or(-1), text(&o.stdout), text(&o.stderr))
}

/// Nothing a command made in its temp folder is left there.
fn no_temp_left(t: &T) {
    let left: Vec<String> =
        std::fs::read_dir(t.s.root.join("tmp")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(left.is_empty(), "left in the temp folder: {left:?}");
}

/// The store's files as they are: name and bytes, to compare before and after.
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

/// This machine's key file text.
fn my_key(t: &T) -> String {
    std::fs::read_to_string(t.s.key()).unwrap()
}

/// With a recovery key recorded (recovery.pub holds it, and so does the list of `all`), `set`
/// into a new scope whose list lacks the key adds it by itself and says so; the file opens
/// with the recovery key and with this machine's, and the change is pushed.
#[test]
fn set_into_a_new_scope_adds_the_recorded_key() {
    let t = T::new("d5-new");
    let (rk_text, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n{COMMENT}\n{rk}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &rk], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.list("ops"), format!("# me\n{}\n", t.me)).unwrap();
    t.publish();
    let (code, out, err) = piped(&t, &["set", "OPS_TOKEN", "--scope", "ops"], "ops-value-1");
    assert_eq!(code, 0, "{err}");
    assert!(out.is_empty(), "set wrote to standard output");
    assert!(err.contains("fastsecrets edit: the recovery key recorded in recovery.pub was added to recipients/ops.txt"), "{err}");
    for (who, key) in [("the recovery key", &rk_text), ("this machine", &my_key(&t))] {
        assert!(opens_with(&t.file("ops.env.age"), key), "ops.env.age does not open with {who}");
    }
    assert!(std::fs::read_to_string(t.list("ops")).unwrap().lines().any(|l| l == rk), "the key is not in recipients/ops.txt");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    no_temp_left(&t);
}

/// `edit --reencrypt` on a scope whose list lacks the recorded key adds it, and both of the
/// scope's files open with it.
#[test]
fn reencrypt_adds_the_recorded_key_to_both_files() {
    let t = T::new("d5-reenc");
    let (rk_text, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.file("all.logins.age"), encrypt_to(&[&t.me], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n")).unwrap();
    t.publish();
    let (code, _, err) = piped(&t, &["edit", "--reencrypt", "all"], "");
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("the recovery key recorded in recovery.pub was added to recipients/all.txt"), "{err}");
    for f in ["all.env.age", "all.logins.age"] {
        assert!(opens_with(&t.file(f), &rk_text), "{f} does not open with the recovery key");
        assert!(opens_with(&t.file(f), &my_key(&t)), "{f} does not open with this machine's key");
    }
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    no_temp_left(&t);
}

/// A recovery.pub that does not hold one post-quantum file-key recipient stops `set` before
/// anything is written: exit 1, its line, the store, the lists and git as they were.
#[test]
fn a_damaged_recovery_pub_stops_set() {
    let t = T::new("d5-damaged");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), "not a recipient\n").unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let (before, files) = (t.state(), store_files(&t));
    let (code, out, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("recovery.pub is refused ("), "{err}");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// A push the origin refuses, after `set` added the recorded key: the list, the store file
/// and git are as they were.
#[test]
fn a_failed_push_after_an_add_leaves_the_list() {
    let t = T::new("d5-push");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    exec_file(&t.s.root.join("origin.git/hooks/pre-receive"), "#!/bin/sh\necho 'test hook: refused' >&2\nexit 1\n");
    let (before, files) = (t.state(), store_files(&t));
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("was added to recipients/all.txt") && err.contains("could not publish the change"), "{err}");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// A list edited by hand to take a machine off, then `edit --reencrypt` that adds the
/// recorded key and cannot push: the hand edit is kept. The retry, with the push let
/// through, does not bring the machine back: neither file opens with its key.
#[test]
fn a_hand_edit_survives_a_failed_push_and_the_retry() {
    let t = T::new("d5-hand");
    let (rk_text, rk) = new_key();
    let (other_text, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.file("all.logins.age"), encrypt_to(&[&t.me, &other], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n")).unwrap();
    t.publish();
    let hand = format!("# me\n{}\n", t.me);
    std::fs::write(t.list("all"), &hand).unwrap();
    let hook = t.s.root.join("origin.git/hooks/pre-receive");
    exec_file(&hook, "#!/bin/sh\necho 'test hook: refused' >&2\nexit 1\n");
    let (code, _, err) = piped(&t, &["edit", "--reencrypt", "all"], "");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("was added to recipients/all.txt"), "{err}");
    assert_eq!(std::fs::read_to_string(t.list("all")).unwrap(), hand, "the hand edit was not kept");
    std::fs::remove_file(&hook).unwrap();
    let (code, _, err) = piped(&t, &["edit", "--reencrypt", "all"], "");
    assert_eq!(code, 0, "{err}");
    let list = std::fs::read_to_string(t.list("all")).unwrap();
    assert!(!list.contains(&other), "the retry put the machine back in the list");
    assert!(list.lines().any(|l| l == rk), "the retry did not add the recovery key");
    for f in ["all.env.age", "all.logins.age"] {
        assert!(!opens_with(&t.file(f), &other_text), "{f} still opens with the machine taken off");
        assert!(opens_with(&t.file(f), &rk_text), "{f} does not open with the recovery key");
    }
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    no_temp_left(&t);
}

/// The race of D5: another machine records a recovery key while `set` runs, and it arrives
/// in the pull before the push. The write does not hold it, so the run stops with exit 1
/// and its line, and leaves nothing behind: the pulled commit is all that is new here or
/// at the origin, the list and the store file are as they were, no temp file is left. The
/// retry includes the key.
#[test]
fn a_recovery_key_recorded_during_the_write_stops_it() {
    let t = T::new("d5-race");
    let (rk_text, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let (git, gate, origin) = (real_git(), t.gate(), t.s.root.join("origin.git"));
    let (git, gate, origin) = (git.display(), gate.display(), origin.display());
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{store}' log -1 --format=%s)\" in\n  'fastsecrets edit: update '*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             '{git}' clone -q '{origin}' '{other}' || exit 1\n\
             printf '%s\\n' '{rk}' >'{other}/recovery.pub' || exit 1\n\
             '{git}' -C '{other}' add -A || exit 1\n\
             '{git}' -C '{other}' commit -q -m 'another machine records a recovery key' || exit 1\n\
             '{git}' -C '{other}' push -q origin main\n",
            store = t.dir().display(),
            other = t.s.root.join("other").display(),
        ),
    );
    let (list, files) = (std::fs::read(t.list("all")).unwrap(), store_files(&t));
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("fastsecrets edit: a recovery key was recorded while this edit ran; run it again to include it"), "{err}");
    assert!(t.gate().join("moved").exists(), "the other machine did not push");
    assert_eq!(t.git(&["log", "-1", "--format=%s"]), "another machine records a recovery key");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert!(std::fs::read(t.list("all")).unwrap() == list, "the list changed");
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 0, "the retry: {err}");
    assert!(opens_with(&t.file("all.env.age"), &rk_text), "the retry did not include the recovery key");
    no_temp_left(&t);
}

// ---- W5 fix round 1 -----------------------------------------------------------------

/// The list is read when the editor closes: a machine taken off recipients/all.txt by hand
/// while the editor is open is off the list the file is encrypted to, and off the list
/// installed with the recorded key.
#[test]
fn a_list_changed_while_the_editor_is_open_is_the_one_used() {
    let t = T::new("fix-editor");
    let (rk_text, rk) = new_key();
    let (other_text, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let hand = t.s.root.join("hand.txt");
    std::fs::write(&hand, format!("# me\n{}\n", t.me)).unwrap();
    let ed = t.s.root.join("ed-hand");
    exec_file(
        &ed,
        &format!("#!/bin/sh\ncp '{}' '{}' || exit 1\nprintf 'EDITED=by-editor\\n' >>\"$1\"\n", hand.display(), t.list("all").display()),
    );
    let (code, out) = on_pty(t.cmd(&["edit", "all"]).env("EDITOR", &ed), LIMIT, |_, _| None);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 0, "{}", last_lines(&out));
    let list = std::fs::read_to_string(t.list("all")).unwrap();
    assert!(!list.contains(&other), "the installed list holds the machine taken off");
    assert!(list.lines().any(|l| l == rk), "the installed list lacks the recovery key");
    assert!(!opens_with(&t.file("all.env.age"), &other_text), "the file opens with the machine taken off");
    for (who, key) in [("the recovery key", &rk_text), ("this machine", &my_key(&t))] {
        assert!(opens_with(&t.file("all.env.age"), key), "the file does not open with {who}");
    }
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
}

/// Another machine adds the recorded key to the same list, with the same bytes, while `set`
/// runs; the pull merges cleanly and the push is refused. The undo lands on that machine's
/// commit and keeps the list as that commit holds it: nothing is left to commit.
#[test]
fn an_undo_keeps_a_list_another_machine_pushed() {
    let t = T::new("fix-same-list");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let then = format!(
        "'{git}' clone -q '{origin}' '{other}' || exit 1\n\
         FASTSECRETS_DIR='{other}' '{bin}' _add_recovery '{other}/recipients/all.txt' >/dev/null || exit 1\n\
         '{git}' -C '{other}' commit -q -am 'another machine adds the recovery key' || exit 1\n\
         '{git}' -C '{other}' push -q origin main",
        git = real_git().display(),
        origin = t.s.root.join("origin.git").display(),
        other = t.s.root.join("other").display(),
        bin = t.s.root.join("prefix/bin/fastsecrets").display(),
    );
    undo_hooks(&t, "fastsecrets edit: update ", &then, "fastsecrets edit: update ");
    let files = store_files(&t);
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(t.gate().join("moved").exists(), "the other machine did not push: {err}");
    assert!(err.contains("could not publish the change"), "{err}");
    assert!(err.contains("recipients/all.txt changed after this run added the recovery key to it; it was left as it is"), "{err}");
    assert_eq!(t.git(&["log", "-1", "--format=%s"]), "another machine adds the recovery key");
    let head = t.git(&["show", "HEAD:recipients/all.txt"]);
    assert!(head.lines().any(|l| l == rk), "HEAD's list lacks the recovery key");
    assert_eq!(std::fs::read_to_string(t.list("all")).unwrap().trim_end(), head, "the list in the working tree is not HEAD's");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// The hint to re-encrypt the scope's other file comes once the change is published: a run
/// whose push is refused and undone does not give it, the retry that pushes does.
#[test]
fn the_reencrypt_hint_comes_after_the_push() {
    let t = T::new("fix-hint");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.file("all.logins.age"), encrypt_to(&[&t.me], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n")).unwrap();
    t.publish();
    let hook = t.s.root.join("origin.git/hooks/pre-receive");
    exec_file(&hook, "#!/bin/sh\necho 'test hook: refused' >&2\nexit 1\n");
    let hint = "store/all.logins.age does not have it yet; run: fastsecrets edit --reencrypt --logins all";
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("could not publish the change"), "{err}");
    assert!(!err.contains(hint), "a run that was undone gave the hint: {err}");
    std::fs::remove_file(&hook).unwrap();
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 0, "{err}");
    let (pushed, at) = (err.find("pushed. On other machines"), err.find(hint));
    assert!(matches!((pushed, at), (Some(p), Some(h)) if h > p), "the hint is not after the push: {err}");
    no_temp_left(&t);
}

// ---- W5 fix round 1, test gaps ------------------------------------------------------

/// At the first pull of a `fastsecrets edit: update` commit, another machine clones the
/// origin, runs the shell lines `lines` in its clone (`$o`), commits them and pushes. The
/// origin takes every push.
fn another_machine_during_the_write(t: &T, lines: &str) {
    let (git, gate, origin) = (real_git(), t.gate(), t.s.root.join("origin.git"));
    let (git, gate, origin) = (git.display(), gate.display(), origin.display());
    exec_file(
        &t.gate().join("on-pull"),
        &format!(
            "#!/bin/sh\n[ -e '{gate}/moved' ] && exit 0\n\
             case \"$('{git}' -C '{store}' log -1 --format=%s)\" in\n  'fastsecrets edit: update '*) ;;\n  *) exit 0 ;;\nesac\n\
             : >'{gate}/moved'\n\
             o='{other}'\n\
             '{git}' clone -q '{origin}' \"$o\" || exit 1\n\
             {lines}\n\
             '{git}' -C \"$o\" add -A || exit 1\n\
             '{git}' -C \"$o\" commit -q -m 'another machine' || exit 1\n\
             '{git}' -C \"$o\" push -q origin main\n",
            store = t.dir().display(),
            other = t.s.root.join("other").display(),
        ),
    );
}

/// What both shapes below leave: exit 1, the other machine's commit as HEAD and the origin's,
/// nothing to commit (so the list is the one that commit holds), the store files as they
/// were, no temp file.
fn only_the_other_machine_is_new(t: &T, code: i32, err: &str, files: &[(String, Vec<u8>)]) {
    assert_eq!(code, 1, "{err}");
    assert!(t.gate().join("moved").exists(), "the other machine did not push: {err}");
    assert_eq!(t.git(&["log", "-1", "--format=%s"]), "another machine");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert!(store_files(t) == files, "a store file changed");
    no_temp_left(t);
}

/// The race of D5 with the list as well: the other machine records a recovery key and adds
/// it to recipients/all.txt. The list as it is now holds the key; the list the file was
/// written to does not, so the run stops.
#[test]
fn a_recovery_key_added_to_the_list_during_the_write_stops_it() {
    let t = T::new("gap-race-list");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    another_machine_during_the_write(
        &t,
        &format!("printf '%s\\n' '{rk}' >\"$o/recovery.pub\" || exit 1\nprintf '%s\\n%s\\n' '{COMMENT}' '{rk}' >>\"$o/recipients/all.txt\" || exit 1"),
    );
    let files = store_files(&t);
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert!(err.contains("fastsecrets edit: a recovery key was recorded while this edit ran; run it again to include it"), "{err}");
    only_the_other_machine_is_new(&t, code, &err, &files);
    assert!(std::fs::read_to_string(t.list("all")).unwrap().lines().any(|l| l == rk), "the pulled list lost the key");
}

/// The race of D5 with a recovery.pub that does not read: the run stops on it with its line.
#[test]
fn a_damaged_recovery_pub_pulled_during_the_write_stops_it() {
    let t = T::new("gap-race-damaged");
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    another_machine_during_the_write(&t, "printf 'not a recipient\\n' >\"$o/recovery.pub\" || exit 1");
    let files = store_files(&t);
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert!(err.contains("recovery.pub is refused ("), "{err}");
    only_the_other_machine_is_new(&t, code, &err, &files);
}

/// The second line of D5 names the scope's other file and the command that adds the key to
/// it, once the change is pushed: after `set` into a scope that has a logins file, and after
/// `login set` into a scope that has only an env file.
#[test]
fn the_second_line_names_the_other_file() {
    let t = T::new("gap-second-line");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.list("ops"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.file("all.logins.age"), encrypt_to(&[&t.me], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n")).unwrap();
    std::fs::write(t.file("ops.env.age"), encrypt_to(&[&t.me], "OPS=ops-value-1\n")).unwrap();
    t.publish();
    for (args, input, line) in [
        (
            &["set", "NEW_NAME", "--scope", "all"][..],
            "new-value-1",
            "fastsecrets edit: store/all.logins.age does not have it yet; run: fastsecrets edit --reencrypt --logins all",
        ),
        (
            &["login", "set", "new.example", "--scope", "ops"][..],
            "pw-value-2",
            "fastsecrets edit: store/ops.env.age does not have it yet; run: fastsecrets edit --reencrypt ops",
        ),
    ] {
        let (code, _, err) = piped(&t, args, input);
        assert_eq!(code, 0, "{args:?}: {err}");
        assert_eq!(err.lines().filter(|l| *l == line).count(), 1, "{args:?}: wanted the line {line:?} once in: {err}");
    }
    no_temp_left(&t);
}

/// The undo puts the list back only while it holds exactly what this run installed: here
/// the list is changed by hand (by the origin's hook, as the push is refused), and the undo
/// keeps that change and says so.
#[test]
fn an_undo_keeps_a_list_changed_after_the_add() {
    let t = T::new("gap-undo-hand");
    let (_, rk) = new_key();
    let (_, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let hand = format!("# me\n{}\n# by hand\n{other}\n", t.me);
    let hand_file = t.s.root.join("hand.txt");
    std::fs::write(&hand_file, &hand).unwrap();
    exec_file(
        &t.s.root.join("origin.git/hooks/pre-receive"),
        &format!("#!/bin/sh\ncp '{}' '{}'\necho 'test hook: refused' >&2\nexit 1\n", hand_file.display(), t.list("all").display()),
    );
    let (head, files) = (t.git(&["rev-parse", "HEAD"]), store_files(&t));
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(err.contains("could not publish the change"), "{err}");
    assert!(err.contains("recipients/all.txt changed after this run added the recovery key to it; it was left as it is"), "{err}");
    assert_eq!(std::fs::read_to_string(t.list("all")).unwrap(), hand, "the change by hand was not kept");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(t.git(&["status", "--porcelain"]), "M recipients/all.txt");
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// A list of 41 file keys reads, and one more key (the recorded recovery key) would take its
/// files over the header limit: `set` stops at the add with its line, before anything is
/// written, and says nothing of a race.
#[test]
fn a_list_the_recovery_key_would_take_over_the_limit_stops_set() {
    let t = T::new("gap-41");
    let (_, rk) = new_key();
    let mut keys = vec![t.me.clone()];
    keys.extend((0..40).map(|_| new_key().1));
    let list: String = keys.iter().enumerate().map(|(i, k)| format!("# machine {i}\n{k}\n")).collect();
    std::fs::write(t.list("all"), list).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    let to: Vec<&str> = keys.iter().map(String::as_str).collect();
    std::fs::write(t.file("all.env.age"), encrypt_to(&to, "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let (before, files) = (t.state(), store_files(&t));
    let (code, out, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(out.is_empty());
    assert!(
        err.lines().any(|l| l.starts_with("fastsecrets edit: cannot add the recovery key to ")
            && l.contains("/all.txt: its files would need up to ")
            && l.ends_with(" header bytes, over the limit of 65536; its list was put back")),
        "{err}"
    );
    assert!(!err.contains("was recorded while this edit ran"), "{err}");
    assert_eq!(t.state(), before);
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

// ---- W5 fix round 2 -----------------------------------------------------------------

/// A list of 41 file keys, which the recorded recovery key would take over the header limit,
/// stops `edit` before the editor starts, so nothing typed is lost: exit 1, its line, the
/// editor never started, the store and git as they were. A damaged recovery.pub stops it
/// there too (the list is read with it before the editor).
#[test]
fn a_list_the_recovery_key_would_take_over_the_limit_stops_edit_before_the_editor() {
    for damaged in [false, true] {
        let t = T::new(if damaged { "fix2-preflight-damaged" } else { "fix2-preflight-41" });
        let (_, rk) = new_key();
        let mut keys = vec![t.me.clone()];
        if !damaged {
            keys.extend((0..40).map(|_| new_key().1));
        }
        let list: String = keys.iter().enumerate().map(|(i, k)| format!("# machine {i}\n{k}\n")).collect();
        std::fs::write(t.list("all"), list).unwrap();
        let pubtext = if damaged { "not a recipient\n".to_string() } else { format!("{rk}\n") };
        std::fs::write(t.dir().join("recovery.pub"), pubtext).unwrap();
        let to: Vec<&str> = keys.iter().map(String::as_str).collect();
        std::fs::write(t.file("all.env.age"), encrypt_to(&to, "ALPHA=alpha-value-1\n")).unwrap();
        t.publish();
        let started = t.s.root.join("editor-started");
        let ed = t.s.root.join("ed-mark");
        exec_file(&ed, &format!("#!/bin/sh\n: >'{}'\nprintf 'EDITED=by-editor\\n' >>\"$1\"\n", started.display()));
        let (before, files) = (t.state(), store_files(&t));
        let (code, out) = on_pty(t.cmd(&["edit", "all"]).env("EDITOR", &ed), LIMIT, |_, _| None);
        let out = String::from_utf8_lossy(&out).into_owned();
        assert_eq!(code, 1, "damaged {damaged}: {}", last_lines(&out));
        let want = if damaged { "recovery.pub is refused (" } else { " header bytes, over the limit of 65536; its list was put back" };
        assert!(out.contains(want), "damaged {damaged}: {}", last_lines(&out));
        assert!(!started.exists(), "damaged {damaged}: the editor started");
        assert_eq!(t.state(), before, "damaged {damaged}");
        assert!(store_files(&t) == files, "damaged {damaged}: a store file changed");
    }
}

/// An uncommitted hand edit E to the list, and another machine pushes the same E, without
/// the recovery key, while `set` runs; the pull merges cleanly and the push is refused. The
/// undo lands on that machine's commit, whose list is the list from just before the run,
/// and puts that list back: nothing is left to commit, as the run says.
#[test]
fn an_undo_puts_back_a_list_another_machine_pushed_without_the_key() {
    let t = T::new("fix2-same-edit");
    let (_, rk) = new_key();
    let (_, x) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    // E, with the bytes adds_itself_at_the_top gives the other machine's list.
    let e = format!("# another machine\n{x}\n# me\n{}\n", t.me);
    std::fs::write(t.list("all"), &e).unwrap();
    undo_hooks(&t, "fastsecrets edit: update ", &adds_itself_at_the_top(&t, &x), "fastsecrets edit: update ");
    let files = store_files(&t);
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(t.gate().join("moved").exists(), "the other machine did not push: {err}");
    assert!(err.contains("could not publish the change"), "{err}");
    assert!(!err.contains("changed after this run added the recovery key"), "{err}");
    assert!(err.contains("the change was undone on this machine; nothing changed anywhere"), "{err}");
    assert_eq!(t.git(&["log", "-1", "--format=%s"]), "add a machine");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), t.origin_head());
    assert_eq!(std::fs::read_to_string(t.list("all")).unwrap(), e, "the list is not the one from before the run");
    assert_eq!(t.git(&["status", "--porcelain"]), "");
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// This machine's key taken off the list while the editor is open: the write stops on the
/// check that the list it writes to holds this machine's key, before the round trip.
#[test]
fn this_machine_taken_off_in_the_editor_stops_the_write() {
    let t = T::new("fix2-me-off");
    let (_, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let hand = t.s.root.join("hand.txt");
    std::fs::write(&hand, format!("# server\n{other}\n")).unwrap();
    let ed = t.s.root.join("ed-hand");
    exec_file(
        &ed,
        &format!("#!/bin/sh\ncp '{}' '{}' || exit 1\nprintf 'EDITED=by-editor\\n' >>\"$1\"\n", hand.display(), t.list("all").display()),
    );
    let (head, files) = (t.git(&["rev-parse", "HEAD"]), store_files(&t));
    let (code, out) = on_pty(t.cmd(&["edit", "all"]).env("EDITOR", &ed), LIMIT, |_, _| None);
    let out = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(code, 1, "{}", last_lines(&out));
    assert!(
        out.contains("fastsecrets edit: this machine's key is not in ")
            && out.contains("/recipients/all.txt; it could not decrypt what it writes"),
        "{}",
        last_lines(&out)
    );
    assert!(!out.contains("NOT writing"), "{}", last_lines(&out));
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(t.origin_head(), head);
    assert!(store_files(&t) == files, "a store file changed");
}

/// An agent's `set` while another machine is taken off the list, after the agent guard ran
/// (by a stand-in for `_fastsecrets-apply`, which takes the machine off and then runs the
/// real one where an editor would run): the write stops with the guard's line, and the file
/// still opens with that machine.
#[test]
fn a_machine_taken_off_during_an_agents_set_stops_it() {
    let t = T::new("fix2-agent");
    let (other_text, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let hand = t.s.root.join("hand.txt");
    std::fs::write(&hand, format!("# me\n{}\n", t.me)).unwrap();
    let lib = t.s.root.join("prefix/libexec/fastsecrets").join(env!("CARGO_PKG_VERSION"));
    let real = t.s.root.join("apply-real");
    std::fs::copy(lib.join("_fastsecrets-apply"), &real).unwrap();
    exec_file(
        &lib.join("_fastsecrets-apply"),
        &format!("#!/bin/sh\ncp '{}' '{}' || exit 1\nexec '{}' \"$@\"\n", hand.display(), t.list("all").display(), real.display()),
    );
    let (head, files) = (t.git(&["rev-parse", "HEAD"]), store_files(&t));
    let mut c = t.cmd(&["set", "NEW_NAME", "--scope", "all"]);
    c.env("FASTSECRETS_AGENT", "1");
    let (code, out, err) = piped_with(&t, c, "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(out.is_empty());
    assert!(
        err.contains(
            "fastsecrets set: refused in an AI agent's shell; a machine was removed from recipients/all.txt and this write would cut it off; ask the person to run 'fastsecrets edit --reencrypt all' in their own terminal"
        ),
        "{err}"
    );
    assert!(opens_with(&t.file("all.env.age"), &other_text), "the file no longer opens with the machine taken off");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}

/// A checkout that is not where the run left it stops at COMMITTED LOCALLY. This run's
/// commit stays, with the recovery key added to the list, so the hint to re-encrypt the
/// scope's other file comes right after the two COMMITTED LOCALLY lines.
#[test]
fn the_reencrypt_hint_comes_with_committed_locally() {
    let t = T::new("fix2-local-hint");
    let (_, rk) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me], "ALPHA=alpha-value-1\n")).unwrap();
    std::fs::write(t.file("all.logins.age"), encrypt_to(&[&t.me], "site.example\tu\tpw-value-1\thttps://site.example\tnote\n")).unwrap();
    t.publish();
    let own = format!("'{}' -C '{}' commit -q --allow-empty -m 'a commit of its own'", real_git().display(), t.dir().display());
    undo_hooks(&t, "fastsecrets edit: update ", &own, "a commit of its own");
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    let lines: Vec<&str> = err.lines().collect();
    let at = lines.iter().position(|l| l.starts_with("fastsecrets edit: COMMITTED LOCALLY BUT NOT PUSHED")).unwrap_or_else(|| panic!("{err}"));
    assert!(matches!(lines.get(at + 1), Some(l) if l.starts_with("fastsecrets edit: look at it before anything else: ")), "{err}");
    assert_eq!(
        lines.get(at + 2).copied(),
        Some("fastsecrets edit: store/all.logins.age does not have it yet; run: fastsecrets edit --reencrypt --logins all"),
        "{err}"
    );
    assert_eq!(t.git(&["log", "-1", "--format=%s"]), "a commit of its own");
    assert!(std::fs::read_to_string(t.list("all")).unwrap().lines().any(|l| l == rk), "the list lost the key the kept commit holds");
}

/// The list changed after the list for the write was made and before the install (by a
/// stand-in for cmp, which the round-trip check runs in that window): the run stops before
/// anything is installed and keeps the change. Without the check the install wrote the
/// list made earlier over it.
#[test]
fn a_list_changed_during_the_write_stops_it() {
    let t = T::new("fix2-window");
    let (_, rk) = new_key();
    let (_, other) = new_key();
    std::fs::write(t.list("all"), format!("# me\n{}\n# server\n{other}\n", t.me)).unwrap();
    std::fs::write(t.dir().join("recovery.pub"), format!("{rk}\n")).unwrap();
    std::fs::write(t.file("all.env.age"), encrypt_to(&[&t.me, &other], "ALPHA=alpha-value-1\n")).unwrap();
    t.publish();
    let hand = format!("# me\n{}\n", t.me);
    let hand_file = t.s.root.join("hand.txt");
    std::fs::write(&hand_file, &hand).unwrap();
    let mark = t.gate().join("cmp-ran");
    exec_file(
        &t.s.root.join("stubs/cmp"),
        &format!(
            "#!/bin/sh\nif [ \"$1 $2\" = '-s -' ] && [ ! -e '{mark}' ]; then\n  : >'{mark}'\n  cp '{hand}' '{list}' || exit 2\nfi\nexec /usr/bin/cmp \"$@\"\n",
            mark = mark.display(),
            hand = hand_file.display(),
            list = t.list("all").display(),
        ),
    );
    let (head, files) = (t.git(&["rev-parse", "HEAD"]), store_files(&t));
    let (code, _, err) = piped(&t, &["set", "NEW_NAME", "--scope", "all"], "new-value-1");
    assert_eq!(code, 1, "{err}");
    assert!(mark.exists(), "the stand-in for cmp did not run: {err}");
    assert!(err.contains("fastsecrets edit: recipients/all.txt changed during this run; nothing was written; run it again"), "{err}");
    assert!(!err.contains("was added to recipients/all.txt"), "{err}");
    assert_eq!(std::fs::read_to_string(t.list("all")).unwrap(), hand, "the change to the list was not kept");
    assert!(!t.dir().join("recipients/all.txt.new").exists(), "a .new list was left");
    assert_eq!(t.git(&["rev-parse", "HEAD"]), head);
    assert_eq!(t.origin_head(), head);
    assert_eq!(t.git(&["status", "--porcelain"]), "M recipients/all.txt");
    assert!(store_files(&t) == files, "a store file changed");
    no_temp_left(&t);
}
