//! `fastsecrets key` and `fastsecrets key new --file` (plan 5.2, D13, T15), answered by the
//! binary, in a sandbox. Every `key new` here passes `--file`, so no chip helper is ever
//! asked (the chip question has its own tests, with decoy and test-keys helpers in a temp
//! prefix). Git is the one found on the sandbox's PATH, with no system or global settings.
//!
//! No key text is ever compared with `assert_eq!` or printed: each run is checked for the
//! key prefix in its output instead.

mod common;
use common::{code, Sandbox};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn key(s: &Sandbox, key: &Path, args: &[&str]) -> Command {
    let mut c = s.cmd();
    c.arg("key").args(args).env("FASTSECRETS_KEY", key).env("GIT_CONFIG_NOSYSTEM", "1");
    c
}

fn out(c: &mut Command) -> Output {
    let o = c.stdin(Stdio::null()).output().unwrap();
    for b in [&o.stdout, &o.stderr] {
        assert!(!String::from_utf8_lossy(b).contains("SECRET-KEY"), "key text in the output");
    }
    o
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

fn mkdir_mode(p: &Path, m: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// The recipient a key file reads as, through the reader's own parser.
fn recipient_of(p: &Path) -> String {
    fastsecrets::keyfile::parse(&std::fs::read(p).unwrap()).unwrap().recipient().to_string()
}

/// A refusal of `key new`: exit 1, nothing on standard output, every line named for the
/// command, the wanted text, and no file at the path.
fn refused(o: &Output, want: &str, path: &Path) {
    let e = err(o);
    assert_eq!((code(o), o.stdout.len()), (1, 0), "{e}");
    assert!(e.lines().all(|l| l.starts_with("fastsecrets key new: ")), "{e}");
    assert!(e.contains(want), "wanted {want:?} in: {e}");
    assert!(std::fs::symlink_metadata(path).is_err(), "{} was written", path.display());
}

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?}");
}

/// T15 in part: `key` prints the recipient on standard output and the kind on standard
/// error; no key is exit 1 naming `key new`; a key the reader refuses is exit 1 with its
/// reason; usage errors are exit 2.
#[test]
fn key_shows_the_recipient_and_the_kind() {
    let s = Sandbox::new("key-show");
    let o = out(&mut key(&s, &s.key(), &[]));
    assert_eq!((code(&o), stdout(&o)), (0, format!("{}\n", s.recipient)), "{}", err(&o));
    assert_eq!(err(&o), format!("fastsecrets key: plain key file at {} (anything that can read it can decrypt)\n", s.key().display()));
    // `--file` without `new` shows, as 0.6.0 did.
    assert_eq!(stdout(&out(&mut key(&s, &s.key(), &["--file"]))), format!("{}\n", s.recipient));
    for missing in [s.root.join("none.txt"), s.root.clone()] {
        let o = out(&mut key(&s, &missing, &[]));
        assert_eq!((code(&o), o.stdout.len()), (1, 0));
        assert_eq!(err(&o), format!("fastsecrets key: no key at {}; create one with: fastsecrets key new\n", missing.display()));
    }
    let classic = s.root.join("classic.txt");
    std::fs::write(&classic, common::fixture("x25519-test.identity")).unwrap();
    let o = out(&mut key(&s, &classic, &[]));
    assert_eq!((code(&o), o.stdout.len(), err(&o).lines().count()), (1, 0, 1), "{}", err(&o));
    assert!(err(&o).contains("a classic key"), "{}", err(&o));
    for args in [&["nope"][..], &["new", "nope"], &["new", "--force"]] {
        let o = out(&mut key(&s, &s.root.join("u.txt"), args));
        assert_eq!(code(&o), 2, "{args:?}");
        assert!(err(&o).starts_with(&format!("fastsecrets key: unknown argument: {}\nusage: fastsecrets key", args[args.len() - 1])));
        assert!(!s.root.join("u.txt").exists());
    }
    for args in [&["-h"][..], &["--help"], &["new", "--help"]] {
        let o = out(&mut key(&s, &s.root.join("u.txt"), args));
        assert_eq!(code(&o), 0, "{args:?}");
        assert!(stdout(&o).starts_with("usage: fastsecrets key\n"), "{args:?}");
    }
    let o = out(s.cmd().args(["help", "key"]));
    assert!(code(&o) == 0 && stdout(&o).starts_with("usage: fastsecrets key\n"));
}

/// T15: `key new --file` makes a key file of mode 600, missing folders of mode 700, an
/// existing folder left as it is; the key it prints is the one `key` shows, the file's own
/// comment, and the one a read opens with. It is not refused in an agent's shell.
#[test]
fn key_new_file_makes_a_private_key_that_reads() {
    let s = Sandbox::new("key-new");
    let path = s.root.join("k/a/b/key.txt");
    let o = out(key(&s, &path, &["new", "--file"]).env("CLAUDECODE", "1"));
    let e = err(&o);
    assert_eq!(code(&o), 0, "{e}");
    let recipient = stdout(&o).trim_end().to_string();
    assert!(recipient.starts_with("age1pq1") && stdout(&o).lines().count() == 1, "{}", stdout(&o));
    assert_eq!((mode(&path), mode(&s.root.join("k")), mode(&s.root.join("k/a")), mode(&s.root.join("k/a/b"))), (0o600, 0o700, 0o700, 0o700));
    let lines: Vec<&str> = e.lines().collect();
    assert_eq!(lines[0], format!("fastsecrets key new: created a file key at {}", path.display()));
    assert!(e.contains("add this public key to\nfastsecrets key new: recipients/<scope>.txt and run: fastsecrets edit --reencrypt <scope>\n"), "{e}");
    assert_eq!(lines.len(), if cfg!(target_os = "macos") { 4 } else { 3 }, "{e}");
    assert_eq!(recipient_of(&path), recipient);
    let text = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
    assert!(text.lines().any(|l| l == format!("# public key: {recipient}")));
    assert_eq!(stdout(&out(&mut key(&s, &path, &[]))), format!("{recipient}\n"));
    // A read with the new key.
    let r: age::pq::Recipient = recipient.parse().unwrap();
    std::fs::write(s.store().join("all.env.age"), common::encrypt(&r, b"DEMO=dummy-key-new\n")).unwrap();
    let o = out(s.cmd().args(["get", "DEMO"]).env("FASTSECRETS_KEY", &path));
    assert_eq!((code(&o), stdout(&o)), (0, "dummy-key-new".to_string()), "{}", err(&o));
    // An existing folder that is not open to writes is used as it is.
    mkdir_mode(&s.root.join("kept"), 0o750);
    assert_eq!(code(&out(&mut key(&s, &s.root.join("kept/key.txt"), &["new", "--file"]))), 0);
    assert_eq!(mode(&s.root.join("kept")), 0o750);
    assert_eq!(mode(&s.root.join("kept/key.txt")), 0o600);
}

/// A file key says nothing of fast chip reads (they are for a chip key), with the off
/// marker or without it: the same lines on standard error, the public key alone on
/// standard output.
#[test]
fn key_new_file_says_nothing_of_the_chip_helper() {
    let s = Sandbox::new("key-new-helper");
    let mut seen = Vec::new();
    for (i, marker) in [false, true].into_iter().enumerate() {
        if marker {
            std::fs::create_dir_all(s.state()).unwrap();
            std::fs::write(s.state().join("chip-helper.off"), b"").unwrap();
        }
        let path = s.root.join(format!("k{i}/key.txt"));
        let o = out(&mut key(&s, &path, &["new", "--file"]));
        let e = err(&o);
        assert_eq!(code(&o), 0, "{e}");
        assert!(stdout(&o).starts_with("age1pq1") && stdout(&o).lines().count() == 1, "{}", stdout(&o));
        assert!(!e.contains("chip reads") && !e.contains("chip-helper"), "marker {marker}: {e}");
        seen.push(e.replace(&path.display().to_string(), "<path>"));
    }
    assert_eq!(seen[0], seen[1], "the off marker changed what key new --file says");
}

/// T15: a key is never replaced in place: a file, a folder, a link to a file and a link
/// that leads nowhere at the path are each refused, and left as they were.
#[test]
fn key_new_refuses_anything_already_there() {
    let s = Sandbox::new("key-there");
    let d = s.root.join("t");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("file"), "not a key").unwrap();
    std::fs::create_dir(d.join("folder")).unwrap();
    std::os::unix::fs::symlink(d.join("file"), d.join("link")).unwrap();
    std::os::unix::fs::symlink(d.join("nowhere"), d.join("dangling")).unwrap();
    for name in ["file", "folder", "link", "dangling"] {
        let p = d.join(name);
        let o = out(&mut key(&s, &p, &["new", "--file"]));
        let e = err(&o);
        assert_eq!((code(&o), o.stdout.len()), (1, 0), "{name}: {e}");
        assert_eq!(
            e,
            format!(
                "fastsecrets key new: something already exists at {}; a key is never replaced in place\n\
                 fastsecrets key new: to make a second one, point FASTSECRETS_KEY at a new path\n",
                p.display()
            ),
            "{name}"
        );
    }
    assert_eq!(std::fs::read(d.join("file")).unwrap(), b"not a key");
    assert!(!d.join("nowhere").exists());
    // The sandbox's own key, too.
    let before = std::fs::read(s.key()).unwrap();
    assert_eq!(code(&out(&mut key(&s, &s.key(), &["new", "--file"]))), 1);
    assert!(std::fs::read(s.key()).unwrap() == before, "the key changed");
}

/// T15: never inside the store, by real paths: the store as it is, a store that does not
/// exist yet, and the store reached through a link. Nothing is created.
#[test]
fn key_new_refuses_a_path_inside_the_store() {
    let s = Sandbox::new("key-store");
    let store = s.home().join(".fastsecrets/store");
    std::os::unix::fs::symlink(&store, s.root.join("storelink")).unwrap();
    for (what, dir, path) in [
        ("the store", store.clone(), store.join("key.txt")),
        ("below the store", store.clone(), store.join("store/sub/key.txt")),
        ("through a link", store.clone(), s.root.join("storelink/key.txt")),
        ("a store not made yet", s.root.join("new/store"), s.root.join("new/store/keys/key.txt")),
    ] {
        let o = out(key(&s, &path, &["new", "--file"]).env("FASTSECRETS_DIR", &dir));
        refused(&o, "is inside the store", &path);
        assert!(err(&o).contains("point FASTSECRETS_KEY outside it"), "{what}");
    }
    assert!(!s.root.join("new").exists() && !store.join("store/sub").exists());
    // Next to the store is fine.
    assert_eq!(code(&out(key(&s, &s.root.join("new/key.txt"), &["new", "--file"]).env("FASTSECRETS_DIR", s.root.join("new/store")))), 0);
    if cfg!(target_os = "macos") {
        // The default file system ignores case: `Store` is the store.
        let p = s.home().join(".fastsecrets/STORE/k.txt");
        refused(&out(&mut key(&s, &p, &["new", "--file"])), "is inside the store", &p);
    }
}

/// T15: a folder that other users can write (the one the key goes into, or the nearest
/// one above it that exists) is refused; nothing is created below it.
#[test]
fn key_new_refuses_a_folder_others_can_write() {
    let s = Sandbox::new("key-open");
    for (m, below) in [(0o777, ""), (0o770, ""), (0o1777, ""), (0o757, "missing/")] {
        let d = s.root.join(format!("open-{m:o}"));
        mkdir_mode(&d, m);
        let p = d.join(format!("{below}key.txt"));
        let o = out(&mut key(&s, &p, &["new", "--file"]));
        refused(&o, &format!("{} can be written by other users (mode {m:o})", std::fs::canonicalize(&d).unwrap().display()), &p);
        assert!(err(&o).contains("chmod go-w"), "{}", err(&o));
        assert!(!d.join("missing").exists());
    }
}

/// Plan 5.2 item 2: inside a git work tree the key must be ignored there; outside one, git
/// is never asked. A dotfiles home with `.fastsecrets/` ignored works with the default
/// path; `.git` as a folder and as a file; git missing, failing, or a broken `.git`: refused,
/// because nobody confirmed it.
#[test]
fn key_new_inside_a_git_work_tree() {
    let s = Sandbox::new("key-git");
    // HOME is a dotfiles repository; the defaults put the key in ~/.fastsecrets.
    let defaults = |home: &Path| -> Command {
        let mut c = s.cmd();
        c.args(["key", "new", "--file"])
            .env("HOME", home)
            .env_remove("FASTSECRETS_KEY")
            .env_remove("FASTSECRETS_DIR")
            .env("GIT_CONFIG_NOSYSTEM", "1");
        c
    };
    let dot = s.root.join("dot");
    mkdir_mode(&dot, 0o700);
    git(&dot, &["init", "-q"]);
    let k = dot.join(".fastsecrets/key.txt");
    let o = out(&mut defaults(&dot));
    refused(&o, "and git does not ignore it", &k);
    assert!(err(&o).contains("for example the line /.fastsecrets/key.txt"), "{}", err(&o));
    assert!(!dot.join(".fastsecrets").exists(), "a folder was made");
    std::fs::write(dot.join(".gitignore"), ".fastsecrets/\n").unwrap();
    let o = out(&mut defaults(&dot));
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(mode(&k), 0o600);
    // `.git` as a file: a repository whose git folder is elsewhere.
    let wt = s.root.join("wt");
    mkdir_mode(&wt, 0o700);
    git(&s.root, &["init", "-q", "--separate-git-dir", s.root.join("wt-git").to_str().unwrap(), wt.to_str().unwrap()]);
    assert!(std::fs::metadata(wt.join(".git")).unwrap().is_file());
    let p = wt.join("keys/key.txt");
    refused(&out(&mut key(&s, &p, &["new", "--file"])), "and git does not ignore it", &p);
    std::fs::write(wt.join(".gitignore"), "keys/\n").unwrap();
    assert_eq!(code(&out(&mut key(&s, &p, &["new", "--file"]))), 0);
    // Not confirmed: no git on PATH, a git that fails, a `.git` git cannot read.
    let fake = s.root.join("fakebin");
    std::fs::create_dir(&fake).unwrap();
    let marker = s.root.join("git-ran");
    std::fs::write(fake.join("git"), format!("#!/bin/sh\nprintf ran >'{}'\nexit 3\n", marker.display())).unwrap();
    std::fs::set_permissions(fake.join("git"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = wt.join("other/key.txt");
    for (what, path_var) in [("no git", s.root.join("nogit")), ("a failing git", fake.clone())] {
        let o = out(key(&s, &p, &["new", "--file"]).env("PATH", &path_var));
        refused(&o, "git could not confirm that it ignores it", &p);
        assert!(err(&o).contains(&format!("inside the git work tree at {}", std::fs::canonicalize(&wt).unwrap().display())), "{what}");
    }
    assert!(marker.exists(), "the git on PATH was not the one asked");
    let broken = s.root.join("broken");
    std::fs::create_dir_all(broken.join(".git")).unwrap();
    let p = broken.join("key.txt");
    refused(&out(&mut key(&s, &p, &["new", "--file"])), "git could not confirm", &p);
    // Outside any work tree git is never asked: the failing git on PATH does not run.
    std::fs::remove_file(&marker).unwrap();
    let o = out(key(&s, &s.root.join("plain/key.txt"), &["new", "--file"]).env("PATH", &fake));
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(!marker.exists(), "git ran outside a work tree");
}

/// The caller's git variables that point git at another repository, index or settings do
/// not reach the git that is asked: with `GIT_INDEX_FILE` at a file git cannot read as an
/// index (git stops on it), the answer is the same as without it, ignored or not.
#[test]
fn key_new_asks_git_without_the_callers_repository_variables() {
    let s = Sandbox::new("key-gitenv");
    let dot = s.root.join("dot");
    mkdir_mode(&dot, 0o700);
    git(&dot, &["init", "-q"]);
    std::fs::write(dot.join(".gitignore"), "keys/\n").unwrap();
    let not_an_index = s.root.join("not-an-index");
    std::fs::write(&not_an_index, "not an index\n").unwrap();
    for (name, index) in [("a", None), ("b", Some(&not_an_index))] {
        let p = dot.join(format!("keys/{name}.txt"));
        let mut c = key(&s, &p, &["new", "--file"]);
        if let Some(i) = index {
            c.env("GIT_INDEX_FILE", i);
        }
        let o = out(&mut c);
        assert_eq!(code(&o), 0, "ignored, GIT_INDEX_FILE {}: {}", index.is_some(), err(&o));
        let p = dot.join(format!("other-{name}/key.txt"));
        let mut c = key(&s, &p, &["new", "--file"]);
        if let Some(i) = index {
            c.env("GIT_INDEX_FILE", i);
        }
        refused(&out(&mut c), "and git does not ignore it", &p);
    }
}

/// A folder the user may write but not read (mode 300): the key is written and synced,
/// and only the open of the folder for its sync fails, with "permission denied". That is
/// not a failed write (PostgreSQL's fsync_fname_ext rule): the key is kept.
#[test]
fn key_new_in_a_folder_the_user_may_write_but_not_read() {
    let s = Sandbox::new("key-300");
    let d = s.root.join("write-only");
    mkdir_mode(&d, 0o300);
    let p = d.join("key.txt");
    let o = out(&mut key(&s, &p, &["new", "--file"]));
    // Readable again before any assertion, so the sandbox can be removed either way.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(mode(&p), 0o600);
    assert_eq!(recipient_of(&p), stdout(&o).trim_end());
}

/// The W3 review's rule: the default `~/.fastsecrets` that is the user's and open to others
/// is made 700, with one line; a link there, and any other folder, is left as it is.
#[test]
fn key_new_tightens_the_default_home_folder_only() {
    let s = Sandbox::new("key-tight");
    let run = |home: &Path| {
        let mut c = s.cmd();
        c.args(["key", "new", "--file"]).env("HOME", home).env_remove("FASTSECRETS_KEY").env_remove("FASTSECRETS_DIR");
        out(&mut c)
    };
    let h = s.root.join("h1");
    mkdir_mode(&h.join(".fastsecrets"), 0o755);
    let o = run(&h);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(mode(&h.join(".fastsecrets")), 0o700);
    assert!(
        err(&o).contains(&format!("fastsecrets key new: {} was open to other users (mode 755); made it private (700)\n", h.join(".fastsecrets").display())),
        "{}",
        err(&o)
    );
    let h2 = s.root.join("h2");
    mkdir_mode(&h2, 0o700);
    mkdir_mode(&s.root.join("elsewhere"), 0o755);
    std::os::unix::fs::symlink(s.root.join("elsewhere"), h2.join(".fastsecrets")).unwrap();
    let o = run(&h2);
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert_eq!(mode(&s.root.join("elsewhere")), 0o755);
    assert!(!err(&o).contains("made it private"));
    assert!(s.root.join("elsewhere/key.txt").is_file());
    mkdir_mode(&s.root.join("other"), 0o755);
    let o = out(&mut key(&s, &s.root.join("other/key.txt"), &["new", "--file"]));
    assert_eq!(code(&o), 0);
    assert_eq!(mode(&s.root.join("other")), 0o755);
}

/// T15 (exclusive create): two `key new` at the same moment on one path: one wins, one is
/// refused, and the file is whole: the winner's key.
#[test]
fn key_new_twice_at_the_same_moment() {
    let s = Sandbox::new("key-race");
    let (mut late, mut early) = (0, 0);
    for round in 0..10 {
        let p = s.root.join(format!("race-{round}/key.txt"));
        let mut kids: Vec<_> = (0..2)
            .map(|_| key(&s, &p, &["new", "--file"]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap())
            .collect();
        let outs: Vec<Output> = kids.drain(..).map(|k| k.wait_with_output().unwrap()).collect();
        let mut codes: Vec<i32> = outs.iter().map(code).collect();
        codes.sort();
        assert_eq!(codes, [0, 1], "round {round}: {} | {}", err(&outs[0]), err(&outs[1]));
        let winner = outs.iter().find(|o| code(o) == 0).unwrap();
        let loser = outs.iter().find(|o| code(o) == 1).unwrap();
        assert_eq!(recipient_of(&p), stdout(winner).trim_end(), "round {round}: the file is not the winner's key");
        assert_eq!(mode(&p), 0o600);
        let e = err(loser);
        if e.contains("appeared at") {
            late += 1;
        } else {
            assert!(e.contains("already exists"), "round {round}: {e}");
            early += 1;
        }
    }
    println!("two at once, 10 rounds: {late} lost at the create, {early} at the first check");
}

/// Time Machine (plan 5.2, T15): a new key file carries the exclusion mark, and the line
/// says what that means. The temp folder is skipped by Time Machine already, so
/// `isexcluded` would say yes either way: the mark is what shows the call was made, and a
/// file beside it that the test wrote has none.
#[cfg(target_os = "macos")]
#[test]
fn key_new_keeps_a_key_file_out_of_time_machine() {
    let s = Sandbox::new("key-tm");
    let p = s.root.join("tm/key.txt");
    let o = out(&mut key(&s, &p, &["new", "--file"]));
    assert_eq!(code(&o), 0, "{}", err(&o));
    assert!(
        err(&o).contains(
            "fastsecrets key new: kept out of Time Machine backups: a Mac restored from a backup gets the store but not \
             this key, and needs a new key added from another machine, or the recovery key\n"
        ),
        "{}",
        err(&o)
    );
    let control = s.root.join("tm/control.txt");
    std::fs::write(&control, "control").unwrap();
    let marks = |f: &Path| s_out(Command::new("/usr/bin/xattr").arg(f));
    const MARK: &str = "com.apple.metadata:com_apple_backup_excludeItem";
    assert!(marks(&p).lines().any(|l| l == MARK), "no exclusion mark: {}", marks(&p));
    assert!(!marks(&control).contains(MARK), "the control has the mark");
    let tm = s_out(Command::new("/usr/bin/tmutil").arg("isexcluded").arg(&p));
    assert!(tm.starts_with("[Excluded]"), "{tm}");
}

#[cfg(target_os = "macos")]
fn s_out(c: &mut Command) -> String {
    String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned()
}
