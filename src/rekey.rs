//! `fastsecrets rekey` (plan 5.8, D13, D17, T23): every scope this machine reads,
//! re-encrypted to its recipients list as the list is now. Answered before the hand-off
//! (src/lib.rs), as `key` and `recovery` are; it is not a bash command.
//!
//! It writes no store file itself. Each scope goes through `fastsecrets-edit --reencrypt`,
//! started from this binary's own version folder and told that the store lock is held, as
//! `recovery init` step 5 does: that run adds the recovery key `recovery.pub` records (W5),
//! installs the list, commits, pushes, and undoes its own failure. So a store moves in one
//! commit, and one push when there is a remote, per store file, and a run stopped in the
//! middle leaves the scopes that moved moved: what this command reports, and its exit code,
//! say which scopes moved. Nothing here undoes a scope another `edit` finished.
//!
//! git: the caller's, found on PATH (as `recovery init` runs it). The commands this binary
//! runs itself: `--version` (is git there and working, before the lock), `rev-parse
//! --git-dir` and `remote get-url origin` (is the store a repository,
//! with a remote); for the one commit that adds the recovery key to lists with no store file
//! (`recovery::publish`), `rev-parse -q --verify HEAD`, `add`, `commit`, `pull --rebase
//! --autostash`, `ls-files -u` and `push`, and to undo that commit, `rebase --abort`, `log -1`,
//! `reset`, `cat-file -e` and `checkout` of those lists only; after the run, `status
//! --porcelain` of the list of each scope this machine cannot read. Each `edit --reencrypt`
//! runs its own. Nothing else is looked up on PATH.

use std::ffi::{OsStr, OsString};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;

// The scope reader, the store lock, git, publishing a list change and the signal flag are
// `recovery init`'s, shared.
use crate::hidden::{add_to_list, Recorded};
use crate::recovery::{
    holds_key, interrupted, publish, read_scopes, restore_list, signals, sorted_names, Git, Scope, Signals, StoreLock,
};
use crate::{audit, handoff, harden_process, hidden, pq, util, Config};

const REKEY: &str = "fastsecrets rekey";

const USAGE: &str = "usage: fastsecrets rekey

Re-encrypt every scope this machine can read to its recipients list as the list is
now: after you add a machine to recipients/ or take one off. Each scope is rebuilt
by 'fastsecrets edit --reencrypt', its env file and its logins file, in name order;
each file is committed, and pushed when there is a remote, on its own. A recovery
key that recovery.pub records is added to each list it rebuilds, and, in one commit,
to each list that has no store file yet.

A scope this machine cannot read is named, with the command that finishes it on a
machine that can. A run that stops part way leaves the scopes it moved moved; the
report says which, and running it again finishes the rest.

To change this machine's own key, run it twice: add the new key to the lists and
run rekey; then switch the key file, take the old key off the lists, and run rekey
again. A list without this machine's key is refused, as edit refuses it.

The limit: rekey does not change what was already pushed. Old files stay in the git
history and on the remote under the old keys. If an old key is believed broken,
replace the values themselves at their providers.

Refused in an AI agent's shell: the person runs it in their own terminal.

exit status:
  0  every scope this machine reads was re-encrypted, or had nothing to re-encrypt
     (a scope it cannot read does not fail it)
  1  refused; this machine reads no scope at all; or a scope failed, changed during
     the run, or is one this machine cannot read whose list was changed on this
     machine only
  2  usage error
";

pub fn main(args: &[OsString]) -> i32 {
    harden_process();
    if args.iter().any(|a| matches!(a.as_bytes(), b"-h" | b"--help")) {
        out!("{USAGE}");
        return 0;
    }
    if let Some(a) = args.first() {
        if a.as_bytes().starts_with(b"-") {
            errln!("{REKEY}: unknown option: {}", a.to_string_lossy());
        } else {
            errln!("{REKEY}: takes no arguments: it re-encrypts every scope this machine reads (got '{}')", a.to_string_lossy());
        }
        err!("{USAGE}");
        return 2;
    }
    let code = run();
    signals(Signals::Default);
    code
}

/// What became of one scope.
enum Done {
    /// `edit --reencrypt` exited 0. The list as it was right after the call returned.
    Moved(Option<Vec<u8>>),
    /// No store file, so nothing to re-encrypt.
    Nothing,
    /// No store file, and the recorded recovery key was added to its list, committed and
    /// pushed (as `edit` adds it to the list of a scope it writes). The list as it was then.
    Added(Option<Vec<u8>>),
    /// The run of `edit` failed: how, for the report (`edit` said why).
    Failed(String),
    /// Not started: a signal came before it.
    NotStarted,
    /// This machine's key is not on its list, and it has a store file.
    NotMine,
}

fn run() -> i32 {
    let cfg = Config::from_env();
    let store = &cfg.secrets_dir;
    // Step 1: the store's format file (plan D9), before anything else, as every checked
    // command; the hand-off's check does not cover a native command, or the `edit` it starts.
    if !crate::store::check(store) {
        return 1;
    }
    // Step 2: re-encrypting is how a machine is cut off, a person's command.
    if audit::agent_shell() {
        errln!("{REKEY}: refused in an AI agent's shell; ask the person to run 'fastsecrets rekey' in their own terminal");
        return 1;
    }
    // Step 3: the key, as `recovery init` checks it.
    if !cfg.age_key.is_file() {
        errln!("{REKEY}: no key at {}; create one with: fastsecrets key new", cfg.age_key.display());
        return 1;
    }
    let me = match hidden::load_key("rekey", &cfg.age_key) {
        Ok(k) => k.recipient().to_string(),
        Err(code) => return code,
    };
    // A git that is missing, or there and failing, stops the run before the lock and before
    // any list is touched, as it stops `recovery init`: the commit of lists with no store file
    // and every `edit` need it.
    let git = Git(store);
    if let Err(lines) = git.working() {
        for l in &lines {
            errln!("{REKEY}: {l}");
        }
        return 1;
    }

    // Step 4: the store lock, held until the report (each `edit` inherits it), and signals
    // noted, as `recovery init` has them while it drives `edit`: a signal stops the wait
    // for the lock, and between scopes no new one starts. Before the lock: its wait polls.
    signals(Signals::Note);
    let Some(lock) = StoreLock::take(store, REKEY) else {
        return 1;
    };

    // Every store file passes the policy (D3, plan 5.3 item 3) before any scope is
    // touched: one refused file stops the run, as `edit` would stop on it, scope by scope.
    let files = store.join("store");
    let names = match sorted_names(&files, b".age") {
        Ok(n) => n,
        Err(e) => {
            errln!("{REKEY}: cannot read {}: {}; no scope was touched", files.display(), e.kind());
            return 1;
        }
    };
    let mut refused = 0;
    for n in &names {
        // A file that cannot be read (a link or a FIFO among them: never followed or waited
        // on), or holds no age header, is not refused here (as `_check`): the `edit` of its
        // scope names it.
        let Ok(ct) = crate::store::read_regular(&files.join(n)) else { continue };
        let Ok(h) = pq::inspect(&ct) else { continue };
        if let Err(why) = pq::check(&h) {
            refused += 1;
            errln!(
                "{REKEY}: not read: store/{}: refused: {why}. Nothing is read from a store that holds a file this tool refuses; restore or remove that file with git",
                util::printable_name(n.as_bytes())
            );
        }
    }
    if refused > 0 {
        errln!("{REKEY}: no scope was touched");
        return 1;
    }

    // Step 5: the scopes. A list that does not pass stops the run before any is touched.
    let before = match read_scopes(store, &me) {
        Ok(s) => s,
        Err(mut lines) => {
            if let Some(l) = lines.last_mut() {
                l.push_str("; no scope was touched");
            }
            for l in &lines {
                errln!("{REKEY}: {l}");
            }
            return 1;
        }
    };
    if before.is_empty() {
        errln!("{REKEY}: the store has no recipients lists, so there is nothing to re-encrypt");
        return 0;
    }
    // Lists, and none with this machine's key: nothing it can do here, and a run that moved
    // nothing is not reported as done.
    if !before.iter().any(|s| s.mine) {
        errln!("{REKEY}: this machine's key is in no recipients list, so it can re-encrypt no scope here; nothing changed");
        return 1;
    }
    // The recovery key recovery.pub records goes on each list `rekey` leaves, as `edit` adds
    // it to the list of each scope it writes. A recovery.pub that does not read stops the run
    // here, as it would stop every `edit`.
    let rk = match hidden::recorded_recovery_key(store) {
        Recorded::None => None,
        Recorded::Key(k) => Some(k),
        Recorded::Unreadable => {
            errln!("{REKEY}: cannot read {}; no scope was touched", store.join("recovery.pub").display());
            return 1;
        }
        Recorded::Refused(why) => {
            errln!("{REKEY}: {} is refused ({why}); no scope was touched", store.join("recovery.pub").display());
            return 1;
        }
    };
    if before.iter().any(|s| s.mine && !s.files.is_empty()) {
        let edit = handoff::libexec_dir().map(|d| d.join("fastsecrets-edit"));
        if !edit.as_ref().is_ok_and(|p| p.is_file()) {
            let at = edit.map(|p| p.display().to_string()).unwrap_or_else(|why| why);
            errln!("{REKEY}: re-encrypting needs the helper scripts, and there is none at {at}; no scope was touched");
            return 1;
        }
    }

    // The `edit` runs and git write their progress to standard output. rekey's own standard
    // output stays empty (its report goes to standard error, as `recovery init`'s does), so
    // theirs goes to standard error too: standard output never carries another program's
    // lines. Nothing in this process writes to standard output after this.
    // SAFETY: dup2 on this process's own standard descriptors.
    unsafe {
        libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO);
    }

    // A list with no store file that lacks the recorded recovery key: there is no file for
    // `edit --reencrypt`, so the key is added here, to all such lists in one commit, pushed
    // or undone (as `recovery init` adds it to them), so that `verify` finds it on every
    // list. A list without this machine's key too: with no file, adding a key locks no one
    // out and reads nothing.
    let to_add: Vec<&Scope> = match &rk {
        Some(k) => before.iter().filter(|s| s.files.is_empty() && !holds_key(s, k)).collect(),
        None => Vec::new(),
    };
    // Each list as the commit left it, read right after it: the baseline the check after
    // the run compares with, before any `edit` below pulls.
    let mut added: Option<Result<Vec<(String, Option<Vec<u8>>)>, ()>> = None;
    if let (Some(k), false) = (&rk, to_add.is_empty() || interrupted()) {
        let names: Vec<&str> = to_add.iter().map(|s| s.name.as_str()).collect();
        let rel: Vec<String> = names.iter().map(|n| format!("recipients/{n}.txt")).collect();
        let rel: Vec<&str> = rel.iter().map(String::as_str).collect();
        let repo = git.output(&["rev-parse", "--git-dir"]).is_some();
        let origin = repo && git.output(&["remote", "get-url", "origin"]).is_some();
        let originals = std::cell::RefCell::new(Vec::new());
        // Signals wait while the change is published or undone, as in `recovery init`.
        signals(Signals::Ignore);
        let res = publish(
            REKEY,
            repo,
            origin,
            &git,
            &format!("fastsecrets rekey: add the recovery key to {}", names.join(" ")),
            &rel,
            || {
                for s in &to_add {
                    let orig = add_to_list(&s.list, k).map_err(|why| format!("scope {}: {why}", s.name))?;
                    originals.borrow_mut().push((s.list.clone(), orig));
                }
                Ok(())
            },
            |p| restore_list(REKEY, &originals.borrow(), &store.join(p)),
        );
        signals(Signals::Note);
        added = Some(match res {
            Ok(how) => {
                errln!("{REKEY}: added the recovery key to the recipients list of {} ({how})", names.join(" "));
                Ok(to_add.iter().map(|s| (s.name.clone(), crate::store::read_regular(&s.list).ok())).collect())
            }
            Err(why) => {
                errln!("{REKEY}: {why}");
                Err(())
            }
        });
    }

    // Steps 6 and 7: each scope this machine reads, in name order, through `edit`.
    let mut done: Vec<Done> = Vec::with_capacity(before.len());
    for s in &before {
        // No store file, whoever's list it is: nothing to re-encrypt and nothing to finish
        // elsewhere, as no file was written to the old list.
        if s.files.is_empty() {
            done.push(match &added {
                _ if !to_add.iter().any(|a| a.name == s.name) => Done::Nothing,
                Some(Ok(left)) => Done::Added(left.iter().find(|(n, _)| *n == s.name).and_then(|(_, b)| b.clone())),
                Some(Err(())) => Done::Failed("the recovery key was not added to its list".into()),
                None => Done::NotStarted,
            });
            continue;
        }
        if !s.mine {
            done.push(Done::NotMine);
            continue;
        }
        if interrupted() {
            done.push(Done::NotStarted);
            continue;
        }
        // An env file: `edit` does the logins file itself, after it.
        let env = s.files.iter().any(|f| f.as_os_str().as_bytes().ends_with(b".env.age"));
        let args: Vec<&OsStr> = if env {
            vec![OsStr::new("--reencrypt"), OsStr::new(&s.name)]
        } else {
            vec![OsStr::new("--reencrypt"), OsStr::new("--logins"), OsStr::new(&s.name)]
        };
        errln!("{REKEY}: scope {}: re-encrypting it to its list", s.name);
        let ran = handoff::spawn_and_wait("edit", &args, &[("_FASTSECRETS_LOCK_HELD", "1")], Some(lock.0.as_raw_fd()));
        // What `edit` installed: the list right after it returned (its pulls included).
        let installed = crate::store::read_regular(&s.list).ok();
        done.push(match ran {
            Ok(st) if st.success() => Done::Moved(installed),
            Ok(st) => Done::Failed(match (st.code(), std::os::unix::process::ExitStatusExt::signal(&st)) {
                (Some(c), _) => format!("exit {c}"),
                (None, Some(sig)) => format!("ended by signal {sig}"),
                (None, None) => "no exit code".into(),
            }),
            Err(why) => {
                errln!("{REKEY}: scope {}: {why}", s.name);
                Done::Failed("it did not start".into())
            }
        });
    }

    // Step 8: the scopes again, still under the lock: each `edit` pulls, and a pull may
    // bring a scope or change a list after that scope's `edit` ran. A scope that was not
    // there before, and a scope whose list is not what it was left at (the list `edit`
    // installed for one it moved, the list as first read for the rest), changed during the
    // run; so did a scope whose set of store files is not what it was at the start (a scope
    // that had none and has one now, or one a pull gave its env or logins file after its
    // `edit` chose what to re-encrypt). A failed scope is reported as failed.
    let mut changed: Vec<String> = Vec::new();
    let mut late_lines: Vec<String> = Vec::new();
    match read_scopes(store, &me) {
        Ok(after) => {
            for (s, d) in before.iter().zip(&done) {
                let left = match d {
                    Done::Moved(installed) | Done::Added(installed) => installed.as_deref(),
                    Done::Nothing | Done::NotMine => Some(s.text.as_slice()),
                    Done::Failed(_) | Done::NotStarted => continue,
                };
                let now = after.iter().find(|a| a.name == s.name);
                // `files` is built in the same order both times (env, then logins), so this
                // compares the two sets.
                let files_changed = now.is_some_and(|a| a.files != s.files);
                if now.is_none() || now.map(|a| a.text.as_slice()) != left || files_changed {
                    changed.push(s.name.clone());
                }
            }
            changed.extend(after.iter().filter(|a| !before.iter().any(|b| b.name == a.name)).map(|a| a.name.clone()));
        }
        // A list a pull brought that does not pass: named, and the run exits 1.
        Err(lines) => late_lines = lines,
    }
    // A list this machine cannot read and changed here, not committed: that change reaches
    // no other machine until it is committed and pushed.
    let local_only = |s: &Scope| {
        git.output(&["status", "--porcelain", "--", &format!("recipients/{}.txt", s.name)]).is_some_and(|o| !o.is_empty())
    };
    let mut lines: Vec<(String, String)> = Vec::new();
    let mut fine = true;
    for (s, d) in before.iter().zip(&done) {
        if changed.contains(&s.name) {
            continue;
        }
        let line = match d {
            Done::Moved(_) => "moved".to_string(),
            Done::Nothing => "nothing to re-encrypt".to_string(),
            Done::Added(_) => "nothing to re-encrypt; the recovery key was added to its list".to_string(),
            Done::Failed(how) => {
                fine = false;
                format!("failed ({how})")
            }
            Done::NotStarted => {
                fine = false;
                "not started: stopped by a signal".to_string()
            }
            Done::NotMine => {
                let logins = if s.files.iter().any(|f| f.as_os_str().as_bytes().ends_with(b".env.age")) { "" } else { " --logins" };
                let mut l = format!("not readable here; finish it from a machine that reads it with: fastsecrets edit --reencrypt{logins} {}", s.name);
                if local_only(s) {
                    fine = false;
                    l.push_str("; its list was changed on this machine only: make the same change there");
                }
                l
            }
        };
        lines.push((s.name.clone(), line));
    }
    for n in &changed {
        fine = false;
        lines.push((n.clone(), "changed during the run; run fastsecrets rekey again".to_string()));
    }
    if !late_lines.is_empty() {
        fine = false;
    }
    drop(lock);

    // Step 9: the report, one line for each scope in name order, then the limit (plan 5.8
    // item 3).
    lines.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    for (name, line) in &lines {
        errln!("{REKEY}: scope {name}: {line}");
    }
    for l in &late_lines {
        // A name against the rule needs a rename; another run would stop on it again.
        let next = if l.ends_with(crate::store::NOT_A_SCOPE_NAME) {
            "rename that scope's list and store files to a scope name with git mv"
        } else {
            "run fastsecrets rekey again"
        };
        errln!("{REKEY}: after the run: {l}; {next}");
    }
    // No recovery key recorded, and a list this run moved holds a chip key: verify's problem,
    // said here as a warning; the exit code stays what the run earned.
    let chip_moved = rk.is_none()
        && before.iter().zip(&done).any(|(s, d)| {
            matches!(d, Done::Moved(installed)
                if pq::parse_recipients(installed.as_deref().unwrap_or(s.text.as_slice())).is_ok_and(|r| r.chip_keys().next().is_some()))
        });
    if chip_moved {
        errln!("{REKEY}: warning: a chip key has no recovery key: if this Mac is lost, so is every scope it alone reads (fastsecrets recovery init)");
    }
    errln!("{REKEY}: rekey does not change what was already pushed: old files stay in the git history under the old keys");
    // Step 10.
    if fine {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scopes are read in byte order, each with the bytes of its list as read, its
    /// store files env first, and whether this machine's key is on it.
    #[test]
    fn read_scopes_keeps_each_list_as_read() {
        let dir = crate::testutil::TempDir::new("rekey-scopes");
        let store = dir.path();
        std::fs::create_dir_all(store.join("recipients")).unwrap();
        std::fs::create_dir_all(store.join("store")).unwrap();
        let (_, mine) = pq::generate_key();
        let (_, other) = pq::generate_key();
        let lists = [("b", format!("# me\n{mine}\n")), ("a", format!("{other}")), ("c", format!("{mine}\n{other}\n"))];
        for (n, text) in &lists {
            std::fs::write(store.join("recipients").join(format!("{n}.txt")), text).unwrap();
        }
        std::fs::write(store.join("store/b.logins.age"), b"x").unwrap();
        std::fs::write(store.join("store/b.env.age"), b"x").unwrap();
        let got = read_scopes(store, &mine).unwrap();
        let names: Vec<&str> = got.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["a", "b", "c"]);
        for s in &got {
            let want = &lists.iter().find(|(n, _)| *n == s.name).unwrap().1;
            assert_eq!(s.text, want.as_bytes(), "{}", s.name);
        }
        assert_eq!(got.iter().map(|s| s.mine).collect::<Vec<_>>(), [false, true, true]);
        let files: Vec<String> = got[1].files.iter().map(|f| f.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(files, ["b.env.age", "b.logins.age"]);
        assert!(got[0].files.is_empty() && got[2].files.is_empty());
        // A list that does not parse stops the reading, named.
        std::fs::write(store.join("recipients/d.txt"), "not a recipient\n").unwrap();
        let why = read_scopes(store, &mine).err().unwrap();
        assert!(why[0].starts_with("recipients/d.txt: line 1: not a post-quantum recipient"), "{why:?}");
        // A list or store file whose scope part is not a scope name (B8) stops it before any
        // list is read: each is named, and the store file with no list too.
        std::fs::write(store.join("recipients/Prod.txt"), format!("{mine}\n")).unwrap();
        std::fs::write(store.join("store/CON.env.age"), b"x").unwrap();
        std::fs::write(store.join("store/con.logins.age"), b"x").unwrap();
        let why = read_scopes(store, &mine).err().unwrap();
        let tail = "not a scope name (a-z, 0-9, _ and - only, not starting with -, and not a Windows device name)";
        assert_eq!(
            why,
            [format!("recipients/Prod.txt: {tail}"), format!("store/CON.env.age: {tail}"), format!("store/con.logins.age: {tail}")]
        );
    }
}
