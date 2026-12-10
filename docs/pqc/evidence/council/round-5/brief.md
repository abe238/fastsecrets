# fastsecrets 1.0.0: final pre-release adversarial review (round 5, the last)

## What this is

fastsecrets is a secrets CLI for people and AI agents, in a public repository. You are
reviewing the 1.0.0-rc.1 release candidate tree (the folder you were pointed at), the exact
commit that would be tagged. 1.0.0 is a post-quantum-only fresh start:
- every store file is an age file whose entries use ML-KEM-768 + X25519 (a key file) or
  ML-KEM-768 + P-256 with both private halves in a Mac's Secure Enclave (a "chip key");
- it does not read a 0.x store.

Layout:
- A Rust binary (`src/`, `crates/core/`) answers `get`, `run`, `key`, `recovery`, `rekey`
  and `chip-helper` itself.
- Every other command is a bash 3.2 script in `libexec/fastsecrets/`, reached through the
  binary's hand-off (`src/handoff.rs`).
- A Swift helper (`chip-helper/main.swift`) does the Secure Enclave ML-KEM step.
- On a Mac with a chip key, a helper process stays running for the user by default and
  serves chip reads over a socket in the state folder. It exits after 10 minutes idle.
  `chip-helper off` turns it off.

"Correct" means:
1. No secret value or private key material reaches standard output (outside `get`'s
   answer), standard error, a log, a file outside the user's 0600/0700 folders, a command
   line, or git history in plaintext.
2. No write path (set, edit, edit --reencrypt, rekey, recovery init, sync) can lose or
   corrupt a scope, or leave a scope that no remaining machine and no recovery key can read.
3. No other local user, and no process that is not the user's, can get the helper that stays
   running to decrypt for it.
4. The release workflow cannot publish a release whose assets, checksums, Homebrew formula
   or "latest" mark are wrong, and `install.sh` installs only what it verified.
5. The README, DESIGN.md and CHANGELOG say nothing the code contradicts.

## What changed since round 4

Round 4 reviewed commit 9211a36. The full diff from 9211a36 to this tree is in
`REVIEW-DIFF.patch` at the top of the folder (not part of the repository). Read it first:
no outside reviewer has seen it.
- `libexec/fastsecrets/fastsecrets-init` (plan decision D11): a new store's first commit
  now holds a `.gitattributes` with `* -text`, so git never changes a store file's line
  ends. Round 4 showed that on a machine whose git has `core.autocrlf=true`, a clone's
  `format` file came out `1\r\n` (every command refused), small store files changed on
  checkout and did not open, and the byte check added in round 3 refused every write that
  changed a list git had written with CR LF. The file is written only when nothing is at
  that path (never through a link); the store-recognition list accepts a regular-file
  `.gitattributes`; a prepared repository with no commit and its own `.gitattributes` is
  now accepted and its file committed as it is (it used to be refused).
- `fastsecrets-edit`, `src/recovery.rs`: the refusal message now says "(a .gitattributes
  rule or core.autocrlf?)", and the comments say the check covers what git staged, not a
  commit hook that stages a path again.
- `README.md`, `CHANGELOG.md`: one line each.
- Tests: `tests/bash/test-line-ends.sh` (new: a second machine cloning with
  `core.autocrlf=true`), `tests/frontdoor.rs` (init's first commit), message updates.

## Also read (no round has gone deep here yet)

- Release: `.github/workflows/release.yml`, `scripts/package.sh`,
  `scripts/check-package.sh`, `scripts/render-formula.sh`, `install.sh`,
  `RELEASE-CHECKLIST.md`.
- The helper that stays running: `src/chipserve.rs`, `src/chipserve_macos.rs`,
  `src/chiphelper.rs`, and the `serve` part of `chip-helper/main.swift`.

## Already known, do not report again

Accepted as safe-failing for 1.0.0 (decisions, not open questions):
- Git hooks run during a write inherit an ignored SIGPIPE: a hook with `pipefail` and an
  early-closing pipe can refuse the commit; the run is then undone.
- `rekey` names a scope this machine does not read as "changed during the run" when its
  store files change in a pull during the run (as it does for a new scope or a changed
  list); a second run clears it.
- A `.edit.lock` that a pull brings as a link to a FIFO blocks the lock's open.
- The undo in `src/recovery.rs` and in `_seal_publish` (`_fastsecrets-lib`) uses
  `reset --mixed`: a file the person staged by hand is unstaged (its content kept). Their
  commits are path-limited, so nothing extra is pushed.
- After an undo that left a merged list holding the recovery line, edit still says
  "nothing changed anywhere"; the retry commits that list.
- `open_regular` reports every ELOOP as "not a regular file".
- From earlier reviews: a root `get`/`run` with the user's HOME can make a root-owned state
  folder (fast chip reads then go off); `sync` takes no store lock; a store file with no
  recipients list is neither moved nor named by rekey; scope names have no length limit
  (about 245 bytes fails with ENAMETOOLONG); `tmutil`/`fdesetup` in verify have no time
  limit; verify's "a chip key has no recovery key" line also fires on Linux; a tar member
  name with a newline could forge a line in check-package's listing; push one plain tag at
  a time.
- The on-demand Mac build was the owner's choice on T16's numbers: back to back it is faster
  than the prelinked build; after 2 s of rest its chip read was 0.69 ms slower in the RC run.
  Both meet the 4 ms gate after rest. Not a finding.
- GitHub's macOS runners load CoreFoundation and Security into every process; the library
  test checks load commands with `otool -L` and skips its run-time half on CI only.

Deferred after round 2 (decisions, not open questions):
- A push that reached the remote but returned an error is undone locally and edit says
  "nothing changed anywhere"; the next pull brings the change.
- `login set` fills omitted fields from a read made before the lock and pull (two machines
  at once can lose one change).
- `install.sh` run as root into another user's folder runs that folder's binary at the end.
- The tap job reads the latest release before the tap file's sha (an old stalled re-run).
- `install.sh --version TAG` does not compare the archive's own version with TAG.
- `install.sh`'s wget fallback has no HTTPS-only flag (BusyBox wget has none).
- A `.edit.lock` pulled as a dangling link makes an empty file at its target (no bytes).
- `fastsecrets init` in a prepared repository writes its ignore rules through a dangling
  `.gitignore` link (init never pulls).
- `log verify` reads the seals file through a link (a read).

Deferred after round 3 (decisions, not open questions):
- A `store/` or `recipients/` folder pulled as a link to an outside folder: a write can
  delete a file with the exact staging name in that folder before git refuses the commit.
- `chip-helper off` with another version's helper still running says only "off"; that
  helper exits within 10 s and its lock file and `run/` stay until the next `off`.
- Two `install.sh` runs at once into one prefix can leave the binary without its helper
  folder; the second run ends with exit 1 and "run the install again".
- The tag can still move in the seconds between the workflow's tag check and
  `gh release create` / `cargo publish`; a repository tag rule is the owner's action.
- `takeLock` in `chip-helper/main.swift` does not check the opened lock is a regular file
  when the helper is started directly (not through the binary).
- A seals file (`audit-seals/<id>.txt`) is staged after the new byte check and not compared.
- A write refused by the new byte check ends with "run it again"; while the attribute stays,
  a large file keeps failing.

Deferred after round 4 (decisions, not open questions):
- A local commit hook that stages a path again after the byte check: the commit holds
  other bytes and the write says "pushed" (a hook does not travel with a pull).
- A pulled `.gitattributes` with `eol=crlf` or a smudge filter on `.age`: the blob is
  intact, checkouts of it do not open (refused on read).
- The Rust `undo` ignores a failed `git reset` and still reports the run undone.
- `rm` of the only secret in an env scope is refused ("0 secrets").
- `install.sh` `put`: a folder already at a helper's file name takes the file inside it.
- A store made by an earlier 1.0 build (none exist outside tests) gets no `.gitattributes`
  on an init rerun; a `.gitattributes` that is a dangling link stays untracked.
- The unit test `chipserve_macos::tests::the_fallback_file` can fail under parallel load
  (another test's child inherits the held lock between fork and exec).

## The hard questions

1. In `REVIEW-DIFF.patch`: does the init change break an ordinary path (a fresh init, an
   init rerun on its own store, an init whose first commit failed and is run again, a
   prepared repository, a join of an existing store, every later write on a store init
   made, with a remote and without, on a default git config and with
   `core.autocrlf=true` or `input`)? Can `* -text` be defeated or made to do harm (a more
   specific rule, a nested `.gitattributes`, `.git/info/attributes`)? Is the newly
   accepted prepared repository with its own `.gitattributes` a problem?
2. Anything left in the write paths or the release path that publishes a wrong file,
   leaks a value, or loses a scope, not already listed above.

## Output

- Findings ranked by harm. For each:
  - file:line;
  - a concrete failure scenario (inputs, then what goes wrong);
  - the smallest fix;
  - your confidence.
- Then what you checked and found sound.
- Do not modify any file.
