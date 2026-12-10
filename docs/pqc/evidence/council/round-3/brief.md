# fastsecrets 1.0.0: final pre-release adversarial review (round 3)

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

## What changed since round 2

Round 2 reviewed commit bccf108 and confirmed these, now fixed. The full diff from bccf108 to
this tree is in `REVIEW-DIFF.patch` at the top of the folder (not part of the repository).
Read it first: no outside reviewer has seen it.
- `libexec/fastsecrets/fastsecrets-edit`: a pull could put a link (or a folder) at the fixed
  staging names `store/<scope>.<kind>.age.new` and `recipients/<scope>.txt.new`; the copy
  wrote ciphertext through the link and the rename installed the link as the scope.
  `_clear_staging` now removes what is there before each copy (forward and undo) and stops
  when it cannot; a scope whose own name is a link or not a regular file is refused before
  anything is written; a recipients list git will not add (an ignore rule) now stops and
  undoes the write instead of pushing the scope without its list.
- `libexec/fastsecrets/_fastsecrets-lib` `_seal_append`: `audit-seals` or this machine's
  seals file pulled as a link is refused (no seal written; return code 6).
- `.github/workflows/release.yml`: the release and crates-io jobs check that the remote tag
  still names the commit the run built, right before `gh release create` and
  `cargo publish`. `RELEASE-CHECKLIST.md`: never move or delete a pushed tag.
- Tests: `tests/bash/test-write-safety.sh` (new cases), `tests/bash/test-release-tag.sh`
  (new: runs the workflow step against a local bare repository).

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

## The hard questions

1. In `REVIEW-DIFF.patch`: does any fix change an ordinary path (set, set in a new scope,
   rm, edit, edit --reencrypt, login set, rekey, a write with the recovery key recorded,
   with a remote and without), break a neighbor that reads the same file or message, or
   leave a case it claims to handle? Are there other places a pull can put a link, a FIFO
   or a folder that a write follows or waits on?
2. The release tag check: can it pass when it should fail (a moved or deleted tag, a
   look-alike ref, an annotated tag) or fail a correct release (a light tag, an rc tag, a
   re-run)? Anything else in the release path that publishes the wrong thing?
3. The helper that stays running (no reviewer has gone deep here yet): what can a process
   of the same user that is NOT fastsecrets do with it, and does the design claim more than
   that? Its socket and lock after sleep, a crash, a `kill -9`, or a second version
   installed beside it? Read `src/chipserve.rs`, `src/chipserve_macos.rs`,
   `src/chiphelper.rs` and the `serve` part of `chip-helper/main.swift`.

## Output

- Findings ranked by harm. For each:
  - file:line;
  - a concrete failure scenario (inputs, then what goes wrong);
  - the smallest fix;
  - your confidence.
- Then what you checked and found sound.
- Do not modify any file.
