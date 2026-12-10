# fastsecrets 1.0.0: final pre-release adversarial review (round 4)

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

## What changed since round 3

Round 3 reviewed commit 86abd5d and confirmed these, now fixed. The full diff from 86abd5d to
this tree is in `REVIEW-DIFF.patch` at the top of the folder (not part of the repository).
Read it first: no outside reviewer has seen it.
- `libexec/fastsecrets/fastsecrets-edit`: with a `text` (or filter) attribute on `*.age`
  (a `.gitattributes` a pull brings), `git add` turned each CR LF pair in the ciphertext into
  LF, and the write said "pushed" for a file that opened nowhere. After staging, each staged
  path's index blob is now compared byte for byte with the checked file; a difference stops
  the write before the commit and undoes it.
- `src/recovery.rs` `publish` (used by rekey and recovery init to commit `recovery.pub` and
  recipients lists): the same comparison between `git add` and `git commit`.
- `fastsecrets-edit`: after the second pull, and in `_undo`, the comparison of the
  recipients list with the list the file was encrypted to followed a link, so a list pulled
  as a link to a FIFO hung the write with signals ignored and the lock held. A list that is
  a link or not a regular file now counts as changed.
- `README.md`, `DESIGN.md`: the helper's "same result with it on or off" promise now names
  its one exception (a read with `--deadline-ms`).
- Tests: `tests/bash/test-write-safety.sh` (new cases), `tests/rekey.rs` (one new test).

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

## The hard questions

1. In `REVIEW-DIFF.patch`: does any fix change an ordinary path (set, set in a new scope,
   rm, edit, edit --reencrypt, login set, rekey, recovery init, a write with the recovery
   key recorded, with a remote and without), refuse a write it should allow (a store with
   no attributes, `core.autocrlf` set on a Mac, an `rm` that leaves a scope empty, a list
   that is unchanged), or leave a case it claims to handle? Can the byte check pass when
   git stored other bytes (a clean filter, `ident`, `working-tree-encoding`, a pull or
   commit hook between the check and the commit)?
2. Are there other places where git, a pull or a hook can change, replace or block on a
   file a write later trusts (the seals file, `recovery.pub`, the format file, the lock)?
   Report only what is not in the lists above.
3. Anything in the release path (`.github/workflows/release.yml`, `scripts/package.sh`,
   `scripts/check-package.sh`, `scripts/render-formula.sh`, `install.sh`) that publishes or
   installs the wrong thing, not already listed above.

## Output

- Findings ranked by harm. For each:
  - file:line;
  - a concrete failure scenario (inputs, then what goes wrong);
  - the smallest fix;
  - your confidence.
- Then what you checked and found sound.
- Do not modify any file.
