# fastsecrets 1.0.0: final pre-release adversarial review (round 2)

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

## What changed since round 1

Round 1 reviewed commit b25b9cc and confirmed 12 problems; all were fixed. The full diff
from b25b9cc to this tree is in `REVIEW-DIFF.patch` at the top of the folder (it is not part
of the repository). Read it first: it is the part no outside reviewer has seen.
- Write path (bash): `libexec/fastsecrets/fastsecrets-edit` commits and undoes only its
  own paths, checks the list again after its pull, puts back a store file's own bytes on an
  undo, and routes every message after the rename through `_say` with SIGPIPE ignored;
  `libexec/fastsecrets/_fastsecrets-apply` checks every write.
- Rust: `src/store.rs` `open_regular`/`read_regular` (store files, lists and
  `recovery.pub` are read as regular files only); `src/util.rs` `printable_name` and its
  callers; `src/rekey.rs` (a git check before the lock; a scope whose set of store files
  changed is named); `src/hidden.rs` `add_to_list` (temp file and rename);
  `src/handoff.rs` `store_checked` (help after `log`/`login` sub-commands).
- bash 3.2 keeps a line it could not write and writes it with its next write anywhere:
  `fail` in `_fastsecrets-apply`, edit's `_undo`, and edit's message after `_seal_append` first
  write to /dev/null, so a line meant for the store cannot come out on standard error.
- `fastsecrets-verify` and `_check_store` (`_fastsecrets-lib`): a name that came with a pull
  is printed with every byte outside printable ASCII as `?`.
- The Mac build: the Cargo feature `prelink-frameworks` is now off by default (`Cargo.toml`),
  so the shipped binary loads Security.framework and CoreFoundation with `dlopen` the first
  time a chip key is used (`src/se_macos.rs`). CI still builds and tests the prelinked build.
- Evidence: `docs/pqc/evidence/t16-rc/` (the timing behind the speed table) and
  `docs/pqc/evidence/t24-air-restart/` (a restart). Evidence folders are left out of
  `REVIEW-DIFF.patch`; round 1's own council folder is left out of this copy.
- The version is 1.0.0-rc.1, and the measured speed table is filled in.
- `tests/docs-check.sh --self-test`: cases that depend on the version set their own.

## Also read (round 1 did not get to these in depth)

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

## The hard questions

1. In `REVIEW-DIFF.patch`: does any fix change an ordinary path (set, rm, edit, login set,
   rekey, get, run with a remote and without), or break a neighbor that reads the same file
   or message? Does any fix leave a case it claims to handle?
2. The release workflow: find any sequence (a re-run, a tag pushed twice, a failed job half
   way, an rc tag, a moved tag) that publishes wrong assets or checksums, marks the wrong
   release "latest", or lets `install.sh` install something it did not verify.
3. The helper that stays running: what can a process of the same user that is NOT
   fastsecrets do with it, and does the design claim more than that? Its socket and lock
   after sleep, a crash, a `kill -9`, or a second version installed beside it?
4. Is there a simpler or safer way to do anything above?

## Output

- Findings ranked by harm. For each:
  - file:line;
  - a concrete failure scenario (inputs, then what goes wrong);
  - the smallest fix;
  - your confidence.
- Then what you checked and found sound.
- Do not modify any file.
