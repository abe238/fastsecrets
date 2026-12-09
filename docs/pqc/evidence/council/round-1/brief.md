# fastsecrets 1.0.0: final pre-release adversarial review (round 1)

## What this is

fastsecrets is a secrets CLI for people and AI agents, in a public repository. You are
reviewing the 1.0.0 release candidate tree (the folder you were pointed at). 1.0.0 is a
post-quantum-only fresh start:
- every store file is an age file whose entries use ML-KEM-768 + X25519 (a key file) or
  ML-KEM-768 + P-256 with both private halves in a Mac's Secure Enclave (a "chip key");
- it does not read a 0.x store.

Layout:
- A Rust binary (`src/`, `crates/core/`) answers `get`, `run`, `key`, `recovery`, `rekey`
  and `chip-helper` itself.
- Every other command is a bash 3.2 script in `libexec/fastsecrets/`, reached through the
  binary's hand-off (`src/handoff.rs`).
- A Swift helper (`chip-helper/main.swift`) does the Secure Enclave ML-KEM step. Apple offers
  that only through CryptoKit.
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
5. The README and DESIGN.md say nothing the code contradicts.

## What to read (paths relative to the folder)

Read these first; follow calls out of them as needed.
- **Reader and policy:** `src/lib.rs` (`read_names`, `policy_refusal`, `refuse_before_chip`),
  `src/pq/mod.rs` (`check`), `src/keyfile.rs`, `src/store.rs`, `crates/core/src/`.
- **Chip read and the helper:** `src/chipread.rs`, `src/chipserve.rs`,
  `src/chipserve_macos.rs`, and the `serve` part of `chip-helper/main.swift`.
- **Writes:**
  - `src/rekey.rs`, `src/recovery.rs`, `src/handoff.rs` (`spawn_and_wait`);
  - `libexec/fastsecrets/fastsecrets-edit` (the `--reencrypt` path and its undo),
    `fastsecrets-set`, `fastsecrets-sync`;
  - `_fastsecrets-lib` (`_check_store`, `_scope_name_ok`, the lock).
- **Checks:** `libexec/fastsecrets/fastsecrets-verify`.
- **Release:** `.github/workflows/release.yml`, `scripts/package.sh`,
  `scripts/check-package.sh`, `scripts/render-formula.sh`, `install.sh`,
  `RELEASE-CHECKLIST.md`.
- **Docs:**
  - `README.md` (sections "Security model", "Fast chip reads", "Machines", "Changing keys",
    recovery);
  - `DESIGN.md` sections 3, 4, 8, 9 and 10;
  - the 1.0.0 section of `CHANGELOG.md`, `docs/upgrade-from-0.x.md` and `llms.txt`.
  - Claims there that no one has checked against the code yet:
    - whether `chip-helper on` removes the off marker;
    - the one line `verify` and `log verify` print when there is no store;
    - the CHANGELOG's claim that a usage error with no store "used to exit 2" (0.6.0
      behavior, from git history).

## Already known, do not report again

These were found by earlier reviews and accepted as safe-failing, or are planned:
- A root `get`/`run` with the user's HOME and no state folder yet makes a root-owned state
  folder (`src/audit.rs` `ensure_dir`); the user's fast chip reads then go off. It fails
  toward off.
- `sync` takes no store lock; rekey's many edits in a row widen that window.
- A store file with no recipients list is neither moved nor named by rekey.
- Scope names have no length limit; about 245 bytes fails safely with ENAMETOOLONG.
- `tmutil` and `fdesetup` calls in verify have no time limit.
- verify's line "a chip key has no recovery key: if this Mac is lost" also fires on Linux.
- A tar member name with a newline could forge a line in check-package's listing (hostile
  tarball only).
- Push one plain tag at a time: the tap jobs are outside the release concurrency group.
- Planned and not in this tree yet:
  - the version bump to 1.0.0-rc.1;
  - the speed table in the README (it waits on a measurement decision);
  - a possible switch of the shipped Mac build to `--no-default-features` (Cargo feature
    `prelink-frameworks` off).
  `[[MEASURE: ...]]` markers in the docs are intentional placeholders.
- Proven on GitHub in a scratch repository: three tags at once queue their release jobs (no
  job cancelled), and the "latest" read-back.

## The hard questions

1. The helper that stays running: what can a process of the same user that is NOT
   fastsecrets do with it, and does the design claim more than that? What happens to its
   socket and lock after sleep, a crash, a `kill -9`, or a second version installed beside
   it?
2. rekey runs `fastsecrets-edit --reencrypt NAME` once per scope while holding the store
   lock. Find any interleaving (a pull that brings changed lists, an interrupt, a failed
   push, a full disk) after which a scope is lost, unreadable by every remaining key, or
   reported "moved" when it did not move.
3. Find any input (a hostile store file pulled from the remote, a hostile file name, a
   hostile key file) that makes `get`/`run` answer a wrong value, crash, hang, or print
   attacker-chosen bytes to the terminal.
4. Is there a simpler or safer way to do anything above that the code makes harder than it
   needs to be?

## Output

- Findings ranked by harm. For each:
  - file:line;
  - a concrete failure scenario (inputs, then what goes wrong);
  - the smallest fix;
  - your confidence.
- Then what you checked and found sound.
- Do not modify any file.
