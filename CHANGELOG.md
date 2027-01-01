# Changelog

## 1.1.1 (2027-01-01)

### Fixed

- On a Mac, an upgrade could stop the hourly sync. At login macOS ties a background job to the
  exact program it starts, and the job started fastsecrets itself. It now starts through
  `/bin/sh`, which an upgrade does not change.
- `fastsecrets verify` and `fastsecrets sync status` name a job that macOS stopped, one that
  is not loaded, and one the next upgrade could stop, with the command that fixes it.
- `fastsecrets sync install` keeps the edits you made in this install's LaunchAgent file, such
  as an added environment variable. It used to write the file anew. To start over, run
  `fastsecrets sync remove` first.
- From this version on, `fastsecrets update` converts an older job before it upgrades.

**If a Mac of yours runs the hourly sync:** run `fastsecrets sync install` once after
upgrading to 1.1.1. The upgrade to 1.1.1 itself can still stop an older job, and that command
starts it again in the new form. Nothing changes in the store, the keys or the speed of a read.

## 1.1.0 (2026-12-31)

### Changed

- Reads with a key file are faster. The key is prepared once per run and kept, instead of
  once for every scope tried (`src/pq/hybrid.rs`), and the `ml-kem` crate, which does the
  ML-KEM-768 arithmetic, is 0.3.8 instead of 0.3.4. New keys and store files are still made
  by the `age` crate, and nothing changes in the store, the key file or any command.
- For Rust code that uses the crate as a library: `pq::FileKey::identity()` returns the new
  `pq::Identity`, which implements `age::Identity`, in place of `age::pq::Identity`.
- Finding a name in a large scope is faster.
- On Linux, a read no longer builds the list of names for the index, which only a Mac keeps.
- Building from source needs Rust 1.89 (it was 1.88).

Median time of one `get` with a key file, program start included, back to back with 1.0.1:

| Store | 1.0.1 | 1.1.0 |
|---|---|---|
| Linux x86-64 cloud VM, one scope | 0.98 ms | 0.72 ms |
| Linux x86-64 cloud VM, five scopes | 2.34 ms | 1.25 ms |
| Linux x86-64 cloud VM, one 1.2 MB scope | 15.9 ms | 4.0 ms |
| Mac (M5 Pro), one scope | 3.04 ms | 2.96 ms |
| Mac (M5 Pro), five names from five scopes | 3.35 ms | 3.04 ms |
| Mac (M5 Pro), one 1.2 MB scope | 8.68 ms | 7.67 ms |

Reads with a Mac chip key do not go through the new code. How it was measured:
[docs/pqc/evidence/v1.1.0/](https://github.com/abe238/fastsecrets/tree/main/docs/pqc/evidence/v1.1.0/).

## 1.0.1 (2026-12-11)

### Fixed

- `list`, `log` and `login list` work on Linux systems without `column`, such as Debian
  slim; they line up their output with awk there.
- Saving a secret or a login, and `get --copy`, work on systems that have `sha256sum` and no
  `shasum`. With neither, they stop with one line that says so.
- On a system without `perl` or `cmp`, a save says which one to install. Without `perl` it
  used to say that another edit held the store; without `cmp`, that the file did not decrypt
  back.
- Access-log seals work without Perl's Digest::SHA module, which Fedora packages apart from
  `perl`. A save there used to print a Perl error and leave the seal out.
- `fastsecrets log` exits 0 after it prints the log. It used to exit 1 until the log had
  rotated once.

### Changed

- The `p521` dependency is 0.14.1 (RUSTSEC-2026-0662). 1.0.0 is not affected: the advisory is
  about P-521 signing, which fastsecrets does not use.

## 1.0.0 (2026-12-09)

### Breaking

- 1.0.0 is a fresh start: it does not read a 0.x store, and no further 0.x releases are
  planned. Move a 0.x store by hand with the
  [upgrade page](https://github.com/abe238/fastsecrets/blob/main/docs/upgrade-from-0.x.md).
  While this machine has no 1.0.0 store and `~/.config/fastsecrets` is a folder, commands
  print one line that points there.
- Post-quantum only. Every store file is encrypted with one of age's two post-quantum
  hybrids: ML-KEM-768 with X25519 for key files (`age1pq1...`), ML-KEM-768 with P-256 for Mac
  chip keys (`age1tagpq1...`). A store file with a classic key's entry, an unknown entry
  type, more than one filler entry, a passphrase file, or a header over 65,536 bytes is
  refused before any key is used on it. A classic key file is refused too.
- New default paths and names: the store is `~/.fastsecrets/store`, the key
  `~/.fastsecrets/key.txt`, the state folder `~/.fastsecrets/state`, and the variables are
  named `FASTSECRETS_*` (`FASTSECRETS_DIR`, `FASTSECRETS_KEY`, `FASTSECRETS_STATE_DIR`,
  `FASTSECRETS_BACKEND`, `FASTSECRETS_AGENT`, ...). The 0.x names for paths, keys and options
  have no effect.
- A store has a `format` file that holds `1`. `fastsecrets init` writes and commits it. A
  store folder without one, or with anything else in it, is refused with one line.
- fastsecrets runs no `age` program. The binary reads and writes every store file, and the
  bash side calls the binary for it. The 0.x option that named an `age` binary for other key
  types is gone.
- The helper scripts install into `<prefix>/libexec/fastsecrets/<version>/`. 0.x installed
  them flat in `libexec/fastsecrets/`. Installing 1.0.0 with the install script or
  `setup-libexec` leaves those files in place; a Homebrew upgrade removes them.
- With no store, a usage error in a command handed to the bash scripts that reads or changes
  the store (`set`, `rm`, `list`, `edit`, `purge`, `login`, `load`, `verify`, `export`,
  `log seal` and `log verify`) now exits 1 with the line that says there is no store (and,
  when a 0.x store is at `~/.config/fastsecrets`, the line that points to the upgrade page).
  It used to exit 2 with the usage text.
- Chip keys are made by fastsecrets' own helper and need macOS 26 or newer and a Secure
  Enclave. Elsewhere `key new` makes a key file and says why. macOS 15 is the oldest system
  tested.
- `recovery init` makes a post-quantum key, writes it to `~/fastsecrets-pq-recovery-key.age`
  unless given `--out FILE`, and makes the passphrase for you (`--own-passphrase` to type your
  own). It checks that this machine can push to the store's remote before it changes
  anything.
- Scope names: lowercase letters, digits, `_` and `-` only, not starting with `-`, and not a
  Windows device name (`con`, `prn`, `aux`, `nul`, `com0` to `com9`, `lpt0` to `lpt9`). Any
  other name is refused with one line; in a store you pulled, rename it and
  `recipients/NAME.txt` to a scope name with `git mv`.

### Added

- `fastsecrets rekey`: re-encrypts every scope this machine reads to its current recipients
  list, one commit per store file. For the person only: refused in an agent's shell. When no
  recovery key is recorded and a recipients list it re-encrypted holds a chip key, it warns
  on standard error; the exit code does not change.
- Fast chip reads, `fastsecrets chip-helper on|off|status`: with a chip key, a helper that
  stays running for the user and exits after 10 minutes without a read. On by default;
  `chip-helper off` writes the marker `chip-helper.off` in the state folder, and
  `chip-helper on` removes it. Only a native `get` or `run` starts the helper: never the
  hourly sync job, a bash command's read, or a read as root. `key new` and `init` say on
  standard error that the helper stays running, and how to turn it off, when they make a
  chip key.
- The processor's data-independent-timing mode is switched on around secret-key work, where
  the processor has it: Apple silicon, and arm64 Linux where the kernel reports it.
- `sync status` and `verify` name a 0.x hourly job until `fastsecrets sync install` replaces
  it.
- `fastsecrets init` commits a `.gitattributes` holding `* -text`: git never changes a store
  file's line ends, so the store also works from a machine whose git has `core.autocrlf=true`.
- `verify` fails in two new cases: no recovery key is recorded and a recipients list holds a
  chip key; or a recovery key is recorded and a recipients list lacks it. It prints each
  control byte in a file name as `?`, and names a recipients list whose name is not a scope
  name.

### Changed

- The Mac binary loads Security.framework and CoreFoundation the first time a chip key is
  used; 0.6.0 linked them at launch. Measured on an Apple M5 Pro against the same code built
  the old way, back to back at p50, a chip read with the helper that stays running is
  0.67 ms faster and a key-file read 1.02 ms faster (after 2 s of rest the chip read was
  0.69 ms slower in that run; `docs/pqc/evidence/t16-rc/`).
  `cargo install` builds the same; `--features prelink-frameworks` gives the old linking.
- With no store, `verify` and `log verify` print the line that says there is no store on
  standard error (and, when a 0.x store is at `~/.config/fastsecrets`, the line that points
  to the upgrade page).
- `fastsecrets init`'s first commit holds only its own files. In 0.6.0 it took everything
  staged in a prepared repository, so a file staged there and then deleted from the folder
  went into the store's first commit.

### Known limits

- No outside party has audited the Rust post-quantum code. It passes the NIST and Wycheproof
  vectors for ML-KEM-768, a cross-check against AWS-LC, and round trips with stock age. The
  README's security model says where it runs, and what the timing test (T22) did and did not
  cover.
- `recovery init`'s push check was tried only with remotes on the same disk. It can end with
  exit 1 after all its work is pushed (a second run finishes), and a `recovery.pub` that a
  `.gitignore` rule matches stops every run until the rule is removed.
- Values that sat in a 0.x store stay in that store's git history under the 0.x keys
  (classic ones by default).

## 0.6.0

### Added

- `fastsecrets update`: upgrade to the latest release the way this copy was installed:
  `brew upgrade abe238/tap/fastsecrets` for Homebrew, `cargo install fastsecrets --version X`
  then `setup-libexec` for Cargo, and that release's `install.sh` (sha256-checked) for the
  prebuilt tarball. It does nothing when already current, never downgrades a newer local
  build, and checks the binary reports the new version afterwards. `--check` only reports
  (exit 3 when a newer release exists). The store and keys are not touched.

  ```bash
  fastsecrets update --check
  fastsecrets update
  ```

## 0.5.0

### Known limits

- Every agent-shell rule below is an environment check: a guardrail, never a security
  boundary. An agent that unsets the variables (`CLAUDECODE`, `CODEX_THREAD_ID`,
  `SECRETS_AGENT`, ...) gets past it.
- Run-only secrets can still leave by a copy route: an agent can read the opt-in keychain
  cache with `security`, or `run` a command that prints or writes the value in another form
  (base64, say). Values shorter than 6 bytes are not masked, and a machine still on 0.4
  reads the mark as a comment and serves the value.
- A new `machine-id` in the state dir starts a new seal chain: `log verify` checks only the
  current seals file; the old one stays in the store and its history.
- Seals are rewritable by anything that can push: a seal line rewritten or added and pushed
  with git shows only in the history of `audit-seals/` (`git log -p`). A seal also cannot
  stop edits to lines not sealed yet, or to the log and seals together before a push.

### Added

- `run --env-file FILE`: a committed file of `VAR=fastsecrets://NAME` lines (no values) says
  which secrets a command gets. Any other line is refused with its file and line number,
  never echoed (exit 2).

  ```bash
  fastsecrets run --mask --env-file .fastsecrets -- npm test
  ```

- Agent shells cannot destroy secrets: `rm`, `login rm`, `purge` and `edit --reencrypt`
  refuse with exit 1 and one line naming the command for the person to run. `set` and
  `login set` refuse the same way after a machine was removed from `recipients/` and before
  the person re-encrypts, and an agent's write leaves expired secrets in place.

  ```bash
  SECRETS_AGENT=1 fastsecrets rm OLD_TOKEN
  ```

- Run-only secrets: `set NAME --run-only` marks a secret an agent may use only through
  `run`. In an agent shell `get`, `get --copy` and `load --render` refuse it, and `run`
  masks it and refuses `--no-mask`. `list` shows a `RUN_ONLY` column; only the person
  removes the mark with `--no-run-only`.

  ```bash
  fastsecrets set DB_PASSWORD --run-only
  ```

- Access-log seals: `set`, `rm`, `login`, `purge`, `load` after a pull and the new
  `log seal` add the log's length and sha256 to `audit-seals/<machine-id>.txt` in the store
  and push it. `log verify` rechecks every seal and compares them with the copy last
  fetched from the remote. No seal is written on top of, or pushed from, a seals file
  changed outside fastsecrets. `log seal --restart` (refused in an agent shell) starts a
  new chain.

  ```bash
  fastsecrets log verify
  ```

- `scripts/agent-eval.sh` and `docs/AGENT-EVAL.md`: a manual leak eval that gives
  `claude -p` and `codex exec` the skill and a dummy store, runs eight tasks, and scans
  every output and session file for the values.

  ```bash
  scripts/agent-eval.sh --only cc --tasks "api direct"
  ```

### Changed

- README: trailing shell comments sit on their own line (zsh without `interactivecomments`
  passes them as arguments when pasted); each `AGENTS.md` bullet is one line.

## 0.4.1

- `verify` finds a post-quantum age key inside the store folder.

## 0.4.0

- First public release.
