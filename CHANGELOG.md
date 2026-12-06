# Changelog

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
