# AGENTS.md

Rules for coding agents that use fastsecrets or work on this repository.

## Using fastsecrets (any project)

- Read a secret only through `fastsecrets run --mask NAME... -- COMMAND`. The value goes to COMMAND's environment; it is never printed and never on a command line.
- Never run a bare `fastsecrets get` or `fastsecrets login get`: the value is the output, and the output lands in your transcript. In a script, assign it: `v="$(fastsecrets get NAME)"`.
- Ask for every name a step needs in one `run` call (one decrypt per scope file, however many names). For voice and other hot paths, one call per step. When a project commits an env file (`VAR=fastsecrets://NAME` lines, no values), prefer `run --mask --env-file FILE`.
- Never put a value in a command line, a file, a commit, a log, a memory or a message. Never read `store/*.age`, the key file or the keychain directly. Never run `edit`, `export` or `recovery`: they are for the user at their own terminal.
- `fastsecrets chip-helper on` and `off` (fast chip reads, a helper that stays running, on by default for a chip key) are for the user at their own terminal too, and refuse in a recognized agent shell. `chip-helper status` is fine: it writes, removes and starts nothing. A chip read by `get` or `run` in an agent shell starts that helper like any other; it exits after 10 minutes without a read.
- Never delete or re-encrypt: `rm`, `login rm`, `purge`, `edit --reencrypt` and `rekey` (re-encrypts every scope this machine reads; re-encrypting is how a machine is cut off) are for the user too. In a recognized agent shell they refuse with one line naming the command; pass it to the user. That check reads environment variables: a guardrail only, so do not work around it. `set` refuses the same way after a machine was removed from `recipients/`, until the user re-encrypts.
- Run-only secrets (`fastsecrets set NAME --run-only`) are for `run --mask` alone: in a recognized agent shell `get`, `get --copy` and `load --render` refuse them and `run --no-mask` refuses them. You may set a new value or add the mark; removing it (`--no-run-only`) is for the user. Same environment check: a guardrail, never a security boundary.
- Never edit the access log or `audit-seals/` in the store. `fastsecrets log verify` checks the log against the seals that writes, `load` and `log seal` push; `log seal --restart` is for the user and refuses in a recognized agent shell (same environment check: a guardrail, never a security boundary). A seal shows a change to lines sealed and pushed; it cannot stop a shell from editing lines not sealed yet, or the log and seals together before a push, and a seal line rewritten or added and pushed with git shows only in the history of `audit-seals/`.
- To store a value, tell the user to run `fastsecrets set NAME` in their own terminal. Never ask them to paste a value into the chat.
- If a value appears in a transcript or log, say so plainly; the user rotates it at the provider, then stores the new one.
- Full rules for an agent: `skill/SKILL.md`.

## Working on this repository

- Layout: the Rust crate at the root (`src/`, `tests/*.rs`) is the `fastsecrets` binary: `get`, `run`, `key`, `recovery`, `rekey` and `chip-helper` native, everything else handed to `libexec/fastsecrets/fastsecrets-<command>` (bash, 3.2 compatible). `DESIGN.md` is the reader's contract; section 9 is the hand-off.
- Tests touch only temp dirs. Never read, copy, hash or list the real store (`~/.fastsecrets/store`), the real key (`~/.fastsecrets/key.txt`), the keychain, or any real credential. Fixtures use dummy values; the two `tests/fixtures/*.identity` files are test keys that protect nothing.
- Run the tests that cover what you changed while iterating, the full set once at the end:
  - `CARGO_BUILD_JOBS=4 cargo test`
  - `tests/bash/run-all.sh` (sandbox only). `FASTSECRETS_TEST_SYSTEM=1` adds the keychain, clipboard and Secure Enclave tests, which touch the real keychain search list, the real clipboard and the chip: only with the machine owner's say-so.
  - `tests/harness/differential.sh target/debug/fastsecrets`: the reader against the bash oracle, byte for byte.
  - `tests/install-local.sh target/release/fastsecrets`: install.sh end to end.
- Keep `libexec/fastsecrets/VERSION` and the `version` in `Cargo.toml` equal (a unit test checks). A new bash command needs its name in `COMMANDS` and `EMBEDDED` in `src/handoff.rs` and in `fastsecrets-help` (unit tests check the first two).
- Never add a PATH lookup to the reader or the hand-off. Never print a value or key material, even in a test failure message.
- Bash side: no associative arrays, no `readarray`; expand an empty array as `${a[@]+"${a[@]}"}` under `set -u`.
- No publishing, tagging or pushing without the maintainer. See `RELEASE-CHECKLIST.md`.
