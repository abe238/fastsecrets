# fastsecrets: design

The `fastsecrets` binary reads one or more secrets from the store (`get`, sections 1 to 5) and starts
a command with them (`run`, section 8). Every store file is an [age](https://github.com/FiloSottile/age)
file (age is a small, widely used open-source file encryption format) whose entries each use one of
two post-quantum hybrids: ML-KEM-768 with X25519 for a key file, ML-KEM-768 with P-256 for a Mac chip
key (section 3); one file can hold both kinds. The binary is also the front door for every other command, which it hands to the bash
side in `libexec/fastsecrets/` (section 9), and the bash side reads and writes store files through
the binary's hidden operations (`_decrypt`, `_encrypt`). The bash side remains the source of truth
for behavior. `get` and `run` never touch the macOS keychain or git, and only read the store files.

Targets: Mac p50 < 10 ms with a key file, Linux server p50 and p99 < 5 ms. A chip-key read on a Mac
is held to within 4 ms of 0.6.0's instead (plan T16; 11.92 ms in the 1.0.0 release run). Gate
definitions in section 7.

## 0. Hard rules for anyone building or testing this
- Never read the real store (`~/.fastsecrets/store/store`), real identity (`~/.fastsecrets/key.txt`), real state
  dir (`~/.fastsecrets/state`) or the keychain. Tests build their own temp store, temp keys, temp state dir.
- Never print a secret value, a private key or an ECDH result. Fixtures use dummy values only.
- Tests write only to temp dirs. Do not commit, push, or install anything.
- Chip keys on a machine with no Secure Enclave: a build with the feature `insecure-test-keys-never-ship`
  and a helper built with `scripts/build-chip-helper.sh --test-keys` (the P-256 half is a software
  key). Tests only; `scripts/package.sh` refuses such a binary.

## 1. CLI contract
- `fastsecrets get NAME` -> value bytes on stdout, no trailing newline. Exit 0 found; 1 missing, empty,
  expired, unreadable, duplicate; 2 usage (including an invalid NAME).
- `fastsecrets get NAME1 NAME2 ...` -> `NAME=value\n` per name, in the order given. All-or-nothing:
  every name is resolved and checked first; on any failure nothing is printed, exit 1 (2 if any name is
  invalid), stderr names the failing NAME. Duplicate NAMEs in the request are allowed and printed twice.
- Run-only: in an agent shell (`audit::agent_shell`, the same variables as `_agent_shell`) a name whose
  scope marks it run-only (section 2) is refused: exit 1, nothing printed, one line per such name pointing
  at `fastsecrets run NAME -- COMMAND`, no access-log line. Several names: all or nothing, as for any
  failure. Outside an agent shell the mark changes nothing. An environment check: a guardrail against a
  mistaken print, never a security boundary.
- `--deadline-ms N` (optional, off by default): watchdog thread; if it fires before output starts, exit 1
  with "deadline exceeded" and print nothing. Output is assembled in memory and written with one
  `write_all` after the watchdog is disarmed.
- `-h/--help`, `-V/--version`. Unknown option: exit 2.
- An identity file this tool cannot use natively: exit 1, nothing printed (section 4).
- A stderr or stdout whose reader is gone never changes the exit code: a message that cannot be written
  is dropped (0.3.0 and earlier aborted there, because `eprintln!` panics on a failed write).

## 2. Parity with `libexec/fastsecrets/fastsecrets-get` `_from_store` (the bash store path is the oracle)
Environment, with EMPTY treated as UNSET (bash `${VAR:-default}`):
`FASTSECRETS_DIR` (default `$HOME/.fastsecrets/store`), `FASTSECRETS_KEY` (default `$HOME/.fastsecrets/key.txt`),
state dir = `FASTSECRETS_STATE_DIR` or `$HOME/.fastsecrets/state`.
`FASTSECRETS_BACKEND` is ignored (documented difference: this tool always reads the store).
- NAME: non-empty, bytes in `[A-Za-z0-9_]`, first byte not a digit. Else exit 2.
- Scopes: entries of `$FASTSECRETS_DIR/store/` whose name ends in `.env.age` and does NOT start with `.`,
  byte-sorted (bash glob order in the C locale). None at all: exit 1.
- Read each scope file ONCE into memory; hash and decrypt the same bytes.
- Decrypt each scope with the one key in `FASTSECRETS_KEY` (section 3). A scope with no entry for this
  key is "not ours": skipped. A scope the store file policy refuses (section 3) stops the whole read:
  exit 1, one line naming it. If no scope is readable: exit 1.
- Plaintext is raw bytes. Split on `\n` only (keep `\r`). No UTF-8 requirement anywhere.
- Match: the FIRST line whose bytes start with `NAME=`; value = rest of that line. Bash captures values via
  command substitution, which drops NUL bytes: remove NUL bytes from the value to match.
- Found in more than one readable scope (empty values count): exit 1, list the scopes.
- Expiry: in the scope where found, the FIRST line whose whitespace-split fields satisfy
  `$1 == "#@expires"` and `$2 == NAME` (leading spaces/tabs allowed, extra fields ignored, awk semantics).
  If `$3` is all digits and now >= `$3`: exit 1 (expired). If `$3` is not all digits: no expiry
  (even if a later matching line is numeric).
- Run-only: in the scope where found, any line whose fields satisfy `$1 == "#@runonly"` and `$2 == NAME`
  (same awk field rules as expiry; written by `fastsecrets set NAME --run-only`). Read in the same single
  pass over the plaintext as the expiry line (`store::find_meta`; bash: the one awk in `_from_store`), so a
  marked or unmarked read costs no second decrypt or scan. Expired, empty and duplicate are decided first.
  The environment is looked at only when the mark is present. 0.4.x reads the line as a comment: it serves
  the value to anyone, keeps the line when it re-sets the value, and leaves it behind on `rm`.
- Empty value after NUL removal: exit 1.
- Access log, best effort (failure never fails a read): for each successfully printed name append one line
  to `$STATE_DIR/access.log`: `UTC-time \t op \t name \t agent-tag \t PPID:parent-basename \t cwd \n`,
  time `%Y-%m-%dT%H:%M:%SZ`, op = `$_FASTSECRETS_AUDIT_OP` or `get`, control characters replaced by `?`,
  agent tag exactly as `_agent_tag` in `libexec/fastsecrets/_fastsecrets-lib`. Rotate to `access.log.1` when > 1 MiB.
  The reader never reads or writes access-log seals (`audit-seals/` in the store): bash commands that
  hold the store lock add them (`set`, `rm`, `login`, `purge` in the commit they push; `load` after a pull
  and `log seal` as their own pushed commit), and `log verify` checks them (`_seal_pl` in `_fastsecrets-lib`). This format and the rotation rule
  are what they hash, so neither may change without them.
  Create the state dir 0700 if missing; open with O_APPEND; umask 077. Parent basename via
  `proc_pidpath` (macOS) or `/proc/PPID/comm` (Linux); never fork `ps`.
- Process hygiene: umask 077, `RLIMIT_CORE` soft 0, value buffers zeroized, no value in argv/env of children.
- Documented differences: no keychain cache (so the bash cache markers `stale`, `store-only`, `loaded`,
  `expires`, `run-only` do not apply and a stale cached answer is impossible); no `--copy`; error message wording may
  differ. Neither side needs the `age` CLI or a plugin, or runs an `age` found on PATH (section 4): the
  bash side reads store files through the binary's `_decrypt`.

## 3. Decryption
Native, in this binary: no `age` program and no plugin process. The `age` crate (=0.13.0, default
features off, feature `armor`) parses the header, checks the header MAC and decrypts the payload. No
classic key type is compiled in: a doc test in `crates/core/src/lib.rs` shows that one does not build.
- The store file policy (`pq::check` in `src/pq/mod.rs`, plan D3 and D14) is checked on the same bytes
  that are then decrypted, before any key is used on the file:
  - the header (first byte through the MAC line) holds at most 65,536 bytes;
  - no passphrase (`scrypt`) entry;
  - every entry is `mlkem768x25519` (a key file) or `mlkem768p256tagv2` (a chip key), except at most
    one filler entry (a type ending in `-grease`, which age writes);
  - at least one post-quantum entry.
  A file that breaks the policy is refused with a one-line reason, and a read stops on it (section
  2). A file that is not an age file at all, or is damaged, is unreadable.
- An ASCII-armored file is read too, by Go age's own rules (`src/pq/armor.rs`).
- The key file (`src/keyfile.rs`) holds one key; comments and blank lines are allowed:
  - a post-quantum file key (`AGE-SECRET-KEY-PQ-1...`), for `mlkem768x25519` entries: Linux, Macs
    without a chip key, and the recovery key. Entries are opened by this project's own code
    (`src/pq/hybrid.rs`; ML-KEM-768, X25519, the hashes and ChaCha20-Poly1305 come from the crates age
    uses). It expands the 32-byte key once per read, whatever the number of scopes, and
    keeps it, where `age::pq::Identity` (used up to 1.0.1) expands it again for every entry it tries. It
    gives the answers `age::pq::Identity` gives, refusals included (`crates/core/tests/hybrid.rs`).
    Making keys, working out a key's recipient and writing files stay with the `age` crate;
  - on a Mac, a post-quantum chip key, in the layout age-plugin-se 0.3.0 writes. Both private halves
    stay in the Secure Enclave; the file holds what lets this Mac's chip use them.
  A classic key, a classic chip key or two keys are refused, with a reason that names line numbers
  only, never the file's content.
- A chip read (`src/chipread.rs`, plan 5.4 and D21), for one file, after the policy: the entries that
  carry this Mac's tag and a valid P-256 share (none: "not ours", and no helper starts), at most 4;
  the ML-KEM-768 step for all of them in one request to the chip helper (`_fastsecrets-chip`, Swift,
  because Apple offers the Secure Enclave's ML-KEM only through CryptoKit; the helper that stays
  running or one per read, section 10), while the binary does each P-256 step itself through
  Security.framework. Both public halves are checked against the key file before any secret is used.
  Then the binary joins the two secrets and opens the entry. The failure rules are in
  `src/chipread.rs`.
- An entry type this key has no identity for belongs to someone else: the scope is "not ours".

## 4. No PATH search: fail closed
0.1.x handed anything unexpected to the first `age` found on PATH, and later 0.x versions to one named
binary. Both are gone: fastsecrets runs no `age` program and no plugin, from PATH or anywhere else.
- A key file this tool cannot use (section 3), or one that does not parse: **nothing is read**. Exit 1,
  nothing on stdout, one stderr line that says why.
- A store file the policy refuses (section 3): the read stops. Exit 1, one line naming the file.
- A chip read that fails (the chip, the helper, or a check on its answer; `src/chipread.rs`): the read
  stops. Exit 1, nothing on stdout, one stderr line per name that names the scope and the reason.
- A store file that is not an age file, or is damaged (truncated, changed header, MAC or payload):
  unreadable, skipped, exactly as bash skips a scope `_decrypt` cannot read. Other scopes still answer.
  Such a store is never cached in the index.
- `$STATE_DIR/fast.log` gets one line per event: `refused SCOPE: reason`, `chip read failed SCOPE:
  reason`, `unreadable SCOPE: reason`, and `slow read` for a read over 50 ms (time, reason,
  duration in ms, names; never a value).
- Bash for the same inputs: `libexec/fastsecrets/fastsecrets-get` reads each store file through the
  binary's `_decrypt`, so it reads what this tool reads and runs no `age` program.

## 5. Scope index (macOS only; Linux always scans, it already meets its target)
Two scopes would cost two Secure Enclave requests. The index lets a warm read cost one.
- File `$STATE_DIR/fast-index`, 0600, format version 3. A file of version 1 or 2 (written by 0.x,
  which recorded files that 1.0.0 refuses as "not ours") is never trusted.
  Written via a unique temp file
  (`fast-index.tmp.<pid>.<random>`, O_CREAT|O_EXCL|O_NOFOLLOW, 0600) then `rename`.
- Header binds: canonical `FASTSECRETS_DIR`, SHA-256 of the `FASTSECRETS_KEY` bytes, and the byte-sorted list of
  `(scope filename, SHA-256 of its ciphertext)` pairs. Body: per readable scope, the de-duplicated set of
  names that have a `NAME=` line (empty values included). No values, no expiry data.
- Warm read: hash the identity and every scope file; header must match exactly. Then:
  - NAME in exactly one scope: decrypt only that scope, confirm NAME is really there (else full scan),
    apply expiry/empty rules from that plaintext.
  - NAME in two or more scopes: exit 1 (duplicate), zero SE requests.
  - NAME in no scope: exit 1 (not found), zero SE requests.
- Cold or mismatched: full scan of every scope, answer from it, then rewrite the index ONLY if every scope
  either decrypted cleanly or definitively had no entry for this key. Any SE error, unreadable
  scope or I/O error: do not write the index (a transient failure is never cached as absence).
- The header needs the canonical store path. Where it cannot be resolved (a sandbox that denies reading
  the parent directories) there is no index: every read is a full scan, silently.
- Unparseable or unreadable index, or one that is not a regular file (a FIFO would block): ignore it
  (full scan).
- Disclosure note: on the Macs the names are already stored in plaintext (keychain item names, the bash
  `loaded` file), so the index adds nothing new there. A same-uid process that edits the index can at most
  cause a wrong "not found" or skip the duplicate refusal; it can already use the machine key directly.

## 6. Build
- Crate at the repository root. Dependencies: `age` =0.13.0 (default features off, feature `armor`: no
  classic key type, no plugin) and `age-core`, `hkdf`, `sha2`, `sha3`, `chacha20poly1305`, `zeroize`,
  `libc`, `base64`, `p256`, `ml-kem` =0.3.8, `shake`, `x25519-dalek`; macOS: raw `extern "C"` to Security.framework and
  CoreFoundation. No async, no clap, no serde. `Cargo.lock` committed. Rust 1.89 or later (the highest
  `rust-version` among the locked dependencies).
- Release profile: opt-level 3, lto = true, codegen-units = 1, panic = "abort", strip = true.
- macOS, two builds of the same code (`se_macos.rs`):
  - default, the build the release ships (1.0.0 and later): Security.framework and CoreFoundation are loaded
    with `dlopen` (absolute system paths) the first time a Secure Enclave key is used, and a software-key read never
    loads them. Before loading, it sets `__CF_USER_TEXT_ENCODING` to
    CoreFoundation's own default (`0x<uid>:0x0:0x0`) when the variable is absent, which avoids a slower
    CoreFoundation start (0.85 to 1.17 ms at the median in the 1.0.0 release timing run, `docs/pqc/evidence/t16-rc/`; cause not traced); `run` never passes that on (section 8).
  - feature `prelink-frameworks` (the default through 0.6.0): Security.framework and CoreFoundation are
    launch-time dependencies. Not shipped; kept so plan T16 can compare the two, and built and tested in CI.
  - Measured on an Apple M5 Pro (plan T16, `docs/pqc/evidence/t16-rc/`), p50, back to back: a chip read
    with the helper that stays running 11.92 ms against 12.59 ms, a key-file read 1.84 ms against
    2.86 ms, a chip read with one helper per read 16.45 ms against 16.55 ms (the default build's number first).
    After 2 s of rest, a chip read with the helper running: 19.80 ms against 19.11 ms.
  Both builds read both key types and give the same answers.
- Release targets (`.github/workflows/release.yml`): `aarch64-apple-darwin` and `x86_64-apple-darwin`
  (MACOSX_DEPLOYMENT_TARGET=14.0), `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.

## 7. Verification and gates
1. Unit tests: name check, bech32, the store file policy, expiry parsing, index
   read/write/invalidate, unique temp files. Mutations (`src/kat.rs`): the post-quantum files the real Go age CLIs
   wrote (`tests/fixtures`, made by `tests/harness/make-vectors.sh`), read with the committed test key.
   The core's tests cover single byte flips and cuts of the same files; `src/kat.rs` adds deleted,
   inserted and duplicated bytes and lines, and splices, at reader level.
2. Differential sandbox test (`tests/harness/differential.sh`): temp HOME, temp store, temp keys, temp state
   dirs for each tool. Oracle: `FASTSECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get NAME` (multi-name oracle = one bash
   call per name). Compare exit code AND stdout bytes (sha256) separately. Cases: found; not found;
   invalid names; duplicate across scopes incl. empty-valued duplicate; two `NAME=` lines in one scope;
   expired / not expired / non-numeric then numeric expiry / indented expiry; empty value; value with `=`,
   spaces, `\r`, UTF-8, non-UTF-8 bytes, NUL; 1 MB value; scope not for this key; no readable scope;
   missing store; dotfile scope ignored; empty env vars; index valid / stale after store change / scope
   added / scope removed / tampered / deleted / transient failure does not poison; multi-name all found and
   one missing. The keys are post-quantum key files the binary makes (`key new --file`). Sandbox only:
   nothing outside the temp dir is read.
3. Your own store, read-only, on your own machines: every name, exit code and sha256 equal between
   `FASTSECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get` and `fastsecrets get`, both with temp state dirs.
4. Timing (`tests/harness/bench.sh`), n >= 300 per case, p50/p95/p99/max and load average reported:
   - GATE Mac: warm index, one name, fresh process each call, a key file: p50 < 10 ms.
   - GATE Linux server: one name: p50 and p99 < 5 ms.
   - Reported, not gated: cold read (two SE requests), 20 concurrent reads (the SE is serialized),
     multi-name, under current load, a Linux box with a dummy store (`tests/harness/linux-fixture.sh`).
   - GATE Mac, post-quantum chip read against the released 0.6.0 (plan T16): `tests/chip_speed.rs`, see RELEASE-CHECKLIST.md.
5. Runs once under launchd and once over ssh on a Mac: no dialog, correct answer.
6. `tests/bash/run-all.sh` (bash suite) still passes once at the end.

## 8. `run`: a command with secrets (0.3.0)
`fastsecrets run [--mask|--no-mask] [--fd N NAME]... [--env-file FILE]... [--keep-env] [SPEC...] -- COMMAND [ARG...]`
`libexec/fastsecrets/fastsecrets-run` is the oracle; `tests/run.rs` mirrors `tests/bash/test-run.sh`. Still read-only on the store.
- SPEC: `NAME` or `VAR=NAME`, names as in section 2. All specs are checked before anything is read (exit 2).
  Then every name is resolved through the same read path as `get` (sections 2 to 5: expiry, duplicates,
  empty values, fail-closed identities, the scope index), all or nothing: one failure, exit 1, the reason per
  failing name on stderr, COMMAND not run. Several names cost one decrypt per scope, so one Secure Enclave
  operation when they sit in one scope and the index is warm.
- `--env-file FILE` (repeatable): a file that names secrets and holds no values, so a project can commit
  it. Grammar, per line (split on `\n`, a last line without one counts): empty or only spaces and tabs:
  skipped; first byte `#`: skipped; otherwise `VAR=fastsecrets://NAME`, VAR and NAME as in section 2, split at
  the first `=`, nothing trimmed. Refused, exit 2, before any secret is read, with `FILE:LINE:` and a fixed
  reason that never quotes the line (a literal value pasted by mistake must not reach a transcript), in this
  order: no `=` or a bad VAR; a value starting with `login:` or `fastsecrets://login:` (website logins only
  as command-line SPECs); a value without the scheme (a literal, quotes, `export VAR=...`); a bad NAME
  (also a trailing space or CR); a VAR given twice in one file. Also refused: a file that is not a regular
  readable file, a NUL byte anywhere in it, `--env-file` with no name or `--`.
  The files' entries become SPECs ahead of the command line's, file by file, wherever `--env-file` sits
  in the arguments, so "the last SPEC for a variable wins" makes a later file beat an earlier one and a SPEC
  beat every file. They are ordinary SPECs from then on: every one is read (all or nothing, also one that
  is overridden), logged, masked under its VAR. With a file, a SPEC on the command line is optional; with
  no entries and no SPEC it is the usual usage error. The bash `fastsecrets-run` implements the same
  grammar and messages (a login SPEC on the command line hands it the whole command, files included).
- Access log: one `run` line per SPEC, in order, written when every name resolved and before COMMAND starts.
  The index and `fast.log` are written before COMMAND starts too.
- No value on any command line: values go from the plaintext into the environment block or a pipe.
- Unmasked (the default outside an agent shell): this process becomes COMMAND with `execve`. No parent that
  held a value stays alive; the pid COMMAND runs under is the pid that was started.
  - Environment: the caller's, plus the requested variables (the last SPEC for a variable wins), minus
    every `FASTSECRETS_*` / `_FASTSECRETS_*` variable (a requested `FASTSECRETS_X` stays). `FASTSECRETS_AGENT`
    is kept: it is the caller's "an agent reads this output" flag and a nested call must still mask.
    `--keep-env` keeps them all. Consequence to know: with the store or key location overridden, a COMMAND
    that calls `fastsecrets` itself falls back to the default locations unless `--keep-env` is given.
  - macOS: CoreFoundation adds `__CF_USER_TEXT_ENCODING` to this process. COMMAND gets the caller's own
    entry or none.
  - COMMAND gets the caller's umask, soft core limit and SIGPIPE setting back (this tool works under
    077 / 0 / ignored).
  - COMMAND is looked up on the PATH that COMMAND will see (`/usr/bin:/bin` when unset). Not found: 127.
    Found but not executable: 126. A script with no `#!` line runs under `/bin/sh`, as with bash. The
    code is 126 or 127 also when nobody reads stderr (SIGPIPE is ignored for that one message).
- `--mask` (default in an agent shell, same variables as `_agent_shell`): this process stays as a filter.
  - COMMAND's stdout and stderr each go through their own pipe, thread and `mask::Masker`. Two independent
    pumps cannot deadlock on each other, and a slow reader on one stream never stalls the other. stdin is
    inherited untouched.
  - Matching: the exact bytes of each value of 6 bytes or more, longest value first, replaced by
    `[secret:VAR]` (`[secret:NAME]` for `--fd`). Correct when a value is split across any number of writes
    (unit test: every 2- and 3-way split and byte-at-a-time give the output of a single write).
    Values that overlap in the output (the end of one is the start of another, or a value overlaps its
    own repeat) are hidden as one region under the first one's marker; the scan continues inside a match.
  - Buffering bound: per stream, at most (longest value - 1) bytes are held between reads, and only while
    the end of the output so far is the beginning of a value; everything before that is written at once.
    The held bytes go out with the next write or at end of stream. Reads are 64 KiB.
  - It is an accidental-echo guard, not a security boundary: an encoded, truncated or interleaved form is
    not recognized, and COMMAND holds the value anyway.
  - Signals: SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGINT and SIGQUIT sent to this process are passed on to
    COMMAND, blocked across the fork so none is lost. In the foreground of a terminal SIGINT and SIGQUIT are
    not passed on, because the keyboard already delivers them to COMMAND (`tests/harness/run-tty.py`).
  - Exit status: COMMAND's; 128 + N when signal N ended it. One line per stream on stderr says how many
    values were hidden.
  - A reader that closes the pipe: the filter closes its side, so COMMAND gets the broken pipe.
  - As with bash, the filter waits for end of file, so a background process COMMAND leaves behind with the
    output open keeps it waiting. Once COMMAND itself has ended, the six signals get back the dispositions
    the caller had, so SIGTERM then ends the filter (and a SIGHUP ignored under nohup stays ignored). The
    pump threads keep the six signals blocked; COMMAND's pid is collected only after the handler is off
    (`waitid` with WNOWAIT first), so a signal is never passed on to a pid that could have been reused.
  - This process holds the values (as match patterns) until COMMAND ends. The environment block is zeroized
    right after the fork.
- `--fd N NAME` (N >= 3, repeatable): the value is written into a pipe, the write end is closed, and COMMAND
  inherits the read end as descriptor N: it reads the value, then end of file. The value is not in the
  environment. It is written before COMMAND exists, so it must fit in the pipe buffer; otherwise exit 1 and
  nothing runs. Measured on macOS 27 (Apple silicon): 4096 bytes fits, 100000 does not. Linux: not measured here.
  Every internal descriptor is close-on-exec; only N is passed on. N is inherited by whatever COMMAND
  starts, and the value waits in the pipe until somebody reads it: COMMAND should read N and close it
  first. The "does not fit" message does not state the value's length.
- Masking is off unless `--mask` is given or an agent variable is set. A tool wrapper that starts this
  command with a clean environment must pass `--mask` or `FASTSECRETS_AGENT=1`.
- Run-only names (section 2) run as any other name, masked. In an agent shell `--no-mask` with a run-only
  name is refused after the read and before anything starts: exit 1, one line per such name. The bash
  `fastsecrets-run` decides masking before its reads and passes `_FASTSECRETS_RUN_MASKED=1` to its own
  `fastsecrets-get` calls (never to COMMAND), which then serve a run-only name; `--copy` never does.
- Differences from `libexec/fastsecrets/fastsecrets-run`: always reads the store (no keychain); a website
  login SPEC (`VAR=login:SITE`) hands the whole command to `fastsecrets-run` (section 9); masking is streaming and
  exact across writes and lines (bash: one line at a time, perl); `--fd` and
  `--keep-env` exist; a bad SPEC is rejected before any read; the access-log caller is the real caller
  (bash logs its own `fastsecrets-run` process); message wording. Also:
  - an unmasked COMMAND given as a path that does not exist exits 127 (bash's `exec` builtin: 126); under
    `--mask` both exit 127;
  - the access log gets its `run` lines only when every name resolved; bash logs each name as it reads it,
    so a name read before a failing one is logged there and not here. A decrypt that happened and then
    failed leaves no trace here;
  - under `--mask` a signal sent to this tool is passed on to COMMAND (bash: the tool dies and COMMAND
    keeps running), and no job-status line ("Terminated: 15") is printed when a signal ends COMMAND;
  - a value that does not fit `--fd` leaves its `run NAME` lines in the access log although nothing ran;
  - overlapping values are hidden as one region (bash's filter shows the rest of the second value);
  - with both a bad command-line SPEC and a bad env file, this side reports the SPEC and bash the file
    (bash checks every file before any read, but each command-line SPEC only when it reads it).

## 9. The front door: one `fastsecrets` command
- The `fastsecrets` binary answers `get` and `run` itself, with no added startup work: the first argument
  is compared, nothing more, before the paths of sections 1 to 8 start. `version`, `-V`, `--version`,
  `help get`, `help run` and `setup-libexec` are native too, and so are the whole commands `key`,
  `recovery`, `rekey` and `chip-helper`, with their help. No arguments, `-h`, `--help` and `help`
  go to the bash `help`; when it is not installed, they print the native usage and exit 0. An option first (`fastsecrets --deadline-ms 5
  get NAME`) is the native `get`.
- Handed to the bash side: every other command in a fixed list (`init set rm list edit purge login load
  sync verify export log update help`), `get` with `--copy`, and a `run` with a website login SPEC
  (`VAR=login:SITE[:FIELD]`). The program is `<dir of the canonicalized current executable>/../libexec/
  fastsecrets/<version>/fastsecrets-<command>` (the binary's own version folder), started with `execve` and the arguments after the command, never
  looked up on PATH (the same rule as section 4). A name outside the list is a usage error (exit 2), so a
  command name never becomes a path. A missing script: exit 1 and a message naming the folder and how to
  install it. The script gets the caller's environment (macOS: the caller's own `__CF_USER_TEXT_ENCODING`
  or none, as in section 8) and SIGPIPE disposition; nothing was hardened before the hand-off. The agent
  variables pass through as they are, so the bash side's refusals in an agent shell (`rm`, `login rm`,
  `purge`, `edit --reencrypt`, an interactive `edit`, `export`, `recovery init`, and `set` or `login set`
  after a machine was removed from `recipients/` and before a re-encrypt) hold through the front door.
  `rekey` is the binary's own (`src/rekey.rs`) and refuses in a recognized agent shell itself, before its
  key check and the store lock: re-encrypting is how a machine is cut off, so the person runs it in
  their own terminal, on a machine that reads the scopes to move and is still on their lists (a list that drops this
  machine's key is refused, as `edit` refuses it). It re-encrypts each scope through `fastsecrets-edit --reencrypt`. No command the binary answers itself deletes anything, except `chip-helper off`,
  which removes only the helper's own files, and `chip-helper on`, which removes only the off marker
  (section 10).
- `setup-libexec` writes the bash side, embedded in the binary at build time, to that folder (each file to
  a temp name, then renamed into place). It exists for `cargo install`, which installs only `bin/`.
- Layout of an install: `<prefix>/bin/fastsecrets`, `<prefix>/libexec/fastsecrets/<version>/fastsecrets-<command>`,
  `_fastsecrets-lib` (sourced), `_fastsecrets-apply`, `_fastsecrets-export-write`, `_fastsecrets-old-job`,
  on a Mac the chip helper `_fastsecrets-chip`, and `VERSION`, which equals the crate version (unit test).
- Tests: `tests/frontdoor.rs` (a copied binary in a temp prefix with stand-in scripts: arguments, a
  symlinked binary, a missing folder with a decoy on PATH, unknown names, SIGPIPE, `setup-libexec`, and
  `init`, `set`, `get`, `run` and a login `run` on a fresh temp HOME with a software key, and the
  destructive commands refused with `FASTSECRETS_AGENT=1` or `CLAUDECODE=1` while `set` still works, except
  after a machine was removed from the recipients list).

## 10. Fast chip reads: a helper that stays running (on by default for a chip key)
- The setting is one marker, `chip-helper.off`, in the state folder (`FASTSECRETS_STATE_DIR`). It
  belongs to one user on one Mac and never goes into the store. The gate (`chipserve::marker`, the one
  function a read, `on`, `off` and `status` use) is an `lstat` of the marker's path: "not found" means
  on, the default; anything there (a regular file, a folder, a link, never followed) and any other
  `lstat` result (EACCES, ELOOP, ENOTDIR) means off, so the gate fails toward off. A wiped state
  folder turns fast chip reads on again (the default). With them off nothing in this section runs or
  listens; a read only looks at the marker's path. `fastsecrets chip-helper on|off|status` is answered
  by the binary (`src/chiphelper.rs`).
- `off` makes the state folder if it is missing (0700; an existing folder, or a link to one, used as it
  is), then the marker (`O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600; anything already at the path, of any
  type, counts as made), then does what the "What `off` removes" item below says. If the folder or the
  marker cannot be made, it exits 1 with one line naming the path and changes nothing else. It does
  this on every system and with any key: on Linux, or on a Mac with a file key, it writes the marker
  and prints its line. `on` needs a chip key on this Mac: with a file key, and on Linux, it says there
  is no chip key here and changes nothing. With one, it removes the marker (`unlink` for anything but
  a folder, a link as a link; `rmdir` for an empty folder; never recursive), then checks the path
  again with the gate: anything left, or an `lstat` that fails, is exit 1 with one line naming the
  path, and no "on" text. With no marker, `on` changes nothing and makes nothing. `on` and `off`
  refuse in a recognized agent shell (an environment check, a guardrail). `status` writes, removes
  and starts nothing, and never makes the state folder; it checks for a chip key first (as `on`
  does), and with none says fast chip reads do not apply here and shows neither the on nor the off
  text. With a chip key it says on (the default) or off, and when the gate reads off from something
  `off` did not make (not a regular file, or an `lstat` that failed), it names the path and says to
  run `chip-helper on`, or to remove it by hand if that fails.
- Where a user sees it: `key new` and `init`, when they make a chip key, say on standard error (never
  standard output, which holds the public key alone) that chip reads use a helper that stays running
  for the user and exits after 10 minutes without a read, and how to turn it off; with the marker
  already there, they say fast chip reads are off on this Mac instead.
- Who may start one: only a native `get` or `run` (`src/lib.rs`, the backend's "may start" flag). In
  the `run` folder's "missing" case only, such a read makes the state folder (as `off` does) and
  `run`, then starts the helper; a read with `run` present makes nothing. A hidden operation
  (`_decrypt`, which the sync job, `load`, `export`, `verify`, `list`, `edit`, `login`, `rm`, `purge`,
  the bash `get --copy` and the bash `run` with a login spec use) never starts a helper: it connects
  only when `run` passes its check and a socket is there, otherwise goes per-read, and never makes the
  state folder or `run`, never opens the lock file, never removes a socket and writes no
  `last-fallback`. On the chip-read path, a read with an effective user id of 0 is such a read too,
  native or not: its chip read never makes the state folder or `run` (a root-owned `run` would push
  the user's later reads per-read). The access log is separate and not covered by this rule: it is
  written to the state folder, made if missing, by any read that prints a name (section 2), so a root
  read can still leave a root-owned state folder, and the user's gate then reads off (its `lstat`
  fails), which `status` names. A read in an agent shell starts a helper like any other native
  `get` or `run`.
- The race with `off`: a read looks at the gate once, before it connects, so `off` can make the marker
  after that look. A read about to start a helper therefore looks at the gate again, fresh, right after
  it took the lock (both start paths: no socket, and a refused socket with the lock free); if the
  marker is there now, it frees the lock, starts nothing, leaves the socket for `off` and goes
  per-read. `off` makes the marker before it probes the lock, and the read took the lock before that
  second look, so either the read sees the marker or `off` finds the lock held, then stops that helper
  within its 2 seconds or says one is still running. This costs one more `lstat`, only on a read that is about to start a helper: an
  accepted departure from "a read with `run` present gains no system call".
- What runs: the chip helper (`_fastsecrets-chip`, the same program as the per-read helper, in its
  version folder) started with `serve` by a native chip read that finds none, fully detached (double
  fork, a session of its own, `/dev/null` for its standard files). No login item, no launchd job, so
  `off` leaves nothing installed. A read never waits for it to come up: that read goes the per-read way. The
  helper holds loaded handles for at most 4 wrapped ML-KEM keys that callers presented (the private
  halves never leave the chip); no file key, no value, no log. It exits after 10 minutes without a read
  (a connection that asks for no read, such as `status`'s probe, does not restart that clock), on an
  exit request, when its own program file changes, when one request takes over 5 seconds, and when its
  socket is gone or replaced (checked at each request and every 10 seconds).
- Who may connect: the socket is `run/chip-<version>.sock` in the state folder, so a binary never talks
  to another version's helper. Before use, the binary, the helper and `status` check `run`: a real
  folder (a link is not one), owned by the effective user, no group or other bits; and the socket path
  must fit `sun_path` (103 bytes and the final zero). If either fails, the option behaves as off and
  `status` says why. Each side asks the system for the other's user (`getpeereid`) and closes unless it
  is its own. Every request carries the wrapped keys: the helper acts only on keys the caller shows.
  Anything running as the same user may connect, the same line as the per-read helper and the chip
  itself; the helper adds no protection.
- One helper: it holds an advisory lock on `run/chip-<version>.lock` for its whole life (its start time
  is written in the file), so two reads at once start one helper, and the system drops the lock however
  the helper dies.
- The fallback rule: any doubt sends that read the per-read way, unchanged, and a read never fails or
  returns a different value because of the helper. The one exception is a deadline: with
  `--deadline-ms`, the served attempt can use up to a quarter of what is left (at most 250 ms) before
  the per-read path, so a read whose per-read path needs more than about three quarters of what is left
  can miss a deadline it would meet with the helper off (`budget` in `src/chipserve.rs`).
  Left alone: a slow answer (over 250 ms, or a quarter
  of what `--deadline-ms` leaves), a connection closed with no answer, a refused connection while the
  lock is held, and a failure of the binary's own P-256 step. The socket is removed (by a read that may
  start a helper), so the next read starts a fresh helper: garbage, an answer that fails a check,
  another user's helper, and a stale socket (refused, lock free). The reason word and the time go to
  `run/last-fallback` (by a read that may start a helper), except for a
  `run` folder that fails its check, and a socket path that is too long while there is no `run` folder
  (a read does not make one for it); `status` works those two out itself. `status` shows the last reason (a word outside
  the fixed list is not shown).
- What `off` removes, after it made the marker: when `run` passes its check, it asks this version's helper
  to exit (the helper removes its socket before it answers), waits up to 2 seconds for the lock to free,
  and removes the socket, `last-fallback`, the lock file and `run`. Another version's socket goes too,
  and its lock file when no helper holds it. A file `off` does not know stays, and `run` with it. A
  `run` that is a link or fails its check is left as it is, and `off` says so. A helper that does not
  answer (stopped as a whole process) keeps its lock: `off` makes the marker, removes the socket and
  `last-fallback`, leaves the lock file and `run`, and says a helper is still running. Once continued,
  that helper exits within 10 seconds (its socket is gone), and `off` again removes the rest. Something
  at the lock path that is not a regular file this user can read (a link, a folder) is no lock a new
  helper can take: `off` does not wait for it, leaves it and `run`, and says so; `status` says so too.
- Limits, said plainly: a read process that checked the marker before `off` made it can still, after
  `off` returns, write `last-fallback`, or make `run` and its lock file (a read that takes the lock as
  `off` finishes; the second look at the gate keeps it from starting a helper). Running `off` again
  clears what is left. The tests do not claim otherwise.
- Tests: the gate and the root rule as units (`src/chipserve.rs`, `src/chipserve_macos.rs`, which also
  shows a read that may not start a helper makes nothing, and that a read which takes the lock after
  the marker was made starts nothing); `tests/cli.rs` (usage, the agent shell, `off`
  making the folder and the marker or failing to, `status` with no chip key, a marker that is a link
  or a folder, `on` with a chip key removing a file, a link and an empty folder and refusing a folder
  that is not empty, a state folder that cannot be searched); `tests/frontdoor.rs` (the binary answers
  `chip-helper` and its help); `tests/key.rs` and `tests/chip_testkeys.rs` (what `key new` and `init`
  say, with and without the marker); and set B in `tests/chip_served.rs` with the test-keys helper (a
  hidden read that starts nothing and removes nothing, a native read that starts the helper, a live
  helper, a stopped one, the folder checks, other files in `run`, the idle clock).
