# fastsecrets: design

The `fastsecrets` binary is a read-only Rust reader that reads one or more secrets from the
store, which is encrypted with [age](https://github.com/FiloSottile/age), a small, widely used open-source file encryption tool, as fast as the hardware allows (`get`, sections 1 to 5) and starts a command with them (`run`,
section 8). It is also the front door for every other command, which it hands to the bash side in
`libexec/fastsecrets/` (section 9). The bash side remains the source of truth for behavior. The reader
never touches the macOS keychain, git, or the store files (read only).

Targets: Mac p50 < 10 ms, Linux server p50 and p99 < 5 ms. Gate definition in section 7.

## 0. Hard rules for anyone building or testing this
- Never read the real store (`~/.fastsecrets/store/store`), real identity (`~/.fastsecrets/key.txt`), real state
  dir (`~/.fastsecrets/state`) or the keychain. Tests build their own temp store, temp keys, temp state dir.
- Never print a secret value, a private key or an ECDH result. Fixtures use dummy values only.
- Tests write only to temp dirs. Do not commit, push, or install anything.
- Temporary Secure Enclave keys for tests: `age-plugin-se keygen --access-control none --recipient-type tag -o $TMP/k.txt`
  (macOS only; delete the file after; nothing else persists).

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
- Decrypt each scope with the identities in `FASTSECRETS_KEY` (all non-comment, non-empty lines). A scope with no
  stanza for our identities is "not ours": skipped. If no scope is readable: exit 1.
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
Native for four identity types, with no `age` binary and no plugin process. Each is an `age::Identity`,
so the `age` crate (0.13.0) parses the header, verifies the header MAC and decrypts the payload.
An ASCII-armored file is read too, by Go age's own rules (`src/armor.rs`, a port of `armor/armor.go` and
of the detection in `cmd/age/age.go`, the same in 1.3.2 and 1.4.0): blank lines before the BEGIN line (up
to 1024 bytes, Unicode white space), less than 1024 bytes of white space after the END line, lines of 64
columns with one short last line, strict base64, LF or CRLF. The age crate's armor reader is not used:
it rejects a blank line before the BEGIN line and accepts trailing data that Go rejects, and a scope that
`age -d` reads and this tool skips is a wrong "not found" and a duplicate that is not refused (0.3.0).
- X25519 (`AGE-SECRET-KEY-1...`): the crate's identity. All of Linux, the recovery key, test keys.
- Post-quantum hybrid (`AGE-SECRET-KEY-PQ-1...`, what `age-keygen` 1.4.0 makes by default): the crate's
  `age::pq::Identity` (`mlkem768x25519` stanza).
- Secure Enclave (`AGE-PLUGIN-SE-1...`, macOS only, classic P-256 key, access control `none`). A port of
  the identity side of age-plugin-se 0.3.0 (Plugin.swift). Three stanza types are unwrapped, so files
  written before and after the age 1.4.0 format change both read during a transition:
  - `p256tagv2`: what age 1.4.0, the age crate 0.13 and plugin 0.3.0 write for an `age1tag1` recipient.
  - `p256tag`: what age 1.3.x wrote for it.
  - `piv-p256`: what the plugin writes for an `age1se1` recipient.
  Steps:
  1. Pre-pass, as the plugin does before unwrapping: every stanza of a recognized type (`piv-p256`,
     `p256tag`, `p256tagv2`, `mlkem768p256tag`, `mlkem768p256tagv2`) must have 2 arguments in canonical
     unpadded base64, a tag of 4 bytes, a share of 33 / 65 / 65 / 1153 / 1153 bytes and a body of 32
     bytes. One malformed recognized stanza: the file is unreadable (the plugin answers with an error
     for the file and `age -d` fails). No key operation happens.
  2. Load: `SecKeyCreateWithData(handle, {EC, private, tokenID SecureEnclave, kSecAttrTokenOID("toid"): handle})`.
     Own public key: compressed 33 bytes from the `# public key: age1tag1...` or `age1se1...` comment
     (other `# public key:` comments, such as the one above an X25519 key in the same file, are
     ignored); x9.63 from `SecKeyCopyPublicKey` + `SecKeyCopyExternalRepresentation`. Both must
     describe the same point, else the read fails closed (section 4).
  3. Tag, per stanza. `rh = SHA256(pub33)`:
     `piv-p256`: `rh[0..4]`.
     `p256tag`: `HKDF-Extract(salt = "age-encryption.org/p256tag", ikm = share || rh[0..4])[0..4]`.
     `p256tagv2`: `HKDF-Extract(salt = "age-encryption.org/p256tagv2", ikm = share || rh)[0..4]` (the full hash).
     Tag mismatch: not ours, no SE request.
  4. Share. Tag types: an uncompressed point (04). `piv-p256`: a compressed point (02/03), decompressed
     with the `p256` crate. Any other encoding or a point not on the curve: that stanza is skipped (the
     plugin reports an error for it and moves on) with no SE request, and the file is not cached as
     "not ours".
  5. `dh = SecKeyCopyKeyExchangeResult(key, ECDHKeyExchangeStandard, share-as-public-key, {})`. On error:
     one retry after 30 ms (access control is none, so no prompt can occur); a second error fails the
     read closed (section 4).
  6. Tag types: HPKE base mode, written out because the `hpke` crate needs the private scalar:
     DHKEM(P-256) Decap, suite_kem = `"KEM" || 00 10`,
     `shared = LabeledExpand(LabeledExtract(salt="", "eae_prk", dh), "shared_secret", share || pubX963, 32)`;
     key schedule with suite = `"HPKE" || 00 10 || 00 01 || 00 03` and info = the stanza type's label
     (`age-encryption.org/p256tag` or `age-encryption.org/p256tagv2`):
     `ks = 0x00 || LabeledExtract("", "psk_id_hash", "") || LabeledExtract("", "info_hash", info)`,
     `secret = LabeledExtract(shared, "secret", "")`, key = LabeledExpand(secret, "key", ks, 32),
     nonce = LabeledExpand(secret, "base_nonce", ks, 12). Labeled* use the "HPKE-v1" prefix and a
     2-byte big-endian length, exactly as `HPKE.swift`.
     `piv-p256`: key = `HKDF-SHA256(ikm = dh, salt = share33 || pub33, info = "piv-p256", 32)`, nonce = 12 zero bytes.
  7. ChaCha20-Poly1305 open(body, key, nonce, aad = empty) -> 16-byte file key. Open failure: try the next
     stanza. Like the plugin, every stanza for us is tried and the last one that opens wins.
  8. Limit: at most the first 4 stanzas that carry our tag are tried in one file. The tag is computed
     from public data, so a planted header could otherwise carry any number, each one a Secure Enclave
     operation on every read (a file with a stanza that does not open is never cached). age writes one
     stanza per mention of a recipient (measured: 5 for a recipient given 5 times, age 1.3.2 and
     1.4.0) and each of them opens, so an honest file is read from its first stanza. A file where the
     tried stanzas do not open is "not ours" and never cached, as before, and `fast.log` now names it
     (`unreadable SCOPE: a stanza with this key's tag does not open`). What remains: each planted file
     still costs up to 4 operations per read. Ceiling: a stanza of ours after 4 others with our tag
     that do not open is not reached (the plugin would reach it); no writer makes such a file.
- Header size limit, every key type: an age header over 64 KiB is not handed to the age crate, whose
  header parser starts again from the first byte for every line it reads, so the cost grows with the
  square of the size (1.2 MB of stanzas took 5.6 s per read on an Apple silicon Mac). Such a file is unreadable (skipped, logged,
  never cached), like a file that is not an age file. Ceiling: `age -d` reads a larger header, so a scope
  with that many recipients would be skipped here; a file to 501 X25519 recipients is under the limit
  (unit test).
- Identity order as in Go age: native identities (X25519, post-quantum) in file order, then the SE.
- Stanza types this key file has no identity for (`mlkem768x25519` with an X25519 key, the `mlkem768p256tag`
  types with a classic SE key, anything unknown) belong to someone else: the scope is "not ours".
- Not supported natively: a post-quantum Secure Enclave identity (its ML-KEM key lives in the SE and is
  reachable only through CryptoKit), more than one SE identity, an SE key file whose `# access control:`
  is not `none`, plugin identities other than age-plugin-se, ssh keys, passphrase files.

## 4. No PATH search: fail closed, or one named binary
0.1.x handed anything unexpected to the first `age` found on PATH. That is gone: an `age` (or a plugin)
planted earlier on PATH could have read the ciphertext and returned anything. Now:
- The identity file holds something from the "not supported natively" list, or a line that does not
  parse, or is past Go age's limits (16 MiB, a 64 KiB line): **nothing is read**. Exit 1, nothing on
  stdout, one stderr line per name that says why and names `SECRETS_FAST_AGE`. Nothing is answered from
  the identities that would have worked, because a scope only the unsupported identity can read could
  hold a duplicate, and bash would refuse where a partial read would answer.
- A Secure Enclave key that fails to load, reports another public key than the comment, or fails ECDH
  twice: the same, exit 1.
- A scope the age format rules out for every implementation (not an age file, truncated, changed header,
  MAC or payload, a malformed recognized stanza): unreadable, skipped, exactly as bash skips a scope
  `_decrypt` cannot read. Other scopes still answer. Such a store is never cached in the index.
- `SECRETS_FAST_AGE=/absolute/path/to/age` (empty means unset) turns the first three cases into a
  delegation: `SECRETS_FAST_AGE -d -i "$FASTSECRETS_KEY"`, ciphertext on stdin, stdout captured in memory. It
  must be an absolute path to an executable regular file; anything else fails closed. PATH is never
  searched. The child runs with `PATH` set to the directory of that binary and nothing else, so age
  finds a plugin (`age-plugin-se`) only when it sits next to it (Homebrew: both in `/opt/homebrew/bin`).
  Not zero exit: the scope is unreadable. A delegated read is never cached in the index.
- `$STATE_DIR/fast.log` gets one line per event: `refused ...`, `delegated SCOPE: reason`,
  `unreadable SCOPE: reason`, and reads slower than 50 ms (time, reason, duration ms, name; never a value).
- Bash for the same inputs: `libexec/fastsecrets/fastsecrets-get` reads each store file through the
  binary's `_decrypt`, so it reads what this tool reads, whatever age and plugins are installed, and
  runs none of them.

## 5. Scope index (macOS only; Linux always scans, it already meets its target)
Two scopes would cost two Secure Enclave requests. The index lets a warm read cost one.
- File `$STATE_DIR/fast-index`, 0600, format version 2. A version 1 file (written by 0.1.x, which
  recorded a scope with only `p256tagv2` or `piv-p256` stanzas for us as "not ours") is never trusted.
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
  either decrypted cleanly or definitively had no stanza for our identities. Any SE error, unreadable
  scope, delegated read or I/O error: do not write the index (a transient failure is never cached as absence).
- The header needs the canonical store path. Where it cannot be resolved (a sandbox that denies reading
  the parent directories) there is no index: every read is a full scan, silently.
- Unparseable or unreadable index, or one that is not a regular file (a FIFO would block): ignore it
  (full scan).
- Disclosure note: on the Macs the names are already stored in plaintext (keychain item names, the bash
  `loaded` file), so the index adds nothing new there. A same-uid process that edits the index can at most
  cause a wrong "not found" or skip the duplicate refusal; it can already use the machine key directly.

## 6. Build
- Crate at the repository root. Dependencies: `age` =0.13.0 (feature `armor`, no plugin feature) and
  `age-core`, `hkdf`, `sha2`, `chacha20poly1305`, `zeroize`, `libc`, `base64`, `p256` (share validation and
  decompression), all at the versions age 0.13 uses; macOS: raw `extern "C"` to Security.framework and
  CoreFoundation. No async, no clap, no serde. `Cargo.lock` committed. Rust 1.88 or later (the highest
  `rust-version` among the locked dependencies).
- Release profile: opt-level 3, lto = true, codegen-units = 1, panic = "abort", strip = true.
- macOS, two builds of the same code (`se_macos.rs`):
  - default (feature `prelink-frameworks`): Security.framework and CoreFoundation are launch-time
    dependencies, as in every earlier version. Fastest for a Secure Enclave key, the Mac default.
  - `--no-default-features`: the two frameworks are loaded with `dlopen` (absolute system paths) the first
    time a Secure Enclave key is used. A software-key read never loads them: 1 to 2 ms less per `get` or
    `run` on an Apple silicon Mac. A Secure Enclave read is then up to 0.7 ms slower than the default build, so this
    build is for a Mac in software-key mode. Before loading, it sets `__CF_USER_TEXT_ENCODING` to
    CoreFoundation's own default (`0x<uid>:0x0:0x0`) when the variable is absent, which avoids a slower
    CoreFoundation start (0.7 to 1.0 ms measured, cause not traced); `run` never passes that on (section 8).
  Both builds read both key types and give the same answers.
- Release targets (`.github/workflows/release.yml`): `aarch64-apple-darwin` and `x86_64-apple-darwin`
  (MACOSX_DEPLOYMENT_TARGET=14.0), `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`.

## 7. Verification and gates
1. Unit tests: name check, bech32, stanza pre-pass, tag derivation, expiry parsing, index
   read/write/invalidate, unique temp files. Known answers (`src/kat.rs`, files in `tests/fixtures` made by
   `tests/harness/make-vectors.sh` with the real Go CLIs): age 1.3.2 and 1.4.0, plugin 0.2.1 and 0.3.0, for
   `p256tag`, `p256tagv2`, `piv-p256`, `X25519`, `mlkem768x25519`, mixed and armored files, each encrypted
   to a SOFTWARE P-256 key wrapped as an `age1tag1` / `age1se1` recipient (the test holds the private
   scalar, so the unwrap is tested without the SE) or to committed test identities. Rejections: wrong
   recipient, malformed stanzas, every single-byte change and every truncation of every vector,
   truncated multi-chunk payloads, v1/v2 relabeling. A seeded mutation test (4000 rounds by default)
   asserts no panic and that a changed file never yields plaintext.
2. Differential sandbox test (`tests/harness/differential.sh`): temp HOME, temp store, temp keys, temp state
   dirs for each tool. Oracle: `FASTSECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get NAME` (multi-name oracle = one bash
   call per name). Compare exit code AND stdout bytes (sha256) separately. Cases: found; not found;
   invalid names; duplicate across scopes incl. empty-valued duplicate; two `NAME=` lines in one scope;
   expired / not expired / non-numeric then numeric expiry / indented expiry; empty value; value with `=`,
   spaces, `\r`, UTF-8, non-UTF-8 bytes, NUL; 1 MB value; scope not for this key; no readable scope;
   missing store; dotfile scope ignored; empty env vars; index valid / stale after store change / scope
   added / scope removed / tampered / deleted / transient failure does not poison; multi-name all found and
   one missing. On macOS run the whole matrix twice: X25519 key and a temporary Secure Enclave key
   (the second needs FASTSECRETS_TEST_SYSTEM=1). Sandbox only: nothing outside the temp dir is read.
3. Your own store, read-only, on your own machines: every name, exit code and sha256 equal between
   `FASTSECRETS_BACKEND=age libexec/fastsecrets/fastsecrets-get` and `fastsecrets get`, both with temp state dirs.
4. Timing (`tests/harness/bench.sh`), n >= 300 per case, p50/p95/p99/max and load average reported:
   - GATE Mac: warm index, one name, fresh process each call: p50 < 10 ms.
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
  `recovery` and `chip-helper`, with their help. No arguments, `-h`, `--help` and `help`
  go to the bash `help`; when it is not installed, they print the native usage and exit 0. An option first (`fastsecrets --deadline-ms 5
  get NAME`) is the native `get`.
- Handed to the bash side: every other command in a fixed list (`init set rm list edit purge login load
  sync verify export log update help`), `get` with `--copy`, and a `run` with a website login SPEC
  (`VAR=login:SITE[:FIELD]`). The program is `<dir of the canonicalized current executable>/../libexec/
  fastsecrets/fastsecrets-<command>`, started with `execve` and the arguments after the command, never
  looked up on PATH (the same rule as section 4). A name outside the list is a usage error (exit 2), so a
  command name never becomes a path. A missing script: exit 1 and a message naming the folder and how to
  install it. The script gets the caller's environment (macOS: the caller's own `__CF_USER_TEXT_ENCODING`
  or none, as in section 8) and SIGPIPE disposition; nothing was hardened before the hand-off. The agent
  variables pass through as they are, so the bash side's refusals in an agent shell (`rm`, `login rm`,
  `purge`, `edit --reencrypt`, an interactive `edit`, `export`, `recovery init`, and `set` or `login set`
  after a machine was removed from `recipients/` and before a re-encrypt) hold through the front door. No command the binary answers itself deletes anything, except `chip-helper off`,
  which removes only the helper's own files, and `chip-helper on`, which removes only the off marker
  (section 10).
- `setup-libexec` writes the bash side, embedded in the binary at build time, to that folder (each file to
  a temp name, then renamed into place). It exists for `cargo install`, which installs only `bin/`.
- Layout of an install: `<prefix>/bin/fastsecrets`, `<prefix>/libexec/fastsecrets/fastsecrets-<command>`,
  `_fastsecrets-lib` (sourced), `_fastsecrets-apply`, `_fastsecrets-export-write` and `VERSION`, which
  equals the crate version (unit test).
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
  returns a different value because of the helper. Left alone: a slow answer (over 250 ms, or a quarter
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
