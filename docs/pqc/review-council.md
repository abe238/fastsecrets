# Council synthesis: review of plan-v1

Two outside models attacked `docs/pqc/plan-v1.md` (commit b1b6e28). Their raw answers are in
`review-astra.md` (findings A-1 to A-12, ideas A-I1 to A-I8) and `review-agy-neon.md` (findings
G-1 to G-13, ideas G-I1 to G-I4). This file is the judgment on those answers: each claim was
checked against the code in this repository, against age 1.3.2 run on an Apple silicon Mac, or
against the `age` 0.13.0 crate source, and sorted into confirmed, plausible or rejected.
`plan-v2.md` is built from this ledger.

How a check was done is marked: **ran** (a command was run), **read** (source, release notes or
documentation was read, nothing was run), **reasoned** (follows from confirmed facts, nothing to
run because the thing is not built), **unverified**.

## Verdict

plan-v1 cannot be built as written. Both reviewers found, independently, that its migration
stops on the owner's own topology (a server that cannot push, scopes no single machine reads),
that its downgrade guard is defeated by deleting one file, and that keeping `age` from PATH on
the write side makes "post-quantum only" unenforceable. All 25 findings were confirmed in whole
or in part. None was rejected outright; seven proposed fixes were rejected or replaced with a
smaller one (listed below). The design in plan-v2 differs from v1 in five structural ways: all
cryptography moves into the binary first, the machine keeps both keys during migration instead
of swapping one for the other, the downgrade guard is a local pin, migration is per scope with
keys approved by the owner out of band, and the sealed Mac key option is dropped.

## Run facts

| | Astra | agy |
|---|---|---|
| Model asked for and confirmed in the run log | `gpt-6.2-astra` | `gemini-4-neon-high` ("Gemini 4 Neon (High)") |
| Effort | high | high |
| Mode | read-only sandbox | plan mode (an instruction, no sandbox) |
| Time to answer | 3 min 55 s | 8 min 43 s |
| Exit code | 0 | 0 |
| Findings | 12 (1 critical, 9 high, 2 medium) | 13 (3 critical, 8 high, 2 medium) |

Started 2026-12-06 17:18 PST. `git status` after the run showed no change to the working tree
other than the review files saved here. The brief sent to both reviewers passed the personal
data scan. Nothing failed and no reviewer was substituted.

## Ledger: Astra

| ID | Claim | Status | Evidence | In plan-v2 |
|---|---|---|---|---|
| A-1 | The canary and label check let an extra recipient into a scope | Confirmed (reasoned, read) | v1 section 3.5 matches by label and never binds a new key to an old one | Adopted: owner-approved old-key to new-key mapping, bound by a hash (4.6) |
| A-2 | The switch cannot finish on four machines with a read-only server and disjoint scopes | Confirmed (read) | `README.md` documents the read-only deploy key; `fastsecrets-recovery` enrolls the recovery key only in scopes that hold this machine's key; v1 needs every machine to push | Adopted: nothing is pushed by enrolling machines; per-scope switch (4.6) |
| A-3 | Deleting `posture` defeats the guard; old writers and a half-finished install matter | Confirmed (read) | v1 3.2 treats a missing file as classic; `install.sh` copies helpers one by one and the binary last | Adopted: local pin (4.3), version check between binary and helpers (4.2) |
| A-4 | One git commit does not make the checkout or the key swap atomic | Confirmed (read) | `fastsecrets-edit --reencrypt` runs itself again for `--logins` (a second commit); the reader takes no lock | Problem adopted, fix replaced: both identities are loaded, so no swap exists (4.1). Astra's "generation selector" rejected |
| A-5 | A posture violation can turn into a successful read through another path | Confirmed (read) | `src/lib.rs`: only `Outcome::Refused` aborts; `Ctx::full` skips unreadable scopes; `src/decrypt.rs` `undecided()` delegates to `SECRETS_FAST_AGE` before the native path | Adopted (4.3) |
| A-6 | The proposed key paths break the sibling tool or can put the key in git | Confirmed (ran, read) | The sibling tool's library defaults to the same `AGE_KEY` path; `fastsecrets-edit` runs `git commit` with no pathspec | Adopted: a fastsecrets-only key path, `AGE_KEY` never modified, pathspec commits (4.1, 4.4) |
| A-7 | M-sealed lets one live unwrap yield a key that works forever | Confirmed (reasoned) | The sealed key is a software key once unwrapped; today's chip key can be used but never copied | Adopted as a reason to drop M-sealed. Astra's own answer (sealed by default) rejected |
| A-8 | W1 trusts the PATH `age` to both write and check the ciphertext | Confirmed (read, ran) | `_need_age` resolves `age` from PATH plus Homebrew folders; a scratch crate proved the `age` crate can generate, encrypt and passphrase-wrap PQ keys | Adopted: native crypto first (4.2) |
| A-9 | Recovery can pass its first check and still leave files unrecoverable | Confirmed (read) | `fastsecrets-recovery`: public key taken from a comment line, partial enrollment, fixed default output path, `recovery test` accepts any `AGE-SECRET-KEY-` | Adopted (4.5) |
| A-10 | A migration can publish files the reader skips | Confirmed and extended (ran) | 42 PQ recipients written by Go age fit under `MAX_HEADER`, 43 do not; the `age` crate adds a random grease stanza, and one 42-recipient file came to 65,517 bytes, 19 under the cap, so 41 is the safe limit; `_stanzas` counts raw `-> ` lines and returns 0 on an armored file | Adopted: cap of 41 enforced on write, `Refused` on read (4.8) |
| A-11 | Tests can pass while testing the wrong key type | Confirmed (read) | `tests/bash/lib.sh`, `tests/harness/lib-fixture.sh` and five test files call bare `age-keygen`; the age 1.4.0 release notes make that a PQ key | Adopted: explicit key kinds, PQ matrix |
| A-12 | History advice can mark old credentials as safe and erase audit evidence | Confirmed (reasoned) | git records when a file changed, never when one value inside it changed | Adopted: per-name stamps; `--squash-history` dropped (4.7) |

## Ledger: agy

| ID | Claim | Status | Evidence | In plan-v2 |
|---|---|---|---|---|
| G-1 | The posture file fails open (delete, skip, delegation, warm index, armor) | Confirmed (read) | Same code as A-3 and A-5; `Ctx::warm` decrypts only the scope that holds the name | Adopted (4.3) |
| G-2 | Migration deadlocks; "age cannot mix" is a per-file rule | Confirmed (read, ran) | age 1.3.2 refuses mixed recipients for one file; nothing stops a store from holding classic and PQ files side by side | Adopted: `migrating` state, per-scope switch, finalize. The `--recovery-key` single-commit switch rejected |
| G-3 | `.logins.age` files and the bash read paths are left out | Confirmed (read) | `fastsecrets-login` lines 111 and 135 and `fastsecrets-load` skip a logins file they cannot decrypt; v1 3.5 never names the logins files | Adopted (4.3, 4.6) |
| G-4 | Grease stanzas break the allowlist, `verify` and the agent guard | Confirmed (ran) | A crate-written PQ file holds one `<random>-grease` stanza; header size for one recipient ranged from 1,600 to 1,728 bytes over 30 runs | Adopted: tag check ignores `-grease`, counts only `mlkem768x25519` (4.3) |
| G-5 | M-sealed brings back the plugin, an undesigned two-file contract, chip latency, and a classic wrap | Confirmed in part (read, reasoned) | Latency figures are in `README.md` lines 163 to 181 (9.05 ms chip read against 3.24 ms software; 93.25 ms against 8.31 ms for 20 at once); `src/se_macos.rs` only loads existing keys and cannot create one. The "about 6 ms eager unseal" figure was not measured: plausible | Adopted: M-sealed dropped |
| G-6 | No header cap on the write side | Confirmed (ran) | Same runs as A-10; the 0.6.0 reader on a 43-recipient file exits 1 with the misleading text "this machine's key decrypts none of the 1 scope(s)" | Adopted (4.8) |
| G-7 | Label matching is fragile; a shared staging file conflicts; the switch races the hourly seal push; no agent refusal | Confirmed in part (read) | Labels are free-text comments in `recipients/*.txt`. The merge conflict claim is plausible and moot once nothing is staged in the store | Adopted: pairing by the exact classic key, push retry, agent refusal. Per-machine files under `migration/keys/` rejected |
| G-8 | `^age1` checks pass `ssh-` lines; `_key_kind` cannot tell PQ from classic; `_stanzas` fails on armor | Confirmed (read) | `fastsecrets-edit`, `fastsecrets-verify`, `_fastsecrets-lib` | Adopted: every recipient line is parsed in full (4.4) |
| G-9 | `pq status` cannot know per-secret dates; squash is a bad idea | Confirmed (reasoned) | Same as A-12 | Adopted (4.7) |
| G-10 | W1 then W2 wastes a cycle | Confirmed | Same as A-8 | Adopted |
| G-11 | Windows needs the bash side ported; CRLF; Unix-only APIs | Confirmed in part (ran, read) | 3,854 lines in 22 helper files; 108 lines under `src/` use Unix-only APIs; the store has no `.gitattributes`. The CRLF risk is to the text files (`recipients/`, `posture`, `audit-seals/`) and to armored `.age` files; metadata lines inside binary `.age` files are never touched by git. DPAPI statements are from memory: unverified | Adopted: native Windows after 1.0.0, `.gitattributes` now (section 8) |
| G-12 | Recovery breaks under age 1.4.0 and on PQ stores | Confirmed (read) | Same as A-9 and A-11 | Adopted (4.5) |
| G-13 | A breaking change lands after the release candidates; prelinked frameworks cost software-key Macs; no PQ test matrix; Homebrew and `install.sh` missing | Confirmed in part (read) | `Cargo.toml` line 38; `packaging/homebrew/fastsecrets.rb` line 33; the 1 to 2 ms figure is the project's own comment and was not re-measured | Adopted, except the prelink default, which waits for a measurement in 0.9.0 |

## Ideas

| ID | Idea | Decision |
|---|---|---|
| A-I1 | M-sealed by default, M-plain as an explicit choice | Rejected: contradicts A-7 and G-5, needs code that does not exist (key creation in the chip), and puts classic encryption back into the writer |
| A-I2, G-I1 | Native PQ operations first; no system `age` on the PQ path; Go age kept as an interop target | Adopted |
| A-I3 | Committed marker, local monotonic pin, and an independently authenticated policy for fresh clones | Adopted in part: marker and pin, plus an explicit per-machine acceptance before any classic write. A validating publisher is optional hardening, never required |
| A-I4, G-I3 | Stage by scope under a `migrating` state | Adopted |
| A-I5 | Generated high-entropy recovery passphrase and an offline drill | Adopted |
| A-I6 | README claims limited to current ciphertext | Adopted (section 9) |
| A-I7 | Keep the hybrid and the cap; enforce at write | Adopted |
| A-I8 | DPAPI as at-rest protection only; WSL as a Linux preview | Adopted, DPAPI facts unverified |
| G-I2 | Plugin-free single-file sealed key | Rejected for 1.0.0 with M-sealed; the later hardware option is a post-quantum Secure Enclave key, behind a spike |
| G-I4 | Per-secret update stamp inside the scope plaintext | Adopted as `#@set` |

## Where the reviewers disagreed, and the call

1. **Mac key at rest.** Astra: sealed by default. agy: plain file, sealed only later on native
   writes. Call: plain file. The owner decided on software keys; the chip code cannot create a
   key today; sealing needs the crate's classic encryption feature, which would let the native
   writer produce classic files again; and Astra's own finding A-7 shows a sealed key is a
   software key after its first use.
2. **Unit of migration.** Astra: stage by scope, publish once where possible, with an atomic
   generation selector. agy: one commit for the whole store using the recovery key, or a
   `migrating` state with per-scope switches. Call: per scope under `migrating`, one commit per
   scope covering the env and logins files. The single-commit form needs the offline recovery
   key online for a routine job, and the selector solves a swap that loading both identities
   removes.
3. **A machine that is offline.** Astra: leave its scopes pending or retire it on purpose. agy:
   remove it first and enroll it again later. Call: its scopes block by default; retiring it is
   an explicit flag. Blocking is the choice that can never lock a machine out.
4. **A fresh clone.** Astra: an independently authenticated policy or a validating publisher.
   agy: the local pin is enough. Call: neither as stated. A fresh machine has no pin, and the
   harm of a downgrade is on the write side (new values encrypted to classic keys). So a machine
   never writes classic ciphertext until a person accepts that on that machine. This needs no
   server.
5. **Where migration ships.** agy: everything in 0.7.0. Astra: native core in 0.7.0, migration
   in 0.8.0. Call: two releases, back to back with no waiting period. 0.7.0 rewrites no existing
   store; 0.8.0 is the first release that does, and it reuses a writer that new stores have
   already exercised.

## What both reviewers missed

1. **Load both identities.** Both tried to make the key swap ("Adopt") safer. Loading the new
   PQ key next to the old key removes the swap, the lockout window and the race with a running
   `get`.
2. **The write side is where a downgrade hurts.** A reader handed old classic ciphertext learns
   nothing new. A writer steered onto the classic path encrypts current values to classic keys.
3. **A compile-time guarantee is available.** Built with only the crate's `legacy-decrypt`
   feature, the binary can read classic files and cannot encrypt to a classic recipient at all
   (ran: a scratch crate builds this way; classic `Recipient` and the `tag` module sit behind
   `legacy`).
4. **Lockout exits 0.** A machine that lost a scope skips it and looks healthy. Every check in
   the runbook compares a count of readable scopes and names against the count from before.
5. **`age-inspect` 1.3.2 cannot classify crate-written files.** It reports "unknown" because of
   the grease stanza (ran). The tool needs its own inspection, which the binary already half
   has.
6. **age 1.3.2 ignores `AGE_PQC_REQUIRED`** (ran: a classic encryption succeeds with it set).
   Any plan that leaned on that variable would have enforced nothing on the owner's Macs.
7. **Enrollment is the version gate.** Only a release that has the migration command can
   produce an enrollment, so a machine that has not upgraded can never be switched by mistake.

## Still unverified

- Everything about age 1.4.0 and age-plugin-se 0.3.0 was read in release notes, never run:
  no 1.4.0 binary was installed for this review, on instruction.
- Go age opening a passphrase-locked identity file that holds a PQ key (the break-glass
  recovery command). It is an acceptance test in 0.7.0.
- The Time Machine exclusion mechanism, DPAPI behavior, and creating keys in the Secure
  Enclave from Rust: all from a reviewer's memory.
- Whether helpers and the 0.6.x reader keep unknown `#@` metadata lines intact.
- Whether a newer `age` crate than 0.13.0 exists.
