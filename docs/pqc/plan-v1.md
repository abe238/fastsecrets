# fastsecrets: full post-quantum plan (draft v1, for adversarial review)

Date: 2026-12-06. Author: Claude (Fable 5.2). Status: draft for review by the astra-agy-council, then
consolidation, then the owner's annotation. Nothing is built yet.

## 0. Decisions already made by the owner (not up for review, but attack their consequences)

- fastsecrets moves fully to post-quantum (PQ) now. No staged dual-mode period for new stores.
- On Macs the default for new stores becomes a **software PQ key** (age `age1pq1...`, hybrid
  ML-KEM-768 + X25519), not a Secure Enclave key.
- Scope now: macOS and Linux. Windows is a fast follow-up and needs its own plan section.
- fastsecrets should use the latest age. The sibling tool `secrets` stays on classic keys and its own
  store; the two may diverge.
- The first stable fastsecrets release is called 1.0.0.

## 1. Facts this plan rests on (verified unless marked)

- age 1.4.0 refuses a file with both PQ and classic recipients ("can't mix post-quantum and classic
  recipients"). Verified by running it.
- age 1.4.0 `age-keygen` makes a PQ key by default; `-pq=false` makes a classic one. age 1.3.x makes
  classic by default and PQ with `-pq`. Verified.
- `AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT` makes age 1.4.0 refuse to encrypt to any classic recipient.
  A future age makes that the default. Verified.
- Classic = `age1...` (X25519), `age1tag1`, `age1se1`, yubikey, tpm, ssh. PQ = `age1pq1`, `age1tagpq1`.
  Passphrase (scrypt) files count as PQ.
- fastsecrets 0.6.0 native reader (Rust, `age` crate =0.13.0) already decrypts `mlkem768x25519`
  stanzas with an `AGE-SECRET-KEY-PQ-1...` identity; known-answer vectors from age 1.3.2 and 1.4.0
  are in the test suite.
- All writes (`set`, `edit`, `rm`, `init`, `key`, `recovery`, ...) are bash under `libexec/fastsecrets`
  (about 3,900 lines) and shell out to the `age` and `age-keygen` found on PATH.
- The reader caps a file header at 64 KiB. A PQ stanza is about 1.5 kB, so about 40 recipients per scope.
- PQ public keys are about 2,000 characters. Several bash checks assume short keys or count `^age1` lines.
- Git history of a store keeps every old classic ciphertext. Re-encryption does not protect it.
- Unverified: the macOS version `age-plugin-se keygen --pq` needs (likely 26+). Not needed by this plan.

## 2. Target state for 1.0.0

1. Every new store is PQ-only: every machine key and the recovery key are `age1pq1`.
2. A PQ store can never silently become classic or mixed again (enforced by fastsecrets, not only by age).
3. An existing classic store can be moved with one guided command, safely, with no lockout.
4. Classic stores keep being readable (so nobody is stranded), with a loud posture report, until 2.0.
5. The read path stays in the low milliseconds on both platforms.
6. Docs, site, agent skill and benchmark say what is and is not protected, including git history.

## 3. Design

### 3.1 Key types and where the private key lives

| Platform | Machine key (default) | At rest |
|---|---|---|
| Linux | `age1pq1` software key | `$AGE_KEY` file, mode 600, dir 700 (as today for X25519) |
| macOS | `age1pq1` software key | see the two options below |
| Recovery (all) | `age1pq1` software key | passphrase-locked age file (scrypt), as today |

macOS at-rest options. The owner chose software PQ keys; the open question for review is how the file is held:

- **M-plain (what "option C" literally says).** `$AGE_KEY` is a plain `AGE-SECRET-KEY-PQ-1...` file,
  mode 600. Simple, identical to Linux, works on every Mac including Intel and pre-26 macOS.
  Cost: the key is copyable by any process running as the user and lands in Time Machine and other
  backups. That is a present-day downgrade from the Secure Enclave key, which cannot be copied.
- **M-sealed (proposed default where a Secure Enclave exists).** The PQ identity is stored as
  `$AGE_KEY.age`: an age file encrypted to a local, classic Secure Enclave key (`age1tag1`, access
  control `none`) that never leaves the machine and is never a store recipient. The reader already has
  a native Secure Enclave unwrap; it opens the sealed file (one enclave ECDH, as today), parses the PQ
  identity in memory, then decrypts the scope in software. Properties:
  - The store in git is PQ-only. A harvest of the repository gets nothing a quantum computer can open.
  - The PQ private key at rest is device-bound: copying the file off the Mac gives ciphertext.
  - A quantum attacker would need the sealed key file from the Mac's disk or backup **and** a quantum
    computer. That file is not in git. This is the residual risk to judge.
  - A same-user process can still ask the enclave to unwrap (access control `none`), exactly as it can
    use today's key. No worse than today, and in memory the PQ key is exposed for the read's duration.
  - Fallback to M-plain when there is no enclave (Intel without T2, VMs, CI) or with `--file`.
- Not proposed: a PQ Secure Enclave recipient (`age1tagpq1`). It keeps the no-copy property end to end
  but needs macOS 26+, CryptoKit (Swift) in the native reader, and the owner ruled it out for now. Leave room
  for it as a later key kind.

Reviewers: attack M-sealed versus M-plain. Is the sealed file worth its complexity? Does the in-memory
PQ key or the local classic wrap undermine the claim "post-quantum"? What should the README promise?

### 3.2 Store posture marker and enforcement

- A store carries its posture in a committed file, `posture` at the store root: `pq` or `classic`
  (absent means classic, so old stores need no change).
- In a `pq` store fastsecrets itself refuses, before calling age:
  - any recipients line that is not `age1pq1...` (later: `age1tagpq1...`),
  - `key new` or `recovery init` producing anything but a PQ key (always pass `-pq` / `-pq=false`
    explicitly; never rely on the installed age's default),
  - any scope file whose stanzas are not all PQ types, on read **and** on write (native reader checks
    the stanza types it sees; a classic stanza in a `pq` store is "unreadable: posture violation",
    exit 1, logged). This is the downgrade guard: someone with push access cannot swap in a classic
    re-encryption unnoticed.
- Writes export `AGE_PQC_REQUIRED=ALLOW_ONLY_DECRYPT` for the age they run in a `pq` store (belt and
  braces; age 1.3.x ignores it, which is why the tool's own check comes first).
- In a `classic` store fastsecrets never sets the silence variable. `verify` and every write print one
  line: this store is classic, run `fastsecrets pq migrate`.
- Changing `posture` from `pq` back to `classic` is refused by the tool; it takes a manual edit plus
  `--i-know` on the next write.

### 3.3 age versions

- Minimum for writes in a `pq` store: age 1.3.0 (first with `age1pq1`). Recommended and tested default:
  latest (1.4.0 today). The installer and `verify` say so; `fastsecrets update` does not touch age.
- The owner's Macs currently pin age 1.3.2 for the sibling `secrets` tool. Because every key in a `pq`
  fastsecrets store is native `age1pq1`, no plugin and no `p256tagv2` skew is involved, so fastsecrets
  works on 1.3.2 and 1.4.0 alike. Reviewers: is "works with 1.3.x, recommends latest" right, or should
  1.0.0 require 1.4.0? Or should fastsecrets stop depending on an installed age at all (3.6)?

### 3.4 Commands

- `fastsecrets init`: makes a PQ key (sealed on a Mac with an enclave unless `--file`), writes
  `posture: pq`, recipients, first scope. Prints the recovery prompt as today.
- `fastsecrets key new [--file]`: PQ key. In a `classic` store it makes a classic key and says why.
- `fastsecrets recovery init|test`: PQ recovery key in a `pq` store.
- `fastsecrets verify`: posture per store and per scope, stanza types per file, recipient kinds, age
  version, sealed-key health, stray PQ or classic private keys in the store folder.
- `fastsecrets pq status`: read-only report; lists secret names by last-changed date so long-lived
  values can be rotated (section 3.7). Never prints values.
- `fastsecrets pq migrate`: classic store to PQ (section 3.5).

### 3.5 Migration of an existing classic store ("whole hog")

Single commit per store, all scopes at once (age cannot mix, and a half-moved store is the worst state).

1. **Prepare (each machine, any order, safe to repeat).** `fastsecrets pq migrate --prepare` makes this
   machine's PQ key next to the classic one (`$AGE_KEY.pq` or sealed form), and commits its public key
   plus machine label to `recipients-pq/<scope>.txt` for each scope it is in today. Nothing is
   re-encrypted. The classic key is untouched.
2. **Recovery.** One machine runs `pq migrate --recovery`: new PQ recovery key, passphrase-locked,
   proven by an unlock, public half into every `recipients-pq/` list the old recovery key was in.
3. **Check.** `pq migrate --check` on the switching machine: every classic recipient of every scope
   has exactly one PQ counterpart (by label), prints each new key's label and a short fingerprint for
   confirmation, and requires a canary: a file encrypted to each scope's full PQ list that every
   prepared machine has decrypted and acknowledged (ack files committed by each machine).
4. **Switch.** `pq migrate --switch`, on a machine that can read every scope it is switching: decrypt
   each scope with the classic key, re-encrypt to `recipients-pq/`, move lists into `recipients/`, write
   `posture: pq`, one commit, push. Refuses if any scope is unreadable here, any ack is missing, or the
   remote moved.
5. **Adopt.** Each machine's next `sync`/`load` sees `posture: pq`, switches `$AGE_KEY` to the PQ key,
   proves a read, and only then archives the classic key to `$AGE_KEY.classic` (kept, not deleted, so
   old history stays readable by its owner).
6. **Single-machine stores** collapse steps 1 to 5 into one `pq migrate` run.

Reviewers: attack lockout, a machine offline for weeks, a malicious or mistaken extra key in
`recipients-pq/`, label matching, a scope no single machine can read in full (for example a `mac` scope
the Linux server is not in, and a server scope a Mac is not in), interrupted switches, and rollback.

### 3.6 Write side: keep bash + age, or go native?

Option W1 (minimal): keep bash calling `age`; add explicit `-pq` flags, posture checks and long-key
fixes. Fast to ship. Keeps the dependency on an installed age and its version quirks.

Option W2 (larger, enables Windows): move encrypt, keygen and recipient handling into the Rust binary
with the `age` crate (0.13 has `age::pq`). Then no `age` binary is needed for normal use, the posture
check is in one place, behavior no longer depends on the installed age, and Windows becomes possible.
Cost: a second implementation of encryption that must be differentially tested against Go age, and the
bash commands still orchestrate git, editing and prompts.

Proposal: W1 for the first PQ release (0.7.0), W2 before 1.0.0 as the base for Windows. Reviewers:
is that the right order, or is W2 the only honest way to ship "PQ-only" enforcement?

### 3.7 What re-encryption does not fix

- Old classic ciphertext stays in git history and in every clone and backup made before the switch.
- After migrating, `pq status` lists values by age; the README tells the user to rotate anything that
  must stay secret past roughly 2029, starting with credentials that never expire by themselves.
- Offer `pq migrate --squash-history` as an explicit, separate, opt-in step (new root commit, force
  push, every machine re-clones). Say plainly that it does not help against copies already taken and
  that hosting providers may retain unreachable objects.

### 3.8 Compatibility and release sequence

- 0.7.0: PQ default for new stores (Mac and Linux), posture marker and enforcement, `pq status`,
  `pq migrate`, verify report, long-key fixes, docs. Classic stores still read and write, with the
  one-line notice. Reader keeps Secure Enclave classic support (needed for M-sealed anyway).
- 0.8.0: native write side (W2), differential tests against age 1.3.2 and 1.4.0.
- 0.9.0: Windows (section 4), release candidates.
- 1.0.0: first stable. Classic stores: read-only by default (writes need an explicit override).
- 2.0.0: classic write support removed.
- A 0.6.x machine that pulls a `pq` store: its reader handles PQ software keys but knows nothing of
  `posture` or sealed keys. Migration must refuse to switch until every prepared machine reports
  fastsecrets >= 0.7.0 in its ack.

### 3.9 Tests and proof

- Known-answer vectors: PQ files from age 1.3.2 and 1.4.0 (exist), plus sealed-key fixtures.
- Differential harness: every command against a PQ store with age 1.3.2 and with 1.4.0 on PATH.
- Posture tests: mixed recipients refused; classic stanza in a `pq` store refused on read; downgrade
  attempts; 2,000-character recipients through every grep, count and prompt; 40-recipient header limit.
- Migration tests: multi-machine simulation with an offline machine, interrupted switch, wrong label,
  missing ack, extra recipient.
- macOS: sealed key on a real Secure Enclave (existing `secure_enclave.rs` pattern), Intel fallback.
- Benchmark: re-run secrets-index for PQ software and sealed reads on Mac and Linux; publish.

## 4. Windows (fast follow-up)

Why it was not built: the crate is Unix-shaped, not Rust-limited. All writes are bash scripts; the
reader uses `libc` for exec, signals, umask, rlimits and file modes (about 100 call sites, mostly
`runcmd.rs`); the installer, Homebrew tap and sync scheduling are Unix; the Mac key was hardware-bound.

Plan:

1. Prerequisite: W2 (native write side). Without it Windows would need Git Bash or WSL for every write.
2. Port the reader: process spawn instead of exec, console control handlers instead of signals, ACLs
   instead of mode bits, no `RLIMIT_CORE` (use `SetErrorMode` / WER exclusion), path and state-dir rules
   (`%LOCALAPPDATA%\fastsecrets`), CRLF-safe parsing.
3. Key at rest: PQ software key wrapped with DPAPI (user scope) as the Windows analogue of M-sealed;
   plain file with a locked-down ACL as fallback. TPM-backed age keys are classic today, so not used.
4. Orchestration that is bash today (git sync, edit, prompts, scheduling): native Rust subcommands or
   PowerShell equivalents; Task Scheduler for sync.
5. Distribution: `x86_64-pc-windows-msvc` and `aarch64-pc-windows-msvc` release targets, winget and
   scoop manifests, signed binaries.
6. Tests: Windows CI runner, the same known-answer and posture suites.

Reviewers: is DPAPI wrapping sound? What is missed? Is WSL-only an acceptable 0.9 stopgap?

## 5. Open questions for the council

1. M-sealed versus M-plain as the Mac default (3.1).
2. Minimum age version, and W1-then-W2 versus W2 first (3.3, 3.6).
3. Is the `posture` file the right enforcement anchor, given anyone with push access can edit it? Should
   each machine also pin the posture locally once seen (trust on first use)?
4. Migration: weakest step, and whether per-scope switching is ever safer than all-at-once (3.5).
5. Recovery key: is scrypt passphrase protection enough for a PQ claim? Passphrase strength guidance?
6. What should the README and site claim, exactly, and what must they disclaim?
7. Anything in the hybrid choice (ML-KEM-768 + X25519 via age) or the 64 KiB header cap that bites.
8. Windows plan gaps (4).

## 6. Deliverable expected from review and consolidation

One consolidated plan a build agent can execute: decisions on the open questions with reasons, an
ordered work breakdown per release (0.7.0 to 1.0.0) with acceptance tests, the migration runbook for
the owner's own fastsecrets store (three Macs and a Linux server), and a short list of questions only the owner
can answer.
