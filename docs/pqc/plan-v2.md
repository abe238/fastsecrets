# fastsecrets post-quantum plan, version 2

Status: consolidated plan, ready for the owner's review and then for a build agent. Nothing in
it is built. It replaces `plan-v1.md`. It was written after two outside reviews of v1
(`review-astra.md`, findings A-1 to A-12; `review-agy-neon.md`, findings G-1 to G-13) and the
check of every claim in `review-council.md`.

How to read the verification marks: **ran** means a command was run for this plan on an Apple
silicon Mac with age 1.3.2 and age-plugin-se 0.2.1; **read** means source or release notes were
read and nothing was run; **unverified** means neither, and section 10 says what settles it.
No age 1.4.0 binary was run: the installed age was left alone on instruction.

## 0. Summary

1. All cryptography for post-quantum (PQ) stores moves into the Rust binary in 0.7.0: key
   generation, encryption, decryption for the bash helpers, inspection, recovery. A PQ store
   needs no `age` program at all. The bash helpers keep git, prompts, the editor and locking.
2. A machine gets a second key file that only fastsecrets uses. The old key file is never
   changed, so the sibling `secrets` tool keeps working. The reader loads both keys while any
   classic scope remains, so there is no key swap and no moment a machine can be locked out.
3. The downgrade guard is a local pin on each machine. A committed `posture` file tells new
   machines what the store is; once a machine has seen PQ, classic is refused there until a
   person says otherwise on that machine.
4. Existing stores migrate scope by scope. Each machine's new key is approved by the owner
   against the exact old key it replaces. Nothing has to be pushed by a machine that cannot
   push.
5. Macs use a plain PQ key file. The sealed-key option of v1 is dropped.
6. Releases: 0.7.0 native core and PQ for new stores; 0.8.0 migration; 0.9.0 release candidate;
   1.0.0 first stable release for macOS and Linux; 1.1.0 native Windows, reader first.

## 1. The owner's decisions and what follows from them

These are settled and were not reopened: fastsecrets goes fully post-quantum now; Macs use
software PQ keys by default; macOS and Linux first; Windows is a fast follow-up; the first
stable release is 1.0.0; the `secrets` tool is left as it is.

Three consequences, stated once:

- **A Mac loses hardware binding for its store key.** Today the Mac key lives in the Secure
  Enclave: a process can use it and nothing can copy it, and a backup of the key file decrypts
  nothing elsewhere. A software PQ key is a file. Any process running as the user, and anyone
  holding a backup or disk image that contains the file, can copy it and decrypt everything that
  key is a recipient of, until the key and the secrets are rotated. Both reviewers raised this
  (A-7, G-5). Section 4.1 lists what limits it. Question 1 in section 11 is the override.
- **Old ciphertext stays classic forever.** Every value that was ever in the store under classic
  encryption is in git history, in every clone and backup, and at the hosting provider. Migration
  protects new ciphertext only. A long-lived secret is safe again only after it is rotated at
  its provider.
- **"No staging" is kept as "no waiting".** Two releases carry the work (0.7.0, then 0.8.0), and
  0.8.0 starts as soon as 0.7.0 passes its tests. There is no soak period between them and no
  half-PQ end state. The split exists because 0.7.0 rewrites no existing store and 0.8.0 is the
  first release that does.

## 2. Facts this plan rests on

| # | Fact | How checked |
|---|---|---|
| F1 | age 1.3.2 generates PQ keys (`age-keygen -pq`), accepts `-pq=false`, derives the public key of a PQ identity (`age-keygen -y`), and refuses to mix PQ and classic recipients in one file | ran |
| F2 | age 1.3.2 ignores `AGE_PQC_REQUIRED` and prints no PQ warning | ran |
| F3 | A PQ recipient string is 1,959 characters. One PQ stanza is 1,557 bytes. A file written by Go age holds 42 PQ recipients under the reader's 64 KiB header cap and 43 exceed it | ran |
| F4 | The `age` 0.13.0 crate adds one random grease stanza to every non-passphrase header; a 42-recipient file written by the crate came to 65,517 bytes, 19 under the cap. 41 is the safe limit | ran |
| F5 | The 0.6.0 reader on a file over the cap exits 1 with "this machine's key decrypts none of the 1 scope(s)" | ran |
| F6 | The `age` 0.13.0 crate offers `age::pq::Identity::generate`, `age::pq::Recipient`, `age::scrypt::Recipient` and `Identity`, and refuses mixed recipient kinds. Its features are `default = ["legacy"]`, `legacy = ["legacy-decrypt"]`; encrypting to a classic recipient needs `legacy` | read, and a scratch crate built with `default-features = false, features = ["legacy-decrypt"]` |
| F7 | A PQ file written by the crate (with grease) decrypts with Go age 1.3.2. `age-inspect` 1.3.2 reports it as "unknown" whether PQ | ran |
| F8 | On this Mac, with the installed 0.6.0 reader and throwaway stores, a PQ read and an X25519 read took the same time within the harness noise (medians 4.7 to 5.1 ms through a Python harness that adds its own process start time, 400 runs, twice; the published software-key figure is 3.24 ms) | ran |
| F9 | The sibling `secrets` tool defaults to the same key file path as fastsecrets' `AGE_KEY` | ran |
| F10 | `src/se_macos.rs` loads existing Secure Enclave keys and has no code to create one | read |
| F11 | Reader: only `Outcome::Refused` aborts a read; unreadable scopes are skipped; delegation to `SECRETS_FAST_AGE` happens before the native path when the identity file is unsupported; the index binds the store path, the key file hash and the scope hashes | read |
| F12 | Bash side: recipients are checked with `^age1`; `_stanzas` counts raw `-> ` lines; `git commit` runs with no pathspec; `edit --reencrypt` commits env and logins separately; recovery reads its public key from a comment and enrolls only scopes holding this machine's key; tests call bare `age-keygen` | read |
| F13 | age 1.4.0 (2026-12-01): `age-keygen` makes PQ keys by default, `age` warns on any classic key, tag recipients produce `p256tagv2` and `mlkem768p256tagv2` stanzas | read (release notes), not run |
| F14 | age-plugin-se 0.3.0 adds the new tag stanzas and warns that 0.2.x produced non-PQ output for some PQ commands | read (release notes), not run |
| F15 | Published read times: 3.24 ms software key, 9.05 ms Secure Enclave; 20 at once 8.31 ms against 93.25 ms | read (`README.md` lines 163 to 181) |
| F16 | The bash side is 3,854 lines in 22 files; 108 lines under `src/` use Unix-only APIs; stores have no `.gitattributes` | ran |

## 3. Decisions

### 3.1 The eight open questions of plan-v1

**Q1. Mac key at rest: sealed or plain? Plain.** A new Mac key is a PQ identity file, mode 600,
in a folder only fastsecrets uses. The sealed option is dropped, for four reasons: the owner
chose software keys; the chip code cannot create a key (F10), so sealing would bring back
age-plugin-se or need new unsafe code known only from a reviewer's memory; sealing to a chip key
needs the crate's `legacy` feature, which would let the native writer produce classic files
again (F6); and a sealed key is a plain software key from its first use onward (A-7), while
costing the chip's latency on every read (F15, G-5). Driven by A-7 and G-5, against Astra's own
recommendation A-I1. If hardware binding is wanted later, the candidate is a post-quantum Secure
Enclave key (`age1tagpq1`), which has no classic wrap and cannot be copied; it is a spike after
1.0.0 (section 10, U7).

**Q2. Minimum age version, and bash-plus-age or native writes first? Native first; no age
needed.** 0.7.0 ships native PQ key generation, encryption and recovery. A PQ store never runs
an `age` program, so there is no minimum version and no skew with the sibling tool, whose
machines can stay on age 1.3.2. Classic stores keep today's bash-plus-age path unchanged. Go age
1.3.2 and 1.4.0 are interop targets in CI and the break-glass tool in the docs. The intermediate
"W1" step of v1 is removed: it could not enforce PQ-only against a PATH program (A-8, G-10) and
age 1.3.2 ignores the variable it would have leaned on (F2). The owner's "latest age" decision is
met by the pinned `age` crate; the builder checks whether a release newer than 0.13.0 exists
(U9).

**Q3. Is `posture` the right anchor? Only for discovery; the guard is a local pin.** The
committed `posture` file tells a machine what the store claims to be. Each machine records what
it has seen in its own state folder, and that record only moves toward PQ. Deleting or editing
`posture` changes nothing on a machine that has pinned (A-3, G-1). A violation is `Refused`,
checked after de-armoring and before any identity or delegation choice (A-5). A machine with no
pin never writes classic ciphertext until a person accepts that on that machine, which closes
the fresh-clone gap without a server (the call on disagreement 4 in `review-council.md`).

**Q4. Migration: weakest step, and per scope or all at once? Per scope.** The weakest steps of
v1 were Check and Switch: they needed every machine to push, matched keys by label, and swapped
keys in a way that could lock a machine out (A-1, A-2, A-4, G-2, G-7). v2 migrates one scope per
commit under a `migrating` store state, uses a mapping from each exact old key to its new key
that the owner approves, and loads both identities so no swap exists (section 4.6).

**Q5. Is a passphrase-locked recovery key enough for a PQ claim? Yes, with a generated
passphrase.** Passphrase encryption in age is symmetric (scrypt, then ChaCha20-Poly1305), and
age labels it post-quantum (read: age-encryption.org/pq-warning and the crate's scrypt label).
The claim holds only as far as the passphrase has entropy, so `recovery init` generates one by
default: 26 random characters from a 32-symbol alphabet (130 bits), shown once. A typed
passphrase stays possible behind a flag with a 20-character minimum. Driven by A-9, G-12.

**Q6. Exact claims and disclaimers.** Section 9. Every claim is tied to a test.

**Q7. Does the hybrid or the header cap bite? The hybrid is kept; the cap is now a rule.** The
hybrid ML-KEM-768 plus X25519 recipient is what age ships and both reviewers accept it. Two
details bite and are handled: a PQ scope holds at most 41 recipients, enforced on write, and an
over-cap file is `Refused` with a message that says so (F3 to F5, A-10, G-6); grease stanzas are
ignored by every count and check (F4, G-4).

**Q8. Windows gaps.** Native Windows moves from 0.9.0 to 1.1.0 and ships reader first (section
8). The gap is the bash side and the Unix-only code (F16, G-11), far more than key wrapping.
1.0.0 documents WSL2 as a Linux install once the suite has run there.

### 3.2 Further decisions

| # | Decision | Reason and source |
|---|---|---|
| D1 | A new key path, `SECRETS_PQ_KEY`, default `~/.config/fastsecrets-keys/pq.txt`. `AGE_KEY` is never written, moved or renamed | The sibling tool shares `AGE_KEY` (F9, A-6). v1's Adopt step would have broken it on every Mac |
| D2 | The reader uses identities from `SECRETS_PQ_KEY` and `AGE_KEY` together until the store is finalized | Removes the swap (A-4, G-7). Not council-reviewed (section 12) |
| D3 | The binary is built with the crate's `legacy-decrypt` feature only | The native writer then cannot encrypt to a classic recipient (F6) |
| D4 | New stores are PQ on every platform from 0.7.0; `init --classic` stays until 2.0.0 | Owner decision |
| D5 | From 0.7.0, a write to a classic scope needs a one-time `fastsecrets pq accept-classic` on that machine | Closes the fresh-clone gap; lands v1's "classic read-only by default" before the release candidate (G-13) |
| D6 | Migration writes nothing to the store until the owner has approved every key | Removes canary and ack files, the read-only server problem and the tamper surface (A-1, A-2) |
| D7 | The env file and the logins file of a scope switch in one commit, with a pathspec | A-4, A-6, G-3 |
| D8 | A machine that is not enrolled blocks its scopes; `--retire` is explicit | Can never lock out a machine by default |
| D9 | `--squash-history` is dropped | Both reviewers (A-12, G-9). It erases audit evidence and removes nothing from clones or the provider |
| D10 | `set` stamps each name with `#@set NAME EPOCH`; the switch stamps `#@migrated EPOCH` | `pq status` can then say which values predate migration (A-12, G-9) |
| D11 | New and migrated stores get a `.gitattributes` holding `* -text` | Stops line-ending conversion of `recipients/`, `posture`, `audit-seals/` and armored files on Windows (G-11) |
| D12 | The binary and the helpers refuse to run together when their versions differ | `install.sh` is not atomic across files (A-3) |

## 4. Design

Names of commands, flags, files and variables below are the specification. A builder who finds a
name already taken picks another and updates this file.

### 4.1 Keys and identity sources

- `SECRETS_PQ_KEY` (default `~/.config/fastsecrets-keys/pq.txt`; folder mode 700, file mode
  600) holds one PQ identity in the standard age identity format (`# created:`,
  `# public key: age1pq1...`, `AGE-SECRET-KEY-PQ-1...`).
- Key creation is native, uses exclusive create, and never overwrites. It refuses a path inside
  `SECRETS_DIR` or inside any git work tree.
- `AGE_KEY` keeps its meaning and default. fastsecrets only ever reads it.
- Identity sources, in order: `SECRETS_PQ_KEY` if the file exists, then `AGE_KEY` if the file
  exists. At least one must exist.
- For a file that must be PQ (section 4.3), only PQ identities are tried.
- When the store pin is `pq` and `SECRETS_PQ_KEY` exists, `AGE_KEY` is not opened at all: no
  Secure Enclave request, no dependence on the sibling tool's file.
- A Secure Enclave handle in `AGE_KEY` is loaded only when a classic file with a matching stanza
  is being decrypted.
- Delegation to `SECRETS_FAST_AGE` passes `-i` for each identity file that exists, and happens
  only after the posture check has passed.
- On a Mac, key creation also excludes the key file from Time Machine and `verify` reports
  whether FileVault is on (mechanism unverified, U5). The README states that other backup tools
  will copy the file.
- `fastsecrets key` shows each key this machine holds and its kind. `fastsecrets key new` makes
  a PQ key for a PQ or migrating store and for no store; for a classic store it keeps today's
  behavior and passes an explicit key kind (`-pq=false`, F1) so age 1.4.0 cannot change it.

### 4.2 Native crypto core

Internal subcommands of the binary, answered natively like `get` and `run`, never listed in
`help`:

| Subcommand | Does |
|---|---|
| `_crypto keygen` | creates the PQ identity file, prints the public key |
| `_crypto pubkey [--fingerprint]` | prints this machine's PQ public key or its fingerprint |
| `_crypto encrypt --recipients FILE --out FILE` | plaintext on stdin; validates every recipient line, enforces the cap, writes the file, syncs it |
| `_crypto decrypt FILE` | plaintext on stdout after the same posture check as `get`; exit 0 ok, 3 not addressed to this machine, 4 refused, 1 other |
| `_crypto inspect FILE` | stanza kinds and counts, armor-aware, no key needed |
| `_crypto check-recipients FILE` | exit 0 only if every non-comment, non-empty line parses as an `age1pq1` recipient |
| `_crypto recovery-wrap --out FILE` | passphrase on stdin; makes a PQ identity, writes it passphrase-locked, prints its public key |
| `_crypto recovery-test FILE` | passphrase on stdin; tries every env and logins file in the store, prints one line per file, never prints key material |
| `_crypto pin show\|accept-classic\|unpin` | reads and changes the local pin (4.3) |

- A fingerprint is the first 24 hex characters of the SHA-256 of the recipient string, shown in
  groups of four.
- Helpers find the binary at `<helper folder>/../../bin/fastsecrets`, resolved to a real path.
  Never PATH. This mirrors how the binary already finds the helpers.
- The binary checks that `libexec/fastsecrets/VERSION` equals its own version before any
  hand-off; the shared helper library checks the same when a helper is run directly (the
  hourly sync job does this). A mismatch exits 1 with a reinstall hint.
- Passphrases and plaintext travel on pipes, never in arguments. The bash side keeps the hidden
  prompts it already has.
- `Cargo.toml`: `age = { version = "=0.13.0", default-features = false, features = ["armor",
  "legacy-decrypt"] }`. Tests that need to write classic or tag files enable `legacy` under
  `[dev-dependencies]` only. A CI step fails if the release build's feature set for `age`
  contains `legacy`. That the full crate builds this way is expected and proven only on a
  scratch crate (U8).
- `_crypto decrypt` exposes nothing new: any process running as the user can already run
  `age -d` with the key file. The agent guardrails stay in the helpers.

### 4.3 Posture, pin and enforcement

**Committed file.** `posture` at the store root holds one word: `pq`, `migrating`, or `classic`.
A missing file means `classic`.

**Local pin.** `$SECRETS_STATE_DIR/pins/<sha256 of the canonical SECRETS_DIR>`, mode 600,
written by temp file and rename. Lines: `store classic|migrating|pq`, `accept-classic`, and
`file <path> pq` for each store file this machine has seen in PQ form.

**What counts as a PQ file.** After de-armoring, the header has at least one `mlkem768x25519`
stanza, and every other stanza is `mlkem768x25519` or has a tag ending in `-grease`. A header
that parses in full and fails that test is classic. A header that cannot be parsed in full (a
truncated or damaged file) is unreadable, as today.

**Ratchet.** The pin only moves toward PQ:

- `store` rises to `migrating` or `pq` when the machine reads a committed `posture` that says so.
  It never falls.
- A file is pinned when this machine reads or writes it in PQ form, in any store state.
- Only `fastsecrets pq unpin [PATH]`, run by a person, lowers a pin. It refuses in an agent
  shell.
- A machine that loses its state folder has no pin and behaves as a new machine.

**Read rule.** In `Ctx::decrypt`, in this order: read the file; if the header is over 64 KiB,
`Refused` with "header over 64 KiB (more than 41 post-quantum recipients?)"; classify the header;
if the store pin is `pq` or the file is pinned, a classic file is `Refused`, naming the file and
`fastsecrets pq unpin`, and an unreadable file is skipped as today and never handed to
`SECRETS_FAST_AGE`; only then choose an identity or delegate. `Refused` aborts the whole read,
as today. The committed `posture` file is read only while the store pin is below `pq`.

**Write rule.**

- A scope is written as PQ when the store pin is `pq`, when its files are pinned, or when it is
  a new scope in a `pq` or `migrating` store.
- Any other write is a classic write. It takes today's bash-plus-age path, and only if the pin
  holds `accept-classic`. Without it the command exits 1 with one line naming
  `fastsecrets pq accept-classic`, which a person runs once per machine and which refuses in an
  agent shell.
- `init --classic` sets `accept-classic` for the store it creates.

**New machine.** With no pin: a committed `pq` or `migrating` is pinned on first contact. A
classic store can be read; `load` and `verify` report "classic store, not accepted on this
machine" as a problem, and writes are refused until `accept-classic`.

**Index.** The index format becomes 3 and binds, in addition to today's inputs, the hash of
`SECRETS_PQ_KEY` (or "absent"), whether `AGE_KEY` was consulted and its hash, and the hash of
the pin file. A format 2 index is ignored and rebuilt. A changed ciphertext already invalidates
the index, so a downgraded file always reaches the read rule.

**Bash reads.** `_decrypt` calls `_crypto decrypt` whenever the store pin is `pq` or
`migrating`, so `list`, `get --copy`, `login get|list`, `export`, `run` with a login, `load`
and `verify` obey the same rule. Exit 3 is "skip", exit 4 stops the command. On a classic store
`_decrypt` is unchanged.

**What the pin does and does not do.** It stops an accident, an old tool, and anyone who can
push from turning PQ ciphertext back into classic on a machine that has seen PQ, and it stops
classic writes on a machine where nobody accepted them. It does not stop someone who can push
from adding their own PQ recipient: that is the recipients-integrity problem the tool has
today, answered by `verify`, the agent guard, git review and the audit seals.

### 4.4 Writes to a PQ scope

1. `_crypto check-recipients` on `recipients/<scope>.txt`; a classic, `ssh-` or unparsable line
   stops the write (G-8).
2. At most 41 recipient lines, the recovery key included.
3. `_crypto encrypt` to a temp file.
4. Checks before anything is replaced: `_crypto inspect` reports exactly as many
   `mlkem768x25519` stanzas as there are recipient lines; the header is under the cap; this
   machine's own key decrypts the temp file and the bytes equal the plaintext.
5. Replace, `git add` and `git commit` with the exact paths, push. A failed commit or push is
   undone as today.

The agent guard against a dropped recipient uses the same stanza count, so grease never trips
it. `edit --reencrypt` rewrites the env and logins files of the scope in one commit.

### 4.5 Recovery

- `fastsecrets recovery init` on a PQ store, and `fastsecrets recovery init --pq` during a
  migration: bash prompts or generates the passphrase and pipes it to `_crypto recovery-wrap`.
  The file goes to `~/fastsecrets-recovery-key-pq.age` unless a path is given, and an existing
  file is never overwritten (A-9).
- During a migration `--pq` writes nothing to the store. It needs the local draft that
  `pq migrate start` creates (4.6), records the new recipient there, and the switch adds it
  scope by scope. With no draft, `--pq` on a classic store refuses and names `pq migrate start`.
- The public key comes from the binary's output, never from a comment line.
- The recovery recipient is added to **every** scope. Scopes this machine cannot read get it
  when a machine that can read them next re-encrypts; `verify` reports each scope still missing
  it as a problem.
- `fastsecrets recovery test FILE` passes only if the key opens every env and logins file in the
  store, and prints the count. On a PQ store it rejects a classic identity (G-12).
- Break-glass stays one line of plain age: `age -d -i fastsecrets-recovery-key-pq.age
  store/<scope>.env.age`. That Go age accepts a passphrase-locked file holding a PQ identity is
  unverified (U3) and is an acceptance test.
- Classic stores keep today's recovery script, with the explicit key kind fix.

### 4.6 Migrating an existing store

Commands live under one new helper, `fastsecrets pq`. All of them except `status` and `enroll`
refuse in an agent shell.

**Enroll (each machine).** `fastsecrets pq enroll` makes this machine's PQ key if it has none
and prints one line per classic key the machine holds:

```
fastsecrets-enroll-1 <classic recipient> <pq recipient>
```

It prints both fingerprints on stderr. It writes nothing to the store, so a machine with a
read-only remote enrolls like any other. Only 0.8.0 or later has this command, which makes
enrollment the version gate: a machine still on an old release cannot be switched by mistake.

**Approve (coordinator, a machine that can push).**

- `fastsecrets pq migrate start` creates a local draft in the state folder and lists every
  distinct classic recipient in `recipients/*.txt` with its label, its fingerprint and its
  scopes.
- `fastsecrets pq migrate add FILE` takes one machine's enrollment. It finds the classic key in
  the store by its decoded bytes (so `age1tag1` and `age1se1` forms of one key match), shows the
  label, the scopes and the new fingerprint, and records the pair only after the person types
  `yes`. The person compares the fingerprint with the one the machine printed. Labels are shown,
  never trusted (A-1, G-7).
- `fastsecrets recovery init --pq` makes the PQ recovery key and records it in the draft (4.5).
- `fastsecrets pq migrate plan [--retire FINGERPRINT...]` turns the draft into `migration/plan`
  (lines `map <classic> <pq>`, `retire <classic>`, `recovery <pq>`), sets `posture` to
  `migrating`, adds `.gitattributes`, commits those paths and pushes. It prints the plan hash
  (fingerprint format) and stores it in the pin folder.
  - `--retire` names a classic key by its fingerprint, never by its label, and asks for `yes`
    for each key.
  - The old classic recovery key cannot be mapped, and a scope that still lists it would block.
    So when the draft holds a new recovery recipient, `plan` proposes to retire each classic key
    labeled `# recovery`, shows its fingerprint, and asks for `yes` the same way.
  - A classic key that is neither mapped nor retired does not stop `plan`. `plan` prints the
    scopes that key blocks, `switch` skips those scopes, and `finalize` refuses while any scope
    is still classic.
- A machine that enrolls later is added with `migrate add` and a second `migrate plan`. A second
  plan may only append lines; a changed or removed line stops it. The hash changes, so every
  other switching machine confirms it again.

**Switch (any machine that reads the scope and can push).** `fastsecrets pq migrate switch
[SCOPE...]`; with no scope, every unswitched scope this machine can read. On a machine other
than the coordinator, the command first shows the plan hash and waits for the person to confirm
it matches the coordinator's. A plan whose hash differs from the confirmed one stops the
command (A-1). For each scope, under the store's write lock:

1. Pull.
2. Skip the scope and report "blocked" if a line in `recipients/<scope>.txt` is neither a mapped or retired
   classic key nor an already mapped PQ key.
3. Decrypt the env file and, if present, the logins file with the old identity, natively.
4. Build the new recipients file: each classic key replaced by its PQ key under the same label,
   retired entries removed, the recovery recipient present. Stop if this machine's own PQ key is
   absent or the count is over 41.
5. Add `#@migrated <epoch>` to each plaintext.
6. Encrypt and run the checks of section 4.4 on both files.
7. Replace the files, commit exactly those paths as one commit, push. If the push is rejected
   because the remote moved (the hourly seal push does this), fetch and retry up to three times
   when the scope's files are unchanged upstream; otherwise undo and start the scope again.
8. Pin both files.

A scope already in PQ form is skipped, so a rerun after any interruption finishes the job.

A machine whose classic key the native reader cannot use (a plugin identity other than the
Secure Enclave) sets `SECRETS_FAST_AGE` for the migration, as the README already describes for
reads.

**Finalize (coordinator).** `fastsecrets pq migrate finalize` checks, with `inspect` and no key,
that every file under `store/` is PQ, that every recipients file parses as PQ with a matching
stanza count, and that the recovery recipient is in every scope; then sets `posture` to `pq`,
removes `migration/`, commits and pushes. Every other machine pins `pq` at its next `load`.

**Why no machine is locked out.** A machine reads a scope before the switch with its old key
and after the switch with its new key, and it holds both the whole time. Git updating files one
by one during a pull is harmless for the same reason. The only machines that can lose a scope
are ones the owner retired by fingerprint.

**Rollback is fix-forward.** A switched scope never returns to classic. If a machine cannot
read a switched scope, a machine that can read it adds the missing key with the normal
`edit --reencrypt`, or the recovery key does. The old ciphertext is still in git at the tag the
runbook makes, and the old keys were never deleted, so the old values stay readable as a last
resort. `pq unpin` exists for a deliberate return to classic and is break-glass only.

### 4.7 History and `pq status`

- `set` and `login set` write `#@set NAME EPOCH` next to the existing `#@expires` and
  `#@runonly` lines. The helpers must carry unknown `#@` lines through unchanged (U6).
- `fastsecrets pq status` prints: the store state and this machine's pin; per scope, classic or
  PQ and whether it is blocked; three counts (env files this machine can read out of how many
  exist, the same for logins files, and how many names those files hold); and the names whose
  value has not been set since `#@migrated`. A name with no
  stamp in a migrated file counts as not set since. Names only, never values.
- The README says in plain words that those names were stored under classic encryption, that
  rotating them at the provider is the only fix, and that a fresh repository removes old history
  only from places the owner controls.
- No history rewriting command ships.

### 4.8 Limits

- 41 recipients per PQ scope, the recovery key included. The README "Limits" section says so.
- A PQ recipient line is 1,959 characters. Every check on the PQ path is native, so the bash
  tools' handling of long lines does not matter there.
- Reads of a PQ store cost what software-key reads cost today (F8). The check added to the read
  path is one scan of a header that is already in memory plus one small file read.

## 5. Reviewer proposals rejected or cut down

No finding was rejected as false: all 25 were confirmed in whole or in part
(`review-council.md`). What was rejected or reduced is the fix some of them proposed.

| Proposal | From | Why |
|---|---|---|
| Sealed key as the Mac default | A-I1 | Q1. It also contradicts the same reviewer's A-7 |
| Plugin-free sealed key in 0.8.0 | G-I2 | Same reasons; hardware binding, if wanted, is the PQ Secure Enclave key after 1.0.0 |
| Atomic generation selector for the live checkout | A-4 | Adds an indirection to the read path for a swap that no longer exists (D2) |
| Independently authenticated policy or a validating publisher as a requirement | A-I3 | Needs server infrastructure; D5 closes the write-side gap without it. A CI check that runs `pq migrate finalize`'s checks on the store repository is optional hardening |
| Whole-store switch in one commit using the recovery key | G-2 | Puts the offline key online for a routine job. Recovery stays break-glass |
| Remove an offline machine first | G-2 | Blocking is the default that cannot lock anyone out; removal is the owner's explicit choice (D8) |
| Per-machine key files committed under `migration/keys/` | G-7 | Enrollment out of band needs no store commits and leaves nothing to tamper with |
| Migration in 0.7.0 | G-13 | Section 1, third consequence |
| `prelink-frameworks` off by default now | G-13 | The 1 to 2 ms figure comes from a code comment and has no current measurement behind it. 0.9.0 measures both builds and flips the default only on a measured gain |
| `#@updated` as the stamp name | G-9 | Kept the idea; `#@set` matches the command that writes it |
| Minimum age 1.4.0 | v1 option | No age is needed on the PQ path (Q2) |

## 6. Work by release

Rules for every release: tests touch temp folders only and never the real store, key or
keychain (`AGENTS.md`); run only the tests for what changed while iterating and the full set
once at the end (`cargo test`, `tests/bash/run-all.sh`, `tests/harness/differential.sh`,
`tests/install-local.sh`); the owner tags and publishes. Tests marked **manual** need a real Mac
and the owner's say-so.

### 0.7.0: native core, PQ for new stores

Changes no existing store's ciphertext.

Work, in order:

1. `Cargo.toml` features (4.2) and the CI feature check.
2. `_crypto` subcommands (4.2), with unit tests against fixtures.
3. Identity sources and `SECRETS_PQ_KEY` (4.1); `src/keyfile.rs` and `src/lib.rs`.
4. Header classification, pin, read rule, index format 3 (4.3); `src/decrypt.rs`,
   `src/index.rs`, `src/lib.rs`. Over-cap files become `Refused`.
5. Version check between binary and helpers (4.2).
6. Bash: `_fastsecrets-lib` (binary lookup, `_decrypt`, `_encrypt`, `_pubkey`, `_key_kind`,
   `_stanzas` routed through the binary for PQ scopes); `fastsecrets-init` (PQ by default,
   `posture`, `.gitattributes`, `--classic`); `fastsecrets-key`; `fastsecrets-edit` (4.4, one
   commit for env and logins, pathspec); `fastsecrets-verify`; `fastsecrets-recovery` (4.5);
   `fastsecrets-load`, `-login`, `-list`, `-export` (exit 3 and 4); new `fastsecrets-pq` with
   `status`, `accept-classic`, `unpin`, registered in `COMMANDS`, `EMBEDDED` and help.
7. Every `age-keygen` call in helpers and tests names its key kind.
8. Docs: `README.md` (key modes table, commands, variables, machines, security model, limits),
   `DESIGN.md` sections 2 to 5 and 9, `skill/SKILL.md`, the `install.sh` message about age.

Acceptance tests:

| ID | Test | Catches |
|---|---|---|
| T7-1 | With no `age` on PATH: `init`, `set`, `get`, `run`, `list`, `edit --reencrypt`, `login set` and `login get`, `recovery init`, `recovery test` all pass; `posture` is `pq`; every store file inspects as PQ | A-8, G-10 |
| T7-2 | Files written natively decrypt with Go age 1.3.2 and 1.4.0; files written by Go age to PQ recipients are read natively | F7 at scale, U1 |
| T7-3 | In a pinned PQ store, each of these makes `get`, `run`, `list`, `login get`, `get --copy`, `export`, `load` and `verify` exit nonzero naming the file: a classic file; a hand-built header with one PQ and one X25519 stanza; an armored classic file; `posture` deleted with a classic file; `posture` set to `classic` with a classic file. Repeated with a warm index, and with `SECRETS_FAST_AGE` pointing at a stub that records being run: the stub never runs. A truncated file in the same store is skipped as today, and the stub still never runs | A-3, A-5, G-1, G-3 |
| T7-4 | A PQ scope not addressed to this machine is skipped, and `pq status` reports "N of M readable" | lockout that exits 0 |
| T7-5 | 41 recipients: 100 writes all succeed, every header is under 65,536 bytes, all read back. 42: the write is refused. A 43-recipient file made with Go age: the reader says "header over 64 KiB" | A-10, G-6 |
| T7-6 | A classic, `age1tag1`, `ssh-ed25519` or garbage line in a PQ scope's recipients stops the write with nothing committed | G-8 |
| T7-7 | 200 writes in an agent shell: the dropped-recipient guard never fires falsely; with a recipient really missing it fires | G-4 |
| T7-8 | After `init`, `key new`, `set`, `recovery init` on a PQ store: the `AGE_KEY` test file is byte-identical with an unchanged modification time; no key file is inside the store or tracked; a stray file left in the store work tree is never committed | A-6, F9 |
| T7-9 | `recovery init` never overwrites; the recipient is in every scope; `recovery test` fails when one scope lacks it and when given a classic identity; Go age 1.3.2 and 1.4.0 open a scope with the recovery file and passphrase through the existing pty harness | A-9, G-12, U3 |
| T7-10 | Classic store, 0.6.0 against 0.7.0: the differential harness shows byte-identical output and exit codes for every read command; a table of every write command shows identical results after `accept-classic` | no neighbor broken |
| T7-11 | New machine, classic store: reads work, `set` is refused with one line, works after `pq accept-classic`; `accept-classic` and `unpin` refuse in an agent shell | D5 |
| T7-12 | A format 2 index is rebuilt; a format 3 index is invalidated by a pin change, a PQ key change and an `AGE_KEY` change | F11 |
| T7-13 | Helpers of one version with a binary of another: every handed-off command exits 1 with the reinstall hint and writes nothing | A-3, D12 |
| T7-14 | A grep gate: no `age-keygen` call in the repository without an explicit kind; the PQ matrix is in `differential.sh` | A-11 |
| T7-15 | `tests/harness/bench.sh` on a PQ fixture: the PQ read median is within 0.5 ms of the X25519 read median on the CI Linux runner, and on one Apple silicon Mac (manual) | no read regression |
| T7-16 | Manual, Mac: the new key file is excluded from Time Machine; `verify` reports FileVault state | U5 |

### 0.8.0: migrate existing stores

Work, in order:

1. `#@set` stamps in `_fastsecrets-apply` and the logins path; `#@migrated` (4.7).
2. `pq enroll`, `pq migrate start|add|plan|switch|finalize|status` (4.6).
3. Recovery inside a migration (4.5, 4.6).
4. A rehearsal harness: four temp home folders as MAC-1, MAC-2, MAC-3 and SERVER, one bare
   remote, SERVER's clone with pushes rejected by a hook, scopes that no single machine reads
   in full, env and logins files, classic software keys standing in for chip keys, and a classic
   recovery key already enrolled in some scopes only (what today's `recovery init` leaves).
5. Docs: the migration guide (the public form of section 7), README "Machines".

Acceptance tests (all on the rehearsal harness unless marked):

| ID | Test | Catches |
|---|---|---|
| T8-1 | Full migration. Before and after, on every machine: the count of readable env files, readable logins files and names is identical. At the end `posture` is `pq`, every store file inspects as PQ, every recipients line is `age1pq1`, the old recovery key is in no recipients file and the new one is in every scope | A-2, G-2, lockout that exits 0 |
| T8-2 | A loop on every machine runs `get` every 50 ms for the whole migration: zero `Refused` results and zero "not addressed to this machine" results. Transient errors while git rewrites a file are counted and must be no more frequent than in a control run of ordinary writes to a classic store (U12) | A-4, G-7 |
| T8-3 | One machine never enrolls: its scopes report "blocked", the others switch, finalize refuses. With `--retire`, finalize passes and that machine's `verify` exits 1 saying how many scopes it lost | D8 |
| T8-4 | An extra `map` line added to the committed plan, and an extra recipient line added to a recipients file: the switch stops in both cases with nothing committed | A-1 |
| T8-5 | The switch is killed after the temp write, after the replace, and after the commit before the push; and the push is rejected. A rerun completes each time; no pushed commit ever holds a recipients file and ciphertext that disagree | A-4 |
| T8-6 | A seal commit lands on the remote between pull and push: the switch retries and succeeds | G-7 |
| T8-7 | SERVER never pushes and ends on PQ with the same counts | A-2 |
| T8-8 | A scope with only an env file, one with only a logins file, and one with both each switch in one commit | G-3 |
| T8-9 | After the switch, a commit that restores a scope's classic files is pulled by a machine that read the PQ form: `Refused` until a person runs `pq unpin` | A-3 |
| T8-10 | `set` writes the stamp; `pq status` lists exactly the names not set since `#@migrated`; a 0.6.0 helper run over a stamped file keeps every `#@set` line | A-12, G-9, U6 |
| T8-11 | `pq migrate *`, `pq unpin` and `recovery init` refuse in an agent shell | G-7 |
| T8-12 | The `AGE_KEY` test file of every machine is byte-identical after finalize, and a stand-in for the sibling tool (plain `age -d -i` on a classic test file) still works | A-6 |
| T8-13 | A 0.6.0 binary cannot produce an enrollment, and `plan` reports its machine as unmapped | version gate |

### 0.9.0: release candidate

No new features. Work:

1. Run the rehearsal with the candidate build on real hardware: two Apple silicon Macs and one
   Linux machine (manual).
2. Re-run and publish the read benchmarks for PQ software keys, on the same harness as the
   published numbers. Measure the `prelink-frameworks` build against the build without it on a
   PQ store and on a classic chip store; change the default only if the PQ median improves, and
   record both numbers.
3. Homebrew formula: `age` becomes optional; `install.sh` says age is needed only for classic
   stores and break-glass.
4. Run the Linux test suite once inside WSL2 (manual). The README names WSL2 as supported only
   if it passes.
5. Final wording of the README, site and skill claims against section 9.
6. Close every item in section 10 that touches macOS or Linux: verified, or the feature that
   depends on it is removed.

Acceptance: every 0.7.0 and 0.8.0 test passes on the candidate; each claim in section 9 names
the test that proves it; section 10 has no open macOS or Linux item; the owner's store has been
migrated with the runbook and `verify` is clean on all four machines.

### 1.0.0: first stable release, macOS and Linux

The last candidate, renamed. No code change other than the version. Acceptance: the release
checklist, and the 0.9.0 acceptance still true on the tagged build.

### After 1.0.0

- 1.1.0: native Windows, reader first (section 8).
- A spike on post-quantum Secure Enclave keys for Macs that want hardware binding (U7).
- 2.0.0: classic write support and `init --classic` removed; classic stores stay readable so
  they can be migrated.

## 7. Runbook: migrating the owner's store

Three Macs and one Linux server. The machines are called MAC-1 (the coordinator), MAC-2, MAC-3
and SERVER here. SERVER may pull with a read-only key. The owner runs every step in their own
terminal; no agent runs any of it. Needs 0.8.0 or later on all four.

**Step 0. Before anything changes.**

1. On each machine: `fastsecrets version` shows 0.8.0 or later; `fastsecrets verify` is clean.
2. On each machine: `fastsecrets pq status` and note its three counts (readable env files,
   readable logins files, names). These are the numbers every later check compares against.
3. On MAC-1, in the store folder: `git tag pre-pq` and `git bundle create <a path outside the
   store> --all`.
4. `fastsecrets recovery test <the current recovery file>` still passes.
5. On each Mac, note the modification time of the old key file (`stat`), and run one harmless
   read with the `secrets` tool.

Rollback: nothing has changed.

**Step 1. New keys.** On each machine: `fastsecrets pq enroll > <name>.enroll`, and note the
fingerprint it prints. For SERVER: `ssh SERVER fastsecrets pq enroll > server.enroll`, run from
MAC-1. Move the other two files to MAC-1 by any means; they hold public keys only.

Rollback: delete the new key files. The store is untouched.

**Step 2. Approve and plan, on MAC-1.**

1. `fastsecrets pq migrate start`
2. `fastsecrets pq migrate add <name>.enroll` for each machine, comparing each fingerprint with
   the one that machine printed.
3. `fastsecrets recovery init --pq`. Write the generated passphrase down and keep it apart from
   the file. Put the new recovery file in two places off these machines.
4. `fastsecrets pq migrate plan`. When it asks to retire the old recovery key, compare the
   fingerprint with the list from step 2.1 and confirm. Note the plan hash.

The store is now `migrating`. Every scope is still classic and every machine reads as before.

Rollback: revert the plan commit. Reads are unaffected either way; `fastsecrets pq unpin` on a
machine that pulled it clears the `migrating` pin.

**Step 3. Switch.** On MAC-1: `fastsecrets pq migrate switch`. It switches every scope MAC-1
reads. `fastsecrets pq migrate status` then lists what is left. For a scope MAC-1 cannot read,
run `fastsecrets load` and `fastsecrets pq migrate switch <scope>` on a Mac that reads it,
confirming the plan hash when asked. Avoid `set` on other machines while a switch runs; the
hourly sync can stay on.

Rollback: fix forward (section 4.6). Old values remain readable from the `pre-pq` tag with the
old keys.

**Step 4. Check every machine.** On each, SERVER over ssh: `fastsecrets load`,
`fastsecrets verify`, `fastsecrets pq status`. The three counts must equal the ones from step 0.
A lower count is a lockout even though the commands exit 0 elsewhere: stop and add the missing
key from a machine that reads the scope. On SERVER, also confirm one service that uses a secret
still starts. `load` also refreshes the optional keychain copy on a Mac that uses it.

**Step 5. The sibling tool.** On each Mac: the old key file's modification time is unchanged and
one `secrets` read still works.

**Step 6. Recovery drill.** `fastsecrets recovery test <new recovery file>` reports every env
and logins file opened. Optional: open one scope with plain `age -d -i` and the new file.

**Step 7. Finalize, on MAC-1.** `fastsecrets pq migrate finalize`. Then on every machine:
`fastsecrets load` and `fastsecrets verify`. `fastsecrets pq status` shows the store and the pin
as `pq`.

Rollback: fix forward only. From here a classic file is refused on every machine.

**Step 8. Rotate.** `fastsecrets pq status` lists the names stored before migration. Rotate at
the provider in order of how long each credential lives and what it guards; each
`fastsecrets set` clears a name from the list.

**Afterwards.** Keep the old key files: the `secrets` tool uses them. Keep the old recovery
file: it still opens history. Delete the `.enroll` files.

If a machine cannot take part (off for weeks, or cannot be upgraded): leave it out of step 2.
Its scopes stay classic and readable to everyone until it enrolls, and step 7 waits. Or pass
`--retire <its fingerprint>` in step 2.4 and enroll it again later as a new machine.

## 8. Windows follow-up (1.1.0)

Why it moved from 0.9.0: the write side is 3,854 lines of bash with perl, `flock` and `zip`, the
binary has 108 lines of Unix-only code (F16), and both reviewers put a native port after 1.0.0
(A-I8, G-11). Because 0.7.0 moves all cryptography into the binary, what remains to port is
orchestration.

**1.0.0:** WSL2 is a Linux install and is documented as supported if the suite passes there
(0.9.0 item 4). Nothing Windows-specific ships.

**1.1.0, Windows as a reading machine.** A Windows machine joins a store the way the read-only
server does: it makes a key, a Mac or Linux machine adds it, and it reads.

1. Port the reader: `get`, `run`, `version`, `help`. `run` starts the program as a child and
   returns its exit code (Windows has no `exec`); `--fd` is refused; paths come from the user
   profile; file replace and locking use the Windows calls.
2. Native `key new`, `key`, `pq enroll`, `pq status`, `load` (pull, pin, verify counts), and
   `verify`, written in Rust on the `_crypto` core. No bash.
3. Key at rest: the PQ identity file wrapped with the user's DPAPI, plus a `--file` option for a
   plain file with a user-only ACL. DPAPI is symmetric, so there is no classic public-key wrap.
   It protects a copied file and does nothing against a process running as the user. An
   administrator password reset can make the key unreadable, which is what the recovery key and
   re-enrollment are for.
   Every DPAPI statement here is unverified (U4); a spike on a Windows runner settles them and
   measures the read time before the default is fixed.
4. Windows CI runner: the Rust tests, the PQ interop tests, and a three-machine rehearsal where
   one machine is Windows.

Acceptance: a Windows machine enrolled by a Mac reads every scope it is a recipient of with the
same counts; a downgraded file is `Refused`; a store cloned on Windows with default git settings
has byte-identical `recipients/`, `posture` and `audit-seals/` files (D11); the DPAPI-wrapped
key file copied to another account or machine decrypts nothing.

**1.2.0, Windows as a writing machine.** `init`, `set`, `rm`, `list`, `edit`, `login`,
`recovery`, `pq migrate`, `sync` (Task Scheduler), `export`, `log` as native commands. This
retires the bash side on Windows only; macOS and Linux keep it unless the owner decides
otherwise then.

## 9. Claims the README, site and skill may make

Claims, each with its proof:

1. "Every file in a post-quantum store is encrypted to hybrid ML-KEM-768 plus X25519 recipients
   (age's `age1pq1`)." T7-1, T8-1.
2. "A machine that has seen a store as post-quantum refuses a classic or mixed file there."
   T7-3, T8-9.
3. "A post-quantum store never runs an `age` program; reads and writes are in the binary, and
   the binary cannot encrypt to a classic key." T7-1, the CI feature check.
4. "Files are standard age files: age 1.3.2 or later opens them with your key." T7-2.
5. "The recovery key is locked with a generated 130-bit passphrase." T7-9.

Disclaimers, in the security model:

1. Values stored before migration were encrypted with classic keys and remain in git history,
   clones, backups and at the hosting provider. Rotate long-lived secrets.
2. A software key is a file. A process running as you, or anyone with a copy of the file, can
   use it. On a Mac this is weaker than the Secure Enclave key it replaces.
3. The pin protects a machine that has already seen the store. It does not stop someone who can
   push from adding a recipient; `verify` and review do.
4. A recovery key is as strong as its passphrase.
5. A post-quantum scope holds at most 41 recipients.
6. Hybrid encryption protects confidentiality against a future quantum computer. It says nothing
   about the integrity of the git repository.

## 10. Unverified items

| # | Item | Settled by | Blocks |
|---|---|---|---|
| U1 | All age 1.4.0 behavior (F13) | T7-2 and T7-9 in CI with a 1.4.0 binary | 0.7.0 |
| U2 | age-plugin-se 0.3.0 behavior (F14) | Not needed: no part of this plan runs the plugin for a PQ store | nothing |
| U3 | Go age opening a passphrase-locked file that holds a PQ identity | T7-9 | 0.7.0 break-glass wording |
| U4 | DPAPI scope, reset behavior and read cost | Spike on a Windows runner | 1.1.0 |
| U5 | Time Machine exclusion (the reviewer named the `com.apple.metadata:com_apple_backup_excludeItem` attribute from memory) and reading FileVault state | T7-16 | the Mac backup wording in 0.7.0 |
| U6 | Helpers and the 0.6.x reader keep unknown `#@` lines | T8-10; the builder reads `_fastsecrets-apply` first | 0.8.0 stamps |
| U7 | Post-quantum Secure Enclave keys: which Macs and macOS versions support them, their read time, and reading `mlkem768p256tagv2` natively | Spike after 1.0.0 | nothing before 1.0.0 |
| U8 | The full crate builds and passes with `legacy-decrypt` only | Work item 1 of 0.7.0 | 0.7.0 |
| U9 | Whether an `age` crate newer than 0.13.0 exists | The builder checks crates.io; an upgrade needs the known-answer and differential suites green | nothing |
| U10 | The "about 6 ms" eager unseal and the "1 to 2 ms" prelink figures | Moot for sealing; 0.9.0 item 2 for prelink | nothing |
| U11 | Homebrew's syntax for an optional dependency | The builder checks current Homebrew docs | 0.9.0 |
| U12 | Whether git replaces a work-tree file atomically during a pull. If it does not, a read can hit a half-written file today as well | The control run in T8-2 | nothing; the behavior predates this plan |

## 11. Questions only the owner can answer

None blocks 0.7.0. Each has the default the builder uses if there is no answer.

1. **Mac keys as plain files.** This plan follows your decision: a PQ key file, excluded from
   Time Machine. A copy of that file can decrypt the store, which today's chip key prevents. The
   alternative is to keep the Macs on chip keys until a post-quantum chip key is proven (U7),
   which delays the Macs by an unsized spike. Recommendation and default: plain file now.
2. **A machine that cannot take part on migration day.** Hold its scopes classic until it
   enrolls, or retire it and enroll it again later? Recommendation and default: hold.
3. **Rotation and old history.** After migration `pq status` lists every older secret. Which to
   rotate, and whether to start a fresh store repository so the provider no longer holds old
   ciphertext, are your calls. Default: the plan rotates nothing by itself and keeps the
   repository.
4. **Recovery key.** A new PQ recovery key with a generated passphrase replaces the classic one
   as a recipient; the old file then opens history only. Where do the two offline copies and the
   passphrase live? Default: generated passphrase, new file in your home folder for you to move.
5. **Classic stores of other users.** From 0.7.0 a classic store needs a one-time
   `pq accept-classic` per machine before it accepts writes, and 2.0.0 removes classic writes.
   Recommendation and default: yes to both.
6. **Windows order.** Native Windows as 1.1.0 (reading machine) and 1.2.0 (writing machine),
   with WSL2 named in 1.0.0. v1 had Windows in 0.9.0. Recommendation and default: as written.

## 12. Parts no reviewer has attacked

These came out of the consolidation, after the two reviews. They deserve a review before or
during the 0.7.0 build:

- Loading both identities, the rule for when `AGE_KEY` is no longer opened, and how delegation
  and the index treat two key files (4.1, 4.3).
- The fastsecrets-only key folder and its guards (4.1).
- Per-file pins, the ratchet, and `accept-classic` (4.3).
- Out-of-band enrollment, the plan file and its hash (4.6).
- `#@set` and `#@migrated` (4.7).
- The limit of 41 and the fix-forward rollback rule (4.6, 4.8).
