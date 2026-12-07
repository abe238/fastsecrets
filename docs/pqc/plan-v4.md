# fastsecrets 1.0.0: post-quantum from the first public release (plan v4)

Date: 2026-12-06. Replaces `plan-v3.md`. Built from a second council review of v3
(`review-v3-astra.md`, `review-v3-agy-neon.md`, verdicts in `review-v3-council.md`). The
owner's direction from `feedback-v2.md` is unchanged. Planning only: no product code, no keys,
no store was touched.

Updated later on 2026-12-06: Q2 is closed. See D6 in section 4.

## 0. Read this first

**What v3 got wrong (bad news first)**

1. v3 said release candidates would not reach people on 0.6.0. The release workflow in this
   repository publishes every tag as a normal release. A candidate would have been offered to
   every 0.6.0 user by `fastsecrets update`.
2. The message v3 planned for a 0.x store gave commands that do not work as written.
3. `init` and then `recovery init`, the order v3 told you to use, fails on an empty store.
4. v3 said "count on the ML-KEM lock alone" as a fact. It rests on one reading of an advisory
   that nobody here has read. v4 states it as a condition (2.5).

**What is still not settled**

1. v4's own changes have had no outside review. I did not start a third pass unasked.
2. The NSA advisory is still unread.
3. The Mac chip key is still unmeasured and unbuilt.
4. The post-quantum code under the `age` crate (`ml-kem`, `x-wing`, `hpke`) has no outside
   audit, and tests cannot show that it leaks nothing through timing.

**What the review changed (eight things you can see)**

| # | Change | Why |
|---|---|---|
| 1 | 1.0.0 gets its own home folder, `~/.fastsecrets` (store, key, state). It never opens `~/.config/fastsecrets` | A 0.x store and a 1.0 store can no longer be confused, by either version. Nothing has to be moved aside |
| 2 | The release workflow is fixed before any candidate is tagged | See item 1 above |
| 3 | `key` and `recovery` are written in Rust, inside the binary | No unlocked key ever sits in a shell variable. Windows can create its own key later |
| 4 | Recovery: the recovery public key is recorded in the store and required on every write. It works on an empty store. You re-enter the passphrase before it counts | "Recovery present" must mean recovery works |
| 5 | A file that breaks the post-quantum rule stops the whole command, in every command | In v3 such a file could be skipped quietly |
| 6 | The size limit is checked in bytes when writing. About 40 keys per scope | 41 chip keys would not have fit |
| 7 | The chip key, if built, is a small separate helper program | The main binary stays pure Rust, and file-key reads cannot slow down |
| 8 | Helper scripts live in a folder named for their version, and the hourly job goes through the binary | An interrupted install can no longer mix two versions |

Everything else from the review became builder rules and tests (section 6). You do not need
to read those.

**What I need from you: one answer**

- **C1, the Mac chip key** (3.1): A, B or C. Same letters as v3. My pick is still C.

Q2 is closed, so you do not have to answer it: fastsecrets keeps reading `SECRETS_AGENT=1`
as an agent marker, next to its own `FASTSECRETS_AGENT`. The project's assistant made that
call, not you. Section 4, D6 has the reason and what a search of your Mac found. Say "drop
it" and it goes.

## 1. Your direction, unchanged

| Your note | What it means for the plan |
|---|---|
| 1, 2, 7 | No migration. 1.0.0 is a fresh start and the first public version. 0.x users move forward on their own |
| 10 | Windows later, as the fast follow. Design so it can port |
| 11, 13 | Fully separate from the `secrets` CLI |
| 12 | I make the calls. You only get real choices, with trade-offs |

## 2. Answers to your questions (corrected where the review found errors)

### 2.1 Can a Mac Secure Enclave key be post-quantum?

**Yes**, on macOS 26 and later. Checked on the M5 and in the sources:

- The macOS SDK lists `SecureEnclave.MLKEM768` with "macOS 26.0" as the floor. Apple offers it
  in Swift only. The C interface fastsecrets uses today has no ML-KEM key type.
- The age world supports it (recipient `age1tagpq1`). Its current form shipped on 2026-12-01
  in age 1.4.0, the Rust crate 0.13.0 and the Mac plugin `age-plugin-se` 0.3.0. In the plugin
  source both halves of the key are created inside the chip.
- The chip keys 0.x uses (`age1se1`, `age1tag1`) are P-256 only and cannot be post-quantum.
  1.0.0 drops them.
- What is missing is in fastsecrets itself: its reader cannot decrypt with such a key yet.

### 2.2 A key in a file or a key in the chip

| Situation | Key in a file (mode 600) | Key in the chip |
|---|---|---|
| Mac stolen while powered off | Safe if FileVault is on | Safe |
| Mac stolen while logged in with the screen locked | The disk is unlocked. Safe only as long as the lock screen holds | The key cannot be copied. A process already running as you can still use it |
| A backup or disk copy leaves your hands | The key goes with it unless excluded | The key cannot be copied |
| Malware, a bad package or an AI agent running as you | Can copy the key once and decrypt the store forever, from anywhere. A read-only file tool is enough | Can ask the chip to decrypt while it runs on your Mac. Cannot take the key away |
| The Mac dies | Restore the key from your own backup, if it was in one | The key is gone. A recovery key is required |
| Speed | Fastest | Slower. Not measured for a PQ chip key |
| Works on | Mac, Linux, later Windows | Macs on macOS 26 or later with a chip that supports it |

The chip stops **theft** of the key. It does not stop **use** of the key by something already
running as you. v3 said an agent cannot get around the masking and run-only guards with a chip
key. That was wrong: those guards depend on environment variables, and an agent can get around
them either way. The real difference is that a key file can be **copied out**, for example into
an AI service's transcript, and a chip key cannot.

Should we send fixes upstream? Nothing upstream is missing. Offering our decrypt code upstream
afterward is optional.

### 2.3 Are we moving away from age?

**No.** Same file format, and the official Rust library (the `age` crate 0.13.0). What changes:
fastsecrets stops calling the separate `age` program found on the machine (13 calls today, and
12 commands stop when `age` is missing). The reasons are version drift, one download with
nothing else to install, speed, and Windows. When age upgrades, we raise the pinned version,
run the tests against stock `age`, and ship a release.

| Layer | What it is | Assurance |
|---|---|---|
| `age` 0.13.0 | Format, header, payload | Mature, shares test vectors with Go age |
| `hpke` 0.15.2, `x-wing` 0.1.1 | The hybrid wrapper | No audit found |
| `ml-kem` 0.3.4 | The post-quantum math | Its README: "never been independently audited" |

Compiled and confirmed for this plan (compile only, no key made): with default features off
and `armor` on, the crate offers PQ keys, passphrase files with a settable work factor, chip
recipients and armor, and has no classic key code.

What tests can and cannot show: the shared vectors and stock `age` catch wrong answers. They
do not show that the code leaks nothing through timing. That is a real, stated risk
(section 9), and one read-through of the pinned decapsulation code is a launch requirement.

v3 said another ML-KEM library would need a fork of the crate. That was wrong. The crate's
recipient and identity types are open, so the wrap step can be written on top of another
library (for example `aws-lc-rs`). It trades an unaudited library for our own glue code and a
C build. It is the fallback if an audit is ever required, and it is not in 1.0.0.

### 2.4 Posture and pin

Gone, and nothing for you to decide. 1.0.0 has no weaker kind of store to swap in. The binary
refuses any store file that is not post-quantum and cannot write one.

### 2.5 This week's news, and recovery

| Date | What | How sure |
|---|---|---|
| 2026-11-30 | New math against the lattice problems behind ML-KEM. A review group (CIRG) calls the attack "galactic", far beyond any computer. Advice: keep moving to PQ, use the highest level you can, combine different kinds of math, be able to swap fast | Read the CIRG statement, not the papers |
| 2026-12-01 | age 1.4.0: new keys are PQ by default, old keys warn | Read at the source |
| 2026-12-02 | An NSA advisory urges an immediate move to PQ. The author of age reads it as: 256-bit curves are likely weaker than believed | One engineer's reading. The NSA pages were not opened. A reviewer reports that other summaries describe it only as a faster timetable (not checked) |
| 2026-12-03 | Cloudflare moved its all-PQ target from 2029 to 2027 | Read at the source |

What that means for us:

1. Going PQ-only now is right.
2. Every age PQ key is two locks: ML-KEM-768 and a 256-bit curve. A file is safe while
   **either** lock holds. That is the claim, and it does not depend on the advisory.
3. **If** that one reading of the advisory is right, the curve lock is worth less, and the
   unaudited ML-KEM code matters more. That is why 2.3 treats it as a stated risk.
4. Limits we inherit from age: ML-KEM-768 only, no second lock from a different kind of math,
   a 128-bit file key. Swapping fast is how we cover that (3.3).

Recovery: the recovery key is one more recipient on every scope, exactly as strong as a
machine key. Its private half sits in a passphrase-locked file kept off your machines. That
lock uses no public-key math. Options and trade-offs are in 3.2.

### 2.6 The hybrid and the cap

Nothing is asked of you. Each key adds about 1.5 KB to the top of each file (a chip key a
little more). fastsecrets limits that area to 64 KB. The limit is now checked in bytes at the
moment of writing, so a file that cannot be read can never be written. In practice: 41 file
keys, or 40 chip keys, per scope, counting the recovery key. The limit is our own number and
can be raised.

## 3. Choices

### 3.1 C1: the Mac chip key (your call, same letters as v3)

| | Option | You get | You give up |
|---|---|---|---|
| A | File key only in 1.0.0. Chip key in 1.1.0 | Fastest launch. One code path | Mac key-theft protection at launch. Mac users who want it later make a new key and re-encrypt |
| B | 1.0.0 waits for the chip key | Best protection on Macs from day one | The launch then depends on Swift packaging, on release machines with the macOS 26 SDK and on Mac hardware coverage, none of which is verified |
| **C** | **A two-day spike decides go or no-go. Go: it is built for 1.0.0 as an opt-in. No-go: 1.1.0. Either way the launch does not wait: if the release bar (T19) is not met when everything else is ready, the chip key moves to 1.1.0** | The launch is never blocked | You do not know for certain that 1.0.0 has it until the release bar is met |

What the review changed here:

- **Shape.** The chip code is a small separate Swift helper program, started only when the
  key is a chip key. Linking Swift into the main binary would load it on every start.
- **The spike answers four questions in two days**: does a round trip with stock age 1.4.0
  and plugin 0.3.0 work in both directions; how long does a chip read take on the M5; can the
  release machines build the helper (they need the macOS 26 SDK); what happens on a Mac that
  cannot do it (the answer must be a clean message).
- **The full bar moves to the release** (test T19) and is longer than v3's: key creation,
  access-control flags, independent test vectors for the combiner, a software stand-in so CI
  can test without a chip, the existing 4-entry limit per file, packaging for the tarball and
  Homebrew, behavior from `cargo install` (no helper, clear message), and a recovery key
  required in the same sitting.
- Spike keys never go into a real store.
- The installed age 1.3.2 and plugin 0.2.1 are not touched. Plugin 0.2.1 must never be used
  for PQ keys.

### 3.2 Recovery key (my pick: A)

| | Option | Trade-off |
|---|---|---|
| **A** | **A PQ recovery key on every scope. Its private half is in a passphrase-locked file you keep off the machines. 1.0.0 generates the passphrase (26 characters from a 32-symbol set with no look-alikes) and shows it once** | Always current. As strong as the store itself. You must keep the file and the passphrase |
| B | A snapshot of all values in one passphrase-locked file | Stale at once, and it adds no safety: the store in the git remote still depends on ML-KEM |
| C | No recovery key | One dead machine can lose everything |

Changed by the review: before the key counts, you unlock the file once with the passphrase
from your saved copy, as 0.6.0 already does. A wrong or lost character is caught while it can
still be fixed. A typed passphrase stays possible, with no claim about its strength.

### 3.3 Stay on the age format (my pick: A)

| | Option | Trade-off |
|---|---|---|
| **A** | **age's PQ hybrid** | Standard, fast, stock tools open the store. Gives up ML-KEM-1024 and a second kind of math today |
| B | Our own format | Meets all of this week's advice on paper. Nobody would review it and no stock tool could open it |

A is safe to pick because keys can be swapped: recipients are plain lines, and
`fastsecrets edit --reencrypt` rebuilds a scope for the current list.

## 4. Decisions I made

| # | Decision | Why | What it costs |
|---|---|---|---|
| D1 | One release, 1.0.0, tested first as candidates that only you can get | Your notes | No gradual rollout |
| D2 | The `age` crate is built with default features off, in test builds too | Classic key code is not in the binary. Compiled and confirmed | 1.0.0 can never read a 0.x store |
| D3 | A store file must hold at least one PQ entry, only allowed entry types (`mlkem768x25519`, plus `mlkem768p256tagv2` if chip keys ship), and at most one filler entry (type ending in `-grease`, which age adds on purpose) | Anything else could be readable by a classic attacker | None for honest stores |
| D4 | Recipients are read by the binary, must be PQ, and must not repeat | Catches a pasted old key at once | None |
| D5 | 1.0.0 lives in `~/.fastsecrets`: `store/`, `key.txt`, `state/`. It never opens the 0.x store, key or state | Design change 1 | 0.x settings do not carry over |
| D6 | **Closed 2026-12-06 (was Q2).** fastsecrets keeps reading `SECRETS_AGENT=1` as one more sign that an agent is present, next to its own `FASTSECRETS_AGENT`. It only reads that variable. It never sets it and never removes it | The other tool's README names it as the way to opt in an agent program that is not recognized by itself. Reading one more variable can only add masking. Both reviewers ruled the other way (drop it for clean isolation). The note under this table says who decided and what the search found | One name from the other tool stays in the code. A shell that sets it gets masked output from both tools |
| D7 | `fastsecrets run` removes `FASTSECRETS_*` and `_FASTSECRETS_*` from the child's environment, except `FASTSECRETS_AGENT`. It leaves `AGE_KEY` and `SECRETS_*` alone | v3's wording would have turned agent mode off in nested calls. The reviewers split on the other tool's variables; they are not ours to remove | A child sees the other tool's settings, as in any shell |
| D8 | Keychain items are named `fastsecrets:<NAME>`, and cleanup touches only that prefix | Both reviewers agree. Today one tool's cleanup can delete the other's items | A script that looked up a bare name must call `fastsecrets get` |
| D9 | The store has a `format` file. Four cases: no store yet, a store without the file (refused), `1` (fine), anything else (refused as newer or damaged). Checked before the key, the lock or the cache | A missing file alone cannot tell these apart | One small file |
| D10 | No `import` command | Copy and paste through `edit` carries values, run-only marks and time limits | A few minutes per scope, once |
| D11 | New stores get a `.gitattributes` with `* -text` | Line endings on Windows | None |
| D12 | Helper scripts sit in a folder named for their version. The binary uses only its own version's folder. The hourly job calls the binary | Design change 8 | The installer does a little more |
| D13 | Bash helpers stay for 1.0.0 except `key` and `recovery`. New commands are Rust only | Launch now, and shrink the Windows gap | Windows 1.1.0 starts with `key`, `get` and `run` |
| D14 | The 64 KB header limit is checked in bytes on write | Design change 6 | About 40 keys per scope |
| D15 | The recovery file's scrypt work factor is pinned at 18 | Stock `age` on any machine must open it. The crate has the setting (one reviewer said it does not; the source and a compile check say it does) | Unlock time not measured yet |
| D16 | Dropped since v2: posture, pin, second key, migration, sealed keys, handing files to an outside `age` | Nothing left for them to do | None |

**D6: who decided, and what the search found**

The project's assistant made this call so the owner would not have to answer Q2. It is not
the owner's own decision, and the owner can reverse it with one word.

On 2026-12-06 a read-only search of the owner's Mac looked for the variable in the shell
profiles, the settings folders of six agent programs (Claude Code, Codex, Gemini, agy,
Hermes and Pi), one shared agents folder, the background job definitions, the personal
scripts folder and the source tree. No secret store, key or keychain was opened. What it
found:

- Nothing sets it. No shell profile, agent setting, hook, background job or wrapper script
  assigns `SECRETS_AGENT`. The shell this search ran in did not have it set either.
- Every hit in the source tree (452 lines in 107 files) is inside a checkout of this project
  or of its site and benchmark drafts: the tool's own code, tests and docs.
- One saved terminal transcript in one agent's cache shows a one-off command that set it
  for a single call. Nothing there sets it for later shells.
- The other tool's README and helper library name it as the opt-in for an agent program
  that is not recognized by itself.

So the search found no setup that depends on this variable today. Nothing was found that
needs it. It stays as a safety net, at the price of one extra name in the code. If the owner
later wants the clean break both reviewers asked for, dropping it is a one-line change plus
the T9 case.

Limits of this evidence:

- Only this one Mac was searched. The owner's other machines were not.
- Only the places listed above were searched. Other agent programs, and the rest of the
  settings area (where the secret stores live), were left alone.
- The brief gave one more reason: that two of the owner's agent programs are not in the
  recognized list. That was not confirmed. One of them runs through Codex, whose shells are
  recognized. For the other, see U15 in section 10.

## 5. Design of 1.0.0

### 5.1 Names

| Thing | 0.x (shared with `secrets`) | 1.0.0 |
|---|---|---|
| Store folder | `SECRETS_DIR`, `~/.config/fastsecrets` | `FASTSECRETS_DIR`, default `~/.fastsecrets/store` |
| Key file | `AGE_KEY`, `~/.config/age/key.txt` | `FASTSECRETS_KEY`, default `~/.fastsecrets/key.txt` |
| State folder | `SECRETS_STATE_DIR`, `~/.local/state/fastsecrets` | `FASTSECRETS_STATE_DIR`, default `~/.fastsecrets/state` |
| Settings | `SECRETS_BACKEND`, `SECRETS_KEYCHAIN`, `SECRETS_ALLOW_KEYCHAIN`, `SECRETS_PASTEBOARD`, `SECRETS_COPY_SECONDS`, `SECRETS_LOCK_WAIT` | `FASTSECRETS_BACKEND`, `FASTSECRETS_KEYCHAIN`, `FASTSECRETS_ALLOW_KEYCHAIN`, `FASTSECRETS_PASTEBOARD`, `FASTSECRETS_COPY_SECONDS`, `FASTSECRETS_LOCK_WAIT` |
| Debug settings | `SECRETS_FAST_TRACE`, `SECRETS_FAST_FUZZ_ITERS` | `FASTSECRETS_TRACE`, `FASTSECRETS_FUZZ_ITERS` |
| Agent flag | `SECRETS_AGENT` | `FASTSECRETS_AGENT`. `SECRETS_AGENT` is still read as a marker, never set or removed (D6) |
| Outside age program | `SECRETS_FAST_AGE` | Removed |
| Internal variables, temp files | `_SECRETS_*`, `.secrets-render.*` | `_FASTSECRETS_*`, `.fastsecrets-render.*` |
| Keychain item | service `<NAME>` | service `fastsecrets:<NAME>` |
| Unchanged | | LaunchAgent label `com.fastsecrets.sync`, `FASTSECRETS_BASE_URL` |

### 5.2 Keys

1. `fastsecrets key new` is native. It writes a PQ key in the standard age identity format,
   folder mode 700, file mode 600, and never overwrites.
2. It refuses a path inside the store. If the path is inside some other git repository and
   not ignored there, it stops and says so. (v3's rule would have refused the default path
   for anyone whose home folder is a dotfiles repository.)
3. On a Mac it excludes the key from Time Machine and tells you so, in words that say what a
   restore will and will not bring back. `verify` warns when the key is excluded and the store
   has no recovery key, and warns when FileVault is off.
4. With chip keys (if C1 lands): `fastsecrets key new --secure-enclave`, through the helper
   program, in the plugin's identity format.
5. Deleted: `src/p256tag.rs` (803 lines) and `src/se_macos.rs` (342 lines).

### 5.3 Files and refusals

1. Order of checks in every command: the store's `format`, then the key, then anything that
   writes (lock, pull, cache).
2. Every file the command touches is checked against D3 before any key is tried, on the same
   bytes that are then decrypted. Armored files, env files and logins files alike. A header
   over the limit is refused, not skipped.
3. One refused file stops the whole command with a one-line reason. No value is printed, no
   child command starts, no cache is written. "Not encrypted to this machine" stays a normal,
   quiet case and is a different result.
4. `verify` checks the header of every store file, including scopes this machine cannot read.
5. Stated limit: with the keychain option on, `get --copy` can answer from the keychain
   without reading a file.

### 5.4 The crypto core

`key` and `recovery` are whole commands in Rust. The remaining bash helpers use four hidden
operations in the binary:

| Operation | Input | Output | Notes |
|---|---|---|---|
| encrypt | Plain text on standard input, a recipients file | The store file, written to a temp name and renamed | Checks D4 and D14 first |
| decrypt | One store file | Plain text on standard output, only after the whole file has checked out | Result codes: opened, not for this key, refused by policy, other error |
| inspect | One store file | Entry types and the count of real entries | Replaces the bash line counter, which miscounts filler entries |
| public key | The key file | The recipient line | |

No secret is ever passed as a command-line argument. Passphrases are read from the terminal.
Anything running as you can call the hidden decrypt operation directly, just as it can run
`age -d` with the key file today. That exposure is stated here and not changed.

### 5.5 Recovery

1. `fastsecrets recovery init` first checks what it needs: the cap on every scope it will
   change, and that this machine can push. It covers the scopes this machine can read, and
   names any scope it cannot read, so no scope is skipped silently.
2. It makes a PQ key, locks it with the generated passphrase and writes the locked file. It
   refuses a path inside the store or an unignored git repository.
3. You unlock the file once with the passphrase from your saved copy.
4. Only then is the public half written to `recovery.pub` in the store and added to every
   scope this machine can read. On an empty store that is all it does. A scope it could not
   read is finished from a machine that can, with `fastsecrets edit --reencrypt <scope>`,
   which adds the recorded key by itself. `verify` fails until every scope carries it.
5. From then on every write requires the recorded key among the recipients, and a new scope
   gets it without being asked. The logins feature uses the recorded key, not a comment line,
   to tell the recovery key from a machine.
6. A run that was interrupted can be repeated with the same file.
7. `fastsecrets recovery test FILE` proves the file and passphrase open every scope, env and
   logins. On an empty store it checks the recipients lists.
8. With only the file, the passphrase and a copy of the store, stock age works:
   `age -d -i fastsecrets-recovery-key.age store/<scope>.env.age`.
9. `verify` compares every recipients list against `recovery.pub`. It fails a store with a
   chip key and no recovery key.

### 5.6 People coming from 0.x

1.0.0 does not open the 0.x store, key or state. They stay where they are, untouched.

- When 1.0.0 finds no store of its own and sees a folder at `~/.config/fastsecrets`, it adds
  one line: a 0.x store is there, 1.0.0 does not read it, and the page to follow.
- That page (`docs/upgrade-from-0.x.md`, written in W8 and tested as T10) gives the exact
  steps: install 0.6.0 into a side folder, run it by its full path against the old store,
  copy each scope's text out with `edit` and `edit --logins`, compare the name lists, and
  paste into the new store.
- `fastsecrets sync install` on 1.0.0 replaces the old hourly job.
- Release candidates are marked as pre-releases and are kept out of Homebrew and crates.io
  (W1). Whether GitHub's "latest" then skips them is tested in a scratch repository before
  the first real one (T1).
- 1.0.0 keeps three things the 0.6.0 updater relies on: `install.sh --prefix P --version V`,
  the `setup-libexec` command, and `fastsecrets version` ending in the version number. So
  `fastsecrets update` on 0.6.0 finishes cleanly for the tarball, Homebrew and cargo.
- The old hourly job starts a helper by its old path. 1.0.0 leaves a small stand-in at that
  path that hands over to the binary, so the job keeps running without errors until
  `sync install` replaces it. With no 1.0 store it does nothing.

### 5.7 Built so Windows can follow

1. The crypto core is its own small crate with no Mac or Linux calls. Its tests run on a
   Windows runner from 1.0.0 on. This proves the PQ part and the file checks port. It does not
   prove the reader, which uses Unix-only calls in 10 source files today.
2. `key` is native, so a Windows machine can create its own key and hand over its public half.
3. Scope names are lowercase letters, digits, `_` and `-`, and Windows device names (`con`,
   `nul` and the like) are refused. This is a new rule: 0.x allows capitals.
4. Folders come from one function. No symlinks in the store. No new bash.

## 6. Work order, builder rules and tests

### 6.1 Work order

| Step | Work |
|---|---|
| W0 | The chip spike, only for C1 option B or C. Ends with numbers and your go or no-go |
| W1 | Release workflow: a tag with a `-` is a pre-release and skips the Homebrew tap and crates.io. Done and tested before anything is tagged |
| W2 | Crypto core crate: feature set, D3, D4, D14, the four operations, test files |
| W3 | Names and the home folder (5.1), Rust and bash together, by one builder |
| W4 | Native `key` and `recovery` (5.2, 5.5) |
| W5 | Move the bash helpers onto the core. Carry a refusal through every command (5.3) |
| W6 | `format`, `init`, per-version helper folders, the hourly job through the binary, the 0.x notice |
| W7 | `verify` |
| W8 | README, the upgrade page, packaging, measured numbers, the notice that 0.x ends |
| W9 | Release candidate on your machines (section 7), then 1.0.0 |

Each step runs only its own tests while in progress. The full suite runs once on the final
code. Tests write only to temporary folders, never to a real store, key or keychain.

### 6.2 Builder rules

| # | Rule |
|---|---|
| B1 | Check order as in 5.3 rule 1, in the binary and in every helper |
| B2 | Public commands exit 1 on a refusal, so nothing collides with a child's exit code in `run`. Only the hidden decrypt operation has distinct result codes |
| B3 | The binary's inspect operation replaces the bash entry counter and every `^age1` match |
| B4 | Plain text leaves the binary only after the whole file has checked out. Files are written to a temp name in the same folder and renamed. Keys are created with exclusive create |
| B5 | The child-environment rule (D7) holds on both paths of `run`: the Rust one and the bash one used for logins |
| B6 | Refusal tests use committed classic files. The `legacy` features appear nowhere, including dev-dependencies |
| B7 | The scope index gets a new format number, so a 0.x index is never trusted |
| B8 | Scope names as in 5.7 item 3 |
| B9 | Remove every leftover: the Homebrew formula's dependency on `age`, the installer's note about `age`, messages in `src/handoff.rs` and `src/lib.rs`, `DESIGN.md`, `AGENTS.md`, `llms.txt`, the skill file |
| B10 | Before launch, one read-through of the pinned decapsulation path (`ml-kem`, `x-wing`, `hpke`) by a second model, and the README states the remaining risk |

### 6.3 Tests

| Test | Passes when |
|---|---|
| T1 | In a scratch repository, never the real one: a candidate tag is published as a pre-release, the tap and crates.io steps are skipped, and the 0.6.0 updater pointed at that repository does not offer it. Only after that is a candidate tagged for real |
| T2 | Product tests run with logging decoys named `age`, `age-keygen` and `age-plugin-se` first on `PATH`, and the logs stay empty. Tests that compare with stock age call it by an explicit path |
| T3 | Each bad file (classic, mixed, unknown type, filler only, two fillers, over the limit, a passphrase file, armored forms, env and logins) stops `get`, `run`, `list`, `load`, `login`, `edit`, `export` and `verify`, warm and cold, even when a good name is asked for alongside. Nothing is printed, no child starts, no cache changes |
| T4 | A recipients file with an old key type or a repeated key stops the write and names the line |
| T5 | The feature listing of the build shows `age` with `armor` only, in normal and test builds, and code that names a classic key type fails to compile |
| T6 | The shared age vectors pass, the good ones and the bad ones |
| T7 | Stores written by fastsecrets open with stock age 1.3.2 and 1.4.0, and files written by them open in fastsecrets |
| T8 | Recovery: `init`, `recovery init`, `recovery test` on an empty store; a scope this machine cannot read (named, `verify` fails, and a second machine completes it); a scope added later; the cap; an interrupted run; and the exact one-step stock command on env and logins files |
| T9 | With every old name pointing at trap folders, and a 0.x store, key and state in place, the suite passes and the traps and the 0.x files are byte-for-byte unchanged. A nested `fastsecrets` inside `run` still sees agent mode. With no other marker set, `SECRETS_AGENT=1` alone turns agent mode on, and so does `FASTSECRETS_AGENT=1` alone (D6) |
| T10 | The upgrade page's commands, run exactly as printed against a 0.6.0 test store, bring every name across |
| T11 | No old name and no call to an `age` program is left in the source, helpers, packaging or docs, apart from a short allowed list |
| T12 | Keychain names: only in the opt-in system test, on a throwaway keychain. Cleanup removes only `fastsecrets:` items |
| T13 | 41 file keys write and read. One more stops on write. Mixed chip and file keys are tested on both sides of the byte limit |
| T14 | An install stopped at any point leaves a working old copy or a working new copy. The binary never runs another version's helpers. `fastsecrets update` run from 0.6.0 completes for the tarball, Homebrew and cargo installs. The 0.6.0 hourly job keeps running without errors after the upgrade, and `sync install` replaces it |
| T15 | `key new` refuses to overwrite, refuses the store, sets the modes and reports the backup exclusion |
| T16 | Speed gates from `DESIGN.md` hold with PQ keys: Mac p50 under 10 ms, Linux p50 and p99 under 5 ms, warm, cold and near the size limit. In addition a file-key read is at most 1 ms slower at p50 than 0.6.0, measured on the same machine in the same run; a larger gap needs the owner's sign-off. The README states only measured numbers |
| T17 | The dependency advisory check passes in CI |
| T18 | The crypto core's tests pass on a Windows runner |
| T19 | Chip keys only: the release bar in 3.1 |

## 7. Your own machines (a runbook for you, when 1.0.0 is ready)

Old and new sit side by side, so nothing has to be moved or deleted first.

1. Install 1.0.0. Install 0.6.0 into a side folder as the upgrade page says, so the old store
   stays readable.
2. `fastsecrets init` with a **new** private git remote.
3. `fastsecrets recovery init`. Keep the file and the passphrase in two different places.
4. Do the copy on a machine that reads every scope. `list` shows only the scopes a machine
   can read, so a scope it cannot read would be missed without any error. If no machine reads
   them all, repeat steps 4 and 5 on a second machine for the rest. Write down the scope names
   from the old `recipients/` folder first.
5. For each scope: create its recipients file in the new store (`init` makes only the first
   one). Open the scope with the old `edit` and the old `edit --logins`, copy the text, and
   paste it into the new `edit` and `edit --logins`. Run-only marks and time limits are lines
   in that text and come along. Then compare `list` on the old and the new side, and check the
   scope names against your list. Every name must be there.
6. `fastsecrets sync install`, which replaces the old hourly job.
7. On each other machine: install, clone the new remote into `~/.fastsecrets/store`, run
   `fastsecrets key new`, add its key on the first machine, `fastsecrets edit --reencrypt`
   there, then `fastsecrets load` and `fastsecrets verify` on the new machine.
8. Over the next weeks, replace the secrets that live long. The old ciphertext sat in a git
   remote under classic keys.
9. When you no longer need it, archive the old store. `~/.config/age/key.txt` and
   `~/.config/secrets` stay: the `secrets` tool uses them.

I will not do any of this. It touches your real store and keys.

## 8. Windows (1.1.0, the fast follow)

- The PQ part is pure Rust. T18 keeps the core building on Windows.
- 1.1.0 ships `key`, `get` and `run`, so a Windows machine can enroll and read. Its own gate
  is a test on Windows that creates a key, reads a value and runs a masked child. The write
  commands follow as they are rewritten in Rust.
- If the core ever failed on Windows, Windows waits, as you said.

## 9. What 1.0.0 may claim

- "Every store file is encrypted with age's post-quantum hybrid. fastsecrets 1.0.0 cannot
  write or read a store file of any other kind." If chip keys ship, the text names both
  hybrids (ML-KEM-768 with X25519, and with P-256).
- "Stores are standard age files." The README names only the stock versions the tests ran
  against. So far that is age 1.3.2 and 1.4.0 with file keys, from the earlier checks. Nobody
  has run a chip key yet; if chip keys ship, the README names the versions T19 used.
- The recovery file is described on its own: a passphrase-locked file, outside the store.
- Not claimed: "quantum-proof", any audit, any unmeasured number.
- Stated risks and limits: the PQ code underneath has no outside audit and no timing review;
  names, sizes, history and public keys are visible to anyone who can read the git remote;
  values that once sat in a 0.x store were under classic keys; the download check is a
  SHA-256 list from the same host; the keychain option keeps plain values in the keychain.

## 10. Not verified

| # | Item | What would settle it |
|---|---|---|
| U1 | The NSA advisory was never opened | Read the documents |
| U2 | Chip read time and the cost of starting the helper program | The spike |
| U3 | Which Macs support PQ chip keys, and which release runner images have the macOS 26 SDK | Apple and GitHub documentation, and the spike |
| U4 | Shared test vectors for `mlkem768p256tagv2`, and where its spec lives | Read the C2SP repositories |
| U5 | That GitHub's "latest release" skips a pre-release | T1, in a scratch repository, before any real candidate |
| U6 | No audited Rust ML-KEM code was found; the search was not exhaustive. What is said about `aws-lc-rs` comes from a reviewer | A targeted search |
| U7 | PQ read time in fastsecrets | T16 |
| U8 | The Time Machine exclusion method, and the FileVault check without admin rights | A test on the M5 |
| U9 | Stock age's default and maximum scrypt work factor | T8 |
| U10 | The core has never been built on Windows | T18 |
| U11 | The chip entry size (1,611 bytes) is computed, not measured | T13 |
| U12 | The new home folder `~/.fastsecrets` and the per-version helper folders are new in v4. No reviewer has attacked them | A review of v4, or the builder's first pass |
| U13 | Stock age 1.3.0, the first version with PQ keys, was not run. 1.3.2 and 1.4.0 were | T7 with 1.3.0 if the README wants to name it |
| U14 | The `libcrux-ml-kem` and `fips203` notes in the council file come from a research pass | Read each project's page before quoting them |
| U15 | Which marker variables the agy command-line agent sets in the shells it starts. Its program file mentions `GEMINI_CLI` and the text `AI_AGENT` (which may be part of a longer name), both on the recognized list, and a name of its own, which is not. Nothing was run to see which one a shell gets | Print the variable names (not the values) from inside one of its shells. If it sets a marker of its own, add that name to the recognized list |

## 11. Left to you, not asked now

- **Drop the keychain option in 1.0.0?** One reviewer proposed it: the fast reader ignores
  it, and it keeps plain values in keychain items. It would remove a feature, so it stays
  unless you say otherwise.
- **A third council pass on v4**, before a builder starts. I did not start one, and none
  is planned for now.

## 12. What changed from v3, by finding

| Change | Findings |
|---|---|
| Own home folder, fresh state, no in-place refusal | A-3, A-5, A-10, G-4, Astra's idea |
| Release workflow first | A-6, G-1 |
| Native `key` and `recovery`, a contract for the hidden operations | A-8, A-15, G-8, G-10, agy's idea |
| Recovery redesign | A-1, A-2, A-9, G-3, G-7 |
| A refusal stops the whole command | A-4, G-2, G-13 |
| Limit in bytes, stricter entry rule | A-7, G-9, G-13 |
| Chip key as a helper program, longer release bar | A-11, G-9 |
| Per-version helper folders, hourly job through the binary | A-5, G-6 |
| D7 fixed | A-10, G-8 |
| Test and build rules (T2, T5, T16, B6, B9) | A-12, A-14, G-5, G-11 |
| Corrected answers: the agent paragraph (2.2), the "alone" claim (2.5), the swap claim and `x-wing` (2.3), the risk table (2.2) | A-13, G-12 |
| Rejected: "the crate cannot pin the work factor" | G-7 |

Your 13 notes are answered as in plan-v3 section 11. No answer was reversed. Three were
corrected: 2.2, 2.3 and 2.5 above.
