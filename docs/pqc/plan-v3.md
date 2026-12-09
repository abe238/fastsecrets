# fastsecrets 1.0.0: post-quantum from the first public release (plan v3)

Date: 2026-12-06. Replaces `plan-v2.md`. Built from the owner's 13 notes on v2
(`feedback-v2.md`, verbatim). Planning only: no product code, no keys, no store was touched.

## 0. Read this first

**What is not settled (bad news first)**

1. This design is new and no outside reviewer has attacked it. The council reviewed v1, and
   v3 throws most of that design away. Section 10 lists everything unverified.
2. The US government advisory from this week was never opened (the pages refused automated
   reads). What this plan says about it comes from one engineer's reading, labeled as such.
3. A Mac chip key that is post-quantum is possible, but nobody has measured how slow it is
   or built it into a Rust binary. That is a spike, with a pass bar, before any promise.
4. The ML-KEM code under the `age` Rust crate has never had an outside audit (its own README
   says so), and after this week it carries the post-quantum claim on its own (2.5). No
   audited Rust alternative was found. Section 2.3 says what we do about it.

**The plan in six lines**

1. 1.0.0 is the first public version and it is post-quantum only. No migration, no classic
   mode, no second key, no posture file, no pin. Most of v2 is deleted.
2. 1.0.0 cannot read or write a classic file. The code for classic keys is not in the binary.
3. A store made by 0.x is refused with a clear message and is never changed. People on 0.x
   are told to start fresh.
4. Every name is unique to fastsecrets (`FASTSECRETS_*`, its own key folder, its own keychain
   prefix). Nothing is shared with the `secrets` tool.
5. All encryption happens inside the fastsecrets binary, with the `age` Rust crate. Files stay
   standard age files, so stock `age` can still open them.
6. Windows is the fast follow. The crypto core is kept free of Mac and Linux code so it ports.

**What I need from you: one answer**

- **C1, the Mac chip key** (section 3.1): A, B or C. My pick is C.

Two more picks are mine unless you object: the recovery key (3.2) and staying on the age
format (3.3). Each says what you give up.

## 1. Your direction, as I read it

| Your note | What it means for the plan |
|---|---|
| 1, 2, 7 | No migration. 1.0.0 is a fresh start and the first public version. 0.x users move forward on their own |
| 10 | Windows later, as the fast follow. Design so it can port. If PQ could not port, Windows waits |
| 11, 13 | Fully separate from the `secrets` CLI: own names, own key, own everything |
| 12 | I make the calls. You only get real A, B, C choices, with trade-offs |
| 3, 4, 5, 6, 8, 9 | Questions. Answered in section 2 |

## 2. Answers to your questions

### 2.1 Note 3: can a Mac Secure Enclave key be post-quantum?

**Yes.** v2 explained this badly. The facts, each checked on this Mac or in the source:

- The chip can hold a post-quantum key (ML-KEM-768) on macOS 26 and later. The macOS SDK on
  this Mac lists `SecureEnclave.MLKEM768` with "macOS 26.0" as the floor.
- Apple offers it in Swift only. The C interface that fastsecrets uses today for chip keys has
  no ML-KEM key type (searched the SDK headers: zero matches).
- The age world already supports it. The recipient starts with `age1tagpq1`. Go age, the Rust
  crate and the Mac plugin `age-plugin-se` all handle it, and its current form shipped in all
  three on 2026-12-01 (age 1.4.0, crate 0.13.0, plugin 0.3.0). In the plugin's source both
  halves of the key (ML-KEM-768 and P-256) are created inside the chip.
- What cannot be post-quantum: the chip keys fastsecrets 0.x uses (`age1se1`, `age1tag1`).
  Those are P-256 only. 1.0.0 drops them.
- What is missing: fastsecrets' own reader cannot decrypt with a post-quantum chip key yet.
  That part is our work (section 3.1).

### 2.2 Note 4: is a key file "lackluster"? How big is the risk?

The hacky part of v2 was the "sealed" idea (a software key wrapped by an old-style chip key).
v3 drops it. The real choice is a key in a file or a key in the chip.

| Situation | Key in a file (mode 600) | Key in the chip |
|---|---|---|
| Mac stolen while off or locked | Safe if FileVault is on | Safe |
| A backup or disk copy leaves your hands | The key goes with it unless excluded | The key cannot be copied |
| Malware, a bad package or an AI agent running as you | Can copy the key once and decrypt the store forever, from anywhere | Can ask the chip to decrypt while it runs on your Mac. Cannot take the key away |
| The Mac dies | Restore the key from your own backup, if you made one | The key is gone. A recovery key is required |
| Speed | Fastest (0.6.0 measures 3.24 ms per read with a classic file key) | Slower. 0.6.0 measures 9.05 ms with a classic chip key. The PQ chip key is not measured |
| Works on | Mac, Linux, later Windows | Macs on macOS 26 or later only |

How big is the risk of a file? The chip stops **theft** of the key. It does not stop **use**
of the key by something already running as you. After a malware incident you rotate every
secret either way. With a file you must also assume the attacker can read every later version
of the store they can get, until the machine key is replaced. One point matters for this
product: an AI agent in your shell can read a key file directly, which walks around the
masking and run-only guards. It cannot do that with a chip key.

Should we send fixes upstream? Nothing upstream is missing: the format, the encrypt side and
the plugin all exist. The missing piece is in our own reader. Once ours works, offering it
upstream as an example is optional and comes after 1.0.0.

### 2.3 Note 5: are we moving away from age?

**No.** fastsecrets stays on age: the same file format and the official Rust library (the
`age` crate, version 0.13.0, the latest, released 2026-12-01). No other Rust implementation
of age was found.

What changes: fastsecrets stops calling the separate `age` program found on the machine.
Today the bash side does that 13 times, and 12 commands stop when `age` is missing. Reasons:

1. The program on a machine can be any version. This Mac has 1.3.2. Version 1.4.0 changed the
   default key type and added warnings, and a future version will block old keys. A PQ claim
   cannot rest on whatever happens to be installed.
2. One download, nothing else to install. That matters for a public launch.
3. Speed, and Windows, where there is no bash and often no `age`.

When age gets an upgrade: we raise the pinned crate version, run the tests against stock
`age`, and ship a release. Stock `age` (1.3.0 or later) can always open a fastsecrets store
with the right key. That is an acceptance test (T6), so we never drift from the standard.

What I researched under the hood:

| Layer | What it is | Assurance |
|---|---|---|
| `age` crate 0.13.0 | Format, header, payload. Same project as the `rage` tool | Mature, shares test vectors with Go age |
| `hpke` 0.15.2 | The hybrid wrapper (called X-Wing in the age spec) | Maintained, no audit found |
| `ml-kem` 0.3.4 (RustCrypto) | The post-quantum math | README: "never been independently audited" |

Alternatives for the ML-KEM layer: `libcrux-ml-kem` (parts formally verified, still version
0.0.x), `aws-lc-rs` (a C library underneath), `fips203`. Using any of them means forking the
`age` crate or writing our own file format. Both are worse than the risk they remove. What
protects us instead: tests against the independent Go implementation and the shared test
vectors, exact version pins, an advisory check in CI, and the ability to swap (3.3). The
curve lock in the hybrid is a backstop we no longer count on (2.5). This table and the date
of the crate release come from a research pass. I read the `ml-kem` warning myself, not the
other pages (U14).

### 2.4 Note 6: posture and pin, in plain words

In v2 this was a guard against one trick: someone swaps your post-quantum store for a weaker
classic one and your machine quietly accepts it. It needed a file in the store, a record on
each machine and an override command.

**In v3 it is gone, and there is nothing for you to decide.** 1.0.0 has no weaker kind of
store to swap in. The binary refuses any file that is not post-quantum, and it cannot write
one. The rule is one list of allowed lock types compiled into the binary.

What you give up: nothing in safety. You do give up reading old classic files with 1.0.0,
which is what you asked for.

### 2.5 Note 8: recovery, after this week's news

What happened, and how sure each item is:

| Date | What | How sure |
|---|---|---|
| 2026-11-30 | Anthropic published new math against the lattice problems behind ML-KEM. A review group of cryptographers (CIRG) calls the attack "galactic": far beyond any computer, quantum or not. Their advice: keep moving to PQ, use the highest level you can, combine different kinds of math, and be able to swap algorithms fast | Read the CIRG statement, not the papers |
| 2026-12-01 | age 1.4.0: new keys are PQ by default, old keys warn. It cites the April 2026 estimates that quantum computers need far less than thought to break 256-bit curves | Read at the source |
| 2026-12-02 | An NSA advisory urges an immediate move to PQ. The author of age reads it as: 256-bit curves (X25519, P-256) are likely weaker than believed even without a quantum computer, and ML-KEM is fine | One engineer's reading. The NSA pages were not opened |
| 2026-12-03 | Cloudflare moved its all-PQ target from 2029 to 2027 and calls the lattice result purely theoretical | Read at the source |

What that means for us:

1. Going PQ-only now is right. Classic keys are the weak side.
2. Every age PQ key is a hybrid: an ML-KEM-768 lock plus a curve lock. After this week, count
   on the ML-KEM lock alone. Treat the curve lock as a bonus.
3. Limits we inherit from the age format: ML-KEM-768 only (no 1024), no second lock from a
   different kind of math, and a 128-bit file key. So two parts of the CIRG advice cannot be
   met today by any age tool. The third part, swapping fast, is how we cover that (3.3).

Now recovery. The recovery key is one more recipient on every scope, exactly like a machine.
Its private half sits in a file locked with a passphrase, kept off your machines. The
passphrase lock uses no public-key math at all, so it is the strongest link. The recovery key
itself leans on ML-KEM exactly as much as every machine key does, no more and no less.

So is it the best available? Yes. Section 3.2 has the options and why.

### 2.6 Note 9: the hybrid and the cap

**Nothing is asked of you.** In plain words:

- "Hybrid" means every file is locked twice per machine: an ML-KEM lock, which is the one we
  count on, and a curve lock, which is now a backstop (2.5).
- Each machine adds about 1.5 KB to the top of each file. fastsecrets limits that area to
  64 KB so a read stays fast and a broken file cannot make it use lots of memory.
- Result: at most 41 keys per scope, counting every machine, every person and the recovery
  key. Going over gives a clear error when you write. It can never produce a file that
  cannot be read.
- The limit is our own number. If anyone ever needs more than 41 on one scope, we raise it.
  The other way out is to split the scope.

## 3. Choices

### 3.1 C1: the Mac chip key (your call)

A key file must exist in any case, for Linux and for Macs before macOS 26. The question is
whether the chip key comes with 1.0.0.

| | Option | You get | You give up |
|---|---|---|---|
| A | File key only in 1.0.0. Chip key in 1.1.0 | Fastest launch. One code path on every system | Mac key theft protection at launch. 0.x had chip keys, so this looks like a step back on Macs |
| B | 1.0.0 waits until the chip key works, and Macs on macOS 26+ use it by default | Best protection on Macs from day one | Launch date depends on unmeasured work. Reads get slower on Macs. Swift code enters the build |
| **C** | **A short spike first (two working days at most). If it passes the bar below, the chip key ships in 1.0.0 as an opt-in. If it fails, it moves to 1.1.0 and the launch does not wait** | Launch is never blocked. You get the chip key at launch if it is cheap | Until the spike ends you do not know which. In 1.0.0 it is opt-in, not the default |

Pass bar for the spike (all five):

1. A file written by stock age 1.4.0 to the chip key opens in fastsecrets, and a file written
   by fastsecrets opens with age 1.4.0 plus `age-plugin-se` 0.3.0.
2. Reads with a file key do not get slower. The Swift code loads only for a chip key.
3. The chip read time is measured on the M5 and you see the number before deciding.
4. Release builds work for both Mac targets. Linux builds do not change.
5. With a chip key, setup requires a recovery key in the same sitting (the chip key cannot be
   backed up).

The spike runs on the M5 with age 1.4.0 and the plugin 0.3.0 unpacked in a temporary folder.
The installed age 1.3.2 and plugin 0.2.1 are not touched. Plugin 0.2.1 must never be used for
PQ keys: its own release notes say it wrote non-PQ files in two cases.

### 3.2 Recovery key (my pick: A)

| | Option | Trade-off |
|---|---|---|
| **A** | **Like today, upgraded: a PQ recovery key on every scope. Its private half is in a passphrase-locked file you keep off the machines. 1.0.0 generates the passphrase (26 random characters) and shows it once** | Always current. As strong as the store itself. You must keep the file and the passphrase |
| B | A snapshot: one passphrase-locked file holding a copy of all values. No public-key math | Stale from the minute it is made, and you have to remember to redo it. It adds no safety: the store in the git remote still depends on ML-KEM |
| C | No recovery key | One lost or dead machine can lose everything. Not acceptable with chip keys |

What you give up with A: nothing that B or C would give you. A typed passphrase stays
possible behind a flag (20 characters minimum). 130 random bits already exceeds the 128-bit
key inside every age file, so a longer passphrase buys nothing.

### 3.3 Stay on the age format (my pick: A)

| | Option | Trade-off |
|---|---|---|
| **A** | **age's PQ hybrid (ML-KEM-768 with X25519)** | Standard, fast, stock tools can open the store, designed and reviewed in public. Gives up ML-KEM-1024 and a second kind of math today |
| B | Our own format with ML-KEM-1024 or a non-lattice partner | Meets all of this week's advice on paper. We would design and maintain our own crypto format, no stock tool could open a store, nobody would review it, and files get larger and slower |

What makes A safe to pick: **swap-ability**. Recipients are plain lines in a file, and
`fastsecrets edit --reencrypt` rebuilds a scope for the current list. When age adds a stronger
key type, the path is one fastsecrets release, a new key per machine and one re-encrypt per
scope. The list of allowed lock types is one constant, and the store carries a format number.

## 4. Decisions I made (nothing needed from you)

| # | Decision | Why | What it costs |
|---|---|---|---|
| D1 | One release: 1.0.0, tested first as release candidates. The 0.7 to 0.9 ladder is gone | Your notes 1, 2, 7 | No gradual rollout |
| D2 | The `age` crate is built with default features off. Classic key code is not compiled in | "Cannot" is stronger than "does not" | 1.0.0 can never read a 0.x store |
| D3 | Allowed lock types: `mlkem768x25519`, plus `mlkem768p256tagv2` if chip keys ship. A file with any other type is refused, even when one of our keys would open it. The one exception is the random filler entry that age adds on purpose, whose type ends in `-grease` | Such a file is readable by a classic attacker | None for honest stores |
| D4 | Recipients must start with `age1pq1` (or `age1tagpq1` with chip keys). A write stops on any other line and names it | Catches a pasted old key at once | None |
| D5 | Names: see section 5.1. 1.0.0 never reads `SECRETS_DIR`, `AGE_KEY` or any other name the `secrets` tool uses, with one exception in D6 | Your notes 11, 13 | 0.x settings do not carry over |
| D6 | `SECRETS_AGENT=1` still counts as "an AI agent is here", next to `CLAUDECODE` and the other outside signals. Our own flag is `FASTSECRETS_AGENT` | Ignoring a signal that an agent is present would make fastsecrets less careful. Reading it cannot affect the other tool | One foreign name is still read. Say the word and it goes |
| D7 | `fastsecrets run` removes only `FASTSECRETS_*` from the child's environment. It no longer removes `AGE_KEY` or `SECRETS_*` | Those belong to another tool | A child can see the other tool's paths, as in any shell |
| D8 | Keychain items are named `fastsecrets:<NAME>`, and cleanup only touches that prefix | Today both tools use the bare name, so one tool's cleanup can delete the other's items | A script that looked up a bare name in the keychain must call `fastsecrets get` |
| D9 | The store has a `format` file holding `1`. A store folder without it is treated as 0.x and refused | Clean fresh start, and room for a later format | One small file |
| D10 | No `import` command. Moving values is copy and paste through `edit` (section 7) | You asked for no migration work, and `edit` already takes a whole scope | A few minutes per scope, once |
| D11 | New stores get a `.gitattributes` with `* -text` | Stops Windows from rewriting line endings | None |
| D12 | The binary and its helpers refuse to run together when their versions differ | The installer replaces files one at a time | None |
| D13 | The bash helpers stay for 1.0.0 on Mac and Linux, with every crypto step moved into the binary. New commands are written in Rust only | Launch now. The Windows gap shrinks instead of growing | Windows 1.1.0 starts read-only (section 8) |
| D14 | Header limit stays 64 KB: 41 recipients per scope, checked on write | Section 2.6 | Split a scope beyond 41 |
| D15 | The recovery file's lock strength is pinned (scrypt work factor 18) instead of auto-tuned | Stock `age` on any machine must be able to open it | Unlock time is fixed by the factor, not tuned per machine. Not measured yet |
| D16 | Dropped from v2: posture file, pin, `accept-classic`, the second key file, dual identities, migration commands, stamps, sealed keys, handing files to an outside `age`, `init --classic` | Nothing left for them to do | None |

## 5. Design of 1.0.0

### 5.1 Names

| Thing | 0.x (shared with `secrets`) | 1.0.0 |
|---|---|---|
| Store folder | `SECRETS_DIR` | `FASTSECRETS_DIR`, default `~/.config/fastsecrets` |
| Key file | `AGE_KEY`, default `~/.config/age/key.txt` | `FASTSECRETS_KEY`, default `~/.config/fastsecrets-key/key.txt` |
| State folder | `SECRETS_STATE_DIR` | `FASTSECRETS_STATE_DIR`, default `~/.local/state/fastsecrets` |
| Other settings | `SECRETS_BACKEND`, `SECRETS_KEYCHAIN`, `SECRETS_ALLOW_KEYCHAIN`, `SECRETS_PASTEBOARD`, `SECRETS_COPY_SECONDS`, `SECRETS_LOCK_WAIT`, `SECRETS_FAST_TRACE`, `SECRETS_FAST_FUZZ_ITERS` | The same words after `FASTSECRETS_` (`FASTSECRETS_BACKEND`, `FASTSECRETS_TRACE`, and so on) |
| Agent flag | `SECRETS_AGENT` | `FASTSECRETS_AGENT` (D6) |
| Outside age program | `SECRETS_FAST_AGE` | Removed |
| Internal variables | `_SECRETS_*` | `_FASTSECRETS_*` |
| Keychain item | service = `<NAME>` | service = `fastsecrets:<NAME>` |
| Already unique, unchanged | | LaunchAgent `com.fastsecrets.sync`, the edit lock, `FASTSECRETS_BASE_URL` |

The rename covers the Rust side too: the child-environment filter in `src/runcmd.rs` and the
agent list in `src/audit.rs`, as well as every helper under `libexec/`.

### 5.2 Keys

1. `fastsecrets key new` makes a PQ key natively and writes it in the standard age identity
   format. Folder mode 700, file mode 600. It never overwrites.
2. It refuses a path inside the store or inside any git work tree.
3. On a Mac it also excludes the key file from Time Machine. `verify` reports whether
   FileVault is on. The README says other backup tools will copy the file.
4. With chip keys (if C1 lands): `fastsecrets key new --secure-enclave`, macOS 26 or later.
   The identity file follows the plugin's format, so stock age plus the plugin can use it.
5. Deleted from the binary: the hand-written P-256 code (`src/p256tag.rs`, 803 lines) and the
   old chip code (`src/se_macos.rs`, 342 lines).

### 5.3 Files and refusals

1. Store layout is unchanged: `store/<scope>.env.age`, the logins files, `recipients/`,
   `audit-seals/`, plus the new `format` file.
2. Reading: the header is checked before any key is tried. Every lock type must be on the
   allowed list (D3). Filler entries (type ending in `-grease`) are ignored by every check
   and count.
3. Writing: recipients are checked (D4), the 64 KB limit is checked (D14), then the file is
   written by the native core.
4. A refused file gets its own exit status and a one-line reason.

### 5.4 The crypto core

One hidden command group in the binary replaces every outside call:

| Today (outside program) | 1.0.0 (inside the binary) |
|---|---|
| `age -R recipients -o out in` (edit) | encrypt to a recipients file |
| `age -d -i key file` (library, every read on the bash side) | decrypt |
| `age-keygen`, `age-keygen -y` (key, recovery, library) | make a key, show its public half |
| `age -p`, `age -d` on the recovery file | lock and unlock with a passphrase |
| `age-plugin-se keygen` (key, init) | removed, or the chip path from C1 |
| the `age` presence check in 12 commands | removed |

The binary hands its own full path to each helper it launches, and the helper calls back
through that path. Nothing is looked up on `PATH`. This holds for every install layout
(tarball, Homebrew, cargo).

### 5.5 Recovery

1. `fastsecrets recovery init` makes a PQ key, locks it with a generated passphrase, writes
   the locked file outside the store, adds the public half to every scope and re-encrypts.
2. The key is never on disk unlocked. The passphrase is shown once, to a person at a
   terminal. The command is refused in an AI agent's shell, as today.
3. `fastsecrets recovery test FILE` proves the file and passphrase still open every scope.
4. With nothing but the file, the passphrase and a copy of the store, stock age works:
   `age -d -i fastsecrets-recovery-key.age store/<scope>.env.age`.
5. `init` ends by offering `recovery init`. `verify` fails a store that has a chip key and no
   recovery key, and warns for a store with file keys and no recovery key.

### 5.6 A store from 0.x

1.0.0 lands on the same binary path and the same default store folder as 0.x, and
`fastsecrets update` in 0.6.0 jumps to the latest release. So a 0.x user who updates gets a
binary that refuses their store. The refusal has to carry the way out:

```
fastsecrets: this store was made by fastsecrets 0.x. Its keys are not post-quantum.
fastsecrets 1.0.0 does not read it or change it. Nothing was touched.
To keep your secrets:
  1. Read them with the old key:   age -d -i <old key file> <store>/store/<scope>.env.age
     or reinstall 0.6.0:           install.sh --version v0.6.0   then   fastsecrets export
  2. Move the old store aside:     mv ~/.config/fastsecrets ~/.config/fastsecrets-0.x
  3. Start fresh:                  fastsecrets init
```

Release candidates are published as pre-releases, so `update` on 0.6.0 does not pick them up.

### 5.7 Built so Windows can follow

1. The crypto core has no Mac or Linux calls, and its tests run on a Windows runner in CI
   from 1.0.0 on. This is the proof that the PQ part ports.
2. Folders come from one function, so Windows paths are one change.
3. No symlinks in the store. Scope names stay lowercase letters, digits, `_` and `-`.
4. No new bash (D13).

## 6. Work order and acceptance tests

| Step | Work |
|---|---|
| W0 | The chip key spike (only for C1 option B or C). Ends with a short report and your go or no-go |
| W1 | Crypto core: default features off, allowed list, native encrypt, decrypt, keygen and passphrase lock. Delete the classic code |
| W2 | Names (section 5.1), on the Rust side and the bash side together, by one builder |
| W3 | Move all 13 outside `age` calls into the core. Remove the 12 `age` presence checks |
| W4 | Store `format` file, `init`, the 0.x refusal, `.gitattributes`, the version match check |
| W5 | Recovery (section 5.5) |
| W6 | `verify`: every file PQ, every recipient PQ, the cap, key location, FileVault, recovery present |
| W7 | README, site and changelog. Speed numbers measured again. A plain notice that 0.x ends |
| W8 | Release candidate on the owner's machines (section 7), then 1.0.0 |

Each step runs only its own tests while in progress. The full suite runs once on the final
code. Tests write only to temporary folders, never to a real store, key or keychain.

| Test | Passes when |
|---|---|
| T1 | With no `age` on `PATH`, the whole suite passes. With a fake `age` that logs every call, the log is empty |
| T2 | A file with a classic lock, a mixed file and a file with an unknown lock are each refused, with their own exit status. A file with a `-grease` entry is accepted |
| T3 | A recipients file holding an old `age1...` key, an SSH key or an `age1se1` key stops the write and names the line |
| T4 | The shared age test vectors for the PQ hybrid pass |
| T5 | A store written by fastsecrets opens with stock `age` (1.3.0 or later) and the key. A file written by stock `age` to the same recipients opens in fastsecrets |
| T6 | The recovery file opens with stock `age` and the passphrase, and then opens every scope |
| T7 | With `SECRETS_DIR`, `AGE_KEY` and the other old names pointing at trap folders, 1.0.0 works and nothing in the traps is read, created or changed. `SECRETS_AGENT` is tested apart: set alone, it turns agent mode on (D6) and changes nothing else |
| T8 | In a throwaway keychain file made by the test, cleanup removes only `fastsecrets:` items. A bare-name item placed by the test survives |
| T9 | A 0.x store folder gets the refusal text and is byte-for-byte unchanged afterward |
| T10 | 41 recipients write and read. 42 stops on write with the cap message |
| T11 | `key new` refuses to overwrite, refuses a path inside a store or a git work tree, and sets the modes |
| T12 | The built binary holds no classic key code (checked in the build's feature list and by T2) |
| T13 | `get` and `run` timing is measured at real size on the M5 and on Linux. The README states only measured numbers |
| T14 | The crypto core's tests pass on a Windows CI runner |
| T15 | Binary and helpers from different versions refuse to run together |
| T16 | The dependency advisory check passes in CI |
| T17 | With chip keys only: the five points of the spike bar, repeated on the final code |

## 7. Your own machines (a runbook for you, when 1.0.0 is ready)

This is a one-time move of your values. It is done by hand and needs no new code.

1. Before installing 1.0.0, on a machine that can read everything: open each scope with the
   old `fastsecrets edit` (and `edit --logins`) and keep the text in your password manager.
2. Install 1.0.0. Move the old store aside (step 2 of the message in 5.6).
3. `fastsecrets init` with a **new** private git remote. The new history then holds no old
   ciphertext.
4. `fastsecrets recovery init`. Store the file and the passphrase in two different places.
5. Paste each scope back with `fastsecrets edit`.
6. On each other machine: install, move its old store aside the same way, clone the new
   remote into `~/.config/fastsecrets`, and run `fastsecrets key new`. Add its key on the
   first machine and run `fastsecrets edit --reencrypt` there. Then run `fastsecrets load`
   and `fastsecrets verify` on the new machine.
7. Delete the plain text from step 1.
8. Over the next weeks, replace the secrets that live long (API keys, tokens). The old
   ciphertext sat in a git remote under classic keys, and age's own guidance is to treat such
   data as readable one day, whatever is done to it now.

Leave `~/.config/age/key.txt` and `~/.config/secrets` alone on every machine. The `secrets`
tool still uses them, and 1.0.0 never reads them.

I will not do any of this. It touches your real store and keys.

## 8. Windows (1.1.0, the fast follow)

- The PQ part is pure Rust and has no Mac or Linux dependency. T14 keeps that true.
- The gap is the bash helpers and the Unix-only calls in the reader. 1.1.0 ships the reader
  first (`get`, `run`), then the write commands as they are rewritten in Rust.
- If the core ever failed to build or pass on Windows, Windows waits, as you said.
- WSL2 is a normal Linux install and is documented in 1.0.0 once the suite has run there.

## 9. What 1.0.0 may claim

- "Every file is encrypted with age's post-quantum hybrid (ML-KEM-768 with X25519).
  fastsecrets 1.0.0 cannot write or read anything else."
- "Stores are standard age files. Stock `age` 1.3.0 or later opens them with your key."
- Not claimed: "quantum-proof", any audit, any speed number that was not measured.
- Stated limits: file names, sizes, history and public keys are visible to anyone who can
  read the git remote. Values that once sat in a 0.x store were encrypted with classic keys.
  The download check is a SHA-256 list from the same host.

## 10. Not verified

| # | Item | What would settle it |
|---|---|---|
| U1 | The NSA advisory and joint statement were never opened. The claim about 256-bit curves is one engineer's reading | Read the documents |
| U2 | Chip read time, and whether Swift code slows start-up | The spike (W0) |
| U3 | Which Mac chips support PQ chip keys. Apple states only the macOS 26.0 floor | Apple documentation, or the spike on each Mac |
| U4 | Whether shared test vectors exist for `mlkem768p256tagv2`, and where its spec text lives | Read the C2SP repositories |
| U5 | No one states that Rust age and Go age agree on PQ files. The shared vectors suggest it | T4 and T5 |
| U6 | No audited Rust ML-KEM code was found. The search was not exhaustive | A targeted search before 1.0.0 |
| U7 | PQ read time in fastsecrets | T13 |
| U8 | The Time Machine exclusion method comes from non-Apple pages | A test on the M5 |
| U9 | Stock age's default and maximum scrypt work factor (18 and 22) are from memory | T6 |
| U10 | The crypto core has never been built on Windows | T14 |
| U11 | The 41 figure was measured for file keys. A chip key's entry is a little larger | T10 with chip recipients |
| U12 | That `update` on 0.6.0 skips pre-releases relies on GitHub's "latest release" rule | Check with the first release candidate |
| U13 | v3 has had no council review | A council pass on v3, if you want one |
| U14 | The alternatives in 2.3 (`libcrux-ml-kem`, `aws-lc-rs`, `fips203`), their versions, and the release date of the `age` crate come from a research pass, not from pages I read | Read each project's page before quoting them in the README |

## 11. What changed against each of your notes

| Note | On | Change in v3 |
|---|---|---|
| 1 | Summary: second key, pin | Removed both. 1.0.0 is PQ-only, 0.x users are told to start fresh (0, D1, 5.6) |
| 2 | Summary: migration | Removed all migration design and commands (D16) |
| 3 | F10: chip code | Rewritten: the chip can do PQ on macOS 26+, and what is missing is in our reader (2.1) |
| 4 | Q1: plain key | Sealed idea dropped. Risk table, upstream answer, and a real A, B, C choice (2.2, 3.1) |
| 5 | "never runs an age program" | Explained: still age, as a library inside the binary. Dependency research added (2.3) |
| 6 | Q3: posture | Removed. Explained in plain words what it was and what replaces it (2.4) |
| 7 | Q4: migration | Removed. A short hand runbook for your own machines only (7) |
| 8 | Q5: recovery | This week's news, what it changes, options A, B, C with trade-offs (2.5, 3.2, 3.3) |
| 9 | Q7: hybrid and cap | Explained. Nothing asked of you. The limit is ours and can move (2.6, D14) |
| 10 | Q8: Windows | Fast follow. Portability rules and a Windows CI test from 1.0.0 (5.7, 8) |
| 11 | D1: key path | All names unique to fastsecrets, including the keychain (5.1, D5 to D8) |
| 12 | D2 to D12 | Replaced by a table of decisions already made, each with its cost (4) |
| 13 | 4.1: keys | One key, one path, isolated from the `secrets` tool. Nothing asked of you (5.2) |

## 12. Sources read for this version

- age v1.4.0 release notes and `age-encryption.org/pq-warning`
- `age-plugin-se` v0.3.0 release notes and source (`Crypto.swift`, `Plugin.swift`)
- The macOS SDK on the M5: CryptoKit interface and Security framework headers
- The `age` crate 0.13.0 source, and the `ml-kem` README
- CIRG statement of 2026-11-30, the Cloudflare post, and two posts by the author of age
  (2026-04-06 and 2026-12-02)
- This repository at 0.6.0: the helpers under `libexec/`, `src/`, `install.sh`, the README
