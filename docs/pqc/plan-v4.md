# fastsecrets 1.0.0: post-quantum from the first public release (plan v4)

Date: 2026-12-06. Replaces `plan-v3.md`. Built from a second council review of v3
(`review-v3-astra.md`, `review-v3-agy-neon.md`, verdicts in `review-v3-council.md`). The
owner's direction from `feedback-v2.md` is unchanged. Planning only: no product code, no keys,
no store was touched.

Updated later on 2026-12-06: Q2 is closed. See D6 in section 4.

Second update, same day: C1 is closed (1.0.0 waits for the chip key), the NSA advisory was
read in full (2.7), an assurance plan replaces the bare audit caveat (2.8), and the
not-verified list is sorted into settled, owned by a test, and open (section 10).

Third update, 2026-12-07: a full post-quantum chip read was built and timed in a scratch
spike (3.1, evidence in `spike-chip-read/`). The chip design changed (5.4), `src/se_macos.rs`
stays (5.2), the chip gate has a proposed number (T16), and one new choice is open (3.4).

Fourth update, same day: 3.4 is closed. The helper that stays running ships in 1.0.0 as an
option, off by default (5.9, W4c, T24). The chip gate is accepted (T16). A section on what
may be said in public about speed is new (9.1). Both answers reached me through the
project's assistant, not in the owner's own words.

Fifth update, same day: the build started. The owner granted four things in their own words
("A B C D", answering a list): the build, scratch copies of stock age 1.4.0 and its plugin,
throwaway chip keys held in memory, and a private scratch repository for T1. Nothing is
merged to main, tagged or released. Evidence for each step is under `evidence/`. W0's round
trip with the stock tools is done and settles U16: the wrapped key layout was as assumed,
the comment lines above it were not (5.2, `evidence/w0-roundtrip/`). A council review, at
most three rounds, is the last step before the release candidate (W8b). The owner asked for
that step in their own words on 2026-12-07.

## 0. Read this first

**What v3 got wrong (bad news first)**

1. v3 said release candidates would not reach people on 0.6.0. The release workflow in this
   repository publishes every tag as a normal release. A candidate would have been offered to
   every 0.6.0 user by `fastsecrets update`.
2. The message v3 planned for a 0.x store gave commands that do not work as written.
3. `init` and then `recovery init`, the order v3 told you to use, fails on an empty store.
4. v3 said "count on the ML-KEM lock alone" as a fact. It rested on one reading of an
   advisory that nobody here had read. The advisory is now read (2.7), and the plan states
   an assumption and calls it one (2.5).

**What is not settled (bad news first)**

1. **The launch now waits on the chip key.** That is what you chose for C1, and it has a
   price. Four things must work before 1.0.0 can ship, and none is proven yet: a round trip
   with stock age and the Mac plugin in both directions, a build of the helper program on the
   release machines (the workflow runs on macOS 15 images today, and the helper needs the
   macOS 26 SDK), a clean answer on Macs that cannot hold such a key, and a read time you
   accept. If one fails, 1.0.0 waits until it is fixed, or you change C1.
2. **A chip read does not meet the 10 ms Mac speed gate, in any design.** A full
   post-quantum chip read was built and timed on the M5 on 2026-12-07 (3.1). Back to back
   it takes 14.4 ms with the design this plan now uses. Today's 0.6.0 chip read took
   11.6 ms in the same run, and a post-quantum file-key read 4.9 ms. The helper design v4
   first described took 18.5 ms and is dropped. A helper that stays running reaches
   10.3 ms, at the price of a background process (3.4). With the chip key as the Mac
   default every Mac read pays this. Chip reads have their own gate (T16).
3. **After a short rest every chip read is slower again, today's included.** With 2 seconds
   between reads, 0.6.0's chip read took 21.3 ms and the new design 24.3 ms
   (40 reads per row, order shuffled). The repo's gate and the README's number (9.05 ms)
   measure back-to-back reads, so they understate one read out of the blue. The shipped
   product has this too. Post-quantum adds 3.0 ms on top in this case, about the same as
   back to back.
4. **Today's 0.6.0 chip read did not meet the 10 ms gate in this run either.** The Mac was
   busy with other work the whole time (load average 5 to 9), and no quiet run was
   possible. It is a number from one busy night, and no claim about a quiet Mac.
5. **The Rust post-quantum code still has no outside audit.** That fact did not change. What
   changed: the plan now says where that code runs, what 1.0.0 does about it, and what only
   an audit would add (2.8).
6. **Nobody outside knows what the disclosed discoveries are.** The NSA names no broken
   algorithm (2.7). The plan takes the cautious assumption and labels it (2.5).
7. **The launch now also waits on the helper that stays running** (5.9). It is an option
   and off by default, but it is one more program path to build, test and package before
   1.0.0 (W4c, T24).
8. **The two numbers given for that option come from two different builds.** 10.3 ms needs
   the build that loads Apple's libraries only when needed. 14.4 ms is the build 0.6.0
   ships. One shipped binary gives either 14.4 ms off and about 12 ms on, or 15.3 ms off
   and 10.3 ms on (3.4). T16 measures both in the product and the release ships one.
9. v4's changes, this update included, have had no outside review.

**The not-verified list, sorted (section 10).** 19 items: 9 settled by reading the source or
running a test, 1 closed by a decision, 7 owned by a named test or work step, and 2 open.

**What this update changed**

| Change | Where |
|---|---|
| C1 is closed: 1.0.0 waits for the chip key, and it is the default on Macs that can hold one | 3.1, 5.2, 6, 7 |
| The NSA advisory was read in full and is quoted in its own words | 2.7 |
| An assurance plan for the post-quantum code: where it runs, the release gates, the swap check, what an audit would add | 2.8 |
| A one-step `rekey` command, so a new key type is a small release | 5.8 |
| Work order: the chip spike is step one of required work, a new step W4b builds the helper, and W1, W2, W4 and W7 grew | 6.1 |

**What the 2026-12-07 update changed**

| Change | Where |
|---|---|
| A full post-quantum chip read was built and timed: ten designs, 300 reads each | 3.1, `spike-chip-read/` |
| Chip design: the helper does the ML-KEM step only. The binary does the P-256 step itself, at the same time, and joins the two | 3.1, 5.4, 2.8, W4b, T19 |
| `src/se_macos.rs` and the HPKE functions of `src/p256tag.rs` stay | 5.2 |
| The chip gate has a proposed number | T16 |
| New choice: a helper started for each read, or one that stays running. Closed the same day: both, the second as an option that is off by default | 3.4, 5.9, D20, W4c, T24 |
| The chip gate is accepted | T16 |
| What may be said in public about speed | 9.1 |
| Three new not-verified items | 10.3 |

**What the review changed (eight things you can see)**

| # | Change | Why |
|---|---|---|
| 1 | 1.0.0 gets its own home folder, `~/.fastsecrets` (store, key, state). It never opens `~/.config/fastsecrets` | A 0.x store and a 1.0 store can no longer be confused, by either version. Nothing has to be moved aside |
| 2 | The release workflow is fixed before any candidate is tagged | See item 1 above |
| 3 | `key` and `recovery` are written in Rust, inside the binary | No unlocked key ever sits in a shell variable. Windows can create its own key later |
| 4 | Recovery: the recovery public key is recorded in the store and required on every write. It works on an empty store. You re-enter the passphrase before it counts | "Recovery present" must mean recovery works |
| 5 | A file that breaks the post-quantum rule stops the whole command, in every command | In v3 such a file could be skipped quietly |
| 6 | The size limit is checked in bytes when writing. About 40 keys per scope | 41 chip keys would not have fit |
| 7 | The chip key is a small separate helper program | The main binary stays pure Rust, and file-key reads cannot slow down |
| 8 | Helper scripts live in a folder named for their version, and the hourly job goes through the binary | An interrupted install can no longer mix two versions |

Everything else from the review became builder rules and tests (section 6). You do not need
to read those.

**What I need from you**

- Nothing blocks the plan. C1 is answered (3.1).
- The chip gate and the choice in 3.4 are answered. Both answers were relayed to me by the
  project's assistant. If either is not what you meant, say so and I change it back.
- One thing to know, not to decide: the public line about speed holds for chip reads on a
  Mac, back to back and after a 2-second rest. It has to be measured again in the product,
  on a quiet Mac, before it is published (9.1).
- Three optional choices wait in section 11: an outside audit, a request to age upstream,
  and one more review of this plan.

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
- Tested on 2026-12-06 on the M5 Pro (macOS 27.2.1): a throwaway PQ chip key was made and
  used, with no prompt (3.1).
- Tested on 2026-12-07: a scratch copy of the reader decrypted a store file with such a
  key, end to end (3.1). That code is a scratch spike. The product does not have it yet.
- What is missing is in fastsecrets itself: its reader cannot decrypt with such a key yet.

### 2.2 A key in a file or a key in the chip

| Situation | Key in a file (mode 600) | Key in the chip |
|---|---|---|
| Mac stolen while powered off | Safe if FileVault is on | Safe |
| Mac stolen while logged in with the screen locked | The disk is unlocked. Safe only as long as the lock screen holds | The key cannot be copied. A process already running as you can still use it |
| A backup or disk copy leaves your hands | The key goes with it unless excluded | The key cannot be copied |
| Malware, a bad package or an AI agent running as you | Can copy the key once and decrypt the store forever, from anywhere. A read-only file tool is enough | Can ask the chip to decrypt while it runs on your Mac. Cannot take the key away |
| The Mac dies | Restore the key from your own backup, if it was in one | The key is gone. A recovery key is required |
| Speed | Fastest: 4.9 ms on the M5, back to back | Slower: 14.4 ms in the same run, so about 9.5 ms more per read (3.1) |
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
| `hpke` 0.15.2 | Wraps the file key with the joined lock | Its README: nobody has done a paid audit. Cloudflare reviewed version 0.8 |
| `x-wing` 0.1.1 | Joins ML-KEM-768 and X25519 into one lock | Its README: "never been independently audited" |
| `ml-kem` 0.3.4 | The post-quantum math | Its README: "never been independently audited" |

Compiled and confirmed for this plan (compile only, no key made): with default features off
and `armor` on, the crate offers PQ keys, passphrase files with a settable work factor, chip
recipients and armor, and has no classic key code.

The three README lines were read in the pinned versions. What tests can and cannot show,
where this code runs once the chip key is the Mac default, and what 1.0.0 does about the
missing audit are all in 2.8.

v3 said another ML-KEM library would need a fork of the crate. That was wrong. The crate's
recipient and identity types are open, so the wrap step can be written on top of another
library. Whether that is practical is a one-day check in W2 (2.8).

### 2.4 Posture and pin

Gone, and nothing for you to decide. 1.0.0 has no weaker kind of store to swap in. The binary
refuses any store file that is not post-quantum and cannot write one.

### 2.5 This week's news, and recovery

| Date | What | How sure |
|---|---|---|
| 2026-11-30 | New math against the lattice problems behind ML-KEM. A review group (CIRG) calls the attack "galactic", far beyond any computer. Advice: keep moving to PQ, use the highest level you can, combine different kinds of math, be able to swap fast | Read the CIRG statement, not the papers |
| 2026-12-01 | age 1.4.0: new keys are PQ by default, old keys warn | Read at the source |
| 2026-12-02 | The NSA tells owners of national security systems to "immediately accelerate the transition to post-quantum cryptography", after AI companies disclosed discoveries that affect "some cryptographic systems currently in use". It names no broken algorithm | Read in full: the press release, the joint statement and the seven-page advisory (2.7) |
| 2026-12-03 | Cloudflare moved its all-PQ target from 2029 to 2027 | Read at the source |

What that means for us:

1. Going PQ-only now is right.
2. Every age PQ key is two locks: ML-KEM-768 and a 256-bit curve (X25519 for a file key,
   P-256 for a chip key). A file is safe while **either** lock holds. That is the claim, and
   it does not depend on the advisory.
3. **Planning assumption, and it is ours:** treat the curve lock as if it may fail early, so
   the ML-KEM-768 lock has to hold by itself. The advisory does not say the curves are
   broken (2.7). We plan for the worse case because both curves are on its list of things to
   find and replace, and because planning that way costs nothing. The curve lock stays. It
   is free, and it still covers a flaw in ML-KEM code for as long as the curve holds.
4. Under that assumption the ML-KEM code matters more. 2.8 says what 1.0.0 does about it.
5. Limits we inherit from age: ML-KEM-768 only, no second lock from a different kind of math,
   a 128-bit file key. The NSA's bar for national security systems is ML-KEM-1024 and
   256-bit keys, so fastsecrets 1.0.0 does not meet that suite (CNSA 2.0) and will not claim
   to. Swapping fast is how we cover the gap (3.3, 5.8).

Recovery: the recovery key is one more recipient on every scope, exactly as strong as a
machine key. Its private half sits in a passphrase-locked file kept off your machines. That
lock uses no public-key math. Options and trade-offs are in 3.2.

### 2.6 The hybrid and the cap

Nothing is asked of you. Each key adds about 1.5 KB to the top of each file: 1,557 bytes
for a file key and 1,611 bytes for a chip key, both measured with the pinned crate. fastsecrets limits that area to 64 KB. The limit is now checked in bytes at the
moment of writing, so a file that cannot be read can never be written. In practice: 41 file
keys, or 40 chip keys, per scope, counting the recovery key. The limit is our own number and
can be raised.

### 2.7 The NSA advisory, read in full

Read first-hand on 2026-12-06:

- The NSA press release of 2026-12-02 and the joint statement from ONCD, NSA and CISA of the
  same day, both on nsa.gov, opened in a browser.
- The advisory itself: "Immediate Actions to Push Toward Post-Quantum", PP-26-4956, December
  2026, version 1.0, seven pages. The government site refused an automated download. The
  owner saved the PDF from the official address, and all seven pages were read.

**What it is.** A to-do list for organizations that run national security systems. Its six
numbered actions, by title:

1. "Inventory where cryptography is currently used"
2. "Move TLS services to TLS 1.3 with approved crypto profiles"
3. "Stand up PQC Certificate Authorities and roots of trust"
4. "Replace or reconfigure certificates, PKI, and code signing"
5. "Update and upgrade software and firmware to enable PQC"
6. "Triage non-upgradable systems and add live detection for residual weak cryptography"

**Its own words on the points that matter here.**

| Topic | Words of the advisory |
|---|---|
| What "PQC" means in it | Footnote 1: "The Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) is the suite of post-quantum cryptography (PQC) approved for national security systems (NSS). When noting PQC throughout, CNSA 2.0 is the guidance specific for NSS." |
| Elliptic curves, action 1 | "Record which algorithms each system uses for key establishment, signatures, and certificates, particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)." |
| Elliptic curves, action 2 | "Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences." |
| Elliptic curves, the older suite (table II, CNSA 1.0) | For ECDH and for ECDSA: "Use Curve P-384 for all classification levels." |
| RSA sizes | Action 3, with its footnote mark left out here: "Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure." That footnote: "2K may be required for legacy support in certain instances." Table II, for RSA: "Minimum 3072-bit modulus for all classification levels" |
| Hybrid key exchange | Action 2: "Enabling PQC settings where available; otherwise configure to the strongest approved classical options." Under it: "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications." |
| ML-KEM | Only in table I (CNSA 2.0): "ML-KEM-1024 for all classification levels." |
| ML-DSA | Only in table I: "ML-DSA-87 for all classification levels." |
| Symmetric algorithms | Table I, AES: "Use 256-bit keys for all classification levels." SHA: "Use SHA-384 or SHA-512 for all classification levels." |
| A stopgap | Action 6: "An interim solution may be to update to use CNSA 1.0 algorithms." |
| After an upgrade | Action 5: "After upgrading, configure the product to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place." |
| Data at rest | Nothing. The advisory covers TLS, certificates, code signing and firmware |

**From the two press pages.**

- Press release: "NSA advises National Security Systems (NSS) owners, operators, and vendors
  to immediately accelerate the transition to post-quantum cryptography (PQC)."
- Press release: "Frontier SI companies have engaged with the U.S. government to responsibly
  disclose recent discoveries that impact the security of some cryptographic systems
  currently in use."
- Press release: "Adversaries are already collecting encrypted information to decrypt once
  the capabilities become available."
- Press release, in its list of actions: "Ensure systems support cryptographic agility,
  including sufficient processing power, memory, and capacity for future algorithm updates."
- Joint statement: "Our current assessment, in consultation with these technology companies,
  is that recent SI advances do not present an immediate and widespread threat to that
  cryptography."

**What the advisory does not say.**

- It names no algorithm as broken. It calls some elliptic-curve options "weaker" without
  naming them. Its list is of algorithms "not approved in CNSA 2.0 or CNSA 1.0". P-256 and
  X25519 were never in those suites: the 2016 table already says P-384.
- It never names P-256, X25519 or Curve25519. They are covered only by the words "elliptic
  curves other than P-384 or P-521". EdDSA is named.
- It says nothing new about ML-KEM-768. ML-KEM appears once, as ML-KEM-1024, the standing
  rule for national security systems.
- It does not say which hybrid to use. By its summary, RFC 10024 defines three for TLS 1.3:
  X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. (The RFC's summary was read, not
  the whole RFC.)

**Where the reading by the author of age goes beyond the PDF.** His post of 2026-12-02
concludes three things: 256-bit curves (P-256, X25519, Ed25519) are likely broken or much
weaker than believed; RSA and P-384 may hold for a while; ML-KEM and ML-DSA are fine. None of
the three is a sentence in the advisory. He infers them from the press release (AI companies
disclosed discoveries), from a curve list that leaves out P-384 and P-521 while RSA is not
on it, and from the new permission for hybrids. That is an expert's inference, and it may be
right. Other published readings call the same list an inventory checklist that claims
nothing is broken. Those were read only as search excerpts.

**What it means for fastsecrets.**

- age's two hybrids pair ML-KEM-768 with X25519 (file keys) and with P-256 (chip keys). Those
  are the same pairs as two of the three RFC 10024 hybrids, used in a file format where the
  RFC is about TLS. Both curves fall under the advisory's list.
- So the plan assumes the ML-KEM-768 lock has to hold by itself (2.5, item 3).
- fastsecrets does not meet CNSA 2.0, the suite for national security systems: it has
  ML-KEM-768 where the suite asks for 1024, and a 128-bit file key where the suite asks for
  256-bit keys. age offers nothing larger today.
- The press release asks for agility. 5.8 makes that a tested command.

### 2.8 Assurance for the post-quantum code

This section replaces the one-line caveat "no outside audit".

**The fact.** No outside party has audited the Rust code that does the post-quantum math in
1.0.0 (the table in 2.3).

**What else exists.** Read on 2026-12-06 at each project's own pages, some as search
excerpts of those pages.

| Code | State | Why it is not the 1.0.0 answer |
|---|---|---|
| `ml-kem` (RustCrypto), the pinned one | No audit. Its own tests cover the NIST vectors (in its repository) and the Wycheproof set (in the published crate) | It is what the `age` crate uses |
| libcrux ML-KEM | Formally verified. In February 2026 an outside firm reported three errors inside the verified ML-KEM specification and proofs | "Verified" was not a clean pass, and the `age` crate does not use it |
| AWS-LC, reached from Rust through `aws-lc-rs` | C code. AWS states that its FIPS 140-3 validated module includes ML-KEM | A C build plus joining code of our own. A swap is not confirmed (below) |
| Go's `crypto/mlkem`, which stock age 1.4.0 uses through its `filippo.io/hpke` library (read in both sources) | The Go team's post says Google contracted Trail of Bits to audit the core cryptography packages, and lists ML-KEM in scope. The joining code in `filippo.io/hpke` is outside that audit | Go. It serves as our independent check (gate 2) |
| Apple CryptoKit and the Secure Enclave | Apple states that CryptoKit's ML-KEM is formally verified against FIPS 203 and that ML-KEM can run inside the Secure Enclave | Mac only. Whether the chip runs that verified code was not confirmed, and the plan claims nothing about it |

**Where the Rust post-quantum code runs once the chip key is the Mac default.**

| Operation | Mac with a chip key | Linux, a Mac with a file key, and recovery |
|---|---|---|
| Reading (the private-key step) | In the Secure Enclave, for both halves. The ML-KEM-768 step goes through the helper (Apple's CryptoKit). The P-256 step is done by the binary through Security.framework, with the code 0.6.0 uses for its chip keys. Joining the two halves and opening the entry is Rust code in the binary, which is new code of ours (about 70 lines in the spike). With the option of 5.9 on, the chip steps go through the helper that stays running, and the joining code is the same | Rust: `ml-kem`, `x-wing`, `hpke` |
| Writing (wrapping the file key for each recipient) | Rust, for every recipient of either kind. No private key is involved | Rust |
| Making a machine key | In the chip | Rust |
| Making and using the recovery key | Rust | Rust |

So the chip key takes the unaudited Rust code off the read path of a Mac. That code stays on
every write, on Linux, on Macs that fall back to a file key, and in recovery. The joining
code is new and ours, so it gets vectors and round trips against stock age (T19). It is
Rust, so those vectors run on every platform, with no chip.

**What 1.0.0 does about it.** These are release gates. The project's assistant proposed
them, and I adopted them as decision D18.

1. **Known answers (T20).** The NIST vectors for ML-KEM-768 (key generation, wrapping,
   unwrapping) and the Wycheproof set run in our CI against the exact pinned version.
2. **Two independent implementations (T21).** Random keys and files go both ways between
   fastsecrets and stock Go age. ML-KEM-768 is also cross-checked against `aws-lc-rs`, in a
   test crate of its own: one side makes the key, the other wraps, the first unwraps, and
   the secrets must match.
3. **Timing (T22).** A statistical timing test of the unwrap step, run on the M5 and on a
   Linux machine before release, with the result recorded.
4. **Pins and a watch (T17).** The lock file is committed, builds use it as is, and the
   advisory check runs on every push and on a weekly schedule, so a new advisory against a
   pinned crate shows up even when nobody pushes.
5. **A read-through (B10).** One reading of the pinned unwrap path by a second model.

**The swap, checked honestly.** The brief asked for a second backend (`aws-lc-rs`) that
passes the same tests, as a 1.0.0 gate. It is not a gate in this plan, for two reasons found
today. First, the documented `aws-lc-rs` interface makes a key at random or loads one from
saved bytes. An age key is a short seed, and no documented way to build a key from such a
seed was found there. Second, a swap means writing the joining code (X-Wing and HPKE) ourselves, and that
would be new unaudited crypto of our own. What the plan does: W2 holds a one-day check of
whether `aws-lc-rs` can open a file written for an age PQ key. If it can, the second backend
becomes a build variant before launch. If it cannot, the answer to a flaw in `ml-kem` is a
fixed pinned version in a small release, and `rekey` (5.8) if keys are affected.

**The timing exposure, plainly.** A timing leak helps someone who can measure many unwrap
steps on your machine. For a local command-line tool there are two such parties. A program
already running as you can read a key file directly, so timing gives it nothing more, and
with a chip key the unwrap happens in the chip. Someone who can push files into your store's
git remote would also need precise timings of your reads, which a git remote does not give
them. The realistic exposure is small. It is still tested (T22), because "small" is an
argument and T22 is a measurement.

**What an outside audit would still add.** A person paid to read the pinned ML-KEM, X-Wing
and HPKE code for what tests do not find: subtle timing leaks, misuse of randomness, and how
secrets are held in memory. Tests show right answers. They do not show that nothing leaks.
Whether to pay for one is your choice (section 11).

## 3. Choices

### 3.1 C1: the Mac chip key (closed: B)

**Closed 2026-12-06.** The owner chose "1.0.0 waits for the chip key". That is row B, word
for word. The answer reached me through the project's assistant, who relayed it.

| | Option | You get | You give up |
|---|---|---|---|
| A | File key only in 1.0.0. Chip key in 1.1.0 | Fastest launch. One code path | Mac key-theft protection at launch. Mac users who want it later make a new key and re-encrypt |
| **B, chosen** | **1.0.0 waits for the chip key** | **Best protection on Macs from day one** | **The launch then depends on Swift packaging, on release machines with the macOS 26 SDK and on Mac hardware coverage** |
| C | A two-day spike decides go or no-go, and the launch never waits | The launch is never blocked | Not knowing whether 1.0.0 has it |

What B costs, first:

1. The launch date now depends on the chip work (W0, W4b, T19).
2. Speed. By default every read on a Mac pays the helper's start plus the chip's time.
   A full read was timed on 2026-12-07 (below): 14.4 ms back to back, against 4.9 ms for a
   file-key read and 11.6 ms for today's chip read. The 10 ms Mac gate cannot hold for chip
   reads.
3. The release workflow has to build the helper on a macOS 26 image. GitHub lists such an
   image (section 10, U3a). Our workflow has never run on it.
4. A second code path, in Swift, to keep correct and to package three ways.
5. A chip key dies with its Mac. On a Mac the recovery key stops being optional.

**The chip, timed: the parts (2026-12-06).** M5 Pro, macOS 27.2.1, with the owner's yes. A scratch Swift program
made one throwaway ML-KEM-768 key and one throwaway P-256 key in the Secure Enclave, the two
halves a chip read uses. It ran twice, so four throwaway keys in all. Each lived only in
that program's memory, with no user-presence flag. Nothing was saved, no keychain and no
store was touched, and no prompt appeared. Each run did 300 operations per step. The start
cost was timed apart, with no chip call: a Python script started the program and waited for
it to exit, 300 times in each of two rounds.

| Step | Median | 5th to 95th percentile |
|---|---|---|
| Start a helper program that loads the Apple libraries it needs (an empty program: 2.1 to 2.3 ms) | 4.5 to 5.0 ms | 3.8 to 6.7 ms |
| Load the ML-KEM key from its wrapped form | 0.6 to 0.7 ms | 0.6 to 1.0 ms |
| ML-KEM-768 unwrap in the chip | 2.2 to 2.3 ms | 2.0 to 2.8 ms |
| P-256 key agreement in the chip | 5.0 to 5.2 ms | 4.7 to 5.6 ms |
| Both chip steps back to back | 7.2 to 7.5 ms | 6.9 to 8.2 ms |

Making a key took 2.5 to 2.8 ms (ML-KEM-768) and about 4.1 ms (P-256), once each per run.

Those were parts, added up. The start figures in that table came from a slower way of
starting programs and are replaced by the full-read numbers below.

**A full read, timed (2026-12-07).** The owner asked for the full read to be measured. A
scratch copy of the product's reader was patched to open a post-quantum
chip entry end to end: key file, index, header, the entry's tag, both chip steps, the
joining step, the payload, the value printed. It can reach the chip in ten ways, so the
designs were timed against each other in one run. Sources, method and raw results are in
`spike-chip-read/`. It is scratch code: nothing went into `src/`.

Method. M5 Pro, macOS 27.2.1. 300 reads per row, a fresh process for each read, rows
interleaved in six rounds, the key file passed over a pipe and never on disk. Every design
first decrypted a test value correctly (37 of 37). No read failed. The Mac was busy with
other work throughout (load average 6.5), and no quiet run was possible.

| Read, back to back | Median | 5th to 95th percentile |
|---|---|---|
| File key, post-quantum (0.6.0) | 4.9 ms | 3.9 to 6.2 ms |
| Chip key of today (0.6.0, classic P-256) | 11.6 ms | 10.6 to 12.9 ms |
| PQ chip, v4's first design: a helper started per read does both chip steps | 18.5 ms | 17.2 to 20.0 ms |
| **PQ chip, the design this plan now uses: a helper started per read does the ML-KEM step while the binary does the P-256 step** | **14.4 ms** | **13.5 to 16.2 ms** |
| PQ chip, a Swift library loaded into the binary, same split of the two steps | 14.1 ms | 12.8 to 15.5 ms |
| PQ chip, a helper that stays running does both steps | 12.3 ms | 11.2 to 13.8 ms |
| The same, with the binary built to load Apple's libraries only when needed | 10.3 ms | 9.6 to 11.0 ms |

All rows but the last use the default build, the one 0.6.0 ships. The repo's own bench
script starts programs a slower way: its numbers run about 1.5 ms above these (checked on
the file-key row: 6.4 ms there for the installed 0.6.0). So in the gate's own terms the
rows read about 13, 16 and 12 ms for today's chip read, the new design and the helper that
stays running.

What the spike found:

1. **No design gets under 10 ms.** The best with nothing left running is about 14 ms. The
   best of all, a helper that stays running, is 10.3 ms here and about 12 ms in the gate's
   own terms.
2. **The chip does one thing at a time.** Inside one running program the ML-KEM step takes
   2.3 ms and the P-256 step 4.8 ms. Both in turn take 7.2 ms, and both at once 6.9 ms.
3. **P-256 is the slow half, and the entry format requires it.** It cannot be skipped. A
   variant with the P-256 half in the key file and only ML-KEM in the chip measured 10.6 to
   14.3 ms per read. It is not used: such a key is no longer the plugin's format, stock age
   with the plugin could not use it, and a copied key file would give away one of the two
   locks.
4. **A program that uses Apple's CryptoKit starts about 2.6 ms slower than an empty one**
   (3.7 ms against 1.0 ms). Only a helper that is already running avoids that. Linking the
   Swift library into the binary at build time gains nothing (14.2 ms).
5. **Running the P-256 step in the binary while the helper starts hides most of the
   helper's start.** That is the 4 ms between 18.5 and 14.4.
6. **A read after a short rest is slower in every row.** The rest costs every chip read 9
   to 10 ms, 0.6.0's included, and a file-key read 3 ms. The post-quantum chip read stays
   about 3 ms slower than today's chip read. The table is below this list. The repo's gate
   does not measure this case. T16 now does.
7. **The first run of this table was unfair to some rows, and was redone.** The harness
   started each read without the variable `__CF_USER_TEXT_ENCODING`. The shell this work
   ran in carries it. Without it, every program that loads Apple's base library at launch
   starts 1 to 2 ms slower. The numbers above are from the rerun with that variable set.
   Both sets of raw results are kept. Whether SSH sessions and background jobs carry the
   variable was not checked. Where it is missing the first table is the real one, so the
   product hands it to the helper itself (W4b).

After 2 seconds of rest before every read, 40 reads per row, the order of the rows shuffled
each round. The Mac was even busier during this run (load average 17).

| Read after 2 seconds of rest | Median | 5th to 95th percentile |
|---|---|---|
| File key, post-quantum (0.6.0) | 7.9 ms | 4.8 to 9.2 ms |
| Chip key of today (0.6.0), default build | 21.3 ms | 17.4 to 23.4 ms |
| Chip key of today (0.6.0), on-demand build | 22.5 ms | 19.9 to 24.6 ms |
| PQ chip, the design this plan uses, default build | 24.3 ms | 21.0 to 26.6 ms |
| PQ chip, the same, on-demand build | 25.3 ms | 21.2 to 28.4 ms |
| PQ chip, a helper that stays running, on-demand build | 19.1 ms | 16.6 to 20.4 ms |

The gap between the design this plan uses and today's chip read is 3.0 ms with the default
build and 2.8 ms with the on-demand build, about the same as back to back. Two earlier runs
of this case (20 reads per row, fixed order) are in the raw results and scatter more: their
gaps run from 2.3 to 8.4 ms.

What these numbers do not show:

- No round trip with stock age 1.4.0 and plugin 0.3.0. Nothing was installed for the spike.
  The key file follows fastsecrets' own reading of the plugin's format, and no key file
  made by the plugin was read (U16). Done later the same day as W0, with scratch copies of
  both tools: `evidence/w0-roundtrip/`. The reading was wrong in one place (5.2, item 4).
- The spike does not compare the ML-KEM public half in the chip with the key file. The
  product must (T19).
- A first read after a long idle. Only the 2-second rest was measured (U17).
- A quiet Mac, any other Mac, macOS 26.
- The helper that stays running was timed only while hot. Its start, its exit when idle
  and its behavior across an update were not built.
- A chip read through the repo's bench script. That script needs the key file on disk, and
  the spike kept every key in memory.

Keys made for all of this, on 2026-12-06 and 2026-12-07: 18 throwaway chip keys (4 in the
parts timing, 14 in the spike's seven runs) and 6 throwaway software keys. Each lived only in the memory
of a scratch program and in pipes between its child programs, with no user-presence flag.
None was saved, no keychain and no store was touched, and no prompt appeared. Nothing is
left that could use them.

What B means in this plan:

- **Required.** The PQ chip key ships in 1.0.0. 1.0.0 does not launch without it.
- **Default on Macs that can hold one.** `fastsecrets key new` on such a Mac makes a chip
  key. `--file` makes a file key. (The default comes from the assistant's relay of the
  owner's answer. Row B alone did not say it.)
- **Fallback, said plainly.** Three cases get a file key, with one line that says why:
  macOS older than 26; no Secure Enclave (very old Macs, virtual machines, CI); and no helper
  program on disk (an install by `cargo install`). fastsecrets finds out by asking the
  helper, never by reading the OS version. A helper that is missing or will not start counts
  as "cannot". The helper is built to start on every macOS the binary supports (14 and
  later), so that on an older system it can answer "no" itself. On Linux, and later on
  Windows, the key is always a file key.
- **Intel Macs.** The release also builds for Intel Macs. Their download carries the same
  helper. Whether an Intel Mac with a security chip can hold a PQ key is not known (section
  10, U3b). The helper answers on each machine, and "no" means a file key.
- **Recovery in the same sitting.** A chip key cannot be copied or backed up. `key new`
  with a chip key tells you to run `recovery init` next, and `verify` fails until a recovery
  key exists.
- **The spike is step one of the work (W0). It is no longer a gate.** It answers four
  questions with numbers. One is answered: how long a chip read takes on the M5, helper
  start included (above). Three are open: does a round trip with stock age 1.4.0 and plugin
  0.3.0 work in both directions; can the release machines build the helper; what happens on
  a Mac that cannot hold such a key (the answer must be a clean message). A bad answer is a
  blocker to fix or to bring to you. It no longer moves the chip key to 1.1.0.
- **Shape.** The chip code is split in two. A small separate Swift helper program does the
  ML-KEM-768 step, because Apple offers that step in Swift only. The binary does the P-256
  step itself, through Security.framework, with the code 0.6.0 already uses for its chip
  keys, and it does so while the helper starts. The binary then joins the two results and
  opens the entry. The helper is started only when a file carries an entry for this Mac's
  chip key. A file-key read never starts it. Linking Swift into the main binary was
  measured and gains nothing.
- **The release bar is T19.** It now holds the read-time measurement and the helper design.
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

A is safe to pick because keys can be swapped: recipients are plain lines,
`fastsecrets edit --reencrypt` rebuilds a scope for the current list, and
`fastsecrets rekey` does the whole store in one step (5.8).

### 3.4 C4: how the chip is reached on each read (closed: A by default, B as an option)

New on 2026-12-07, from the measured numbers in 3.1.

**Closed the same day.** The helper started for each read (A) stays the default. The helper
that stays running (B) ships in 1.0.0 as an option the user turns on or off, off by
default, and the tool says why when asked and when it is switched (5.9). The answer reached
me through the project's assistant, who relayed it. The owner's own words did not reach me.

| | Option | You get | You give up |
|---|---|---|---|
| **A** | **A helper started for each chip read** | **14.4 ms per read back to back, 2.8 ms more than today's chip read. Nothing runs between reads. The helper is a small Swift program (about 130 lines in the spike)** | **The fastest read** |
| B | A helper that stays running | 10.3 ms per read back to back, 1.3 ms less than today's chip read (12.3 ms with the default build) | A background process for each logged-in user that keeps the chip keys loaded and answers on a local socket. More code that has to be right: who may connect, how it starts and stops, what happens during an update. A background job to package in the tarball and in Homebrew |

Both options use the same key and the same store files, so switching between them needs no
new key and no re-encryption. After 2 seconds of rest: 24.3 ms for A, 19.1 ms for B
and 21.3 ms for today's chip read (3.1, finding 6).

**The two numbers come from two builds.** The binary can be built two ways (DESIGN.md,
section 6): with Apple's two libraries linked at launch, which is the build 0.6.0 ships, or
loaded only when a chip key is used. One shipped binary is one of the two:

| Shipped build | Chip read, A (default) | Chip read, B (option on) | File-key read on a Mac |
|---|---|---|---|
| Libraries linked at launch, as 0.6.0 | 14.4 ms | 11.9 to 12.3 ms | 4.9 ms |
| Libraries loaded on demand | 15.3 ms | 10.3 ms | 3.0 ms |

Today's 0.6.0 chip read is 11.6 ms and 12.6 ms in the same two builds. So "10.3 against
14.4" compares two different programs. With one program, the option gains 2.1 to 2.5 ms
(first row) or 5.0 ms (second row).

The released 0.6.0 is the first kind of build, at 11.6 ms. Against it, A costs 2.8 ms more
with the first build and 3.7 ms more with the second. 3.7 ms is tight against the 4 ms gate
and is no longer "about 3 ms" (9.1). So the build that ships has to be the first kind,
unless the product's own numbers say otherwise. T16 measures both builds in the product,
and the text the tool prints carries the numbers of the build that ships (5.9).

## 4. Decisions I made

| # | Decision | Why | What it costs |
|---|---|---|---|
| D1 | One release, 1.0.0, tested first as candidates that only you can get | Your notes | No gradual rollout |
| D2 | The `age` crate is built with default features off, in test builds too | Classic key code is not in the binary. Compiled and confirmed | 1.0.0 can never read a 0.x store |
| D3 | A store file must hold at least one PQ entry, only allowed entry types (`mlkem768x25519` for file keys and `mlkem768p256tagv2` for chip keys), and at most one filler entry (type ending in `-grease`, which age adds on purpose) | Anything else could be readable by a classic attacker | None for honest stores |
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
| D17 | A one-step `fastsecrets rekey` is part of 1.0.0 (5.8) | The NSA press release and the CIRG statement both ask for agility. A future key type is then one small release. The project's assistant proposed it and I adopted it | One more command to build and test (T23) |
| D18 | Release gates for the post-quantum code: T20, T21 and T22, plus exact pins and a weekly advisory check. A second backend is a one-day check in W2 and not a gate | 2.8. Proposed by the project's assistant. The scope of the second backend is my call | A C library in one separate test crate, and more CI time |
| D19 | On a Mac the binary asks the helper whether a chip key is possible, and falls back to a file key with a stated reason | C1. The OS version alone cannot tell: virtual machines and a missing helper look the same to it | One helper start during `key new` |
| D20 | The helper that stays running is in 1.0.0 as an option, off by default. Its design is 5.9: no login item and no launchd job, started by a chip read, gone after 10 minutes without one, and a read never fails because of it | 3.4, as relayed. The design choices inside 5.9 are mine | One more program path to build, test and package (W4c, T24). A background process for users who turn it on |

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
4. Chip keys (C1): on a Mac, `key new` asks the helper whether this Mac can hold a PQ chip
   key. If it can, the key is made in the chip, in the plugin's identity format, and the
   command tells you to run `recovery init` next. If it cannot, the key is a file key and
   one line says why (macOS older than 26, no Secure Enclave, or no helper installed).
   `--file` asks for a file key outright.
   The format is the one `age-plugin-se` 0.3.0 writes, read from a key it made (W0): one
   `AGE-PLUGIN-SE-1` line that holds a 2-byte length, the wrapped P-256 key, a 2-byte length
   and the wrapped ML-KEM-768 key; the recipient in a `# public key (post-quantum):`
   comment; and the classic `age1se1` form of the P-256 half in the plain `# public key:`
   comment. 1.0.0 writes exactly that, takes the recipient only from the post-quantum
   comment, checks the plain comment against it, and never shows the `age1se1` line as a
   public key. A key made by either tool then works with the other, which W0 showed in both
   directions.
5. Deleted: the classic entry types in `src/p256tag.rs`. Kept: its HPKE functions, which
   the post-quantum chip entry reuses, and `src/se_macos.rs` (342 lines), which now does the
   P-256 step of a post-quantum chip read (3.1). An earlier version of this plan deleted
   both files.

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

With a chip key, the decrypt operation first finds the entry that carries this Mac's tag.
That needs only the public half, so no chip call is made for other machines' entries. It
then starts the helper with the ML-KEM half of that one entry and, while the helper starts,
does the P-256 step itself through Security.framework. The helper returns one 32-byte
shared secret over a pipe, never on a command line. The binary joins the two secrets and
opens the entry. At most 4 entries with this Mac's tag are tried per file, as today.

With the option of 5.9 on, the binary first asks the helper that stays running, over a
local socket, and falls back to the steps above when that helper is not there.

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

### 5.8 Changing keys fast (`rekey`)

1. `fastsecrets rekey` re-encrypts every scope this machine can read to the current
   recipients lists, in one step. It names any scope it could not read, and that scope is
   finished from a machine that can, as in 5.5.
2. Two uses: a machine gets a new key, or a key type is replaced. The allowed entry types
   (D3) are one list in the core. A future age type, for example one built on ML-KEM-1024, is
   added to that list, tested against stock age and shipped as a small release. `rekey` then
   moves a store to it.
3. The limit, said plainly: `rekey` does not protect what was already encrypted and pushed.
   Old files stay in the git history and on the remote under the old keys. If an old lock is
   believed broken, the values themselves must be replaced at their providers.
4. T23 is the drill.

### 5.9 Fast chip reads: a helper that stays running (an option, off by default)

This is option B of 3.4. Off is the default. With it off, nothing in this section runs or
listens, and `off` removes what `on` left behind: the marker, the socket, the lock file and
the `run` folder.

**The command.** Rust, inside the binary (D13).

| Command | What it does |
|---|---|
| `fastsecrets chip-helper on` | Turns the option on for this user on this Mac and prints the explanation below. It starts nothing: the helper starts with the next chip read |
| `fastsecrets chip-helper off` | Turns it off, tells a running helper to exit, removes the marker, the socket, the lock file and the `run` folder, and prints one line: each chip read starts its own helper again |
| `fastsecrets chip-helper status` | On or off, whether a helper is running and since when, and the same explanation |

- The setting is one marker file, `chip-helper.on`, in the state folder
  (`~/.fastsecrets/state` by default, 5.1). It belongs to one user on one Mac and never goes
  into the store. If the state folder is wiped, the option is off again, which is the safe
  side.
- On a Mac whose key is a file key, and on Linux, `on` says there is no chip key here and
  changes nothing.
- `on` and `off` are for the user at their own terminal. In a recognized agent shell they
  refuse with one line, like `rm` does (an environment check: a guardrail, never a security
  boundary). `status` always answers.

**What `on` prints.** `status` prints the same text under its first line. N, M and the Mac
are filled in from T16's measurement of the product, never from the spike.

```
Fast chip reads are on.
A small helper program now stays running for your user while you use fastsecrets.
Why: a chip read takes about N ms this way and about M ms without it
(measured on <Mac>, back to back, method: <link>).
What it costs: one background process for your user. It starts with your next chip
read, answers only your own user on a local socket, and exits after 10 minutes
without a read. While it runs it keeps this Mac's chip key loaded. The key still
cannot leave the chip.
It adds no protection. Anything running as you can already ask the chip to decrypt.
Turn it off: fastsecrets chip-helper off
```

**How a read goes with the option on**

1. The binary finds the entry that carries this Mac's tag, as in 5.4.
2. It connects to the socket. If a helper answers, the binary sends the two halves of that
   entry together with the two wrapped keys from the key file. The helper does both chip
   steps and returns two 32-byte shared secrets. The binary joins them and opens the entry
   with the same Rust code as in 5.4. (If the shipped build links Apple's libraries at
   launch, the binary may do the P-256 step itself and ask the helper for the ML-KEM step
   only: 11.9 ms against 12.3 ms in the spike. T16 decides with the product's numbers.)
3. If nothing answers, the binary starts the helper in the background and does this read
   the per-read way (5.4). A read never waits for a helper to come up.
4. If the helper answers with an error, takes longer than 250 ms, or fails a check below,
   the binary does this read the per-read way and removes the socket file, so the next read
   starts a fresh helper. It says so only when tracing is on. A read never fails because of
   the helper, and never returns a different value because of it.

**Who may connect**

- The socket is `run/chip-<version>.sock` in the state folder. The `run` folder has mode
  0700 and the socket mode 0600. Before use, the helper and the binary each check the
  folder: a real folder and no link, owned by this user, no access for group or others. If
  the check fails, or the path is longer than the system allows for a socket, the option
  behaves as off and `status` says why.
- For every connection the helper asks the system which user is on the other end
  (`getpeereid`) and closes at once unless it is its own user. The binary makes the same
  check on the helper.
- The helper acts only on keys the caller presents. Every request carries the wrapped
  keys, and there is no request that means "use the key you have loaded". A program that
  cannot read the key file gets nothing from the helper.
- Said plainly: anything running as you may connect. That is the same line as today, where
  anything running as you can start the per-read helper or call the chip (2.2).
- Not done: checking which program is on the other end. Programs running as the same user
  are trusted either way, so that check would add code and no protection.

**What the helper holds while it runs.** Loaded handles for the wrapped keys it was shown,
at most 4. A handle stands for a key whose private half never leaves the chip. Nothing
else is kept between requests: shared secrets are wiped after the answer, and it never
sees a file key or a value. It writes no log and reads neither the store nor the key file.

**Start, stop and updates**

- No login item and no launchd job. The binary starts the helper when a chip read finds
  none (step 3), detached from the terminal. So `off` leaves nothing installed.
- A lock file in the `run` folder makes two reads at the same moment start one helper.
- The helper exits after 10 minutes without a request; on `off`; when the system asks it to
  (logout, shutdown); when its own program file on disk was replaced or removed, checked at
  each request; when one request takes longer than 5 seconds; and when its socket file is
  gone or is no longer the one it made, checked at each request and every 10 seconds. It
  removes its socket and releases the lock on the way out.
- So a slow helper cannot linger. When the binary gives up on it and removes the socket
  file (step 4), that helper exits within 10 seconds. Until then reads go the per-read way,
  and the lock keeps a second helper from starting next to it.
- Updates: the socket name carries the version, and the helper sits in the per-version
  folder (D12). A new binary never talks to an old helper. It starts its own, and the old
  one exits by one of the rules above.
- Screen lock and sleep: what a loaded key handle does in those states is not verified
  (U18). The rule the product must meet: with the option on, a read gives the same result
  as with it off, in every state. T24 tests the locked case on the M5.

**One program.** The per-read helper and the helper that stays running are the same Swift
program, started with a different argument. The spike's `daemon` is a working reference
for the socket loop only: it has no user check, no folder check, no idle exit and no
version in its socket name.

## 6. Work order, builder rules and tests

### 6.1 Work order

| Step | Work |
|---|---|
| W0 | Chip key, step one: the spike. It answers the four questions in 3.1 with numbers. The read-time question was answered on 2026-12-07 (3.1, `spike-chip-read/`). The round trip with stock age 1.4.0 and plugin 0.3.0 passed the same day, 23 of 23 checks, after one fix to the key file reading (`evidence/w0-roundtrip/`). Still to do: the build on the release machines, and a Mac that cannot hold such a key. It is required work, with no go or no-go at the end |
| W1 | Release workflow: a tag with a `-` is a pre-release and skips the Homebrew tap and crates.io. The Mac build moves to a macOS 26 image so the helper can be built. Done and tested before anything is tagged |
| W2 | Crypto core crate: feature set, D3, D4, D14, the four operations, test files, the assurance gates (T20 to T22) and the one-day swap check (2.8) |
| W3 | Names and the home folder (5.1), Rust and bash together, by one builder |
| W4 | Native `key` and `recovery` (5.2, 5.5), with the chip question and the file-key fallback (D19) |
| W4b | The chip helper program, in Swift: make a key, give its public half, do the ML-KEM step for one entry. In the binary: the P-256 step at the same time (existing code), the joining step and the opening of the entry (new Rust code). A software stand-in for CI. Packaging for the tarball and Homebrew. The binary hands the helper the variable `__CF_USER_TEXT_ENCODING` when its own environment lacks it (the helper started 1.9 ms faster with it in the spike: 3.7 ms against 5.5 ms). The spike is a working reference. Its code is not for merging |
| W4c | The helper that stays running (5.9): the socket loop in the same Swift program, the client and the fallback in the binary, the `chip-helper` command and its text. After W4b |
| W5 | Move the bash helpers onto the core. Carry a refusal through every command (5.3) |
| W6 | `format`, `init`, per-version helper folders, the hourly job through the binary, the 0.x notice |
| W7 | `verify` and `rekey` (5.8) |
| W8 | README, the upgrade page, packaging, measured numbers, the notice that 0.x ends |
| W8b | Final review, before the release candidate: the council (two outside models, then one consolidation that checks every claim against the files) on the full diff against main, the evidence and this plan. A scan for personal data and secrets runs before anything is sent. Confirmed problems are fixed and the council runs again at the end of that round, at most three rounds in all. After the third round the work stops, even if problems remain, and exactly what is left is reported. Each round's raw reviews, the verdict on every finding and the fixes are kept under `evidence/council/`. The owner's instruction, in their own words (2026-12-07): the council skill on the M5, one consolidation that confirms the review, and if problems remain another round of fixes with a council at its end, three rounds at most |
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
| T16 | Speed gates from `DESIGN.md` hold with PQ file keys: Mac p50 under 10 ms, Linux p50 and p99 under 5 ms, warm, cold and near the size limit. In addition a file-key read is at most 1 ms slower at p50 than 0.6.0, measured on the same machine in the same run; a larger gap needs the owner's sign-off. A chip-key read has its own gate, accepted on 2026-12-07 (relayed by the project's assistant): a post-quantum chip read is at most 4 ms slower at p50 than a 0.6.0 chip read on the same Mac in the same run. The comparison that counts is against the released 0.6.0 binary, which is the default build. "Back to back" as the way to measure, and the like-for-like comparison of builds, are my additions and were not part of the relayed answer. Measured in the spike on the M5, back to back, against the 0.6.0 default build at 11.6 ms: 14.4 ms with the default build (2.8 ms slower) and 15.3 ms with the on-demand build (3.7 ms slower, tight against the gate). Like for like, the on-demand pair is 15.3 ms against 12.6 ms (3.1). The same comparison is also run with 2 seconds of rest between reads and recorded. In the spike the gap after rest was 3.0 ms with the default build and 2.8 ms with the on-demand build. A gap above 4 ms after rest in the product goes to the owner before release. Chip reads are measured with the option of 5.9 off and on, in both Mac builds, with and without the variable `__CF_USER_TEXT_ENCODING` in the environment. The release ships the build that meets the gate against the released 0.6.0 with the option off, which in the spike is the default build. A file-key read never starts the helper. The README states only measured numbers |
| T17 | The dependency advisory check passes in CI, on every push and on a weekly schedule. Builds use the committed lock file as is |
| T18 | The crypto core's tests pass on a Windows runner |
| T19 | The chip key's release bar, required for 1.0.0: a key made in the chip with the access-control flags; round trips with stock age 1.4.0 and plugin 0.3.0 in both directions; independent vectors for the joining step; a software stand-in so CI can test without a chip; at most 4 tries per file; each of the three fallback cases gives a file key and a one-line reason, and so does a helper that will not start (tested on the oldest supported macOS and on an Intel build); the helper is a separate program, the main binary links no Swift, and a file-key read does not start the helper (checked with a logging decoy); the helper does the ML-KEM step only, and the binary does the P-256 step while the helper starts; both public halves the chip reports are checked against the key file before a result is used; the read time is measured on the M5 and meets the chip gate in T16; packaging for the tarball and Homebrew; `cargo install` (no helper, clear message); `verify` fails for a chip key without a recovery key |
| T20 | The NIST vectors for ML-KEM-768 and the Wycheproof set pass against the exact pinned `ml-kem` version in our CI |
| T21 | Random keys and files round-trip between fastsecrets and stock Go age in both directions, many times. ML-KEM-768 agrees with `aws-lc-rs` crosswise: one side makes the key, the other wraps, the first unwraps, and the secrets match. That cross-check lives in its own test crate, outside the core crate, so the core's Windows test set (T18) needs no C build |
| T22 | A statistical timing test of the unwrap step shows no dependence on the secret, on the M5 and on a Linux machine, before release. The result is recorded. A failure blocks the release |
| T23 | The `rekey` drill: in one command a test store moves to a new set of keys, the old key opens nothing written after it, stock age agrees, and a scope this machine cannot read is named |
| T24 | The helper that stays running (5.9), required for 1.0.0, run with the software stand-in in CI and once on the M5 with a chip key. Off by default: after any command there is no helper process, no socket, no marker file, no lock file and no `run` folder. On: the first chip read starts exactly one helper, and so do 20 first reads started at the same moment; every read returns the same bytes as with the option off (the differential test, both ways). Off again: the helper is gone, the socket, the marker, the lock file and the `run` folder are gone, reads work. A connection from another user is closed with no answer (a second user where the test machine has one, and a unit test of the check everywhere). A `run` folder that is a link, belongs to someone else or is open to group or others: the option behaves as off and `status` says why. A request without the wrapped keys is refused. A stand-in helper that never answers, and one that answers garbage: the read still succeeds through the per-read path within the time limit, and the socket file is removed. A helper whose socket file was removed exits within 10 seconds, the next read after that starts a fresh one, and at no moment do two helpers run. Idle exit, with a short time passed in by the test. A helper from another version is never used. On the end signal the socket is removed. `on` and `off` refuse in a recognized agent shell, `status` answers. No value, key or secret appears in any output, and the helper writes no file but its socket and lock. On the M5, with the owner's say-so: with the screen locked, a read with the option on gives the same result as with it off, and the result is recorded |

## 7. Your own machines (a runbook for you, when 1.0.0 is ready)

Old and new sit side by side, so nothing has to be moved or deleted first.

1. Install 1.0.0. Install 0.6.0 into a side folder as the upgrade page says, so the old store
   stays readable.
2. `fastsecrets init` with a **new** private git remote. On the M5 its key is a chip key by
   default (the M5 can make and use one: tested, 3.1). That key cannot be copied or backed
   up.
3. `fastsecrets recovery init`, in the same sitting. With a chip key this step is not
   optional: if that Mac dies, the recovery key is the only way back in. Keep the file and
   the passphrase in two different places.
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
   there, then `fastsecrets load` and `fastsecrets verify` on the new machine. `key new`
   makes a chip key on a Mac that can hold one and a file key on the Linux server and on
   any Mac that cannot. It says which, and why.
8. On each Mac with a chip key, run a few reads and compare the time with the number you
   signed off (T16). The first read after a pause is slower than the ones right after it
   (3.1). For faster chip reads at the price of a background process, there is
   `fastsecrets chip-helper on` (5.9).
9. Over the next weeks, replace the secrets that live long. The old ciphertext sat in a git
   remote under classic keys.
10. When you no longer need it, archive the old store. `~/.config/age/key.txt` and
    `~/.config/secrets` stay: the `secrets` tool uses them.

I will not do any of this. It touches your real store and keys.

## 8. Windows (1.1.0, the fast follow)

- The PQ part is pure Rust. T18 keeps the core building on Windows.
- 1.1.0 ships `key`, `get` and `run`, so a Windows machine can enroll and read. Its own gate
  is a test on Windows that creates a key, reads a value and runs a masked child. The write
  commands follow as they are rewritten in Rust.
- If the core ever failed on Windows, Windows waits, as you said.

## 9. What 1.0.0 may claim

- "Every store file is encrypted with one of age's two post-quantum hybrids: ML-KEM-768 with
  X25519 for file keys, ML-KEM-768 with P-256 for Mac chip keys. fastsecrets 1.0.0 cannot
  write or read a store file of any other kind."
- "On a Mac that can hold one, the default key lives in the Secure Enclave and cannot be
  copied." Next to it, the fallback in plain words: Macs on macOS older than 26, Macs
  without a Secure Enclave, installs without the helper, and Linux all use a key file.
- "Stores are standard age files." The README names only the stock versions the tests ran
  against. So far that is age 1.3.2 and 1.4.0 with file keys, from the earlier checks. For
  chip keys it names the versions T19 used.
- The recovery file is described on its own: a passphrase-locked file, outside the store.
- Not claimed: "quantum-proof", any audit, FIPS validation, CNSA 2.0 (ML-KEM-768 and a
  128-bit file key are below that suite), anything about the code inside Apple's chip, any
  unmeasured number.
- Stated risks and limits: the Rust post-quantum code has no outside audit, and the README
  says where that code runs and which tests it passes (2.8); names, sizes, history and
  public keys are visible to anyone who can read the git remote; values that once sat in a
  0.x store were under classic keys; the download check is a SHA-256 list from the same
  host; the keychain option keeps plain values in the keychain.

### 9.1 What may be said in public about speed

The owner wants the cost of post-quantum stated openly, as a tagline. On 2026-12-07 the
project's assistant offered four lines and the owner ranked them "4, 3, 1, 2". The ranking
is the owner's own message. In that order:

| Rank | Line | Use (as the assistant proposed) |
|---|---|---|
| 1 | "Quantum-ready for 3 ms a read. You'll live." | Headline |
| 2 | "We measured the cost of going post-quantum. It's 3 milliseconds." | The line under the headline, linked to the method |
| 3 | "Stop complaining. Post-quantum costs you 3 ms." | Spare |
| 4 | "Post-quantum secrets on your Mac's chip. About 3 ms extra. That's the whole bill." | Spare |

**What was measured.** A post-quantum chip read was 2.7 to 2.8 ms slower than 0.6.0's
classic chip read: back to back, 300 reads each, on one busy M5 Pro, in a scratch copy of
the reader, each pair built the same way (3.1, `spike-chip-read/`). The product itself is
not measured yet. Against the released 0.6.0 binary the figure is 2.8 ms if 1.0.0 ships
the same kind of build, and 3.7 ms if it ships the on-demand build (3.4). 3.7 ms is "about
4 ms", and the lines below would have to say so.

**What has to stand with these lines**

1. The scope, in the same view as the headline: Secure Enclave reads on a Mac, compared
   with the classic chip key of 0.6.0, back to back, measured on an M5 Pro, with a link to
   the method and the raw numbers. Lines 1 to 3 say none of this themselves, and line 4
   says part of it.
2. "3 ms" is 2.7 to 2.8 ms, rounded. Running text says "about 3 ms".
3. Measure again before anything is published: on a quiet Mac, in the product, with the
   build that ships (T16). If the product's number is not about 3 ms, the number in the
   line changes.
4. The lines are not for file-key reads, for Linux, or for a comparison between a chip key
   and a key file. Those are different numbers: a post-quantum file-key read took 4.9 ms
   on the same Mac, and a chip read costs about 9.5 ms more than that.
5. The figure was measured two ways: back to back (2.7 to 2.8 ms) and with 2 seconds of
   rest before every read (3.0 and 2.8 ms, 40 reads per row, a very busy Mac). Both
   round to 3 ms. An earlier, smaller after-rest run scattered up to 8.4 ms for one pair of
   rows, so T16 measures this case again in the product. A longer idle was not measured
   (U17).

**Lines that do not pass.** "3 ms slower than a key file." "Post-quantum is free." Any of
the four lines with no scope beside it. Any number for the option of 5.9 that was not
measured in the product.

**What the docs may say about the option of 5.9.** That it is off by default. That it
keeps one background process for your user while you use fastsecrets, and that the process
exits after 10 minutes without a read. The measured read times with it on and off, from
T16. That it adds no protection and takes none away from the key: the key still cannot
leave the chip. Not claimed: any security benefit, any number from the spike.

## 10. Not verified, sorted

Nineteen items (v4's U3 is split in two, and U16, U17 and U18 were added on 2026-12-07).
Relabeling is not checking: an item is "settled" only where a source was read or a test was
run.

### 10.1 Settled (9)

| # | Item | How it was settled |
|---|---|---|
| U1 | The NSA advisory | Read in full, with the press release and the joint statement (2.7) |
| U2 | Chip read time and the cost of starting the helper program | Timed on the M5 Pro with the owner's yes (3.1). The parts on 2026-12-06, and a full read through ten designs in a scratch spike on 2026-12-07: 14.4 ms back to back for the chosen design, 11.6 ms for 0.6.0's chip read in the same run. Not shown: the product itself, a quiet Mac, any other Mac. T16 measures the product |
| U3a | Release machines with the macOS 26 SDK | GitHub's runner-images repository lists a `macos-26` image with Xcode 26 and the macOS 26 SDKs (read as a search excerpt of that page). Our workflow has not run on it: that is W1 |
| U6 | Audited Rust ML-KEM code | A targeted search of the candidates in 2.8 found none with a clean outside audit. A search cannot prove there is none anywhere |
| U8 | The Time Machine exclusion method, and the FileVault check without admin rights | Tested on this Mac (macOS 27.2.1) with a scratch file: `tmutil addexclusion` works without admin rights and sets the exclusion mark on the file, and `fdesetup status` answers without admin rights. Not shown: a real backup run skipping the file |
| U9 | Stock age's default and maximum scrypt work factor | Read in the source at tags v1.3.2 and v1.4.0: the default is 18 and the largest value accepted on decrypt is 22. D15's pin of 18 equals the stock default |
| U11 | The chip entry size | Measured with the pinned `age` crate and a public example recipient from stock age's own test files, with no key made: one chip entry is 1,611 bytes, as computed. 40 chip entries fit under the 64 KB limit (64,530 to 64,676 bytes of header in three runs) and 41 do not (66,152 to 66,224). T13 still tests it in the product |
| U14 | The notes on `libcrux-ml-kem` and `fips203` | libcrux was read at the source (2.8). `fips203` was not read, and nothing in this plan relies on it |
| U16 | The key file format for a PQ chip key | Settled on 2026-12-07 by W0, with scratch copies of stock age 1.4.0 and plugin 0.3.0 and throwaway chip keys: a key made by the plugin and a key made by the spike each round-trip in both directions (`evidence/w0-roundtrip/`, 23 of 23 checks). The spike's reading of the wrapped key was right. Its reading of the comment lines was wrong, and 5.2 item 4 now gives the layout. Not shown: the product (T19 repeats it), keys with a user-presence flag, any other Mac |

### 10.2 Closed by a decision (1)

| # | Item | Decision |
|---|---|---|
| U13 | Stock age 1.3.0, the first version with PQ keys, was not run | The README names only versions the tests ran against, 1.3.2 and 1.4.0. It does not name 1.3.0 |

### 10.3 Owned by a named test or work step (7)

| # | Item | Owner |
|---|---|---|
| U3b | Which Macs can hold a PQ chip key | Apple documents the feature from macOS 26.0. No list of hardware was found. The M5 Pro on macOS 27.2.1 can (tested, 3.1). Other Macs are not tested: in the product the helper answers on each Mac (D19) |
| U4 | Shared test vectors for `mlkem768p256tagv2` | The spec is in the age specification at c2sp.org, under the tagged recipient types (the age 1.4.0 release notes point there). No shared vectors were found in the crate's test data. T19 requires independent vectors |
| U5 | That GitHub's "latest release" skips a pre-release | GitHub's documentation says the latest release is the newest one that is neither a pre-release nor a draft. T1 still has to show it for our own workflow |
| U7 | PQ read time in fastsecrets | T16. The spike measured a scratch copy of the reader, not the product (3.1) |
| U10 | The core has never been built on Windows | T18 |
| U17 | Read time after the Mac sat idle. Only a 2-second rest was measured (3.1, finding 6). It made every chip read 9 to 10 ms slower, 0.6.0's included. Why was not traced, and a longer idle was not measured | T16, which now records reads after a rest |
| U18 | What a chip key handle that stays loaded does while the screen is locked or the Mac sleeps. The spike's running helper was timed only while hot, on an unlocked Mac | T24, the locked case on the M5 |

### 10.4 Open (2)

| # | Item | What would settle it |
|---|---|---|
| U12 | No outside reviewer has attacked v4's new parts: the home folder, the per-version helper folders, the chip default with its fallback, `rekey`, the assurance gates | One review of this plan before a builder starts (section 11), or the builder's first pass |
| U15 | Which marker variables the agy command-line agent sets in the shells it starts | Read today in its program file: the name `GEMINI_CLI`, which is recognized, is there. The text `AI_AGENT` is part of an unrelated longer name. Its own names are path settings and no marker. Nothing was run, so what a shell really gets is still unknown. To settle: print the variable names (not the values) from inside one of its shells |

Known, and not ours to settle: what the discoveries disclosed to the US government are
(2.7), and whether the Secure Enclave runs Apple's verified ML-KEM code (2.8). The plan
claims nothing that depends on either.

## 11. Left to you, not asked now

- **Drop the keychain option in 1.0.0?** One reviewer proposed it: the fast reader ignores
  it, and it keeps plain values in keychain items. It would remove a feature, so it stays
  unless you say otherwise.
- **One more review of this plan**, before a builder starts. v4 has changed a lot since the
  last review: the chip default, `rekey`, the assurance gates. My recommendation is one
  review of the final text. I did not start one.
- **An outside audit** of the pinned ML-KEM, X-Wing and HPKE code. 2.8 says what it would
  add. I have no price and no timeline for one, and asked nobody. Say the word and I draft
  the scope.
- **Ask age upstream for ML-KEM-1024.** age offers only ML-KEM-768 today. A request
  upstream is yours to send or not. Nothing was posted.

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
