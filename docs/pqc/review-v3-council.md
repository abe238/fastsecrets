# Council review of plan-v3: verdict per finding

Date: 2026-12-06. Subject: `plan-v3.md` at commit ca5732e. Raw reviews: `review-v3-astra.md`
(findings cited here as A-1 to A-15) and `review-v3-agy-neon.md` (G-1 to G-13). The reviews are
evidence. Every claim below was checked against the code in this repository before it was
accepted. The result is `plan-v4.md`.

## Verdict

plan-v3 had the right direction and was not buildable as written. Both reviewers found real
defects, and almost every finding held up against the code. Four things v3 stated were wrong:

1. "Release candidates are published as pre-releases, so `update` on 0.6.0 does not pick them
   up." The release workflow publishes every `v*` tag as a normal release (A-6, G-1).
2. The refusal text in 5.6 gave commands that do not work as written (A-3, G-4).
3. `init` followed by `recovery init`, the order v3 tells the owner to use, fails on an empty
   store and leaves it half changed (A-1, G-3).
4. "Count on the ML-KEM lock alone" was stated as fact. It rests on one reading of an advisory
   nobody here has read (A "could not verify", G-12).

The design changes. plan-v4 exists.

## Run facts

| | Astra | agy |
|---|---|---|
| Model and effort that answered | `gpt-6.2-astra`, high (run log) | Gemini 4 Neon (High) (run log) |
| Time | 4 min 49 s | 14 min 8 s |
| Exit | 0 | 0 |
| Findings | 15 (6 blocker, 9 serious) | 13 (5 blocker, 6 serious, 2 minor) |
| Could run commands | Read-only sandbox, ran none | No (plan mode) |

The repository was unchanged after the run (`git status` clean).

## How the findings were sorted

Twenty-eight findings folded in whole would rebuild the weight of plan-v2, which the owner
rejected. So each confirmed finding went to one of three places:

- **Design change**: something the owner can see. Eight of them, listed first in plan-v4.
- **Builder requirement**: a rule in the work order or a test. The owner does not need to read it.
- **Declined or left to the owner**: listed at the end with the reason.

## Ledger

Verdict key: **C** confirmed against the code, **P** plausible and not settled, **R** rejected.

| ID | Claim, in short | Verdict | Evidence checked | Lands in v4 as |
|---|---|---|---|---|
| A-6, G-1 | A candidate tag ships as a normal release, to the tap and to crates.io, and 0.6.0 `update` would take it | C | `.github/workflows/release.yml:13,91,93-102,126-130` (no pre-release flag; tap step runs when its token is set; `cargo publish` on every tag); `fastsecrets-update:57-60,82` | Design 2, step W1, test T1 |
| A-1, G-3 | `init` then `recovery init` fails on an empty store and leaves it dirty | C | `fastsecrets-recovery:139-143`, `fastsecrets-edit:223`, `fastsecrets-recovery:101` | Design 4, T8 |
| A-2, G-7.3 | "Recovery present" can be true while recovery cannot open the data (only this machine's scopes, a comment decides, later scopes, the cap, logins) | C | `fastsecrets-recovery:112-114`, `fastsecrets-verify:165-169`, `fastsecrets-login:17-21` | Design 4, T8 |
| A-3, G-4.2 | The refusal text gives broken commands (`export` needs a file, a second install may not be the one that runs, logins files and the old key path are missing, the path is hard-coded) | C | `install.sh:22-33`, `fastsecrets-export` usage, `fastsecrets-edit` usage | Design 1 (most of the text is no longer needed), section 5.6, T10 |
| A-4, G-2, G-13.1 | A refused file can be skipped and the command still succeeds: 13 bash call sites drop the error, the reader lists only `.env.age`, an oversized header is "undecided" | C | `grep "_decrypt .*2>/dev/null"` (13 sites), `src/store.rs:26`, `src/decrypt.rs:128`, `src/lib.rs:297` | Design 5, T3 |
| A-5 | A `VERSION` file and a marker do not protect an interrupted install or an old process; the lock file is created before any check | C | `install.sh:99-110` (helpers one by one, then the binary), `src/handoff.rs:127,198` (`VERSION` first), `_fastsecrets-lib:361` | Designs 1 and 8, T14 |
| G-4.1 | An upgraded user sees "no age identity" before any message about the store | C | `src/lib.rs:458`, the `[ -f "$AGE_KEY" ]` line in 7 helpers | Section 5.3 rule 1 |
| G-4.3 | A missing marker cannot tell an empty folder, a 0.x store and a newer format apart; `init` cannot resume | C | `fastsecrets-init:78` | D9 (four states) |
| G-5 | The native writer adds a filler entry, and the bash counter counts it: `verify` fails and agent writes are refused | C | `_fastsecrets-lib:409`, `fastsecrets-verify:99-103`, `fastsecrets-edit:160-162`; plan-v2 F4 (ran) | Builder rule B3 |
| G-6 | The hourly job and the bash tests start helpers directly, so "the binary hands over its path" never happens for them | C | `fastsecrets-sync:113-115`, `tests/bash/lib.sh` | Design 8 |
| A-7, G-13.1 | The filler exception is loose: a filler-only file, more than one filler, duplicates | C in part | The rule in v3 was underspecified. The smuggling risk is small: only a writer that already holds the file key could use it | D3 tightened |
| G-9.1 | 41 chip-key entries do not fit in 64 KB | C | `src/p256tag.rs:63` (1,088 + 65 bytes). Computed entry size 1,611 bytes; 41 of them is 66,051. Not measured | Design 6 |
| A-8, G-8.1 | The hidden crypto commands need a contract; four call shapes were missing from the table; an unlocked recovery key sits in a bash variable today | C | `fastsecrets-key:93`, `fastsecrets-recovery:68,74,126-135` | Design 3, section 5.4 |
| A-9, G-7.2 | A passphrase shown once with no check is a lockout risk; today's flow makes the person unlock the file before it is enrolled | C | `fastsecrets-recovery:133-137` | Design 4 |
| G-7.1 | The `age` crate has no way to pin the scrypt work factor | **R** | `age-0.13.0/src/native/scrypt.rs:130` has `pub fn set_work_factor`. A compile-only check with default features off and `armor` on passed, and the same check confirmed `age::x25519` is absent. No key was made | D15 stands |
| A-10, G-8.2 | v3's D7 strips `FASTSECRETS_AGENT` from child commands, which turns agent mode off in nested calls; internal `_FASTSECRETS_*` variables would leak | C | `src/runcmd.rs:261-264` keeps the agent flag today | D7 fixed |
| A-10 | Reusing the old state folder mixes 0.x records with the new keychain names | C | `_fastsecrets-lib:35` | Design 1 |
| A-11, G-9.2 to 9.5 | The chip spike can pass on one Mac and still ship broken: Swift loads at start-up if linked in, the release runners and their SDK, older Macs, the combiner, key creation, a test seam, the 4-entry limit | C for the code facts, P for runner images and Intel hardware | `release.yml:29-30,50`, `DESIGN.md:133-141`, `src/se_macos.rs:22-27` | Design 7, section 3.1 |
| A-12, G-11.2 | Turning default features off breaks today's tests, which build classic keys; a dev-only `legacy` feature would put classic code back into test builds; a feature list is weak proof | C | `age::x25519` used in `src/decrypt.rs`, `keyfile.rs`, `lib.rs`, `p256tag.rs`, `testutil.rs`, `tests/common/mod.rs` | B6, T5 |
| A-12, G-12.2 | Test vectors do not show side-channel safety; `x-wing` is also unaudited and v3 did not list it; "swapping ML-KEM needs a fork" was wrong | C | `Cargo.lock:1427` (`x-wing` 0.1.1); the crate's recipient and identity traits are public | Section 2.3 |
| A-13 | "Safe" for a locked Mac overstates it; excluding the only key from backup before a recovery key exists can lose everything | C | `README.md` threat model; logic | Section 2.2, 5.2 |
| G-12.1 | The agent paragraph in 2.2 was wrong: an agent can get around masking with a chip key too. The real difference is that a key file can be copied out, even by a read-only file tool | C | `README.md:477-482` | Section 2.2 |
| A-14, G-11.3 | T1 contradicts itself (the test suite needs `age` as an outside check); T13 has no threshold; the keychain test touches the real search list | C | `tests/bash/test-keychain.sh:6`, `DESIGN.md:9` | T2, T16, T12 |
| G-11.1 | Packaging and docs still require or mention `age` and the old names | C | `packaging/homebrew/fastsecrets.rb:33,44`, `install.sh:119` | B9, T11 |
| A-15, G-10 | The Windows test cannot compile today, proves little, and a reader-only Windows release cannot enroll itself | C | Unix-only imports in 10 of 18 source files, `src/util.rs:26` | Design 3, section 8, T18 |
| A-15 | The scope-name rule in v3 said "stay lowercase", but uppercase is allowed today; Windows device names | C | `fastsecrets-edit:64` | B8 |
| G-13.2, G-13.3 | The refusal exit code would collide inside `run`; two names in the rename table were ambiguous; one temp-file name was missed | C | `src/runcmd.rs` usage; `fastsecrets-load:320` | B2, section 5.1 |
| A "could not verify", G-12.3 | The claim about 256-bit curves rests on an unread advisory | C (as a wording fault) | plan-v3 2.5 | Section 2.5 |
| G-9.4 | Section 9 claims would be false for chip keys | C | plan-v3 section 9 | Section 9 |
| A-4 (part) | With the keychain option on, `get --copy` can answer from the keychain without reading any file | C | `fastsecrets-get:155` | Stated as a limit, not changed |

## Where the reviewers disagreed, and the call

1. **D7, the sibling tool's variables.** Astra: keep removing `AGE_KEY` and `SECRETS_*` from
   child commands by default. agy: stop, they are another tool's. **Call: stop.** A child sees
   them exactly as it would if started from the shell, so fastsecrets adds no exposure, and
   removing them would break a child that is the sibling tool. Both agree on the real defect
   (the agent flag must survive), which is fixed.
2. **How to find the binary from a helper.** agy: compute it from the helper's own folder.
   Astra: per-version helper folders chosen by the binary, with scheduled jobs going through
   the binary. **Call: Astra's**, because it also fixes the interrupted install.
3. **The chip code.** Astra asked for evidence; agy proposed a separate small helper program
   over linking Swift into the binary. **Call: the helper program.** The main binary stays pure
   Rust and file-key reads cannot get slower.

## Ruled against both reviewers

**D6 (`SECRETS_AGENT=1` still counts as "an agent is here").** Both reviewers said drop it for
clean isolation. It is held open as a question for the owner, because one fact decides it and
only the owner has it: whether any of the owner's agent setups sets only that variable. If one
does, dropping it would make fastsecrets print values into that agent's transcript, with no
error. Reading the variable cannot affect the other tool.

## Ideas

| Idea | From | Call |
|---|---|---|
| A new default store folder for 1.0 | Astra | Adopted, and extended to the key and the state (Design 1) |
| Move `key` and `recovery` fully into Rust | agy | Adopted (Design 3) |
| A separate helper program for the chip key | agy | Adopted as the spike's shape (Design 7) |
| Check the cap in bytes on write | agy | Adopted (Design 6) |
| Drop the keychain option in 1.0.0 | agy | Not adopted. It removes a feature, so it is the owner's call. Listed in plan-v4 section 11 |
| Swap in `aws-lc-rs` for ML-KEM through the crate's public traits | agy | Not adopted now. It is possible without a fork, which corrects v3. It trades an unaudited library for our own glue code and a C build. Kept as the fallback if an audit is ever required |

## What both reviewers missed

1. The exact feature set v3 relies on had never been compiled. It now has been (compile only):
   default features off with `armor` gives the PQ, passphrase, chip-recipient and armor code
   and no classic key code.
2. Run-only marks and time limits are lines in the text that `edit` shows (`#@runonly`,
   `#@expires`), so the copy and paste route in the owner's runbook keeps them. The
   spreadsheet from `export` does not.
3. A key path "inside any git work tree" is refused by v3's rule, which would refuse the
   default key path for anyone whose home folder is a dotfiles repository.

## Not settled

- Whether GitHub's "latest release" skips a release marked pre-release (from memory in both
  reviews and here). Step W1 tests it before any candidate is published.
- Which release runner images carry the macOS 26 SDK, and which Macs support PQ chip keys.
- The primary text of the NSA advisory.
- plan-v4's own changes have had no outside review.
