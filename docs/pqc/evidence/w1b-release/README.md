# W1b: the chip helper in the release, a check of every package, and a preflight

Date: 2026-12-08. Evidence for `docs/pqc/plan-v4.md`: work step W1b, tests T1 and U3b, and
the open item from W1 (`../w1-t1/README.md`, "The tap token must be checked before the
release is created").

## What changed

Branch `claude/pqc-w1b-workflows`, commits `ea8b531` and `b995ea6` (then the fix round
below, `8bf6dc8` and `7eefa1c`), on top of the integration branch at `5acad10`; merged as
`109ab36`:

- `scripts/check-package.sh TARBALL TARGET [EXPECT]`, used by both workflows: the layout
  and the version folder, the version the binary reports, and on a Mac target the chip
  helper (signed, both architectures, not the test-keys build) and its `_chip` answer.
- `release.yml`: the Mac builds build the helper and pack it; every package is checked
  before upload; a new `preflight` job for plain tags asks crates.io for a publish token
  (revoked at once, never used) and checks that the tap token can read the tap. The
  release waits for both. A candidate tag skips preflight, as it skips the tap and
  crates.io.
- `ci.yml`: the `chip` job builds and checks the same package the release builds and keeps
  it as `ci-dist-<target>`; it fetches stock age 1.4.0 and age-plugin-se 0.3.0, checked by
  SHA-256, for set C, and fails when set C did not run. A new `chip-old-macos` job checks
  that package on macOS 15.
- `RELEASE-CHECKLIST.md`: the preflight and what it cannot show.

## CI on `b995ea6`

16 of 16 jobs green (run 47988260646, `ci-b995ea6.txt`). The lines that matter:

- macOS 26, Apple silicon: the helper answers `yes`. macOS 26, Intel: `no: no Secure
  Enclave`. macOS 15, Intel and Apple silicon, with the package from the `chip` job:
  `no: macOS older than 26`.
- Set C ran with stock age 1.4.0 and age-plugin-se 0.3.0 (both archives `OK` against the
  pinned SHA-256): the stock round trip passed. Before W1b it did not run in CI.
- The prompt test passed a third time (control blocked for 3 s, then the product failed
  at once).
- Five throwaway chip keys were made on GitHub's machine in this run; none on the owner's
  Mac.

## The release workflow, run in a private scratch repository

As in W1, a private scratch repository holds the tree of `b995ea6` with the crate marked
`publish = false` and no CI workflow; the tap secret there was a placeholder (removed after
run E2, below). A script
checked before each tag push that the clone had one remote and that it was the scratch
repository. No tag was pushed to this repository.

| Run | Tag | Builds and checks | Preflight | GitHub release | Tap step | crates.io job |
|---|---|---|---|---|---|---|
| D | `v0.0.4-rc.1` | 4 of 4 passed | skipped | pre-release, not latest | skipped | skipped |
| E | `v0.0.5` | 4 of 4 passed | failed, both checks | none | not reached | skipped |

- Run D (`run-d-candidate-tag.txt`): the helper answered `yes` on the Apple silicon leg
  and `no: no Secure Enclave` on the Intel leg. `releases/latest` stayed `v0.0.3`. The
  four packages downloaded from the release match its `SHA256SUMS`.
- Run E (`run-e-plain-tag.txt`): `0.0.5` was not on crates.io, so preflight asked for a
  token. crates.io refused it (status 400, no trusted-publishing setup for the scratch
  repository), and the tap check got 401 from the tap with the placeholder token. The
  release job and the crates.io job were skipped: no release, no tap write, nothing
  published. This is the case W1's run C could not stop (there the release was public
  before the tap step failed).

The real repository, the tap and crates.io were checked after both runs: latest release
`v0.6.0`, no new tag, the tap's formula last written on 2026-12-04, crates.io at `0.6.0`.

## The review, and fix round 1

An independent review of `5acad10..b995ea6` found no blocker and three things to fix, all
in the release workflow and its checklist:

1. Re-runs. `preflight` ran beside the build with no `needs`. "Re-run failed jobs" after a
   failed build leg, or a re-run of the release job alone, did not run preflight again,
   and the release job then read preflight's result from an earlier attempt (up to 30
   days old).
2. The tap update was a step of the release job, after `gh release create`. A failed tap
   update failed the release job, which held back crates.io, and a re-run could not
   recover it (`gh release create` fails on a release that exists). The release job also
   carried the tap token in every step.
3. The checklist did not say that the crates.io trusted publisher must be in place before
   a plain tag. Since W1b a missing one stops the release itself.

Fixed in commit `8bf6dc8`: preflight waits for the build and records the run attempt it
ran in; the release job's first step fails when that is not the current attempt; the tap
update is its own job after the release, beside crates-io, with the token in one step's
environment only, and it pushes the `fastsecrets.rb` attached to the release; the
checklist has the trusted-publisher box and what to re-run after a failure. The review's
smaller points are listed in the plan, each with the step that takes it (6.1, row W1b).

Tested in the scratch repository on the tree of `8bf6dc8` (`fix1-runs.txt`):

| Run | Tag | What it shows | Result |
|---|---|---|---|
| D2 | `v0.0.6-rc.1` | a candidate | pre-release; preflight, tap and crates-io skipped |
| E2 | `v0.0.7` | plain, not on crates.io, placeholder tap token | preflight (after the build) failed both checks; no release |
| F, attempt 1 | `v0.6.0` | plain, a build leg fails (a scratch-only step) | build failed; preflight, release, tap, crates-io skipped |
| F, attempt 2 | same run | "Re-run failed jobs" | preflight ran again and passed; release made; tap: no token, push skipped; crates-io: version already there, skipped |
| F, attempt 3 | same run | the release job alone re-run | its first step failed ("preflight ran in attempt 2, not in this attempt (3)"); nothing else ran |

Run F's tag is `v0.6.0` because that version is already on crates.io: preflight and the
crates-io job skip their token request for it, and the placeholder tap secret had been
removed from the scratch repository after run E2, so preflight passed without a write
anywhere. It is the first run of a plain tag
whose preflight passes and whose release is then made.

After these runs the real repository, the tap and crates.io were unchanged (same checks
as above). CI on `7eefa1c`, the branch's last commit: 16 of 16 jobs green (run
47995419940).

## Not shown

- A plain tag where preflight passes by getting a crates.io token and reading the tap with
  a real token, then the tap write and the crates.io publish. Those need the real
  repository's rights and token, so their first run is the 1.0.0 tag itself.
- The tap job's download of the release's `fastsecrets.rb` (it runs only with a tap
  token) and a failing tap write (row 5 of the fix round's table): read from the file, not
  run.
- For a fine-grained tap token, that it may write the tap. No read-only call shows that
  grant. The workflow says so in its log and `RELEASE-CHECKLIST.md` names the gap; neither
  gives a way to close it before the tag.
- macOS 14. The helper is built for macOS 14 and later, but no macOS 14 machine ran it.
- Three re-run procedures that `RELEASE-CHECKLIST.md` describes: "Re-run all jobs",
  "Re-run failed jobs" after a failed preflight, and a re-run of the tap job alone. Only
  F2 and F3 ran.

## The second review

The fix round (`8bf6dc8`, `7eefa1c`) was merged after my own read and the scratch runs,
with no second reader. An independent review of `b995ea6..7eefa1c` ran after the merge.
It found no blocker. One point is to be fixed before the first plain tag: once the release
exists, "Re-run all jobs" or a re-run of the build, preflight or release job makes the
release job fail, and that run's tap and crates-io jobs can no longer be re-run. The
checklist does not warn against it yet. Six smaller points. The plan lists them all with
the change that takes them (`plan-v4.md`, 6.1, row W1b).

## Found on the way

The real repository has no `HOMEBREW_TAP_TOKEN` secret. The 0.6.0 release therefore
skipped its tap step, and the tap's formula still says `0.5.0`: `brew install` gives 0.5.0
today. This is outside W1b and is the owner's to settle (set the secret, or push
`fastsecrets.rb` by hand as the workflow's comment says). With no token, preflight prints
"HOMEBREW_TAP_TOKEN is not set" and passes, and the 1.0.0 tap job would skip the push the
same way.

## The follow-up: runs G to G3, and a probe

Branch `claude/pqc-w1b-followup`, first version `f794470`, after two fix rounds `67aa1e0`,
merged as `51befa6` (what it changed: `plan-v4.md`, fourteenth update). Each version ran
in the same private scratch repository as above, with the release workflow reading no
secret there (no tap token is set). Jobs and steps per attempt: `followup-runs.txt`.

| Run | Tag | Tree | What it shows | Result |
|---|---|---|---|---|
| G | `v0.0.8-rc.1` | `f794470` | a candidate | pre-release; preflight, tap and crates-io skipped |
| H | `v0.0.9` | `f794470` | plain, not on crates.io | preflight's dry run failed (the scratch crate is `publish = false`), so no token was asked for; no release |
| I, attempt 1 | `v0.5.0` | `f794470` | plain, already on crates.io, older than the scratch repository's `v0.6.0` | dry run and token request skipped; release made, and it became the latest release (see below); tap: no token; crates-io: version there, skipped |
| I, attempt 2 | same run | | the release job alone re-run | its first step failed ("preflight ran in attempt 1, not in this attempt (2)"); nothing else ran |
| H2 | `v0.0.10` | `9c91150` | plain, not on crates.io, with the dry run as a job of its own | dry-run failed; preflight, release, tap and crates-io skipped |
| G2 | `v0.0.11-rc.1` | `9c91150` | a candidate | pre-release; dry-run, preflight, tap and crates-io skipped |
| J, attempt 1 | `v0.4.1` | `67aa1e0` and one scratch-only step that fails preflight on the first attempt | plain, already on crates.io | dry-run passed (its work skipped: the version is there); preflight failed; release, tap and crates-io skipped |
| J, attempt 2 | same run | | "Re-run failed jobs" | preflight passed; the release job's first step failed ("the dry run ran in attempt 1, not in this attempt (2)"); no release |
| J, attempt 3 | same run | | "Re-run all jobs" | dry run and preflight ran again; release made; tap: no token; crates-io: version there, skipped |
| G3 | `v0.0.12-rc.1` | `67aa1e0` | a candidate, at the final version | pre-release, made with `--prerelease --latest=false`; dry-run, preflight, tap and crates-io skipped; the latest release stayed `v0.4.1` |

On every run that built, the helper answered `yes` on the Apple silicon leg and `no: no
Secure Enclave` on the Intel leg. The helper's answer makes no key.

Found here: a plain tag on an older line becomes the latest release. `v0.5.0` after
`v0.6.0` (run I) and then `v0.4.1` (run J) each took "latest", because `gh release
create` runs without `--latest` for a plain tag. In the real repository `releases/latest`,
which `install.sh` and `fastsecrets update` read, would go back to the older version, and
the tap job's new check (is this tag the latest release?) would pass, so the tap would go
back too. This was so before the follow-up as well. `RELEASE-CHECKLIST.md` says not to use
the workflow for such a tag; the fix is W8's.

The probe (run `48103041802`, then removed with its dummy secret): the dry-run job's
comment says a job that names no secret holds none, while the runner's worker process of
a job that references a secret holds it for the whole job, readable by any step through
the runner's `sudo`. A one-off workflow with a random dummy secret checked this. Its
`holder` job references the secret in one step, and a later step that does not name it
found the value in its worker's memory, in 4 regions (1 as UTF-8, 3 as UTF-16), so the
scan works. Its `other` job, in the same workflow, names no secret: 0 of 688 readable
regions held the value. One run, on one runner version (2.338.2, Ubuntu 24.04). The probe
did not scan before the step that references the secret, so "for the whole job" rests on
how the runner works (it receives a job's secrets when the job starts), not on this run.
"Holds none" means no repository secret: every job still gets its `GITHUB_TOKEN`, which in
the dry-run job can only read the repository's contents.

CI on the four pushed versions (`f794470`, `9c91150`, `67aa1e0`, `51befa6`): 16 of 16 jobs
green on each; six throwaway chip keys on GitHub's machine in each run, 24 in all; none on
the owner's Mac. After all these runs the real repository, the tap and crates.io were
unchanged: latest release `v0.6.0`, tags `v0.4.0` to `v0.6.0`, the tap's formula last
written on 2026-12-04, crates.io at `0.6.0`.

Not shown, after the follow-up:

- A dry run that passes, in the workflow: the scratch crate stops it at once. `cargo
  publish --dry-run --locked` passed on a Mac with an empty cargo home.
- The tap job's check of the latest release and its write: both need the tap token, which
  the real repository does not have yet.
- A re-run of the tap or crates-io job on its own.
- A candidate tag skips the dry run, so a 1.0.0 candidate will not run it either: the
  first run of the workflow that packages the crate as crates.io would get it, and builds
  that package on Linux, will be 1.0.0's plain tag.
