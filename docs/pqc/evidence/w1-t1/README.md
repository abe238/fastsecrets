# W1 and T1: a candidate tag must not reach 0.6.0 users

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`: work step W1, test T1, open item U5.

## What changed (W1)

Branch `claude/pqc-w1-release`, commits `ce753a9` and `54089c8` (the checklist sentence below):

- `.github/workflows/release.yml`: a tag with a `-` in it (`v1.0.0-rc.1`) is a candidate. Its
  GitHub release is created with `--prerelease --latest=false`, the Homebrew tap step is
  skipped, and the crates.io job is skipped. A plain tag behaves as before. The Mac builds
  moved to the macOS 26 images (`macos-26`, `macos-26-intel`).
- `.github/workflows/ci.yml`: runs on the build branches too, and on macOS 26.
- `RELEASE-CHECKLIST.md`: the candidate steps and the two checks to run after one.

CI on `ce753a9`: 6 of 6 jobs green (macOS 15, macOS 26 and Ubuntu 24.04, each with age
1.3.2 and 1.4.0).

## What was tested (T1)

The workflow ran three times in a private scratch repository that holds a copy of this
branch, with the crate marked `publish = false`. No tag was pushed to the real repository.
Before each tag push a script checked that the clone had exactly one remote and that it was
the scratch repository.

| Run | Tag | Tap secret | GitHub release | Tap step | crates.io job | `releases/latest` after |
|---|---|---|---|---|---|---|
| A | `v0.0.1` | not set | normal, latest | skipped (no secret) | ran, stopped at sign-in | `v0.0.1` |
| B | `v0.0.2-rc.1` | placeholder | pre-release, not latest | skipped | skipped | `v0.0.1` |
| C | `v0.0.3` | placeholder | normal, latest | ran, refused (HTTP 401) | skipped | `v0.0.3` |

Run C is the control for run B: with the same placeholder secret, a plain tag does try to
update the tap. So the tap step in run B was skipped because of the tag, and for no other
reason. Run A is the control for the crates.io job: a plain tag starts it. It could not
publish anything, because the scratch repository has no publishing rights and the crate is
marked `publish = false`.

Files: `run-a-plain-tag.txt`, `run-b-candidate-tag.txt`, `run-c-plain-tag-with-tap.txt`.

## The updater (0.6.0)

The 0.6.0 updater asks one question: where does
`https://github.com/abe238/fastsecrets/releases/latest` redirect to. Two links make up the
proof that it will not offer a candidate, and they were shown by different means:

1. **GitHub does not send `releases/latest` to a pre-release.** Shown three ways:
   the scratch repository's API answer stayed `v0.0.1` after the candidate was published
   (run B); GitHub marked the candidate `isLatest: false`; and on a public repository that
   has a pre-release newer than its last full release (neovim/neovim), the web address
   redirects to the full release. That last check used the updater's own curl call
   (`public-latest.txt`). The scratch repository is private, so its own web address could
   not be read without signing in, and that one link is shown on another project's
   repository.
2. **What the updater does with each answer.** The `fastsecrets-update` script as it is in
   this repository at tag `v0.6.0`, unchanged, was run with `--check` and a stand-in for
   curl that plays GitHub's answer (`updater-leg.sh`, `curl-stand-in.sh`, results in
   `updater-leg.txt`). An installed 0.6.0 was not used:

| GitHub's answer | Updater | Exit |
|---|---|---|
| `v0.6.0` | "0.6.0 is the latest release" | 0 |
| `v1.0.0` | offers 1.0.0 | 3 |
| `v1.0.0-rc.1` | offers 1.0.0-rc.1 | 3 |
| `v0.5.0` | "0.6.0 is newer", does nothing | 0 |
| no redirect | error, nothing changed | 1 |

The third row matters. The 0.6.0 updater has no check of its own against a candidate: it
drops the `-rc.1` when it compares versions. If GitHub ever answered with a candidate tag,
0.6.0 would offer it. The pre-release mark on the GitHub release is the only thing that
keeps a candidate away from 0.6.0 users.

## What follows for the release steps

- A candidate release must never be changed to a full release by hand on GitHub, and
  "Set as the latest release" must never be ticked for one. `RELEASE-CHECKLIST.md` says so
  and has the two checks to run after each candidate.
- When the tap step fails, the crates.io job does not run (run C). That order was already in
  the workflow. A failed tap update at 1.0.0 therefore also holds back crates.io until the
  job is run again.
- In run C the GitHub release was public and "latest" before the tap step ran and failed. A
  candidate tag exercises neither the tap nor crates.io, so the first real use of both is
  the 1.0.0 tag itself. The tap token must be checked before the release is created (a
  step in the workflow or in the checklist). This is open and belongs to the release step.

## Not shown

- The real repository. Nothing was tagged or published there.
- The tap update and the crates.io publish succeeding. Both need the real secrets.
- `brew upgrade` and `cargo install` paths of the updater (only `--check` was run).
