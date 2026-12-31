# Release checklist

The repository is public, with releases 0.4.0 to 0.6.0 (tags `v0.4.0`, `v0.4.1`, `v0.5.0`
and `v0.6.0`). The next release is 1.0.0, after its candidate `1.0.0-rc.1`. A box is
checked only when it is done for the release at hand.

## Decisions made (owner)

- The repository is public, at `github.com/abe238/fastsecrets`, with a fresh history.
- License: Apache-2.0 only (`LICENSE-APACHE`; `NOTICE` keeps the third-party credits).
- Default backend is `age`; the macOS keychain copy is opt-in with `FASTSECRETS_BACKEND=keychain`.
- 1.0.0, the first post-quantum version, is a fresh start: no migration from 0.x, whose
  users move forward on their own. Its candidate is named `1.0.0-rc.1`.
- The Homebrew formula is pushed to the tap by the owner session, not by a token in this
  repository. The release workflow needs no secret and attaches `fastsecrets.rb` to the release.

## Before the repository goes public (once)

- [ ] **Owner approval** to publish the repository, the name `fastsecrets`, the license
      (Apache-2.0) and the README's claims.
- [ ] **Secrets scan clean**, on the working tree and on every commit:
      `gitleaks detect --no-git --redact -c .gitleaks.toml` and
      `gitleaks detect --redact -c .gitleaks.toml` (the history). The only allowlisted paths
      are the two dummy test identities in `tests/fixtures/` (see `.gitleaks.toml`).
- [ ] **No personal or private data**: grep the tree and `git log -p --all` for real
      names, home paths (`/Users/`, `/home/`), host names, private repository names and
      email addresses. The history must stay this repository's own fresh history: never
      import commits, `store/` or `recipients/` from a private store.
- [ ] **NOTICE** reviewed: age-plugin-se (MIT) for the ported Secure Enclave identity code,
      age (BSD 3-Clause) for the armor port and the test vectors. Recheck that
      age-plugin-se 0.3.0 (the ported version) is still MIT; the text in NOTICE is from
      0.2.1.
- [ ] **Benchmark link**: confirm the secrets-index repository is public at the URL the
      README and llms.txt use (https://github.com/abe238/secrets-index), or change both.
- [ ] Create `github.com/abe238/fastsecrets` (public), push `main`.
- [ ] CI (`.github/workflows/ci.yml`) green on macOS and Ubuntu. It has never run: expect
      to fix runner details (age download URL, musl tools) on the first push.
- [ ] **Release signing**: decide whether to sign releases or add build attestations (today
      `SHA256SUMS` comes from the same place as the tarballs: integrity, not authenticity).
- [ ] **Workflow actions** are pinned by full commit SHA (`actions/checkout`,
      `upload-artifact`, `download-artifact`, `dtolnay/rust-toolchain`) in both workflows,
      with the tag as a trailing comment. Recheck the SHAs against GitHub before the tag.

## Distribution channels (once)

- [ ] **crates.io**: reserve the name `fastsecrets` (`cargo publish --dry-run`, then
      `cargo publish` from a clean checkout of the tag). Check `cargo package --list` holds
      `libexec/fastsecrets/*` (the binary embeds them for `setup-libexec`).
- [ ] **Homebrew tap**: create `github.com/abe238/homebrew-tap` with a `Formula/` folder;
      after the release, the owner session pushes the attached `fastsecrets.rb` to it. No
      token secret is needed (without the optional `HOMEBREW_TAP_TOKEN`, the `tap` job skips the push).

## Before 1.0.0 (once)

- [x] The version is bumped last, after the T16 rerun (next section): `1.0.0-rc.1` for the
      candidate, then `1.0.0`, in `Cargo.toml` and `libexec/fastsecrets/VERSION` (a unit
      test checks that they agree).
- [x] With the bump to `1.0.0` (not the candidate), `CHANGELOG.md`'s heading
      `## 1.0.0 (unreleased)` gets the release date in place of "unreleased".
- [ ] **Not run yet**, as far as this file records (update each item when it runs): `init`
      and `key new` with a Secure Enclave key outside CI (CI's `chip` job makes one, with
      `key new` in `tests/chip_keynew_ci.rs`), `recovery init --out` onto a removable FAT or
      exFAT volume (the tests write to a temp folder only), the `keychain` backend's write
      path (`set`, `load`, sync), Linux use beyond the automated tests, and an install of
      the formula from the tap with the chip helper (the Homebrew box under "Every
      release"). `rust-version = "1.89"` in `Cargo.toml`: `cargo check` passed with
      1.89 on Linux for 1.1.0.
- [ ] **A real `brew upgrade` from 0.5.0 with its hourly job** (not run yet; the tap went
      from 0.5.0 to 1.0.0, so no Mac has 0.6.0 from the tap): on a Mac with 0.5.0 installed
      from the tap and the hourly job that 0.5.0's `fastsecrets sync install` made (the same
      job line as 0.6.0's), run
      `brew upgrade abe238/tap/fastsecrets`. Then the job's next hourly run must work (the
      stand-in at the old script's path hands over to the binary; without it the job fails
      with exit 127 every hour), `fastsecrets sync status` names a 0.x job, and
      `fastsecrets sync install` replaces it with the 1.0.0 job.

## Chip-read timing against 0.6.0 (plan T16), before the post-quantum release candidate

- [x] On an Apple silicon Mac with macOS 26 or later, with the machine owner's say-so (the
      run makes 2 Secure Enclave keys, held in memory only): download
      `fastsecrets-aarch64-apple-darwin.tar.gz` and `SHA256SUMS` from the v0.6.0 GitHub
      release, check the tarball's hash against `SHA256SUMS`, and unpack it. From the
      candidate's commit, build the two chip prefixes,
      `tests/harness/speed-prefix.sh <dir>/default` and
      `tests/harness/speed-prefix.sh <dir>/ondemand --no-default-features`, then, on AC
      power, run `tests/chip_speed.rs` in real mode as its header says (absolute paths,
      `FASTSECRETS_SPEED_BASELINE` the tarball's `bin/fastsecrets`), the cargo command
      prefixed with `/usr/bin/caffeinate -i` so the Mac does not sleep in the 45 minutes:
      `/usr/bin/caffeinate -i cargo test --locked --test chip_speed -- --ignored --nocapture`.
      The gate (row 8, the on-demand build the release ships, against row 1): a
      post-quantum chip read with the helper that stays running at most 4 ms slower at p50
      than 0.6.0's, back to back. A row that is busy, has more than 1% failed reads, has
      too few successful reads or is not served gives no verdict, and so does a run whose
      results.txt says "run: NOT VALID": run again (2 more Secure Enclave keys, so the
      owner's say-so again). Keep `results.txt` and `raw.csv`. Real mode ran on 2026-12-08,
      and the gate failed there. For 1.0.0-rc.1 it ran on 2026-12-09 on the candidate's code,
      both builds made with the release workflow's compiler: row 8 is 3.56 ms over 0.6.0,
      which meets the gate (`docs/pqc/evidence/t16-rc/`).

## Every release

- [x] Same version in `Cargo.toml` and `libexec/fastsecrets/VERSION` (a unit test checks).
- [ ] `scripts/check-local.sh --chip-keys` passes on the M5 for the commit to be tagged. It
      runs what the hosted macOS CI matrix used to run (both stock age versions, the core,
      the assurance crate, the chip helper, the package, sets B and C). GitHub CI now runs
      one Linux job; Mac compute stays on the M5.
- [x] Full test run on a Mac and on Linux: `cargo test`, `tests/bash/run-all.sh`,
      `tests/harness/differential.sh target/debug/fastsecrets`,
      `tests/install-local.sh target/release/fastsecrets`. With the machine owner's say-so,
      also `FASTSECRETS_TEST_SYSTEM=1 tests/bash/run-all.sh` on a Mac (real keychain search
      list, clipboard and Secure Enclave). The parts of `tests/recovery.rs` that check
      against stock age need stock age at
      `/opt/homebrew/bin`, `/usr/local/bin` or `/usr/bin`: without it they print
      `THIS TEST DID NOT RUN` and pass (in CI they fail). On a Mac, also set
      `FASTSECRETS_TEST_STOCK_BIN=<folder holding the other age version>`, so one run covers
      both 1.3.2 and 1.4.0 (CI's test job covers one version per leg).
      For 1.0.0 (`ffe91cc`): the full run on a Mac, and CI's `test` job on Linux and macOS
      with stock age 1.3.2 and 1.4.0. `FASTSECRETS_TEST_SYSTEM=1` was not run.
- [x] The post-quantum chip key tests on a Mac on macOS 26 or later (CI's `chip` job runs
      them too; the commands and the variables they need are in
      `tests/chip_testkeys.rs` and `tests/chip_real.rs`): build both helpers,
      `scripts/build-chip-helper.sh <dir>/chip/_fastsecrets-chip` and
      `scripts/build-chip-helper.sh <dir>/test/_fastsecrets-chip --test-keys`; then
      `FASTSECRETS_TEST_KEYS_HELPER=<dir>/test/_fastsecrets-chip cargo test --locked --test chip_decoys -- --ignored`;
      set B, with `CARGO_TARGET_DIR=target/test-keys FASTSECRETS_TEST_KEYS_HELPER=<dir>/test/_fastsecrets-chip`
      on both commands, as `.github/workflows/ci.yml` runs them (the served tests one at a
      time): `cargo test --locked --features insecure-test-keys-never-ship --test chip_testkeys`,
      then `cargo test --locked --features insecure-test-keys-never-ship --test chip_served -- --test-threads=1`;
      and on Apple silicon, with the machine owner's say-so (it makes throwaway chip keys,
      held in memory only),
      `FASTSECRETS_TEST_CHIP_HELPER=<dir>/chip/_fastsecrets-chip cargo test --locked --test chip_real -- --ignored --nocapture --test-threads=1 --skip the_intel_mac_answers_no --skip a_key_that_needs_a_prompt_fails_at_once`.
      That set C command now also runs `the_helper_that_stays_running`: one more throwaway
      chip key, the real helper in serve mode (killed by the test, then ended by
      `chip-helper off` after `chip-helper status` says it answers), its state folder under
      `/tmp/fsc.*`.
      After set B and set C, no served test helper and no `/tmp/fsc.*`, `/tmp/fsu.*` or
      `/tmp/fst16.*` folder may be left:
      `pgrep -fl '_fastsecrets-chip serve /tmp/(fsc|fsu|fst16)\.'` prints nothing and
      `find -H /tmp -maxdepth 1 \( -name 'fsc.*' -o -name 'fsu.*' -o -name 'fst16.*' \)` prints nothing (CI's step `no helper or served test folder is left`
      checks the same). On a Mac `/tmp` is a link: without `-H`, `find` does not go into it
      and prints nothing whatever is there.
      Match only that pattern, never any `_fastsecrets-chip serve`, which would also match
      the owner's own helper.
      The release's Mac tarballs hold the chip build of the helper, never the test one
      (`scripts/package.sh` refuses a test build of either program). CI's `chip` job also
      packs the Mac tarballs as the release does and checks them with
      `scripts/check-package.sh` (the same check `release.yml` runs), and `chip-old-macos`
      checks them on macOS 15 (`_chip` must answer `no: macOS older than 26`).
      The `chip` job also runs `tests/chip_keynew_ci.rs` on Apple silicon: `key new` makes
      one throwaway chip key there, its file in the job's temp folder, removed by the test.
      Its gate, `FASTSECRETS_TEST_CI_CHIP_KEYFILE=1`, is set only by that job: never set it
      on a Mac in use. The set C command above does not run it (it is not in `chip_real`).
      For 1.0.0 (`ffe91cc`): set B on a Mac; sets B and C in CI's `chip` job on `macos-26`.
- [x] `a_key_that_needs_a_prompt_fails_at_once` (a chip key that needs Touch ID or a
      passcode fails at once, with no prompt): green in CI's `chip` job on `macos-26`, or run
      alone, with `--exact`, only with the machine's owner at the Mac:
      `FASTSECRETS_TEST_CHIP_HELPER=<dir>/chip/_fastsecrets-chip FASTSECRETS_TEST_PROMPT_KEYMAKER=<dir>/chip-prompt-key cargo test --locked --test chip_real -- --ignored --nocapture --exact a_key_that_needs_a_prompt_fails_at_once`
      (the tool: `tests/chip-prompt-key/main.swift`, test only, never packaged). A line
      starting `CANNOT PROVE HERE:` is a failure, never a pass.
      For 1.0.0: green in CI's `chip` job on `macos-26` (`ffe91cc`).
- [ ] The chip key's class, "after first unlock" (plan 3.5), by hand: on an Apple silicon
      Mac with macOS 26 or later, with the machine's owner at the Mac, a throwaway store
      and a chip key made by this release's build. Lock the screen, wait 30 seconds, then
      read a secret with that key from a launchd job and over SSH. Both must work (a key
      of the plugin's class, "when unlocked", failed from 11 to 16 seconds after the lock).
- [ ] `recovery init`'s check that this machine can push to the store's remote was tried
      only with a remote on the same disk. On a throwaway store, run it once with a remote
      over SSH and once over HTTPS (not run yet).
- [ ] `recovery init --out` onto a removable FAT or exFAT volume (not run yet; also in the
      "Not run yet" box under "Before 1.0.0").
- [x] gitleaks on tree and history, as above.
- [x] **crates.io trusted publisher** in place for this repository and `release.yml` (it
      published 0.6.0 on 2026-12-06, the run of tag `v0.6.0`). Since the `preflight` job
      was added (W1b), if it is missing or changed, a plain tag for a version not on
      crates.io yet makes no release: preflight fails (in the scratch repository: status
      400, "No Trusted Publishing config found") and the release job does not run.
- [x] Tag `vX.Y.Z` on `main` and push the tag; `.github/workflows/release.yml` builds the
      four targets (the Mac ones with the chip helper), checks each tarball with
      `scripts/check-package.sh` (`_chip` must answer `yes` on `macos-26` and
      `no: no Secure Enclave` on `macos-26-intel`), writes `SHA256SUMS`, creates the GitHub Release and attaches `fastsecrets.rb`; then push the formula to the tap.
      With no tap token, push it by hand only when the `tap` job's warning says the owner
      pushes it; for a tag that is not the latest release the warning says not to.
- [x] **Never move or delete a pushed tag**: the `release` and `crates-io` jobs refuse a tag that no longer names the commit the run built.
- [x] **One plain tag at a time.** Push a plain tag, wait for its `tap` job to finish, then
      push the next. The `release` job is in a concurrency group (`release-latest`, with
      `queue: max`), so the release jobs of tags pushed together run one after the other
      and each one's release list holds the releases made before it: the latest mark comes
      out right in any order (not run). The `tap` jobs are not in that group: an older
      tag's `tap` job that read "latest" before the newer release existed could write its
      formula after the newer one's. Without `queue: max`, GitHub's documentation says a
      group keeps one waiting job and a newer one cancels it.
- [ ] **A release made by hand in the web UI** becomes the latest release by default:
      for a release on an older line, untick "Set as the latest release".
- [ ] **A plain tag on an older line** (a 0.5.x tag after 0.6.0 is out). The release job
      lists every full release (drafts and pre-releases left out) and passes `--latest` to
      `gh release create` only when none has a higher version than the tag, `--latest=false`
      otherwise, so `releases/latest`, which `install.sh` and `fastsecrets update` read,
      stays on the newer release. A list that fails stops the release job before the
      release is made. After the release is made, the job reads `releases/latest` back, 5
      tries at most, 5 seconds apart; a read that fails uses up a try. After `--latest` it
      passes on the first read that names the tag; after `--latest=false` it passes after
      3 reads that worked, and fails at once on a read that names the tag. Out of tries, the
      release job fails, says how many reads failed, and the `tap` and `crates-io` jobs do
      not run (recovery below). The `tap` job
      then writes nothing to the tap: with the tap token it ends with a warning and exit
      0, and with none its warning says not to push this formula to the tap. Both only
      when the latest release has a higher version: when the tag is not the latest and
      the latest is not a higher version (or the two cannot be compared), the newest
      release lacks its latest mark, and the `tap` job fails, with or without the tap
      token. The `crates-io` job publishes the version as before. Why: without
      `--latest`, such a release became the latest release (the scratch repository showed
      it on 2026-12-08 UTC: 0.5.0, made after 0.6.0, took "latest"), and the `tap` job's
      check would then have passed, so the tap would have gone back too. The fix, the
      read-back and the `tap` job's version compare have run only with stand-ins for `gh`
      so far (not run yet in a repository).
- [x] For a plain tag, two jobs run before the GitHub release is created. First `dry-run`:
      the crate must pass `cargo publish --dry-run --locked`, which packs and builds it,
      uploads nothing and asks for no token (not run yet: a dry run that passes, in the
      workflow). It is a job of its own, with no secret and no crates.io token permission
      (`id-token`), because the dry run runs the build code of every dependency. It is
      skipped for a version already on crates.io (not run yet: that skip in the `dry-run`
      job; a plain tag for such a version ran only before the job existed, below). Then
      `preflight`: crates.io must hand out a publish token (not used, revoked at the end
      of the job; not asked for when the version is already on crates.io), and the tap
      token, when set, must reach the tap. The release job does not run when either
      fails; a failed dry run also skips preflight, so that run shows none of preflight's
      checks. What the tap check does not show: for a fine-grained token, that it was
      granted Contents write on the tap; such a token can pass the check and still fail in
      the `tap` job, after the release exists.
      **Never run before 1.0.0**: a preflight that
      passes by getting a crates.io token and reading the tap with a real token, then the tap
      write and the crates.io publish. The scratch repository has no crates.io publishing
      rights and its crate is marked `publish = false`, so there the dry run stops at once,
      which is a failure, not a pass: for a version not on crates.io yet, the dry run
      failed and preflight, the release, the tap and crates.io were skipped, so nothing was
      published (run on 2026-12-08 UTC, with the `dry-run` job). A plain tag whose
      preflight passed and whose release was then made did run there (2026-12-08 UTC,
      before the `dry-run` job existed), for a version already on crates.io (no token
      asked for) and with no tap token.
      Ran for real with `v1.0.0` (2026-12-09 PT, workflow run 48462746131): the dry run,
      preflight (a crates.io token), the release, the `tap` job (with no tap token; the owner
      session pushed the formula by hand) and the crates.io publish all passed.
- [ ] After a failed run of a plain tag that made no GitHub release: "Re-run all jobs"
      (not run yet), or "Re-run failed jobs" after a failed build leg (run in the scratch
      repository before the `dry-run` job existed; not run yet with it) or a failed
      `dry-run` (not run yet): GitHub re-runs the jobs that depend on a failed job, so the
      dry run and preflight run again. Never "Re-run failed jobs" after a failed
      preflight: it runs preflight again but keeps the dry run of the earlier attempt, so
      the release job stops at its first step (not run yet); use "Re-run all jobs".
      Re-running the `release` job alone (or "Re-run failed jobs" when `release` was the
      job that failed) also stops at its first step on purpose: the dry run's and
      preflight's results would be from an earlier attempt.
- [ ] **Once the GitHub release exists**, never "Re-run all jobs" and never re-run the
      build, `dry-run`, `preflight` or `release` job. "Re-run all jobs", or a re-run of the
      build or `dry-run` job (GitHub re-runs the jobs that depend on it too), reaches the
      release job, which then fails at `gh release create` (the release exists); a re-run
      of the `preflight` or `release` job alone stops at the release job's first step (the
      dry run ran in an earlier attempt). Either way that run's `tap` and `crates-io` jobs,
      which need a release job that succeeded, are left behind, so recovery is by hand
      (read from the workflow and GitHub's documentation, not run). Re-run only a failed
      `tap` or `crates-io` job, on its own; neither waits for the other. The `tap` job
      pushes the `fastsecrets.rb` attached to the release, and writes nothing, with a
      warning and exit 0, when a release with a higher version is the latest; when its
      tag is not the latest and no higher version is, it fails: fix the latest mark first.
      A re-run of the `tap` job on its own
      (not run yet); a re-run of the `crates-io` job on its own (not run yet).
- [ ] **The release job failed after the release was made** (its read-back of
      `releases/latest` found the wrong release, or could not read it; not run yet). The
      `tap` and `crates-io` jobs did not run, and a re-run reaches `gh release create`
      again, which fails. Recover by hand: `gh release edit vX.Y.Z --latest` on the
      highest full release, whichever release the job made, then check
      `gh api repos/abe238/fastsecrets/releases/latest --jq .tag_name`. Push the tag's
      `fastsecrets.rb` to the tap only when the tag is that highest release. Publish the
      version to crates.io by hand (`cargo publish --locked` from the tag), the one case
      of a hand publish (not run: the crate publishes through trusted publishing, and
      crates.io may refuse a hand publish).
- [x] A release candidate is a tag with a `-` in it (`vX.Y.Z-rc.N`, the same string without
      the `v` in `Cargo.toml` and `libexec/fastsecrets/VERSION`). The workflow publishes it
      as a GitHub pre-release and skips the `dry-run` and `preflight` jobs, the Homebrew
      tap and crates.io, so a candidate exercises neither the tap nor crates.io: their
      first real use is the plain tag. `releases/latest`
      never points at a pre-release, so `fastsecrets update` and `install.sh` on machines in
      use do not pick it up; install one on purpose with `install.sh --version vX.Y.Z-rc.N`.
      After a candidate's run, check: `gh release view vX.Y.Z-rc.N --json isPrerelease` says
      true, and `gh api repos/abe238/fastsecrets/releases/latest --jq .tag_name` still names
      the last full release. Never turn a candidate's GitHub release into a full release by
      hand, and never tick "Set as the latest release" on one: the 0.6.0 updater compares
      versions without the `-rc.N` part, so the pre-release mark is the only thing that
      keeps a candidate away from machines in use.
      For `v1.0.0-rc.1` (2026-12-09 PT): a pre-release, and `releases/latest` stayed `v0.6.0`.
- [ ] After the release: `curl -fsSL .../install.sh | sh` on a clean Mac and a clean Linux
      machine, `brew install abe238/tap/fastsecrets`, `cargo install fastsecrets &&
      fastsecrets setup-libexec`; each followed by `fastsecrets init`, `set`, `run`.
- [ ] **Homebrew keeps the helper's signature**, once the release's formula is in the tap
      (it cannot be checked before): on a Mac, `brew install abe238/tap/fastsecrets` (or
      `brew upgrade` over an earlier version), then
      `codesign --verify "$(brew --prefix)/opt/fastsecrets/libexec/fastsecrets/X.Y.Z/_fastsecrets-chip"`
      must exit 0 and print nothing, and `fastsecrets _chip` must answer (`yes` on Apple
      silicon with macOS 26 or later). Whether Homebrew leaves the helper's ad hoc signature
      valid has never been checked by an install.
      Read, not run (2026-12-09 PT): the 1.0.0 Apple silicon tarball's helper passes
      `codesign --verify --strict`, links only `/usr/lib` and `/System/Library` paths and has
      one rpath, `/usr/lib/swift`; Homebrew's `fix_dynamic_linkage` changes neither, and its
      other signing steps (dylib ids, node addons, `deuniversalize_machos`) do not apply, so
      the install should leave the helper's bytes as they are.
- [x] crates.io: the release workflow's `crates-io` job publishes through trusted
      publishing (no token) and skips a version that is already there (`dry-run` skips its
      dry run, and `preflight` its token check, for such a version too). Check that the
      version shows on https://crates.io/crates/fastsecrets; no hand `cargo publish`
      (except after a release job that failed after the release was made, above).

## Known, not fixed in 1.0.0

None of these lets a release be made when it should not be.

- Every checkout except the `dry-run` job's keeps the job's token in the repository's git
  settings for the later steps of its job (`actions/checkout`'s default,
  `persist-credentials`), in both workflows.
- `tests/bash/test-release-tap.sh` checks that the `dry-run` job and the workflow's top
  level name no secret, and misses some spellings (`secrets['X']`, `toJSON(secrets)`,
  `write-all`) and a commented line inside a script.
- `tests/bash/test-release-tap.sh` reads the `tap` job by its indentation, and fails, loudly,
  on some unusual layouts of the job.
- CI's test job downloads stock age with no hash check (`.github/workflows/ci.yml`; the
  `chip` job's downloads are checked against SHA-256 values).
- GitHub warns that the pinned `actions/checkout`, `actions/upload-artifact` and
  `actions/download-artifact` target Node.js 20 and are forced to run on Node.js 24;
  bumping the pins is optional.
