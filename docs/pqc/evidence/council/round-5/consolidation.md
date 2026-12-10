# Council round 5 (the last): consolidation (fastsecrets 1.0.0-rc.1, tree 82f58b3, after fix round 3)

Judge: Fable 5.2. Reviews: agy (Gemini 4 Neon, medium) and Codex (gpt-6.2-astra, medium).
Paths are relative to
the pinned tree unless absolute.
Repro scripts and their outputs:
repro/ (`common.sh`,
`shim/mktemp`; `a.sh` with `a-default.out`, `a-true.out`, `a-input.out`; `b.sh` with
`b.out`; `c.sh`/`c.out`; `d.sh`/`d.out`; `t.sh` with `t.out` and `t-test-*.out`;
`orient.sh`/`orient.out`; `e.sh`/`e.out`; the runners `run.sh`, `runa.sh`, `runb.sh`).

## 0. Losses, failures, guard notes and limits (read first)

- **Fix round 3 made one regression, and it came from my own round 4 advice (Confirmed 2).**
  Round 4's consolidation told the builder to leave a prepared repository's own
  `.gitattributes` alone. Fix round 3 did that. The result: `init` now accepts a prepared
  repository whose `.gitattributes` does not cover the store files (it used to refuse it),
  says "created a store", and a second machine with `core.autocrlf=true` gets a `format`
  file of `1\r\n` and is refused on every read. That is the exact failure D11 was built to
  close, and the README and CHANGELOG lines added in this round say it cannot happen. Both
  reviewers found it. It is safe-failing (loud refusal, blobs intact).
- **One finding is in harm class 1 and is not safe-failing (Confirmed 1).** `init`'s first
  commit takes the whole index. A file staged in a prepared repository and then deleted
  from the folder is committed in plaintext, exit 0. It is in 0.6.0 too and fix round 3 did
  not make it. Round 1 fixed the same hole for writes and left `init` out on my reasoning
  that "nothing foreign can be staged"; that reasoning looked only at the folder, and was
  wrong.
- **Guard breach by the judge.** My first Bash call was
  `sb /bin/bash orient.sh > /dev/null 2>&1; echo`: a plain redirect and a second command
  outside `sb`. The redirect went to /dev/null and the extra command was a bare `echo`;
  nothing was written. I ran the script again through `run.sh` (all redirects inside `sb`).
  Every later non-git command was one `sb /bin/bash <script under r5/repro>` call.
- **One test failure in my run, caused by where the pinned tree sits, not by the product.**
  `tests/bash/test-sync.sh`: 87 passed, 1 failed ("install from another checkout ... says
  why"). `fastsecrets-sync:123` decides "source checkout" with `git ls-files` in the
  script's folder; the pinned tree has no `.git`, so the install was refused with the other
  line (`:136`, no binary), still exit 1, nothing installed. The diff does not touch
  `fastsecrets-sync`. I did not rerun it from a git checkout.
- **A weak step in my own repro.** The `verify` lines in `a-*.out` section 5 and the bash
  `get` in `c.out`/`d.out` went through the test stand-in, which skips the format check the
  real binary makes before it hands off (`src/handoff.rs:88-90`, read, not run). They are
  not evidence about `verify` or `list`. I use them for one thing only: as the control
  that the autocrlf mode reached git inside the product's scripts (section 1).
- **Not checked against 0.6.0 by running:** every "in 0.6.0" below is from reading the same
  lines at `v0.6.0`. No 0.6.0 binary was run.
- **The helper that stays running: nothing was run, by anyone, for the fifth round.** agy
  did not report on it this round; Astra read the two peer uid checks only. I read none of
  it this round. Round 3's list of what nobody checked still stands in full.
- **Not run:** cargo tests (the coordinator's full suite built the binary), the full bash
  suite (I ran 5 of its files), `login set`, `recovery init`, `export`, anything on a
  chip, `fastsecrets _chip`, anything on GitHub, `install.sh`.
- **Stale wording in my brief:** its report format says "fix round 2"; this report judges
  fix round 3.
- **Guards kept:** no stash, no cargo, no network, no disk image, no mount, no helper
  started, no `FASTSECRETS_TEST_SYSTEM`, global git config untouched (`core.autocrlf` was
  set through `GIT_CONFIG_COUNT` environment config and in the sandbox HOME's own
  `.gitconfig` under `r5/repro/tmp`). After the last run: the pinned tree's 381 tracked
  files hash to 82f58b3's blobs (0 differ), no file in it is newer than my first script,
  `r5/repro/tmp/*` is empty, `pgrep` finds no fastsecrets process, the integration
  worktree is at 82f58b3. Nothing outside `r5/` was written by my scripts; `sb` itself
  made its own folders under `build/sbroot/w8bjudge5/`. Rounds 1 to 3's
  consolidations were searched by topic, not read in full; round 4's was read in full.

## 1. Verdict

**One blocker by the rule as given, a narrow one: Confirmed 1.** The rule is "real harm on
a reachable path". `init` commits a plaintext file with exit 0 (run), and the path is
reachable without anything hostile: init refuses a prepared folder while the staged file
is in it, the person deletes or moves the file (the natural answer to that refusal, and
not `git rm --cached`), runs init again, and the staged copy is in the first commit. It is
not safe-failing. Against calling it a blocker: it is 0.6.0 behavior (1.0 makes nothing
worse), it needs the person's own `git add` of a plaintext file in the store's own unborn
repository, init pushes nothing, and `git status` shows the file. Round 4's hook item was
deferred on the same kind of narrowness; round 1's write-side twin of this exact hole was
fixed as harm 1. I side with round 1: it is the product's first promise, the fix is one
line, and it was run inside a copy of init with every ordinary init path unchanged
(`f.out`). **My answer to "ask for one more fix?": yes, this one line**, and take
Confirmed 2's one line in the same file with it, since that is the only thing fix round 3
broke. If the owner declines, the tree is otherwise fit to tag: every other item is
safe-failing or needs the owner's own unusual act.

Fix round 3 broke no ordinary path: fresh init, rerun, a failed first commit then a rerun,
an empty prepared repository, set, rm, `edit --reencrypt`, rekey, verify, with and without
a remote, a second machine, and a removal that takes effect all gave the same output on a
default git, with `core.autocrlf=true` and with `input` (`a-*.out`: the three runs differ
only in the key, the mode line, and one control line that shows the mode reached git
inside the product's scripts: in default mode the stand-in `verify` reports
` M format; M recipients/all.txt` in the CR LF clone, in the other two modes it does not).

Both proposed init fixes were applied to a copy of the pinned helpers under `r5/repro` and
run (`f.out`): fresh init, rerun, a later set, a failed first commit then a rerun, an
empty prepared repository, one with its own `.gitignore`, and the two link cases all
behave as before; the staged file stays out of the first commit and out of a later
write's commit; the `*.md text` prepared repository is refused as 9211a36 refused it.

| # | Problem | Harm | New in 1.0? | Made by fix round 3? | Blocker or defer |
|---|---|---|---|---|---|
| 1 | `init` commits everything staged: a staged, then deleted, plaintext file lands in the first commit | 1 when it happens | no (0.6.0 too) | no | **blocker (narrow)**: not safe-failing; one-line fix, run in a copy |
| 2 | A prepared repository with its own `.gitattributes` is accepted; a `core.autocrlf=true` clone is refused on read; README and CHANGELOG say otherwise | 3 (and 4) | yes | **yes** | defer (safe-failing) |
| 3 | A write to one store deletes another store's open edit scratch after 15 minutes | 3 | no (0.6.0 too) | no | defer (the edit fails and says so; the stores are untouched; the typed edit is lost) |
| 4 | Two machines add one name to two scopes: both say "pushed", then `get` of that name refuses | 3 | no (0.6.0 too) | no | defer (safe-failing on read; one `rm` repairs it) |
| 5 | `* -text` does not switch off a filter from the person's own global attributes file | 3, low | yes | no | defer (safe-failing: the byte check refuses the write) |
| 6 | A crate version already on crates.io is taken as the tagged code without comparing | 3, release | no (0.6.0's workflow has the skip too) | no | defer (needs the owner's own hand publish from another checkout) |
| 7 | README: `_chip` "answers `no: no helper installed`" for anything that cannot start | 4 | yes | no | defer |
| 8 | `fastsecrets-set:101` runs bare `perl`, not `_perl` | 5 | no (0.6.0 too) | no | defer |

## 2. Confirmed problems, most serious first

Harm classes: 1 secret leaked or pushed; 2 scope lost, or still readable by a removed
machine while reported done; 3 wrong answer, hang or crash on hostile input; 4 docs
contradict code; 5 cosmetic.

### 1. `init`'s first commit is not path-limited: whatever is already staged goes into it (harm 1 when it happens). BLOCKER (narrow), not safe-failing; one-line fix

- **Where:** `libexec/fastsecrets/fastsecrets-init:208-209` (`git add "${add[@]}"`, then
  `git commit -q -m ...` with no paths). The "is this folder ours" test (`:88-98`) walks
  the folder, never the index.
- **Evidence (run, `b.out` B1):** a prepared repository (`git init`, no commit), a file
  `creds.txt` holding `TOKEN=plain-credential` staged with `git add`, then deleted from
  the folder. `fastsecrets init --file`: exit 0, "created a store"; the first commit's
  tree is `.gitattributes .gitignore creds.txt format recipients/all.txt`;
  `git show HEAD:creds.txt` prints the token. The same with a staged `key.txt` (a name
  init's own `.gitignore` lists: an ignore rule does not unstage). Control: with the
  staged file still in the folder, init refuses ("already holds a store or other files").
  9211a36's init gives the same commit, so fix round 3 did not make it.
- **How reachable:** the person must have made the repository themselves and staged a
  plaintext file in it. Then the tool itself leads to the rest: init refuses while the
  file is in the folder (the control above), the person deletes or moves the file and
  runs init again, and the staged copy is committed. A default `init` (no folder yet)
  cannot reach it. It is the only commit in the helpers with no path limit
  (`f.out`: `_fastsecrets-lib:312`, `fastsecrets-edit:618` and `fastsecrets-init:188`
  all name their paths). `init` does not push;
  its help text then tells the person to add a remote and `git push -u origin HEAD`, which
  would publish the file. `git status` afterwards shows ` D creds.txt`. A plain
  `git commit` by the person would have committed it too.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-init:150-151`, the same two lines; its
  folder test at `:74-82` is also by file name). Round 1 found this for writes (its
  Confirmed 1), the fix made every write's commit path-limited, and init was left as it
  was on my round 1 note that nothing foreign can be staged there. That note was wrong.
- **Smallest fix:** `fastsecrets-init:209`: add `-- "${add[@]}"` to the commit, as the
  format-file branch already does (`:188`, `-- format`). Checked in plain git (`b.out`): on
  an unborn branch with a staged, deleted `creds.txt`, `git commit -q -m first -- a b`
  exits 0, the tree is `a b`, and `creds.txt` stays staged (`AD`). Later writes are
  path-limited already, so it is never committed by fastsecrets. Run inside a copy of
  init too (`f.out`): exit 0, tree `.gitattributes .gitignore format recipients/all.txt`,
  `HEAD:creds.txt` does not exist, and after a later `set` it is still only staged.
  - Stricter, optional: before step 1, when the repository has no commit and
    `git ls-files` names anything outside `.gitignore`, `.gitattributes`, `format` and
    `recipients/$scope.txt`, refuse with the "already holds a store or other files" lines.
- **Neighbors:** `tests/frontdoor.rs` `assert_committed` and `tests/bash/test-line-ends.sh`
  expect a clean status and an exact tree after an ordinary init: both hold with the
  path-limited commit (nothing else is staged there). No test pins the staged-file case;
  add one. The rerun after a failed first commit uses the same line and still works with
  the fix (`f.out`). The cargo tests were not run against the changed copy.
- **Found by:** Astra (1, high). agy did not see it.

### 2. A prepared repository with its own `.gitattributes`: init accepts it and says "created a store"; a `core.autocrlf=true` clone cannot read it (harm 3, and docs harm 4). Made by fix round 3. DEFER, safe-failing

- **Where:** `fastsecrets-init:92` (any regular-file `.gitattributes` counts as "ours"),
  `:201-207` (kept as it is, committed). `README.md:103-105` and `CHANGELOG.md:64-65` say
  init commits a `.gitattributes` holding `* -text` and "git never changes a store file's
  line ends".
- **Evidence (run, `a-*.out` section 5):** a prepared repository whose `.gitattributes` is
  `*.md text` (the fixture of `tests/bash/test-line-ends.sh:28-36`).
  - 82f58b3 init: exit 0, "created a store"; `set` and `get` work there.
  - 9211a36 init on the same folder: exit 1, "already holds a store or other files".
  - A `git -c core.autocrlf=true clone` of the new store: `format` is `1 \r \n`, 2 CR
    bytes in the list; `get`: exit 1, "format is not one this version reads (a newer
    fastsecrets made it, or it is damaged)". A clone with `core.autocrlf=false` reads it.
  - With `* text eol=crlf` in the prepared file: init exit 0, the blobs are intact (`1\n`),
    the maker's own working files are fine, and every plain clone (no autocrlf at all) gets
    `1 \r \n` and is refused. With the same rule in `.git/info/attributes`: init writes its
    own `* -text` file, the local rule wins locally, and a clone is fine.
- **Harm, decided:** both reviewers say medium. It refuses on read and says so, the blobs
  are intact, nothing leaks: safe-failing. The cost is that the person is told the store
  was created and learns on the second machine that it does not work there, with a line
  that blames a newer version. Repair: add `* -text` as the last line of `.gitattributes`,
  commit, and check the files out again on the other machine.
- **How reachable:** only a prepared repository with its own `.gitattributes` (a default
  init always gets `* -text`), plus a machine with `core.autocrlf=true`, or a rule in that
  file that converts.
- **New or old:** new in 1.0, **introduced by fix round 3** on round 4's advice (9211a36
  refused the folder). agy's case B (init has no staged-byte check) is the same item: with
  `eol=crlf` the staged bytes are unchanged, so a byte check in init would not catch it;
  a clean filter in the person's own file was not run.
- **Smallest fix:** `fastsecrets-init:92`: count `.gitattributes` as ours only when it is a
  regular file, not a link, whose lines other than comments are exactly `* -text`
  (init's own file, which the rerun after a failed first commit must still accept:
  `a-*.out` section 4). Anything else: the existing refusal, as 9211a36 gave. Run in a
  copy of init (`f.out`, with `[ "$(grep -v "^#" "$p")" = "* -text" ]` added to the test):
  the `*.md text` folder is refused and left as it was, and fresh init, the rerun, the
  failed-commit rerun and both link cases behave as before. This is
  the smaller of the two fixes the reviewers offer; the `git check-attr` test (agy, Astra)
  also accepts a person's file that ends in `* -text`, at the cost of asking git about
  three paths for `text`, `eol` and `filter` before the folder is known to be a repository.
- **Neighbors that must agree:**
  - `tests/bash/test-line-ends.sh:27-36` pins the acceptance ("keeps that file byte for
    byte", "commits it as it is"): change it to expect exit 1 and an untouched file. Its
    link cases (`:37-54`) stay.
  - Comments at `fastsecrets-init:91`, `:197-200`, `:206`; the "written only when nothing
    is there" block can stay (it still protects a link).
  - README and CHANGELOG are then true as written. If the fix is not taken, add "unless the
    repository was prepared with its own `.gitattributes`" to both.
  - `tests/frontdoor.rs` (init's first commit) is not affected.
- **Found by:** both (agy 1, Astra 4).

### 3. `_sweep_scratch` is per user, not per store: a write to store B deletes the scratch folder of an edit of store A that has been open for 15 minutes (harm 3). DEFER

- **Where:** `libexec/fastsecrets/_fastsecrets-lib:369-375` (`find ... -mmin +15 ...
  -exec rm -rf`), called from `fastsecrets-edit:129` under store B's lock only.
- **Evidence (run, `b.out` B3):** an interactive edit of store A waits in its editor; its
  scratch folder's time is set 20 minutes back (a folder's time does not move while an
  editor sits on an open file); `set` on store B (another `FASTSECRETS_DIR`, same user,
  same TMPDIR): A's scratch folder is gone. The editor's save then fails ("No such file or
  directory"); A's edit exits 1 with a raw bash line from `fastsecrets-edit:278`; store A
  has no new commit and a clean status. Control (not aged): the folder stays, A's edit
  pushes.
- **Harm, decided:** Astra says high. Lower. No store is changed and the edit fails
  loudly; what is lost is what the person typed in that editor session. It needs two
  stores under one account and an editor left open more than 15 minutes while a write
  runs on the other store. Within one store the lock prevents it.
- **New or old:** in 0.6.0 (`v0.6.0 _fastsecrets-lib:338`, the same `find`).
- **Smallest fix (after 1.0.0):** each owner of a scratch folder holds a kernel lock on a
  file inside it for its lifetime; the sweep removes an aged folder only when it can take
  that lock (as the store lock does, `_fastsecrets-lib:387-400`). Neighbors: every caller
  of `_tmpdir` with the four swept names (`fastsecrets-edit`, `-set`, `-login`, `-export`),
  `fastsecrets-verify:175` (it reports old scratch folders), and any test of the sweep (a
  search for `mmin`/`sweep` in `tests/` found none).
- **Found by:** Astra (2).

### 4. Two machines add the same new name to two different scopes at once: both writes say "pushed", and the name then refuses on every machine (harm 3). DEFER, safe-failing on read

- **Where:** `fastsecrets-edit:299-314` collects other scopes' names before the commit;
  after the final pull (`:624-649`) the format file, the recovery key and the list are
  checked again, names are not.
- **Evidence (run, `b.out` B4):** both machines read scopes `all` and `mac`. While this
  machine's editor is open on `all` with `DUP` added, the server runs
  `set DUP --scope mac` ("pushed"). This machine's edit then exits 0, "pushed". After
  that: `get DUP` on both machines exits 1, "'DUP' is defined in more than one readable
  scope: all mac; refusing to guess which one wins"; `get ALPHA` still answers; `verify`
  exits 1 and names the problem; `rm DUP --scope mac` pushes and `get DUP` answers again.
  Control: without the race, `set BETA --scope mac` is refused before any write.
- **Harm, decided:** Astra says medium. Agreed as class 3: two success reports and a
  name that no reader will resolve until one `rm`. Nothing is lost, both values are in
  the store, the refusal names the scopes and the remedy.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-edit:256` and `:409`, the same order).
- **Smallest fix (after 1.0.0):** after the final pull and before the push
  (`fastsecrets-edit:649`), run the names of this scope against the other readable env
  scopes again; on a hit, `_say` the same "remove it there first" line and
  `_undo committed; exit 1`. Neighbors: the block at `:299-314` (make it a function and
  call it twice), `_undo committed` (must run while this run's commit is HEAD, as the
  other post-pull checks do), `edit --reencrypt` and so `rekey` (they pass through the
  same code and must not start refusing a store that already holds a duplicate), and one
  new case in `tests/bash/test-write-safety.sh`.
- **Found by:** Astra (3).

### 5. `* -text` leaves a `filter` from the person's own global attributes file in force (harm 3, low). DEFER, safe-failing

- **Where:** `fastsecrets-init:202` writes `* -text` only.
- **Evidence (run, `b.out` B5):** with `core.attributesfile` naming a file that holds
  `*.age filter=fx` and a clean command that changes bytes, on a store whose
  `.gitattributes` is `* -text`: `git check-attr` gives `text: unset`, `filter: fx`;
  `set` exits 1, "git changed the bytes of store/mac.env.age as it staged it ... nothing
  was committed", undone. With `* -text -filter` in the store's file: `filter: unset` and
  the same `set` pushes.
- **Harm, decided:** agy says medium. Low: it takes a filter the person configured
  globally for `*` or `*.age`, and the round 3 byte check refuses the write and says so.
  The read side (a smudge filter) and a pulled, nested or more specific rule are round 4's
  deferred items, not new.
- **New or old:** the attribute file is new in 1.0; the behavior with such a filter is the
  same with or without it. Not made by fix round 3.
- **Smallest fix:** write `* -text -filter` (agy's rule; shown to work). Neighbors that pin
  the text `* -text`: `tests/bash/test-line-ends.sh:19`, `tests/frontdoor.rs:812`,
  `README.md:104`, `CHANGELOG.md:64`, `docs/pqc/plan-v4.md:1368`, and the content test
  proposed in Confirmed 2. Not worth a commit by itself.
- **Found by:** agy (2).

### 6. The release workflow takes a version already on crates.io as the tagged code (harm 3, release path). DEFER

- **Where:** `.github/workflows/release.yml:147-153` (the dry run is skipped on HTTP 200)
  and `:579-585` (the publish, and its tag check, are skipped).
- **Evidence (code only):** both steps read only the status code of
  `crates.io/api/v1/crates/fastsecrets/$v`. `RELEASE-CHECKLIST.md:261` names the hand
  publish ("`cargo publish --locked` from the tag") as the one case for it.
- **Harm, decided:** Astra says medium. It needs the owner to publish that version by hand
  from a checkout that is not the tag; nobody else can publish the crate, and a published
  version cannot be replaced. Not reachable by the workflow alone.
- **New or old:** the skip is in 0.6.0's workflow too (3 matching lines at `v0.6.0`).
- **Smallest fix (after 1.0.0):** in the `crates-io` job, on 200, download the `.crate`,
  and compare its `.cargo_vcs_info.json` commit with `git rev-parse HEAD`; fail on a
  difference. Neighbors: `tests/bash/test-release-tag.sh` (it checks the workflow's text),
  `RELEASE-CHECKLIST.md:261,290`. For 1.0.0: follow the checklist (publish only from the
  tag, or let the workflow publish).
- **Found by:** Astra (5).

### 7. README: `fastsecrets _chip` does not answer "no: no helper installed" for every helper that cannot start (harm 4). DEFER

- **Where:** `README.md:287-290` ("If something sits at the helper's path and cannot
  start ... `fastsecrets _chip` ... answers `no: no helper installed at ...` in that one
  case").
- **Evidence (code only; `_chip` was not run):** `src/chip_macos.rs:353-359`: `probe`
  answers `NotInstalled` only when the path is not a regular file (a folder, a link to
  nothing); a regular file that cannot start goes to `Running::start` and fails.
  `src/hidden.rs:494-506`: a failure is exit 1 with the reason; off a Mac any existing
  path is `CannotStart` (`:489-492`). `src/key.rs:518-525` turns "not installed, but
  something is there" into a stop for `key new`, which matches the README's first half.
- **New or old:** new in 1.0 (no `_chip` in 0.6.0's README).
- **Smallest fix:** say "a folder or a link to nothing at the helper's path" for the
  `_chip` half; a file that will not start makes `_chip` exit 1. Neighbors:
  `scripts/package.sh` and `scripts/check-package.sh` use `_chip` (not read this round).
- **Found by:** agy (4).

### 8. `fastsecrets-set:101` calls `perl`, every other call uses `_perl` (harm 5). DEFER

- **Where:** `fastsecrets-set:101`; `_perl` at `_fastsecrets-lib:379`.
- **Evidence (run, `b.out` B2):** a value `caf\xE9` piped with a trailing newline, with
  `PERL_UNICODE=SDA` or `PERL5OPT=-CSDA` in the caller's environment: exit 0, and `get`
  returns the same 4 bytes as the control. A UTF-8 value: unchanged. `PERL5LIB` set to a
  folder that does not exist: unchanged. A `PERL5OPT` that makes perl fail: exit 2 with
  perl's own error, nothing stored. So no altered value and no silent failure was found.
  That last error was not from line 101 (which hides its error): some other perl program
  read the caller's `PERL5OPT`, most likely one started by its own first line; I did not
  locate it. Line 101 is the only bare `perl` command line in `libexec/fastsecrets/`
  (`f.out`). agy's exact case (perl fails quietly, the newline stays, a one-line value is
  refused as multi-line) was not isolated.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-set:100`).
- **Smallest fix:** `_perl -0pi -e ...` on that line. Neighbors: none for this line; the
  unlocated perl program above is a separate, safe-failing loose end.
- **Found by:** agy (3). Its "can mangle bytes" did not happen in the cases run.

## 3. Plausible, unverified

- **A clean filter in a prepared repository's own `.gitattributes`** (agy 1, case B): init
  would commit `format` and the list as the filter rewrote them. Not run; Confirmed 2's
  fix refuses the folder first. A run with a filter in the prepared file settles it.
- **`concurrency: queue: max` in `.github/workflows/release.yml`** and **Homebrew keeping
  the chip helper's ad hoc signature** (agy, could not verify; both carried from round 4).
  Pushing `v1.0.0-rc.1` settles the first, a real `brew install` the second.
- **Secure Enclave helper peer checks at run time** (Astra, could not verify): a
  two-account run against the packaged helper settles it. Nobody has run it.
- **`tests/bash/test-sync.sh` from a git checkout:** my one failure follows from the
  pinned tree having no `.git`; one run of that file in the integration worktree settles
  it (the coordinator's full suite is said to have passed).

## 4. Rejected

- agy 2's second half (a later or more specific rule, a nested `.gitattributes`,
  `.git/info/attributes` win over `* -text`): known. A pulled attribute file is deferred
  after round 4; `.git/info/attributes` is the person's own local file (run: init and
  writes work, clones are fine).
- agy 3, "Perl can fail or mangle bytes": not seen in five runs; kept as Confirmed 8,
  cosmetic.
- Nothing of Astra 1 is rejected: it is Confirmed 1, and its fix can be smaller than the
  index check Astra asks for.
- Astra 2 as high: kept as Confirmed 3 at harm 3 (no store data is touched).
- Astra's idea to push the validated commit with a plain fast-forward push and retry: not
  a finding; see Ideas.

## Disagreements between the reviewers, decided

- **Prepared repository:** both report it, both medium. agy offers "content equals init's,
  or `check-attr`"; Astra offers `check-attr` and a refusal. Decided: the content test,
  the smallest change that restores 9211a36's refusal and keeps the rerun working.
- **What the worst item is:** Astra's is the staged file (high); agy never looked at the
  index. Astra is right that it is the most harmful; it is also old and narrow.
- **Is `* -text` enough:** agy says add `-filter`; Astra is silent. agy is right in fact,
  low in harm.
- **Ordinary paths after the fix:** neither ran anything; neither claims a break. The runs
  show none.

## What both missed

- Nothing new of substance. Two notes:
  - The prepared-repository regression has a second form with no autocrlf anywhere: a
    prepared `* text eol=crlf` file makes every plain clone unreadable (`a-*.out`).
  - Astra 1's fix does not need an index check: the path-limited commit alone keeps the
    staged file out (shown in plain git).

## 5. Ideas worth taking

- **Path-limit init's first commit** (Confirmed 1). Tradeoff: a file the person staged
  stays staged and uncommitted, silently; the stricter refusal tells them.
- **Refuse a foreign `.gitattributes` again** (Confirmed 2). Tradeoff: a person who wants
  their own attribute rules must add them after init, below `* -text`.
- **`* -text -filter`** (agy). Tradeoff: five places pin the text; it only helps a person
  with a global filter.
- **`git config core.autocrlf false` in the store's own config at init** (agy). Tradeoff:
  it does not travel with a clone, so it helps only the machine that ran init, which
  already has LF files.
- **A `check-attr` line in `verify`** (agy): warn when `text` is set, or `filter`/`eol`
  specified, on `format`, a list or a store file. Tradeoff: one more git call per verify;
  it would name Confirmed 2 and round 4's deferred attribute items before a write fails.
- **Push the validated commit fast-forward only and retry from the new head** (Astra):
  removes the need to re-prove each rule after a rebase (Confirmed 4 and its kin).
  Tradeoff: a retry whenever any other scope changed; a rewrite of the publish step in
  both bash and Rust. After 1.0.
- **A liveness lock per scratch folder** (Astra): Confirmed 3. Tradeoff: one more open
  file per command that makes scratch.

## 6. Run facts

- Models: agy on Gemini 4 Neon at medium (rc 0, 10189 bytes); Codex on gpt-6.2-astra at
  medium (rc 0, 5884 bytes), as the coordinator read them from the logs. Run folder
  `<council runs>/20261209-112205-56833` (not opened, not
  modified). Judge: Fable 5.2. Git here: 2.54.0 (Apple Git-157).
- Binary: `the integration worktree's target/debug/fastsecrets`
  answers `fastsecrets 1.0.0-rc.1`; its file time (Dec 9 11:21) is after 82f58b3's commit
  time (11:03). I did not verify what it was built from. Bash helpers: the pinned tree's.
- Verified by running: the ordinary-path matrix in three autocrlf modes (`a-*.out`);
  Confirmed 1 (new and 9211a36 init, the control, the plain-git fix), 2 (new against
  9211a36 init, the CR LF clone, the `eol=crlf` forms), 3 (with its control), 4 (with the
  repair and its control), 5 (with agy's rule), 8; the pinned tests
  `test-line-ends.sh` (57 passed), `test-write-safety.sh` (215), `test-core.sh` (184),
  `test-verify.sh` (152), `test-sync.sh` (87 passed, 1 failed, see section 0); the pinned
  tree against the commit (381 files, 0 differ, before and after).
- Also run: both init fixes in a copy of the helpers (`f.out`); the repro binary holds the
  string "or core.autocrlf?" (2 matches), so the Rust half of the diff is in it.
- Decided from code or text only: Confirmed 6 and 7, the fixes for Confirmed 3, 4, 6, 7
  and 8, all 0.6.0 comparisons, all neighbor lists.
- Could not check: the live release workflow, crates.io, tag rules, Homebrew, the chip
  helper in any running form, the cargo tests, `login set`, `recovery init`, `export`,
  what the repro binary was built from.
