# Council round 4: consolidation (fastsecrets 1.0.0-rc.1, tree 9211a36, after fix round 2)

Judge: Fable 5.2. Reviews: agy (Gemini 4 Neon, medium) and Codex (gpt-6.2-astra, medium).
Paths are relative to
the pinned tree unless absolute.
Repro scripts and their outputs:
repro/ (`common.sh`;
`case.sh` with `ordinary.out`, `rmlast.out`, `hook.out`, `hookrust.out`, `eol.out`,
`undo.out`; `gitonly.sh`/`gitonly.out`; `case2.sh` with `crlfread.out`, `undo2.out`;
`case3.sh` with `crlflist.out`; `case4.sh` with `crlflist2.out`; `sweep.out`;
`run_tests.out`; `orient.sh`, `orient2.sh`; the runners `runall.sh`, `run2.sh`, `run3.sh`,
`run4.sh`).

## 0. Losses, failures, guard notes and limits (read first)

- **Fix round 2 made a regression (Confirmed 2).** On a machine whose git has
  `core.autocrlf=true`, a recipients list that git has written out has CR LF line ends.
  The new byte check then refuses every write that changes that list, on every try:
  taking a machine off and running `edit --reencrypt`, the first `set` after a recovery
  key is recorded, and `rekey` adding the recovery key. With round 3's scripts the same
  commands pushed. It refuses and says so, nothing is lost, so it is safe-failing, but it
  is one of the cases the reviewers' brief names as "a write it should allow"
  (`core.autocrlf` set on a Mac), and neither reviewer found it.
- **A second, older failure on the same machines that no round had (Confirmed 1).** After
  a clone with `core.autocrlf=true` every command refuses with "format is not one this
  version reads" (git writes the `format` file as `1\r\n`), and where the `format` file
  predates the setting, 19 of 30 small writes from another machine left the scope
  unreadable there ("not an age file") while each write said "pushed". New in 1.0, not
  made by fix round 2. Safe-failing.
- **One fix closes both:** the plan's own decision D11 (`.gitattributes` with `* -text`
  written by init), which was never built. Shown by run.
- **Fix round 2's byte check does not hold against a commit hook (Confirmed 3).** Its
  comment says "git stores the bytes checked above, or nothing is committed"; a local
  pre-commit hook that restages the file makes the write say "pushed" for a blob nobody
  can open (run, bash and Rust). Both reviewers found it. Not safe-failing, but it needs a
  hook on the person's own machine.
- **Three of my repro steps were wrong or settled nothing; none is used as evidence.**
  `hook.out` part H1b (I had checked the corrupt blob out before the step);
  `crlfread.out` part R2 (only one of the 20 scopes it meant to make was there; I did not
  find out why); `undo.out` (the first try never reached the undo; `undo2.out` counts).
- **Wrapper and guard notes.** Every non-git command ran as one
  `SB_TASK=w8bjudge4 .../sb /bin/bash <script under r4/repro>` call; no `cd`, `export`,
  redirect or pipe ran outside `sb`. Inside those scripts git also ran under `sb` (so with
  `sb`'s HOME, or the sandbox HOME): throwaway repositories in the sandboxes, and
  read-only commands against the integration worktree (`log -1`, `grep`, `show`,
  `cat-file -e`, `ls-tree`, `rev-parse` on `v0.6.0` and `9211a36`; `hash-object` without
  `-w` on the pinned tree's files). I used the Read tool for the briefs, the reviews, round
  3's consolidation, `sb`, the diff and four source files, and the Write tool for this
  report and the scripts. No stash, no cargo, no network, no disk image, no helper
  started, no `FASTSECRETS_TEST_SYSTEM`. Nothing outside `r4/` was written; the pinned
  tree had no file newer than my first script after the test run; `r4/repro/tmp/` was
  empty after each batch; after the last batch `pgrep` found no fastsecrets process.
- **Rounds 1 and 2's consolidations were searched, not read in full** (grep for each
  claim's topic). Round 3's was read in full.
- **The helper that stays running: nothing was run, by anyone, for the fourth round.** agy
  read it and lists it as sound (peer uid checks, 0700 `run` folder, umask on bind,
  `may_start`, the `off` race guard). Astra read the peer check only. I read only
  `budget` in `src/chipserve.rs:74-90` this round. Round 3's section 7 list of what nobody
  checked still stands in full.
- **Not run:** cargo tests (the coordinator's full suite built the binary), the full bash
  suite, `login set`, `recovery init`, anything on a chip, anything on GitHub. The Rust
  half of the fix was exercised through `rekey` in my repros, not by its new test.
- **Binary:** `the integration worktree's target/debug/fastsecrets`
  answers `fastsecrets 1.0.0-rc.1`; its file time (Dec 9 10:19) is after 9211a36's commit
  time (10:05). I did not verify what it was built from. In the "old scripts" runs only
  the bash helpers are round 3's; the binary (and so the Rust check) is the new one.

## 1. Verdict

No blocker under the rule given: nothing found leaks a secret, and nothing loses a scope
or reports a removal done that was not, on a path an ordinary setup or the pusher
adversary can reach. By that rule the tree is fit to be the 1.0.0 release candidate as it
stands. Fix round 2 is not clean: it left ordinary paths alone on a default git (set, set
in a new scope, rm, edit --reencrypt, rekey, with a remote and without, a 60 KB write with
`core.autocrlf=true`; `tests/bash/test-write-safety.sh` 215 passed), but it broke list
changes on `core.autocrlf=true` machines (Confirmed 2).

One owner decision before the plain tag: Confirmed 1 and 2 together make 1.0 unusable, in
a loud and loss-free way, on any machine with `core.autocrlf=true`, and one small change
to init (D11) closes both. It is cheapest before stores exist without the attribute file.

| # | Problem | Harm | New in 1.0? | Made by fix round 2? | Blocker or defer |
|---|---|---|---|---|---|
| 1 | `core.autocrlf=true`: every command refuses after a clone; small scopes unreadable after a pull | 3 | yes | no | defer (safe-failing) |
| 2 | `core.autocrlf=true`: the new byte check refuses every write that changes a CR LF list | 3 | yes | **yes** | defer (safe-failing) |
| 3 | A local pre-commit hook restages the file after the byte check: "pushed", blob opens nowhere | 2 when it happens | no (0.6.0 too) | no, but the fix's comment claims it | defer (needs the person's own hook; not safe-failing) |
| 4 | `text eol=crlf` on `.age` files: blob intact, every checkout of it unreadable | 3 | no | no (the fix does not cover it) | defer (safe-failing) |
| 5 | Rust `undo` ignores a failed `git reset`: "nothing changed anywhere" with the commit kept | 3 | yes | no | defer (a false report; nothing lost) |
| 6 | `rm` of an env scope's only secret is refused | 3, low | no | no | defer (safe-failing) |
| 7 | `install.sh` `put`: a folder at a helper's name swallows the file, exit 0 | 5 | no | no | defer |

## 2. Confirmed problems, most serious first

Harm classes: 1 secret leaked or pushed; 2 scope lost, or still readable by a removed
machine while reported done; 3 wrong answer, hang or crash on hostile input; 4 docs
contradict code; 5 cosmetic.

### 1. A machine with `core.autocrlf=true`: git rewrites the `format` file, the lists and small store files on checkout (harm 3). DEFER, safe-failing

- **Where:** nothing writes a `.gitattributes`: `libexec/fastsecrets/fastsecrets-init:127`
  writes `format`, `:164-176` writes `.gitignore`, `:195` commits `.gitignore`, the list
  and `format` only. Readers: `src/store.rs:263-333` (the `format` file, exact bytes),
  `src/pq/mod.rs:23,70` (the literal `age-encryption.org/v1\n` prefix, per Astra; not
  opened by me). `docs/pqc/plan-v4.md:1368`: "D11 | New stores get a `.gitattributes`
  with `* -text` | Line endings on Windows". No doc mentions `autocrlf` (README, DESIGN,
  CHANGELOG, RELEASE-CHECKLIST searched).
- **Evidence (run):**
  - `crlflist.out` (four runs, no attribute file) and `crlflist2.out`: a clone made with
    `core.autocrlf=true` has `format` as `1 \r \n` (`od -c`) and 4 CR bytes in
    `recipients/all.txt`; `get ALPHA` exit 1; `set`, `edit --reencrypt` and `rekey` exit 1
    with "fastsecrets: .../format is not one this version reads (a newer fastsecrets made
    it, or it is damaged)". The same with round 3's scripts.
  - `crlfread.out` R1: the reading machine got `core.autocrlf=true` after its clone (its
    `format` file intact). 30 small writes to scope `all` from the other machine, each
    "pushed": after 19 of them the reader's working file differed from the pushed blob and
    its key could not open it ("not an age file"); its `git status` stayed clean;
    `get ALPHA` exit 1. The file as made: 3322 bytes, header 3242, payload 80.
  - Why (`sweep.out`, synthetic age-shaped files, 300 each, checked out with
    `core.autocrlf=true`): git decides text or binary from the whole file. With a header
    of about 1650 bytes (one post-quantum recipient) a 52 byte random payload was changed
    in 208 of 300, a 100 byte one in 113, a 200 byte one in 4, a 400 byte one in 0. With
    about 3300 bytes (two recipients): 203, 131, 45, 0. With about 200 bytes (0.6.0's
    X25519 header size): 7, 0, 0, 0.
  - Repair (`crlflist2.out`): `core.autocrlf` off and a fresh checkout: `format` is
    `1 \n` again and `get` exits 0.
  - The fix (`crlflist.out`, last two runs): with a committed `.gitattributes` holding
    `* -text`, a clone made with `core.autocrlf=true` has 0 CR bytes in its list, `get`
    exit 0, `set` "pushed", hand removal of a machine plus `edit --reencrypt` "pushed" and
    the removed key no longer opens origin's file, `rekey` adds the recovery key to both
    lists and pushes. With `*.age -text` (`crlfread.out` R4): 0 of 30 differ.
- **Who is hit:** any Mac or Linux machine whose git config has `core.autocrlf=true`
  (`input` does not convert on checkout). Git's default is unset.
- **Safe-failing:** yes. Every command refuses and says so (the line blames a newer
  version or damage, which is wrong); the blobs in git are intact; nothing leaks.
- **New or old:** new in 1.0. 0.6.0 has no `format` file (searched `v0.6.0`), and at its
  header size the sweep changed 7 of 300 of the smallest files and none of the others. No
  0.6.0 binary was run.
- **Fix round 2:** not the cause (same result with round 3's scripts).
- **Smallest fix:** build D11. In `fastsecrets-init`, next to the `.gitignore` block
  (`:164-176`), write `.gitattributes` with `* -text` when there is none, and add it to the
  `git add` at `:195`. It applies at clone time on every machine (shown by the run). Do
  not "fix" this by accepting `1\r\n` in the reader: the store files and Confirmed 2 stay.
- **Neighbors that must agree:**
  - `fastsecrets-init:182-193`: the "already set up" branch commits a missing `format`
    file; decide whether it also adds a missing `.gitattributes` (stores made by rc.1).
  - A prepared repository that already has a `.gitattributes`: leave it, as `.gitignore`
    is left (`[ ! -f "$gi" ]`). Do not write through a link (the deferred `.gitignore`
    dangling-link item has the same shape; do not copy the hole).
  - `tests/bash/lib.sh` `mk_store` builds its store by hand without the file, so the bash
    tests keep their setup. Tests that pin what init commits or expect a clean status
    after init: I did not read them (`tests/bash/test-core.sh`, `test-sync.sh`,
    `test-verify.sh`, the Rust init tests); check them before merging.
  - The two attribute cases fix round 2 added (`tests/bash/test-write-safety.sh` "git
    stores the bytes", `tests/rekey.rs`
    `a_list_git_changes_as_it_stages_it_is_not_committed`) write their own attribute file
    and should still hold: a later `*.age text` line wins over `* -text`. Not run with D11.
  - Docs: README's store layout and CHANGELOG, one line each.
  - It does not close Confirmed 4 (a pusher can change the file).
- **Found by:** the judge. agy's finding 2 pointed at `core.autocrlf` but named a failure
  that does not happen (see Rejected); neither reviewer saw the checkout side.

### 2. On a `core.autocrlf=true` machine the new byte check refuses every write that changes a recipients list checked out with CR LF (harm 3). Made by fix round 2. DEFER, safe-failing

- **Where:** `libexec/fastsecrets/fastsecrets-edit:596-600` (the loop covers
  `recipients/$scope.txt` when it is in `paths`); `src/recovery.rs:834-841` (every path).
  The index blob has LF (git normalizes on the way in), the working list has CR LF, so
  the comparison always differs.
- **Evidence (run, `crlflist2.out`):** a normal clone, then `core.autocrlf=true`, then
  git writes the lists again (as a pull that changes them does): `format` is `1 \n`, 4 CR
  bytes in `all.txt`, `get` exit 0, a plain `set` "pushed".
  - Taking the other machine off `all.txt` by hand, then `edit --reencrypt all`. New
    scripts: exit 1, "git changed the bytes of recipients/all.txt as it staged it (a
    .gitattributes rule?); nothing was committed", undone; origin unchanged; **the removed
    machine's key still opens origin's file**. Round 3's scripts: "pushed", exit 0, the
    removed key no longer opens it.
  - With a recovery key recorded: `set SA --scope all`. New scripts: exit 1, same line.
    Round 3's scripts: "pushed".
  - `rekey` (Rust `publish`, the new binary in both runs): "git changed the bytes of
    recipients/aa.txt ... nothing was committed", scope aa failed; with the new scripts
    scope all fails too.
- **Harm, decided:** it refuses, says so, undoes the run and loses nothing: safe-failing.
  The retry never passes, and the message names a `.gitattributes` rule that does not
  exist. The cost is real for the removal case: on such a machine a person can no longer
  take a machine off a scope, and is told so.
- **How reachable:** only with `core.autocrlf=true`, on a machine whose `format` file is
  intact (it made the store, or set the option after cloning) and whose list was written
  by git since (a pull that changed it). Default git: not reachable (`ordinary.out`).
- **New or old:** new in 1.0, **introduced by fix round 2** (round 3 asked for the
  comparison on `store/` paths only; the fix compares every path, and its new
  `tests/rekey.rs` case pins a CR LF list being refused under a `text` rule).
- **Smallest fix:** the same D11 change as Confirmed 1: with `* -text` the list is checked
  out with LF and the write pushes (`crlflist.out`, "fix" runs: hand removal pushed and
  the removed key no longer opens the file; `rekey` pushed). Also say "or core.autocrlf"
  in the two messages (`fastsecrets-edit:598`, `src/recovery.rs:840`).
- **The other way, if D11 is not built:** compare only `store/` paths (bash: the store
  path alone; Rust: paths that start with `store/`), as round 3 specified. Neighbors then:
  the new `tests/rekey.rs` case (it expects the list refusal and would have to go or
  change) and the comments at `fastsecrets-edit:593` and `src/recovery.rs:831`. Do one or
  the other, not both by halves.
- **Found by:** the judge (prompted by the brief's own question; the advisor asked for the
  run). Neither reviewer.

### 3. A local pre-commit hook that restages a path after the byte check: the commit holds other bytes and the write says "pushed" (harm 2 when it happens). DEFER

- **Where:** `fastsecrets-edit:596-600` (the check), `:617` (commit), `:648` (push);
  `src/recovery.rs:834-841`, `:842`, `:856`. Nothing reads `HEAD:<path>` after the commit.
- **Evidence (run):** `hook.out` H1: a `pre-commit` hook in the store's `.git/hooks`
  appends one byte to the staged store file, `git add`s it and puts the working file back.
  `set HK --scope mac`: exit 0, "pushed"; origin's blob differs from the working file;
  this machine's key on the pushed blob: exit 5, "the payload does not check out"; the
  working file still opens. `hookrust.out` H2: the same kind of hook on
  `recipients/aa.txt` during `rekey`: "added the recovery key to the recipients list of aa
  (pushed)", exit 0, and origin's list has 3 lines where the working list has 4.
- **How likely:** hooks do not travel with a pull, so the pusher adversary cannot do this.
  It takes a hook in this checkout (or `core.hooksPath`, or a hook template) that rewrites
  ciphertext, stages it and exits 0. I know of no common hook that does that to a binary
  file. One thing raises the odds a little: the script's own comment at
  `fastsecrets-edit:621-622` says the store can also be a working checkout of the scripts,
  where a developer's restaging hook is more likely.
- **Not safe-failing** when it happens: exit 0, "pushed", unreadable blob at the remote.
  The previous version is in history and the writer's working copy is good.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-edit:386-403`, no check at all).
- **Fix round 2:** did not make it. It is a case the fix claims and misses: the comments
  at `fastsecrets-edit:593` and `src/recovery.rs:831` promise more than the check gives.
- **Smallest fix:** keep the check before the commit (it stops an attribute failure before
  any hook runs). Add a second one right after `git commit` succeeds:
  - bash, after `:619`: compare `git cat-file blob "HEAD:store/$scope.$kind.age"` with
    `"$tmp.new"` (the bytes that passed the round trip, never the working file: the hook
    may have changed that too); when `recipients/$scope.txt` is in `paths`, compare
    `HEAD:recipients/$scope.txt` with `"$list"`, by content after line-end normalizing or
    not at all, so it does not repeat Confirmed 2. On a difference: `_say` and
    `_undo committed; exit 1`.
  - Rust `publish`: read each path's bytes right after `write()` succeeds, and after
    `git.loud(&commit)` compare `cat-file blob HEAD:<p>` with them; on a difference
    `undo(who, git, msg, paths, true, before, restore)` and return an error.
- **Neighbors:** `_undo committed` finds this run's commit by its subject (`:438`): the
  new check must run before the pull, while that commit is HEAD. The seal path is in
  `paths` after `:612` and has no verified copy: skip it (the known deferred seal item).
  Tests: one case each in `tests/bash/test-write-safety.sh` and `tests/rekey.rs`; none
  pins the old behavior.
- **Found by:** both (agy 1, medium; Astra 1, high). Decided: defer.

### 4. `*.age text eol=crlf` (or a smudge filter): the staged blob passes the byte check, and every checkout of it is unreadable (harm 3). DEFER, safe-failing

- **Where:** `fastsecrets-edit:596-600` compares the index blob with the working file,
  equal when the ciphertext holds no CR LF pair; git converts LF to CR LF when it writes
  the path on any machine with the attribute.
- **Evidence (run, `eol.out`):** the server pushes `.gitattributes` with
  `*.age text eol=crlf`. `set E1 --scope all` here: "pushed", exit 0, three git warnings
  ("LF will be replaced by CRLF the next time Git touches it"); origin's blob equals the
  writer's file and the server's key opens it. The server pulls: its working file is 3418
  bytes against the blob's 3409; `get ALPHA` exit 1; `set` exit 1 ("not an age file");
  `git status` clean. The writer still reads its own copy until git writes the path again
  (after a checkout of the path it differs too). Repair run: attribute removed, path
  checked out again, `get` exit 0.
- **Severity, decided:** Astra says high, agy low. Low. The blob in git is intact, every
  reader refuses and says so, and it takes a pusher, who can already make a scope
  unreadable by pushing other bytes over it.
- **New or old:** in 0.6.0 (no check of any kind there). Not made by fix round 2; the fix
  never claimed the checkout side, and its new test covers only the other direction.
- **Smallest fix (after 1.0.0):** before the write, ask git for the attributes of the
  path (`git check-attr text eol filter ident working-tree-encoding -- "store/$scope.$kind.age"`)
  and refuse unless `text` is unset or unspecified and the others are unspecified.
  Neighbors: the Rust `publish`, the D11 file (`* -text` must pass the rule), both
  fix-round-2 attribute tests (they would fail earlier, with another message).
- **Found by:** both (Astra 2, agy 3).

### 5. The Rust `undo` ignores a failed `git reset`: "the change was undone on this machine; nothing changed anywhere" while the commit stays (harm 3). DEFER

- **Where:** `src/recovery.rs:888` (`reset --mixed HEAD~1`), `:892` (path reset), `:897`
  (checkout): all three results are dropped; `all_back` (`:894-903`) follows only the
  `restore` callback. The bash twin checks its reset (`fastsecrets-edit:447-457`).
- **Evidence (run, `undo2.out`):** the remote refuses the push and an `index.lock` sits in
  `.git` after the commit (put there by a post-commit hook in the repro; in life, another
  git process at that instant). `rekey`: "the change was undone on this machine; nothing
  changed anywhere", "could not publish it"; HEAD is still "fastsecrets rekey: add the
  recovery key to aa", the checkout is "ahead 1". The next ordinary `set` pushed that
  commit: origin's list for `aa` then holds the recovery line.
- **Harm, decided:** Astra says high. Lower. What stays, and is later pushed, is a whole,
  valid commit of the change the person asked for; the report is false, nothing is lost
  or leaked. The worst reading I can build: `recovery init` says nothing changed, the
  person throws the new recovery key file away, and a later write publishes a
  `recovery.pub` nobody holds the key for. Not run; the scopes stay readable by their
  machines.
- **New or old:** new in 1.0 (0.6.0 has no `src/recovery.rs`). Not made by fix round 2;
  the round added two more calls of `undo` with `committed = false`, where only the path
  reset can fail (the files are put back, the index keeps the staged entries).
- **Smallest fix:** in `undo`: when `reset --mixed HEAD~1` fails, print the two
  "COMMITTED LOCALLY BUT NOT PUSHED ... look at it" lines and return, as bash does; set
  `all_back = false` when the path reset or the checkout fails.
- **Neighbors:** callers `src/rekey.rs:254` and `src/recovery.rs:779,936` read only the
  returned line; `tests/rekey.rs` and `tests/recovery.rs` pin "nothing changed anywhere"
  on undo paths where git works, which do not change. Keep the wording equal to bash's.
- **Found by:** Astra (3).

### 6. `rm` of the only secret in an env scope is refused (harm 3, low). DEFER, safe-failing

- **Where:** `fastsecrets-edit:374-376`; `_fastsecrets-apply:107-114` drops the line.
- **Evidence (run, `rmlast.out`):** `rm GAMMA --scope mac` (the scope's only name): exit 1,
  "fastsecrets edit: refusing to write a store with 0 secrets"; the secret is still there;
  nothing staged. It refuses before any git step, so the new checks play no part.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-edit:329`, same line). Not made by fix
  round 2. No test and no doc pins it either way (searched tests, README, DESIGN,
  CHANGELOG for "0 secrets").
- **Smallest fix:** not for 1.0.0. Allowing zero entries for `rm` means every reader of an
  env file must accept a header-only one: `get`, `run`, `list`, `export`, `verify`, the
  fast index, and `edit --reencrypt` (so `rekey`), which runs the same guard. For now a
  clearer line is enough (say that the last secret of a scope cannot be removed this way).
- **Found by:** Astra (4). agy read the same line and called it sound.

### 7. `install.sh` `put`: a folder already at a helper's file name takes the file inside it and the install says it worked (harm 5). DEFER

- **Where:** `install.sh:181-184` (`mv -f "$2.new.$$" "$2"`), used at `:191`, `:193`,
  `:202`, `:219`; the last check (`:248`) looks at `VERSION` and the binary only.
- **Evidence:** `gitonly.out`: the same three commands with a folder at the target: `mv`
  exit 0, the file ends up inside the folder. Nothing in fastsecrets makes such a folder.
  That command then fails when used. The installer itself was not run.
- **New or old:** in 0.6.0 (`v0.6.0 install.sh:103`, same line).
- **Smallest fix:** in `put`, before the `cp`:
  `[ ! -d "$2" ] || die "$2 is a folder; move it away and run the install again"`.
  Neighbors: `tests/install-local.sh`; `fastsecrets-update` if it runs `install.sh`.
- **Found by:** Astra (5). Severity lowered from medium.

## 3. Plausible, unverified

- **`concurrency: queue: max` in `.github/workflows/release.yml:298-301`** (agy, could not
  verify). Round 2 recorded it as settled by the coordinator against GitHub's
  workflow-syntax page; nobody has run it. If GitHub rejected the key the workflow would
  not start, so nothing wrong could be published. Pushing `v1.0.0-rc.1` settles it.
- **Homebrew keeping the chip helper's ad hoc signature** (agy): a manual step in
  `RELEASE-CHECKLIST.md:280-286`; a real `brew install` settles it.
- **Confirmed 5's worst case** (a thrown-away recovery key after a false "nothing
  changed"): settle by running `recovery init` with the same two hooks.
- **Real 0.6.0 store files under `core.autocrlf=true`:** the sweep used synthetic files of
  that header size; no 0.6.0 binary was run.

## 4. Rejected

- agy 2, "`core.autocrlf` on a Mac fails writes once a scope has 6 or more recipients
  (git's 8,000 byte window)": wrong mechanism and wrong side. Git's line-end conversion
  looks at the whole file: a 9,000 byte header followed by binary bytes is stored
  unchanged (`gitonly.out`, a.age), a 60 KB write with `autocrlf=true` pushed and its blob
  equals the file (`ordinary.out`), 30 small writes on an `autocrlf=true` writer: none
  refused (`crlfread.out` R3). The real failures are Confirmed 1 and 2. A rare store-file
  refusal does exist at any header size (a payload with a CR LF pair, no NUL, no lone CR);
  the next try re-encrypts and passes.
- Astra 1 and 2 as high, Astra 3 as high, Astra 5 as medium: kept as Confirmed 3, 4, 5, 7
  at the ranks above.
- Astra, "could not establish that these bytes belong to 9211a36": settled. All 380
  tracked files of 9211a36 hash to the blobs of that commit (`orient.sh`).
- agy 3's second-pull variant as its own item: the same failure as Confirmed 4.
- The docs hunk of the fix (README, DESIGN: "a quarter of what is left, at most 250 ms",
  "about three quarters"): no finding. It matches `budget` in `src/chipserve.rs:74-90`
  (`BUDGET` 250 ms, `l / 4`, and the function's own comment). The 10 ms floor
  (`BUDGET_MIN`) is not in the docs and contradicts nothing.

## Disagreements between the reviewers, decided

- **The hook gap:** agy medium, Astra high. Real, exit 0 and "pushed", but only with the
  person's own hook: defer.
- **Checkout-side conversion:** Astra high, agy low ("acceptable as fail-safe"). agy is
  right on severity; Astra is right that the new test covers only the other direction.
- **`rm` leaving a scope empty:** agy read `:375` as intended and sound; Astra reports it.
  It is refused as Astra says, as in 0.6.0.
- **`core.autocrlf`:** agy reports a write-side failure that does not happen; Astra does
  not mention it. The failures are Confirmed 1 and 2.
- **Is the fix diff clean?** agy lists its ordinary paths as sound; Astra names no
  regression. Both missed Confirmed 2.

## What both missed

- Confirmed 1 and Confirmed 2, the only finding that fix round 2 itself made.
- The hook gap also covers the Rust `publish` in practice (`hookrust.out`), where the
  report line names a recovery key the pushed list does not hold.
- A check after the commit must compare with the verified scratch copy, not the working
  file (the hook can change both).

## 5. Ideas worth taking

- **Build D11 (`* -text` from init)**: Confirmed 1 and 2. Tradeoff: one more committed
  file; a pusher can still change it.
- **`git -c core.autocrlf=false add`** (agy): tradeoff: it would also stop Confirmed 2's
  refusal by storing the CR LF list as it is, and then lists differ in line ends between
  machines; it does nothing for Confirmed 1, which is on checkout.
- **Check `HEAD:<path>` after the commit, keep the check before it** (agy, Astra):
  Confirmed 3. Tradeoff: one more git process per path.
- **A two-checkout test** (Astra): one clone writes, another reads through the CLI. Run it
  once with `core.autocrlf=true` on the reader. Tradeoff: slower tests; it would have
  caught Confirmed 1, 2 and 4.
- **Build the commit from a tree made with `git hash-object -w --no-filters` and
  `git update-index --cacheinfo`** (Astra's "immutable tree"): closes attributes and
  staging at once. Tradeoff: path-limited commits and the person's staged files need care;
  hooks still run on `git commit`. After 1.0.
- **Pin attributes in `.git/info/attributes`** (round 3): wins over a pulled file, so it
  also closes Confirmed 4. Tradeoff: per machine, and some command each machine runs has
  to write it.

## 6. Run facts

- Models: agy on Gemini 4 Neon at medium (rc 0, 8755 bytes); Codex on gpt-6.2-astra at
  medium (rc 0, 6416 bytes), as the coordinator read them from the logs. Run folder
  `<council runs>/20261209-102006-75056` (not opened, not
  modified). Judge: Fable 5.2. Git here: 2.54.0 (Apple Git-157).
- Verified by running: Confirmed 1 (clone, pull and sweep, plus the fix and the repair),
  2 (new against round 3's scripts, bash and Rust), 3 (bash and Rust), 4, 5, 6; the `mv`
  behavior behind 7; ordinary paths; `tests/bash/test-write-safety.sh` (215 passed, 0
  failed); the pinned tree against the commit (380 files, 0 differ).
- Decided from code or text only: the smallest fixes (none was built or run, except the
  attribute file of Confirmed 1 and 2, committed by hand in a sandbox), the 0.6.0
  comparisons (`git grep`/`git show` on `v0.6.0`, and the sweep), all neighbor lists.
- Could not check: the live release workflow, tag rules, Homebrew, the chip helper in any
  running form, the cargo tests, `login set`, `recovery init`, what the repro binary was
  built from.
