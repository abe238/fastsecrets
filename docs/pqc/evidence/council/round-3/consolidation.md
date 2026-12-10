# Council round 3: consolidation (fastsecrets 1.0.0-rc.1, tree 86abd5d, after fix round 1)

Judge: Fable 5.2. Reviews: agy (Gemini 4 Neon, medium) and Codex (gpt-6.2-astra, medium).
Paths are relative to
the pinned tree unless absolute.
Repro scripts and outputs:
repro/ (`common.sh`,
`r_a.sh`/`r_a.out`, `r_b.sh`/`r_b.out`, `r_c.sh`/`r_c.out`, `r_fixed.sh`/`r_fixed.out`,
`run_tests.sh`/`run_tests.out`).

## 0. Guard breaches, failures and limits (read first)

- **A new blocker was found.** Confirmed 1 below: with a `text` attribute on `*.age`, a
  write says "pushed", exit 0, and the file at the remote does not decrypt. Reproduced.
  It is in 0.6.0 too and was not made by fix round 1. No earlier round of this council had
  it (searched the brief, rounds 1 and 2 for crlf, attribut, normaliz: no hit). The plan
  did see the neighborhood: `docs/pqc/plan-v4.md:1368` decision D11 says "New stores get a
  `.gitattributes` with `* -text`" (for Windows line endings), and nothing in `libexec/` or
  `src/` writes one (`fastsecrets-init:195` adds `.gitignore`, the list and `format`
  only). I found no record of D11 being dropped (README, DESIGN, CHANGELOG, plan-v4).
- **Wrapper breaches by the judge.**
  - In my first three Bash commands the shell builtins `cd`, `export`, `echo` and a variable
    assignment ran outside `sb` (each external program in them went through `sb`).
  - One pipeline ran `grep` and `head` outside `sb`, on the output of
    `git show v0.6.0:libexec/fastsecrets/fastsecrets-edit` (a pipe, no file written).
  - I used the Read tool for the consolidation brief, the reviewers' brief, both reviews and
    round 2's consolidation, and the Write tool for this report and the scripts in
    `r3/repro/`. After that every non-git command was one `sb /bin/bash -c '...'` call.
  - Two later commands had the same faults: a `cd` and variable assignment outside `sb`,
    and one `git show ... > /dev/null` (a plain redirect outside `sb`, to /dev/null).
  - Nothing outside `r3/` was written. No store, key, keychain or repository file was
    touched. The only git commands against the integration worktree were two `git show` and one
    `git grep` on v0.6.0 (reads).
- **Round 1's consolidation was searched, not read in full** (409 lines; I grepped it for
  the topics of this round's claims). "Already known" was decided from the reviewers'
  brief, round 2's consolidation in full, and those searches.
- **Sandboxes.** Six throwaway sandboxes were made under `r3/repro/tmp/` by the pinned
  `tests/bash/lib.sh` (temp HOME, temp store, test keys made there). The folder was empty
  when I last listed it and no repro process was left running.
- **Binary provenance.** Repros used
  `the integration worktree's target/debug/fastsecrets`
  (it answers `1.0.0-rc.1`). I did not verify what it was built from; the coordinator
  states 86abd5d's code. Every bash helper in the repros is the pinned tree's. Everything I
  ran exercises bash; the Rust twin of Confirmed 1 is a code path only.
- **The helper that stays running: nothing was run, by anyone, for the third round.** See
  section 7 for exactly what was read and what was not.
- **Release workflow claims are decided from the workflow text and from one local test
  file.** Tag rules of the live repository cannot be seen from here (no network).
- **Not run:** no cargo build, no cargo tests, no full bash suite. I ran two bash test
  files (the two the fix round touched) and four repro scripts.

## 1. Verdict

Not fit to tag 1.0.0 as it stands: one blocker, Confirmed 1 (a write reports "pushed"
while the remote holds ciphertext nobody can open, when a `text` attribute covers `.age`
files). The fix is three lines in `fastsecrets-edit` plus the same check in the Rust
`publish`. On fix round 1 itself: I read every non-test hunk of `REVIEW-DIFF.patch` and the
list of its test cases, ran its two test files (34 and 183 checks pass; they cover writes
with the recovery key recorded, the ignore rule, the undo and the seal), and ran ordinary
`set`, `rm` and `edit --reencrypt` with a remote. I found no regression, and no reviewer
showed a case the diff claims and misses. I did not run `login set`, a store with no
remote, or rekey. After Confirmed 1 is fixed (and Confirmed 2, one line, in the same batch) the tree
is fit to be the release candidate.

## 2. Confirmed problems, most serious first

Harm classes: 1 secret leaked or pushed; 2 scope lost, or still readable by a removed
machine while reported done; 3 wrong answer, hang or crash on hostile input; 4 docs
contradict code; 5 cosmetic.

### 1. A `text` attribute on `.age` files: git stores different bytes than the write verified, and the write says "pushed" (harm 2). BLOCKER for 1.0.0

- **Where:** `libexec/fastsecrets/fastsecrets-edit:578` (`git add "store/$scope.$kind.age"`),
  `:607` (commit), `:637` (push); the round-trip check at `:394` reads the scratch copy
  before git sees it. Rust twin: `src/recovery.rs:822-826` (`publish`: `git add`, then
  `git commit`, no comparison), called for store files by `src/rekey.rs:254` and
  `src/recovery.rs:921`.
- **Evidence (run, `r_c.out`):** the server pushes a `.gitattributes` holding `*.age text`.
  On this machine `set BIG1 --scope all` with a 60,000 byte value (so the ciphertext holds
  a CR LF pair on the first try) prints "all: 4 secrets", three git warnings ("CRLF will be
  replaced by LF the next time Git touches it"), "pushed", exit 0. Working file 63,305
  bytes; blob at origin 63,304 bytes; `cmp` differs; `_decrypt` on the pushed blob: exit 5,
  "the payload does not check out". `git status` is clean. Every other machine gets a scope
  it cannot open; this machine's working copy is the only good copy, and git will replace
  it with the bad bytes the next time it writes that path (a checkout, a reset, a stash;
  that is git's own warning and my reading, not run). Two lines in `r_c.out` that say
  "unknown option: --scope" are my script's mistake (`get` takes no `--scope`); the
  evidence is the byte counts, the `cmp`, and `_decrypt` exit 5 on the pushed blob.
- **How likely:** it needs a `text` (or filter, ident, working-tree-encoding) attribute
  that covers `store/*.age`. fastsecrets writes no `.gitattributes`; one arrives by a pull
  from anyone who can push to the store (the adversary of rounds 1 and 2), or from the
  person's own global attributes file. `text=auto` and `core.autocrlf` alone do not do it
  when git sees a NUL byte in the first 8,000 bytes (not run). With the attribute, each
  write is hit when its ciphertext holds a CR LF pair: about 3% for a 2 KB file, most
  writes for a 60 KB file (computed from size / 65,536, not measured; the 60 KB case hit
  on the first try).
- **Not safe-failing:** exit 0 and "pushed"; the only sign is a git warning that reads as
  noise. A pusher could push garbage over a scope directly, but then the good version is
  in history; here the newest write never reaches history in a form anyone can open.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-edit:386`, same `git add`, no comparison).
  Not made by fix round 1.
- **Smallest fix (run in the sandbox copy, `r_fixed.out`):** right after
  `paths=("store/$scope.$kind.age")` at `:581`:
  `git -C "$FASTSECRETS_DIR" cat-file blob ":store/$scope.$kind.age" 2>/dev/null | cmp -s - "$enc" || { _say "fastsecrets edit: git did not take store/$scope.$kind.age byte for byte (a text or filter attribute on .age files?); nothing was pushed"; _undo staged; exit 1; }`
  With it: the same attack ends "nothing was pushed", "undone", exit 1, origin's blob
  unchanged, the working copy still opens without BIG1. Ordinary `set` (two scopes), `rm`
  and `edit --reencrypt` behaved as before ("pushed", exit 0).
- **Neighbors that must agree:**
  - `src/recovery.rs` `publish`: after `git.loud(&add)`, for each path under `store/`,
    compare `git cat-file blob :<path>` with the file's bytes; on a difference call the
    existing `undo(...)` and return an error. rekey rewrites every scope in one commit, so
    this twin matters more than edit. Code path only; I did not run rekey with the
    attribute.
  - No other bash helper stages a store file: a search of `libexec/fastsecrets/` for
    `git add` and `git commit` finds `fastsecrets-edit:578-607`, `_seal_publish`
    (`_fastsecrets-lib:312`, seals only) and `fastsecrets-init:186,195` (`format`,
    `.gitignore`, the list). So the two places are `fastsecrets-edit` and Rust `publish`.
  - Plan D11 (`.gitattributes` with `* -text` from init) is a complement, not the fix: a
    pulled `.gitattributes` can change it. If it is added, `fastsecrets-init:195` and its
    tests change; I would not add it in this batch.
  - The lists (`recipients/*.txt`) and seals are LF text: `text` changes nothing in them on
    the way in. No change needed for this defect.
  - `_undo staged` already puts `store/<scope>.<kind>.age` back from `enc.before` and
    unstages the path: no change.
  - Tests: add one case to `tests/bash/test-write-safety.sh` (a pulled `*.age text`, a
    value large enough to hold CR LF, expect exit 1 and origin unchanged) and one to
    `tests/rekey.rs`. No existing test pins the old behavior.
  - "Same as before" on ordinary input: with no such attribute the index blob equals the
    file and the new line is a no-op (one more git process per write).
- **Found by:** Astra (1). agy missed it. Astra's stated cause (text attributes, CR LF) and
  fix are both right.

### 2. The second pull brings `recipients/<scope>.txt` as a link to a FIFO: the write hangs with INT, TERM and HUP ignored and the store lock held (harm 3). Fails the safe-failing test. DEFER (my recommendation: fix it in the batch with 1, one line)

- **Where:** `libexec/fastsecrets/fastsecrets-edit:634` (`cmp -s "$rcpt" "$list"`), after
  the pull at `:613`; `_recovery_kept` (`:502-511`) returns at once when there is no
  `recovery.pub`, so nothing reads the list without following a link; signals are ignored
  from `:524`.
- **Evidence (run, `r_a.out`):** no `recovery.pub`; the server's push lands between this
  machine's two pulls (a pre-commit hook does the push in the repro). After 8 s the writer
  is alive with `cmp -s .../recipients/mac.txt ...` as its child; TERM and INT leave it
  alive; the lock is busy; the checkout is "ahead 1". Opening the FIFO for writing lets it
  finish: "changed on another machine", undone, exit 1. So the only ways out are
  `kill -9` (which leaves the commit unpushed and nothing undone) or feeding the FIFO.
- **Window:** from the first pull to the second. For `set` that is under a second; for
  `edit` it is as long as the editor is open.
- **With a recovery key recorded** the list is read by `_recipients` first, which refuses a
  link: no hang (code path).
- **Astra's second half** (a link to a regular file with the same bytes passes and the
  write says "pushed"): true as code; nothing is lost by it, the link was the pusher's
  own change, and the next write refuses the linked list. The same fix covers it.
- **New or old:** new in 1.0 (0.6.0 has no comparison after the second pull). Not made by
  fix round 1.
- **Blocker or defer:** defer. By the definition given it is not safe-failing: it neither
  refuses nor reports, it hangs, and Ctrl-C does not work. After `kill -9` the checkout is
  one commit ahead of a remote that has moved, with the store file rewritten and nothing
  undone; by the script's own comment (`fastsecrets-edit:397-400`) a later `load` then fails
  its pull until someone repairs the checkout by hand (not run). I still say defer, because
  no value is lost (the commit holds it), nothing leaks, and it is the same class and
  adversary as the accepted `.edit.lock` FIFO. One line fixes it, in a file the batch for
  Confirmed 1 already touches, so the cheap course is to fix it now.
- **Smallest fix (run in the sandbox copy, `r_fixed.out`):** at `:634`
  `{ [ -f "$rcpt" ] && [ ! -L "$rcpt" ] && cmp -s "$rcpt" "$list"; } || {` (the message and
  the `_undo committed` below it stay). With it the same attack ends in under a second:
  "changed on another machine", undone, exit 1, lock free.
- **Neighbors:** the same `cmp -s "$rcpt" "$list"` inside `_undo` at `:474` runs only when
  this run installed the list; a pull that turns that path into a link then conflicts with
  this run's commit and the rebase is aborted first, so I found no way to reach it with a
  link (reasoned from the code, not run). Give it the same guard anyway (a link there means "left as it is"). `:556`
  (`cmp -s "$rcpt" "$tmpd/list.src"`) runs with no pull since `_recipients` read the list at
  `:160`: no change needed. Tests: `tests/bash/test-write-safety.sh` (add the case with a
  hook-timed push; nothing pins the old behavior).
- **Found by:** both (agy 1, Astra 3).

### 3. `store/` (or `recipients/`) pulled as a link to a folder outside the checkout: a write deletes and writes files there before git refuses (harm 3, low). Fails the safe-failing test on one point. DEFER

- **Where:** `libexec/fastsecrets/_fastsecrets-lib:487` (`[ -d store ]` follows a link);
  `fastsecrets-edit:229` (cleanup `rm -f "$enc.new" "$rcpt.new"`), `:532` (the new `-L`
  test looks at the scope file only), `:537`, `:540`, `:559`.
- **Evidence (run, `r_b.out`):** the server replaces `store/` with a link to `../../outside`.
  `set NEWKEY --scope mac` here: `outside/mac.env.age.new` (a file of the person's) is
  deleted; ciphertext is written to `outside/mac.env.age`; git says "pathspec ... is beyond
  a symbolic link"; the write is undone, exit 1, with "nothing changed anywhere" (false for
  the deleted file). When `outside/mac.env.age` already existed and this key opens it, it
  is put back byte for byte (same hash) with its mode changed to 0600.
- **Severity, decided:** agy says medium, Astra says high. From the run it is low: the
  write is refused and undone, nothing is pushed, and the only file lost is one named
  exactly `<scope>.<kind>.age.new` (or `<scope>.txt.new`) in a folder the pusher must name.
- **`recipients/` as a link** (agy's second case, and the Rust writers in
  `src/store.rs:225-240`, `src/hidden.rs:204-214`, `src/recovery.rs:448-454`): code path
  only, not run. A list in the outside folder that reads as valid would have the recovery
  key added to it there.
- **New or old:** in 0.6.0 (`v0.6.0 fastsecrets-edit:209` removes `$enc.new` the same way).
  Fix round 1 added a second removal (`_clear_staging`) on the same path; it did not make
  the hole.
- **Blocker or defer:** defer. By the definition given it is not fully safe-failing: it
  deletes one file outside the store and then says "nothing changed anywhere". I still say
  defer: the write itself is refused and undone, nothing is pushed or leaked, and the file
  lost must carry the exact staging name.
- **Smallest fix:** in `fastsecrets-edit`, right after `_check_store` (about `:157`):
  refuse when `"$FASTSECRETS_DIR/store"` or `"$FASTSECRETS_DIR/recipients"` is a link
  ("nothing was written"). Only the first pull matters: a pull after this run's commit that
  turns `store/` into a link conflicts with the commit (reasoned from the code, not run).
- **Neighbors:** `src/recovery.rs` `read_scopes` (rekey and recovery init write into both
  folders by path) needs the same refusal to close the class; `tests/store_links.rs` and
  `tests/bash/test-write-safety.sh` hold the link cases (check none uses a linked `store/`
  folder on purpose; I did not read them). Do not put the refusal in `_check_store` itself
  without that check: every bash command calls it.
- **Found by:** both (agy 2, Astra 2).

### 4. README and DESIGN say a read gives the same result with the helper on or off; under `--deadline-ms` it can miss a deadline it would meet with the helper off (harm 4). DEFER (one sentence)

- **Where:** `src/chipserve.rs:79-90` (the budget is up to a quarter of what is left; its
  own comment names the limit), `README.md:341-342` ("a read gives the same result with it
  on or off"), `DESIGN.md:411-412` ("a read never fails or returns a different value
  because of the helper").
- **Evidence:** the three texts, read. Not run (no chip).
- **New or old:** new in 1.0. Not made by fix round 1.
- **Smallest fix:** add to both sentences: "except that under `--deadline-ms` a helper that
  does not answer uses up to a quarter of the time left". Neighbor: `tests/docs-check.sh`
  (check it does not pin either sentence).
- **Found by:** Astra (6). Severity lowered from medium.

### 5. `chip-helper off` with another version's helper running: prints the plain "off" line while that helper lives up to 10 s more and its lock file and `run/` stay (harm 5). DEFER

- **Where:** `src/chiphelper.rs:504-508` (`stop_helper` for this version, then
  `remove_other_versions`, then `clean`), `:421-441` (another version's socket is removed;
  its lock file only when the probe takes it), `:687-698` (`remove_dir` failing is
  ignored, `Cleaned::Done`), `:466-480` (no note in that case).
- **Evidence:** code path only; nothing on the helper may be run here. The 10 s is
  `checkMs = 10_000` at `chip-helper/main.swift:321`. `README.md:344-345` says `off`
  removes the `run/` folder; in this case it does not until a second `off`.
- **New or old:** new in 1.0. Round 2 had this as Plausible.
- **Smallest fix:** `remove_other_versions` returns whether a lock was held; `off` adds the
  existing "run fastsecrets chip-helper off again later" sentence. Neighbors:
  `tests/chip_served.rs`, the README line.
- **Found by:** agy (3).

### 6. Two installs into one prefix at the same time can leave the binary pointing at a version whose helper folder the other install removed (harm 3, low). DEFER

- **Where:** `install.sh:197-202` (helpers copied), `:219` (the switch), `:235-242` (old
  folders removed), `:246-250` (the last check).
- **Evidence:** code path, not run. The script names the case itself and ends with exit 1
  and "another install or update ran in this prefix at the same time; run the install
  again"; a second run repairs it. Until then the bash commands of the installed version
  fail (no helper folder); `get` and `run` are in the binary.
- **Safe-failing:** yes. It reports, loses no data, leaks nothing.
- **New or old:** new in 1.0 (0.6.0's `install.sh` has no version folders and removes
  none).
- **Smallest fix:** none for 1.0.0. A lock from the first helper copy through the last
  check would close it; neighbors `tests/install-local.sh` and `fastsecrets-update`.
- **Found by:** Astra (5). Severity lowered from medium.

## 3. Plausible, unverified

- **agy 4, `takeLock` opens the lock path without checking it is a regular file**
  (`chip-helper/main.swift:492-498`). The missing check is real (the descriptor 3 branch at
  `:484` and `src/chipserve_macos.rs:80-91` both check). Whether `flock` succeeds on a FIFO
  on macOS was not run, the path is used only when the helper is started without
  descriptor 3 (tests), and only the same user can put a FIFO in the 0700 `run/` folder.
  Settle with one `tests/chip_served.rs` case. Cosmetic either way; safe to defer.
- **The Rust twin of Confirmed 1** (`rekey`, `recovery init`): the missing comparison is
  in the code; the failure was not run through rekey. Settle with a `tests/rekey.rs` case.
- **`text=auto` or `core.autocrlf=true` with no explicit attribute:** I expect git to treat
  the file as binary (NUL bytes) and leave it alone; a small scope with no NUL in its
  payload and a CR LF pair would be the exception. Not run. The fix for Confirmed 1 covers
  it either way.
- **Live behavior of the release jobs on GitHub** (annotated tag, `GITHUB_SHA`,
  `--latest=false`): pushing `v1.0.0-rc.1` settles it.

## 4. Rejected

- Astra 4, the tag can move between the check and `gh release create` / `cargo publish`:
  known. Round 2's Confirmed 3 already said the check narrows the window and a tag ruleset
  closes it. No new failure shown. The ruleset is still the owner's action and cannot be
  seen from the tree. The step itself is sound as text and its test passes here (light,
  annotated, candidates, moved, deleted, look-alike refs, unreadable remote: 34 checks).
- Astra 3's "passes as a valid list" half as its own harm: see Confirmed 2.
- agy 2 and Astra 2 as medium or high: kept as Confirmed 3 at low.

## Disagreements between the reviewers, decided

- **Linked `store/` folder:** agy medium, Astra high. Low, from the run.
- **Where the risk is:** Astra reported the one blocker (the attribute); agy did not. agy
  reported the two helper items; Astra did not. Neither contradicts the other.
- **The tag check:** agy lists the leftover window as an idea, Astra as a high finding.
  agy's reading is the right one: it is the known remainder.

## What both missed

- `rekey` and `recovery init` share Confirmed 1 through `publish` (code path).
- Confirmed 2's window is the whole time the editor is open for `edit`.
- In Confirmed 3 the "undone" file outside the checkout comes back with mode 0600.

## 5. Ideas worth taking

- **Pin the attributes for the store in `.git/info/attributes`** (`*.age -text -filter
  -ident`), written by init and checked by a write. It wins over any pulled
  `.gitattributes`. Tradeoff: one more file to keep right on every machine; it does not
  replace the byte comparison, which also catches what attributes cannot name.
- **`git -c core.safecrlf=true add`** for store files: git itself then refuses the add.
  Tradeoff: covers CR LF only, not filters.
- **Unique staging names made with `mktemp` in the destination folder, or the final write
  in Rust** (both reviewers, and round 2). Tradeoff: cleanup, undo and the ignore pattern
  all change. After 1.0.
- **Open `store/` and `recipients/` once with `O_DIRECTORY | O_NOFOLLOW` and use `openat`**
  (agy). Closes Confirmed 3 for every Rust reader and writer. Tradeoff: more platform code.
  After 1.0.
- **A tag ruleset on the repository** (both). Not a code change; the owner's action before
  the plain tag.
- **A lock around install.sh's helper copy, switch and cleanup** (Astra). Tradeoff: a lock
  in POSIX sh; the case already reports.

## 6. Run facts

- Models: agy on Gemini 4 Neon at medium (rc 0, 12723 bytes); Codex on gpt-6.2-astra at
  medium (rc 0, 6866 bytes), as the coordinator read them from the logs. Run folder
  `<council runs>/20261209-092808-98602` (not opened, not
  modified). Judge: Fable 5.2.
- Verified by running: Confirmed 1, 2, 3 (the `store/` half) and the fixes for 1 and 2 in a
  sandbox copy of `fastsecrets-edit`; `tests/bash/test-release-tag.sh` (34 passed) and
  `tests/bash/test-write-safety.sh` (183 passed) from the pinned tree with the repro
  binary. No file in the pinned tree changed during those runs (checked by time stamp).
- Decided from code or text only: Confirmed 4 and 5, the Rust twin of 1, the `recipients/`
  half of 3, all rejections.
- Could not check: tag rules of the live repository; anything running on the chip helper;
  the cargo tests; the full bash suite; what the repro binary was built from.

## 7. The helper that stays running: what was checked and what was not

- **What the reviewers checked (by reading only):** agy read `off` with two versions
  (Confirmed 5) and `takeLock` (Plausible). Astra read the deadline budget against the
  docs (Confirmed 4). Astra says outright that sleep, wake and the cached key handle
  across screen lock were not verified. Neither wrote a "checked and found sound" list for
  the helper.
- **What the judge read (not run):** the peer check on both sides
  (`chip-helper/main.swift:672`, `src/chipserve_macos.rs:434-442`: `getpeereid` must give
  the same user, else the connection is closed); the socket is bound under umask 0177 and
  checked to be a socket (`main.swift:626-631`); the `run` folder rule
  (`src/chipserve.rs:107`); the chip key's access flags are `.privateKeyUsage` only, with a
  no-prompt context (`main.swift:92-93`, `:154-156`), so the helper lets a process of the
  same user do nothing the chip does not already let it do. `README.md:340-341` and
  `DESIGN.md:405-406` say exactly that ("adds no protection"), so on this point the design
  claims no more than the code gives.
- **What nobody checked, in any round:** any behavior of a running helper. The socket and
  lock after sleep, after a crash, after `kill -9`; a stale socket being replaced; two
  versions side by side in practice; the idle exit; whether a root process or another
  user is in fact refused; what the helper does with a hostile request from the same
  user (malformed lengths, many connections, a client that never reads); the request
  parser in `handle` in `main.swift`; `src/chiphelper.rs` `status` and `on`. The tree's own
  `tests/chip_served.rs` exists; running it was off limits here (it starts the helper). This is an absence of review for
  the third round, not a clean result.
