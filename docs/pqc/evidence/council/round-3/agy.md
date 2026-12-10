## Findings

### 1. Post-commit pull turning `recipients/<scope>.txt` into a symlink to a FIFO hangs `fastsecrets-edit` forever with signals ignored and `.edit.lock` held
- **Severity**: high
- **Where**: [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L634) (with [_recovery_kept](file://libexec/fastsecrets/fastsecrets-edit#L502-L511) and [signal trap](file://libexec/fastsecrets/fastsecrets-edit#L524))
- **What goes wrong**: In a store with a remote and no `recovery.pub`, a normal write (`fastsecrets set`, `rm`, `edit`, `login set`) commits only `store/<scope>.<kind>.age` (and optional seal), not `recipients/<scope>.txt`. If another machine pushes a commit replacing `recipients/<scope>.txt` with a symlink to a FIFO before the post-commit `git pull --rebase --autostash --quiet` (line 613), the rebase succeeds cleanly (no conflict on `recipients/<scope>.txt`) and checks out the symlink. `_recovery_kept` returns `0` immediately at line 504 because there is no `recovery.pub`. Line 634 then runs `cmp -s "$rcpt" "$list"`, which calls blocking `open(O_RDONLY)` and follows the symlink into the FIFO. Because line 524 set `trap '' INT TERM HUP PIPE`, the process hangs indefinitely, ignores `Ctrl-C`/`SIGTERM`, and holds `.edit.lock` until `SIGKILL` (leaving the local commit unpushed and un-undone).
- **Evidence**: Read [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L502-L511), [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L524), [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L613-L636).
- **Confidence**: high
- **Fix**: Guard `cmp -s` so it never opens a symlink or non-regular file:
  ```bash
  [ -f "$rcpt" ] && [ ! -L "$rcpt" ] && cmp -s "$rcpt" "$list" || {
  ```
  (Apply the same guard to `cmp -s "$rcpt" "$tmpd/list.src"` at [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L556).)

### 2. `store/` or `recipients/` pulled as a symlink to an outside directory is followed by writes and `_clear_staging`
- **Severity**: medium
- **Where**: [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L532-L559), [src/store.rs](file://src/store.rs#L225-L240), [src/hidden.rs](file://src/hidden.rs#L204-L214), [src/recovery.rs](file://src/recovery.rs#L448-L454)
- **What goes wrong**: `REVIEW-DIFF.patch` fixed `_seal_append` by checking both the parent directory `audit-seals` and the file inside it ([_fastsecrets-lib](file://libexec/fastsecrets/_fastsecrets-lib#L289-L290)), but `fastsecrets-edit`, `recovery init`, and `rekey` only check the leaf file, not the `store/` or `recipients/` directory itself:
  1. If a pull replaces `store` with a symlink to `/outside/dir` (holding no `.age` files), `_check_store` passes (`[ -d "$FASTSECRETS_DIR/store" ]` follows symlinks), line 532 `[ -L "$enc" ]` checks only the leaf, line 537 `_clear_staging "$enc.new"` deletes `/outside/dir/<scope>.<kind>.age.new`, and lines 540/559 write ciphertext to `/outside/dir/<scope>.<kind>.age` before `git add` fails ("beyond a symbolic link").
  2. If a pull replaces `recipients` with a symlink to `/outside/rcpt` containing a valid `<scope>.txt`, `open_regular` (`O_NOFOLLOW`) only rejects a symlink at the final path component, so `_recipients` succeeds. When `recovery.pub` is present and `<scope>.txt` lacks the recovery key, `fastsecrets-edit` (lines 547–561) deletes `/outside/rcpt/<scope>.txt.new` and overwrites `/outside/rcpt/<scope>.txt`; `recovery init` and `rekey` (`add_to_list` -> `pq::write_file`) likewise write temp files and overwrite files inside `/outside/rcpt/`.
- **Evidence**: Read [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L532-L561), [_fastsecrets-lib](file://libexec/fastsecrets/_fastsecrets-lib#L289-L290), [src/store.rs](file://src/store.rs#L225-L240), [src/hidden.rs](file://src/hidden.rs#L204-L214), [src/recovery.rs](file://src/recovery.rs#L448-L454).
- **Confidence**: high
- **Fix**:
  - In `fastsecrets-edit` (after the pull and before any write), refuse if `[ -L "$FASTSECRETS_DIR/store" ] || { [ -e "$FASTSECRETS_DIR/store" ] && [ ! -d "$FASTSECRETS_DIR/store" ]; }` or `[ -L "$FASTSECRETS_DIR/recipients" ] || [ ! -d "$FASTSECRETS_DIR/recipients" ]`.
  - In `src/recovery.rs` `read_scopes`, check `std::fs::symlink_metadata(&dir)` and `std::fs::symlink_metadata(&files_dir)` are real directories (`m.file_type().is_dir()`).

### 3. `fastsecrets chip-helper off` silently leaves `run/` and another version's lock file behind when another version's helper is running
- **Severity**: low
- **Where**: [src/chiphelper.rs](file://src/chiphelper.rs#L421-L441), [src/chiphelper.rs](file://src/chiphelper.rs#L471-L488), [src/chiphelper.rs](file://src/chiphelper.rs#L687-L705)
- **What goes wrong**: If version `A`'s helper is running (holding `run/chip-A.lock` and listening on `run/chip-A.sock`), and the user runs `fastsecrets chip-helper off` with version `B` (whose own helper is not running):
  1. `mac::stop_helper` probes only `chip-B.lock` and returns `Stopped::Free(None)`.
  2. `remove_other_versions` unlinks `chip-A.sock`, then probes `chip-A.lock`. Because `A`'s helper stays alive for up to 10 seconds (`checkMs = 10_000` in [chip-helper/main.swift](file://chip-helper/main.swift#L321)), `probe_lock` returns `Probe::Held(_)` and skips removing `chip-A.lock`.
  3. `mac::clean` ignores the `ENOTEMPTY` error from `remove_dir(run)` and returns `Cleaned::Done`.
  4. `off` exits 0 printing only `"Fast chip reads are off: each chip read starts its own helper again."` — giving no notice that another version's helper is still running (holding the chip key handle for up to 10 s) or that `run/chip-A.lock` and `run/` were left behind.
- **Evidence**: Read [src/chiphelper.rs](file://src/chiphelper.rs#L421-L441), [src/chiphelper.rs](file://src/chiphelper.rs#L471-L488), [src/chiphelper.rs](file://src/chiphelper.rs#L697-L698), and [chip-helper/main.swift](file://chip-helper/main.swift#L652-L655).
- **Confidence**: high
- **Fix**: Have `remove_other_versions` return whether any other version's lock was `Probe::Held(_)`, and if so append a note in `off` (matching the `StillRunning` message) saying another version's helper is still exiting and to run `fastsecrets chip-helper off` again to remove its lock file and `run/`.

### 4. `chip-helper/main.swift` `takeLock` fallback path does not verify `S_IFREG` on the opened lock file
- **Severity**: low
- **Where**: [chip-helper/main.swift](file://chip-helper/main.swift#L492-L498)
- **What goes wrong**: When fd 3 is not the lock file (e.g., `_fastsecrets-chip serve <run>` started directly), `takeLock` calls `open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0o600)` and `flock(fd, LOCK_EX | LOCK_NB)` without checking `fstat(fd)` for `S_IFREG` (unlike the fd 3 branch at line 484 and [src/chipserve_macos.rs](file://src/chipserve_macos.rs#L88-L91)). If a FIFO sits at `lockPath`, `open(..., O_RDWR)` succeeds non-blockingly on macOS and `flock` succeeds, so the helper runs while `chip-helper status` and `chip-helper off` (which enforce `S_IFREG` in [src/chiphelper.rs](file://src/chiphelper.rs#L333)) report `NotALock` and will not stop or clean up the lock.
- **Evidence**: Read [chip-helper/main.swift](file://chip-helper/main.swift#L480-L499), [src/chipserve_macos.rs](file://src/chipserve_macos.rs#L88-L91), and [src/chiphelper.rs](file://src/chiphelper.rs#L326-L342).
- **Confidence**: high
- **Fix**: Add `var st = stat(); guard fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { close(fd); return nil }` immediately after `open` in `takeLock`.

## Ideas
- **Avoid fixed staging names in `fastsecrets-edit`**: Instead of staging at fixed `$enc.new` and `$rcpt.new` (which a pull can pre-populate with links or folders, requiring `_clear_staging`), stage using `mktemp "$FASTSECRETS_DIR/store/.$scope.$kind.age.new.XXXXXX"` (and `mktemp` for `$rcpt`), or delegate the atomic write to a hidden binary subcommand (`pq::write_file` already uses per-pid/counter/nanos dot-temp names with `O_CREAT | O_EXCL`). Tradeoff: slightly more cleanup logic on crash, though `cleanup` traps the temp name and dot-files are ignored by `store/*.env.age` globs.
- **Close the `store/` / `recipients/` symlink gap structurally in Rust**: In `src/store.rs`, open `store` and `recipients` with `O_DIRECTORY | O_NOFOLLOW` and use `openat` for files inside them. Tradeoff: slightly more platform-specific `libc` code in `src/store.rs`, but eliminates intermediate-directory symlink traversal for all Rust readers/writers in one place.
- **Release tag check TOCTOU**: The `git ls-remote` check right before `gh release create` and `cargo publish` catches any tag move/deletion that happened during build/dry-run/preflight, leaving only the ~1 s window between `ls-remote` and `gh release create` / `cargo publish`. GitHub's `gh release create` has no atomic compare-and-create, so the only tighter option would be GitHub's tag protection ruleset (blocking force-push/deletion of `v*` tags on the repo itself). Tradeoff: repo-level admin setting rather than workflow-only, and cannot be unit-tested in the repo.

## Could not verify
- **Runtime behavior and tests**: Because shell commands were disabled for this run, I could not execute `cargo test`, `tests/bash/test-write-safety.sh`, `tests/bash/test-release-tag.sh`, `tests/bash/run-all.sh`, or `tests/install-local.sh`. Running the full test suite on macOS and Linux settles whether the new tests in `REVIEW-DIFF.patch` pass.
- **Live GitHub Actions workflow execution**: `concurrency.queue: max`, `dry-run` -> `preflight` -> `release` attempt checks, and `gh release create --latest` / `--latest=false` read-back have not been executed end-to-end on GitHub's runners for `v1.0.0-rc.1` / `v1.0.0` (as already noted in [RELEASE-CHECKLIST.md](file://RELEASE-CHECKLIST.md#L204-L229)). Pushing `v1.0.0-rc.1` settles the candidate path; a real plain tag settles `dry-run`, `preflight`, `tap`, and `crates-io`.
- **Homebrew ad-hoc codesign preservation**: Whether `brew install` / `brew upgrade` leaves `_fastsecrets-chip`'s ad-hoc signature intact on Apple silicon cannot be verified statically; running `codesign --verify` after a real `brew install` from the tap settles it (already tracked in [RELEASE-CHECKLIST.md](file://RELEASE-CHECKLIST.md#L280-L286)).
