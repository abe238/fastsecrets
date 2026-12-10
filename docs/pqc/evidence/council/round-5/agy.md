## Findings

1. **Prepared repository with its own `.gitattributes` bypasses `* -text` and has no staged-byte check**
   - Severity: medium
   - Where: [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L91-L92) and [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L201-L209) (added in [REVIEW-DIFF.patch](file://REVIEW-DIFF.patch#L80-L102))
   - What goes wrong:
     - Before `REVIEW-DIFF.patch`, `fastsecrets init` refused a prepared repository that already held a `.gitattributes` file (`ours=0`). Now `init` accepts any regular-file `.gitattributes`, skips writing `* -text` when the file exists, and commits it as-is.
     - **Case A:** A prepared repo holds its own `.gitattributes` without `* -text` (for example `*.md text`, the exact case in [test-line-ends.sh](file://tests/bash/test-line-ends.sh#L162-L169)). `init` exits 0 with no warning. When another machine with `core.autocrlf=true` clones that store, git checks out `format` as `1\r\n` (every command refuses the store) and corrupts `store/*.age` on checkout — defeating D11 and contradicting [README.md](file://README.md#L103-L105) and [CHANGELOG.md](file://CHANGELOG.md#L64-L65).
     - **Case B:** A prepared repo's `.gitattributes` (or `.git/info/attributes`) sets `text`, `eol=crlf`, or `filter=...` on `*` or `*.txt`. Unlike [fastsecrets-edit](file://libexec/fastsecrets/fastsecrets-edit#L597-L601) and [recovery.rs](file://src/recovery.rs#L835-L842), `fastsecrets-init` does not compare the staged blobs (`git cat-file blob :$p`) against the working files before committing, so `init` commits transformed bytes with exit 0.
   - Evidence: [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L91-L92) (`case "${p##*/}" ... .gitattributes) { [ -f "$p" ] && [ ! -L "$p" ]; } || ours=0 ;;`), [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L201-L209) (`if [ ! -e "$ga" ] && [ ! -L "$ga" ]; then ... fi` followed directly by `git add` and `git commit`).
   - Confidence: high
   - Fix: In `fastsecrets-init`, either accept an existing `.gitattributes` as `ours` only when its content matches what `init` writes (so resuming an interrupted `init` still works, while a prepared repo with its own `.gitattributes` is refused as before), or keep accepting it only if `git -C "$FASTSECRETS_DIR" check-attr text -- format "recipients/$scope.txt" "store/$scope.env.age"` reports `unset` for all three (and add the `git cat-file blob` vs file `cmp` check before `git commit`).

2. **`* -text` in `.gitattributes` does not neutralize global `filter=` rules**
   - Severity: medium
   - Where: [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L202)
   - What goes wrong: `* -text` unsets only `text` (which disables `core.autocrlf` and lower-precedence `text`/`eol` rules). If a machine's global `core.attributesfile` (`~/.config/git/attributes`) defines a `filter=` clean/smudge rule matching `*`, `*.age`, or `*.txt`, git still runs that filter on `store/*.age`, `recipients/*.txt`, and `format` on `checkout` and `add`. (By git's attribute precedence, `* -text` in root `.gitattributes` is also overridden by a later/more-specific rule in `.gitattributes`, a nested `store/.gitattributes` or `recipients/.gitattributes`, or `$GIT_DIR/info/attributes`.)
   - Evidence: [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L202) writes `* -text\n` only.
   - Confidence: high
   - Fix: Write `* -text -filter` instead of `* -text` in [fastsecrets-init](file://libexec/fastsecrets/fastsecrets-init#L202) (avoid `* binary`, which also sets `-merge` and would turn `recipients/*.txt` merges into binary conflicts).

3. **`fastsecrets-set` invokes bare `perl` instead of `_perl` on the plaintext secret file**
   - Severity: low
   - Where: [fastsecrets-set](file://libexec/fastsecrets/fastsecrets-set#L101)
   - What goes wrong: Every other Perl invocation in the bash side uses `_perl` ([_fastsecrets-lib](file://libexec/fastsecrets/_fastsecrets-lib#L379)) to clear `PERL_UNICODE`, `PERL5OPT`, and `PERL5LIB` and pass `-C0`. `fastsecrets-set:101` runs bare `perl -0pi -e 's/\n\z//' "$valfile" 2>/dev/null || true` directly on `$valfile` (which holds the secret value). If `PERL_UNICODE` or `PERL5OPT=-C` is set in the caller's environment and a non-UTF-8 secret is piped with a trailing newline, Perl can fail or mangle bytes; on failure, `|| true` leaves the trailing `\n` in `$valfile`, causing line 103 to reject a valid single-line secret as multi-line.
   - Evidence: [fastsecrets-set](file://libexec/fastsecrets/fastsecrets-set#L101-L103) vs [_fastsecrets-lib](file://libexec/fastsecrets/_fastsecrets-lib#L377-L379).
   - Confidence: high
   - Fix: Change `perl` to `_perl` on [fastsecrets-set](file://libexec/fastsecrets/fastsecrets-set#L101).

4. **`README.md` overstates when `fastsecrets _chip` answers `no: no helper installed`**
   - Severity: low
   - Where: [README.md](file://README.md#L287-L290)
   - What goes wrong: `README.md` says: *"If something sits at the helper's path and cannot start, `key new` stops with exit 1 and makes no key; the hidden check `fastsecrets _chip`, which the packaging scripts use, answers `no: no helper installed at ...` in that one case."* In reality, when a regular file that cannot start (e.g., mode 0644 or a corrupt/foreign binary) sits at `_fastsecrets-chip`, `_chip` exits 1 with `the chip helper could not be started` on stderr (and on Linux exits 1 whenever `h.exists()`). `_chip` only answers `no: no helper installed at ...` when the path is absent or (on macOS) not a regular file (a folder or dangling symlink), which is the specific case [key.rs](file://src/key.rs#L518-L525) upgrades to `Fault::CannotStart`.
   - Evidence: [chip_macos.rs](file://src/chip_macos.rs#L353-L359), [hidden.rs](file://src/hidden.rs#L482-L505), [key.rs](file://src/key.rs#L518-L525).
   - Confidence: high
   - Fix: Narrow the clause in [README.md](file://README.md#L287-L290) to specify that `_chip` answers `no: no helper installed at ...` when a folder or dangling symlink sits at the helper's path, and exits 1 for an unrunnable regular file.

## Ideas

- **Enforce `core.autocrlf=false` in local repo config as belt-and-suspenders**: Having `fastsecrets init` also set `git -C "$FASTSECRETS_DIR" config core.autocrlf false` would protect the creating machine even if a prepared repo had its own `.gitattributes`, though it does not travel on `git clone` (unlike `.gitattributes`), so `.gitattributes` remains the primary mechanism.
- **Keep `.gitattributes` check in `fastsecrets verify`**: `verify` currently checks `status --porcelain -- store recipients format recovery.pub` ([fastsecrets-verify](file://libexec/fastsecrets/fastsecrets-verify#L299)) and does not check whether `git check-attr text -- format store/all.env.age` is `unset`. Adding a warning in `verify` when `text` is set on store paths would catch nested `.gitattributes` or `.git/info/attributes` rules before a write fails, at the cost of one extra `git check-attr` call per `verify`.

## Could not verify

- **Runtime test execution** (no shell commands permitted in this run): Could not run `cargo test`, `tests/bash/test-line-ends.sh`, `tests/bash/run-all.sh`, `tests/harness/differential.sh`, or `tests/install-local.sh` against this tree. Running those suites settles that `REVIEW-DIFF.patch` passes all unit, frontdoor, rekey, and line-end tests cleanly.
- **GitHub Actions `concurrency.queue: max` in practice** ([release.yml](file://.github/workflows/release.yml#L298-L301)): While documented by GitHub Actions, the comment on line 296 notes it has not been run yet in this repository. Pushing the RC tag `v1.0.0-rc.1` will validate the workflow YAML parser accepts `queue: max` on this repo.
- **Homebrew ad hoc codesign preservation** ([packaging/homebrew/fastsecrets.rb](file://packaging/homebrew/fastsecrets.rb#L36-L43), already noted in [RELEASE-CHECKLIST.md](file://RELEASE-CHECKLIST.md#L280-L286)): Whether `brew install` leaves `_fastsecrets-chip`'s ad hoc signature valid can only be settled by running `brew install` and `codesign --verify` after the formula is in the tap.
