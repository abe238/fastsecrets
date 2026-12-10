## Findings

1. **Moved tag can publish mismatched binaries, checksums, and crate under the new tag target**
   - Severity: high
   - Where: [.github/workflows/release.yml](file://.github/workflows/release.yml#L398-L399) and [.github/workflows/release.yml](file://.github/workflows/release.yml#L578-L582)
   - What goes wrong: If a tag `v1.0.0` is pushed at `commit1` and then force-moved to `commit2` (`git tag -f v1.0.0 commit2 && git push -f origin v1.0.0`) while Run 1 is in flight — or if Run 1 is re-run after moving the tag — `actions/checkout` in Run 1 checks out `GITHUB_SHA` (`commit1`) and builds `commit1`'s tarballs, `SHA256SUMS`, `fastsecrets.rb`, and `install.sh`. `gh release create "$GITHUB_REF_NAME" --verify-tag` only checks that `refs/tags/v1.0.0` exists on the remote; it does not check that the tag still points to `GITHUB_SHA`. Run 1 therefore creates Release `v1.0.0` pointing at `commit2` while attaching `commit1`'s assets, causes Run 2 (`commit2`) to fail because Release `v1.0.0` already exists, publishes `commit1` in `crates-io`, and leaves `fastsecrets update` fetching `commit2`'s `install.sh` (from `raw.githubusercontent.com/.../v1.0.0/install.sh`) to install `commit1`'s tarballs.
   - Evidence: [.github/workflows/release.yml](file://.github/workflows/release.yml#L66), [.github/workflows/release.yml](file://.github/workflows/release.yml#L322), [.github/workflows/release.yml](file://.github/workflows/release.yml#L398-L399), [.github/workflows/release.yml](file://.github/workflows/release.yml#L563), and [fastsecrets-update](file://libexec/fastsecrets/fastsecrets-update#L136-L137).
   - Confidence: high
   - Fix: Before `gh release create` (and before `cargo publish` in `crates-io`), resolve the remote tag's peeled commit SHA and fail if it does not equal `$GITHUB_SHA`:
     ```sh
     tag_sha="$(git ls-remote origin "refs/tags/$GITHUB_REF_NAME^{}" "refs/tags/$GITHUB_REF_NAME" | awk 'END { print $1 }')"
     [ "$tag_sha" = "$GITHUB_SHA" ] || { echo "::error::tag $GITHUB_REF_NAME points to ${tag_sha:-nothing}, not $GITHUB_SHA: refusing to publish"; exit 1; }
     ```

2. **`install.sh` bypasses its own root-execution guard at the end of the install**
   - Severity: medium
   - Where: [install.sh](file://install.sh#L248-L254) (and [install.sh](file://install.sh#L169-L170))
   - What goes wrong: Lines 208-225 skip executing `$prefix/bin/fastsecrets` when `id -u == 0` because in a prefix another user can write to, that file belongs to the other user. However, lines 248 and 253 unconditionally call `ask_version "$prefix/bin/fastsecrets"` without checking `[ "$(id -u)" != 0 ]`. When root runs `install.sh --prefix <user-writable-dir>` (e.g., `/Users/bob/.local`), that user can swap `$prefix/bin/fastsecrets` between `put` (line 219) and lines 248/253 — or swap `$prefix/bin/fastsecrets.ask.$$` on line 170 if `$TMPDIR` is `noexec` — and get root to execute an arbitrary binary.
   - Evidence: [install.sh](file://install.sh#L208-L225) vs [install.sh](file://install.sh#L248-L254) and [install.sh](file://install.sh#L168-L171).
   - Confidence: high
   - Fix: Skip executing `$prefix/bin/fastsecrets` on lines 248 and 253 when `[ "$(id -u)" = 0 ]` (line 248 can still check `[ ! -f "$lib/$v/VERSION" ] || [ -L "$lib/$v/VERSION" ]`), and refuse the `noexec` copy-to-`$prefix/bin` fallback on line 169 when running as root.

3. **`libc::setenv` in `se_macos::preset_cf_encoding` runs in a multithreaded process (now enabled by default)**
   - Severity: medium
   - Where: [src/se_macos.rs](file://src/se_macos.rs#L184-L194), enabled by default via [Cargo.toml](file://Cargo.toml#L98) in [REVIEW-DIFF.patch](file://REVIEW-DIFF.patch#L98)
   - What goes wrong: Flipping `default = []` in `Cargo.toml` makes the `dlopen` path the default build. Its `load_api()` lazily calls `preset_cf_encoding()`, which calls `libc::setenv(c"__CF_USER_TEXT_ENCODING", ..., 0)`. `setenv` mutates global `environ` and is undefined behavior when other threads read the environment concurrently. This occurs in `cargo test` (where `se_macos::tests::a_context_that_forbids_prompts_is_made` runs in parallel with tests calling `std::env::var_os`) and in `fastsecrets get --deadline-ms N` (where `arm_watchdog` spawns a thread at [src/lib.rs](file://src/lib.rs#L708) before `read_names` triggers `se_macos::api()`).
   - Evidence: [src/se_macos.rs](file://src/se_macos.rs#L184-L194), [src/se_macos.rs](file://src/se_macos.rs#L541-L545), [src/lib.rs](file://src/lib.rs#L168-L181), [src/lib.rs](file://src/lib.rs#L707-L710).
   - Confidence: high
   - Fix: Set `__CF_USER_TEXT_ENCODING` (when absent) while the process is guaranteed single-threaded — e.g., in `record_cf_env_at_exec` in [src/main.rs](file://src/main.rs#L37-L51) right after recording `CF_ENCODING_AT_EXEC` (both `handoff::helper_env` and `runcmd` already strip/restore `CF_ENCODING_VAR` using `CF_ENCODING_AT_EXEC`) — and remove `preset_cf_encoding()` from `load_api()`.

4. **`install.sh`'s `wget` fallback does not enforce HTTPS or TLS 1.2**
   - Severity: low
   - Where: [install.sh](file://install.sh#L63-L68)
   - What goes wrong: When `curl` is present, `fetch()` enforces `--proto '=https,file' --tlsv1.2`. On a host without `curl`, `fetch()` uses plain `wget -q -O "$2" "$1"`, which follows redirects to `http://` and permits TLS < 1.2. Because `SHA256SUMS` is fetched from the same host, a downgrade lets an attacker serve matching plaintext assets and checksums.
   - Evidence: [install.sh](file://install.sh#L63-L68).
   - Confidence: high
   - Fix: Pass `--https-only --secure-protocol=TLSv1_2` to GNU `wget` (and fail closed if the available `wget` cannot enforce HTTPS).

## Ideas

- **Validate `add_to_list` in memory before writing to disk ([src/hidden.rs](file://src/hidden.rs#L204-L229))**: `add_to_list` currently writes `new` to `list` via `pq::write_file` and then reads it back to check `pq::parse_recipients` and `header_bytes() > pq::MAX_HEADER`, calling `put_back` on failure. Checking `parse_recipients(&new)` and `MAX_HEADER` *before* `pq::write_file` avoids touching the file on disk at all when a list is invalid or over the header limit, eliminating the failed-`put_back` window. Tradeoff: it no longer re-reads the renamed file from disk, which only matters if another writer raced outside the store lock.
- **Create the GitHub Release as a draft, then publish ([.github/workflows/release.yml](file://.github/workflows/release.yml#L398-L399))**: Creating the release with `--draft`, verifying all assets uploaded cleanly, and then publishing with `gh release edit --draft=false --latest` (or `--latest=false`) avoids exposing a half-uploaded release if an asset upload fails partway through. Tradeoff: one extra API call and a draft left to clean up on upload failure.
- **Send `kindExit` to other versions' helpers in `chip-helper off` ([src/chiphelper.rs](file://src/chiphelper.rs#L421-L441))**: Currently `off` unlinks another version's socket and leaves its lock file and `run/` behind silently (returning `Cleaned::Done`) while the old helper stays alive for up to 10 seconds until its `checkMs` poll. Either sending `FSC1\x08` before unlinking (when speaking the same `FSC1` protocol) or printing a note when another version's lock kept `run/` makes `off` cleaner across upgrades. Tradeoff: slightly more code in `off` and assumes `FSC1` exit semantics across versions.

## Could not verify

- **`concurrency: queue: max` in [.github/workflows/release.yml](file://.github/workflows/release.yml#L296-L299)**: The comment explicitly notes `(GitHub's documentation; not run here)`. I could not validate this against GitHub Actions' live workflow schema; if `queue` is not accepted under `concurrency:` by GitHub Actions, pushing `v1.0.0-rc.1` will fail workflow parsing immediately before any job runs. Pushing a test tag or validating the workflow against GitHub Actions settles it.
- **Test suite execution**: Shell commands were disabled in this run, so I could not run `cargo test`, `tests/bash/run-all.sh`, `tests/harness/differential.sh`, or `tests/install-local.sh` on this tree (in particular, `cargo test` under the new `default = []` feature set with `se_macos::tests::a_context_that_forbids_prompts_is_made`). Running those suites settles it.
- **Live `gh release create --prerelease --latest=false` behavior**: Verified from the script and checklist only; pushing `v1.0.0-rc.1` and checking `releases/latest` settles it.
