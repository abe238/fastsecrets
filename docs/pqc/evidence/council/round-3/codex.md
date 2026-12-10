## Findings

1. **Severity: high — A successful write can publish ciphertext that no machine can decrypt.**
   - **Where:** `libexec/fastsecrets/fastsecrets-edit:394`, `:578`, `:607`, `:637`
   - **What goes wrong:** If Git attributes force `.age` files to be text, Git can normalize a CRLF byte pair in the encrypted payload while staging it. The writer verifies its local copy and reports a successful push. A fresh checkout receives different bytes and fails authentication. For a newly created scope, Git has no earlier good revision.
   - **Evidence:** The decrypt-and-compare check reads the scratch file before `git add`. The subsequent checks cover the store format and recipients list. None compares the committed ciphertext blob with the bytes that passed the round trip.
   - **Confidence:** high
   - **Fix:** Before pushing, compare the ciphertext blob in the resulting commit byte-for-byte with the verified scratch ciphertext. Use the existing undo path on mismatch. Apply the same check to local-only commits.

2. **Severity: high — A linked `store/` directory lets edit delete a file outside the checkout.**
   - **Where:** `libexec/fastsecrets/_fastsecrets-lib:487`, `libexec/fastsecrets/fastsecrets-edit:229`, `:532`, `:537`
   - **What goes wrong:** A pull can replace the `store/` directory with a link to another directory. If that directory contains a regular file with the scope’s `.age.new` staging name, edit can unlink it. Even an edit that exits with “no changes” runs the cleanup that removes that name. A later Git refusal cannot restore the external file.
   - **Evidence:** The directory check uses `-d`, which follows links. The new `-L` check inspects the scope file alone. Both `_clear_staging` and the EXIT trap remove paths beneath the unchecked parent.
   - **Confidence:** high
   - **Fix:** After each pull, require real `store/` and `recipients/` directories before accessing their children. Have cleanup remove only staging files this invocation created.

3. **Severity: high — A recipients-list change in the second pull can hang a write or pass as a valid list.**
   - **Where:** `libexec/fastsecrets/fastsecrets-edit:504`, `:613`, `:634`
   - **What goes wrong:** When no recovery key is recorded, a second pull that replaces an otherwise unchanged recipients list with a link reaches plain `cmp`. A link to a FIFO can leave the writer waiting with the store lock held. A link to a regular file containing identical bytes passes, so the writer can report success even though subsequent writes reject the linked list.
   - **Evidence:** The first pull is followed by `_recipients` at line 160. After the second pull, `_recovery_kept` returns immediately when `recovery.pub` is absent. The remaining comparison follows the link. The undo comparison at line 474 also follows links.
   - **Confidence:** high
   - **Fix:** Read the post-pull list through the existing no-follow, regular-file reader before comparing bytes. Use the same check during undo, leaving an unexpected path alone and reporting it.

4. **Severity: high — The tag can still move after verification and before publication.**
   - **Where:** `.github/workflows/release.yml:346`, `:383`, `:413`, `:599`, `:608`
   - **What goes wrong:** If a release tag moves after `ls-remote` succeeds, the GitHub release can attach the old build’s assets to the moved tag. A plain release even paginates the release list between verification and creation. The crate job has the same gap between verification and upload.
   - **Evidence:** The comparison checks the peeled commit at the instant of the read. `gh release create --verify-tag` receives the tag name but no expected commit. The new test checks movement *before* the verification step and checks step adjacency, which cannot establish immutability through publication.
   - **Confidence:** high for the workflow gap. Repository-side protection could prevent the move.
   - **Fix:** Enforce a repository tag ruleset that blocks updates and deletions of release tags, including for the identities used during release. Moving the check closer to publication only shortens the gap.

5. **Severity: medium — Concurrent installs can leave the active binary without its helpers.**
   - **Where:** `install.sh:199`, `:219`, `:235`, `:241`, `:248`
   - **What goes wrong:** Installer B finishes copying its helpers and pauses before switching the binary. Installer A sees B’s complete version directory as unused and removes it. B resumes and switches the binary to B. Its final check reports failure, but the prefix now points to B with its helpers missing.
   - **Evidence:** Cleanup identifies removable directories by their `VERSION` file and samples of the active binary. There is no lock spanning helper installation, binary switch, and cleanup. The final check occurs after the switch and has no rollback.
   - **Confidence:** high
   - **Fix:** Serialize changes to each prefix from the first helper write through cleanup and the final check. Downloads and checksum verification can remain concurrent.

6. **Severity: medium — Enabling the helper can turn a successful deadline-bound read into a timeout.**
   - **Where:** `src/chipserve.rs:79`, `src/chipserve_macos.rs:347`, `README.md:342`, `DESIGN.md:410`
   - **What goes wrong:** With 100 ms remaining, an unresponsive helper can consume 25 ms before fallback. A per-read operation needing 85 ms would finish with the helper off and can miss the deadline with it on. The README promises the same result either way.
   - **Evidence:** The budget function allocates up to one quarter of the remaining time. Its own comment explicitly acknowledges this failure case. The user-facing fallback guarantee omits it.
   - **Confidence:** high
   - **Fix:** Qualify the README and DESIGN guarantee for deadline-bound reads. If equal behavior under deadlines is required, skip the served attempt when a deadline is active.

## Ideas

- Create staging files exclusively under unique names in the destination directory and retain their exact paths for cleanup. This preserves same-filesystem atomic rename and avoids deleting pre-existing `.new` files. It requires tracking each temporary path through rollback.

## Could not verify

- The supplied directory has no Git metadata. I could inspect the files and patch, but could not establish that the directory is byte-for-byte identical to the commit intended for tagging. A comparison against that commit’s tree would settle it.
- Repository-side tag rules and bypass permissions were unavailable in the read-only snapshot. Those settings determine whether finding 4 is reachable on the release repository.
- I did not run the fixture suites, which create files, or exercise a real Secure Enclave. Sleep/wake behavior and cached key-handle behavior across screen lock remain unverified here.
