## Findings

1. **Severity: high**  
   **Where:** [fastsecrets-edit, line 522](libexec/fastsecrets/fastsecrets-edit#L522) and line 529.  
   **What goes wrong:** If the ciphertext’s `.new` path already exists as a symlink, `cp` can overwrite the file it points to. The subsequent `mv` can install the symlink itself as the scope. A write can therefore damage another file and leave the scope unreadable. The recipients-list write has the same defect.  
   **Evidence:** The round-trip check reads the private scratch copy at line 394. The later `cp` writes to a different, predictable path. `_check_store` examines `store/*.age`, which excludes `.age.new`. The undo at line 453 also reuses the predictable name.  
   **Confidence:** high.  
   **Fix:** Create each staging file exclusively with `mktemp` in its destination directory, including during undo. Rename and clean up only the file that invocation created.

2. **Severity: high**  
   **Where:** [fastsecrets-edit, line 613](libexec/fastsecrets/fastsecrets-edit#L613), especially the undo at line 617.  
   **What goes wrong:** A remote can accept a secret rotation and then lose the connection before the client receives confirmation. `edit` treats the failed `git push` as proof that the remote did not change, rolls back the local rotation, and tells the operator “nothing changed anywhere.” Other machines can already be using the new value while this machine serves the old one.  
   **Evidence:** Every nonzero push result takes `_undo committed`. The undo checks local Git state but never reads the remote ref. The regression test uses a rejecting `pre-receive` hook, which covers a definitive rejection only.  
   **Confidence:** high.  
   **Fix:** Record the outgoing commit ID. After an ambiguous push failure, fetch the remote branch and check whether it contains that commit. If the remote cannot be checked, retain the local commit and report that publication is unconfirmed.

3. **Severity: high**  
   **Where:** [.github/workflows/release.yml, line 398](.github/workflows/release.yml#L398).  
   **What goes wrong:** If a candidate tag moves from commit A to commit B after A’s artifacts are built, the run for A can publish its binaries, checksums and formula under the tag now pointing at B. All four checksums can pass while the downloadable source and binaries describe different releases.  
   **Evidence:** The build checks the tag *name* against `VERSION`. The release job downloads the run’s artifacts and calls `gh release create --verify-tag`. No step compares the current remote tag’s peeled commit with the build commit. Candidates exit immediately after creation.  
   **Confidence:** high for the workflow defect. Whether the production repository permits tag moves was outside this review.  
   **Fix:** Protect release tags against update and deletion. Immediately before publication, resolve the remote tag to its commit and require it to equal the checked-out build commit, including on reruns.

4. **Severity: high**  
   **Where:** [fastsecrets-edit, line 563](libexec/fastsecrets/fastsecrets-edit#L563).  
   **What goes wrong:** A new scope can have a locally ignored, untracked recipients list. `set` can encrypt and push its ciphertext while silently omitting the list. A fresh clone then has a scope it cannot edit, and `rekey` skips it. This is a write path that *creates* the orphaned scope described in the brief.  
   **Evidence:** A failed `git add` of the ciphertext aborts. A failed `git add` of the list merely skips adding that path to `paths`, with stderr suppressed. The post-pull `cmp` compares two local files, so it passes even when the Git commit contains no list.  
   **Confidence:** high.  
   **Fix:** Make failure to stage the recipients list abort and undo the write. Before pushing, require the list in the outgoing commit to match the list used for encryption.

5. **Severity: medium**  
   **Where:** [fastsecrets-login, line 208](libexec/fastsecrets/fastsecrets-login#L208) through line 255.  
   **What goes wrong:** One machine starts a password-only update. While the operator enters the password, another machine updates the login’s username. The first machine subsequently pulls that update, overwrites it with the old username, and reports success. The password can now be paired with the wrong account.  
   **Evidence:** `login set` reads the existing login and fills omitted fields before prompting. It passes a complete replacement record to `fastsecrets-edit`, whose lock and initial pull happen afterward. `_fastsecrets-apply` replaces the entire matching row.  
   **Confidence:** high.  
   **Fix:** Pass the supplied fields and their presence flags into the locked edit. Merge omitted fields from the row decrypted after the pull.

6. **Severity: medium**  
   **Where:** [.github/workflows/release.yml, line 517](.github/workflows/release.yml#L517) and lines 546–549.  
   **What goes wrong:** A rerun of an older tap job can overwrite a newer Homebrew formula. The old job reads `releases/latest` while its tag is current, pauses, then resumes after the newer release and tap update finish. It fetches the **new** formula’s SHA and successfully uses it to replace that formula with the older one. This can happen even when the original tags were pushed one at a time.  
   **Evidence:** The job saves the latest-release decision before reading the tap SHA. The contents API’s conditional write therefore protects only the interval *after* the SHA read. The `release-latest` concurrency group covers the release job, not `tap`.  
   **Confidence:** high.  
   **Fix:** Read the tap SHA first, then check the latest tag immediately before the conditional PUT. On a SHA conflict, repeat both reads before attempting another write.

7. **Severity: medium**  
   **Where:** [install.sh, line 159](install.sh#L159) through line 175.  
   **What goes wrong:** An explicit `--version v1.0.0-rc.1` install accepts a self-consistent tarball for a different version if that tarball and its matching checksum are attached to the requested release. The operator gets a different binary despite pinning the tag.  
   **Evidence:** The requested version selects the URL. Verification then compares the binary’s answer only with the version folder inside the same archive. The flat-layout branch does not check the requested version either.  
   **Confidence:** high.  
   **Fix:** For an explicit tag, require the verified archive’s `VERSION` to equal the requested version with the leading `v` removed, before writing to the prefix. Apply that check to both layouts.

## Ideas

- The write path already decrypts, validates and round-trips a scope. Moving the final staging and rename into the existing Rust file-writing code would give forward writes and rollback the same exclusive-file semantics. The tradeoff is a larger change to the Bash–Rust handoff than the `mktemp` fix.
- For release recovery, a draft keyed to the build commit would let a rerun inspect existing assets and finish an interrupted publication. That adds draft reconciliation logic, but avoids treating “release already exists” as the end of recovery.

## Could not verify

- I could not establish production tag-protection or release-immutability settings from this checkout. The active repository ruleset would settle whether finding 3 is reachable today.
- I reviewed the helper’s peer checks, versioned socket and lock, exit handling, and documented same-user trust boundary in source. Sleep/wake, `SIGKILL` recovery, and two installed versions were not exercised. Those require a writable test state directory and a macOS helper run.
- I did not run the write or release suites. They create fixtures, Git objects, or build artifacts. The findings above are from source inspection under the read-only constraint.
