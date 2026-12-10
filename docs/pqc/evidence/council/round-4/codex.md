## Findings

1. **Severity: high. A write can report success with unreadable ciphertext in the published commit.**  
   **Where:** `libexec/fastsecrets/fastsecrets-edit:597`, `:617`, `:648` and `src/recovery.rs:834`, `:842`, `:856`.  
   **What goes wrong:** A pre-commit hook that rewrites and stages a selected file runs after the byte comparison. Git can commit the replacement. An edit then reports `pushed` or `committed` even though the committed ciphertext differs from the ciphertext that passed decryption. The same gap applies to `recovery.pub` and recipient lists in Rust.  
   **Evidence:** Both implementations compare the index with the working file before `git commit -- <paths>`. Neither compares the resulting commit’s blob with the validated bytes. The shell’s post-pull checks cover the format, recovery key and working recipient list. They never read the committed ciphertext.  
   **Confidence:** high.  
   **Fix:** Retain the expected blob IDs from the validated ciphertext and recipient data. Verify the selected paths’ modes and blob IDs in the resulting commit before declaring local success, and again in the exact commit to be pushed after rebase. Include the recipient list even when its staged diff is empty.

2. **Severity: high. The new byte check misses checkout-time corruption.**  
   **Where:** `libexec/fastsecrets/fastsecrets-edit:596` and `src/pq/mod.rs:23`, `:70`.  
   **What goes wrong:** With `*.age text eol=crlf`, a small ciphertext containing no CRLF pair can pass the staging check byte for byte. A fresh checkout then converts the age header’s LF to CRLF. The receiving machine rejects the scope as `not an age file`. The writer can continue reading its original working copy, masking the failure.  
   **Evidence:** The comparison uses raw `git cat-file blob` output. The reader requires the literal prefix `age-encryption.org/v1\n`. The new test at `tests/bash/test-write-safety.sh:626` exercises the opposite direction using a large payload selected to contain CRLF.  
   **Confidence:** high.  
   **Fix:** Refuse effective checkout-transforming attributes on ciphertext paths, including forced text/EOL conversion. Add a fixture with no CRLF pairs and verify the bytes a second checkout receives.

3. **Severity: high. A failed recovery rollback can leave a publishable commit behind while reporting “nothing changed anywhere.”**  
   **Where:** `src/recovery.rs:888`, `:892`, `:897`, `:903`.  
   **What goes wrong:** After a recovery commit and a refused push, an index lock or filesystem error can make `reset --mixed HEAD~1` fail. If restoring the working file succeeds, the command can still report a complete rollback. The local branch retains the recovery change, which a later push can publish.  
   **Evidence:** `Git::quiet` returns a success flag. `undo` discards that flag for both resets and the checkout. `all_back` starts as `true` and only incorporates the restore callback. The shell implementation checks its equivalent commit reset at `fastsecrets-edit:447`.  
   **Confidence:** high.  
   **Fix:** Stop on a failed commit reset and report that the commit remains local. Check the path reset and checkout results before reporting a successful restoration.

4. **Severity: medium. An explicit `rm` cannot remove the last environment secret.**  
   **Where:** `libexec/fastsecrets/_fastsecrets-apply:107`, `libexec/fastsecrets/fastsecrets-edit:372`.  
   **What goes wrong:** In a person’s terminal, removing the sole name from an environment scope leaves a valid header-only scratch file. `edit` refuses it with `refusing to write a store with 0 secrets`. The requested secret remains available. This happens before the new Git checks, including in a store without a remote.  
   **Evidence:** `_fastsecrets-apply` checks that the named entry existed and removes its line. `edit` then applies its empty-editor safeguard to every environment operation. Login scopes already accept a header-only result.  
   **Confidence:** high.  
   **Fix:** Permit zero entries after the internal `rm` operation confirms removal. Keep the truncation check for interactive edits.

5. **Severity: medium. Installation can succeed with a helper command that cannot run.**  
   **Where:** `install.sh:181`, `:199`, `:248`.  
   **What goes wrong:** If the destination already contains a directory named `fastsecrets-edit` inside the target version folder, `mv -f` moves the verified temporary script *into* that directory and exits successfully. The installer reports success, but the binary’s expected `fastsecrets-edit` path is still a directory. This requires only one installer.  
   **Evidence:** `put` treats `mv` success as proof that the destination became a file. The final checks read `VERSION` and run the binary’s native `version` command, which never exercises the installed helper.  
   **Confidence:** high.  
   **Fix:** Before replacing any files, reject a directory at any expected file destination, including a symlink resolving to a directory. Report the obstructing path.

## Ideas

- A two-checkout regression test would cover a failure the current index comparison cannot observe. Have one disposable clone publish a small fixture and another read it through the normal CLI. This costs an extra local checkout and tests the actual result on the receiving machine.
- For the hook case, comparing committed blob IDs preserves existing hook behavior at low cost. Constructing the commit from an immutable, validated Git tree would give stronger control over its contents, but would require more work to preserve path-limited commits and the user’s staged changes.

## Could not verify

- The supplied directory has no discoverable `.git` metadata. `git rev-parse --show-toplevel HEAD` failed, so I could inspect the files and supplied patch but could not establish that these exact bytes belong to commit `9211a36`. A Git tree comparison against the candidate commit would settle that.
- This was a read-only source review. I did not run the write suites, install into a prefix, exercise a Secure Enclave, or contact GitHub. The Swift server checks the peer UID before dispatch at `chip-helper/main.swift:672`, and the release workflow derives checksums from the downloaded build artifacts at `.github/workflows/release.yml:330`. Cross-user socket behavior and the assets actually served by a release remain runtime checks.
