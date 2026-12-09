## Findings

1. **Severity:** High  
   **Where:** `libexec/fastsecrets/fastsecrets-edit:523`  
   **What goes wrong:** If an unrelated plaintext file is already staged in the store checkout, an ordinary `set` or `rekey` commits it alongside the ciphertext. With an origin configured, the command can push that plaintext into remote Git history.  
   **Evidence:** Lines 506–508 stage the scope files and inspect the entire index. Line 523 calls `git commit` without a pathspec. Line 545 pushes the resulting commit. The Rust publisher already limits its commit to explicit paths at `src/recovery.rs:826`.  
   **Confidence:** High  
   **Fix:** Commit only the ciphertext, its recipients list, and the seal if this edit wrote one. Test with an unrelated file already staged and verify that it stays staged and absent from the commit.

2. **Severity:** High  
   **Where:** `libexec/fastsecrets/_fastsecrets-apply:99`  
   **What goes wrong:** A full scratch filesystem can turn `set` into a successful deletion of later secrets in the same scope. If the rewrite fits the first several complete records and a later append fails, the helper can install that valid prefix as the entire edited scope.  
   **Evidence:** Line 12 enables `pipefail` and `nounset` only. The rewrite ignores failed appends and reaches `mv "$out" "$f"` at line 116. Replacing the original scratch file can free enough space for encryption to proceed. The round-trip check at `fastsecrets-edit:392` compares against the already shortened plaintext. The login branch also explicitly exits zero after its `mv`.  
   **Confidence:** High  
   **Fix:** Propagate every write, close, and rename failure. Replace the original scratch file only after the entire rewrite succeeds, including in the login branch.

3. **Severity:** High  
   **Where:** `libexec/fastsecrets/fastsecrets-edit:529`, `src/rekey.rs:304`  
   **What goes wrong:** While rekey encrypts a scope, another machine commits a recipients-list change removing a machine. The final pull can merge that list-only change cleanly. The ciphertext is then pushed under the old recipients, and rekey reports `moved`. The removed machine can still read the newly published file.  
   **Evidence:** The comparison at `fastsecrets-edit:418` precedes the final pull. After that pull, `_recovery_kept` checks only the recovery recipient and immediately succeeds when no recovery key is recorded. Rekey then reads the **post-pull** list as its success baseline, so its final comparison accepts the mismatch. This requires no concurrent local `sync`.  
   **Confidence:** High  
   **Fix:** After the final pull and before pushing, compare the effective recipients of the current list with the exact recipients used for encryption. On mismatch, retry from the updated list or fail the scope.

4. **Severity:** High  
   **Where:** `libexec/fastsecrets/fastsecrets-edit:465`  
   **What goes wrong:** If a tracked ciphertext has valid uncommitted changes before an edit, a rejected commit can erase those pre-existing changes. The command then tells the user that nothing changed.  
   **Evidence:** The editor decrypts the working ciphertext at line 251. Its failure path resets the target’s index entry to `HEAD` and checks the ciphertext out of that index at lines 465–467. It saves the previous recipients-list bytes when needed, but never saves the previous ciphertext. Reset and checkout failures are also ignored before the unconditional success-of-undo message at line 489.  
   **Confidence:** High  
   **Fix:** Refuse before editing a target ciphertext that differs from `HEAD`, or preserve and restore its exact pre-edit working and staged states. Report a successful undo only after checking the restoration.

5. **Severity:** High  
   **Where:** `src/lib.rs:566`  
   **What goes wrong:** A pulled scope entry that resolves to a non-regular file can block ordinary `get` and `run` calls or exhaust their memory before the reader evaluates the age header. One such entry affects requests for unrelated healthy scopes.  
   **Evidence:** `src/store.rs:43` selects entries by filename alone. `src/lib.rs:566` follows each path with unbounded `std::fs::read` and retains all results. Filename validation starts at line 571. The key reader has a bounded read at line 540, but the scope reader has no corresponding bound.  
   **Confidence:** High  
   **Fix:** Open scope entries without following symlinks and without blocking, verify on the open descriptor that each is a regular file, and enforce a documented read budget or stream the ciphertext.

6. **Severity:** Medium  
   **Where:** `src/rekey.rs:336`  
   **What goes wrong:** A later scope’s pull can bring a previously absent login file into a scope whose env file rekey already moved. If the recipients list stays the same, rekey can exit zero and report that scope as moved even though it never re-encrypted the login file.  
   **Evidence:** The final check detects a new file only when `s.files.is_empty()` was true initially. Adding a second file to a one-file scope fails that condition. The final check also compares no ciphertext identities.  
   **Confidence:** High  
   **Fix:** Record the filenames and ciphertext digests immediately after each successful scope edit. Compare that snapshot with the final tree before reporting `moved`.

7. **Severity:** Medium  
   **Where:** `src/store.rs:46`, `README.md:139`  
   **What goes wrong:** With a valid env scope and a login file containing a forbidden recipient type, native `get` can return an env secret. The README says one refused store file fails the whole read. Bash commands applying the store-wide check can refuse that same checkout.  
   **Evidence:** Native `list_scopes` selects only `.env.age`. `policy_refusal` at `src/lib.rs:306` receives only that collection. The Bash check at `libexec/fastsecrets/_fastsecrets-lib:487` enumerates `store/*.age`.  
   **Confidence:** High  
   **Fix:** Apply the policy preflight to all store ciphertexts, then perform name lookup over env scopes only. If env-only enforcement is intentional, narrow the README guarantee.

8. **Severity:** Low  
   **Where:** `CHANGELOG.md:69`  
   **What goes wrong:** On a machine with the legacy store directory and no new store, `verify` and `log verify` emit two stderr lines. The changelog promises one. This is the migration case most likely to encounter the difference.  
   **Evidence:** `src/handoff.rs:139` routes both commands through the format check. `src/store.rs:299` emits the missing-store line, then lines 300–303 append the migration notice when the legacy directory exists.  
   **Confidence:** High  
   **Fix:** Qualify the changelog entry with the legacy-directory exception, including the parallel one-line claim at `CHANGELOG.md:32`.

## Ideas

- Build each ciphertext update against a recorded Git parent and push without a post-encryption rebase. If the remote advances, recompute from its new tip. This costs another encryption on contention and removes the need to infer which recipient changes a rebase incorporated.
- A private temporary Git index would isolate automated writes from the user’s staged files across edit, rekey, and recovery. It costs more index-management code than a path-limited commit, but also avoids disturbing unrelated staging during rollback.

## Could not verify

- The supplied directory has no `.git` history. Checking the claim that no-store usage errors previously exited 2 requires the `v0.6.0` handoff and scripts, or a binary built from that tag.
- I did not exercise Secure Enclave reads across sleep, forced termination, or side-by-side installations. That requires an isolated test state directory and a chip-backed Mac run. The reviewed server checks the peer UID at `chip-helper/main.swift:672`, so its authorization unit is the user account. The source also confirms that `chip-helper on` removes the off marker after validating the chip key at `src/chiphelper.rs:191`.
- I did not run fault-injection tests, installers, or release jobs under the read-only constraint. The write and rekey findings above come from tracing the failure branches in the supplied files.