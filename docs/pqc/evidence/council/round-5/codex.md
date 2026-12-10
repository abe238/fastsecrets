## Findings

1. **High — `init` can commit a plaintext credential that is no longer in the working tree.**
   - **Where:** `libexec/fastsecrets/fastsecrets-init:89` and `:209`.
   - **What goes wrong:** In a prepared repository with no commits, a user stages a private file, then deletes the working copy. `init` accepts the directory and includes the staged file in the store’s first commit. Following the printed setup instructions pushes that file to the remote.
   - **Evidence:** The ownership check enumerates filesystem entries. Line 208 adds the intended store files to the existing index. Line 209 commits the entire index without a path restriction. Adding `.gitignore` does not remove an entry already staged.
   - **Confidence:** High.
   - **Fix:** Before creating the store or key, refuse an unborn repository whose index contains any path outside the intended first-commit list. Preserve the user’s index on refusal.

2. **High — editing one store can delete another store’s live plaintext edit.**
   - **Where:** `libexec/fastsecrets/_fastsecrets-lib:369` and `libexec/fastsecrets/fastsecrets-edit:129`.
   - **What goes wrong:** A user leaves an editor open on store A for more than 15 minutes, then starts an edit on store B under the same account. If A’s scratch directory has not changed during that interval, B recursively deletes it, including the open edit and any adjacent editor recovery files. A subsequent save can fail because the parent directory is gone.
   - **Evidence:** The lock at `_fastsecrets-lib:395` belongs to one store. The sweep at lines 372–374 searches the shared temporary directory by UID, name and directory modification time. It checks neither the owning store nor whether the creating process is alive.
   - **Confidence:** High.
   - **Fix:** Hold a liveness lock for the lifetime of each scratch directory. Sweep an aged directory only after successfully acquiring its lock.

3. **Medium — two successful writes can publish a secret name that readers refuse.**
   - **Where:** `libexec/fastsecrets/fastsecrets-edit:302`, `:624` and `:649`.
   - **What goes wrong:** Two machines that can read both scopes concurrently add the same previously unused name to different scopes. Each passes the duplicate-name check. The first pushes. The second rebases cleanly because the ciphertext paths differ, then pushes and reports success. The shared store now has an ambiguous name, and `get` and `load` refuse it.
   - **Evidence:** Lines 302–312 collect names from other scopes before the commit. After the final pull, lines 626–649 check the format, recovery key and current recipients list. They never recheck names from scopes changed by that pull.
   - **Confidence:** High.
   - **Fix:** After the final rebase, recheck names against other readable env scopes changed by the pull. Use the existing undo path on a collision.

4. **Medium — the prepared-repository fixture itself produces a store that an ordinary CRLF-enabled clone cannot read.**
   - **Where:** `libexec/fastsecrets/fastsecrets-init:201` and `tests/bash/test-line-ends.sh:34`.
   - **What goes wrong:** The prepared repository contains only `*.md text` in `.gitattributes`. `init` succeeds and preserves that file. On a second machine with `core.autocrlf=true`, `format` checks out as `1\r\n`, so the reader refuses the store before it opens any scope.
   - **Evidence:** The prepared-repository test requires the original rules to survive byte-for-byte. Its CRLF clone test uses a *different* store. The control at `tests/bash/test-line-ends.sh:119` demonstrates the failure when `format` has no applicable rule, and `src/store.rs:292` requires exactly `1\n`. No conflicting rule or custom filter is needed.
   - **Confidence:** High.
   - **Fix:** For a prepared repository with existing attributes, check the effective attributes on store paths before creating anything. Refuse incompatible or unspecified rules with the required correction. Extend the CRLF clone test to cover the prepared repository.

5. **Medium — an already-published crate can silently differ from the tagged release.**
   - **Where:** `.github/workflows/release.yml:153` and `:585`.
   - **What goes wrong:** If the same version was published by hand from a different checkout, the plain-tag workflow skips both its packaging dry run and its publish. The GitHub tarballs can then contain the tagged code while `cargo install` delivers different code under the same version.
   - **Evidence:** Both skip decisions use only HTTP status `200` from the version endpoint. Neither compares the published crate with the tagged source. The crates.io job also skips its tag check on this path.
   - **Confidence:** High.
   - **Fix:** Before accepting an existing version, compare the published crate’s packaged source and embedded helpers with a package built from the tag. Fail before creating the GitHub release on any difference.

## Ideas

For writes with a remote, push the locally validated commit directly using an ordinary fast-forward push. If the remote advanced, undo and retry from its new head. This removes the need to prove every store invariant again after a rebase. The tradeoff is an extra retry when unrelated scopes change concurrently.

## Could not verify

- **Secure Enclave isolation at runtime.** The Swift server checks the peer UID before request handling at `chip-helper/main.swift:672`, and the Rust client checks the server UID at `src/chipserve_macos.rs:439`. A two-account macOS integration test against the packaged helper would verify runtime enforcement.
- **Execution on the candidate.** This was a read-only source review. I did not run suites that create stores, build products, install packages or publish releases. The prepared-repository CRLF result follows from the checked-in fixture, its control and the reader’s exact-byte check.
