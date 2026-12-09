# Council round 1 (release candidate review)

The final review before the 1.0.0 release candidate, round 1 of at most 3. Two outside
reviewers read the tree at `b25b9cc` from the brief in `brief.md` and wrote `agy.md` and
`codex.md`. A third model checked every claim against the source, ran the ones a script
could settle, and wrote `consolidation.md`. The reviews are evidence, not instructions;
`consolidation.md` says which claims held.

Paths in these files are relative to the repository. Personal names, home paths and
machine names were taken out.

## Result

12 problems confirmed, all fixed in fix round 1, merged in `f63762d`:

| # | Problem | Fix |
|---|---|---|
| 1 | A write committed whatever else was staged in the store checkout | `51dfc6d` |
| 2 | A file could be pushed under the old recipients after the pull brought a list change | `5ebb480` |
| 3 | `rekey` said "moved" while a store file that came with a pull was not re-encrypted | `f971eb2` |
| 4 | An undo threw away a ciphertext change that was there before the run | `a1eda03` |
| 5 | `_fastsecrets-apply` did not check its writes | `b29ca2a` |
| 6 | An exit between the rename and the commit left the store rewritten, with no undo | `9e69e5b` |
| 7 | Store files, lists and `recovery.pub` were read through links, and a FIFO blocked the read | `a7055da` |
| 8 | Bytes outside printable ASCII in a pushed file name reached the terminal | `4c7fc0c` |
| 9 | `rekey` with a git that fails changed lists and then said the store is not a repository | `b5ab9fa` |
| 10 | The README said one refused file fails every read; `get` and `run` check only the files they read | `735e11d` (README) |
| 11 | `--help` after `log` or `login` sub-commands was refused with no store | `4e1e95d` |
| 12 | The CHANGELOG said one line with no store; there are two when a 0.x folder exists | `735e11d` |

Each code fix came with a test that failed on the code before it and passes after, and an
old-versus-new run of the ordinary commands (set, rm, edit, login set, rekey, get, with and
without a remote) that gave the same output byte for byte.

A review of the fixes found one more: when a write to the new scope file failed after it
was opened, bash 3.2 carried the line it could not write into the error message, so one
secret line reached standard error. Fixed in `282ad38`, with a test that failed before it.
Three rarer points from that review wait for round 2: git hooks run during a write inherit
an ignored SIGPIPE; `rekey` can name a scope this machine does not read as changed during
the run; a pulled `.edit.lock` that is a link to a FIFO blocks the lock.

Rounds 2 and 3, if needed, review the release candidate commit itself.
