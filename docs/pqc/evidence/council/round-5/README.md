# Council round 5 (release candidate review, the last)

Round 5 read the tree at `82f58b3`, after fix round 3. Two outside reviewers wrote
`agy.md` and `codex.md` from the brief in `brief.md`. A third model checked every claim
against the source, ran the ones a script could settle, and wrote `consolidation.md`. The
reviews are evidence, not instructions; `consolidation.md` says which claims held.

Paths in these files are relative to the repository. Personal names, home paths and
machine names were taken out.

## Result

8 problems confirmed. Number 2 was made by fix round 3. The owner chose one more small fix
round, beyond the planned three, for the first two. It was reviewed by a separate model
instead of a sixth council round:

| # | Problem | Fix |
|---|---|---|
| 1 | `init`'s first commit took the whole index: a file staged in a prepared repository went in, plaintext and all | `c1a996f` (the commit names `init`'s own paths) |
| 2 | `init` accepted a prepared repository's own `.gitattributes`, which a `core.autocrlf=true` clone could not read | `c1a996f` (only a `.gitattributes` whose one rule is `* -text`), `a511357` |

1.0.0 is that tree (`a511357`) with the version bump (`ffe91cc`).

Deferred past 1.0.0:

- 3: starting a write can delete another store's edit that has been open more than 15
  minutes.
- 4: two machines adding the same new name to two scopes at once: reads of that name refuse
  until one `rm`.
- 5: a `filter` from the person's own global attributes file stays in force.
- 6: the release workflow skips a version already on crates.io without comparing it with
  the tag.
- 7: one README sentence about `fastsecrets _chip`.
- 8: `fastsecrets-set` calls `perl` once where every other call uses `_perl`.
