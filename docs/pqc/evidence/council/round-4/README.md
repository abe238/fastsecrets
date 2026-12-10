# Council round 4 (release candidate review)

Round 4 read the tree at `9211a36`, after fix round 2. Two outside reviewers wrote
`agy.md` and `codex.md` from the brief in `brief.md`. A third model checked every claim
against the source, ran the ones a script could settle, and wrote `consolidation.md`. The
reviews are evidence, not instructions; `consolidation.md` says which claims held.

Paths in these files are relative to the repository. Personal names, home paths and
machine names were taken out.

## Result

7 problems confirmed. Number 2 was made by fix round 2. Fix round 3 closed both of the
first two:

| # | Problem | Fix |
|---|---|---|
| 1 | On a machine whose git has `core.autocrlf=true`, git rewrote the `format` file, the lists and small store files on checkout | `f86060f`: `init` commits a `.gitattributes` holding `* -text` (plan D11) |
| 2 | On such a machine, fix round 2's byte check refused every write that changed a list git had written with CR LF | `f86060f`, and `82f58b3` (the refusal names `core.autocrlf`) |

Deferred past 1.0.0:

- 3: a local pre-commit hook that changes a file after the byte check.
- 4: a pulled `eol=crlf` rule or smudge filter: checkouts of the file do not open; the copy
  in git is intact.
- 5: the Rust undo can say it is complete when a `git reset` inside it failed.
- 6: `rm` of the only secret in an env scope is refused.
- 7: `install.sh` with a folder already at a helper's file name.
