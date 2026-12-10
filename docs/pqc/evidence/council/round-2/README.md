# Council round 2 (release candidate review)

Round 2 read the tree at `bccf108`, the 1.0.0 release candidate after round 1's fixes.
Two outside reviewers wrote `agy.md` and `codex.md` from the brief in `brief.md`. A third model checked every claim against the source, ran the ones a script
could settle, and wrote `consolidation.md`. The reviews are evidence, not instructions;
`consolidation.md` says which claims held.

Paths in these files are relative to the repository. Personal names, home paths and
machine names were taken out.

## Result

8 problems confirmed. The first three were fixed before round 3, with a fourth that the
consolidation found next to the first:

| # | Problem | Fix |
|---|---|---|
| 1 | A write went through a link that a pull put at a staging name, and pushed the scope as a link | `84b8853` |
| 2 | A recipients list git would not take was left out, and the store file was pushed without it | `01ea5a9` |
| 3 | A tag moved after the push could publish one commit's files under a tag that names another | `86abd5d` |
| - | A seal line was appended through a link that a pull put at `audit-seals/` (found by the consolidation) | `0c42530` |

Deferred past 1.0.0, each one refuses, reports, or needs an unusual setup:

- 4: a push that reached the remote but returned an error is undone on this machine, with
  "nothing changed anywhere"; the next pull brings the change.
- 5: two machines running `login set` at once can lose one change.
- 6: `install.sh` run as root into a folder another user can write.
- 7: the `tap` job reads the latest release before it reads the tap.
- 8: `install.sh --version` does not compare the archive's own version with the tag.
