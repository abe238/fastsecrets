# Council round 3 (release candidate review)

Round 3 read the tree at `86abd5d`, after the fixes from round 2. Two outside reviewers
wrote `agy.md` and `codex.md` from the brief in `brief.md`. A third model checked every
claim against the source, ran the ones a script could settle, and wrote
`consolidation.md`. The reviews are evidence, not instructions; `consolidation.md` says
which claims held.

Paths in these files are relative to the repository. Personal names, home paths and
machine names were taken out.

## Result

6 problems confirmed. Three were fixed in fix round 2:

| # | Problem | Fix |
|---|---|---|
| 1 | With a `text` attribute on `.age` files, git stored other bytes than the write checked, and the write said "pushed" | `4208826` (writes), `297691a` (`recovery init`, `rekey`) |
| 2 | A recipients list that the second pull turned into a link to a FIFO held the write and the lock for good | `4208826` |
| 4 | README and DESIGN said a read gives the same result with the helper on or off; with `--deadline-ms` it can miss a deadline | `9211a36` |

Deferred past 1.0.0:

- 3: a `store/` or `recipients/` folder pulled as a link to a folder outside the checkout.
- 5: `chip-helper off` does not mention another version's helper that is still exiting.
- 6: two installs into one prefix at the same time.
