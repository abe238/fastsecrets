# T16 rerun on the M5: the gating cell after W6, W7 and the helper on by default

Date: 2026-12-09, 08:28 to 09:11 UTC. Evidence for `docs/pqc/plan-v4.md`: T16 (eighteenth
update: the cell that gates is the default build, back to back, with the variable set and
the helper that stays running already running).

**The default build does not meet the chip gate.** Row 4 minus row 1 at p50: 4.27 ms (12.59
against 8.32), against a limit of 4.0 ms. The on-demand build meets it: row 8 minus row 1,
3.44 ms (11.76 against 8.32). The file-key gates meet (row 12 minus row 11: 0.26 ms; row 12:
2.89 ms). Which build ships goes to the owner.

| Back to back, p50 minus row 1 p50 | This run (`cfd475f`) | Run of 2026-12-08 (`0a451df`, `../t16-real/`) |
|---|---|---|
| Row 4: default build, helper running | 4.27 ms | 3.81 ms |
| Row 8: on-demand build, helper running | 3.44 ms | 3.26 ms |
| Row 3: default build, a helper per read | 8.02 ms | 7.70 ms |
| Row 7: on-demand build, a helper per read | 8.03 ms | 7.51 ms |

Per round (six rounds of 51 reads per row, the row order shuffled each round), the same
difference of medians:

| Round | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| Row 4, this run | 4.38 | 4.02 | 4.33 | 4.05 | 4.76 | 4.21 |
| Row 4, 2026-12-08 | 4.30 | 3.88 | 4.05 | 3.86 | 3.72 | 3.49 |
| Row 8, this run | 3.28 | 3.25 | 3.72 | 3.39 | 3.98 | 3.34 |
| Row 8, 2026-12-08 | 3.53 | 3.32 | 3.44 | 3.62 | 3.19 | 2.95 |

Row 4 is above 4.0 ms in 8 of the 12 rounds, row 8 in none of them. In both runs the
on-demand build is faster than the default build with the helper running (rows 8 and 10
against rows 4 and 6) and for a file key (row 13 against row 12). In every other row it is
faster or within 0.02 ms (row 7 against row 3 back to back in this run: 16.36 against
16.34).

- `results.txt` and `raw.csv`: as `tests/chip_speed.rs` wrote them (real mode, the defaults:
  306 reads per row back to back, 156 rounds after rest with 2000 ms of rest). `run: valid`;
  0 failed reads; load average 1.9 to 3.3. Every served row was served: one helper per row
  for the whole run, no fallback, and each positive proof passed.
- `run.sh`: the script that ran it, scratch paths replaced by `<scratch>`. Both prefixes were
  built with `tests/harness/speed-prefix.sh` from the integration branch at `cfd475f`
  (clean), their hashes in `results.txt`; the chip helper is the same file in both.
- The baseline is the same v0.6.0 release binary as in `../t16-real/` (`5cdd4b3b...5dc7`,
  checked by the harness at the start and the end).
- Chip keys: 1 key request, 2 Secure Enclave keys, held in memory only, as the harness says.
  With the owner's say-so (the grant of 2026-12-07); `FASTSECRETS_SPEED_REAL_CHIP` was set
  for this run only. No helper and no test folder was left after the run, and the working
  tree was clean before and after.
