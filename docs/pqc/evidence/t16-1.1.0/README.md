# The chip-read timing (T16) on the released 1.1.0 (2026-12-31)

Apple M5 Pro (Mac17,9), macOS 27.3, on AC power, 19:48 to 20:31 Pacific time, with the machine
owner's say-so: one key request, 2 Secure Enclave keys held in memory only. The run is valid:
0 failed reads, no busy phase (load average 4.8 to 6.7), and every row that needs the running
helper was served by it.

| One name, p50 | 0.6.0 | 1.1.0 | 1.1.0 minus 0.6.0 |
|---|---|---|---|
| Chip key, helper running (the default), back to back (rows 1 and 8) | 9.46 ms | 13.30 ms | +3.84 ms |
| Chip key, helper running, after 2 s of rest (rows 1 and 8) | 15.30 ms | 18.23 ms | +2.93 ms |
| Chip key, `chip-helper off`, back to back (rows 1 and 7) | 9.46 ms | 17.54 ms | +8.08 ms |
| Key file, back to back (rows 11 and 13) | 3.04 ms | 1.97 ms | -1.07 ms |

The last column subtracts the rounded numbers, so it can differ from `results.txt` by 0.01 ms.

**Both versions were slower than on December 9.** That run (`../t16-rc/`) gave 11.92 ms for
1.0.0 and 8.36 ms for the same 0.6.0 program, which took 9.46 ms here. macOS was newer (27.3
against 27.2.1) and the Mac busier (that run's load average was 2.5 to 4.0). The cause was not
measured, so compare numbers only within one run. Over 0.6.0, the chip read costs 3.84 ms here
and cost 3.56 ms there, both under the plan's limit of 4.0 ms.

What ran:

- The test program is the file the December 9 run used, not built again. `tests/chip_speed.rs`
  and `tests/chip_common` did not change between 1.0.0 and 1.1.0.
- 1.1.0 is the released program and chip helper, as Homebrew installed them.
- 0.6.0 is `bin/fastsecrets` from the v0.6.0 release, the same file as on December 9. Its
  tarball matches `../t16-real/SHA256SUMS-v0.6.0`.
- The test program wants two builds. Both were 1.1.0 here, so the rows labeled "default build"
  read a second copy of the same files and show the noise: 13.40 against 13.30 ms with a chip
  key, 1.91 against 1.97 ms with a key file. The table uses the "on-demand build" rows, as the
  December 9 table did.

These times do not compare with the 1.0.1 table in `../v1.1.0/`, which times the program
another way.

Files: `results.txt` (the test program's report), `raw.csv` (every read), `run.sh` (paths
shortened).
