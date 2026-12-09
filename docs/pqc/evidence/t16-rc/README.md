# T16 on the release candidate's code (2026-12-09)

The chip-read timing the 1.0.0 release candidate waits for (plan T16), on the code that
ships: commit `08e1fdd`, the integration branch after council round 1's fixes and the
switch to the on-demand Mac build. Run on an Apple M5 Pro (Mac17,9), macOS 27.2.1, on AC
power, 15:15 to 15:58 UTC, with the machine owner's say-so: one key request, 2 Secure
Enclave keys held in memory only.

Both builds were made as `release.yml` makes a release (`MACOSX_DEPLOYMENT_TARGET=14.0
cargo build --release --locked --target aarch64-apple-darwin`) with rustc 1.100.1, the
stable compiler the release workflow used that week (each binary carries `/rustc/20ddd0171`,
1.100.1's commit). Earlier runs used the local rustc 1.97.1.

**The on-demand build, the one 1.0.0 ships, meets the chip gate.** Row 8 minus row 1 at
p50, back to back: 3.56 ms (11.92 against 8.36), limit 4.0 ms. The default build (Security
and CoreFoundation linked at launch, as 0.6.0) does not: row 4 minus row 1, 4.23 ms. The
file-key gates meet: row 12 minus row 11, 0.18 ms; row 12, 2.86 ms. The run is valid; no
phase was busy; rows 4, 6, 8 and 10 were served throughout.

Per round (six rounds of 51 reads per row, the row order shuffled each round), the same
difference of medians, back to back:

| Round | 0 | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|---|
| Row 4, default build | 4.11 | 4.67 | 4.30 | 4.16 | 4.01 | 4.43 |
| Row 8, on-demand build | 3.61 | 3.43 | 3.35 | 3.95 | 3.18 | 3.80 |

Row 8 is under 4.0 ms in all six rounds, row 4 above it in all six.

After 2 s of rest (recorded, not gated) the on-demand build was 0.69 ms slower than the
default build (rows 8 and 4: 19.80 and 19.11 ms); in the run of 2026-12-09 08:28 UTC
(`../t16-rerun/`) it was 0.16 ms faster. Back to back it is faster in both runs.

Files: `results.txt` (the harness's report), `raw.csv` (every read), `run.sh` (the script
that built the two prefixes and ran the harness; paths shortened).
