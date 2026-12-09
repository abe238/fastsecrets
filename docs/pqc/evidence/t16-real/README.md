# T16 on the M5: the real chip run against the released 0.6.0

Date: 2026-12-08, 23:16 to 00:00 UTC. Evidence for `docs/pqc/plan-v4.md`: T16 (fifteenth
update, item 0).

**The chip gate failed.** Back to back, default build, the variable set, the option of 5.9
off (row 3 against row 1): a post-quantum chip read is 7.70 ms slower at p50 than 0.6.0's
(16.22 against 8.52), against a limit of 4.0 ms. The on-demand build: 7.51 ms. The file-key
gates meet (row 12 minus row 11: 0.19 ms; row 12: 2.87 ms).

- `results.txt` and `raw.csv`: as `tests/chip_speed.rs` wrote them (real mode, the defaults:
  306 reads per row back to back, 156 rounds after rest with 2000 ms of rest). `run: valid`;
  0 failed reads of 5,226; load average 1.8 to 3.5.
- The two prefixes were built with `tests/harness/speed-prefix.sh` from the integration
  branch at `0a451df` (clean), their hashes in `results.txt`.
- The baseline is `bin/fastsecrets` of `fastsecrets-aarch64-apple-darwin.tar.gz` from the
  v0.6.0 GitHub release (602,663 bytes), its hash checked against that release's
  `SHA256SUMS` (copied here as `SHA256SUMS-v0.6.0`) before the run, and by the harness at
  the start and the end (`5cdd4b3b...5dc7`). Unpacked in a scratch folder only, never
  installed and never on `PATH`.
- Chip keys: 1 key request, 2 Secure Enclave keys, held in memory only, as the harness says.
- With the owner's say-so: the 0.6.0 download ("Y") and the chip tests (the grant of
  2026-12-07); `FASTSECRETS_SPEED_REAL_CHIP` was set for this run only.
